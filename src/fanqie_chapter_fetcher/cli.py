"""Command-line interface for fanqie-chapter-fetcher."""

from __future__ import annotations

import argparse
import json
import sys

from .client import FanqieChapterClient
from .directory import fetch_directory


def _add_state_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--state-file",
        help="local device-state JSON file (default: ~/.cache/fanqie-chapter-fetcher/device.json)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fanqie-chapter-fetcher",
        description="Fetch Fanqie chapter directories and chapter content.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    directory = subparsers.add_parser("directory", help="print a book directory as JSON")
    directory.add_argument("book_id")

    fetch = subparsers.add_parser(
        "fetch", help="fetch a range of chapters from a book as JSON"
    )
    fetch.add_argument("book_id")
    fetch.add_argument("--start", type=int, default=1, help="1-based chapter position")
    fetch.add_argument("--count", type=int, default=1, help="number of chapters")
    _add_state_argument(fetch)

    items = subparsers.add_parser("fetch-items", help="fetch chapters by item ID as JSON")
    items.add_argument("item_ids", nargs="+")
    _add_state_argument(items)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        if args.command == "directory":
            result = fetch_directory(args.book_id)
        elif args.command == "fetch":
            if args.start < 1:
                raise ValueError("--start must be at least 1")
            if args.count < 1:
                raise ValueError("--count must be at least 1")
            directory = fetch_directory(args.book_id)
            selected = directory[args.start - 1 : args.start - 1 + args.count]
            if not selected:
                raise ValueError("requested chapter range is outside the directory")
            client = FanqieChapterClient(state_file=args.state_file)
            contents = client.fetch_chapters([chapter["item_id"] for chapter in selected])
            result = []
            for chapter in selected:
                item = contents.get(chapter["item_id"])
                if item is None:
                    raise RuntimeError(f"chapter {chapter['item_id']} was not returned")
                result.append({**chapter, "title": item["title"] or chapter["title"], "content": item["content"]})
        else:
            client = FanqieChapterClient(state_file=args.state_file)
            result = client.fetch_chapters(args.item_ids)
    except Exception as exc:  # CLI boundary: report one concise error.
        print(f"error: {exc}", file=sys.stderr)
        return 1

    json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
