"""Fetch and normalize a Fanqie book directory."""

from __future__ import annotations

import requests

DIRECTORY_URL = "https://fanqienovel.com/api/reader/directory/detail"
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
)


def fetch_directory(book_id: str, session=None, timeout: int = 30) -> list[dict]:
    """Return chapters sorted by the platform's real chapter order.

    Each returned chapter is a plain dictionary with ``item_id``, ``title``,
    ``order``, ``first_pass_time``, ``need_pay``, and ``is_chapter_lock``.
    The raw platform response is intentionally not exposed as this project's
    public data model.
    """

    book_id = str(book_id).strip()
    if not book_id.isdigit():
        raise ValueError("book_id must be a numeric string")

    http = session or requests.Session()
    response = http.get(
        DIRECTORY_URL,
        params={"bookId": book_id},
        headers={"User-Agent": USER_AGENT},
        timeout=timeout,
    )
    response.raise_for_status()
    try:
        payload = response.json()
    except ValueError as exc:
        raise RuntimeError("directory endpoint returned non-JSON data") from exc

    if not isinstance(payload, dict) or payload.get("code") != 0:
        code = payload.get("code") if isinstance(payload, dict) else None
        message = payload.get("message") if isinstance(payload, dict) else None
        raise RuntimeError(f"directory endpoint error: code={code} message={message!r}")

    volumes = (payload.get("data") or {}).get("chapterListWithVolume") or []
    chapters = []
    for volume in volumes:
        if not isinstance(volume, list):
            continue
        for chapter in volume:
            if not isinstance(chapter, dict):
                continue
            item_id = chapter.get("itemId") or chapter.get("item_id")
            if item_id is None:
                continue
            try:
                order = int(chapter.get("realChapterOrder", 0))
            except (TypeError, ValueError):
                order = 0
            chapters.append(
                {
                    "item_id": str(item_id),
                    "title": str(chapter.get("title") or ""),
                    "order": order,
                    "first_pass_time": chapter.get("firstPassTime"),
                    "need_pay": chapter.get("needPay"),
                    "is_chapter_lock": chapter.get("isChapterLock"),
                }
            )

    chapters.sort(key=lambda chapter: chapter["order"])
    if not chapters:
        raise RuntimeError("directory endpoint returned no chapters")
    return chapters
