import base64

import pytest
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

from fanqie_chapter_fetcher import signing
from fanqie_chapter_fetcher.client import FanqieChapterClient, _process_content
from fanqie_chapter_fetcher.directory import fetch_directory


class FakeResponse:
    def __init__(self, payload=None, content=b"{}", headers=None):
        self._payload = payload
        self.content = content
        self.headers = headers or {}
        self.status_code = 200
        self.text = content.decode("utf-8", errors="replace")

    def raise_for_status(self):
        return None

    def json(self):
        if self._payload is None:
            raise ValueError("not json")
        return self._payload


class DirectorySession:
    def get(self, url, params, headers, timeout):
        assert params == {"bookId": "123"}
        return FakeResponse(
            {
                "code": 0,
                "data": {
                    "chapterListWithVolume": [
                        [
                            {"itemId": "2", "title": "第二章", "realChapterOrder": 2},
                            {"itemId": "1", "title": "第一章", "realChapterOrder": 1},
                        ]
                    ]
                },
            }
        )


def test_directory_is_sorted_by_real_order():
    chapters = fetch_directory("123", session=DirectorySession())
    assert [chapter["item_id"] for chapter in chapters] == ["1", "2"]


def test_directory_rejects_non_numeric_book_id():
    with pytest.raises(ValueError):
        fetch_directory("not-a-book", session=DirectorySession())


def test_sm3_standard_vector():
    assert signing.sm3_hash(b"abc").hex() == (
        "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
    )


def test_signing_headers_are_generated():
    headers = signing.generate_headers(
        "aid=1967&device_id=1234567890&iid=1234567891", ts=1700000000
    )
    assert headers["x-khronos"] == "1700000000"
    assert headers["x-argus"]
    assert headers["x-ladon"]


def test_content_cleanup_removes_markup_and_bad_tail():
    assert _process_content("<p>第一段</p><p>第二段</p>\n坏尾巴�") == "第一段\n第二段"


class BatchSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.urls = []

    def get(self, url, headers, timeout):
        self.urls.append(url)
        return self.responses.pop(0)


def encrypted_chapter(text, key_hex):
    key = bytes.fromhex(key_hex)
    iv = b"0123456789abcdef"
    cipher = AES.new(key, AES.MODE_CBC, iv)
    encrypted = cipher.encrypt(pad(text.encode("utf-8"), AES.block_size))
    return base64.b64encode(iv + encrypted).decode()


def make_client(tmp_path, session):
    client = FanqieChapterClient(state_file=str(tmp_path / "device.json"), session=session)
    client.device = {"device_id": "1234567890", "install_id": "1234567891"}
    client.content_key = "00112233445566778899AABBCCDDEEFF"
    return client


def test_batch_merges_after_code_110(tmp_path):
    key = "00112233445566778899AABBCCDDEEFF"
    session = BatchSession(
        [
            FakeResponse({"code": 110, "message": "ERROR", "data": {}}, b"{}"),
            FakeResponse(
                {
                    "code": 0,
                    "data": {
                        "42": {
                            "title": "示例章",
                            "content": encrypted_chapter("<p>虚构正文</p>", key),
                        }
                    },
                },
                b"{}",
            ),
        ]
    )
    client = make_client(tmp_path, session)
    assert client.fetch_chapters(["42"]) == {
        "42": {"title": "示例章", "content": "虚构正文"}
    }
    assert len(session.urls) == 2


def test_batch_reports_empty_and_code_110(tmp_path):
    session = BatchSession(
        [
            FakeResponse(content=b""),
            FakeResponse({"code": 110, "message": "ERROR", "data": {}}, b"{}"),
        ]
    )
    client = make_client(tmp_path, session)
    with pytest.raises(RuntimeError, match="code=110"):
        client.fetch_chapters(["42"])
