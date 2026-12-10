"""
Fanqie chapter-content client.

This module contains the chapter-fetching portion of a personal agent
workflow, extracted without any book-specific data or downstream storage
logic. It reproduces the anonymous request flow used by the Fanqie app:
device registration, content-key request, batched chapter retrieval, and
AES decryption. It does not log in to an account.

Attribution: the request-signing and endpoint research referenced here comes
from public open-source work, principally addallno/fqdt (now
addallno/FanqieCLI) and Dlmily/Tomato-Novel-Downloader-Lite. See NOTICE.md
in the repository root for the exact division of credit. This Python code is
an independent implementation and does not vendor those projects' files.

Public API:
    FanqieChapterClient(state_file=...).fetch_chapters(item_ids)
    fetch_chapters(item_ids, state_file=...)
"""

import base64
import gzip
import hashlib
import json
import os
import random
import re
import struct
import sys
import time
import uuid
from urllib.parse import urlencode

import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

from . import signing as fq_sign

DEFAULT_STATE_FILE = os.path.join(
    os.path.expanduser("~"), ".cache", "fanqie-chapter-fetcher", "device.json"
)

AID = 1967
PACKAGE = "com.dragon.read.oversea.gp"
VERSION_NAME = "6.8.1.32"
VERSION_CODE = 68132
UA = ("com.dragon.read.oversea.gp/68132 (Linux; U; Android 12; zh_CN; "
      "ANA-AN00; Build/V417IR;tt-ok/3.12.13.4-tiktok)")

REGISTER_URLS = [
    "https://log5-applog.fqnovel.com/service/2/device_register/",
    "https://log.snssdk.com/service/2/device_register/",
]
KEY_URL_FMTS = [
    "https://api5-normal-sinfonlinec.fqnovel.com/reading/crypt/registerkey"
    "?aid=1967&device_id={device_id}&iid={install_id}",
    "https://api5-normal-sinfonlineb.fqnovel.com/reading/crypt/registerkey"
    "?aid=1967&device_id={device_id}&iid={install_id}",
    "https://reading.snssdk.com/reading/crypt/registerkey"
    "?aid=1967&device_id={device_id}&iid={install_id}",
]
BATCH_URLS = [
    "https://api5-normal-sinfonlineb.fqnovel.com/reading/reader/batch_full/v",
    "https://api5-normal-sinfonlinec.fqnovel.com/reading/reader/batch_full/v",
]
MASTER_KEY_HEX = "ac25c67ddd8f38c1b37a2348828e222e"
KEY_REGISTER_SECRET_B64 = "rCXGfd2POMGzeiNIgo4iLg=="

BATCH_SIZE = 25
REQUEST_TIMEOUT = 20


# ═══════════ X-Gorgon ═══════════

class XGorgon:
    LENGTH = 20
    HEX_DIGITS = [30, 64, 224, 217, 147, 69, 0, 180]

    @classmethod
    def _encryption_table(cls):
        tmp = ""
        table = list(range(256))
        for i in range(256):
            a = 0 if i == 0 else (tmp if tmp else table[i - 1])
            b = cls.HEX_DIGITS[i % 8]
            if a == 85 and i != 1 and tmp != 85:
                a = 0
            c = (a + i + b) % 256
            tmp = c if c < i else ""
            table[i] = table[c]
        return table

    @classmethod
    def _initialize(cls, data, table):
        tmp_add = []
        tmp_table = list(table)
        for i in range(cls.LENGTH):
            a = data[i]
            b = tmp_add[-1] if tmp_add else 0
            c = (table[i + 1] + b) % 256
            tmp_add.append(c)
            d = tmp_table[c]
            tmp_table[i + 1] = d
            e = (d + d) % 256
            f = tmp_table[e]
            data[i] = a ^ f
        return data

    @staticmethod
    def _reverse_nibble(num):
        s = hex(num)[2:].zfill(2)
        return int(s[1:] + s[:1], 16)

    @staticmethod
    def _rbit(num):
        s = bin(num)[2:].zfill(8)
        return int(s[::-1], 2)

    @classmethod
    def _handle(cls, data):
        for i in range(cls.LENGTH):
            a = data[i]
            b = cls._reverse_nibble(a)
            c = data[(i + 1) % cls.LENGTH]
            d = b ^ c
            e = cls._rbit(d)
            f = e ^ cls.LENGTH
            g = ~f
            while g < 0:
                g += 4294967296
            data[i] = int(hex(g)[-2:], 16)
        return data

    @staticmethod
    def _hex2(num):
        return hex(num)[2:].zfill(2)

    @classmethod
    def _calculate(cls, gorgon):
        result = "".join(
            cls._hex2(x)
            for x in cls._handle(cls._initialize(gorgon, cls._encryption_table()))
        )
        return "8404{}{}{}{}{}".format(
            cls._hex2(cls.HEX_DIGITS[7]),
            cls._hex2(cls.HEX_DIGITS[3]),
            cls._hex2(cls.HEX_DIGITS[1]),
            cls._hex2(cls.HEX_DIGITS[6]),
            result,
        )

    @classmethod
    def calculate(cls, params, headers=None, cookie=None, unix=None):
        params_str = urlencode(params) if isinstance(params, dict) else str(params)
        headers = {k.lower(): v for k, v in (headers or {}).items()}
        if cookie is not None:
            headers["cookie"] = cookie
        ts = unix if unix is not None else int(time.time())
        khronos_hex = hex(ts)[2:].zfill(8)
        gorgon = []
        url_md5 = hashlib.md5(params_str.encode()).hexdigest()
        gorgon += [int(url_md5[2 * i:2 * i + 2], 16) for i in range(4)]
        if "x-ss-stub" in headers:
            stub = headers["x-ss-stub"]
            gorgon += [int(stub[2 * i:2 * i + 2], 16) for i in range(4)]
        else:
            gorgon += [0] * 4
        if "cookie" in headers:
            cookie_md5 = hashlib.md5(headers["cookie"].encode()).hexdigest()
            gorgon += [int(cookie_md5[2 * i:2 * i + 2], 16) for i in range(4)]
        else:
            gorgon += [0] * 4
        gorgon += [0] * 4
        gorgon += [int(khronos_hex[2 * i:2 * i + 2], 16) for i in range(4)]
        return {"x-gorgon": cls._calculate(gorgon), "x-khronos": str(ts)}


def _short_signs(unix=None):
    """X-Argus (小端) / X-Ladon (大端): 时间戳的 4 字节 base64。"""
    ts = unix if unix is not None else int(time.time())
    return {
        "x-argus": base64.b64encode(struct.pack("<I", ts)).decode(),
        "x-ladon": base64.b64encode(struct.pack(">I", ts)).decode(),
    }


def _sign_headers(params, body_str=None, cookie=None):
    """生成完整的四个签名头 (+x-ss-stub, 如有请求体)。"""
    ts = int(time.time())
    headers = {"x-ss-req-ticket": str(int(time.time() * 1000))}
    if body_str is not None:
        headers["x-ss-stub"] = hashlib.md5(body_str.encode()).hexdigest().upper()
    headers.update(XGorgon.calculate(params=params, headers=headers,
                                     cookie=cookie, unix=ts))
    headers.update(_short_signs(unix=ts))
    if cookie is not None:
        headers["cookie"] = cookie
    return headers


# ═══════════ 设备注册 / key 申请 ═══════════

def _random_device():
    brands = {
        "Xiaomi": ["MI11", "MI12", "RedmiK40"],
        "HUAWEI": ["ANA-AN00", "P50", "Mate50"],
        "OPPO": ["CPH2207", "FindX5", "Reno8"],
        "vivo": ["V2073A", "X80", "X90"],
        "OnePlus": ["LE2100", "OnePlus9"],
        "Samsung": ["SM-G9980", "GalaxyS22"],
    }
    brand = random.choice(list(brands))
    model = random.choice(brands[brand])
    android = random.choice([
        {"version": "12", "api": 32, "release": "V417IR"},
        {"version": "13", "api": 33, "release": "V433IR"},
        {"version": "11", "api": 30, "release": "V394IR"},
    ])
    screen = random.choice([
        {"resolution": "2400*1080", "density_dpi": 480, "display_density": "xxhdpi"},
        {"resolution": "2340*1080", "density_dpi": 440, "display_density": "xxhdpi"},
    ])
    now_ms = int(time.time() * 1000)
    android_id = "".join(random.choices("0123456789abcdef", k=16))
    h = hashlib.md5(android_id.encode()).hexdigest()
    openudid = (h + hashlib.md5(h.encode()).hexdigest()[:8]).lower()
    return {
        "android_id": android_id,
        "device_brand": brand,
        "device_manufacturer": brand,
        "device_model": model,
        "os_version": android["version"],
        "os_api": android["api"],
        "release_build": android["release"] + "_20171120",
        "rom_version": f"{android['release']}+release-keys",
        "resolution": screen["resolution"],
        "density_dpi": screen["density_dpi"],
        "display_density": screen["display_density"],
        "cpu_abi": random.choice(["arm64-v8a", "armeabi-v7a"]),
        "rom": random.choice(["1417", "1418", "1419", "1420"]),
        "cdid": str(uuid.uuid4()),
        "sig_hash": "".join(random.choices("0123456789abcdef", k=32)),
        "openudid": openudid,
        "clientudid": str(uuid.uuid4()),
        "ipv6_address": ":".join(f"{random.randint(0, 65535):04X}" for _ in range(8)),
        "device_id": str(random.randint(1000000000000000, 9999999999999999)),
        "install_id": str(random.randint(1000000000000000, 9999999999999999)),
        "req_id": str(uuid.uuid4()),
        "apk_first_install_time": now_ms - random.randint(86400000, 31536000000),
        "_gen_time": now_ms,
        "_rticket": now_ms,
    }


_APP_INFO = {
    "display_name": "番茄小说",
    "aid": AID,
    "channel": "googleplay",
    "package": PACKAGE,
    "app_version": VERSION_NAME,
    "version_code": VERSION_CODE,
    "update_version_code": VERSION_CODE,
    "manifest_version_code": VERSION_CODE,
    "app_version_minor": VERSION_NAME,
    "sdk_version": "3.7.0-rc.25-fanqie-xiaoshuo-opt",
    "sdk_target_version": 29,
    "git_hash": "5b6a0d3",
    "sdk_flavor": "china",
    "guest_mode": 0,
    "is_system_app": 0,
    "pre_installed_channel": "",
    "not_request_sender": 0,
}


def _aes_cbc_decrypt(key_bytes, raw):
    iv, ct = raw[:16], raw[16:]
    cipher = AES.new(key_bytes, AES.MODE_CBC, iv)
    plain = cipher.decrypt(ct)
    pad_len = plain[-1]
    if 1 <= pad_len <= 16:
        plain = plain[:-pad_len]
    return plain


class FanqieChapterClient:
    """番茄 App 接口客户端。设备状态只保存在调用方指定的本地文件。"""

    def __init__(self, state_file=None, session=None):
        self.session = session or requests.Session()
        self.state_file = os.path.expanduser(state_file or DEFAULT_STATE_FILE)
        self.device = None
        self.content_key = None  # hex 大写
        self._load_cache()

    # ---- 缓存 ----
    def _load_cache(self):
        try:
            with open(self.state_file, encoding="utf-8") as f:
                data = json.load(f)
            self.device = data.get("device")
            self.content_key = data.get("content_key")
        except (OSError, ValueError):
            self.device = None
            self.content_key = None

    def _save_cache(self):
        directory = os.path.dirname(os.path.abspath(self.state_file))
        os.makedirs(directory, exist_ok=True)
        fd = os.open(self.state_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"device": self.device, "content_key": self.content_key,
                       "saved_at": time.strftime("%Y-%m-%d %H:%M:%S")},
                      f, ensure_ascii=False, indent=2)
        try:
            os.chmod(self.state_file, 0o600)
        except OSError:
            pass

    # ---- 设备注册 ----
    def _register_device(self, dev):
        header = {**_APP_INFO}
        header.update({
            "os": "Android",
            "os_version": dev["os_version"],
            "os_api": dev["os_api"],
            "device_model": dev["device_model"],
            "device_brand": dev["device_brand"],
            "device_manufacturer": dev["device_manufacturer"],
            "cpu_abi": dev["cpu_abi"],
            "release_build": dev["release_build"],
            "density_dpi": dev["density_dpi"],
            "display_density": dev["display_density"],
            "resolution": dev["resolution"].replace("*", "x"),
            "language": "zh",
            "timezone": 8,
            "access": "wifi",
            "rom": dev["rom"],
            "rom_version": dev["rom_version"].replace("+", " "),
            "cdid": dev["cdid"],
            "sig_hash": dev["sig_hash"],
            "openudid": dev["openudid"],
            "clientudid": dev["clientudid"],
            "ipv6_list": [{"type": "client_anpi", "value": dev["ipv6_address"]}],
            "region": "CN",
            "tz_name": "Asia/Shanghai",
            "tz_offset": 28800,
            "sim_serial_number": [],
            "oaid_may_support": False,
            "req_id": dev["req_id"],
            "device_platform": "android",
            "custom": {"host_bit": 64, "account_region": "cn",
                       "dragon_device_type": "phone"},
            "apk_first_install_time": dev["apk_first_install_time"],
        })
        payload = {"magic_tag": "ss_app_log", "header": header,
                   "_gen_time": dev["_gen_time"]}
        params = {
            "aid": str(AID),
            "version_code": str(VERSION_CODE),
            "channel": "googleplay",
            "package": PACKAGE,
            "_rticket": str(dev["_rticket"]),
            "use_store_region_cookie": "1",
            "okhttp_version": "4.2.137.76-fanqie",
        }
        body_str = json.dumps(payload)
        headers = {
            "User-Agent": UA,
            "Accept": "application/json",
            "Accept-Encoding": "gzip",
            "Content-Type": "application/json",
            "log-encode-type": "gzip",
            "x-vc-bdturing-sdk-version": "3.7.2.cn",
            "Cookie": (f"store-region=cn-zj; store-region-src=did; "
                       f"install_id={dev['install_id']}"),
        }
        headers.update(_sign_headers(params, body_str=body_str))
        last_err = "无可用注册地址"
        for url in REGISTER_URLS:
            try:
                r = self.session.post(url, params=params, headers=headers,
                                      data=body_str, timeout=REQUEST_TIMEOUT)
                data = r.json()
            except Exception as e:  # noqa: BLE001
                last_err = f"{url}: {e}"
                continue
            if isinstance(data, dict) and "device_id" in data:
                dev["device_id"] = str(data["device_id"])
                dev["install_id"] = str(data["install_id"])
                return dev
            last_err = f"{url}: status={r.status_code} body={r.text[:200]!r}"
        raise RuntimeError(f"设备注册失败: {last_err}")

    # ---- key 申请 (fqdt 格式: 完整排序参数 + gzip 压缩体 + Gorgon 开) ----
    def _register_key(self, device_id, install_id):
        secret_key = base64.b64decode(KEY_REGISTER_SECRET_B64)
        iv = os.urandom(16)
        hex_str = format(int(device_id), "032x")
        data_bytes = bytes.fromhex(
            "".join(hex_str[i - 2:i] for i in range(len(hex_str), 0, -2)))
        cipher = AES.new(secret_key, AES.MODE_CBC, iv)
        encrypted = cipher.encrypt(pad(data_bytes, AES.block_size))
        content_b64 = base64.b64encode(iv + encrypted).decode()
        parts = [
            "aid=1967",
            "app_name=novelapp",
            "channel=0",
            f"device_id={device_id}",
            "device_platform=android",
            f"iid={install_id}",
            "os_version=0",
            "version_code=6.1.5.32",
            "version_name=6.1.5.32",
        ]
        parts.sort()
        param_string = "&".join(parts)
        body_json = json.dumps({"content": content_b64}).encode()
        compressed = gzip.compress(body_json, compresslevel=9, mtime=0)
        headers = {
            "User-Agent": "com.dragon.read",
            "Content-Encoding": "gzip",
        }
        headers.update(fq_sign.generate_headers(
            param_string, body=compressed, enable_gorgon=True))
        last_err = "无可用 key 申请地址"
        for url_fmt in KEY_URL_FMTS:
            url = url_fmt.format(device_id=device_id, install_id=install_id)
            # KEY_URL_FMTS 模板自带旧 query, 这里改用完整 param_string
            base = url.split("?")[0]
            full_url = base + "?" + param_string
            try:
                r = self.session.post(full_url, headers=headers, data=compressed,
                                      timeout=REQUEST_TIMEOUT)
            except Exception as e:  # noqa: BLE001
                last_err = f"{base}: {e}"
                continue
            if r.status_code != 200 or not r.text.strip():
                last_err = f"{base}: status={r.status_code} body={r.text[:200]!r}"
                continue
            try:
                resp_json = r.json()
            except ValueError:
                last_err = f"{base}: 响应非 JSON body={r.text[:200]!r}"
                continue
            encrypted_key = (resp_json.get("data") or {}).get("key") if isinstance(resp_json, dict) else None
            if not encrypted_key:
                last_err = f"{base}: 无 key 字段 body={r.text[:200]!r}"
                continue
            key = bytes.fromhex(MASTER_KEY_HEX)
            plain = _aes_cbc_decrypt(key, base64.b64decode(encrypted_key))
            return plain.hex().upper()
        raise RuntimeError(f"key 申请失败: {last_err}")

    # ---- 初始化 (缓存优先, 失败重注册) ----
    def setup(self, force=False):
        if not force and self.device and self.content_key:
            return
        dev = self.device or _random_device()
        dev = self._register_device(dev)
        key = self._register_key(dev["device_id"], dev["install_id"])
        if not key:
            raise RuntimeError("key 申请失败, 拿不到内容解密 key")
        self.device = dev
        self.content_key = key
        self._save_cache()

    # ---- 批量取章 ----
    def fetch_chapters(self, item_ids, book_id="0"):
        """Fetch chapters by item ID. ``book_id`` is retained for API compatibility."""
        if not self.device or not self.content_key:
            self.setup()
        result = {}
        for i in range(0, len(item_ids), BATCH_SIZE):
            batch = item_ids[i:i + BATCH_SIZE]
            try:
                result.update(self._fetch_batch(batch, book_id))
            except RuntimeError as e:
                # 解密失败通常是内容 key 失效: 重新注册设备+key 后重试一次
                if "解密失败" in str(e) and not getattr(self, "_rekeyed", False):
                    self._rekeyed = True
                    self.setup(force=True)
                    result.update(self._fetch_batch(batch, book_id))
                else:
                    raise
            if i + BATCH_SIZE < len(item_ids):
                time.sleep(1.0)
        return result

    def _fetch_batch(self, item_ids, book_id):
        """从两个批量接口主机取章, 合并部分成功结果。

        必须检查业务 code: code=110 是服务端风控拒绝 (ILLEGAL_ACCESS),
        响应仍是带空 data 的 JSON。旧实现只看 data 字段, 会把 110
        误报成“接口未返回章节”, 且首个主机返回空 data 时不试第二个主机。
        空响应同样按风控/网关拒绝记录, 并保留每个主机的诊断信息。
        """
        remaining = list(item_ids)
        out = {}
        diagnostics = []

        for url in BATCH_URLS:
            if not remaining:
                break
            host = url.split("/")[2]
            # fqdt 的 URL 模板: version_code=66.9、book_id=0 均为原文如此
            query = (
                "aid=1967&app_name=novelapp&channel=0&device_platform=android"
                f"&device_id={self.device['device_id']}&device_type=Honor10"
                "&os_version=0&version_code=66.9&book_id=0"
                f"&item_ids={','.join(remaining)}&novel_text_type=1&req_type=1"
            )
            headers = {"User-Agent": "com.dragon.read"}
            headers.update(fq_sign.generate_headers(query))
            try:
                r = self.session.get(url + "?" + query, headers=headers,
                                     timeout=REQUEST_TIMEOUT)
            except Exception as e:  # noqa: BLE001
                diagnostics.append(f"{host}: 请求异常 {e}")
                continue

            body_len = len(r.content or b"")
            verify = r.headers.get("bdturing-verify")
            verify_note = f", bdturing-verify={verify}" if verify else ""
            if body_len == 0:
                diagnostics.append(
                    f"{host}: HTTP {r.status_code} 空响应{verify_note}")
                continue
            try:
                api_resp = r.json()
            except ValueError:
                diagnostics.append(
                    f"{host}: HTTP {r.status_code} 非 JSON "
                    f"({body_len} bytes){verify_note}")
                continue
            if not isinstance(api_resp, dict) or "data" not in api_resp:
                diagnostics.append(
                    f"{host}: HTTP {r.status_code} 响应结构异常 "
                    f"({body_len} bytes){verify_note}")
                continue

            code = api_resp.get("code")
            if code not in (0, "0", None):
                label = " ILLEGAL_ACCESS/风控拒绝" if str(code) == "110" else ""
                diagnostics.append(
                    f"{host}: HTTP {r.status_code} code={code}{label} "
                    f"message={api_resp.get('message')!r}{verify_note}")
                continue

            data = api_resp.get("data") or {}
            if isinstance(data, list):
                data = {
                    str(item.get("item_id") or item.get("itemId") or item.get("id")): item
                    for item in data if isinstance(item, dict)
                }
            if not isinstance(data, dict):
                diagnostics.append(f"{host}: data 类型异常 {type(data).__name__}")
                continue

            got = []
            for chap_id in list(remaining):
                item = data.get(chap_id)
                if not item or not item.get("content"):
                    continue
                try:
                    dec = _decrypt_chapter(item["content"], self.content_key)
                except Exception as e:  # noqa: BLE001
                    raise RuntimeError(f"章节 {chap_id} 解密失败: {e}")
                out[chap_id] = {
                    "title": item.get("title", ""),
                    "content": _process_content(dec),
                }
                got.append(chap_id)
            remaining = [chap_id for chap_id in remaining if chap_id not in out]
            if remaining:
                diagnostics.append(
                    f"{host}: code={code} 仅返回 {len(got)}/{len(got) + len(remaining)} 章")

        if out:
            return out
        detail = "; ".join(diagnostics) or "无可用批量接口地址"
        raise RuntimeError(f"批量取章失败: {detail}")


_CONTENT_PATTERNS = [
    r'<p class="pictureDesc" group-id="\d+" idx="\d+">',
    r'</body>|</html>|</div>',
    r'<p class="picture" group-id="\d+">',
    r'<div data-fanqie-type="image" source="user">',
    r'<head>.*?</h1>',
    r'<!DOCTYPE.*?<html>',
    r'<\?xml.*?\?>',
    r'<p idx="\d+">',
    r'<header>|</header>',
    r'<article>|</article>',
    r'<footer>|</footer>',
    r'<tt_keyword.*?keyword_ad>',
    r'<p>',
]


def _process_content(text):
    for pat in _CONTENT_PATTERNS:
        text = re.sub(pat, "", text, flags=re.DOTALL)
    text = re.sub(r"&amp;x", "&x", text)
    text = re.sub(r"</p>", "\n", text, flags=re.DOTALL)
    text = text.strip()
    # 个别章节明文尾部带几个无效字节 (解码成 � 的乱码尾巴, 如 ".�Dq�M�a"),
    # 正文完整但会触发完整性校验; 仅剔除末尾含 � 的行, 正文中间的 � 仍由校验拦截
    lines = text.split("\n")
    while lines and "�" in lines[-1]:
        lines.pop()
    return "\n".join(lines).strip()


def _decrypt_chapter(encrypted, secret_key_hex):
    key_bytes = bytes.fromhex(secret_key_hex)
    raw = base64.b64decode(encrypted)
    iv, ct = raw[:16], raw[16:]
    cipher = AES.new(key_bytes, AES.MODE_CBC, iv)
    plain = unpad(cipher.decrypt(ct), AES.block_size)
    return plain.decode("utf-8", errors="replace")



def fetch_chapters(item_ids, state_file=None):
    """Fetch chapter title/content pairs by item ID."""
    return FanqieChapterClient(state_file=state_file).fetch_chapters(item_ids)
