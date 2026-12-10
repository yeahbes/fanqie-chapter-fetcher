"""
Fanqie app request signing in pure Python.

Attribution: the signing algorithms and constants were implemented from the
public research and source of addallno/fqdt (now addallno/FanqieCLI),
whose core in turn credits Maicy0609/fanqie-lite-api and the fqapp lineage.
See NOTICE.md in the repository root. This file is an independent Python
implementation; it does not vendor upstream source files.

Generated headers include x-ss-req-ticket, x-khronos, x-argus, x-ladon,
and, when requested, x-ss-stub and x-gorgon.
"""

import base64
import hashlib
import os
import random
import struct
import time

LICENSE_ID = 1611921764
AID = 1967

# ── SM3 ──

_SM3_IV = [
    0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
    0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E,
]
_M32 = 0xFFFFFFFF


def _rotl32(a, k):
    k %= 32
    if k == 0:
        return a & _M32
    return ((a << k) | (a >> (32 - k))) & _M32


def _sm3_ff(x, y, z, j):
    if j < 16:
        return x ^ y ^ z
    return (x & y) | (x & z) | (y & z)


def _sm3_gg(x, y, z, j):
    if j < 16:
        return x ^ y ^ z
    return (x & y) | ((~x & _M32) & z)


def _sm3_p0(x):
    return (x ^ _rotl32(x, 9) ^ _rotl32(x, 17)) & _M32


def _sm3_p1(x):
    return (x ^ _rotl32(x, 15) ^ _rotl32(x, 23)) & _M32


def _sm3_cf(v, block):
    w = [0] * 68
    for i in range(16):
        w[i] = struct.unpack_from(">I", block, i * 4)[0]
    for j in range(16, 68):
        w[j] = (_sm3_p1(w[j - 16] ^ w[j - 9] ^ _rotl32(w[j - 3], 15))
                ^ _rotl32(w[j - 13], 7) ^ w[j - 6]) & _M32
    w1 = [(w[j] ^ w[j + 4]) & _M32 for j in range(64)]
    a, b, c, d = v[0], v[1], v[2], v[3]
    e, f, g, h = v[4], v[5], v[6], v[7]
    for j in range(64):
        tj = 0x79CC4519 if j < 16 else 0x7A879D8A
        ss1 = _rotl32((_rotl32(a, 12) + e + _rotl32(tj, j)) & _M32, 7)
        ss2 = ss1 ^ _rotl32(a, 12)
        tt1 = (_sm3_ff(a, b, c, j) + d + ss2 + w1[j]) & _M32
        tt2 = (_sm3_gg(e, f, g, j) + h + ss1 + w[j]) & _M32
        d = c
        c = _rotl32(b, 9)
        b = a
        a = tt1
        h = g
        g = _rotl32(f, 19)
        f = e
        e = _sm3_p0(tt2)
    return [(a ^ v[0]) & _M32, (b ^ v[1]) & _M32, (c ^ v[2]) & _M32,
            (d ^ v[3]) & _M32, (e ^ v[4]) & _M32, (f ^ v[5]) & _M32,
            (g ^ v[6]) & _M32, (h ^ v[7]) & _M32]


def sm3_hash(msg: bytes) -> bytes:
    orig_len = len(msg)
    padded = bytearray(msg)
    padded.append(0x80)
    reserve = (orig_len % 64) + 1
    range_end = 56
    if range_end < reserve:
        range_end += 64
    padded.extend(b"\x00" * (range_end - reserve))
    padded.extend(struct.pack(">Q", orig_len * 8))
    v = list(_SM3_IV)
    for i in range(len(padded) // 64):
        v = _sm3_cf(v, bytes(padded[i * 64:(i + 1) * 64]))
    return b"".join(struct.pack(">I", x) for x in v)


# ── Simon 128/128 (72 轮) ──

_SIMON_Z = 0x3DC94C3A046D678B
_M64 = 0xFFFFFFFFFFFFFFFF


def _rotl64(v, n):
    return ((v << n) | (v >> (64 - n))) & _M64


def _rotr64(v, n):
    return ((v >> n) | (v << (64 - n))) & _M64


def _simon_key_expansion(key4):
    key = list(key4) + [0] * 68
    for i in range(4, 72):
        tmp = _rotr64(key[i - 1], 3)
        tmp ^= key[i - 3]
        tmp ^= _rotr64(tmp, 1)
        not_val = (~key[i - 4]) & _M64
        bit_val = (_SIMON_Z >> ((i - 4) % 62)) & 1
        key[i] = (not_val ^ tmp ^ bit_val ^ 3) & _M64
    return key


def simon_enc(pt, k4):
    key = _simon_key_expansion(list(k4))
    xi, xi1 = pt[0], pt[1]
    for round_key in key:
        tmp = xi1
        f = _rotl64(xi1, 1) & _rotl64(xi1, 8)
        xi1 = (xi ^ f ^ _rotl64(xi1, 2) ^ round_key) & _M64
        xi = tmp
    return [xi, xi1]


# ── 最小 protobuf 编码器 ──

def _write_varint(out, v):
    v &= 0xFFFFFFFF
    while v >= 128:
        out.append(((v & 127) | 128) & 0xFF)
        v >>= 7
    out.append(v & 127)


class ProtoBuf:
    def __init__(self):
        self.fields = []  # (idx, typ, v_uint, blob)

    def put_varint(self, idx, v):
        self.fields.append((idx, 0, v & 0xFFFFFFFFFFFFFFFF, None))

    def put_utf8(self, idx, s):
        self.fields.append((idx, 2, 0, s.encode("utf-8")))

    def put_bytes(self, idx, data):
        self.fields.append((idx, 2, 0, bytes(data)))

    def put_protobuf(self, idx, nested):
        self.fields.append((idx, 2, 0, nested.to_buf()))

    def to_buf(self):
        out = bytearray()
        for idx, typ, v_uint, blob in self.fields:
            _write_varint(out, ((idx << 3) | (typ & 7)) & 0xFFFFFFFFFFFFFFFF)
            if typ == 0:
                _write_varint(out, v_uint)
            elif typ == 2:
                _write_varint(out, len(blob))
                out.extend(blob)
        return bytes(out)


# ── X-Argus (551 式) ──

_ARGUS_SIGN_KEY = bytes.fromhex(
    "fc78e0a9657a0c748ce51559903ccf03510e51d3cff232d71343e88a321c5304")
_ARGUS_AES_KEY = bytes.fromhex("d31e3718288a1027baab59f146a09a9c")
_ARGUS_AES_IV = bytes.fromhex("ea180a0336ed352fcd24e4d50018ae54")
_ARGUS_551_PREFIX = bytes([0xF2, 0x81])
_ARGUS_551_MAGIC8 = bytes([0xF2, 0xF7, 0xFC, 0xFF, 0xF2, 0xF7, 0xFC, 0xFF])
_ARGUS_551_TAIL9 = bytes([0xEA, 0xFB, 0x2C, 0xFE, 0x85, 0x68, 0x51, 0x91, 0x54])


def _sm3_prefix6(msg):
    return sm3_hash(msg)[:6]


def _argus_body_hash(stub_hex):
    if not stub_hex:
        return _sm3_prefix6(bytes(16))
    try:
        raw = bytes.fromhex(stub_hex)
    except ValueError:
        raw = b""
    return _sm3_prefix6(raw)


def _argus_query_hash(query):
    if not query:
        return _sm3_prefix6(bytes(16))
    return _sm3_prefix6(query.encode("utf-8"))


def _pkcs7_align(data):
    pad_len = 16 - (len(data) % 16)
    return data + bytes([pad_len]) * pad_len


def _simon_encrypt_padded(protobuf):
    key = [struct.unpack_from("<Q", _ARGUS_SIGN_KEY, i * 8)[0] for i in range(4)]
    out = bytearray(len(protobuf))
    for i in range(len(protobuf) // 16):
        block = protobuf[i * 16:(i + 1) * 16]
        a = struct.unpack_from("<Q", block, 0)[0]
        b = struct.unpack_from("<Q", block, 8)[0]
        ct = simon_enc([a, b], key)
        struct.pack_into("<Q", out, i * 16, ct[0])
        struct.pack_into("<Q", out, i * 16 + 8, ct[1])
    return bytes(out)


def _aes_cbc_encrypt(data, key, iv):
    from Crypto.Cipher import AES
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(data)


def _argus_encrypt_551(bean):
    protobuf = _pkcs7_align(bean.to_buf())
    enc_pb = _simon_encrypt_padded(protobuf)
    un = _ARGUS_551_MAGIC8 + enc_pb + _ARGUS_551_TAIL9
    buf = bytearray(len(un))
    buf[:8] = _ARGUS_551_MAGIC8
    for i in range(8, len(un)):
        buf[i] = un[i] ^ _ARGUS_551_MAGIC8[i % 8]
    buf.reverse()
    buf.extend(b"ao")
    buf = _pkcs7_align(bytes(buf))
    out = _aes_cbc_encrypt(buf, _ARGUS_AES_KEY, _ARGUS_AES_IV)
    raw = _ARGUS_551_PREFIX + out
    return base64.b64encode(raw).decode()


def _query_param(query_string, name):
    for part in query_string.split("&"):
        if "=" in part:
            k, v = part.split("=", 1)
            if k == name:
                return v
    return None


def argus_get_sign(query_string, stub_hex, timestamp, aid, license_id,
                   device_id, install_id="", rand_field=None):
    aid = aid or AID
    license_id = license_id or LICENSE_ID
    if rand_field is None or rand_field == 0:
        rand_field = random.randint(-(2 ** 31), 2 ** 31 - 1)
    bean = ProtoBuf()
    bean.put_varint(1, 1077940818)
    bean.put_varint(2, 2)
    bean.put_varint(3, rand_field)
    bean.put_utf8(4, str(aid))
    bean.put_utf8(5, device_id)
    bean.put_utf8(6, str(license_id))
    bean.put_utf8(7, _query_param(query_string, "version_name") or "")
    bean.put_utf8(8, "v04.04.05-ov-android")
    bean.put_varint(9, 134744640)
    bean.put_bytes(10, bytes(8))
    bean.put_varint(11, 0)
    bean.put_varint(12, timestamp << 1)
    bean.put_bytes(13, _argus_body_hash(stub_hex))
    bean.put_bytes(14, _argus_query_hash(query_string))
    sub15 = ProtoBuf()
    sub15.put_varint(1, 1)
    sub15.put_varint(2, 1)
    sub15.put_varint(3, 1)
    sub15.put_varint(7, 0xC792ECCC)
    bean.put_protobuf(15, sub15)
    bean.put_utf8(16, install_id)
    bean.put_utf8(20, "none")
    bean.put_varint(21, 738)
    sub23 = ProtoBuf()
    sub23.put_utf8(1, "NX551J")
    sub23.put_varint(2, 8196)
    sub23.put_varint(4, 0x80E0D800)
    bean.put_protobuf(23, sub23)
    bean.put_varint(25, 2)
    return _argus_encrypt_551(bean)


# ── X-Ladon ──

def _ladon_expand_hash_table(md5_hex):
    ht = bytearray(288)
    b = md5_hex.encode()
    ht[:min(32, len(b))] = b[:32]

    def load(off):
        v = 0
        for j in range(8):
            v |= ht[off + j] << (j * 8)
        return v

    temp = [load(i * 8) for i in range(4)]
    buf_b0 = temp[0]
    buf_b8 = temp[1]
    temp = temp[2:]
    for i in range(34):
        x9 = buf_b0
        x8 = buf_b8
        x8 = _rotr64(x8, 8)
        x8 = (x8 + x9) & _M64
        x8 ^= i
        temp.append(x8)
        ror_x9 = _rotl64(x9, 3)
        x8 ^= ror_x9
        for j in range(8):
            ht[(i + 1) * 8 + j] = (x8 >> (j * 8)) & 255
        buf_b0 = x8
        buf_b8 = temp[0]
        temp = temp[1:]
    return bytes(ht)


def _ladon_encrypt_block(ht, block):
    data0 = 0
    data1 = 0
    for i in range(8):
        data0 |= block[i] << (i * 8)
        data1 |= block[8 + i] << (i * 8)
    for i in range(34):
        h = 0
        for j in range(8):
            h |= ht[i * 8 + j] << (j * 8)
        rotated = _rotr64(data1, 8)
        data1 = h ^ ((data0 + rotated) & _M64)
        rotated = _rotl64(data0, 3)
        data0 = data1 ^ rotated
    out = bytearray(16)
    for i in range(8):
        out[i] = (data0 >> (i * 8)) & 255
        out[8 + i] = (data1 >> (i * 8)) & 255
    return bytes(out)


def ladon_encrypt(khronos, lc_id, aid, random_bytes=None):
    if random_bytes is None:
        random_bytes = os.urandom(4)
    data = f"{khronos}-{lc_id}-{aid}".encode()
    keygen = bytes(random_bytes) + str(aid).encode()
    md5_hex = hashlib.md5(keygen).hexdigest()
    ht = _ladon_expand_hash_table(md5_hex)
    size = len(data)
    new_size = size + (16 - size % 16)
    pad_val = new_size - size
    padded = data + bytes([pad_val]) * (new_size - size)
    out = bytearray()
    for i in range(new_size // 16):
        out.extend(_ladon_encrypt_block(ht, padded[i * 16:(i + 1) * 16]))
    return base64.b64encode(bytes(random_bytes) + bytes(out)).decode()


# ── X-Gorgon (8404 式, 仅注册/key 流程使用) ──

def generate_x_gorgon(param):
    ts = int(time.time())
    time_bytes = struct.pack(">I", ts & 0xFFFFFFFF)
    md5_prefix = hashlib.md5(param.encode()).digest()[:4]
    data = bytearray(md5_prefix + bytes([0, 0, 0, 0, 0, 1, 7, 4]) + time_bytes)
    table = list(range(256))
    r1, r2 = os.urandom(2)
    key = [74, 0, 22, r2, 71, 108, 0, r1]
    j = 0
    for i in range(256):
        j = (j + table[i] + key[i & 7]) & 0xFFFFFFFF
        j &= 255
        table[i] = table[j]
    dlen = len(data)
    k = 0
    for i in range(1, dlen + 1):
        idx = ((((i - 1) ^ 1) + ((i - 1) & 1)) << 1) & 255
        table_val = table[idx]
        xor_val = k ^ table_val
        k = (((k | table_val) << 1) - xor_val) & 0xFFFFFFFF
        idx2 = k & 255
        table_val2 = table[idx2]
        table[idx] = table_val2
        table[idx2] = table_val2
        enc_idx = ((table_val2 | table_val2) + (table_val2 & table_val2)) & 255
        data[i - 1] = (data[i - 1] ^ table[enc_idx]) & 0xFF
    W2 = 0xFFFFFFAA
    W3 = 85
    W4 = 51
    len_inv = (~dlen) & 0xFFFFFFFF
    for i in range(1, dlen + 1):
        val = data[i - 1]
        val = ((val >> 4) & 15) | ((val & 15) << 4)
        data[i - 1] = val & 255
        if i == dlen:
            data[i - 1] = (val ^ data[0]) & 0xFF
        else:
            nxt = data[i]
            data[i - 1] = ((val | nxt) - (val & nxt)) & 0xFF
        val = data[i - 1]
        t1 = W2 & (val << 1)
        t2 = W3 & (val >> 1)
        val = t1 | t2
        t3 = val << 2
        t4 = W4 & (val >> 2)
        mix = (t3 & 0xFFFFFFCF) | t4
        high = (mix >> 4) & 15
        low = mix & 268435455
        mix = (low << 4) | high
        val = mix ^ len_inv
        data[i - 1] = val & 255
    out = bytes([132, 4, r1, r2, 0, 0]) + bytes(data)
    return out.hex()


# ── 汇总 ──

def generate_headers(query_string, body=None, enable_gorgon=False,
                     install_id="", ts=None):
    """生成签名头。body 为原始请求体字节 (POST 时), 用于 x-ss-stub。"""
    if ts is None:
        ts = int(time.time())
    aid = AID
    for part in query_string.split("&"):
        if part.startswith("aid="):
            try:
                aid = int(part[4:])
            except ValueError:
                pass
    stub_hex = ""
    if body:
        stub_hex = hashlib.md5(body).hexdigest()
    headers = {
        "x-ss-req-ticket": str(ts * 1000),
        "x-khronos": str(ts),
        "x-ladon": ladon_encrypt(ts, LICENSE_ID, aid),
        "x-argus": argus_get_sign(
            query_string=query_string, stub_hex=stub_hex, timestamp=ts,
            aid=aid, license_id=LICENSE_ID,
            device_id=_query_param(query_string, "device_id") or "",
            install_id=install_id),
    }
    if stub_hex:
        headers["x-ss-stub"] = stub_hex
    if enable_gorgon:
        headers["x-gorgon"] = generate_x_gorgon(query_string)
    return headers


if __name__ == "__main__":
    # 自检: SM3 标准向量 "abc" 应为
    # 66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0
    print("sm3(abc) =", sm3_hash(b"abc").hex())
    print("sm3 expect 66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0")
    h = generate_headers("aid=1967&device_id=1234567890&iid=1234567891")
    for k, v in h.items():
        print(f"  {k}: {v}")
    print("gorgon:", generate_x_gorgon("aid=1967&device_id=1234567890")[:40] + "...")
