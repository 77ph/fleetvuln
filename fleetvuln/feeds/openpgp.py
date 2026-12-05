"""Verify an OpenPGP detached signature with a pinned RSA key, in the standard library.

Scope is deliberately narrow (RFC 4880 / RFC 9580 subset), enough for publishers that sign their advisory data,
such as Red Hat's CSAF/VEX documents:

* the public key: a version 4 RSA primary key, identified by its full fingerprint (pinned by the caller);
* the signature: version 4, over a binary document (type 0x00), RSA with PKCS#1 v1.5, SHA-256/384/512.

Anything else is refused, not guessed.  The check compares the full PKCS#1 encoding, so a malformed signature
cannot pass on a partial match.
"""
from __future__ import annotations

import base64
import hashlib
import time
from typing import Optional


class SignatureError(ValueError):
    pass


HASHES = {  # OpenPGP hash algorithm id -> (hashlib name, DER DigestInfo prefix)
    8: ("sha256", bytes.fromhex("3031300d060960864801650304020105000420")),
    9: ("sha384", bytes.fromhex("3041300d060960864801650304020205000430")),
    10: ("sha512", bytes.fromhex("3051300d060960864801650304020305000440")),
}
RSA_ALGOS = (1, 3)  # RSA (encrypt or sign), RSA sign-only
MAX_ARMOR = 1 << 20
CLOCK_SKEW = 24 * 3600


def dearmor(text: str) -> bytes:
    """ASCII armor -> binary packets (the CRC line, if any, is checked)."""
    if len(text) > MAX_ARMOR:
        raise SignatureError("armored data too large")
    lines = [ln.strip() for ln in text.strip().splitlines()]
    try:
        start = next(i for i, ln in enumerate(lines) if ln.startswith("-----BEGIN PGP "))
        end = next(i for i, ln in enumerate(lines) if ln.startswith("-----END PGP ") and i > start)
    except StopIteration:
        raise SignatureError("no OpenPGP armor") from None
    body = lines[start + 1:end]
    if "" in body:  # armor headers end at the first blank line
        body = body[body.index("") + 1:]
    crc = None
    if body and body[-1].startswith("="):
        crc = body.pop()[1:]
    try:
        data = base64.b64decode("".join(body), validate=True)
    except ValueError:
        raise SignatureError("bad base64 in armor") from None
    if crc is not None:
        try:
            want = base64.b64decode(crc, validate=True)
        except ValueError:
            raise SignatureError("bad armor checksum") from None
        if _crc24(data).to_bytes(3, "big") != want:
            raise SignatureError("armor checksum mismatch")
    return data


def _crc24(data: bytes) -> int:
    crc = 0xB704CE
    for b in data:
        crc ^= b << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def packets(data: bytes):
    """Yield (tag, body) for each packet (old and new header formats; no partial lengths)."""
    i = 0
    while i < len(data):
        h = data[i]
        i += 1
        if not h & 0x80:
            raise SignatureError("not an OpenPGP packet")
        if h & 0x40:  # new format
            tag = h & 0x3F
            if i >= len(data):
                raise SignatureError("truncated packet header")
            o = data[i]
            if o < 192:
                n, i = o, i + 1
            elif o < 224:
                if i + 1 >= len(data):
                    raise SignatureError("truncated packet header")
                n, i = ((o - 192) << 8) + data[i + 1] + 192, i + 2
            elif o == 255:
                n, i = int.from_bytes(data[i + 1:i + 5], "big"), i + 5
            else:
                raise SignatureError("partial body lengths are not supported")
        else:  # old format
            tag, lt = (h >> 2) & 0x0F, h & 0x03
            if lt == 3:
                raise SignatureError("indeterminate packet length is not supported")
            size = (1, 2, 4)[lt]
            n, i = int.from_bytes(data[i:i + size], "big"), i + size
        if i + n > len(data):
            raise SignatureError("truncated packet")
        yield tag, data[i:i + n]
        i += n


def _mpi(buf: bytes, i: int) -> tuple[int, int]:
    if i + 2 > len(buf):
        raise SignatureError("truncated MPI")
    bits = int.from_bytes(buf[i:i + 2], "big")
    n = (bits + 7) // 8
    if i + 2 + n > len(buf):
        raise SignatureError("truncated MPI")
    return int.from_bytes(buf[i + 2:i + 2 + n], "big"), i + 2 + n


class PublicKey:
    def __init__(self, n: int, e: int, fingerprint: str):
        self.n, self.e, self.fingerprint = n, e, fingerprint

    @property
    def key_id(self) -> str:
        return self.fingerprint[-16:]


def load_key(armored: str, fingerprint: str) -> PublicKey:
    """The primary key of an armored public key block, only if its fingerprint is ``fingerprint``."""
    want = fingerprint.replace(" ", "").upper()
    for tag, body in packets(dearmor(armored)):
        if tag != 6:  # public-key packet (subkeys and user ids are not needed)
            continue
        if len(body) < 6 or body[0] != 4:
            raise SignatureError("only version 4 keys are supported")
        fp = hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body).hexdigest().upper()
        if fp != want:
            raise SignatureError(f"key fingerprint {fp} is not the pinned {want}")
        if body[5] not in RSA_ALGOS:
            raise SignatureError(f"key algorithm {body[5]} is not RSA")
        n, i = _mpi(body, 6)
        e, _ = _mpi(body, i)
        if n.bit_length() < 2048 or e < 3 or e % 2 == 0:
            raise SignatureError("RSA key too weak or malformed")
        return PublicKey(n, e, fp)
    raise SignatureError("no public key packet")


def _subpackets(buf: bytes):
    i = 0
    while i < len(buf):
        o = buf[i]
        if o < 192:
            n, i = o, i + 1
        elif o < 255:
            if i + 1 >= len(buf):
                raise SignatureError("truncated subpacket")
            n, i = ((o - 192) << 8) + buf[i + 1] + 192, i + 2
        else:
            n, i = int.from_bytes(buf[i + 1:i + 5], "big"), i + 5
        if n < 1 or i + n > len(buf):
            raise SignatureError("bad subpacket length")
        yield buf[i] & 0x7F, buf[i + 1:i + n]
        i += n


def verify_detached(data: bytes, armored_sig: str, key: PublicKey, now: Optional[float] = None) -> dict:
    """Raise SignatureError unless ``armored_sig`` is a valid signature by ``key`` over ``data``.

    Returns {"created": unix time, "hash": name} on success.
    """
    sigs = [body for tag, body in packets(dearmor(armored_sig)) if tag == 2]
    if len(sigs) != 1:
        raise SignatureError("expected exactly one signature packet")
    s = sigs[0]
    if len(s) < 10 or s[0] != 4:
        raise SignatureError("only version 4 signatures are supported")
    sig_type, pub_algo, hash_algo = s[1], s[2], s[3]
    if sig_type != 0x00:
        raise SignatureError(f"signature type {sig_type:#04x} is not a binary-document signature")
    if pub_algo not in RSA_ALGOS:
        raise SignatureError(f"signature algorithm {pub_algo} is not RSA")
    if hash_algo not in HASHES:
        raise SignatureError(f"hash algorithm {hash_algo} is not accepted")
    hlen = int.from_bytes(s[4:6], "big")
    if 6 + hlen + 2 > len(s):
        raise SignatureError("truncated signature")
    hashed = s[6:6 + hlen]
    ulen = int.from_bytes(s[6 + hlen:8 + hlen], "big")
    unhashed = s[8 + hlen:8 + hlen + ulen]
    rest = s[8 + hlen + ulen:]
    if len(rest) < 2:
        raise SignatureError("truncated signature")
    left16, (sig_int, end) = rest[:2], _mpi(rest, 2)
    if end != len(rest):
        raise SignatureError("trailing data in signature")
    created = None
    issuers = set()
    for typ, val in _subpackets(hashed):
        if typ == 2 and len(val) == 4:
            created = int.from_bytes(val, "big")
        elif typ == 16 and len(val) == 8:
            issuers.add(val.hex().upper())
        elif typ == 33 and len(val) >= 21:
            issuers.add(val[1:].hex().upper()[-16:])
    for typ, val in _subpackets(unhashed):  # the unhashed issuer is a hint only; it must still name our key
        if typ == 16 and len(val) == 8:
            issuers.add(val.hex().upper())
    if created is None:
        raise SignatureError("signature has no creation time")
    if created > (now if now is not None else time.time()) + CLOCK_SKEW:
        raise SignatureError("signature created in the future")
    if issuers and issuers != {key.key_id}:
        raise SignatureError(f"signed by {', '.join(sorted(issuers))}, not the pinned key {key.key_id}")
    name, prefix = HASHES[hash_algo]
    h = hashlib.new(name)
    h.update(data)
    h.update(s[:6 + hlen])
    h.update(b"\x04\xff" + (6 + hlen).to_bytes(4, "big"))
    digest = h.digest()
    if digest[:2] != left16:
        raise SignatureError("signature does not match the data")
    k = (key.n.bit_length() + 7) // 8
    if sig_int >= key.n:
        raise SignatureError("malformed signature value")
    em = pow(sig_int, key.e, key.n).to_bytes(k, "big")
    t = prefix + digest
    expected = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    if em != expected:
        raise SignatureError("signature does not match the data")
    return {"created": created, "hash": name}
