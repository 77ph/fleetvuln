"""OpenPGP detached-signature verification (stdlib): keys and signatures are built here, nothing is committed."""
import base64
import hashlib
import random
import time
import unittest

from helpers import ROOT  # noqa: F401  (puts the repository on sys.path)

from fleetvuln.feeds import openpgp as pgp

RNG = random.Random(20261205)


def _prime(bits):
    small = [p for p in range(3, 2000, 2) if all(p % q for q in range(3, int(p ** 0.5) + 1, 2))]
    while True:
        c = RNG.getrandbits(bits) | (1 << (bits - 1)) | 1
        if any(c % p == 0 for p in small):
            continue
        d, r = c - 1, 0
        while d % 2 == 0:
            d, r = d // 2, r + 1
        for _ in range(24):
            x = pow(RNG.randrange(2, c - 1), d, c)
            if x in (1, c - 1):
                continue
            for _ in range(r - 1):
                x = pow(x, 2, c)
                if x == c - 1:
                    break
            else:
                break
        else:
            return c


def rsa_key(bits=2048, e=65537):
    while True:
        p, q = _prime(bits // 2), _prime(bits // 2)
        phi = (p - 1) * (q - 1)
        if p != q and phi % e:
            return p * q, e, pow(e, -1, phi)


def mpi(x):
    return x.bit_length().to_bytes(2, "big") + x.to_bytes((x.bit_length() + 7) // 8, "big")


def packet(tag, body):
    n = len(body)
    ln = bytes([n]) if n < 192 else bytes([((n - 192) >> 8) + 192, (n - 192) & 0xFF]) if n < 8384 else \
        b"\xff" + n.to_bytes(4, "big")
    return bytes([0xC0 | tag]) + ln + body


def armor(kind, data, crc=True):
    b64 = base64.b64encode(data).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    tail = ["=" + base64.b64encode(pgp._crc24(data).to_bytes(3, "big")).decode()] if crc else []
    return "\n".join([f"-----BEGIN PGP {kind}-----", "Comment: test", ""] + lines + tail + [f"-----END PGP {kind}-----"])


class Key:
    def __init__(self, bits=2048):
        self.n, self.e, self.d = rsa_key(bits)
        self.body = b"\x04" + (1700000000).to_bytes(4, "big") + b"\x01" + mpi(self.n) + mpi(self.e)
        self.fp = hashlib.sha1(b"\x99" + len(self.body).to_bytes(2, "big") + self.body).hexdigest().upper()
        self.armored = armor("PUBLIC KEY BLOCK", packet(6, self.body) + packet(13, b"Test Signer"))

    def sign(self, data, sig_type=0, hash_algo=8, created=None, issuer_fp=None):
        created = int(time.time()) - 60 if created is None else created

        def sub(t, v):
            return bytes([len(v) + 1, t]) + v
        hashed = sub(2, created.to_bytes(4, "big")) + sub(33, b"\x04" + bytes.fromhex(issuer_fp or self.fp))
        head = bytes([4, sig_type, 1, hash_algo]) + len(hashed).to_bytes(2, "big") + hashed
        unhashed = sub(16, bytes.fromhex((issuer_fp or self.fp)[-16:]))
        name, prefix = pgp.HASHES.get(hash_algo, ("sha1", b""))
        h = hashlib.new(name)
        h.update(data + head + b"\x04\xff" + len(head).to_bytes(4, "big"))
        dg = h.digest()
        k = (self.n.bit_length() + 7) // 8
        t = prefix + dg
        em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
        s = pow(int.from_bytes(em, "big"), self.d, self.n)
        body = head + len(unhashed).to_bytes(2, "big") + unhashed + dg[:2] + mpi(s)
        return armor("SIGNATURE", packet(2, body))


class OpenPGPTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.k1, cls.k2 = Key(), Key()

    def test_valid_signature(self):
        key = pgp.load_key(self.k1.armored, " ".join(self.k1.fp[i:i + 4] for i in range(0, 40, 4)))
        for algo in (8, 10):
            r = pgp.verify_detached(b'{"doc": 1}', self.k1.sign(b'{"doc": 1}', hash_algo=algo), key)
            self.assertEqual(r["hash"], {8: "sha256", 10: "sha512"}[algo])

    def test_tampering_and_wrong_keys_are_refused(self):
        key = pgp.load_key(self.k1.armored, self.k1.fp)
        sig = self.k1.sign(b"data")
        for bad in (b"Data", b"data ", b""):
            with self.assertRaises(pgp.SignatureError):
                pgp.verify_detached(bad, sig, key)
        with self.assertRaises(pgp.SignatureError):  # a key with another fingerprint is never loaded
            pgp.load_key(self.k2.armored, self.k1.fp)
        with self.assertRaises(pgp.SignatureError):  # signed by another key
            pgp.verify_detached(b"data", self.k2.sign(b"data"), key)
        with self.assertRaises(pgp.SignatureError):  # another key claiming to be ours
            pgp.verify_detached(b"data", self.k2.sign(b"data", issuer_fp=self.k1.fp), key)

    def test_unsupported_or_malformed_is_refused(self):
        key = pgp.load_key(self.k1.armored, self.k1.fp)
        cases = {
            "text signature": self.k1.sign(b"d", sig_type=1),
            "SHA-1": self.k1.sign(b"d", hash_algo=2),
            "from the future": self.k1.sign(b"d", created=int(time.time()) + 10 * 24 * 3600),
            "no armor": "garbage",
            "bad crc": self.k1.sign(b"d").replace("\n=", "\n=AAAA\n#", 1).replace("\n#", "\n="),
        }
        for what, sig in cases.items():
            with self.assertRaises(pgp.SignatureError, msg=what):
                pgp.verify_detached(b"d", sig, key)
        sig = self.k1.sign(b"d")
        lines = sig.splitlines()
        truncated = "\n".join(lines[:4] + [lines[4][:20]] + lines[-1:])
        with self.assertRaises(pgp.SignatureError):
            pgp.verify_detached(b"d", truncated, key)
        weak = Key(bits=1024)
        with self.assertRaises(pgp.SignatureError):
            pgp.load_key(weak.armored, weak.fp)


if __name__ == "__main__":
    unittest.main()
