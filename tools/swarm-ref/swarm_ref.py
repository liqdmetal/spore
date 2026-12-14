#!/usr/bin/env python3
"""Independent reference for the Spore swarm v1 format (docs/SWARM.md).

Written from the spec, not from the Go code, so that agreement between the two
is evidence about the format rather than one implementation checked against
itself. It needs only the `cryptography` package (for ChaCha20-Poly1305); HKDF
and HChaCha20 are implemented here from RFC 5869 and the XChaCha draft.

  python3 swarm_ref.py vectors > swarm-vectors.json   # regenerate the vectors
  python3 swarm_ref.py check swarm-vectors.json       # recompute and compare
"""
import hashlib, hmac, json, struct, sys
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

VERSION = 1
PAD = 1024
MAGIC = b"SPSWARM1"
INFO_PIECE_KEY = b"spore/swarm/v1/piece-key"
INFO_MANIFEST_KEY = b"spore/swarm/v1/manifest-key"
AAD_PIECE = b"spore/swarm/v1/piece"
AAD_MANIFEST = b"spore/swarm/v1/manifest"
NONCE_PIECE = b"spore-swarm-pc-1"
NONCE_MANIFEST = b"spore-swarm-manifest-v1\x00"
assert len(NONCE_PIECE) == 16 and len(NONCE_MANIFEST) == 24


def hkdf_sha256(secret, info, n):
    prk = hmac.new(b"\x00" * 32, secret, hashlib.sha256).digest()
    out, t, c = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([c]), hashlib.sha256).digest()
        out += t
        c += 1
    return out[:n]


def _rotl(v, c):
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl(s[b] ^ s[c], 7)


def hchacha20(key, nonce16):
    s = list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key)) \
        + list(struct.unpack("<4I", nonce16))
    for _ in range(10):
        _qr(s, 0, 4, 8, 12); _qr(s, 1, 5, 9, 13); _qr(s, 2, 6, 10, 14); _qr(s, 3, 7, 11, 15)
        _qr(s, 0, 5, 10, 15); _qr(s, 1, 6, 11, 12); _qr(s, 2, 7, 8, 13); _qr(s, 3, 4, 9, 14)
    return struct.pack("<8I", *(s[0:4] + s[12:16]))


def xseal(key, nonce24, plaintext, aad):
    sub = hchacha20(key, nonce24[:16])
    return ChaCha20Poly1305(sub).encrypt(b"\x00" * 4 + nonce24[16:], plaintext, aad)


def piece_count(length, piece_size):
    return 1 if length == 0 else (length - 1) // piece_size + 1


def padded(n):
    return PAD if n == 0 else (n + PAD - 1) // PAD * PAD


def share(key, data, piece_size, name=""):
    piece_key = hkdf_sha256(key, INFO_PIECE_KEY, 32)
    manifest_key = hkdf_sha256(key, INFO_MANIFEST_KEY, 32)
    count = piece_count(len(data), piece_size)
    pieces = []
    for i in range(count):
        chunk = data[i * piece_size:(i + 1) * piece_size]
        final = i == count - 1
        body = chunk + (b"\x00" * (padded(len(chunk)) - len(chunk)) if final else b"")
        aad = AAD_PIECE + struct.pack(">QBI", i, 1 if final else 0, len(chunk))
        pieces.append(xseal(piece_key, NONCE_PIECE + struct.pack(">Q", i), body, aad))
    cids = [hashlib.sha256(p).digest() for p in pieces]
    nm = name.encode()
    plain = (MAGIC + struct.pack(">HHIQH", VERSION, 0, piece_size, len(data), len(nm)) + nm
             + struct.pack(">I", count) + b"".join(cids))
    manifest_ct = xseal(manifest_key, NONCE_MANIFEST, plain, AAD_MANIFEST)
    swarm_id = hashlib.sha256(manifest_ct).digest()
    return dict(piece_key=piece_key, manifest_key=manifest_key, pieces=pieces, cids=cids,
                manifest_plain=plain, manifest_ct=manifest_ct, swarm_id=swarm_id)


def pattern(length):
    """The vectors' plaintext: byte i is i mod 251."""
    return bytes(i % 251 for i in range(length))


CASES = [
    ("empty file", 0, 1024, ""),
    ("one byte", 1, 1024, ""),
    ("one byte short of a piece", 1023, 1024, ""),
    ("exactly one piece", 1024, 1024, ""),
    ("one byte over a piece", 1025, 1024, ""),
    ("three pieces with a name", 3000, 1024, "notes.txt"),
    ("exact multiple of the piece size", 4096, 2048, "four-k.bin"),
    ("non-ASCII name", 5000, 4096, "résumé ✓.pdf"),
]


def vectors():
    out = []
    for n, (title, length, piece_size, name) in enumerate(CASES):
        key = hashlib.sha256(b"spore swarm vector key %d" % n).digest()
        data = pattern(length)
        r = share(key, data, piece_size, name)
        out.append({
            "title": title,
            "file_key_hex": key.hex(),
            "piece_size": piece_size,
            "name": name,
            "plaintext_length": length,
            "plaintext_sha256": hashlib.sha256(data).hexdigest(),
            "piece_key_hex": r["piece_key"].hex(),
            "manifest_key_hex": r["manifest_key"].hex(),
            "piece_cids_hex": [c.hex() for c in r["cids"]],
            "first_piece_ciphertext_sha256": hashlib.sha256(r["pieces"][0]).hexdigest(),
            "first_piece_ciphertext_length": len(r["pieces"][0]),
            "manifest_plaintext_hex": r["manifest_plain"].hex(),
            "manifest_ciphertext_hex": r["manifest_ct"].hex(),
            "swarm_id_hex": r["swarm_id"].hex(),
            "ticket": "spore-swarm-1:" + r["swarm_id"].hex() + key.hex(),
            "holder_topic": hkdf_sha256(key, b"spore/swarm/v1/holder-topic" + r["swarm_id"], 32).hex(),
        })
    return {"spec": "spore/swarm-vectors/v1",
            "plaintext": "byte i of the plaintext is i mod 251",
            "cases": out}


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "vectors":
        json.dump(vectors(), sys.stdout, indent=1)
        sys.stdout.write("\n")
    elif len(sys.argv) == 3 and sys.argv[1] == "check":
        want = json.load(open(sys.argv[2]))
        got = vectors()
        if want != got:
            sys.exit("MISMATCH: the file does not match what this reference computes")
        print("ok: %d cases reproduce" % len(got["cases"]))
    else:
        sys.exit(__doc__)
