"""age v1, written out from its specification (https://age-encryption.org/v1):
the header, the X25519 and `mlkem768x25519` recipient stanzas and the STREAM
payload. Binary files only (no ASCII armor); X25519 identities and hybrid
post-quantum ones.

The hybrid stanza (https://c2sp.org/age#mlkem768x25519-recipient-stanza)
wraps the file key with HPKE (RFC 9180) in base mode: the X-Wing KEM
(`mlkem.py`), HKDF-SHA256 and ChaCha20-Poly1305, with the info string
`age-encryption.org/mlkem768x25519` and no associated data.

`decrypt` classifies every failure the way C2SP CCTV's age vectors do, and is
checked against them (`cctv.py`) before any vector is generated. `encrypt`
and `encrypt_hybrid` take their randomness (the file key, the ephemeral
secret or encapsulation seed, the payload nonce) as arguments, so the vectors
they produce are reproducible."""

from __future__ import annotations

import base64
import hashlib
import hmac

from . import mlkem, prims

VERSION_LINE = b"age-encryption.org/v1"
X25519_LABEL = b"age-encryption.org/v1/X25519"
HYBRID_TYPE = b"mlkem768x25519"
HYBRID_INFO = b"age-encryption.org/mlkem768x25519"
# RFC 9180 suite: KEM X-Wing (0x647a), KDF HKDF-SHA256 (1), AEAD
# ChaCha20-Poly1305 (3).
HPKE_SUITE = b"HPKE" + (0x647A).to_bytes(2, "big") + (1).to_bytes(2, "big") + (3).to_bytes(2, "big")
X25519 = "x25519"
HYBRID = "hybrid"
CHUNK = 64 * 1024
TAG = 16
COLUMNS = 64
B64_ALPHABET = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")


class AgeError(Exception):
    outcome = "error"


class HeaderFailure(AgeError):
    outcome = "header failure"


class NoMatch(AgeError):
    outcome = "no match"


class HmacFailure(AgeError):
    outcome = "HMAC failure"


class PayloadFailure(AgeError):
    outcome = "payload failure"

    def __init__(self, message: str, released: bytes):
        super().__init__(message)
        self.released = released


# ------------------------------------------------------------------ base64


def b64decode_canonical(text: bytes) -> bytes:
    """Standard alphabet, no padding, and canonical: re-encoding gives back
    the same text (no stray low bits)."""
    if not all(c in B64_ALPHABET for c in text) or len(text) % 4 == 1:
        raise HeaderFailure("not canonical unpadded base64")
    data = base64.b64decode(text + b"=" * (-len(text) % 4), validate=True)
    if b64encode(data) != text:
        raise HeaderFailure("not canonical base64")
    return data


def b64encode(data: bytes) -> bytes:
    return base64.b64encode(data).rstrip(b"=")


# ------------------------------------------------------------------ header


class Stanza:
    def __init__(self, args: list[bytes], body: bytes):
        self.type = args[0]
        self.args = args[1:]
        self.body = body


def _line(data: bytes, pos: int) -> tuple[bytes, int]:
    end = data.find(b"\n", pos)
    if end < 0:
        raise HeaderFailure("the header is not terminated")
    line = data[pos:end]
    if b"\r" in line:
        raise HeaderFailure("a header line holds a carriage return")
    return line, end + 1


def parse_header(data: bytes) -> tuple[list[Stanza], bytes, bytes, int]:
    """The stanzas, the bytes the MAC covers, the MAC, and where the payload
    starts."""
    line, pos = _line(data, 0)
    if line != VERSION_LINE:
        raise HeaderFailure("unsupported version line")
    stanzas: list[Stanza] = []
    while True:
        start = pos
        line, pos = _line(data, pos)
        if line.startswith(b"---"):
            if not line.startswith(b"--- "):
                raise HeaderFailure("the MAC line has no space")
            mac_text = line[4:]
            if len(mac_text) != 43:
                raise HeaderFailure("the MAC is not 32 bytes")
            mac = b64decode_canonical(mac_text)
            return stanzas, data[:start + 3], mac, pos
        if not line.startswith(b"-> "):
            raise HeaderFailure("a stanza does not start with '-> '")
        args = line[3:].split(b" ")
        for arg in args:
            if not arg or any(c < 0x21 or c > 0x7E for c in arg):
                raise HeaderFailure("an empty or non-printable stanza argument")
        body_text = b""
        while True:
            body_line, pos = _line(data, pos)
            if len(body_line) > COLUMNS:
                raise HeaderFailure("a stanza body line is too long")
            body_text += body_line
            if len(body_line) < COLUMNS:
                break
        stanzas.append(Stanza(args, b64decode_canonical(body_text)))


def _unwrap_x25519(stanza: Stanza, identity: bytes, recipient: bytes) -> bytes | None:
    """The file key, or None when this stanza is not for this identity.
    A malformed X25519 stanza is a header failure."""
    if len(stanza.args) != 1:
        raise HeaderFailure("an X25519 stanza takes one argument")
    share = b64decode_canonical(stanza.args[0])
    if len(share) != 32:
        raise HeaderFailure("an X25519 share is 32 bytes")
    if len(stanza.body) != 32:
        raise HeaderFailure("a wrapped file key is 32 bytes")
    shared = prims.x_shared(identity, share)
    if shared == bytes(32):
        raise HeaderFailure("the X25519 shared secret is zero")
    wrap_key = prims.hkdf(shared, X25519_LABEL, salt=share + recipient)
    try:
        return prims.chacha_open(wrap_key, bytes(12), stanza.body)
    except Exception:
        return None


def _hpke_extract(salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or bytes(32), b"HPKE-v1" + HPKE_SUITE + label + ikm, hashlib.sha256).digest()


def _hpke_expand(prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    info = length.to_bytes(2, "big") + b"HPKE-v1" + HPKE_SUITE + label + info
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def _hpke_key(shared: bytes) -> tuple[bytes, bytes]:
    """RFC 9180 KeySchedule in base mode: the AEAD key and the nonce of the
    first (and only) message."""
    context = (b"\x00" + _hpke_extract(b"", b"psk_id_hash", b"")
               + _hpke_extract(b"", b"info_hash", HYBRID_INFO))
    secret = _hpke_extract(shared, b"secret", b"")
    return _hpke_expand(secret, b"key", context, 32), _hpke_expand(secret, b"base_nonce", context, 12)


def _unwrap_hybrid(stanza: Stanza, identity: bytes) -> bytes | None:
    """The file key, or None when this stanza is not for this identity.
    A malformed stanza, or one whose X25519 part is a low-order point, is a
    header failure: it would fail for every identity."""
    if len(stanza.args) != 1:
        raise HeaderFailure("an mlkem768x25519 stanza takes one argument")
    enc = b64decode_canonical(stanza.args[0])
    if len(enc) != mlkem.XWING_ENC_LEN:
        raise HeaderFailure("an mlkem768x25519 encapsulation is 1120 bytes")
    if len(stanza.body) != 32:
        raise HeaderFailure("a wrapped file key is 32 bytes")
    shared = mlkem.xwing_decapsulate(identity, enc)
    if shared is None:
        raise HeaderFailure("the X25519 part of the encapsulation is non-contributory")
    key, nonce = _hpke_key(shared)
    try:
        return prims.chacha_open(key, nonce, stanza.body)
    except Exception:
        return None


def _mac_key(file_key: bytes) -> bytes:
    return prims.hkdf(file_key, b"header", salt=b"")


def decrypt(data: bytes, identity: bytes, kind: str = X25519) -> bytes:
    """Open a file with one identity: a 32-byte X25519 secret, or, with
    `kind=HYBRID`, a 32-byte X-Wing seed. An identity looks only at stanzas
    of its own type."""
    stanzas, mac_input, mac, pos = parse_header(data)
    recipient = prims.x_pub(identity) if kind == X25519 else b""
    file_key = None
    for stanza in stanzas:
        if kind == X25519 and stanza.type == b"X25519":
            file_key = _unwrap_x25519(stanza, identity, recipient)
        elif kind == HYBRID and stanza.type == HYBRID_TYPE:
            file_key = _unwrap_hybrid(stanza, identity)
        else:
            continue  # another recipient type: not for us
        if file_key is not None:
            break
    if file_key is None:
        raise NoMatch("no stanza unwraps with this identity")
    if not hmac.compare_digest(prims.hmac_sha256(_mac_key(file_key), mac_input), mac):
        raise HmacFailure("the header MAC does not match")
    nonce = data[pos:pos + 16]
    if len(nonce) < 16:
        raise HeaderFailure("the payload nonce is missing")
    return _stream_open(prims.hkdf(file_key, b"payload", salt=nonce), data[pos + 16:])


def _stream_nonce(counter: int, last: bool) -> bytes:
    return counter.to_bytes(11, "big") + (b"\x01" if last else b"\x00")


def _stream_open(key: bytes, ct: bytes) -> bytes:
    """STREAM, reading one encrypted chunk (64 KiB + tag) at a time and
    releasing each chunk's plaintext as soon as it authenticates:

    - a chunk shorter than full length ends the payload: it must open as the
      final chunk, and it may be empty only if it is the first;
    - a full-length chunk opens as a non-final chunk, or else as the final
      one (a payload whose length is a multiple of 64 KiB);
    - after the final chunk nothing may follow, and the payload must end with
      a final chunk.

    On failure, `PayloadFailure.released` is every plaintext byte released
    before it."""
    released = b""
    size = CHUNK + TAG
    pos, counter = 0, 0
    while True:
        chunk = ct[pos:pos + size]
        if not chunk:
            raise PayloadFailure("the payload ends without a final chunk", released)
        if len(chunk) < size:
            if len(chunk) < TAG:
                raise PayloadFailure("a chunk is shorter than its tag", released)
            if len(chunk) == TAG and counter > 0:
                raise PayloadFailure("the final chunk is empty", released)
            try:
                released += prims.chacha_open(key, _stream_nonce(counter, True), chunk)
            except Exception:
                raise PayloadFailure("the final chunk does not open", released) from None
            return released
        try:
            released += prims.chacha_open(key, _stream_nonce(counter, False), chunk)
        except Exception:
            try:
                released += prims.chacha_open(key, _stream_nonce(counter, True), chunk)
            except Exception:
                raise PayloadFailure("a chunk does not open", released) from None
            if pos + size != len(ct):
                raise PayloadFailure("data follows the final chunk", released)
            return released
        pos += size
        counter += 1


# ------------------------------------------------------------------ encrypt


def encrypt(recipient: bytes, plaintext: bytes, *, file_key: bytes,
            ephemeral_secret: bytes, nonce: bytes) -> bytes:
    """One X25519 recipient; the randomness given."""
    assert len(file_key) == 16 and len(nonce) == 16
    share = prims.x_pub(ephemeral_secret)
    shared = prims.x_shared(ephemeral_secret, recipient)
    wrap_key = prims.hkdf(shared, X25519_LABEL, salt=share + recipient)
    wrapped = prims.chacha_seal(wrap_key, bytes(12), file_key)
    return _file([(b"X25519 " + b64encode(share), wrapped)], plaintext, file_key, nonce)


def encrypt_hybrid(recipient: bytes, plaintext: bytes, *, file_key: bytes,
                   eseed: bytes, nonce: bytes) -> bytes:
    """One `mlkem768x25519` recipient (a 1216-byte X-Wing public key); the
    randomness given: 64 bytes for the encapsulation."""
    assert len(file_key) == 16 and len(nonce) == 16
    shared, enc = mlkem.xwing_encapsulate(recipient, eseed)
    key, base_nonce = _hpke_key(shared)
    wrapped = prims.chacha_seal(key, base_nonce, file_key)
    return _file([(HYBRID_TYPE + b" " + b64encode(enc), wrapped)], plaintext, file_key, nonce)


def encrypt_both(hybrid_recipient: bytes, x_recipient: bytes, plaintext: bytes, *, file_key: bytes,
                 eseed: bytes, ephemeral_secret: bytes, nonce: bytes) -> bytes:
    """One file key wrapped twice: for an `mlkem768x25519` recipient and for
    an X25519 one. age's own tools refuse to write the mix; a file with it
    is what a reader in a hybrid generation must refuse."""
    shared, enc = mlkem.xwing_encapsulate(hybrid_recipient, eseed)
    key, base_nonce = _hpke_key(shared)
    share = prims.x_pub(ephemeral_secret)
    wrap_key = prims.hkdf(prims.x_shared(ephemeral_secret, x_recipient), X25519_LABEL,
                          salt=share + x_recipient)
    return _file([
        (HYBRID_TYPE + b" " + b64encode(enc), prims.chacha_seal(key, base_nonce, file_key)),
        (b"X25519 " + b64encode(share), prims.chacha_seal(wrap_key, bytes(12), file_key)),
    ], plaintext, file_key, nonce)


def _file(stanzas: list[tuple[bytes, bytes]], plaintext: bytes, file_key: bytes,
          nonce: bytes) -> bytes:
    """The header for these stanzas, its MAC, and the STREAM payload."""
    header = VERSION_LINE + b"\n"
    for stanza_line, wrapped in stanzas:
        body = b64encode(wrapped)
        lines = [body[i:i + COLUMNS] for i in range(0, len(body), COLUMNS)]
        if not lines or len(lines[-1]) == COLUMNS:
            lines.append(b"")
        header += b"-> " + stanza_line + b"\n" + b"".join(line + b"\n" for line in lines)
    header += b"---"
    mac = prims.hmac_sha256(_mac_key(file_key), header)
    out = header + b" " + b64encode(mac) + b"\n" + nonce
    key = prims.hkdf(file_key, b"payload", salt=nonce)
    chunks = [plaintext[i:i + CHUNK] for i in range(0, len(plaintext), CHUNK)] or [b""]
    for counter, chunk in enumerate(chunks):
        out += prims.chacha_seal(key, _stream_nonce(counter, counter == len(chunks) - 1), chunk)
    return out


def payload_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
