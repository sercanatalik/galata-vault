"""ML-KEM-768 and X-Wing, for age's `mlkem768x25519` recipient.

Key generation and decapsulation are OpenSSL's, through `cryptography`.
Encapsulation is written out here from FIPS 203 (Algorithms 14 and 17),
because a reproducible vector needs the encapsulation randomness as an
argument and no library takes it. `self_check` proves the written-out half
against the library half: what this file encapsulates, OpenSSL decapsulates
to the same shared secret.

X-Wing is draft-connolly-cfrg-xwing-kem: ML-KEM-768 and X25519, combined
with SHA3-256."""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives.asymmetric import mlkem as _lib

from . import prims

Q = 3329
N = 256
K = 3
ETA = 2
DU, DV = 10, 4
EK_LEN = 384 * K + 32
CT_LEN = 32 * (DU * K + DV)

XWING_LABEL = b"\\.//^\\"
XWING_PUB_LEN = EK_LEN + 32
XWING_ENC_LEN = CT_LEN + 32


def _bitrev7(i: int) -> int:
    return int(f"{i:07b}"[::-1], 2)


ZETAS = [pow(17, _bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128)]


def _ntt(f: list[int]) -> list[int]:
    f = list(f)
    i, length = 1, 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def _ntt_inv(f: list[int]) -> list[int]:
    f = list(f)
    i, length = 127, 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]


def _mul(f: list[int], g: list[int]) -> list[int]:
    h = [0] * N
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _add(f: list[int], g: list[int]) -> list[int]:
    return [(a + b) % Q for a, b in zip(f, g)]


def _bits(data: bytes) -> list[int]:
    return [(byte >> i) & 1 for byte in data for i in range(8)]


def _decode(data: bytes, d: int) -> list[int]:
    bits = _bits(data)
    return [sum(bits[i * d + j] << j for j in range(d)) for i in range(N)]


def _encode(f: list[int], d: int) -> bytes:
    acc, n = 0, 0
    for x in f:
        acc |= x << n
        n += d
    return acc.to_bytes(N * d // 8, "little")


def _compress(x: int, d: int) -> int:
    return ((x << d) + Q // 2) // Q % (1 << d)


def _sample_ntt(seed: bytes) -> list[int]:
    stream = hashlib.shake_128(seed).digest(840)
    out: list[int] = []
    pos = 0
    while len(out) < N:
        if pos + 3 > len(stream):
            stream = hashlib.shake_128(seed).digest(len(stream) * 2)
        b0, b1, b2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        d1 = b0 + 256 * (b1 % 16)
        d2 = b1 // 16 + 16 * b2
        if d1 < Q:
            out.append(d1)
        if d2 < Q and len(out) < N:
            out.append(d2)
    return out


def _cbd(data: bytes) -> list[int]:
    bits = _bits(data)
    out = []
    for i in range(N):
        x = sum(bits[2 * i * ETA + j] for j in range(ETA))
        y = sum(bits[2 * i * ETA + ETA + j] for j in range(ETA))
        out.append((x - y) % Q)
    return out


def _prf(seed: bytes, counter: int) -> bytes:
    return hashlib.shake_256(seed + bytes([counter])).digest(64 * ETA)


def encapsulate(ek: bytes, m: bytes) -> tuple[bytes, bytes]:
    """ML-KEM.Encaps_internal(ek, m): the shared secret and the ciphertext."""
    assert len(ek) == EK_LEN and len(m) == 32
    g = hashlib.sha3_512(m + hashlib.sha3_256(ek).digest()).digest()
    shared, r = g[:32], g[32:]
    t_hat = [_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(K)]
    assert all(x < Q for poly in t_hat for x in poly), "an encapsulation key out of range"
    rho = ek[384 * K:]
    a_hat = [[_sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]
    y_hat = [_ntt(_cbd(_prf(r, i))) for i in range(K)]
    e1 = [_cbd(_prf(r, K + i)) for i in range(K)]
    e2 = _cbd(_prf(r, 2 * K))
    u = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = _add(acc, _mul(a_hat[j][i], y_hat[j]))
        u.append(_add(_ntt_inv(acc), e1[i]))
    acc = [0] * N
    for j in range(K):
        acc = _add(acc, _mul(t_hat[j], y_hat[j]))
    mu = [bit * 1665 for bit in _bits(m)]
    v = _add(_add(_ntt_inv(acc), e2), mu)
    c1 = b"".join(_encode([_compress(x, DU) for x in poly], DU) for poly in u)
    c2 = _encode([_compress(x, DV) for x in v], DV)
    return shared, c1 + c2


# ------------------------------------------------------------------ X-Wing


def _expand(seed: bytes):
    assert len(seed) == 32
    e = hashlib.shake_256(seed).digest(96)
    return _lib.MLKEM768PrivateKey.from_seed_bytes(e[:64]), e[64:]


def xwing_pub(seed: bytes) -> bytes:
    """The 1216-byte public key of a 32-byte X-Wing seed."""
    m, x = _expand(seed)
    return m.public_key().public_bytes_raw() + prims.x_pub(x)


def _combine(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()


def xwing_encapsulate(public: bytes, eseed: bytes) -> tuple[bytes, bytes]:
    """The shared secret and the 1120-byte encapsulation, from 64 bytes of
    randomness: 32 for ML-KEM, 32 as the ephemeral X25519 secret."""
    assert len(public) == XWING_PUB_LEN and len(eseed) == 64
    pk_m, pk_x = public[:EK_LEN], public[EK_LEN:]
    ss_m, ct_m = encapsulate(pk_m, eseed[:32])
    ct_x = prims.x_pub(eseed[32:])
    ss_x = prims.x_shared(eseed[32:], pk_x)
    return _combine(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x


def xwing_decapsulate(seed: bytes, enc: bytes) -> bytes | None:
    """The shared secret, or None when the X25519 part is non-contributory
    (a low-order point: the caller refuses the stanza). A wrong ML-KEM
    ciphertext is not an error: ML-KEM answers with a secret that opens
    nothing."""
    assert len(enc) == XWING_ENC_LEN
    m, x = _expand(seed)
    ct_m, ct_x = enc[:CT_LEN], enc[CT_LEN:]
    ss_x = prims.x_shared(x, ct_x)
    if ss_x == bytes(32):
        return None
    return _combine(m.decapsulate(ct_m), ss_x, ct_x, prims.x_pub(x))


def self_check() -> int:
    """The written-out encapsulation against OpenSSL's decapsulation, and
    X-Wing both ways. Returns the number of keys tried; raises on the first
    disagreement."""
    tried = 0
    for n in range(4):
        d = prims.seed(f"mlkem self-check key {n}") + prims.seed(f"mlkem self-check z {n}")
        key = _lib.MLKEM768PrivateKey.from_seed_bytes(d)
        ek = key.public_key().public_bytes_raw()
        for k in range(2):
            m = prims.seed(f"mlkem self-check m {n} {k}")
            shared, ct = encapsulate(ek, m)
            if key.decapsulate(ct) != shared:
                raise SystemExit("mlkem.py: OpenSSL does not decapsulate what this file encapsulated")
        seed = prims.seed(f"xwing self-check {n}")
        eseed = prims.seed(f"xwing self-check e {n}") + prims.seed(f"xwing self-check x {n}")
        shared, enc = xwing_encapsulate(xwing_pub(seed), eseed)
        if xwing_decapsulate(seed, enc) != shared:
            raise SystemExit("mlkem.py: X-Wing does not decapsulate its own encapsulation")
        tried += 1
    return tried
