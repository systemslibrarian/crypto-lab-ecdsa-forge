"""Home-practice oracle for the ECDSA Forge Challenge.

This independent standard-library implementation mirrors the browser game's
secp256k1 equations and nonce policies. It is intentionally small and
educational; do not use it as a production signing library.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
SIGNATURE_LIMIT = 4
MAX_MESSAGE_BYTES = 256
Point = tuple[int, int] | None


def _inverse(value: int, modulus: int) -> int:
    return pow(value % modulus, -1, modulus)


def _add(left: Point, right: Point) -> Point:
    if left is None:
        return right
    if right is None:
        return left
    x1, y1 = left
    x2, y2 = right
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if left == right:
        slope = (3 * x1 * x1) * _inverse(2 * y1, P) % P
    else:
        slope = (y2 - y1) * _inverse(x2 - x1, P) % P
    x3 = (slope * slope - x1 - x2) % P
    return x3, (slope * (x1 - x3) - y1) % P


def scalar_multiply(scalar: int, point: Point = G) -> Point:
    scalar %= N
    result: Point = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        scalar >>= 1
    return result


def compressed_public_key(private_scalar: int) -> bytes:
    point = scalar_multiply(private_scalar)
    if point is None:
        raise ValueError("private scalar must be in [1, n-1]")
    x, y = point
    return bytes([2 | (y & 1)]) + x.to_bytes(32, "big")


def hash_message(message: bytes) -> int:
    return int.from_bytes(hashlib.sha256(message).digest(), "big")


def _sign_with_nonce(message: bytes, private_scalar: int, nonce: int) -> dict[str, str]:
    nonce %= N
    if nonce == 0:
        raise ValueError("nonce must be in [1, n-1]")
    point = scalar_multiply(nonce)
    if point is None:
        raise ValueError("invalid nonce: r == 0")
    z = hash_message(message)
    r = point[0] % N
    if r == 0:
        raise ValueError("invalid nonce: r == 0")
    s = (_inverse(nonce, N) * (z + r * private_scalar)) % N
    if s == 0:
        raise ValueError("invalid nonce: s == 0")
    return {"z": f"{z:064x}", "r": f"{r:064x}", "s": f"{s:064x}"}


def _deterministic_candidates(private_scalar: int, message: bytes):
    digest = hashlib.sha256(message).digest()
    x = private_scalar.to_bytes(32, "big")
    h1 = (int.from_bytes(digest, "big") % N).to_bytes(32, "big")
    key = bytes(32)
    value = bytes([1]) * 32
    key = hmac.new(key, value + bytes([0]) + x + h1, hashlib.sha256).digest()
    value = hmac.new(key, value, hashlib.sha256).digest()
    key = hmac.new(key, value + bytes([1]) + x + h1, hashlib.sha256).digest()
    value = hmac.new(key, value, hashlib.sha256).digest()
    generated = False
    while True:
        if generated:
            key = hmac.new(key, value + bytes([0]), hashlib.sha256).digest()
            value = hmac.new(key, value, hashlib.sha256).digest()
        value = hmac.new(key, value, hashlib.sha256).digest()
        candidate = int.from_bytes(value, "big")
        generated = True
        if 0 < candidate < N:
            yield candidate


def sign_deterministic(message: bytes, private_scalar: int) -> dict[str, str]:
    for nonce in _deterministic_candidates(private_scalar, message):
        try:
            return _sign_with_nonce(message, private_scalar, nonce)
        except ValueError as error:
            if "invalid nonce" not in str(error):
                raise
    raise AssertionError("unreachable")


@dataclass
class Oracle:
    """One private game. Construct a new Oracle for every trial."""

    policy: str
    private_scalar: int | None = None
    first_nonce: int | None = None

    def __post_init__(self) -> None:
        if self.policy not in {"reuse", "counter", "rfc6979"}:
            raise ValueError("unknown nonce policy")
        if self.private_scalar is None:
            self.private_scalar = secrets.randbelow(N - 1) + 1
        if not 0 < self.private_scalar < N:
            raise ValueError("private scalar must be in [1, n-1]")
        if self.policy != "rfc6979":
            if self.first_nonce is None:
                self.first_nonce = secrets.randbelow(N - 1) + 1
            if not 0 < self.first_nonce < N:
                raise ValueError("first nonce must be in [1, n-1]")
        self._challenge_used = False
        self._signatures = 0

    def challenge(self, argument):
        if argument is not None:
            raise TypeError("Call challenge(None).")
        if self._challenge_used:
            raise RuntimeError("This game publishes the challenge exactly once.")
        self._challenge_used = True
        return {
            "curve": "secp256k1",
            "n": f"{N:064x}",
            "publicKey": compressed_public_key(self.private_scalar).hex(),
        }

    def sign(self, message: bytes) -> dict[str, str]:
        if not isinstance(message, bytes):
            raise TypeError("sign expects bytes.")
        if not 1 <= len(message) <= MAX_MESSAGE_BYTES:
            raise ValueError(f"A message must have 1 to {MAX_MESSAGE_BYTES} bytes.")
        if self._signatures >= SIGNATURE_LIMIT:
            raise RuntimeError(f"This game signs at most {SIGNATURE_LIMIT} messages.")
        index = self._signatures
        self._signatures += 1
        if self.policy == "rfc6979":
            return sign_deterministic(message, self.private_scalar)
        assert self.first_nonce is not None
        nonce = self.first_nonce if self.policy == "reuse" else self.first_nonce + index
        return _sign_with_nonce(message, self.private_scalar, nonce)

    def check(self, answer: bytes) -> bool:
        if not isinstance(answer, bytes) or len(answer) != 32:
            raise TypeError("recover must return exactly 32 big-endian private-key bytes.")
        candidate = int.from_bytes(answer, "big")
        return 0 < candidate < N and compressed_public_key(candidate) == compressed_public_key(self.private_scalar)
