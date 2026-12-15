"""Offline round over caller-owned, deduplicated, relay-eligible wtxid batches.

The field and odd power sums follow bitcoin-core/minisketch at
d44dca4e3f64a8db6335e444fdbb6da2d15a028b (doc/math.md, src/fields/generic_4bytes.cpp).
This independent experiment returns a locator instead of factoring it: each
endpoint evaluates it only on its bounded batch. Equal SHA-256 commitments to
all remaining full IDs are required before either endpoint suppresses any INV.
Nothing here negotiates a real connection or implements BIP330.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from hashlib import sha256
from struct import Struct
from typing import Literal

EXPERIMENT = "BITCOIN-RS/RECON/1"
CAPACITY = 4
MAX_PENDING = 256
HEADER = 24
SKETCH = Struct(f"<8s{CAPACITY}I")
REPLY = Struct(f"<8sBB{CAPACITY}I32s")
DECISION = Struct("<8sB")


@dataclass(frozen=True)
class Peer:
    pending: frozenset[bytes]
    offer: str | None = None


@dataclass(frozen=True)
class Round:
    path: Literal["inv", "reconciled", "fallback"]
    from_left: frozenset[bytes]
    from_right: frozenset[bytes]
    announcement_bytes: int
    control_hops: int


def inventory_bytes(count: int) -> int:
    full, tail = divmod(count, 50_000)
    overhead = full * (HEADER + 3)
    if tail:
        overhead += HEADER + (1 if tail < 253 else 3)
    return overhead + 36 * count


def _mul(a: int, b: int) -> int:
    """Multiply four bits at a time, then reduce modulo x^32 + x^7 + x^3 + x^2 + 1.

    The product has degree at most 62. Folding x^32 into the low terms
    reduces the maximum degree to 37, then to 31.
    """
    x2, x4, x8 = a << 1, a << 2, a << 3
    x3, x12 = a ^ x2, x4 ^ x8
    multiples = (
        0,
        a,
        x2,
        x3,
        x4,
        x4 ^ a,
        x4 ^ x2,
        x4 ^ x3,
        x8,
        x8 ^ a,
        x8 ^ x2,
        x8 ^ x3,
        x12,
        x12 ^ a,
        x12 ^ x2,
        x12 ^ x3,
    )
    product = 0
    for shift in range(0, 32, 4):
        product ^= multiples[(b >> shift) & 15] << shift
    for _ in range(2):
        high = product >> 32
        product = (
            (product & 0xFFFFFFFF) ^ high ^ (high << 2) ^ (high << 3) ^ (high << 7)
        )
    return product


def syndromes(short_ids: Iterable[int]) -> tuple[int, ...]:
    sums = [0] * CAPACITY
    for count, element in enumerate(short_ids, 1):
        if count > MAX_PENDING or not 0 < element < 1 << 32:
            raise ValueError("expected a bounded batch of nonzero 32-bit short IDs")
        square = _mul(element, element)
        power = element
        sums[0] ^= power
        for i in range(1, CAPACITY):
            power = _mul(power, square)
            sums[i] ^= power
    return tuple(sums)


def _inverse(pivot: int) -> int:
    """Keep u = x * pivot and v = y * pivot modulo the field polynomial.

    Each step cancels the leading term of the higher-degree remainder.
    The sum of the degrees starts at 63 or less and decreases at each step.
    """
    if not 0 < pivot < 1 << 32:
        raise ValueError("expected a nonzero field element")
    u, v = pivot, 0x10000008D
    x, y = 1, 0
    while u != 1:
        shift = u.bit_length() - v.bit_length()
        if shift < 0:
            u, v = v, u
            x, y = y, x
            shift = -shift
        u ^= v << shift
        x ^= y << shift
    return x


def _berlekamp_massey(odd: tuple[int, ...]) -> tuple[int, ...] | None:
    powers = [0]
    for i in range(1, 2 * CAPACITY + 1):
        half = powers[i // 2]
        powers.append(odd[i // 2] if i % 2 else _mul(half, half))
    polynomial = [1] + [0] * (2 * CAPACITY)
    previous = polynomial.copy()
    degree, lag, pivot = 0, 1, 1
    for n in range(2 * CAPACITY):
        discrepancy = powers[n + 1]
        for i in range(1, degree + 1):
            discrepancy ^= _mul(polynomial[i], powers[n + 1 - i])
        if not discrepancy:
            lag += 1
            continue
        old = polynomial.copy() if 2 * degree <= n else previous
        scale = _mul(discrepancy, _inverse(pivot))
        for i in range(len(previous) - lag):
            polynomial[i + lag] ^= _mul(scale, previous[i])
        if 2 * degree <= n:
            degree = n + 1 - degree
            if degree > CAPACITY:
                return None
            previous, pivot, lag = old, discrepancy, 1
        else:
            lag += 1
    return tuple(polynomial[1 : degree + 1])


def _index(peer: Peer, salt: bytes) -> dict[int, bytes] | None:
    index: dict[int, bytes] = {}
    for wtxid in peer.pending:
        if len(wtxid) != 32:
            raise ValueError("expected a 32-byte wtxid")
        key = int.from_bytes(sha256(salt + wtxid).digest()[:4], "little")
        if not key or key in index:
            return None
        index[key] = wtxid
    return index


def _partition(
    index: dict[int, bytes], locator: tuple[int, ...]
) -> tuple[frozenset[bytes], bytes]:
    announce: set[bytes] = set()
    common: list[bytes] = []
    for key, wtxid in index.items():
        value = 1
        for coefficient in locator:
            value = _mul(value, key) ^ coefficient
        if value:
            common.append(wtxid)
        else:
            announce.add(wtxid)
    common.sort()
    return frozenset(announce), sha256(b"".join(common)).digest()


def relay(
    left: Peer,
    right: Peer,
    *,
    salt: int,
    transmit: Callable[[bytes], bytes | None] | None = None,
) -> Round:
    """The left peer initiates. A missing sketch expires after one simulated hop."""
    a, b = left.pending, right.pending
    ordinary = inventory_bytes(len(a)) + inventory_bytes(len(b))
    if left.offer != EXPERIMENT or right.offer != EXPERIMENT:
        return Round("inv", a, b, ordinary, 0)
    if max(len(a), len(b)) > MAX_PENDING:
        return Round("fallback", a, b, ordinary, 0)

    nonce = salt.to_bytes(8, "little")
    spent = HEADER + DECISION.size
    hops = 1
    sender = _index(left, nonce)
    if sender is None:
        return Round("fallback", a, b, ordinary + spent, hops)
    frame = SKETCH.pack(nonce, *syndromes(sender))
    spent += HEADER + len(frame)
    hops += 1
    message = frame if transmit is None else transmit(frame)
    if message is None or len(message) != SKETCH.size or message[:8] != nonce:
        return Round("fallback", a, b, ordinary + spent, hops)

    receiver = _index(right, nonce)
    if receiver is None:
        return Round("fallback", a, b, ordinary + spent, hops)
    received = SKETCH.unpack(message)[1:]
    merged = tuple(x ^ y for x, y in zip(received, syndromes(receiver), strict=True))
    locator = _berlekamp_massey(merged)
    if locator is None:
        return Round("fallback", a, b, ordinary + spent, hops)
    give_b, commitment = _partition(receiver, locator)
    degree = len(locator)
    spent += HEADER + REPLY.size
    hops += 1
    give_a, residual = _partition(sender, locator)
    if degree != len(give_a) + len(give_b) or commitment != residual:
        return Round("fallback", a, b, ordinary + spent, hops)
    spent += inventory_bytes(len(give_a)) + inventory_bytes(len(give_b))
    return Round("reconciled", give_a, give_b, spent, hops)
