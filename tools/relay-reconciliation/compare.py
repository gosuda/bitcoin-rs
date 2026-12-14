"""One synchronous announcement interval on a ring. No live or BIP330 traffic.

Inputs are immutable eligible batches, not mempools. The lower-index endpoint
of each link initiates with a distinct deterministic nonce. Additional links
join consenting peers only; extra-inv is the degree-matched control. The first
INV source wins each GETDATA; links do not forward new arrivals this interval.
Costs are modeled in both directions, with 24-byte framing, 250-byte synthetic
transactions, 25 ms per hop, and no handshake, queueing or processing delays.
"""

import argparse
import json
from collections import Counter
from collections.abc import Iterator
from enum import Enum
from hashlib import sha256
from itertools import filterfalse, product
from typing import TypedDict

from relay import EXPERIMENT, HEADER, MAX_PENDING, Peer, inventory_bytes, relay


class Policy(Enum):
    INV = "inv"
    REPLACE = "replace"
    EXTRA = "extra"
    EXTRA_INV = "extra-inv"


class Metrics(TypedDict):
    inv: int
    reconciled: int
    fallback: int
    announcement_bytes: int
    total_bytes: int
    delivered: int
    unreached: int
    p50_ms: int | None
    p95_ms: int | None


def workload(count: int, arrivals: int, *, missing: int) -> list[Peer]:
    if not 5 <= count <= 32 or not 0 <= missing <= arrivals <= MAX_PENDING + 1:
        raise ValueError("workload exceeds the experiment bounds")
    batch = [sha256(i.to_bytes(4, "little")).digest() for i in range(arrivals)]
    return [
        Peer(
            frozenset(
                tx
                for i, tx in enumerate(batch)
                if (i - peer * missing) % arrivals >= missing
            ),
            EXPERIMENT if peer % 4 else None,
        )
        for peer in range(count)
    ]


def _links(
    peers: list[Peer], policy: Policy, radius: int
) -> Iterator[tuple[int, int, Peer, Peer]]:
    count = len(peers)
    reach = 2 * radius if policy in (Policy.EXTRA, Policy.EXTRA_INV) else radius
    for node, distance in product(range(count), range(1, reach + 1)):
        i, j = sorted((node, (node + distance) % count))
        left, right = peers[i], peers[j]
        if distance > radius:
            if left.offer != EXPERIMENT or right.offer != EXPERIMENT:
                continue
            reconcile = policy == Policy.EXTRA
        else:
            reconcile = policy == Policy.REPLACE
        yield i, j, left if reconcile else Peer(left.pending), right


def measure(
    peers: list[Peer], policy: Policy, *, radius: int = 1, drop: bool = False
) -> Metrics:
    count = len(peers)
    if not 1 <= radius <= 2 or not 4 * radius < count <= 32:
        raise ValueError("ring must have distinct neighbors in both directions")
    if any(len(peer.pending) > MAX_PENDING + 1 for peer in peers):
        raise ValueError("input exceeds the overflow experiment bound")
    paths: Counter[str] = Counter()
    announcements = 0
    sources: dict[tuple[int, bytes], tuple[int, int]] = {}
    transmit = (lambda _: None) if drop else None
    for i, j, left, right in _links(peers, policy, radius):
        result = relay(
            left,
            right,
            salt=i * count + j,
            transmit=transmit,
        )
        paths[result.path] += 1
        announcements += result.announcement_bytes
        for src, dst, offers in (
            (i, j, result.from_left),
            (j, i, result.from_right),
        ):
            provider = (result.control_hops, src)
            for tx in filterfalse(peers[dst].pending.__contains__, offers):
                key = (dst, tx)
                sources[key] = min(sources.get(key, provider), provider)
    requests = Counter((dst, src) for (dst, _), (_, src) in sources.items())
    getdata = sum(inventory_bytes(n) for n in requests.values())
    latency = sorted((hops + 3) * 25 for hops, _ in sources.values())
    delivered = len(latency)
    universe = set().union(*(peer.pending for peer in peers))
    missing = sum(len(universe) - len(peer.pending) for peer in peers)
    return {
        "inv": paths["inv"],
        "reconciled": paths["reconciled"],
        "fallback": paths["fallback"],
        "announcement_bytes": announcements,
        "total_bytes": announcements + getdata + delivered * (HEADER + 250),
        "delivered": delivered,
        "unreached": missing - delivered,
        "p50_ms": latency[(delivered - 1) // 2] if delivered else None,
        "p95_ms": latency[(95 * delivered - 1) // 100] if delivered else None,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", choices=[p.value for p in Policy])
    args = parser.parse_args()
    policies = [Policy(args.policy)] if args.policy else list(Policy)
    cases = ((8, 1, False), (64, 1, False), (64, 8, False), (8, 1, True))
    for (count, radius), (arrivals, missing, drop) in product(((8, 1), (16, 2)), cases):
        peers = workload(count, arrivals, missing=missing)
        for policy in policies:
            print(
                json.dumps(
                    {
                        "policy": policy.value,
                        "nodes": count,
                        "base_degree": 2 * radius,
                        "arrivals": arrivals,
                        "missing_per_node": missing,
                        "drop_sketch": drop,
                        **measure(peers, policy, radius=radius, drop=drop),
                    }
                )
            )


if __name__ == "__main__":
    main()
