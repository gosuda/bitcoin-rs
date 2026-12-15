import unittest
from collections.abc import Callable

from relay import (
    CAPACITY,
    EXPERIMENT,
    MAX_PENDING,
    Peer,
    _inverse,
    _mul,
    inventory_bytes,
    relay,
    syndromes,
)


def ids(*numbers: int) -> frozenset[bytes]:
    return frozenset(n.to_bytes(32, "little") for n in numbers)


class RelayTests(unittest.TestCase):
    def test_field_element_times_its_inverse_is_one(self) -> None:
        for invalid in (0, -1, 1 << 32):
            with self.assertRaises(ValueError):
                _inverse(invalid)
        self.assertEqual(_inverse(2), 0x80000046)
        for x in [*(1 << bit for bit in range(32)), 0xA5A5A5A5, 0xFFFFFFFF]:
            inverse = _inverse(x)
            self.assertTrue(0 < inverse < 1 << 32)
            self.assertEqual(_mul(x, inverse), 1)

    def test_high_degree_products_match_minisketch_32_bit_sketches(self) -> None:
        self.assertEqual(
            syndromes([0xFFFFFFFF]),
            (0xFFFFFFFF, 0x333507A7, 0x733348CB, 0xA3922C6D),
        )
        self.assertEqual(
            syndromes([0x80000000, 0x55555555, 0xA5A5A5A5, 0xFFFFFFFF]),
            (0x8F0F0F0F, 0x4B819B9C, 0x3FB73FBA, 0xE2C2F450),
        )

    def test_odd_powers_cancel_in_characteristic_two(self) -> None:
        self.assertEqual(syndromes([1, 2, 3]), (0, 6, 18, 126))
        self.assertEqual(syndromes([1 << 16, 1 << 16, 1]), (1, 1, 1, 1))
        self.assertEqual(syndromes([1 << 16])[1], 0x8D0000)

    def test_out_of_field_or_unbounded_input_cannot_enter_the_sketch(self) -> None:
        for invalid in ([0], [1 << 32], [-1], range(1, MAX_PENDING + 2)):
            with self.assertRaises(ValueError):
                syndromes(invalid)

    def test_every_split_up_to_capacity_announces_exact_directional_difference(
        self,
    ) -> None:
        common = ids(100, 101)
        for size in range(CAPACITY + 1):
            for mask in range(1 << size):
                left_only = ids(*(i for i in range(size) if mask & (1 << i)))
                right_only = ids(*range(size)) - left_only
                left = Peer(common | left_only, EXPERIMENT)
                right = Peer(common | right_only, EXPERIMENT)
                result = relay(left, right, salt=1 + mask)
                self.assertEqual(result.path, "reconciled")
                self.assertEqual(
                    (result.from_left, result.from_right), (left_only, right_only)
                )
                self.assertEqual(
                    result.announcement_bytes,
                    (24 + 24)
                    + (24 + 58)
                    + (24 + 9)
                    + inventory_bytes(len(left_only))
                    + inventory_bytes(len(right_only)),
                )

    def test_legacy_or_mismatched_version_uses_only_ordinary_inventory(self) -> None:
        left = Peer(ids(3, 4), EXPERIMENT)
        for offer in (None, "BITCOIN-RS/RECON/2"):
            right = Peer(ids(4, 5, 6), offer)
            for a, b in ((left, right), (right, left)):
                result = relay(a, b, salt=1)
                self.assertEqual(result.path, "inv")
                self.assertEqual(
                    (result.from_left, result.from_right), (a.pending, b.pending)
                )
                self.assertEqual(result.announcement_bytes, 2 * 25 + 5 * 36)

    def test_pending_limit_inclusive_and_overflow_returns_all_inventory(self) -> None:
        full = Peer(ids(*range(MAX_PENDING)), EXPERIMENT)
        overflow = Peer(full.pending | ids(MAX_PENDING), EXPERIMENT)
        self.assertEqual(relay(full, full, salt=5).path, "reconciled")
        for a, b in ((full, overflow), (overflow, full)):
            result = relay(a, b, salt=5)
            self.assertEqual(result.path, "fallback")
            self.assertEqual(
                (result.from_left, result.from_right), (a.pending, b.pending)
            )
            self.assertEqual(
                result.announcement_bytes, 2 * 27 + (2 * MAX_PENDING + 1) * 36
            )

    def test_over_capacity_and_short_id_collisions_do_not_hide_differences(
        self,
    ) -> None:
        for first, second in (
            (ids(6), ids(6, *range(CAPACITY + 1))),
            (ids(1, 2, 3), ids(4, 5, 6)),
            (ids(29453), ids(63058)),
            (ids(29453, 63058), ids()),
        ):
            for a, b in ((first, second), (second, first)):
                result = relay(Peer(a, EXPERIMENT), Peer(b, EXPERIMENT), salt=1)
                self.assertEqual(result.path, "fallback")
                self.assertEqual((result.from_left, result.from_right), (a, b))
                self.assertGreater(
                    result.announcement_bytes,
                    inventory_bytes(len(a)) + inventory_bytes(len(b)),
                )

    def test_missing_stale_malformed_or_corrupt_sketch_retries_both_full_sets(
        self,
    ) -> None:
        left = Peer(ids(1, 2), EXPERIMENT)
        right = Peer(ids(2, 3), EXPERIMENT)
        faults: tuple[Callable[[bytes], bytes | None], ...] = (
            lambda _: None,
            lambda frame: frame[:-1],
            lambda frame: frame + bytes(1),
            lambda frame: bytes(8) + frame[8:],
            lambda frame: frame[:-1] + bytes([frame[-1] ^ 1]),
        )
        for transmit in faults:
            result = relay(left, right, salt=1, transmit=transmit)
            self.assertEqual(result.path, "fallback")
            self.assertEqual(
                (result.from_left, result.from_right), (left.pending, right.pending)
            )
            self.assertGreater(result.announcement_bytes, 2 * (25 + 2 * 36))
        fresh = relay(left, right, salt=2)
        self.assertEqual((fresh.from_left, fresh.from_right), (ids(1), ids(3)))

    def test_inventory_framing_respects_compact_size_and_message_limits(self) -> None:
        self.assertEqual(inventory_bytes(0), 0)
        self.assertEqual(inventory_bytes(252), 25 + 252 * 36)
        self.assertEqual(inventory_bytes(253), 27 + 253 * 36)
        self.assertEqual(inventory_bytes(50_001), 27 + 50_000 * 36 + 25 + 36)


if __name__ == "__main__":
    unittest.main()
