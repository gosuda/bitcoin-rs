import itertools
import os
import subprocess
import unittest
from pathlib import Path

HELPER = Path(__file__).resolve().parents[1] / "proof-rustflags.sh"
CFG = "--cfg=no_zerocopy_allocator_api_1_100_0"


class ProofRustflagsTest(unittest.TestCase):
    def test_preserve_caller_flags(self) -> None:
        plain_flags = (None, "", "-C opt-level=1 --cfg=caller")
        encoded_flags = (None, "", "-C\x1fopt-level=1\x1f-Lnative=/a path/lib")
        for plain, encoded in itertools.product(plain_flags, encoded_flags):
            with self.subTest(plain=plain, encoded=encoded):
                environment = {"PATH": os.environ["PATH"]}
                if plain is not None:
                    environment["RUSTFLAGS"] = plain
                if encoded is not None:
                    environment["CARGO_ENCODED_RUSTFLAGS"] = encoded
                output = subprocess.check_output(
                    ["bash", "-euc", 'source "$1"; env', "bash", HELPER],
                    env=environment,
                    text=True,
                )
                flags = dict(line.split("=", 1) for line in output.splitlines())
                self.assertEqual(flags["RUSTFLAGS"], f"{plain} {CFG}" if plain else CFG)
                if encoded is None:
                    self.assertNotIn("CARGO_ENCODED_RUSTFLAGS", flags)
                else:
                    expected = f"{encoded}\x1f{CFG}" if encoded else CFG
                    self.assertEqual(flags["CARGO_ENCODED_RUSTFLAGS"], expected)


if __name__ == "__main__":
    unittest.main()
