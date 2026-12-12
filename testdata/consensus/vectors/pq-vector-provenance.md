# Post-quantum signature vector provenance

These files are evidence for the post-quantum signature opcodes in P2MR leaves.
The opcodes run only under the regtest `bip360-p2mr-v0.13.0-pqsig` rule profile. Do not
regenerate these files from the implementation in this crate.

## Draft P2MR vectors

`p2mr-pq-draft-vectors.json` is a verbatim copy of a third-party draft file. The
draft is not Bitcoin Core and is not a BIP. Its author calls it an unaudited
prototype.

- Source repository: `github.com/DarkincStudio/bitcoin-pq-softfork`.
- Commit: `486de726b3e60d3f075b860e0c6fe84af09d02df` (2026-12-04).
- Source file: `test-vectors/p2mr_pq_vectors.json` (git blob
  `d4bf6f40fc9965460a6711d5f14f9fa1af4e7507`).
- SHA-256: `0aeca1dc61fe22956eaffc68dca70fec925cd2215d30568b6a4507219c6f65da`.
- License: MIT (section D of the repository `LICENSE`).
- Content: 41 vectors. The draft generated them with liboqs 0.16.0. Each
  vector spends input 0 of `tx` with the given flags and has an expected
  result.

The test compares all 41 results. Only `p2mr_depth0_anyone_can_spend`
must differ. The draft expects success under BIP360 version 0.12.0.
[Version 0.13.0](bip360-vector-provenance.md) executes the committed
`OP_RETURN` and rejects the spend with `ScriptErrCode::OpReturn`.

## NIST ACVP subsets

The two `acvp-*.json` files are subsets of the NIST ACVP signature
verification vectors. The extraction keeps the fields `tcId`, `testPassed`,
`pk`, `message`, `context`, `signature`, and `reason` without change. It
removes the fields that verification does not use (`sk`, `hashAlg`,
`deferred`, and `additionalRandomness`).

- Source repository: `github.com/usnistgov/ACVP-Server`.
- Commit: `c719d09ba78c58c8a2083f0967c23fafb2e088bc`.

| File | Source file | Source SHA-256 | Group | Test cases |
| :-- | :-- | :-- | :-- | :-- |
| `acvp-ml-dsa-44-sigver.json` | `gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json` | `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a` | `tgId` 1: ML-DSA-44, external interface, pure | 3, 4, 7, 11, 12, 13, 14 |
| `acvp-slh-dsa-sha2-128s-sigver.json` | `gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json` | `fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0` | `tgId` 19: SLH-DSA-SHA2-128s, external interface, pure | 254, 256, 257, 258, 260, 262, 263, 266 |

The subsets keep at least one case of each failure reason in the group.

The module `script::pq` in `crates/consensus/src/script/pq.rs` reads the ACVP
files and the draft file. The module `primitives::sighash` in
`crates/consensus/src/primitives/sighash.rs` and the module
`script_p2mr_spend_rules` in `crates/consensus/tests.rs` also read the draft
file.
