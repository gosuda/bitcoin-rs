# Fuzz corpus provenance

Seeds live in [gosuda/bitcoin-rs-fuzz-corpus](https://github.com/gosuda/bitcoin-rs-fuzz-corpus) under `corpus/<target>/` and in this repository under `fuzz/seeds/<target>/`; this document solely owns their provenance (`QAC-01` in [qa-corpus.md](../docs/contracts/qa-corpus.md)). Importers publish into `FUZZ_CORPUS_DIR` (default: `corpus/` of a sibling `bitcoin-rs-fuzz-corpus` clone). `scripts/run-fuzz-campaign.sh` copies a starter set into the campaign corpus when the companion corpus has no seed for that target. Sources: [rust-bitcoin/qa-assets](https://github.com/rust-bitcoin/qa-assets) ([CC0-1.0](https://github.com/rust-bitcoin/qa-assets/blob/master/LICENSE), public domain, recorded for provenance) and the upstream reference corpora (`## Reference corpora` below).

| Field | Value |
|---|---|
| Upstream commit | ffd27e4ee51266673859e3d1314369e780e26a4e |
| Import date | 2026-08-28T04:59:44Z |
| License | CC0-1.0 |
| Import tool | scripts/import-qa-assets.sh (clone pinned to the commit above, then cargo fuzz cmin per target) |
| Size policy | source files >= 65536 bytes are skipped and counted in the import log (repo-size bound matching the targets' input caps) |

Ownership: the target-to-corpus mapping below is owned here. `scripts/import-qa-assets.sh` does not restate it; on re-import it refreshes only the run-dependent fields above and carries the mapping forward verbatim. Update the mapping here, in the same commit as the corpus change (`QAC-01`).

## Mapping

| Target | Source | Upstream corpus | Transformation |
|---|---|---|---|
| p2p_message | qa-assets | fuzz_corpora/p2p_deserialize_raw_net_msg | 24-byte envelope stripped; header command mapped to the harness selector byte; payload kept as-is (harness rebuilds magic/length/checksum) |
| p2p_message | btcd | wire/testdata/*.blk, wire/testdata/megatx.bin.bz2, blockchain/testdata/277647.dat.bz2 | payload prefixed with the `block`/`tx` selector byte; over-bound payloads truncated to the seed bound (the harness accepts arbitrary prefixes) |
| bip324_transport | in-repo fuzz/seeds/bip324_transport/ | hand-built terminator-less and mutated-key handshake probes | probes are fed to fresh initiator and responder advance loops; unauthenticated bytes must never establish a session |
| pkgtxns_plan | in-repo fuzz/seeds/pkgtxns_plan/ | hand-built valid legacy and segwit packages plus empty, over-count, truncated, and trailing-byte mutations | payloads are raw pkgtxns wire payloads (varint count plus consensus transactions); the harness replays them directly |
| stratum_sv1 | in-repo fuzz/seeds/stratum_sv1/ | hand-built subscribe, authorize, and notify lines plus deep-nesting, truncated, non-JSON, and invalid-UTF8 mutations | lines are replayed through decode_line plus ClientRequest::parse exactly as the session framer calls them |
| stratum_sv2 | in-repo fuzz/seeds/stratum_sv2/ | hand-built zero, patterned, setup-like, and short frames | bytes are split into extension type, message type, channel bit, and bounded payload and fed to ProtocolSession::handle exactly as Connection::feed dispatches them |
| pool_ledger_tx | in-repo fuzz/seeds/pool_ledger_tx/ | hand-built legacy and segwit transactions plus truncated, bad-witness-flag, non-canonical-varint, and value-overflow mutations | raw transaction bytes replayed through parse_transaction with consensus deserialize as the agreement oracle |
| pool_payout_codec | in-repo fuzz/seeds/pool_payout_codec/ | hand-built BRPR requests (single, multi-output with change) and a BRPT receipt plus truncated and bad-magic mutations | payloads replayed through decode with encode as the round-trip oracle |
| compressed_tx_decompress | in-repo fuzz/seeds/compressed_tx_decompress/ | hand-built uncompressed and flat-plus-compressed-signature vectors, signed single-input vectors for each compressed signature kind, and truncated and field mutations | selector byte 0x00 replays hand-built uncompressed vectors and field mutations with a stub resolver fabricating P2WPKH prevouts from the input bytes; selector byte 0x01 adds a table of kind-plus-material descriptors, and its seeds are signed P2PKH, nested P2SH-P2WPKH, P2TR and P2WPKH vectors that reach each reconstruction branch through both the outpoint and the flat-index lookup paths |
| signet_solution | in-repo fuzz/seeds/signet_solution/ | empty, zero, huge-count, huge-length, valid-shape, truncated-item, and long-challenge solutions | bytes are split into challenge and solution halves and wrapped after SIGNET_HEADER in a coinbase witness-commitment script through check_signet_block_solution |
| storage_framing | in-repo fuzz/seeds/storage_framing/ | valid modern and legacy-uninitialized head frames plus bad-CRC, bad-magic, truncated, zero, and patterned mutations | frames replayed through DurableHead and LegacyDurableHead decode with CRC recomputed where gated; block file and kv arms build valid structures from the input bytes |
| block_validate | qa-assets | fuzz_corpora/bitcoin_deserialize_block | consensus-serialized blocks; rust-bitcoin deserializes, then bitcoin-rs `verify_block_rules`. `bitcoin_arbitrary_block` is Unstructured bytes, not imported. Current seeds were the minimized `bitcoin_deserialize_block` set, moved from the retired `block_decode` target. |
| block_validate | btcd | blockchain/testdata/blk_0_to_14131.dat, blk_0_to_4.dat.bz2, blk_3A.dat.bz2, blk_4A.dat.bz2, blk_5A.dat.bz2, 277647.dat.bz2 | blk.dat records split on mainnet magic into raw blocks; the 277647 block is over the bound and counted skipped |
| block_validate | bitcoin-core | src/test/data/blockfilters.json | `row[2]` block hex decoded to consensus bytes |
| tx_validate | qa-assets | fuzz_corpora/bitcoin_deserialize_transaction, fuzz_corpora/bitcoin_deserialize_witness | consensus-serialized txs/witnesses; rust-bitcoin deserializes, then bitcoin-rs consensus + mempool `is_standard_tx`. `bitcoin_arbitrary_*` Unstructured streams are not imported. Current seeds were the minimized `bitcoin_deserialize_transaction` set, moved from the retired `tx_decode` target. |
| tx_validate | bitcoin-core | src/test/data/tx_valid.json, tx_invalid.json, sighash.json, bip341_wallet_vectors.json | tx hex decoded to consensus bytes |
| tx_validate | btcd | txscript/data/tx_valid.json, tx_invalid.json, sighash.json, many_inputs_tx.hex, taproot-ref/*.json (`tx` field) | tx hex decoded to consensus bytes; the BADTX pseudo-flag only marks rows whose tx fails CheckTransaction |
| script_eval | qa-assets | fuzz_corpora/bitcoin_deserialize_script, fuzz_corpora/bitcoin_script_bytes_to_asm_fmt | raw script bytes wrapped into the script_eval framing (selector from the harness FLAGS entry NONE); files >= 32 bytes also emit a P2TR key-path variant (selector from its TAPROOT entry) |
| script_eval | bitcoin-core | src/test/data/script_tests.json, tx_valid.json, tx_invalid.json, bip341_wallet_vectors.json | row ASM assembled with the Core opcode table; flags encoded via the harness EXPLICIT_FLAGS framing from the row's own flag names. tx_valid names the flags Core turns OFF, so its seeds carry `FULL & ~listed`; rows that declare a prevout amount (witness rows, tx prevouts) append it as a trailing u64 of satoshis; `#SCRIPT#`/`#CONTROLBLOCK#`/`#TAPROOTOUTPUT#` markers resolve the BIP341 tweaked key and control block the upstream harness generates (internal key = key0); tx rows emit one frame per input (scriptSig + prevout scriptPubKey + witness) and, when every declared prevout resolves, one TX_CONTEXT frame per input carrying the spending tx and all prevouts so signatures verify under their original context; bip341_wallet_vectors.json rows use a separate transform: each row's expected scriptPubKey is wrapped verbatim as a TAPROOT key-path seed rather than assembled from row ASM |
| script_eval | btcd | txscript/data/script_tests.json, tx_valid.json, tx_invalid.json, taproot-ref/*.json | same framing; taproot-ref rows take the spent output's scriptPubKey and amount from `prevouts[index]` and the witness/scriptSig from `success`/`failure` |
| utxo_snapshot | btcd | blockchain/testdata/277647.utxostore.bz2 | foreign-format serialized UTXO store truncated to the seed bound; negative seed for the strict v4 snapshot decoder |
| utxo_snapshot | bitcoin-core v31.1 | testdata/storage/fixtures/core-v2/core200.dat (embedded reference, not a companion-corpus seed) | preserve the 51-byte Core header; apply at most 256 input triples as little-endian body offset modulo body length plus XOR byte; empty/no-op input retains the complete positive artifact |

Corpora were minimized with cargo fuzz cmin after import; only minimized seeds are tracked here. Re-run the matching import script after major decoder changes to refresh.

The embedded Core snapshot was produced by the unmodified pinned v31.1 binary from the deterministic regtest-200 chain. Its SHA-256 is `bb96a8a22e8114c36e0f570217795f5cc46baf366b0e74e7588de5b1e4392e7c`. [Fixture provenance and reproduction](../testdata/storage/fixtures/core-v2/README.md) record the binary digest and immutable upstream source at `9be056a8a72b624dae9623b2f7bded92c2a21c91` (Bitcoin Core, MIT). This harness arm is authored here and does not imply a corpus import, minimization run, or executed fuzz campaign.

See also [qa-corpus.md](../docs/contracts/qa-corpus.md) for the contracts index and precedence rule.

## Reference corpora

Generated by scripts/import-reference-corpora.sh; refreshed on each run. Authored content lives above this heading.

| Field | bitcoin/bitcoin | btcsuite/btcd |
|---|---|---|
| Upstream commit | 9dfde64cc3262329051fd05fffe40eecc786a99f | b48125d0a3565b1441522ee10422f7815db03216 |
| Import date | 2026-10-08T11:24:16Z | 2026-10-08T11:24:16Z |
| License | MIT | ISC |
| Import tool | scripts/import-reference-corpora.sh + scripts/import_reference_corpora.py | (same) |
| Size policy | rows and payloads larger than 65536 bytes are skipped or truncated and counted in the import log; witness stacks longer than the harness cap and framed elements over the u16 bound are skipped, never truncated |
