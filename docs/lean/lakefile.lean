import Lake
open Lake DSL

require aeneas from git
  "https://github.com/AeneasVerif/aeneas.git" @ "de16f3cf877976e966906dc890f63dcb418884fa" / "backends/lean"

package leanProofs

@[default_target]
lean_lib Proofs where
  globs := #[.one `Proofs, .submodules `Primitives, .submodules `Utxo,
    .submodules `Extracted, .submodules `Bridges,
    .submodules `Mempool, .submodules `ChainAdmission, .submodules `PeerLeases,
    .submodules `ProjectionMining, .submodules `P2p, .submodules `Storage,
    .submodules `IndexOpen, .submodules `ProjectionIndex,
    .submodules `ServingView,
    .submodules `NodeBudget, .submodules `MempoolSettlement]
