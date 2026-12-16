import Lake
open Lake DSL

package leanProofs

@[default_target]
lean_lib Proofs where
  globs := #[.one `Proofs, .submodules `Primitives, .submodules `Utxo,
    .submodules `Mempool, .submodules `ChainAdmission, .submodules `PeerLeases,
    .submodules `ProjectionMining, .submodules `P2p, .submodules `Storage,
    .submodules `IndexOpen, .submodules `ProjectionIndex,
    .submodules `ServingView,
    .submodules `NodeBudget, .submodules `MempoolSettlement]

target extractedProofs pkg : Unit := Job.async do
  proc { cmd := "bash", args := #["../../scripts/check_extracted_lean.sh"], cwd := some pkg.dir }

@[default_target]
target configuredProofs : Unit := do
  if (← IO.getEnv "AENEAS_LEAN_PATH").isSome then
    extractedProofs.fetch
  else
    logInfo "AENEAS_LEAN_PATH is unset. Only the independent Lean models will be checked."
    return Job.pure ()
