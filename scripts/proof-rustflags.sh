#!/usr/bin/env bash

proof_cfg=--cfg=no_zerocopy_allocator_api_1_100_0
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }$proof_cfg"
if [[ -v CARGO_ENCODED_RUSTFLAGS ]]; then
  CARGO_ENCODED_RUSTFLAGS+="${CARGO_ENCODED_RUSTFLAGS:+$'\x1f'}$proof_cfg"
  export CARGO_ENCODED_RUSTFLAGS
fi
