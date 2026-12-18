#![forbid(unsafe_op_in_unsafe_fn)]

#[path = "../../crates/node/src/pool/authority.rs"]
mod authority;
#[path = "../../crates/wire/src/mining/pool/stratum/sv2/authority_keypair.rs"]
mod authority_keypair;

use authority_keypair::AuthorityKeypair;
use consensus_hex::hex_nibble;
