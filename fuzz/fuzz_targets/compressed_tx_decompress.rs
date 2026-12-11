#![no_main]

use bitcoin_rs_fuzz_harness::compressed_tx::check;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    check(data);
});
