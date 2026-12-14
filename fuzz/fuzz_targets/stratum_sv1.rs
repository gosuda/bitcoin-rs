#![no_main]

use bitcoin_rs_wire::mining::pool::stratum::sv1::{
    ClientRequest, DEFAULT_MAX_FRAME_BYTES, Incoming, decode_line,
};
use libfuzzer_sys::fuzz_target;

const LINE_LIMIT: usize = DEFAULT_MAX_FRAME_BYTES;

fuzz_target!(|data: &[u8]| {
    let line = data.get(..data.len().min(LINE_LIMIT)).unwrap_or(&[]);
    let Ok(incoming) = decode_line(line) else {
        return;
    };
    if let Incoming::Request(request) = &incoming {
        let _ = ClientRequest::parse(request);
    }
});
