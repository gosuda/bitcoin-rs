#![no_main]

use bitcoin_rs_wire::mining::pool::ledger::{PayoutReceipt, PayoutRequest};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((selector, body)) = data.split_first() else {
        return;
    };
    if selector % 2 == 0 {
        let Ok(request) = PayoutRequest::decode(body) else {
            return;
        };
        let encoded = request.encode().expect("a decoded request must re-encode");
        assert_eq!(
            encoded, body,
            "the payout request encoding must be canonical"
        );
        assert_eq!(
            PayoutRequest::decode(&encoded).expect("a re-encoded request must decode"),
            request,
            "the payout request codec must round-trip"
        );
    } else {
        let Ok(receipt) = PayoutReceipt::decode(body) else {
            return;
        };
        let encoded = receipt.encode().expect("a decoded receipt must re-encode");
        assert_eq!(
            encoded, body,
            "the payout receipt encoding must be canonical"
        );
        assert_eq!(
            PayoutReceipt::decode(&encoded).expect("a re-encoded receipt must decode"),
            receipt,
            "the payout receipt codec must round-trip"
        );
    }
});
