pub(crate) fn accepts_script_size(coinbase: bool, length: u64) -> bool {
    if length > 1 && length < 101 {
        true
    } else {
        !coinbase
    }
}

pub(crate) fn mature(coinbase: bool, created: u32, spend: u32) -> bool {
    if !coinbase {
        true
    } else if spend < 100 {
        false
    } else {
        created <= spend - 100
    }
}

pub(crate) fn final_at(lock: u32, height: u32, cutoff: u32, all_final: bool) -> bool {
    if all_final || lock == 0 {
        true
    } else if lock >= 500_000_000 {
        lock < cutoff
    } else {
        lock < height
    }
}
