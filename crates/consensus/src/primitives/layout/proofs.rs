use super::{
    block_tx_reservation, decode_reservation, image_body_reservation, transaction_tree_reservation,
};

#[kani::proof]
fn decode_reservation_covers_the_wire_image() {
    let wire_len: usize = kani::any();
    assert!(decode_reservation(wire_len) >= wire_len);
}

#[kani::proof]
fn decode_reservation_is_monotone() {
    let smaller: usize = kani::any();
    let larger: usize = kani::any();
    kani::assume(smaller <= larger);
    assert!(decode_reservation(smaller) <= decode_reservation(larger));
}

#[kani::proof]
fn image_body_reservation_covers_the_wire_image() {
    let wire_len: usize = kani::any();
    assert!(image_body_reservation(wire_len) >= wire_len);
}

#[kani::proof]
fn image_body_reservation_is_monotone() {
    let smaller: usize = kani::any();
    let larger: usize = kani::any();
    kani::assume(smaller <= larger);
    assert!(image_body_reservation(smaller) <= image_body_reservation(larger));
}

#[kani::proof]
fn block_tx_reservation_is_monotone() {
    let smaller: usize = kani::any();
    let larger: usize = kani::any();
    kani::assume(smaller <= larger);
    assert!(block_tx_reservation(smaller) <= block_tx_reservation(larger));
}

#[kani::proof]
fn transaction_tree_reservation_covers_the_wire_bytes() {
    let wire_len: usize = kani::any();
    assert!(transaction_tree_reservation(wire_len) >= wire_len);
}

#[kani::proof]
fn transaction_tree_reservation_is_monotone() {
    let smaller: usize = kani::any();
    let larger: usize = kani::any();
    kani::assume(smaller <= larger);
    assert!(transaction_tree_reservation(smaller) <= transaction_tree_reservation(larger));
}
