// Copyright (c) 2026 Sylvan Ravinet. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Known-answer tests pinning the X25519 output boringtun's handshake uses.
//!
//! The expected values were produced by this crate on `x25519-dalek` 2.0.1
//! (master at 32cdf7d) before the move to `x25519-dalek` 3, and they equal
//! the RFC 7748 §6.1 vectors. The §5.2 vectors below add a u-coordinate with
//! its most significant bit set, which RFC 7748 §5 requires an implementation
//! to mask: a peer's public key may carry that bit, so a change in how it is
//! handled would also break interoperability. A dependency change that altered
//! key derivation or the Diffie-Hellman output would break WireGuard
//! interoperability; these tests fail first.

use boringtun::x25519::{PublicKey, StaticSecret};
use std::convert::TryInto;

fn hex32(s: &str) -> [u8; 32] {
    let v = hex::decode(s).expect("valid hex");
    v.try_into().expect("32 bytes")
}

const ALICE_PRIVATE: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const ALICE_PUBLIC: &str = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
const BOB_PRIVATE: &str = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb";
const BOB_PUBLIC: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
const SHARED: &str = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

#[test]
fn public_keys_derive_to_the_pinned_values() {
    let alice = StaticSecret::from(hex32(ALICE_PRIVATE));
    let bob = StaticSecret::from(hex32(BOB_PRIVATE));
    assert_eq!(PublicKey::from(&alice).to_bytes(), hex32(ALICE_PUBLIC));
    assert_eq!(PublicKey::from(&bob).to_bytes(), hex32(BOB_PUBLIC));
}

#[test]
fn diffie_hellman_matches_the_pinned_shared_secret_in_both_directions() {
    let alice = StaticSecret::from(hex32(ALICE_PRIVATE));
    let bob = StaticSecret::from(hex32(BOB_PRIVATE));
    let ab = alice.diffie_hellman(&PublicKey::from(hex32(BOB_PUBLIC)));
    let ba = bob.diffie_hellman(&PublicKey::from(hex32(ALICE_PUBLIC)));
    assert_eq!(ab.to_bytes(), hex32(SHARED));
    assert_eq!(ba.to_bytes(), hex32(SHARED));
}

#[test]
fn private_key_bytes_round_trip_unclamped() {
    // boringtun stores and reports the private key bytes as given; clamping
    // happens inside the scalar multiplication, never on the stored value.
    let raw = [0xffu8; 32];
    assert_eq!(StaticSecret::from(raw).to_bytes(), raw);
}

// RFC 7748 §5.2: single scalar multiplications. Vector 2's u has bit 255 set
// (last byte 0x93), so it fails if that bit stops being masked.
const RFC_5_2: [(&str, &str, &str); 2] = [
    (
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
    ),
    (
        "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
        "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
        "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957",
    ),
];

#[test]
fn rfc7748_single_scalar_multiplication_vectors() {
    for (scalar, u, expected) in RFC_5_2 {
        let secret = StaticSecret::from(hex32(scalar));
        let shared = secret.diffie_hellman(&PublicKey::from(hex32(u)));
        assert_eq!(shared.to_bytes(), hex32(expected), "u = {u}");
    }
}

#[test]
fn the_top_bit_of_a_peer_public_key_is_ignored() {
    let alice = StaticSecret::from(hex32(ALICE_PRIVATE));
    let mut bob_public_high = hex32(BOB_PUBLIC);
    assert_eq!(
        bob_public_high[31] & 0x80,
        0,
        "vector must start with bit 255 clear"
    );
    bob_public_high[31] |= 0x80;
    let shared = alice.diffie_hellman(&PublicKey::from(bob_public_high));
    assert_eq!(shared.to_bytes(), hex32(SHARED));
}
