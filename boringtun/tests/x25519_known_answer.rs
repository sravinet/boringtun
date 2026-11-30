//! Known-answer tests pinning the X25519 output boringtun's handshake uses.
//!
//! The expected values were produced by this crate on `x25519-dalek` 2.0.1
//! (master at 32cdf7d) before the move to `x25519-dalek` 3, and they equal
//! the RFC 7748 §6.1 vectors. A dependency change that altered key derivation
//! or the Diffie-Hellman output would break WireGuard interoperability; these
//! tests fail first.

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
