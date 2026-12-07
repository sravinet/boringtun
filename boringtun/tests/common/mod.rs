// Copyright (c) 2026 Sylvan Ravinet. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

// Shared helpers for the integration tests.

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519;

/// Build `n` well-formed handshake initiations addressed to `responder`.
///
/// Each carries a valid mac1 for `responder` and an empty mac2, so a
/// `RateLimiter` keyed on `responder` accepts it while under its limit and
/// answers it with a cookie reply once over it. Arbitrary bytes never reach
/// that check: they fail to parse first.
pub fn handshake_initiations(responder: x25519::PublicKey, n: usize) -> Vec<Vec<u8>> {
    let initiator = x25519::StaticSecret::random();
    let mut tunn = Tunn::new(initiator, responder, None, None, 1, None);
    let mut buf = vec![0u8; 2048];
    (0..n)
        .map(|_| match tunn.format_handshake_initiation(&mut buf, true) {
            TunnResult::WriteToNetwork(packet) => packet.to_vec(),
            _ => panic!("format_handshake_initiation did not produce a packet"),
        })
        .collect()
}
