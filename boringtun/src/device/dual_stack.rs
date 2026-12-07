// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! The IPv6 half of the listen sockets, made optional.
//!
//! A kernel built without IPv6, or booted with `ipv6.disable=1`, refuses an
//! `AF_INET6` socket with `EAFNOSUPPORT`. The device used to treat that like
//! any other bind error and fail to start, even for an IPv4-only tunnel
//! (cloudflare/boringtun#71, sravinet/boringtun#10). Only that one errno means
//! "this host has no IPv6"; every other error (a port in use, a permission
//! refused) still fails the start, so a real misconfiguration is not hidden.

use super::Error;
use socket2::{Domain, Protocol, Type};
use std::io;
use std::net::{Ipv6Addr, SocketAddrV6};

/// Binds the IPv6 listen socket on `port`, or returns `None` when the host has
/// no IPv6 at all.
pub(super) fn bind_udp6(port: u16) -> Result<Option<socket2::Socket>, Error> {
    match try_bind_udp6(port) {
        Ok(sock) => Ok(Some(sock)),
        Err(e) if ipv6_unavailable(&e) => {
            tracing::warn!(
                message = "IPv6 is not available on this host; listening on IPv4 only",
                port = port,
                error = %e
            );
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

fn try_bind_udp6(port: u16) -> io::Result<socket2::Socket> {
    let sock = socket2::Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0).into())?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

/// Whether `e` says the address family itself is missing, as opposed to any
/// other reason an IPv6 socket could not be opened.
fn ipv6_unavailable(e: &io::Error) -> bool {
    e.raw_os_error() == Some(libc::EAFNOSUPPORT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_eafnosupport_means_ipv6_is_unavailable() {
        assert!(ipv6_unavailable(&io::Error::from_raw_os_error(
            libc::EAFNOSUPPORT
        )));
        for errno in [
            libc::EADDRINUSE,
            libc::EACCES,
            libc::EADDRNOTAVAIL,
            libc::EPROTONOSUPPORT,
        ] {
            assert!(
                !ipv6_unavailable(&io::Error::from_raw_os_error(errno)),
                "errno {} must still fail the start",
                errno
            );
        }
        assert!(!ipv6_unavailable(&io::Error::new(
            io::ErrorKind::Unsupported,
            "not an OS error"
        )));
    }

    /// The answer must match what this host can actually do: a socket where
    /// IPv6 exists, `None` exactly where the kernel refuses the family.
    #[test]
    fn bind_udp6_matches_what_the_host_supports() {
        let probe = socket2::Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP));
        let result = bind_udp6(0).expect("bind_udp6 must not fail on an ephemeral port");
        match probe {
            Err(ref e) if ipv6_unavailable(e) => assert!(
                result.is_none(),
                "the host has no IPv6, so no socket can have been bound"
            ),
            Err(e) => panic!("unexpected error probing for IPv6: {}", e),
            Ok(_) => {
                let sock = result.expect("the host has IPv6, so a socket must be bound");
                let local = sock.local_addr().unwrap().as_socket().unwrap();
                assert!(local.is_ipv6());
                assert_ne!(local.port(), 0);
            }
        }
    }

    #[test]
    fn other_bind_errors_still_fail_the_start() {
        // Holding the port without SO_REUSEADDR makes the reuse-address bind
        // fail with EADDRINUSE. Only reachable where IPv6 exists.
        let Ok(holder) = socket2::Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))
        else {
            return;
        };
        holder
            .bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0).into())
            .unwrap();
        let port = holder.local_addr().unwrap().as_socket().unwrap().port();
        assert!(matches!(bind_udp6(port), Err(Error::IoError(_))));
    }
}
