// Copyright (c) 2026 Sylvan Ravinet. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! The IPv6 half of the listen sockets, made optional.
//!
//! `socket(AF_INET6, …)` fails with `EAFNOSUPPORT` in two situations: the
//! kernel has no IPv6 (built without it, or booted with `ipv6.disable=1`), or
//! a policy denies this process the family (a seccomp filter, such as systemd's
//! `RestrictAddressFamilies=` without `AF_INET6`). The device used to fail to
//! start in both, even for an IPv4-only tunnel (cloudflare/boringtun#71,
//! sravinet/boringtun#10). It now runs IPv4-only, and says so at `warn` each
//! time the listen sockets are opened (at startup and on every `listen_port`
//! change), naming both possible causes, since the errno alone cannot tell
//! them apart.
//! Every other error (a port in use, a bind refused) still fails the start.
//!
//! [`Listeners`] is the one place that decides which listen socket serves an
//! endpoint, so the timer and TUN paths cannot disagree about a missing `udp6`.

use super::Error;
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};

/// Binds the IPv6 listen socket on `port`, or returns `None` when this process
/// cannot open IPv6 sockets at all.
pub(super) fn bind_udp6(port: u16) -> Result<Option<Socket>, Error> {
    bind_udp6_with(port, try_bind_udp6)
}

/// [`bind_udp6`] with the socket opener injected, so the fallback is tested on
/// every host, not only on one that lacks IPv6.
fn bind_udp6_with(
    port: u16,
    open: impl FnOnce(u16) -> io::Result<Socket>,
) -> Result<Option<Socket>, Error> {
    match open(port) {
        Ok(sock) => Ok(Some(sock)),
        Err(e) if ipv6_unavailable(&e) => {
            tracing::warn!(
                message = "IPv6 sockets are unavailable to this process (kernel without IPv6, \
                           or a policy such as RestrictAddressFamilies); listening on IPv4 only",
                port = port,
                error = %e
            );
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

fn try_bind_udp6(port: u16) -> io::Result<Socket> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0).into())?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

/// Whether `e` says the IPv6 address family cannot be used by this process, as
/// opposed to any other reason an IPv6 socket could not be opened.
fn ipv6_unavailable(e: &io::Error) -> bool {
    e.raw_os_error() == Some(libc::EAFNOSUPPORT)
}

/// The device's open listen sockets: IPv4 always, IPv6 when available.
pub(super) struct Listeners<'a> {
    udp4: &'a Socket,
    udp6: Option<&'a Socket>,
}

impl<'a> Listeners<'a> {
    /// `None` until the IPv4 listener is open. A missing IPv6 listener does
    /// not stop the device: IPv4 peers are still served (#10).
    pub(super) fn of(udp4: Option<&'a Socket>, udp6: Option<&'a Socket>) -> Option<Self> {
        Some(Listeners { udp4: udp4?, udp6 })
    }

    /// The socket that sends to `addr`, or `None` for an IPv6 endpoint when
    /// there is no IPv6 listener.
    pub(super) fn for_addr(&self, addr: &SocketAddr) -> Option<&'a Socket> {
        match addr {
            SocketAddr::V4(_) => Some(self.udp4),
            SocketAddr::V6(_) => self.udp6,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::io::AsRawFd;

    fn eafnosupport(_: u16) -> io::Result<Socket> {
        Err(io::Error::from_raw_os_error(libc::EAFNOSUPPORT))
    }

    fn udp4() -> Socket {
        Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap()
    }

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

    /// The fallback itself, on every host: EAFNOSUPPORT from the opener is
    /// IPv4-only, any other error fails the start, a socket is passed through.
    #[test]
    fn bind_udp6_falls_back_only_on_eafnosupport() {
        assert!(matches!(bind_udp6_with(51820, eafnosupport), Ok(None)));

        for errno in [libc::EADDRINUSE, libc::EACCES] {
            let refused = |_| Err(io::Error::from_raw_os_error(errno));
            assert!(
                matches!(bind_udp6_with(51820, refused), Err(Error::IoError(_))),
                "errno {} must fail the start",
                errno
            );
        }

        let opened = udp4();
        let fd = opened.as_raw_fd();
        let sock = bind_udp6_with(51820, |_| Ok(opened)).unwrap().unwrap();
        assert_eq!(sock.as_raw_fd(), fd);
    }

    #[test]
    fn bind_udp6_passes_the_port_to_the_opener() {
        let mut seen = None;
        let _ = bind_udp6_with(43210, |port| {
            seen = Some(port);
            eafnosupport(port)
        });
        assert_eq!(seen, Some(43210));
    }

    /// The real opener agrees with what the host can do: a socket where IPv6
    /// exists, `None` exactly where the kernel refuses the family.
    #[test]
    fn bind_udp6_matches_what_the_host_supports() {
        let probe = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP));
        let result = bind_udp6(0).expect("bind_udp6 must not fail on an ephemeral port");
        match probe {
            Err(ref e) if ipv6_unavailable(e) => assert!(
                result.is_none(),
                "IPv6 is unavailable here, so no socket can have been bound"
            ),
            Err(e) => panic!("unexpected error probing for IPv6: {}", e),
            Ok(_) => {
                let sock = result.expect("IPv6 is available, so a socket must be bound");
                let local = sock.local_addr().unwrap().as_socket().unwrap();
                assert!(local.is_ipv6());
                assert_ne!(local.port(), 0);
            }
        }
    }

    #[test]
    fn a_real_port_conflict_still_fails_the_start() {
        // Holding the port without SO_REUSEADDR makes the reuse-address bind
        // fail with EADDRINUSE. Only reachable where IPv6 exists (CI does);
        // the injected cases above cover every host.
        let Ok(holder) = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)) else {
            return;
        };
        holder
            .bind(&SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0).into())
            .unwrap();
        let port = holder.local_addr().unwrap().as_socket().unwrap().port();
        assert!(matches!(bind_udp6(port), Err(Error::IoError(_))));
    }

    #[test]
    fn listeners_need_ipv4_and_tolerate_missing_ipv6() {
        let (v4, v6) = (udp4(), udp4());
        assert!(Listeners::of(None, Some(&v6)).is_none());
        assert!(Listeners::of(None, None).is_none());
        assert!(Listeners::of(Some(&v4), None).is_some());
        assert!(Listeners::of(Some(&v4), Some(&v6)).is_some());
    }

    #[test]
    fn listeners_pick_the_socket_for_the_endpoint_family() {
        let (v4, v6) = (udp4(), udp4());
        let addr4: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let addr6: SocketAddr = "[2001:db8::1]:51820".parse().unwrap();
        let fd = |s: Option<&Socket>| s.map(|s| s.as_raw_fd());

        let dual = Listeners::of(Some(&v4), Some(&v6)).unwrap();
        assert_eq!(fd(dual.for_addr(&addr4)), Some(v4.as_raw_fd()));
        assert_eq!(fd(dual.for_addr(&addr6)), Some(v6.as_raw_fd()));

        let v4_only = Listeners::of(Some(&v4), None).unwrap();
        assert_eq!(fd(v4_only.for_addr(&addr4)), Some(v4.as_raw_fd()));
        assert_eq!(fd(v4_only.for_addr(&addr6)), None);
    }
}
