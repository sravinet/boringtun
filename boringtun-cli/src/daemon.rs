// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

//! Detaching the process into the background.
//!
//! This replaces the unmaintained `daemonize` crate (RUSTSEC-2025-0069) and
//! performs what upstream's `Daemonize::new().working_directory(..).execute()`
//! did with daemonize 0.5's defaults: fork, change directory, start a new
//! session, set the umask to 0o027, fork again so the daemon is not a session
//! leader, and point stdin, stdout and stderr at `/dev/null`.
//!
//! The umask is load-bearing: the UAPI socket under `/var/run/wireguard` is
//! created with a plain `bind`, so its mode, and with it who may read the
//! private key or reconfigure the tunnel, follows the umask.

use nix::sys::stat::{umask, Mode};
use nix::unistd::{chdir, dup2_stderr, dup2_stdin, dup2_stdout, fork, setsid, ForkResult};
use std::fs::OpenOptions;
use std::io;
use std::path::Path;
use std::process::exit;

/// The umask daemonize 0.5 applied by default.
pub const DAEMON_UMASK: nix::libc::mode_t = 0o027;

/// Which side of the fork the caller is on after [`daemonize`].
#[derive(Debug, PartialEq, Eq)]
pub enum Role {
    /// The original process. It should wait for the daemon's status report.
    Parent,
    /// The detached daemon.
    Daemon,
}

/// Fork into the background.
///
/// Returns [`Role::Parent`] in the calling process and [`Role::Daemon`] in
/// the detached grandchild; the intermediate child exits. An error is
/// returned in whichever process hit it: the parent when the first fork
/// fails, the child or the daemon otherwise.
///
/// Must be called before any thread is spawned: `fork` copies only the
/// calling thread.
pub fn daemonize(working_dir: &Path) -> io::Result<Role> {
    // SAFETY: the caller guarantees the process is single-threaded here, so
    // the child cannot inherit a lock held by another thread.
    if let ForkResult::Parent { .. } = unsafe { fork() }? {
        return Ok(Role::Parent);
    }
    detach(working_dir)?;
    // SAFETY: still single-threaded, as above.
    if let ForkResult::Parent { .. } = unsafe { fork() }? {
        // The intermediate session leader exits, so the daemon can never
        // reacquire a controlling terminal.
        exit(0);
    }
    redirect_stdio()?;
    Ok(Role::Daemon)
}

/// Change directory, start a new session and set the daemon umask.
fn detach(working_dir: &Path) -> io::Result<()> {
    chdir(working_dir)?;
    setsid()?;
    umask(Mode::from_bits_truncate(DAEMON_UMASK));
    Ok(())
}

/// Point stdin, stdout and stderr at `/dev/null`, so the daemon holds none
/// of the caller's terminal or pipes open.
fn redirect_stdio() -> io::Result<()> {
    let devnull = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    dup2_stdin(&devnull)?;
    dup2_stdout(&devnull)?;
    dup2_stderr(&devnull)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::wait::{waitpid, WaitStatus};
    use nix::unistd::{getpid, getsid};
    use std::os::unix::fs::MetadataExt;

    /// Run `check` in a forked child and return its exit code. The child
    /// exits with `check`'s result, so state it changes (session, umask,
    /// stdio) never touches the test harness.
    fn in_child(check: impl FnOnce() -> i32) -> i32 {
        // SAFETY: the child only runs `check` and exits; it never returns
        // into the harness.
        match unsafe { fork() }.expect("fork") {
            ForkResult::Child => {
                let code =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(check)).unwrap_or(100);
                unsafe { nix::libc::_exit(code) }
            }
            ForkResult::Parent { child } => match waitpid(child, None).expect("waitpid") {
                WaitStatus::Exited(_, code) => code,
                other => panic!("child did not exit normally: {other:?}"),
            },
        }
    }

    #[test]
    fn detach_starts_a_session_sets_the_umask_and_changes_directory() {
        let dir = std::env::temp_dir().canonicalize().unwrap();
        let code = in_child(|| {
            // Start from a permissive umask so the test cannot pass by
            // inheriting a restrictive one.
            umask(Mode::from_bits_truncate(0o000));
            if detach(&dir).is_err() {
                return 1;
            }
            if getsid(None).ok() != Some(getpid()) {
                return 2;
            }
            // umask returns the previous mask; read it and put it back.
            let current = umask(Mode::from_bits_truncate(DAEMON_UMASK));
            if current.bits() != DAEMON_UMASK {
                return 3;
            }
            if std::env::current_dir().ok().as_deref() != Some(dir.as_path()) {
                return 4;
            }
            0
        });
        assert_eq!(code, 0);
    }

    #[test]
    fn a_socket_bound_after_detach_is_closed_to_other_users() {
        let dir = std::env::temp_dir().join(format!("boringtun-daemon-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("uapi.sock");
        let _ = std::fs::remove_file(&path);
        let socket_path = path.clone();
        let code = in_child(move || {
            umask(Mode::from_bits_truncate(0o000));
            if detach(Path::new("/")).is_err() {
                return 1;
            }
            match std::os::unix::net::UnixListener::bind(&socket_path) {
                Ok(_) => 0,
                Err(_) => 2,
            }
        });
        assert_eq!(code, 0);
        let mode = std::fs::metadata(&path).unwrap().mode() & 0o777;
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(mode, 0o750, "socket mode {mode:o}");
    }

    /// Whether fds 0, 1 and 2 all refer to `/dev/null`.
    fn stdio_is_dev_null() -> bool {
        let null = std::fs::metadata("/dev/null").unwrap().rdev();
        (0..=2).all(|fd| {
            // Linux exposes open fds under /proc/self/fd, macOS under /dev/fd
            std::fs::metadata(format!("/proc/self/fd/{fd}"))
                .or_else(|_| std::fs::metadata(format!("/dev/fd/{fd}")))
                .map(|meta| meta.rdev() == null)
                .unwrap_or(false)
        })
    }

    #[test]
    fn redirect_stdio_points_all_three_streams_at_dev_null() {
        let code = in_child(|| {
            if redirect_stdio().is_err() {
                return 1;
            }
            if stdio_is_dev_null() {
                0
            } else {
                2
            }
        });
        assert_eq!(code, 0);
    }

    #[test]
    fn daemonize_detaches_into_a_new_session_it_does_not_lead() {
        // The daemon reports its state on this pair; the timeout turns a
        // daemon that never reports into a failure instead of a hang.
        let (report, from_daemon) = std::os::unix::net::UnixDatagram::pair().unwrap();
        from_daemon
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let caller_sid = getsid(None).unwrap();
        let code = in_child(move || {
            umask(Mode::from_bits_truncate(0o000));
            match daemonize(Path::new("/")) {
                Ok(Role::Parent) => {
                    let mut b = [0u8; 1];
                    match from_daemon.recv(&mut b) {
                        Ok(1) => b[0] as i32,
                        _ => 90,
                    }
                }
                Ok(Role::Daemon) => {
                    let sid = getsid(None).unwrap();
                    let state = if sid == caller_sid {
                        1 // still in the caller's session
                    } else if sid == getpid() {
                        2 // session leader: could reacquire a terminal
                    } else if umask(Mode::from_bits_truncate(DAEMON_UMASK)).bits() != DAEMON_UMASK {
                        3
                    } else if std::env::current_dir().ok().as_deref() != Some(Path::new("/")) {
                        4
                    } else if !stdio_is_dev_null() {
                        5
                    } else {
                        0
                    };
                    let _ = report.send(&[state]);
                    unsafe { nix::libc::_exit(0) }
                }
                Err(_) => 91,
            }
        });
        assert_eq!(code, 0);
    }
}
