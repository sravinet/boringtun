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
pub const DAEMON_UMASK: u32 = 0o027;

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

    #[test]
    fn redirect_stdio_points_all_three_streams_at_dev_null() {
        let code = in_child(|| {
            if redirect_stdio().is_err() {
                return 1;
            }
            let null = std::fs::metadata("/dev/null").unwrap().rdev();
            for fd in 0..=2 {
                let path = format!("/proc/self/fd/{fd}");
                let target = std::fs::metadata(&path)
                    .or_else(|_| std::fs::metadata(format!("/dev/fd/{fd}")));
                match target {
                    Ok(meta) if meta.rdev() == null => {}
                    _ => return 2 + fd,
                }
            }
            0
        });
        assert_eq!(code, 0);
    }
}
