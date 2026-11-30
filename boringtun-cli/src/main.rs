// Copyright (c) 2019 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use boringtun::device::drop_privileges::drop_privileges;
use boringtun::device::{DeviceConfig, DeviceHandle};
use clap::builder::PossibleValuesParser;
use clap::{Arg, ArgAction, Command};
use std::fs::File;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::process::exit;
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::Level;
use tracing_appender::non_blocking::WorkerGuard;

mod daemon;

fn check_tun_name(v: &str) -> Result<String, String> {
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
    {
        if boringtun::device::tun::parse_utun_name(v).is_ok() {
            Ok(v.to_owned())
        } else {
            Err("Tunnel name must have the format 'utun[0-9]+', use 'utun' for automatic assignment".to_owned())
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(v.to_owned())
    }
}

/// Set once the daemon's start has been reported to the waiting parent.
static STARTUP_REPORTED: AtomicBool = AtomicBool::new(false);

/// Claim the one startup report. Exactly one of the success path, a failure
/// path and the panic hook gets to send; the parent acts on the first
/// datagram, so a second one could only contradict it.
fn claim_startup_report() -> bool {
    !STARTUP_REPORTED.swap(true, Ordering::SeqCst)
}

/// Report a failed start to the waiting parent, flush the log, and exit.
///
/// `exit` runs no destructors, so the log guard is dropped explicitly:
/// without that, the error just logged never reaches the `--log` file.
fn fail_startup(status: &UnixDatagram, log_guard: Option<WorkerGuard>) -> ! {
    if claim_startup_report() {
        let _ = status.send(&[0]);
    }
    drop(log_guard);
    exit(1);
}

fn main() {
    let matches = Command::new("boringtun")
        .version(env!("CARGO_PKG_VERSION"))
        .author("Vlad Krasnov <vlad@cloudflare.com>")
        .args(&[
            Arg::new("INTERFACE_NAME")
                .required(true)
                .value_parser(check_tun_name)
                .help("The name of the created interface"),
            Arg::new("foreground")
                .long("foreground")
                .short('f')
                .action(ArgAction::SetTrue)
                .help("Run and log in the foreground"),
            Arg::new("threads")
                .long("threads")
                .short('t')
                .env("WG_THREADS")
                .help("Number of OS threads to use")
                .default_value("4"),
            Arg::new("verbosity")
                .long("verbosity")
                .short('v')
                .env("WG_LOG_LEVEL")
                .value_parser(PossibleValuesParser::new([
                    "error", "info", "debug", "trace",
                ]))
                .help("Log verbosity")
                .default_value("error"),
            Arg::new("uapi-fd")
                .long("uapi-fd")
                .env("WG_UAPI_FD")
                .help("File descriptor for the user API")
                .default_value("-1"),
            Arg::new("tun-fd")
                .long("tun-fd")
                .env("WG_TUN_FD")
                .help("File descriptor for an already-existing TUN device")
                .default_value("-1"),
            Arg::new("log")
                .long("log")
                .short('l')
                .env("WG_LOG_FILE")
                .help("Log file")
                .default_value("/tmp/boringtun.out"),
            Arg::new("disable-drop-privileges")
                .long("disable-drop-privileges")
                .env("WG_SUDO")
                .action(ArgAction::SetTrue)
                .help("Do not drop sudo privileges"),
            Arg::new("disable-connected-udp")
                .long("disable-connected-udp")
                .action(ArgAction::SetTrue)
                .help("Disable connected UDP sockets to each peer"),
            #[cfg(target_os = "linux")]
            Arg::new("disable-multi-queue")
                .long("disable-multi-queue")
                .action(ArgAction::SetTrue)
                .help("Disable using multiple queues for the tunnel interface"),
        ])
        .get_matches();

    let background = !matches.get_flag("foreground");
    #[cfg(target_os = "linux")]
    let uapi_fd: i32 = matches
        .get_one::<String>("uapi-fd")
        .unwrap()
        .parse()
        .expect("Invalid uapi-fd value");
    let tun_fd: isize = matches
        .get_one::<String>("tun-fd")
        .unwrap()
        .parse()
        .expect("Invalid tun-fd value");
    let mut tun_name = matches
        .get_one::<String>("INTERFACE_NAME")
        .unwrap()
        .as_str();
    if tun_fd >= 0 {
        tun_name = matches.get_one::<String>("tun-fd").unwrap().as_str();
    }
    let n_threads: usize = matches
        .get_one::<String>("threads")
        .unwrap()
        .parse()
        .expect("Invalid threads value");
    let log_level: Level = matches
        .get_one::<String>("verbosity")
        .unwrap()
        .parse()
        .expect("Invalid verbosity value");

    // Create a socketpair to communicate between forked processes
    let (sock1, sock2) = UnixDatagram::pair().unwrap();
    let _ = sock1.set_nonblocking(true);

    // Flushes the background log on drop. Held for the life of the process.
    let mut log_guard = None;

    if background {
        let log = matches.get_one::<String>("log").unwrap();

        // Open the log file before forking, so a failure reaches the terminal
        // and a relative path still resolves against the caller's directory.
        let log_file =
            File::create(log).unwrap_or_else(|_| panic!("Could not create log file {}", log));

        match daemon::daemonize(Path::new("/tmp")) {
            Ok(daemon::Role::Parent) => {
                // recv blocks until the daemon reports; it does not return
                // when the daemon exits, so the daemon reports on every exit
                // path, a panic included (see the hook below).
                let mut b = [0u8; 1];
                if sock2.recv(&mut b).is_ok() && b[0] == 1 {
                    println!("BoringTun started successfully");
                    exit(0);
                } else {
                    eprintln!("BoringTun failed to start");
                    exit(1);
                }
            }
            Ok(daemon::Role::Daemon) => {
                // A panic before the daemon reports would leave the parent
                // blocked in recv for good. A panic in any thread before the
                // report (DeviceHandle::new starts the worker threads) reports
                // failure and ends the daemon, so "failed to start" never
                // leaves a daemon running. After the report, a panic only
                // runs the default hook, as before.
                let panic_status = match sock1.try_clone() {
                    Ok(sock) => sock,
                    Err(_) => fail_startup(&sock1, None),
                };
                let default_hook = std::panic::take_hook();
                std::panic::set_hook(Box::new(move |info| {
                    if claim_startup_report() {
                        let _ = panic_status.send(&[0]);
                        default_hook(info);
                        exit(1);
                    }
                    default_hook(info);
                }));
            }
            Err(e) => {
                // Reached in the parent when the first fork fails, and in the
                // child or daemon otherwise; either way the parent is told.
                eprintln!("BoringTun failed to daemonize: {e}");
                let _ = sock1.send(&[0]);
                exit(1);
            }
        }

        // The non-blocking writer spawns its worker thread, so it is created
        // only after the last fork: fork copies only the calling thread.
        let (non_blocking, guard) = tracing_appender::non_blocking(log_file);

        log_guard = Some(guard);

        tracing_subscriber::fmt()
            .with_max_level(log_level)
            .with_writer(non_blocking)
            .with_ansi(false)
            .init();
    } else {
        tracing_subscriber::fmt()
            .pretty()
            .with_max_level(log_level)
            .init();
    }

    let config = DeviceConfig {
        n_threads,
        #[cfg(target_os = "linux")]
        uapi_fd,
        use_connected_socket: !matches.get_flag("disable-connected-udp"),
        #[cfg(target_os = "linux")]
        use_multi_queue: !matches.get_flag("disable-multi-queue"),
    };

    let mut device_handle: DeviceHandle = match DeviceHandle::new(tun_name, config) {
        Ok(d) => d,
        Err(e) => {
            // Notify parent that tunnel initialization failed
            tracing::error!(message = "Failed to initialize tunnel", error=?e);
            fail_startup(&sock1, log_guard);
        }
    };

    if !matches.get_flag("disable-drop-privileges") {
        if let Err(error) = drop_privileges() {
            tracing::error!(?error, "Failed to drop privileges");
            fail_startup(&sock1, log_guard);
        }
    }

    // Notify parent that tunnel initialization succeeded
    if !claim_startup_report() {
        // A panicking thread has already reported failure and is ending the
        // process; do not report success behind it.
        loop {
            std::thread::park();
        }
    }
    sock1.send(&[1]).unwrap();
    drop(sock1);

    tracing::info!("BoringTun started successfully");

    device_handle.wait();
}
