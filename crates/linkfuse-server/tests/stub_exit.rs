//! On non-Linux systems the binary only says it runs on Linux and exits with code 2.
#![cfg(not(target_os = "linux"))]

use std::process::Command;

#[test]
fn non_linux_main_exits_2_with_a_message_for_every_command() {
    let exe = env!("CARGO_BIN_EXE_linkfuse-server");
    for args in [&[][..], &["init"], &["run", "--config", "x"], &["set-client", "k"], &["--help"]] {
        let out = Command::new(exe).args(args).output().expect("run");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("linkfuse-server runs on Linux"), "{args:?}: {err}");
        assert!(out.stdout.is_empty(), "nothing on stdout: {args:?}");
    }
}
