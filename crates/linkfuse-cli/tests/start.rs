//! The built program itself: that it starts.

#[test]
fn it_starts_whatever_the_variables_of_its_runtime_say() {
    // The runtime refuses this value: the program has to leave it out before it starts one.
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_linkfuse"))
        .arg("--version")
        .env("TOKIO_WORKER_THREADS", "abc")
        .output()
        .expect("the program ran");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(text.trim(), concat!("linkfuse ", env!("CARGO_PKG_VERSION")));
}
