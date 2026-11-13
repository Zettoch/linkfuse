//! `linkfuse-server`: the LinkFuse tunnel server. It runs on Linux only; on other systems this
//! program only says so.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("linkfuse-server runs on Linux");
    std::process::ExitCode::from(2)
}
