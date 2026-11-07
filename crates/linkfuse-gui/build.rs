//! Gives linkfuse-gui.exe its icon (Explorer, the taskbar, shortcuts): `assets/icons/linkfuse.ico`,
//! turned into a Windows resource file that the linker builds into the program.

fn main() {
    let ico = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/icons/linkfuse.ico");
    println!("cargo:rerun-if-changed={}", ico.display());
    // Only Windows builds with Microsoft's linker take a .res file directly.
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if os != "windows" || env != "msvc" {
        return;
    }
    let bytes = std::fs::read(&ico).unwrap_or_else(|e| panic!("reading {}: {e}", ico.display()));
    let res = linkfuse_icon::res::icon(&bytes, 1).unwrap_or_else(|e| panic!("{}: {e}", ico.display()));
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR")).join("linkfuse.res");
    std::fs::write(&out, res).unwrap_or_else(|e| panic!("writing {}: {e}", out.display()));
    println!("cargo:rustc-link-arg-bins={}", out.display());
}
