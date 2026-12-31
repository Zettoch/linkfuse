//! Gives linkfuse.exe its icon (Explorer, the taskbar, shortcuts) from
//! `assets/icons/linkfuse.ico`, and its name and version (Explorer's Details tab, Task Manager),
//! as a Windows resource file that the linker builds into the program.

fn main() {
    let ico = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/icons/linkfuse.ico");
    println!("cargo:rerun-if-changed={}", ico.display());
    // Only Windows builds with Microsoft's linker take a .res file directly.
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if os != "windows" || env != "msvc" {
        return;
    }
    // Windows takes the DLLs the program is linked to only from its system folder (0x800 is
    // LOAD_LIBRARY_SEARCH_SYSTEM32). scripts/package-windows.ps1 checks it.
    println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    let bytes = std::fs::read(&ico).unwrap_or_else(|e| panic!("reading {}: {e}", ico.display()));
    let info = linkfuse_icon::res::VersionInfo {
        version: env!("CARGO_PKG_VERSION"),
        product_name: "LinkFuse",
        file_description: "LinkFuse command line",
        internal_name: "linkfuse",
        original_filename: "linkfuse.exe",
        copyright: "Copyright © 2026 the LinkFuse authors",
    };
    let res = linkfuse_icon::res::program(&bytes, &info).unwrap_or_else(|e| panic!("{}: {e}", ico.display()));
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR")).join("linkfuse.res");
    std::fs::write(&out, res).unwrap_or_else(|e| panic!("writing {}: {e}", out.display()));
    println!("cargo:rustc-link-arg-bins={}", out.display());
}
