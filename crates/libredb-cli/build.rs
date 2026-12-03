fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" && target_env == "msvc" {
        // Embed an explicit asInvoker UAC manifest into libredb.exe so Windows UAC Installer
        // Detection never triggers ERROR_ELEVATION_REQUIRED (os error 740), even when older
        // self-updaters stage this release under a filename containing "update".
        println!("cargo:rustc-link-arg-bin=libredb=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bin=libredb=/MANIFESTUAC:level='asInvoker'");
    }
}
