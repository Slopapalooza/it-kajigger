fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        // DllGetClassObject and DllCanUnloadNow are COM entry points; the linker suggests marking them PRIVATE, which
        // only affects the import library this DLL never needs.
        println!("cargo:rustc-cdylib-link-arg=/IGNORE:4104");
        // The P1 target asks Windows for elevation itself, like any installer or tool with an elevation manifest.
        println!("cargo:rustc-link-arg-bin=proto-target=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bin=proto-target=/MANIFESTUAC:level='requireAdministrator' uiAccess='false'");
    }
}
