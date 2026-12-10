fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // DllGetClassObject and DllCanUnloadNow are COM entry points; the linker suggests marking them PRIVATE, which only
    // affects the import library this DLL never needs.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-cdylib-link-arg=/IGNORE:4104");
    }
}
