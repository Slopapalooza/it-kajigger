//! Embeds the file properties Windows shows for the Credential Provider DLL (file details, version).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    // DllGetClassObject and DllCanUnloadNow are COM entry points; the linker suggests marking them PRIVATE, which
    // only affects the import library this DLL never needs.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-cdylib-link-arg=/IGNORE:4104");
    }
    let mut resources = winresource::WindowsResource::new();
    resources.set("ProductName", "ITKJ JIT Admin");
    resources.set("FileDescription", "ITKJ JIT Credential Provider");
    resources.set("CompanyName", "ITKJ");
    resources.set("OriginalFilename", "itkj_jit_credprov.dll");
    resources.set("InternalName", "itkj_jit_credprov");
    resources.set("LegalCopyright", "AGPL-3.0-only");
    if let Err(e) = resources.compile() {
        // Without a resource compiler the DLL still builds, just without these properties.
        println!("cargo:warning=could not embed the file properties: {e}");
    }
}
