//! Embeds the file properties Windows shows for the agent (Task Manager, file details).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    // Resolve the agent's imported DLLs from System32 only (LOAD_LIBRARY_SEARCH_SYSTEM32), never from the
    // folder the program sits in. The agent runs as SYSTEM, and copies of it run from other folders (the
    // restart and uninstall helpers); a DLL planted beside a copy must not be loaded. Every DLL the agent
    // imports ships with Windows.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    }
    let mut resources = winresource::WindowsResource::new();
    resources.set("ProductName", "ITKJ Endpoint Agent");
    resources.set("FileDescription", "ITKJ Endpoint Agent");
    resources.set("CompanyName", "ITKJ");
    resources.set("OriginalFilename", "itkj-agent.exe");
    resources.set("InternalName", "itkj-agent");
    if let Err(e) = resources.compile() {
        // Without a resource compiler the agent still builds, just without these properties.
        println!("cargo:warning=could not embed the file properties: {e}");
    }
}
