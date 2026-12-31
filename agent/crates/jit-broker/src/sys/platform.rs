//! What kind of Windows this is (D18, the `register` envelope).
//!
//! OWNER: platform subagent C.

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::SystemInformation::{
    ComputerNameNetBIOS, GetComputerNameExW, GetNativeSystemInfo, OSVERSIONINFOEXW, SYSTEM_INFO,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_READ, KEY_WOW64_64KEY};
use winreg::RegKey;

use super::{from_wide, wide};
use crate::wire::v2::UacFacts;

/// `os.product_type` in the `register` envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProductType {
    Workstation,
    Server,
    DomainController,
}

impl ProductType {
    pub fn as_str(self) -> &'static str {
        match self {
            ProductType::Workstation => "workstation",
            ProductType::Server => "server",
            ProductType::DomainController => "domain_controller",
        }
    }

    /// From `OSVERSIONINFOEXW.wProductType` (1 workstation, 2 domain controller, 3 server); anything else is the
    /// most restrictive answer.
    pub(crate) fn from_raw(raw: u8) -> ProductType {
        match raw {
            1 => ProductType::Workstation,
            3 => ProductType::Server,
            _ => ProductType::DomainController,
        }
    }
}

#[derive(Debug, Clone)]
pub struct OsInfo {
    /// For example `10.0.26100.2605` (major.minor.build.UBR).
    pub build: String,
    pub product_type: ProductType,
    /// `x64 | arm64 | x86`
    pub arch: String,
}

#[link(name = "ntdll", kind = "raw-dylib")]
extern "system" {
    fn RtlGetVersion(info: *mut OSVERSIONINFOEXW) -> i32;
}

const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

fn hklm_dword(path: &str, name: &str) -> Option<u32> {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(path, KEY_QUERY_VALUE | KEY_WOW64_64KEY)
        .and_then(|k| k.get_value::<u32, _>(name))
        .ok()
}

fn hklm_string(path: &str, name: &str) -> Option<String> {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(path, KEY_QUERY_VALUE | KEY_WOW64_64KEY)
        .and_then(|k| k.get_value::<String, _>(name))
        .ok()
}

/// Architecture name from an `IMAGE_FILE_MACHINE_*` value (pure).
pub(crate) fn arch_from_machine(machine: u16) -> Option<&'static str> {
    match machine {
        0x8664 => Some("x64"),
        0xaa64 => Some("arm64"),
        0x014c => Some("x86"),
        _ => None,
    }
}

/// Architecture name from a `PROCESSOR_ARCHITECTURE_*` value (pure).
pub(crate) fn arch_from_processor(arch: u16) -> &'static str {
    match arch {
        9 => "x64",
        12 => "arm64",
        0 => "x86",
        _ => "unknown",
    }
}

/// The real machine from `IsWow64Process2`, which Windows has from Windows 10 1709 and Windows Server 2019. It is
/// looked up when needed: imported directly, it kept the broker from starting on older Windows (Server 2016).
fn wow64_native_machine() -> Option<u16> {
    type IsWow64Process2Fn = unsafe extern "system" fn(HANDLE, *mut u16, *mut u16) -> BOOL;
    type AnyFn = unsafe extern "system" fn() -> isize;
    let name = wide("kernel32.dll");
    // SAFETY: kernel32 is loaded in every process and never unloaded; the symbol is cast to its documented
    // signature; both out pointers are valid and the pseudo handle needs no closing.
    unsafe {
        let kernel32 = GetModuleHandleW(name.as_ptr());
        if kernel32.is_null() {
            return None;
        }
        let symbol = GetProcAddress(kernel32, c"IsWow64Process2".as_ptr().cast())?;
        let is_wow64_process2 = std::mem::transmute::<AnyFn, IsWow64Process2Fn>(symbol);
        let mut process_machine = 0u16;
        let mut native_machine = 0u16;
        (is_wow64_process2(GetCurrentProcess(), &mut process_machine, &mut native_machine) != 0)
            .then_some(native_machine)
    }
}

fn native_arch() -> &'static str {
    // An x64 program emulated on ARM64 is told "x64" by GetNativeSystemInfo; IsWow64Process2 names the real machine.
    if let Some(arch) = wow64_native_machine().and_then(arch_from_machine) {
        return arch;
    }
    // SAFETY: zero is a valid bit pattern for SYSTEM_INFO, which the call fills in.
    let info = unsafe {
        let mut info: SYSTEM_INFO = std::mem::zeroed();
        GetNativeSystemInfo(&mut info);
        info
    };
    // SAFETY: the processor-architecture view of the union is the one GetNativeSystemInfo fills in.
    arch_from_processor(unsafe { info.Anonymous.Anonymous.wProcessorArchitecture })
}

/// The update revision (`UBR`), when it can be read.
pub fn update_revision() -> Option<u32> {
    hklm_dword(CURRENT_VERSION, "UBR")
}

/// From `RtlGetVersion` (`wProductType`: 1 workstation, 2 domain controller, 3 server), UBR from
/// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, architecture from `GetNativeSystemInfo`. When the product
/// type cannot be read, report `DomainController` (the most restrictive answer: temporary-account modes refused).
pub fn os_info() -> OsInfo {
    // SAFETY: zero is a valid bit pattern for this plain-data struct.
    let mut info: OSVERSIONINFOEXW = unsafe { std::mem::zeroed() };
    info.dwOSVersionInfoSize = std::mem::size_of::<OSVERSIONINFOEXW>() as u32;
    // SAFETY: `info` is a properly sized OSVERSIONINFOEXW.
    let status = unsafe { RtlGetVersion(&mut info) };
    let ubr = hklm_dword(CURRENT_VERSION, "UBR").unwrap_or(0);
    let (build, product_type) = if status >= 0 {
        (
            format!(
                "{}.{}.{}.{}",
                info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber, ubr
            ),
            ProductType::from_raw(info.wProductType),
        )
    } else {
        ("0.0.0.0".to_string(), ProductType::DomainController)
    };
    OsInfo {
        build,
        product_type,
        arch: native_arch().to_string(),
    }
}

/// Windows Administrator protection is on: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
/// `TypeOfAdminApprovalMode` = 2 (D18).
pub fn admin_protection() -> bool {
    hklm_dword(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "TypeOfAdminApprovalMode",
    ) == Some(2)
}

/// Firmware strings that name a hypervisor or a cloud (compared case-insensitively as substrings).
const VM_MARKERS: &[&str] = &[
    "vmware",
    "virtualbox",
    "innotek",
    "qemu",
    "kvm",
    "xen",
    "parallels",
    "bochs",
    "virtual machine",
    "amazon ec2",
    "google compute engine",
    "openstack",
    "proxmox",
];

/// Whether any of the firmware strings names a virtual machine (pure). An empty list (nothing could be read)
/// answers `true`.
pub(crate) fn firmware_is_vm(strings: &[String]) -> bool {
    if strings.is_empty() {
        return true;
    }
    strings.iter().any(|s| {
        let s = s.to_ascii_lowercase();
        VM_MARKERS.iter().any(|m| s.contains(m))
    })
}

/// Whether this is a virtual machine, from the firmware strings in `HKLM\HARDWARE\DESCRIPTION\System\BIOS`
/// (`SystemManufacturer`, `SystemProductName`, `BIOSVendor`): VMware, VirtualBox, QEMU, KVM, Xen, Parallels,
/// Bochs, "Virtual Machine" (Hyper-V), Amazon EC2, Google Compute Engine, OpenStack, Proxmox. The CPUID hypervisor
/// bit is not used (it is set on physical machines with virtualization-based security). When the strings cannot be
/// read, answer `true` (offline grants are then refused on it unless policy allows virtual machines).
pub fn is_vm() -> bool {
    let strings: Vec<String> = ["SystemManufacturer", "SystemProductName", "BIOSVendor"]
        .iter()
        .filter_map(|name| hklm_string(r"HARDWARE\DESCRIPTION\System\BIOS", name))
        .filter(|s| !s.trim().is_empty())
        .collect();
    firmware_is_vm(&strings)
}

/// The computer's NetBIOS name (`GetComputerNameExW(ComputerNameNetBIOS)`).
pub fn computer_name() -> String {
    let mut buffer = [0u16; 64];
    let mut size = buffer.len() as u32;
    // SAFETY: the buffer and its length in characters are passed to the call.
    if unsafe { GetComputerNameExW(ComputerNameNetBIOS, buffer.as_mut_ptr(), &mut size) } == 0 {
        return String::new();
    }
    from_wide(&buffer[..(size as usize).min(buffer.len())])
}

// ------------------------------------------------------------------ security facts (capability report v2, WS4)

/// A registry DWORD as read: `Ok(None)` when the key or value does not exist, `Err` when it exists but could not be
/// read as a DWORD.
pub(crate) type Dword = Result<Option<u32>, ()>;

fn reg_dword(path: &str, name: &str) -> Dword {
    let key = match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(path, KEY_QUERY_VALUE | KEY_WOW64_64KEY) {
        Ok(key) => key,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    match key.get_value::<u32, _>(name) {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

const POLICIES_SYSTEM: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const POLICIES_CREDUI: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI";

/// The UAC facts from the four policy values (pure; Windows' defaults when a value is absent):
/// - `enabled`: `EnableLUA` not 0 (absent: on); unreadable: off.
/// - `user_prompt` from `ConsentPromptBehaviorUser`: 0 `deny`, 1 `credential_secure`, 3 `credential` (absent: 3);
///   anything else or unreadable: `unknown`.
/// - `secure_desktop`: `PromptOnSecureDesktop` not 0 (absent: on), or `credential_secure`, which always uses it;
///   unreadable: off.
/// - `enumerate_admins`: `CredUI\EnumerateAdministrators` is 1; unreadable: on.
pub(crate) fn uac_of(
    enable_lua: Dword,
    behavior_user: Dword,
    on_secure_desktop: Dword,
    enumerate_admins: Dword,
) -> UacFacts {
    let user_prompt = match behavior_user {
        Ok(Some(0)) => "deny",
        Ok(Some(1)) => "credential_secure",
        Ok(Some(3)) | Ok(None) => "credential",
        _ => "unknown",
    };
    UacFacts {
        enabled: matches!(enable_lua, Ok(None)) || matches!(enable_lua, Ok(Some(v)) if v != 0),
        user_prompt: user_prompt.into(),
        secure_desktop: user_prompt == "credential_secure"
            || matches!(on_secure_desktop, Ok(None))
            || matches!(on_secure_desktop, Ok(Some(v)) if v != 0),
        enumerate_admins: !matches!(enumerate_admins, Ok(None) | Ok(Some(0))),
    }
}

/// UAC as configured (see [`uac_of`]).
pub fn uac() -> UacFacts {
    uac_of(
        reg_dword(POLICIES_SYSTEM, "EnableLUA"),
        reg_dword(POLICIES_SYSTEM, "ConsentPromptBehaviorUser"),
        reg_dword(POLICIES_SYSTEM, "PromptOnSecureDesktop"),
        reg_dword(POLICIES_CREDUI, "EnumerateAdministrators"),
    )
}

/// Interactive sign-in limited to smart cards (`scforceoption` is 1). Unreadable counts as required.
pub fn smartcard_required() -> bool {
    !matches!(reg_dword(POLICIES_SYSTEM, "scforceoption"), Ok(None) | Ok(Some(0)))
}

/// `CODEINTEGRITY_OPTION_*` bits of `SYSTEM_CODEINTEGRITY_INFORMATION`.
mod ci {
    pub const UMCI_ENABLED: u32 = 0x04;
    pub const UMCI_AUDITMODE_ENABLED: u32 = 0x08;
    pub const HVCI_KMCI_ENABLED: u32 = 0x400;
}

/// App Control (user-mode code integrity) and memory integrity from the Code Integrity options (pure): user-mode code
/// integrity on is `enforced`, or `audit` in audit mode; off is `off`; unreadable is `unknown` and `None`.
pub(crate) fn ci_flags(options: Option<u32>) -> (&'static str, Option<bool>) {
    match options {
        None => ("unknown", None),
        Some(o) => {
            let app_control = match (o & ci::UMCI_ENABLED != 0, o & ci::UMCI_AUDITMODE_ENABLED != 0) {
                (false, _) => "off",
                (true, true) => "audit",
                (true, false) => "enforced",
            };
            (app_control, Some(o & ci::HVCI_KMCI_ENABLED != 0))
        }
    }
}

#[link(name = "ntdll", kind = "raw-dylib")]
extern "system" {
    fn NtQuerySystemInformation(class: i32, info: *mut core::ffi::c_void, length: u32, returned: *mut u32) -> i32;
}

/// `CodeIntegrityOptions` from `NtQuerySystemInformation(SystemCodeIntegrityInformation)`.
pub fn code_integrity_options() -> Option<u32> {
    /// `SystemCodeIntegrityInformation`.
    const CLASS: i32 = 103;
    #[repr(C)]
    struct Info {
        length: u32,
        options: u32,
    }
    let mut info = Info { length: 8, options: 0 };
    let mut returned = 0u32;
    // SAFETY: `info` is a properly sized and initialized SYSTEM_CODEINTEGRITY_INFORMATION.
    let status = unsafe {
        NtQuerySystemInformation(
            CLASS,
            (&mut info as *mut Info).cast(),
            std::mem::size_of::<Info>() as u32,
            &mut returned,
        )
    };
    (status >= 0).then_some(info.options)
}

/// One AppLocker rule collection: its `EnforcementMode` and how many rules it holds.
pub(crate) type Collection = (Dword, usize);

/// AppLocker's state from its rule collections (pure): a collection with rules enforces unless its enforcement mode
/// is 0 (audit only; an absent mode with rules present enforces); none with rules is `off`; unreadable is `unknown`.
pub(crate) fn applocker_of(collections: Result<Vec<Collection>, ()>) -> &'static str {
    let Ok(collections) = collections else {
        return "unknown";
    };
    let with_rules: Vec<&Dword> = collections
        .iter()
        .filter(|(_, rules)| *rules > 0)
        .map(|(mode, _)| mode)
        .collect();
    if with_rules.is_empty() {
        "off"
    } else if with_rules.iter().any(|mode| !matches!(mode, Ok(Some(0)))) {
        "enforced"
    } else {
        "audit"
    }
}

/// AppLocker's rule collections under `HKLM\SOFTWARE\Policies\Microsoft\Windows\SrpV2`.
pub fn applocker() -> &'static str {
    const SRPV2: &str = r"SOFTWARE\Policies\Microsoft\Windows\SrpV2";
    let read = || -> Result<Vec<Collection>, ()> {
        let root = match RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(SRPV2, KEY_READ | KEY_WOW64_64KEY) {
            Ok(key) => key,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err(()),
        };
        let mut out = Vec::new();
        for name in root.enum_keys().take(64) {
            let name = name.map_err(|_| ())?;
            let key = root
                .open_subkey_with_flags(&name, KEY_READ | KEY_WOW64_64KEY)
                .map_err(|_| ())?;
            let rules = key.enum_keys().take(100_000).count();
            let mode = reg_dword(&format!(r"{SRPV2}\{name}"), "EnforcementMode");
            out.push((mode, rules));
        }
        Ok(out)
    };
    applocker_of(read())
}

/// The join state (pure): `hybrid` when joined to both a domain and Entra ID, `domain`, `entra`, `workgroup`;
/// `unknown` when either could not be read.
pub(crate) fn join_of(domain: Option<bool>, entra: Option<bool>) -> &'static str {
    match (domain, entra) {
        (Some(true), Some(true)) => "hybrid",
        (Some(true), Some(false)) => "domain",
        (Some(false), Some(true)) => "entra",
        (Some(false), Some(false)) => "workgroup",
        _ => "unknown",
    }
}

/// Joined to an Active Directory domain (`NetGetJoinInformation` says `NetSetupDomainName`).
fn domain_joined() -> Option<bool> {
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        NetApiBufferFree, NetGetJoinInformation, NetSetupDomainName,
    };
    let mut name: *mut u16 = std::ptr::null_mut();
    let mut status = 0;
    // SAFETY: both out pointers are valid; the name buffer is freed with NetApiBufferFree.
    let rc = unsafe { NetGetJoinInformation(std::ptr::null(), &mut name, &mut status) };
    if !name.is_null() {
        // SAFETY: allocated by NetGetJoinInformation.
        unsafe { NetApiBufferFree(name.cast()) };
    }
    (rc == 0).then_some(status == NetSetupDomainName)
}

/// Joined to Entra ID as a device (`NetGetAadJoinInformation` says `DSREG_DEVICE_JOIN`; a registered work account,
/// `DSREG_WORKPLACE_JOIN`, is not a join).
fn entra_joined() -> Option<bool> {
    use windows_sys::Win32::NetworkManagement::NetManagement::{
        NetFreeAadJoinInformation, NetGetAadJoinInformation, DSREG_DEVICE_JOIN, DSREG_JOIN_INFO,
    };
    let mut info: *mut DSREG_JOIN_INFO = std::ptr::null_mut();
    // SAFETY: the out pointer is valid; the result is freed with NetFreeAadJoinInformation.
    let hr = unsafe { NetGetAadJoinInformation(std::ptr::null(), &mut info) };
    if hr < 0 {
        return None;
    }
    if info.is_null() {
        return Some(false);
    }
    // SAFETY: a valid DSREG_JOIN_INFO from the call above, freed once.
    let joined = unsafe { (*info).joinType == DSREG_DEVICE_JOIN };
    unsafe { NetFreeAadJoinInformation(info) };
    Some(joined)
}

/// The device's join state (see [`join_of`]).
pub fn join() -> &'static str {
    join_of(domain_joined(), entra_joined())
}

/// The SIDs a temporary account holds at an interactive sign-in: Everyone, Authenticated Users, Local account, Local
/// account and member of Administrators, Administrators, Users, Interactive, Local, Console logon.
const TEMP_ACCOUNT_SIDS: &[&str] = &[
    "S-1-1-0",
    "S-1-5-11",
    "S-1-5-113",
    "S-1-5-114",
    "S-1-5-32-544",
    "S-1-5-32-545",
    "S-1-5-4",
    "S-1-2-0",
    "S-1-2-1",
];

/// Whether a temporary account may sign in interactively (pure), from the holders of `SeInteractiveLogonRight` and
/// `SeDenyInteractiveLogonRight`: a denial for any of its SIDs wins, then a grant to any of them; no grant is
/// `denied`; a list that could not be read is `unknown`.
pub(crate) fn interactive_allowed(granted: Option<&[String]>, denied: Option<&[String]>) -> &'static str {
    let (Some(granted), Some(denied)) = (granted, denied) else {
        return "unknown";
    };
    let holds = |list: &[String]| {
        list.iter()
            .any(|sid| TEMP_ACCOUNT_SIDS.iter().any(|t| t.eq_ignore_ascii_case(sid)))
    };
    if holds(denied) {
        "denied"
    } else if holds(granted) {
        "allowed"
    } else {
        "denied"
    }
}

/// The SIDs holding a user right (`LsaEnumerateAccountsWithUserRight`). `None` when they could not be read.
fn right_holders(right: &str) -> Option<Vec<String>> {
    use windows_sys::Win32::Foundation::STATUS_NO_MORE_ENTRIES;
    use windows_sys::Win32::Security::Authentication::Identity::{
        LsaClose, LsaEnumerateAccountsWithUserRight, LsaFreeMemory, LsaOpenPolicy, LSA_ENUMERATION_INFORMATION,
        LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING, POLICY_LOOKUP_NAMES, POLICY_VIEW_LOCAL_INFORMATION,
    };
    let attributes = LSA_OBJECT_ATTRIBUTES::default();
    let mut policy = 0isize;
    // SAFETY: valid object attributes and out handle; the handle is closed below.
    let status = unsafe {
        LsaOpenPolicy(
            std::ptr::null(),
            &attributes,
            (POLICY_LOOKUP_NAMES | POLICY_VIEW_LOCAL_INFORMATION) as u32,
            &mut policy,
        )
    };
    if status < 0 {
        return None;
    }
    let mut name = super::wide(right);
    name.pop(); // no terminating NUL in a counted string
    let text = LSA_UNICODE_STRING {
        Length: (name.len() * 2) as u16,
        MaximumLength: (name.len() * 2) as u16,
        Buffer: name.as_mut_ptr(),
    };
    let mut buffer: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: `policy` is open; `text` points into `name`, alive for the call; the buffer is freed below.
    let status = unsafe { LsaEnumerateAccountsWithUserRight(policy, &text, &mut buffer, &mut count) };
    let result = if status == STATUS_NO_MORE_ENTRIES {
        Some(Vec::new())
    } else if status < 0 || (buffer.is_null() && count > 0) {
        None
    } else {
        let entries = buffer as *const LSA_ENUMERATION_INFORMATION;
        // A list longer than this is not read in part: unknown.
        (count <= 4096)
            .then(|| {
                (0..count as usize)
                    // SAFETY: the call returned `count` entries; each SID lives in the buffer until it is freed below.
                    .map(|i| unsafe { super::fs::sid_to_string((*entries.add(i)).Sid) }.ok())
                    .collect::<Option<Vec<String>>>()
            })
            .flatten()
    };
    // SAFETY: freed and closed once.
    unsafe {
        if !buffer.is_null() {
            LsaFreeMemory(buffer);
        }
        LsaClose(policy);
    }
    result
}

/// Whether a temporary account may sign in interactively here (see [`interactive_allowed`]).
pub fn temp_account_interactive() -> &'static str {
    let granted = right_holders("SeInteractiveLogonRight");
    let denied = right_holders("SeDenyInteractiveLogonRight");
    interactive_allowed(granted.as_deref(), denied.as_deref())
}

/// The Windows feature release (pure): `DisplayVersion` when it has the form `24H2`, else from the build number for
/// the builds this broker knows; otherwise `None`.
pub(crate) fn feature_release_of(display_version: Option<&str>, build: u32) -> Option<String> {
    if let Some(v) = display_version {
        let b = v.as_bytes();
        if b.len() == 4 && b[0].is_ascii_digit() && b[1].is_ascii_digit() && b[2] == b'H' && matches!(b[3], b'1' | b'2')
        {
            return Some(v.to_string());
        }
    }
    let known = match build {
        26300 => "26H2",
        26200 => "25H2",
        26100 => "24H2",
        22631 => "23H2",
        22621 => "22H2",
        22000 => "21H2",
        19045 => "22H2",
        19044 => "21H2",
        _ => return None,
    };
    Some(known.into())
}

/// The feature release of this Windows (see [`feature_release_of`]).
pub fn feature_release(build: &str) -> Option<String> {
    let number = build.split('.').nth(2).and_then(|b| b.parse().ok()).unwrap_or(0);
    feature_release_of(hklm_string(CURRENT_VERSION, "DisplayVersion").as_deref(), number)
}

/// Whether the Local Security Authority runs as a protected process (`lsass.exe` with a protection level). `None`
/// when it could not be found or asked.
pub fn lsa_protection(processes: &[super::procs::ProcInfo]) -> Option<bool> {
    use windows_sys::Win32::System::Threading::{
        GetProcessInformation, OpenProcess, ProcessProtectionLevelInfo, PROCESS_PROTECTION_LEVEL_INFORMATION,
        PROCESS_QUERY_LIMITED_INFORMATION, PROTECTION_LEVEL_NONE,
    };
    let lsass = processes.iter().find(|p| {
        p.session_id == 0
            && p.image.as_ref().is_some_and(|i| {
                i.to_string_lossy()
                    .to_ascii_lowercase()
                    .ends_with(r"\system32\lsass.exe")
            })
    })?;
    // SAFETY: plain OpenProcess; the handle is owned by `Handle`.
    let process =
        super::Handle::checked(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, lsass.pid) }).ok()?;
    let mut info = PROCESS_PROTECTION_LEVEL_INFORMATION { ProtectionLevel: 0 };
    // SAFETY: `info` is the structure this class fills in, with its size.
    let ok = unsafe {
        GetProcessInformation(
            process.raw(),
            ProcessProtectionLevelInfo,
            (&mut info as *mut PROCESS_PROTECTION_LEVEL_INFORMATION).cast(),
            std::mem::size_of::<PROCESS_PROTECTION_LEVEL_INFORMATION>() as u32,
        )
    };
    (ok != 0).then_some(info.ProtectionLevel != PROTECTION_LEVEL_NONE)
}

/// Whether Credential Guard runs: the isolated LSA process (`LsaIso.exe`) is there. `None` when processes could not
/// be listed.
pub fn credential_guard(processes: Option<&[super::procs::ProcInfo]>) -> Option<bool> {
    processes.map(|list| {
        list.iter().any(|p| {
            p.session_id == 0
                && p.image.as_ref().is_some_and(|i| {
                    i.to_string_lossy()
                        .to_ascii_lowercase()
                        .ends_with(r"\system32\lsaiso.exe")
                })
        })
    })
}

/// One registered credential provider or filter.
#[derive(Debug, Clone)]
pub struct ProviderEntry {
    /// The class ID, as registered (`{...}`).
    pub clsid: String,
    /// Its `InprocServer32` default value, with `%SystemRoot%`/`%windir%` expanded; `None` when absent.
    pub dll: Option<String>,
    /// `Disabled` is 1 under its provider key: LogonUI does not load it.
    pub disabled: bool,
    /// Nothing on this device says which program the class is, so Windows has nothing to load for it: an entry left
    /// behind by something that is gone. False whenever that could not be read.
    pub loads_nothing: bool,
}

/// Whether a class has no program at all: no `InprocServer32` with a default value, no handler, no other class that
/// stands in for it (`TreatAs`), and no app package that brings it. Only "not found" counts; any other answer may hide
/// a program.
fn loads_nothing(classes: &RegKey, clsid: &str) -> bool {
    let missing = |e: std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    let open = |path: String| classes.open_subkey_with_flags(path, KEY_QUERY_VALUE | KEY_WOW64_64KEY);
    let no_server = match open(format!(r"CLSID\{clsid}\InprocServer32")) {
        Ok(key) => key.get_raw_value("").is_err_and(missing),
        Err(e) => missing(e),
    };
    no_server
        && [
            format!(r"CLSID\{clsid}\InprocHandler32"),
            format!(r"CLSID\{clsid}\TreatAs"),
            format!(r"PackagedCom\ClassIndex\{clsid}"),
        ]
        .into_iter()
        .all(|path| open(path).is_err_and(missing))
}

const AUTHENTICATION: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication";

/// The credential providers (`which` = `Credential Providers`) or filters (`Credential Provider Filters`) registered
/// under `HKLM\...\Authentication`, at most 256. An error when the list exists but could not be read.
pub fn credential_provider_entries(which: &str) -> std::io::Result<Vec<ProviderEntry>> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let root = match hklm.open_subkey_with_flags(format!(r"{AUTHENTICATION}\{which}"), KEY_READ | KEY_WOW64_64KEY) {
        Ok(key) => key,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let classes = hklm.open_subkey_with_flags(r"SOFTWARE\Classes", KEY_READ | KEY_WOW64_64KEY);
    let mut out = Vec::new();
    for clsid in root.enum_keys().take(256) {
        let clsid = clsid?;
        let disabled = root
            .open_subkey_with_flags(&clsid, KEY_QUERY_VALUE | KEY_WOW64_64KEY)
            .and_then(|k| k.get_value::<u32, _>("Disabled"))
            .is_ok_and(|v| v == 1);
        let dll = hklm
            .open_subkey_with_flags(
                format!(r"SOFTWARE\Classes\CLSID\{clsid}\InprocServer32"),
                KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            )
            .and_then(|k| k.get_value::<String, _>(""))
            .ok()
            .map(|raw| expand_system_root(&raw, &system_root));
        let loads_nothing = dll.is_none() && classes.as_ref().is_ok_and(|c| loads_nothing(c, &clsid));
        out.push(ProviderEntry {
            clsid,
            dll,
            disabled,
            loads_nothing,
        });
    }
    Ok(out)
}

/// Expands a leading `%SystemRoot%` or `%windir%` (any case) and strips surrounding quotes (pure). Other variables
/// stay as they are, so such a path is never taken for a Windows file.
pub(crate) fn expand_system_root(raw: &str, system_root: &str) -> String {
    let raw = raw.trim().trim_matches('"');
    for var in ["%systemroot%", "%windir%"] {
        if raw.len() >= var.len() && raw[..var.len()].eq_ignore_ascii_case(var) {
            return format!("{system_root}{}", &raw[var.len()..]);
        }
    }
    raw.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a class without any program loads nothing: a DLL, a handler, a class that stands in for it, or an app
    /// package each make it a real add-on again.
    #[test]
    fn a_class_without_a_program_loads_nothing() {
        const CLSID: &str = "{2D8B3101-E025-480D-917C-835522C7F628}";
        let name = format!(r"Software\itkj-test-classes-{}", std::process::id());
        let hkcu = RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
        let _ = hkcu.delete_subkey_all(&name);
        let (classes, _) = hkcu.create_subkey(&name).unwrap();
        let mut seen = vec![("no class at all", loads_nothing(&classes, CLSID))];
        let (server, _) = classes.create_subkey(format!(r"CLSID\{CLSID}\InprocServer32")).unwrap();
        seen.push(("a server key without a DLL", loads_nothing(&classes, CLSID)));
        server.set_value("", &r"C:\x\provider.dll").unwrap();
        let with_dll = loads_nothing(&classes, CLSID);
        server.set_value("", &1u32).unwrap();
        let unreadable = loads_nothing(&classes, CLSID);
        server.delete_value("").unwrap();
        let mut others = Vec::new();
        for path in [
            format!(r"CLSID\{CLSID}\InprocHandler32"),
            format!(r"CLSID\{CLSID}\TreatAs"),
            format!(r"PackagedCom\ClassIndex\{CLSID}"),
        ] {
            classes.create_subkey(&path).unwrap();
            others.push((path.clone(), loads_nothing(&classes, CLSID)));
            classes.delete_subkey_all(&path).unwrap();
        }
        seen.push(("all removed again", loads_nothing(&classes, CLSID)));
        hkcu.delete_subkey_all(&name).unwrap();
        assert!(seen.iter().all(|(_, nothing)| *nothing), "{seen:?}");
        assert!(!with_dll && !unreadable, "{with_dll} {unreadable}");
        assert!(others.iter().all(|(_, nothing)| !nothing), "{others:?}");
    }

    #[test]
    fn product_types_map_and_fail_closed() {
        assert_eq!(ProductType::from_raw(1), ProductType::Workstation);
        assert_eq!(ProductType::from_raw(2), ProductType::DomainController);
        assert_eq!(ProductType::from_raw(3), ProductType::Server);
        assert_eq!(ProductType::from_raw(0), ProductType::DomainController);
        assert_eq!(ProductType::from_raw(9), ProductType::DomainController);
    }

    #[test]
    fn architectures_map() {
        assert_eq!(arch_from_machine(0x8664), Some("x64"));
        assert_eq!(arch_from_machine(0xaa64), Some("arm64"));
        assert_eq!(arch_from_machine(0x014c), Some("x86"));
        assert_eq!(arch_from_machine(0), None);
        assert_eq!(arch_from_processor(9), "x64");
        assert_eq!(arch_from_processor(12), "arm64");
    }

    #[test]
    fn firmware_strings_name_virtual_machines() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(firmware_is_vm(&s(&[
            "Microsoft Corporation",
            "Virtual Machine",
            "Microsoft Corporation"
        ])));
        assert!(firmware_is_vm(&s(&["VMware, Inc.", "VMware20,1", "VMware, Inc."])));
        assert!(firmware_is_vm(&s(&["innotek GmbH", "VirtualBox", "innotek GmbH"])));
        assert!(firmware_is_vm(&s(&[
            "QEMU",
            "Standard PC (Q35 + ICH9, 2009)",
            "SeaBIOS"
        ])));
        assert!(firmware_is_vm(&s(&["Amazon EC2", "m5.large", "Amazon EC2"])));
        assert!(firmware_is_vm(&s(&["Google", "Google Compute Engine", "Google"])));
        assert!(firmware_is_vm(&s(&["Proxmox distribution of EDK II"])));
        assert!(!firmware_is_vm(&s(&["Dell Inc.", "Latitude 7440", "Dell Inc."])));
        assert!(!firmware_is_vm(&s(&[
            "Microsoft Corporation",
            "Surface Laptop 5",
            "Microsoft Corporation"
        ])));
        assert!(firmware_is_vm(&[]), "unreadable firmware counts as a virtual machine");
    }

    #[test]
    fn os_facts_are_read() {
        let info = os_info();
        assert!(info.build.starts_with("10.0."), "{}", info.build);
        assert_eq!(info.build.split('.').count(), 4);
        assert!(["x64", "arm64", "x86"].contains(&info.arch.as_str()), "{}", info.arch);
        let name = computer_name();
        assert!(!name.is_empty() && name.len() <= 15, "{name}");
        let _ = admin_protection();
        let _ = is_vm();
    }
}
