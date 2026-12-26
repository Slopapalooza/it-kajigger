//! The real machine for the stage 2 types (Windows, protocol sections 16.6 to 16.17) and for 16.41: places that
//! are not registry values (time zone, power, local accounts, password policy, features, services, tasks), the time service, and what the
//! device is (edition, domain role, start time, power hardware).
//!
//! Tools (`tzutil`, `powercfg`, `w32tm`, `secedit`, `dism`, `schtasks`) run from System32 only, with fixed arguments built here.

use std::ffi::c_void;
use std::io;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetLocalGroupGetInfo, NetLocalGroupGetMembers, NetUserEnum, NetUserGetInfo, NetUserModalsGet,
    NetUserModalsSet, NetUserSetInfo, FILTER_NORMAL_ACCOUNT, LOCALGROUP_MEMBERS_INFO_2, MAX_PREFERRED_LENGTH,
    UF_ACCOUNTDISABLE, USER_INFO_0, USER_INFO_1008, USER_INFO_20, USER_INFO_24, USER_MODALS_INFO_0, USER_MODALS_INFO_3,
};
use winreg::enums::*;
use winreg::RegKey;

use super::sys::{Account, Place, PowerCaps};
use crate::platform::win::wide;

/// `TIMEQ_FOREVER`: never (password age, lockout duration).
const FOREVER: u32 = u32::MAX;
/// DISM: the feature name is not known.
const DISM_UNKNOWN_FEATURE: i32 = 0x800F080Cu32 as i32;
/// A tool's own limit; features may download (16.17).
const TOOL_SECONDS: u64 = 300;
const DISM_SECONDS: u64 = 3600;
const TASK_SECONDS: u64 = 60;

fn hklm(path: &str) -> io::Result<RegKey> {
    RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY)
}

fn other(text: impl Into<String>) -> io::Error {
    io::Error::other(text.into())
}

fn win32(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

/// Runs a System32 tool and returns its exit code (`None` on timeout) and its output.
pub fn tool(name: &str, args: &[String], seconds: u64) -> io::Result<(Option<i32>, String)> {
    let program = crate::platform::win::system_dir().join(name);
    let cmd = crate::proc::Command::new(program).args(args.iter().cloned()).merged();
    let handle = tokio::runtime::Handle::try_current().map_err(|_| other("no runtime to run tools on"))?;
    let captured = handle.block_on(crate::proc::capture(cmd, Duration::from_secs(seconds), 256 * 1024))?;
    Ok((captured.exit_code, captured.stdout_text()))
}

fn last_lines(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    lines[lines.len().saturating_sub(n)..].join(" ")
}

fn tool_ok(name: &str, args: &[String]) -> io::Result<()> {
    match tool(name, args, TOOL_SECONDS)? {
        (Some(0), _) => Ok(()),
        (Some(code), out) => Err(other(format!("{name} ended with {code}: {}", last_lines(&out, 2)))),
        (None, _) => Err(other(format!("{name} did not finish in time"))),
    }
}

// ------------------------------------------------------------------------------------------------ the device

pub fn edition() -> String {
    hklm(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
        .and_then(|k| k.get_value::<String, _>("EditionID"))
        .unwrap_or_default()
}

pub fn domain_controller() -> bool {
    hklm(r"SYSTEM\CurrentControlSet\Control\ProductOptions")
        .and_then(|k| k.get_value::<String, _>("ProductType"))
        .is_ok_and(|t| t.eq_ignore_ascii_case("LanmanNT"))
}

pub fn ad_joined() -> bool {
    use windows_sys::Win32::NetworkManagement::NetManagement::{NetGetJoinInformation, NetSetupDomainName};
    let mut name = null_mut();
    let mut status = 0;
    // SAFETY: out pointers are valid; the buffer is freed with NetApiBufferFree.
    unsafe {
        let r = NetGetJoinInformation(null(), &mut name, &mut status);
        if !name.is_null() {
            NetApiBufferFree(name as *const c_void);
        }
        r == 0 && status == NetSetupDomainName
    }
}

/// Windows' boot counter (`BootId` under `Session Manager\Memory Management\PrefetchParameters`), which rises at
/// every start of Windows. Unlike "now minus uptime" it does not move when the clock is set, so a time resync never
/// passes for a restart. 0 when it cannot be read.
pub fn boot_id() -> i64 {
    hklm(r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters")
        .and_then(|k| k.get_value::<u32, _>("BootId"))
        .map(i64::from)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------------------------------- places

pub fn place_read(place: &Place, tmp: &Path) -> io::Result<Option<Value>> {
    match place {
        Place::TimeZone => Ok(Some(json!(time_zone()))),
        Place::PowerPlan => Ok(Some(json!(guid_text(&active_scheme()?)))),
        Place::PowerValue {
            scheme,
            subgroup,
            setting,
            ac,
        } => power_read(scheme, subgroup, setting, *ac),
        Place::Hibernate => Ok(Some(json!(hiber_file_present()?))),
        Place::AccountName { rid } => Ok(account(*rid)?.map(|a| json!(a.name))),
        Place::AccountDisabled { rid } => Ok(account(*rid)?.map(|a| json!(a.disabled))),
        Place::PasswordPolicy { field } if field == "complexity" => Ok(Some(json!(complexity_read(tmp)?))),
        Place::PasswordPolicy { field } => Ok(Some(json!(modal_read(field)?))),
        Place::Feature { name } => feature_read(name),
        Place::Service { name } => service_read(name),
        Place::Task { path } => task_read(path),
    }
}

pub fn place_write(place: &Place, value: &Value, tmp: &Path) -> io::Result<bool> {
    match place {
        Place::TimeZone => {
            let id = value.as_str().ok_or_else(|| other("a time zone ID is text"))?;
            if !kajigger_common::configs::time_zone_id_ok(id) {
                return Err(other("not a time zone ID"));
            }
            tool_ok("tzutil.exe", &["/s".into(), id.into()])?;
            Ok(false)
        }
        Place::PowerPlan => {
            let g = value
                .as_str()
                .and_then(parse_guid)
                .ok_or_else(|| other("a power plan is a GUID"))?;
            // SAFETY: a valid GUID.
            let r = unsafe { windows_sys::Win32::System::Power::PowerSetActiveScheme(null_mut(), &g) };
            if r != 0 {
                return Err(win32(r));
            }
            Ok(false)
        }
        Place::PowerValue {
            scheme,
            subgroup,
            setting,
            ac,
        } => {
            let v = value
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| other("a power value is a number"))?;
            power_write(scheme, subgroup, setting, *ac, v)?;
            Ok(false)
        }
        Place::Hibernate => {
            let on = value.as_bool().ok_or_else(|| other("hibernation is on or off"))?;
            tool_ok(
                "powercfg.exe",
                &["/hibernate".into(), if on { "on" } else { "off" }.into()],
            )?;
            Ok(false)
        }
        Place::AccountName { rid } => {
            let new = value.as_str().ok_or_else(|| other("an account name is text"))?;
            if !kajigger_common::configs::account_name_ok(new) {
                return Err(other("not an account name Windows accepts"));
            }
            let acc = account(*rid)?.ok_or_else(|| other("the account is not on this device"))?;
            let name_w = wide(new);
            let info = USER_INFO_0 {
                usri0_name: name_w.as_ptr() as *mut u16,
            };
            let old = wide(&acc.name);
            // SAFETY: valid NUL-terminated strings that outlive the call.
            let r = unsafe { NetUserSetInfo(null(), old.as_ptr(), 0, &info as *const _ as *const u8, null_mut()) };
            if r != 0 {
                return Err(win32(r));
            }
            Ok(false)
        }
        Place::AccountDisabled { rid } => {
            let off = value.as_bool().ok_or_else(|| other("disabled is true or false"))?;
            let (name, flags) = local_users()?
                .into_iter()
                .find(|(_, _, id)| id == rid)
                .map(|(n, f, _)| (n, f))
                .ok_or_else(|| other("the account is not on this device"))?;
            let info = USER_INFO_1008 {
                usri1008_flags: if off {
                    flags | UF_ACCOUNTDISABLE
                } else {
                    flags & !UF_ACCOUNTDISABLE
                },
            };
            let w = wide(&name);
            // SAFETY: a valid name and structure that outlive the call.
            let r = unsafe { NetUserSetInfo(null(), w.as_ptr(), 1008, &info as *const _ as *const u8, null_mut()) };
            if r != 0 {
                return Err(win32(r));
            }
            Ok(false)
        }
        Place::PasswordPolicy { field } if field == "complexity" => {
            complexity_write(tmp, value.as_u64() == Some(1))?;
            Ok(false)
        }
        Place::PasswordPolicy { field } => {
            let v = value
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| other("a policy value is a number"))?;
            modal_write(field, v)?;
            Ok(false)
        }
        Place::Feature { name } => feature_write(name, value.as_str() == Some("enabled")),
        Place::Service { name } => {
            let startup = value
                .get("startup")
                .and_then(Value::as_str)
                .and_then(kajigger_common::configs::Startup::parse)
                .ok_or_else(|| other("a service start type is needed"))?;
            service_write(name, startup)?;
            Ok(false)
        }
        Place::Task { path } => {
            task_write(path, value.as_bool().ok_or_else(|| other("a task is on or off"))?)?;
            Ok(false)
        }
    }
}

// ------------------------------------------------------------------------------------------ scheduled tasks

/// Whether Windows may run a scheduled task; `None` when this Windows does not have it.
fn task_read(path: &str) -> io::Result<Option<Value>> {
    // `schtasks` ends the same way for a task that is not there and one it cannot read, and the scheduler's list in the
    // registry keeps entries of tasks Windows has removed. Every task has a file, which only says that it is there:
    // users can put files in some of these folders, so what the task is comes from the scheduler.
    let file = crate::platform::win::system_dir()
        .join("Tasks")
        .join(path.trim_start_matches('\\'));
    if std::fs::symlink_metadata(file).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        return Ok(None);
    }
    let args = ["/Query", "/TN", path, "/XML"].map(String::from);
    match tool("schtasks.exe", &args, TASK_SECONDS)? {
        (Some(0), xml) => match task_enabled(&xml) {
            Some(on) => Ok(Some(json!(on))),
            None => Err(other("schtasks.exe did not answer with a task")),
        },
        (Some(code), out) => Err(other(format!("schtasks.exe ended with {code}: {}", last_lines(&out, 2)))),
        (None, _) => Err(other("schtasks.exe did not finish in time")),
    }
}

/// A task's own switch in its XML, which leaves it out when it is on. Triggers have one of the same name.
fn task_enabled(xml: &str) -> Option<bool> {
    if !xml.contains("</Task>") {
        return None;
    }
    let settings = xml
        .split_once("<Settings>")
        .and_then(|(_, rest)| rest.split_once("</Settings>"))
        .map_or("", |(s, _)| s);
    Some(!settings.contains("<Enabled>false</Enabled>"))
}

fn task_write(path: &str, on: bool) -> io::Result<()> {
    let switch = if on { "/ENABLE" } else { "/DISABLE" };
    let args = ["/Change", "/TN", path, switch].map(String::from);
    match tool("schtasks.exe", &args, TASK_SECONDS)? {
        (Some(0), _) => {}
        (Some(code), out) => return Err(other(format!("schtasks.exe ended with {code}: {}", last_lines(&out, 2)))),
        (None, _) => return Err(other("schtasks.exe did not finish in time")),
    }
    if !on {
        // A run already under way is what loads the device. This fails when there is none, which is fine.
        let _ = tool("schtasks.exe", &["/End", "/TN", path].map(String::from), TASK_SECONDS);
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------- time zone

fn time_zone() -> String {
    use windows_sys::Win32::System::Time::{GetDynamicTimeZoneInformation, DYNAMIC_TIME_ZONE_INFORMATION};
    // SAFETY: a zeroed plain structure Windows fills in.
    let mut info: DYNAMIC_TIME_ZONE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out pointer.
    unsafe { GetDynamicTimeZoneInformation(&mut info) };
    let end = info
        .TimeZoneKeyName
        .iter()
        .position(|c| *c == 0)
        .unwrap_or(info.TimeZoneKeyName.len());
    String::from_utf16_lossy(&info.TimeZoneKeyName[..end])
}

// ---------------------------------------------------------------------------------------------------- power

fn guid_text(g: &GUID) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7]
    )
}

fn parse_guid(s: &str) -> Option<GUID> {
    let s = s.trim_matches(|c| c == '{' || c == '}');
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) || s.len() != 36 {
        return None;
    }
    let n = |a: usize, b: usize| u64::from_str_radix(&hex[a..b], 16).ok();
    let mut data4 = [0u8; 8];
    for (i, d) in data4.iter_mut().enumerate() {
        *d = n(16 + i * 2, 18 + i * 2)? as u8;
    }
    Some(GUID {
        data1: n(0, 8)? as u32,
        data2: n(8, 12)? as u16,
        data3: n(12, 16)? as u16,
        data4,
    })
}

fn active_scheme() -> io::Result<GUID> {
    let mut p: *mut GUID = null_mut();
    // SAFETY: Windows allocates the GUID; it is copied and freed with LocalFree.
    unsafe {
        let r = windows_sys::Win32::System::Power::PowerGetActiveScheme(null_mut(), &mut p);
        if r != 0 || p.is_null() {
            return Err(win32(r));
        }
        let g = *p;
        LocalFree(p as *mut c_void);
        Ok(g)
    }
}

fn power_read(scheme: &str, subgroup: &str, setting: &str, ac: bool) -> io::Result<Option<Value>> {
    use windows_sys::Win32::System::Power::{PowerReadACValueIndex, PowerReadDCValueIndex};
    let (scheme, sub, set) = (parse_guid(scheme), parse_guid(subgroup), parse_guid(setting));
    let (Some(scheme), Some(sub), Some(set)) = (scheme, sub, set) else {
        return Err(other("not a power setting GUID"));
    };
    let mut v = 0u32;
    // SAFETY: valid GUIDs and an out pointer.
    let r = unsafe {
        if ac {
            PowerReadACValueIndex(null_mut(), &scheme, &sub, &set, &mut v)
        } else {
            PowerReadDCValueIndex(null_mut(), &scheme, &sub, &set, &mut v)
        }
    };
    match r {
        0 => Ok(Some(json!(v))),
        2 => Ok(None),
        e => Err(win32(e)),
    }
}

fn power_write(scheme: &str, subgroup: &str, setting: &str, ac: bool, v: u32) -> io::Result<()> {
    use windows_sys::Win32::System::Power::{PowerSetActiveScheme, PowerWriteACValueIndex, PowerWriteDCValueIndex};
    let (scheme, sub, set) = (parse_guid(scheme), parse_guid(subgroup), parse_guid(setting));
    let (Some(scheme), Some(sub), Some(set)) = (scheme, sub, set) else {
        return Err(other("not a power setting GUID"));
    };
    // SAFETY: valid GUIDs.
    let r = unsafe {
        if ac {
            PowerWriteACValueIndex(null_mut(), &scheme, &sub, &set, v)
        } else {
            PowerWriteDCValueIndex(null_mut(), &scheme, &sub, &set, v)
        }
    };
    if r != 0 {
        return Err(win32(r));
    }
    // The active plan takes a changed value when it is set active again; another plan is left inactive.
    let active = active_scheme()?;
    if guid_text(&active) != guid_text(&scheme) {
        return Ok(());
    }
    // SAFETY: a valid GUID.
    let r = unsafe { PowerSetActiveScheme(null_mut(), &scheme) };
    if r != 0 {
        return Err(win32(r));
    }
    Ok(())
}

pub fn power_scheme_exists(guid: &str) -> bool {
    use windows_sys::Win32::System::Power::{PowerEnumerate, ACCESS_SCHEME};
    let Some(want) = parse_guid(guid) else { return false };
    for index in 0..64 {
        let mut g: GUID = GUID {
            data1: 0,
            data2: 0,
            data3: 0,
            data4: [0; 8],
        };
        let mut size = std::mem::size_of::<GUID>() as u32;
        // SAFETY: the buffer is one GUID, `size` says so.
        let r = unsafe {
            PowerEnumerate(
                null_mut(),
                null(),
                null(),
                ACCESS_SCHEME,
                index,
                &mut g as *mut GUID as *mut u8,
                &mut size,
            )
        };
        if r != 0 {
            return false;
        }
        if g.data1 == want.data1 && g.data2 == want.data2 && g.data3 == want.data3 && g.data4 == want.data4 {
            return true;
        }
    }
    false
}

/// Whether hibernation is on: `SYSTEM_POWER_CAPABILITIES.HiberFilePresent`, the state Windows acts on (16.9). The
/// `HibernateEnabled` value is not used: it is often absent, and then Windows' own default decides.
fn hiber_file_present() -> io::Result<bool> {
    use windows_sys::Win32::System::Power::{GetPwrCapabilities, SYSTEM_POWER_CAPABILITIES};
    // SAFETY: a zeroed plain structure Windows fills in.
    let mut c: SYSTEM_POWER_CAPABILITIES = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out pointer.
    if unsafe { GetPwrCapabilities(&mut c) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(c.HiberFilePresent != 0)
}

pub fn power_caps() -> PowerCaps {
    use windows_sys::Win32::System::Power::{GetPwrCapabilities, SYSTEM_POWER_CAPABILITIES};
    // SAFETY: a zeroed plain structure Windows fills in.
    let mut c: SYSTEM_POWER_CAPABILITIES = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out pointer.
    if unsafe { GetPwrCapabilities(&mut c) } == 0 {
        return PowerCaps::default();
    }
    PowerCaps {
        battery: c.SystemBatteriesPresent != 0,
        lid: c.LidPresent != 0,
        hibernate: c.SystemS4 != 0,
    }
}

// ------------------------------------------------------------------------------------------------- accounts

fn pwstr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: a NUL-terminated string Windows returned.
    unsafe {
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }
}

/// Local accounts: name, flags, RID.
fn local_users() -> io::Result<Vec<(String, u32, u32)>> {
    let mut buf: *mut u8 = null_mut();
    let (mut read, mut total, mut resume) = (0u32, 0u32, 0u32);
    // SAFETY: Windows allocates the buffer; it is freed below.
    let r = unsafe {
        NetUserEnum(
            null(),
            20,
            FILTER_NORMAL_ACCOUNT,
            &mut buf,
            MAX_PREFERRED_LENGTH,
            &mut read,
            &mut total,
            &mut resume,
        )
    };
    if r != 0 {
        if !buf.is_null() {
            // SAFETY: allocated by NetUserEnum.
            unsafe { NetApiBufferFree(buf as *const c_void) };
        }
        return Err(win32(r));
    }
    let mut out = Vec::new();
    // SAFETY: `read` entries of USER_INFO_20.
    unsafe {
        let list = std::slice::from_raw_parts(buf as *const USER_INFO_20, read as usize);
        for u in list {
            out.push((pwstr(u.usri20_name), u.usri20_flags, u.usri20_user_id));
        }
        NetApiBufferFree(buf as *const c_void);
    }
    Ok(out)
}

pub fn account(rid: u32) -> io::Result<Option<Account>> {
    Ok(local_users()?
        .into_iter()
        .find(|(_, _, id)| *id == rid)
        .map(|(name, flags, _)| Account {
            name,
            disabled: flags & UF_ACCOUNTDISABLE != 0,
        }))
}

pub fn name_taken(name: &str) -> io::Result<bool> {
    let w = wide(name);
    for group in [false, true] {
        let mut buf: *mut u8 = null_mut();
        // SAFETY: a valid name; the buffer is freed below.
        let r = unsafe {
            if group {
                NetLocalGroupGetInfo(null(), w.as_ptr(), 0, &mut buf)
            } else {
                NetUserGetInfo(null(), w.as_ptr(), 0, &mut buf)
            }
        };
        if !buf.is_null() {
            // SAFETY: allocated by the call.
            unsafe { NetApiBufferFree(buf as *const c_void) };
        }
        match r {
            0 => return Ok(true),
            // NERR_UserNotFound, NERR_GroupNotFound, ERROR_NO_SUCH_ALIAS.
            2221 | 2220 | 1376 => {}
            e => return Err(win32(e)),
        }
    }
    Ok(false)
}

pub fn other_admins() -> io::Result<usize> {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    let group =
        super::win::account_name("S-1-5-32-544").ok_or_else(|| other("the Administrators group is not found"))?;
    let group = group.rsplit('\\').next().unwrap_or(&group).to_string();
    let w = wide(&group);
    let mut buf: *mut u8 = null_mut();
    let (mut read, mut total, mut resume) = (0u32, 0u32, 0usize);
    // SAFETY: Windows allocates the buffer; it is freed below.
    let r = unsafe {
        NetLocalGroupGetMembers(
            null(),
            w.as_ptr(),
            2,
            &mut buf,
            MAX_PREFERRED_LENGTH,
            &mut read,
            &mut total,
            &mut resume,
        )
    };
    if r != 0 {
        if !buf.is_null() {
            // SAFETY: allocated by the call.
            unsafe { NetApiBufferFree(buf as *const c_void) };
        }
        return Err(win32(r));
    }
    let computer = std::env::var("COMPUTERNAME").unwrap_or_default();
    let users = local_users()?;
    let mut count = 0;
    // SAFETY: `read` entries of LOCALGROUP_MEMBERS_INFO_2.
    unsafe {
        let list = std::slice::from_raw_parts(buf as *const LOCALGROUP_MEMBERS_INFO_2, read as usize);
        for m in list {
            let full = pwstr(m.lgrmi2_domainandname);
            let (domain, name) = full.split_once('\\').unwrap_or(("", full.as_str()));
            if super::sys::is_jit_account(name) {
                continue;
            }
            let mut sid_text: *mut u16 = null_mut();
            let sid = if ConvertSidToStringSidW(m.lgrmi2_sid, &mut sid_text) != 0 {
                let s = pwstr(sid_text);
                LocalFree(sid_text as *mut c_void);
                s
            } else {
                String::new()
            };
            if domain.eq_ignore_ascii_case(&computer) {
                if sid.ends_with("-500") {
                    continue;
                }
                let enabled = users
                    .iter()
                    .find(|(n, _, _)| n.eq_ignore_ascii_case(name))
                    .is_some_and(|(_, f, _)| f & UF_ACCOUNTDISABLE == 0);
                if enabled || m.lgrmi2_sidusage != windows_sys::Win32::Security::SidTypeUser {
                    count += 1;
                }
            } else {
                // A domain or Entra account or group.
                count += 1;
            }
        }
        NetApiBufferFree(buf as *const c_void);
    }
    Ok(count)
}

pub fn microsoft_accounts() -> io::Result<Vec<String>> {
    let mut out = Vec::new();
    for (name, flags, _) in local_users()? {
        if flags & UF_ACCOUNTDISABLE != 0 {
            continue;
        }
        let w = wide(&name);
        let mut buf: *mut u8 = null_mut();
        // SAFETY: a valid name; the buffer is freed below.
        let r = unsafe { NetUserGetInfo(null(), w.as_ptr(), 24, &mut buf) };
        if r == 0 && !buf.is_null() {
            // SAFETY: a USER_INFO_24.
            let connected = unsafe { (*(buf as *const USER_INFO_24)).usri24_internet_identity != 0 };
            if connected {
                out.push(name);
            }
        }
        if !buf.is_null() {
            // SAFETY: allocated by the call.
            unsafe { NetApiBufferFree(buf as *const c_void) };
        }
    }
    Ok(out)
}

// ------------------------------------------------------------------------------------------- password policy

fn modals<T: Copy>(level: u32) -> io::Result<T> {
    let mut buf: *mut u8 = null_mut();
    // SAFETY: Windows allocates the buffer; it is copied and freed.
    unsafe {
        let r = NetUserModalsGet(null(), level, &mut buf);
        if r != 0 || buf.is_null() {
            return Err(win32(r));
        }
        let v = *(buf as *const T);
        NetApiBufferFree(buf as *const c_void);
        Ok(v)
    }
}

fn days(secs: u32) -> u32 {
    if secs == FOREVER {
        0
    } else {
        secs / 86_400
    }
}

fn modal_read(field: &str) -> io::Result<u32> {
    let m0 = || modals::<USER_MODALS_INFO_0>(0);
    let m3 = || modals::<USER_MODALS_INFO_3>(3);
    Ok(match field {
        "min_length" => m0()?.usrmod0_min_passwd_len,
        "max_age_days" => days(m0()?.usrmod0_max_passwd_age),
        "min_age_days" => m0()?.usrmod0_min_passwd_age / 86_400,
        "history" => m0()?.usrmod0_password_hist_len,
        "lockout_threshold" => m3()?.usrmod3_lockout_threshold,
        "lockout_duration_minutes" => {
            let d = m3()?.usrmod3_lockout_duration;
            if d == FOREVER {
                0
            } else {
                d / 60
            }
        }
        "lockout_reset_minutes" => m3()?.usrmod3_lockout_observation_window / 60,
        _ => return Err(other("not a password policy field")),
    })
}

fn modal_write(field: &str, v: u32) -> io::Result<()> {
    let set = |level: u32, buf: *const u8| -> io::Result<()> {
        // SAFETY: a structure of the level's type that outlives the call.
        let r = unsafe { NetUserModalsSet(null(), level, buf, null_mut()) };
        if r != 0 {
            return Err(win32(r));
        }
        Ok(())
    };
    match field {
        "min_length" | "max_age_days" | "min_age_days" | "history" => {
            let mut m = modals::<USER_MODALS_INFO_0>(0)?;
            match field {
                "min_length" => m.usrmod0_min_passwd_len = v,
                "max_age_days" => m.usrmod0_max_passwd_age = if v == 0 { FOREVER } else { v * 86_400 },
                "min_age_days" => m.usrmod0_min_passwd_age = v * 86_400,
                _ => m.usrmod0_password_hist_len = v,
            }
            set(0, &m as *const _ as *const u8)
        }
        "lockout_threshold" | "lockout_duration_minutes" | "lockout_reset_minutes" => {
            let mut m = modals::<USER_MODALS_INFO_3>(3)?;
            match field {
                "lockout_threshold" => m.usrmod3_lockout_threshold = v,
                "lockout_duration_minutes" => {
                    m.usrmod3_lockout_duration = if v == 0 { FOREVER } else { v * 60 };
                    // Windows keeps the reset window within the duration.
                    if m.usrmod3_lockout_duration != FOREVER {
                        m.usrmod3_lockout_observation_window =
                            m.usrmod3_lockout_observation_window.min(m.usrmod3_lockout_duration);
                    }
                }
                _ => {
                    if m.usrmod3_lockout_duration != FOREVER && v * 60 > m.usrmod3_lockout_duration {
                        return Err(other(format!(
                            "the reset time cannot be longer than the lockout duration on this device ({} minutes)",
                            m.usrmod3_lockout_duration / 60
                        )));
                    }
                    m.usrmod3_lockout_observation_window = v * 60;
                }
            }
            set(3, &m as *const _ as *const u8)
        }
        _ => Err(other("not a password policy field")),
    }
}

fn scratch(tmp: &Path, ext: &str) -> PathBuf {
    tmp.join(format!("itkj-secpol-{}.{ext}", uuid::Uuid::new_v4().as_simple()))
}

fn complexity_read(tmp: &Path) -> io::Result<u32> {
    std::fs::create_dir_all(tmp)?;
    let inf = scratch(tmp, "inf");
    let result = tool(
        "secedit.exe",
        &[
            "/export".into(),
            "/areas".into(),
            "SECURITYPOLICY".into(),
            "/cfg".into(),
            inf.to_string_lossy().into(),
            "/quiet".into(),
        ],
        TOOL_SECONDS,
    );
    let text = std::fs::read(&inf).map(|b| utf16_or_utf8(&b));
    let _ = std::fs::remove_file(&inf);
    match result? {
        (Some(0), _) => {}
        (code, out) => {
            return Err(other(format!(
                "secedit /export ended with {code:?}: {}",
                last_lines(&out, 2)
            )))
        }
    }
    let text = text?;
    text.lines()
        .filter_map(|l| l.split_once('='))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("PasswordComplexity"))
        .and_then(|(_, v)| v.trim().parse().ok())
        .ok_or_else(|| other("the security policy has no PasswordComplexity"))
}

fn utf16_or_utf8(b: &[u8]) -> String {
    if b.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = b[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(b).into_owned()
    }
}

fn complexity_write(tmp: &Path, on: bool) -> io::Result<()> {
    std::fs::create_dir_all(tmp)?;
    let (inf, sdb) = (scratch(tmp, "inf"), scratch(tmp, "sdb"));
    let body = format!(
        "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nPasswordComplexity = {}\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n",
        u8::from(on)
    );
    let mut bytes = vec![0xFF, 0xFE];
    for u in body.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&inf)?;
        f.write_all(&bytes)?;
    }
    let result = tool(
        "secedit.exe",
        &[
            "/configure".into(),
            "/db".into(),
            sdb.to_string_lossy().into(),
            "/cfg".into(),
            inf.to_string_lossy().into(),
            "/areas".into(),
            "SECURITYPOLICY".into(),
            "/quiet".into(),
        ],
        TOOL_SECONDS,
    );
    let _ = std::fs::remove_file(&inf);
    let _ = std::fs::remove_file(&sdb);
    let _ = std::fs::remove_file(sdb.with_extension("jfm"));
    match result? {
        (Some(0), _) => Ok(()),
        (code, out) => Err(other(format!(
            "secedit /configure ended with {code:?}: {}",
            last_lines(&out, 2)
        ))),
    }
}

// --------------------------------------------------------------------------------------------------- features

fn feature_read(name: &str) -> io::Result<Option<Value>> {
    let (code, out) = tool(
        "dism.exe",
        &[
            "/English".into(),
            "/Online".into(),
            "/Get-FeatureInfo".into(),
            format!("/FeatureName:{name}"),
        ],
        TOOL_SECONDS,
    )?;
    match code {
        Some(0) => {}
        Some(DISM_UNKNOWN_FEATURE) => return Ok(None),
        Some(c) => {
            return Err(other(format!(
                "DISM ended with 0x{:08x}: {}",
                c as u32,
                last_lines(&out, 2)
            )))
        }
        None => return Err(other("DISM did not finish in time")),
    }
    let state = out
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("State"))
        .map(|(_, v)| v.trim().to_ascii_lowercase())
        .ok_or_else(|| other("DISM did not say the feature's state"))?;
    Ok(Some(json!(match state.as_str() {
        "enabled" => "enabled",
        "enable pending" => "enable_pending",
        "disable pending" => "disable_pending",
        _ => "disabled",
    })))
}

fn feature_write(name: &str, on: bool) -> io::Result<bool> {
    let mut args: Vec<String> = vec![
        "/English".into(),
        "/Online".into(),
        if on { "/Enable-Feature" } else { "/Disable-Feature" }.into(),
        format!("/FeatureName:{name}"),
    ];
    if on {
        args.push("/All".into());
    }
    args.push("/NoRestart".into());
    match tool("dism.exe", &args, DISM_SECONDS)? {
        (Some(0), _) => Ok(false),
        (Some(3010), _) => Ok(true),
        (Some(c), out) => Err(other(format!("0x{:08x}: {}", c as u32, last_lines(&out, 2)))),
        (None, _) => Err(other("DISM did not finish within 60 minutes")),
    }
}

// --------------------------------------------------------------------------------------------------- services

struct Sc(windows_sys::Win32::System::Services::SC_HANDLE);

impl Drop for Sc {
    fn drop(&mut self) {
        // SAFETY: a handle this module opened.
        unsafe { windows_sys::Win32::System::Services::CloseServiceHandle(self.0) };
    }
}

/// Opens a service; `None` when it is not installed.
fn open_service(name: &str, access: u32) -> io::Result<Option<Sc>> {
    use windows_sys::Win32::System::Services::{OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT};
    // SAFETY: plain calls; the handles are closed by `Sc`.
    unsafe {
        let m = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if m.is_null() {
            return Err(io::Error::last_os_error());
        }
        let m = Sc(m);
        let w = wide(name);
        let h = OpenServiceW(m.0, w.as_ptr(), access);
        if h.is_null() {
            let e = io::Error::last_os_error();
            // ERROR_SERVICE_DOES_NOT_EXIST
            return if e.raw_os_error() == Some(1060) {
                Ok(None)
            } else {
                Err(e)
            };
        }
        Ok(Some(Sc(h)))
    }
}

/// Start type, delayed, service type, running.
fn service_state(h: &Sc) -> io::Result<(u32, bool, u32, bool)> {
    use windows_sys::Win32::System::Services::{
        QueryServiceConfig2W, QueryServiceConfigW, QueryServiceStatus, QUERY_SERVICE_CONFIGW,
        SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_DELAYED_AUTO_START_INFO, SERVICE_RUNNING, SERVICE_STATUS,
    };
    let mut buf = vec![0u64; 1024];
    let mut needed = 0u32;
    // SAFETY: the buffer is 8 KiB, aligned for the structure.
    let config = unsafe {
        if QueryServiceConfigW(h.0, buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW, 8192, &mut needed) == 0 {
            return Err(io::Error::last_os_error());
        }
        *(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW)
    };
    let mut delayed = SERVICE_DELAYED_AUTO_START_INFO { fDelayedAutostart: 0 };
    // SAFETY: the structure is the size given.
    unsafe {
        QueryServiceConfig2W(
            h.0,
            SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
            &mut delayed as *mut _ as *mut u8,
            std::mem::size_of::<SERVICE_DELAYED_AUTO_START_INFO>() as u32,
            &mut needed,
        )
    };
    // SAFETY: a zeroed plain structure Windows fills in.
    let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    // SAFETY: a valid out pointer.
    if unsafe { QueryServiceStatus(h.0, &mut status) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((
        config.dwStartType,
        delayed.fDelayedAutostart != 0,
        config.dwServiceType,
        status.dwCurrentState == SERVICE_RUNNING,
    ))
}

fn is_driver(service_type: u32) -> bool {
    use windows_sys::Win32::System::Services::{SERVICE_FILE_SYSTEM_DRIVER, SERVICE_KERNEL_DRIVER};
    service_type & (SERVICE_KERNEL_DRIVER | SERVICE_FILE_SYSTEM_DRIVER) != 0
}

fn service_read(name: &str) -> io::Result<Option<Value>> {
    use windows_sys::Win32::System::Services::{
        SERVICE_AUTO_START, SERVICE_DEMAND_START, SERVICE_DISABLED, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
    };
    let Some(h) = open_service(name, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS)? else {
        return Ok(None);
    };
    let (start, delayed, ty, running) = service_state(&h)?;
    if is_driver(ty) {
        return Err(other(format!("{name} is a driver; drivers are not managed here")));
    }
    let startup = match start {
        SERVICE_AUTO_START if delayed => "automatic_delayed",
        SERVICE_AUTO_START => "automatic",
        SERVICE_DEMAND_START => "manual",
        SERVICE_DISABLED => "disabled",
        _ => "system",
    };
    Ok(Some(json!({ "startup": startup, "running": running })))
}

fn service_write(name: &str, startup: kajigger_common::configs::Startup) -> io::Result<()> {
    use kajigger_common::configs::Startup;
    use windows_sys::Win32::System::Services::{
        ChangeServiceConfig2W, ChangeServiceConfigW, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG,
        SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_DELAYED_AUTO_START_INFO, SERVICE_DEMAND_START,
        SERVICE_DISABLED, SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
    };
    let h = open_service(
        name,
        SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS,
    )?
    .ok_or_else(|| other(format!("no service {name} on this device")))?;
    let (_, _, ty, _) = service_state(&h)?;
    if is_driver(ty) {
        return Err(other(format!("{name} is a driver; drivers are not managed here")));
    }
    let start = match startup {
        Startup::Automatic | Startup::AutomaticDelayed => SERVICE_AUTO_START,
        Startup::Manual => SERVICE_DEMAND_START,
        Startup::Disabled => SERVICE_DISABLED,
    };
    let refused = |e: io::Error| {
        if e.raw_os_error() == Some(5) {
            other(format!("Windows refused the change to {name}"))
        } else {
            e
        }
    };
    // SAFETY: only the start type changes; every other argument is "no change".
    let ok = unsafe {
        ChangeServiceConfigW(
            h.0,
            SERVICE_NO_CHANGE,
            start,
            SERVICE_NO_CHANGE,
            null(),
            null(),
            null_mut(),
            null(),
            null(),
            null(),
            null(),
        )
    };
    if ok == 0 {
        return Err(refused(io::Error::last_os_error()));
    }
    if start == SERVICE_AUTO_START {
        let info = SERVICE_DELAYED_AUTO_START_INFO {
            fDelayedAutostart: i32::from(startup == Startup::AutomaticDelayed),
        };
        // SAFETY: a valid structure for the level.
        if unsafe {
            ChangeServiceConfig2W(
                h.0,
                SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                &info as *const _ as *const c_void,
            )
        } == 0
        {
            return Err(refused(io::Error::last_os_error()));
        }
    }
    Ok(())
}

pub fn service_control(name: &str, start: bool) -> io::Result<()> {
    use windows_sys::Win32::System::Services::{
        ControlService, EnumDependentServicesW, StartServiceW, ENUM_SERVICE_STATUSW, SERVICE_ACTIVE,
        SERVICE_CONTROL_STOP, SERVICE_ENUMERATE_DEPENDENTS, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_START,
        SERVICE_STATUS, SERVICE_STOP,
    };
    let h = open_service(
        name,
        SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP | SERVICE_ENUMERATE_DEPENDENTS,
    )?
    .ok_or_else(|| other(format!("no service {name} on this device")))?;
    let (_, _, ty, running) = service_state(&h)?;
    if is_driver(ty) {
        return Err(other(format!("{name} is a driver; drivers are not managed here")));
    }
    if running == start {
        return Ok(());
    }
    if start {
        // SAFETY: no arguments.
        if unsafe { StartServiceW(h.0, 0, null()) } == 0 {
            let e = io::Error::last_os_error();
            // ERROR_SERVICE_ALREADY_RUNNING
            if e.raw_os_error() != Some(1056) {
                return Err(e);
            }
        }
    } else {
        let mut buf = vec![0u64; 4096];
        let (mut needed, mut count) = (0u32, 0u32);
        // SAFETY: the buffer is 32 KiB and aligned for the structure.
        let listed = unsafe {
            EnumDependentServicesW(
                h.0,
                SERVICE_ACTIVE,
                buf.as_mut_ptr() as *mut ENUM_SERVICE_STATUSW,
                32 * 1024,
                &mut needed,
                &mut count,
            )
        };
        if listed == 0 || count > 0 {
            let names: Vec<String> = if listed != 0 {
                // SAFETY: `count` entries.
                unsafe {
                    std::slice::from_raw_parts(buf.as_ptr() as *const ENUM_SERVICE_STATUSW, count as usize)
                        .iter()
                        .map(|s| pwstr(s.lpServiceName))
                        .collect()
                }
            } else {
                vec!["other services".into()]
            };
            return Err(other(format!(
                "{name} is needed by {}, which are running",
                names.join(", ")
            )));
        }
        // SAFETY: a zeroed plain structure Windows fills in.
        let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        // SAFETY: a valid out pointer.
        if unsafe { ControlService(h.0, SERVICE_CONTROL_STOP, &mut status) } == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let until = Instant::now() + Duration::from_secs(60);
    while Instant::now() < until {
        std::thread::sleep(Duration::from_millis(500));
        if service_state(&h)?.3 == start {
            return Ok(());
        }
    }
    Err(other(format!(
        "{name} did not {} within 60 seconds",
        if start { "start" } else { "stop" }
    )))
}

// ------------------------------------------------------------------------------------------------------ time

pub fn time_resync() -> io::Result<()> {
    service_control("W32Time", true)?;
    tool_ok("w32tm.exe", &["/config".into(), "/update".into()])?;
    tool_ok("w32tm.exe", &["/resync".into(), "/nowait".into()])
}

/// The clock's offset from `server` by one SNTP request (RFC 4330): positive when the device is behind.
pub fn sntp_offset(server: &str) -> io::Result<f64> {
    use std::net::{ToSocketAddrs, UdpSocket};
    let addr = (server, 123)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| other("the server name did not resolve"))?;
    let socket = UdpSocket::bind(if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    socket.connect(addr)?;
    let mut packet = [0u8; 48];
    packet[0] = 0x23; // version 4, client
    let t1 = ntp_now();
    packet[40..48].copy_from_slice(&to_ntp(t1));
    socket.send(&packet)?;
    let mut answer = [0u8; 48];
    let n = socket.recv(&mut answer)?;
    let t4 = ntp_now();
    if n < 48 || answer[0] & 0x07 != 4 || answer[24..32] != packet[40..48] {
        return Err(other("the answer is not an SNTP answer to this request"));
    }
    let t2 = from_ntp(&answer[32..40]);
    let t3 = from_ntp(&answer[40..48]);
    Ok(((t2 - t1) + (t3 - t4)) / 2.0)
}

const NTP_UNIX: f64 = 2_208_988_800.0;

fn ntp_now() -> f64 {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    d.as_secs_f64() + NTP_UNIX
}

fn to_ntp(t: f64) -> [u8; 8] {
    let secs = t.trunc() as u32;
    let frac = (t.fract() * 4_294_967_296.0) as u32;
    let mut b = [0u8; 8];
    b[..4].copy_from_slice(&secs.to_be_bytes());
    b[4..].copy_from_slice(&frac.to_be_bytes());
    b
}

fn from_ntp(b: &[u8]) -> f64 {
    let secs = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as f64;
    let frac = u32::from_be_bytes([b[4], b[5], b[6], b[7]]) as f64 / 4_294_967_296.0;
    secs + frac
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guids_and_ntp_times_convert() {
        let g = parse_guid("381b4222-f694-41f0-9685-ff5bb260df2e").unwrap();
        assert_eq!(guid_text(&g), "381b4222-f694-41f0-9685-ff5bb260df2e");
        assert!(parse_guid("nope").is_none());
        let t = 3_900_000_000.25;
        assert!((from_ntp(&to_ntp(t)) - t).abs() < 1e-6);
        assert_eq!(days(FOREVER), 0);
        assert_eq!(days(86_400 * 42), 42);
    }

    #[test]
    fn a_task_is_on_unless_its_own_settings_say_otherwise() {
        let task = |triggers: &str, settings: &str| {
            format!("<?xml version=\"1.0\"?>\r\r\n<Task>\r\n<Triggers>{triggers}</Triggers>{settings}</Task>")
        };
        let off = "<Enabled>false</Enabled>";
        assert_eq!(task_enabled(&task("", &format!("<Settings>{off}</Settings>"))), Some(false));
        assert_eq!(task_enabled(&task("", "<Settings><Enabled>true</Enabled></Settings>")), Some(true));
        assert_eq!(task_enabled(&task("", "<Settings><Hidden>true</Hidden></Settings>")), Some(true));
        let trigger = format!("<TimeTrigger>{off}</TimeTrigger>");
        assert_eq!(task_enabled(&task(&trigger, "<Settings></Settings>")), Some(true));
        assert_eq!(task_enabled(&task(&trigger, "")), Some(true));
        assert_eq!(task_enabled("ERROR: The system cannot find the path specified."), None);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn reading_scheduled_tasks_changes_nothing() {
        tokio::task::spawn_blocking(|| {
            assert_eq!(task_read(r"\Microsoft\Windows\ITKJ no such folder\Task").unwrap(), None);
            for sw in kajigger_common::configs::BackgroundSwitch::ALL {
                for path in sw.tasks() {
                    // Absent on some versions of Windows; readable by anyone where it is there.
                    let state = task_read(path).unwrap_or_else(|e| panic!("{path}: {e}"));
                    assert!(state.is_none_or(|v| v.is_boolean()), "{path}");
                }
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn reading_the_device_is_harmless() {
        // Reads only: the edition, the domain role, the start time, power hardware, the active plan, accounts.
        let _ = edition();
        let _ = domain_controller();
        let _ = ad_joined();
        assert!(boot_id() > 0);
        let _ = power_caps();
        assert!(active_scheme().is_ok());
        assert!(power_scheme_exists(&guid_text(&active_scheme().unwrap())));
        assert!(!time_zone().is_empty());
        if let Ok(Some(a)) = account(500) {
            assert!(!a.name.is_empty());
        }
    }
}
