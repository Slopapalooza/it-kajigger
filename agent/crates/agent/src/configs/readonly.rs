//! The device as a report-only item sees it (protocol section 16.38): every read passes through, every write is
//! refused before it reaches Windows. Each method of [`System`] is written out here, so that one added later is
//! "not supported" for a report-only item until someone decides which of the two it is.

use std::io;

use serde_json::Value;

use kajigger_common::configs::{CertStore, NetworkProfile, SecretText};

use super::sys::{
    Account, DomainInfo, FirewallProfile, Hive, LocalUser, NetError, Place, PowerCaps, Profile, RegData, Switched, System,
    WlanError,
};

/// Only reads. A write says [`REFUSED`].
pub struct ReadOnly<'a>(pub &'a dyn System);

pub const REFUSED: &str = "a report-only part changes nothing";

fn refused<T>() -> io::Result<T> {
    Err(io::Error::new(io::ErrorKind::PermissionDenied, REFUSED))
}

fn net_refused<T>() -> Result<T, NetError> {
    // ERROR_ACCESS_DENIED
    Err(NetError {
        code: 5,
        message: REFUSED.into(),
    })
}

impl System for ReadOnly<'_> {
    // ------------------------------------------------------------------------------------------------------ writes

    fn reg_set(&self, _: &Hive, _: &str, _: &str, _: &RegData) -> io::Result<()> {
        refused()
    }
    fn reg_delete(&self, _: &Hive, _: &str, _: &str) -> io::Result<()> {
        refused()
    }
    fn reg_replace_values(&self, _: &Hive, _: &str, _: &[(String, RegData)]) -> io::Result<()> {
        refused()
    }
    fn reg_delete_key_if_empty(&self, _: &Hive, _: &str) -> io::Result<()> {
        refused()
    }
    fn mount_default_hive(&self) -> io::Result<()> {
        refused()
    }
    fn unmount_default_hive(&self) -> io::Result<()> {
        refused()
    }
    fn place_write(&self, _: &Place, _: &Value) -> io::Result<bool> {
        refused()
    }
    fn service_control(&self, _: &str, _: bool) -> io::Result<()> {
        refused()
    }
    fn time_resync(&self) -> io::Result<()> {
        refused()
    }
    fn wlan_set(&self, _: &str, _: &str) -> io::Result<()> {
        refused()
    }
    fn wlan_delete(&self, _: &str, _: &str) -> io::Result<()> {
        refused()
    }
    /// Signs in to the domain with the join account's password: not for a report-only item.
    fn computer_account_exists(&self, _: &str, _: &str, _: &SecretText, _: &str) -> Result<bool, NetError> {
        net_refused()
    }
    fn join_domain(&self, _: &str, _: &str, _: Option<&str>, _: &str, _: &SecretText, _: bool) -> Result<(), NetError> {
        net_refused()
    }
    fn rename_in_domain(&self, _: &str, _: &str, _: &SecretText) -> Result<(), NetError> {
        net_refused()
    }
    fn set_computer_name(&self, _: &str) -> io::Result<()> {
        refused()
    }
    fn create_user(&self, _: &str, _: &SecretText) -> io::Result<String> {
        refused()
    }
    fn set_password(&self, _: &str, _: &SecretText) -> io::Result<()> {
        refused()
    }
    fn enable_user(&self, _: &str) -> io::Result<()> {
        refused()
    }
    fn group_add(&self, _: &str, _: &str) -> io::Result<()> {
        refused()
    }
    fn group_remove(&self, _: &str, _: &str) -> io::Result<()> {
        refused()
    }
    fn cert_add(&self, _: CertStore, _: &[u8], _: Option<&str>) -> io::Result<bool> {
        refused()
    }
    fn cert_delete(&self, _: CertStore, _: &str) -> io::Result<()> {
        refused()
    }
    fn firewall_apply(&self, _: &[Value], _: &[String]) -> io::Result<Vec<(String, String)>> {
        refused()
    }
    fn firewall_switch(&self, _: &[(String, bool)]) -> io::Result<Switched> {
        refused()
    }
    fn firewall_enable(&self, _: &[(String, bool)]) -> io::Result<()> {
        refused()
    }
    fn firewall_profiles_set(&self, _: &[(NetworkProfile, Value)]) -> io::Result<Vec<(NetworkProfile, String)>> {
        refused()
    }
    fn vpn_write(&self, _: &Value, _: Option<&SecretText>, _: bool) -> io::Result<()> {
        refused()
    }
    fn vpn_remove(&self, _: &str) -> io::Result<()> {
        refused()
    }
    fn shared_printer_add(&self, _: &str) -> io::Result<Option<String>> {
        refused()
    }
    fn shared_printer_remove(&self, _: &str) -> io::Result<()> {
        refused()
    }
    fn tcp_printer_write(&self, _: &Value) -> io::Result<()> {
        refused()
    }
    fn tcp_printer_remove(&self, _: &str, _: &str) -> io::Result<()> {
        refused()
    }

    // ------------------------------------------------------------------------------------------------------- reads

    fn reg_get(&self, hive: &Hive, path: &str, name: &str) -> io::Result<Option<RegData>> {
        self.0.reg_get(hive, path, name)
    }
    fn reg_list(&self, hive: &Hive, path: &str) -> io::Result<Option<Vec<(String, RegData)>>> {
        self.0.reg_list(hive, path)
    }
    fn reg_subkeys(&self, hive: &Hive, path: &str) -> io::Result<Option<Vec<String>>> {
        self.0.reg_subkeys(hive, path)
    }
    fn profiles(&self) -> io::Result<Vec<Profile>> {
        self.0.profiles()
    }
    fn hive_loaded(&self, sid: &str) -> bool {
        self.0.hive_loaded(sid)
    }
    fn is_admin(&self, sid: &str) -> bool {
        self.0.is_admin(sid)
    }
    fn windows_build(&self) -> u32 {
        self.0.windows_build()
    }
    fn joined(&self) -> bool {
        self.0.joined()
    }
    fn ad_joined(&self) -> bool {
        self.0.ad_joined()
    }
    fn domain_controller(&self) -> bool {
        self.0.domain_controller()
    }
    fn edition(&self) -> String {
        self.0.edition()
    }
    fn boot_id(&self) -> i64 {
        self.0.boot_id()
    }
    fn place_read(&self, place: &Place) -> io::Result<Option<Value>> {
        self.0.place_read(place)
    }
    fn sntp_offset(&self, server: &str) -> io::Result<f64> {
        self.0.sntp_offset(server)
    }
    fn power_caps(&self) -> PowerCaps {
        self.0.power_caps()
    }
    fn power_scheme_exists(&self, guid: &str) -> bool {
        self.0.power_scheme_exists(guid)
    }
    fn account(&self, rid: u32) -> io::Result<Option<Account>> {
        self.0.account(rid)
    }
    fn name_taken(&self, name: &str) -> io::Result<bool> {
        self.0.name_taken(name)
    }
    fn other_admins(&self) -> io::Result<usize> {
        self.0.other_admins()
    }
    fn microsoft_accounts(&self) -> io::Result<Vec<String>> {
        self.0.microsoft_accounts()
    }
    fn signed_in(&self) -> Vec<(u32, String)> {
        self.0.signed_in()
    }
    fn wlan_interfaces(&self) -> Result<Vec<String>, WlanError> {
        self.0.wlan_interfaces()
    }
    fn wlan_get(&self, interface: &str, profile: &str) -> io::Result<Option<String>> {
        self.0.wlan_get(interface, profile)
    }
    fn domain_info(&self) -> DomainInfo {
        self.0.domain_info()
    }
    fn find_dc(&self, domain: &str, rediscover: bool) -> io::Result<Option<String>> {
        self.0.find_dc(domain, rediscover)
    }
    fn dns_servers(&self) -> Vec<String> {
        self.0.dns_servers()
    }
    fn computer_names(&self) -> io::Result<(String, String)> {
        self.0.computer_names()
    }
    fn name_inputs(&self) -> io::Result<(String, String)> {
        self.0.name_inputs()
    }
    fn local_user(&self, name: &str) -> io::Result<Option<LocalUser>> {
        self.0.local_user(name)
    }
    fn resolve(&self, name: &str) -> io::Result<Option<String>> {
        self.0.resolve(name)
    }
    fn account_of(&self, sid: &str) -> Option<String> {
        self.0.account_of(sid)
    }
    fn local_group(&self, sid: &str) -> io::Result<Option<String>> {
        self.0.local_group(sid)
    }
    fn group_members(&self, group_sid: &str) -> io::Result<Vec<String>> {
        self.0.group_members(group_sid)
    }
    fn local_enabled(&self, sid: &str) -> Option<bool> {
        self.0.local_enabled(sid)
    }
    fn cert_has(&self, store: CertStore, thumbprint: &str) -> io::Result<bool> {
        self.0.cert_has(store, thumbprint)
    }
    fn firewall_running(&self) -> bool {
        self.0.firewall_running()
    }
    fn firewall_rules(&self, group: &str) -> io::Result<Vec<Value>> {
        self.0.firewall_rules(group)
    }
    fn firewall_profiles(&self) -> io::Result<Vec<FirewallProfile>> {
        self.0.firewall_profiles()
    }
    fn other_firewalls(&self) -> Vec<String> {
        self.0.other_firewalls()
    }
    fn vpn_read(&self, name: &str) -> io::Result<Option<Value>> {
        self.0.vpn_read(name)
    }
    fn machine_client_cert(&self) -> bool {
        self.0.machine_client_cert()
    }
    fn spooler_running(&self) -> bool {
        self.0.spooler_running()
    }
    fn shared_printers(&self) -> io::Result<Vec<String>> {
        self.0.shared_printers()
    }
    fn tcp_printer_read(&self, name: &str) -> io::Result<Option<Value>> {
        self.0.tcp_printer_read(name)
    }
    fn onedrive_installed(&self) -> bool {
        self.0.onedrive_installed()
    }
    fn user_sessions(&self) -> usize {
        self.0.user_sessions()
    }
}

#[cfg(test)]
mod tests {
    /// Every method of the trait is decided here: none falls back to the trait's default.
    #[test]
    fn every_method_is_written_out() {
        let methods = |text: &str| -> Vec<String> {
            text.lines()
                .filter_map(|l| l.strip_prefix("    fn "))
                .filter_map(|l| l.split('(').next())
                .map(str::to_string)
                .collect()
        };
        let sys = include_str!("sys.rs");
        let start = sys.find("pub trait System {").expect("the trait");
        let end = start + sys[start..].find("\n}").expect("its end");
        let mut wanted = methods(&sys[start..end]);
        let own = include_str!("readonly.rs");
        let start = own.find("impl System for ReadOnly").expect("the wrapper");
        let end = start + own[start..].find("\n}").expect("its end");
        let mut have = methods(&own[start..end]);
        assert!(wanted.len() > 60, "{}", wanted.len());
        wanted.sort();
        have.sort();
        assert_eq!(have, wanted);
    }
}
