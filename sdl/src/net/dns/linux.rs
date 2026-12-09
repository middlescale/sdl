use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::process::Command;
use std::thread;
use std::time::Duration;

use crate::net::command_timeout::{output, NETWORK_COMMAND_TIMEOUT};
use crate::net::exit_node::validate_iface_name;
use crate::net::system_route::{add_route, delete_route};
use crate::DnsProfile;

const DNS_ROUTE_READY_TIMEOUT: Duration = Duration::from_secs(4);
const DNS_ROUTE_READY_RETRY_INTERVAL: Duration = Duration::from_millis(200);

pub(crate) fn apply_split_dns(
    interface_name: &str,
    previous_profile: Option<&DnsProfile>,
    profile: &DnsProfile,
) -> io::Result<()> {
    validate_dns_interface(interface_name)?;
    if profile.servers.is_empty() || profile.match_domains.is_empty() {
        return Ok(());
    }
    let mut commands = build_apply_commands(interface_name, profile)?;
    let has_resolvectl = resolvectl_available()?;
    wait_interface_up(interface_name, DNS_ROUTE_READY_TIMEOUT)?;
    if let Err(err) = reconcile_dns_routes(interface_name, previous_profile, Some(profile)) {
        return rollback_apply_failure(interface_name, previous_profile, profile, err);
    }
    if has_resolvectl {
        for command in &mut commands {
            if let Err(err) = run_resolvectl(command) {
                return rollback_apply_failure(interface_name, previous_profile, profile, err);
            }
        }
    }
    Ok(())
}

pub(crate) fn revert_split_dns(
    interface_name: &str,
    previous_profile: Option<&DnsProfile>,
) -> io::Result<()> {
    validate_dns_interface(interface_name)?;
    reconcile_dns_routes(interface_name, previous_profile, None)?;
    if !resolvectl_available()? {
        return Ok(());
    }
    run_resolvectl(&mut resolvectl("revert", interface_name))
}

fn reconcile_dns_routes(
    interface_name: &str,
    previous_profile: Option<&DnsProfile>,
    profile: Option<&DnsProfile>,
) -> io::Result<()> {
    let previous_servers = dns_server_set(previous_profile)?;
    let current_servers = dns_server_set(profile)?;

    for server_ip in current_servers.difference(&previous_servers) {
        add_route(interface_name, *server_ip, Ipv4Addr::BROADCAST)?;
    }
    for server_ip in previous_servers.difference(&current_servers) {
        if let Err(err) = delete_route(interface_name, *server_ip, Ipv4Addr::BROADCAST) {
            log::warn!(
                "failed to delete dns route interface={} server={}: {:?}",
                interface_name,
                server_ip,
                err
            );
        }
    }
    Ok(())
}

fn rollback_apply_failure(
    interface_name: &str,
    previous_profile: Option<&DnsProfile>,
    profile: &DnsProfile,
    err: io::Error,
) -> io::Result<()> {
    let kind = err.kind();
    let err_msg = err.to_string();
    match reconcile_dns_routes(interface_name, Some(profile), previous_profile) {
        Ok(()) => Err(io::Error::new(kind, err_msg)),
        Err(rollback_err) => Err(io::Error::new(
            kind,
            format!("{err_msg}; rollback to previous dns routes failed: {rollback_err}"),
        )),
    }
}

fn dns_server_set(profile: Option<&DnsProfile>) -> io::Result<BTreeSet<Ipv4Addr>> {
    let mut servers = BTreeSet::new();
    let Some(profile) = profile else {
        return Ok(servers);
    };
    for server in &profile.servers {
        servers.insert(parse_dns_server(server)?);
    }
    Ok(servers)
}

fn parse_dns_server(server: &str) -> io::Result<Ipv4Addr> {
    server.parse::<Ipv4Addr>().map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid DNS server IP {server:?}: {err}"),
        )
    })
}

fn wait_interface_up(interface_name: &str, timeout: Duration) -> io::Result<()> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if interface_is_up(interface_name)? {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("interface {interface_name} did not become ready within {timeout:?}"),
            ));
        }
        thread::sleep(DNS_ROUTE_READY_RETRY_INTERVAL);
    }
}

fn interface_is_up(interface_name: &str) -> io::Result<bool> {
    let path = format!("/sys/class/net/{interface_name}/flags");
    let Ok(raw) = fs::read_to_string(&path) else {
        return Ok(false);
    };
    let raw = raw.trim();
    let raw = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    let flags = u32::from_str_radix(raw, 16).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid interface flags for {interface_name}: {err}"),
        )
    })?;
    Ok(flags & 0x1 != 0)
}

fn resolvectl_available() -> io::Result<bool> {
    match run_resolvectl(Command::new("resolvectl").arg("--version")) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

fn validate_dns_interface(interface_name: &str) -> io::Result<()> {
    validate_iface_name(interface_name, "split DNS interface")
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))
}

fn routing_domain(value: &str) -> io::Result<String> {
    let domain = value.strip_prefix('~').unwrap_or(value);
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    // A root routing domain (`~.`) belongs to exit-node DNS, not split DNS.
    if domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        Ok(format!("~{domain}"))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid split DNS routing domain {value:?}"),
        ))
    }
}

fn build_apply_commands(interface_name: &str, profile: &DnsProfile) -> io::Result<[Command; 3]> {
    let servers = profile
        .servers
        .iter()
        .map(|server| parse_dns_server(server).map(|ip| ip.to_string()))
        .collect::<io::Result<Vec<_>>>()?;
    let domains = profile
        .match_domains
        .iter()
        .map(|domain| routing_domain(domain))
        .collect::<io::Result<Vec<_>>>()?;
    let mut dns = resolvectl("dns", interface_name);
    // Keep Control's DNS server order while passing only validated addresses.
    dns.args(servers);
    let mut domain = resolvectl("domain", interface_name);
    domain.args(domains);
    let mut default_route = resolvectl("default-route", interface_name);
    default_route.arg("false");
    Ok([dns, domain, default_route])
}

fn resolvectl(operation: &str, interface_name: &str) -> Command {
    let mut command = Command::new("resolvectl");
    command.args([operation, interface_name]);
    command
}

fn run_resolvectl(command: &mut Command) -> io::Result<()> {
    let result = output(command, NETWORK_COMMAND_TIMEOUT)?;
    if !result.status.success() {
        return Err(io::Error::other(format!(
            "{command:?} failed: {}; {}",
            result.status,
            String::from_utf8_lossy(&result.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_apply_commands_passes_dns_settings_as_separate_arguments() {
        let profile = DnsProfile {
            servers: vec!["10.26.0.2".into(), "10.26.0.1".into()],
            match_domains: vec!["ms.net".into(), "~corp.ms.net.".into()],
            peer_name_domain: "corp.ms.net".into(),
        };
        let [dns, domain, default_route] = build_apply_commands("sdl-tun", &profile).unwrap();
        assert_eq!(dns.get_program(), "resolvectl");
        assert!(dns
            .get_args()
            .eq(["dns", "sdl-tun", "10.26.0.2", "10.26.0.1"]));
        assert!(domain
            .get_args()
            .eq(["domain", "sdl-tun", "~ms.net", "~corp.ms.net"]));
        assert!(default_route
            .get_args()
            .eq(["default-route", "sdl-tun", "false"]));
    }

    #[test]
    fn build_revert_command_targets_interface() {
        let command = resolvectl("revert", "sdl-tun");
        assert_eq!(command.get_program(), "resolvectl");
        assert!(command.get_args().eq(["revert", "sdl-tun"]));
    }

    #[test]
    fn invalid_split_dns_values_are_rejected_before_system_changes() {
        for domain in [
            "~.", "", "~~ms.net", "foo..net", "-foo.net", "foo-.net", "foo net", "foo|net",
            "foo\nnet",
        ] {
            assert_eq!(
                routing_domain(domain).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        let oversized_label = "a".repeat(64);
        assert!(routing_domain(&oversized_label).is_err());
        let oversized_domain = vec!["a".repeat(63); 4].join(".");
        assert!(routing_domain(&oversized_domain).is_err());
        let mut profile = DnsProfile {
            servers: vec!["10.26.0.1".into()],
            match_domains: vec!["~.".into()],
            peer_name_domain: "ms.net".into(),
        };
        assert_eq!(
            apply_split_dns("sdl-tun", None, &profile)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        profile.match_domains = vec!["ms.net".into()];
        assert_eq!(
            apply_split_dns("--help", None, &profile)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            revert_split_dns("..", None).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        profile.servers = vec!["not-an-ip".into()];
        assert_eq!(
            apply_split_dns("sdl-tun", None, &profile)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn dns_server_set_deduplicates_servers() {
        let profile = DnsProfile {
            servers: vec!["10.26.0.1".into(), "10.26.0.1".into(), "10.26.0.2".into()],
            match_domains: vec!["ms.net".into()],
            peer_name_domain: "ms.net".into(),
        };
        assert_eq!(
            dns_server_set(Some(&profile)).unwrap(),
            BTreeSet::from([Ipv4Addr::new(10, 26, 0, 1), Ipv4Addr::new(10, 26, 0, 2)])
        );
    }
}
