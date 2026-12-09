//! Operating-system route configuration, separate from SDL peer routing.

use std::io;
use std::net::Ipv4Addr;

#[cfg(target_os = "windows")]
pub(crate) fn add_route(index: u32, dest: Ipv4Addr, netmask: Ipv4Addr) -> io::Result<()> {
    let cmd = format!(
        "route add {:?} mask {:?} {:?} metric {} if {}",
        dest,
        netmask,
        Ipv4Addr::UNSPECIFIED,
        1,
        index
    );
    exe_cmd(&cmd)
}
#[cfg(target_os = "windows")]
pub(crate) fn exe_cmd(cmd: &str) -> io::Result<()> {
    use std::os::windows::process::CommandExt;

    println!("exe cmd: {}", cmd);
    let out = super::command_timeout::output(
        std::process::Command::new("cmd")
            .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
            .arg("/C")
            .arg(&cmd),
        super::command_timeout::NETWORK_COMMAND_TIMEOUT,
    )?;
    if !out.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("cmd={},out={:?}", cmd, String::from_utf8(out.stderr)),
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn add_route(name: &str, address: Ipv4Addr, netmask: Ipv4Addr) -> io::Result<()> {
    validate_route_interface(name)?;
    let mut command = macos_add_route_command(name, address, netmask);
    let out = super::command_timeout::output(
        &mut command,
        super::command_timeout::NETWORK_COMMAND_TIMEOUT,
    )?;
    if !out.status.success() {
        return Err(io::Error::other(format!("{command:?} failed: {out:?}")));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn macos_add_route_command(
    name: &str,
    address: Ipv4Addr,
    netmask: Ipv4Addr,
) -> std::process::Command {
    let mut command = std::process::Command::new("route");
    command.args([
        "-n",
        "add",
        &address.to_string(),
        "-netmask",
        &netmask.to_string(),
        "-interface",
        name,
    ]);
    command
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn validate_route_interface(name: &str) -> io::Result<()> {
    super::validate_iface_name(name, "route interface")
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))
}

#[cfg(target_os = "linux")]
pub(crate) fn add_route(name: &str, address: Ipv4Addr, netmask: Ipv4Addr) -> io::Result<()> {
    validate_route_interface(name)?;
    let prefix_len = u32::from(netmask).count_ones();
    let route_target = if netmask.is_broadcast() {
        format!("{address}/32")
    } else {
        format!("{address}/{prefix_len}")
    };
    if let Err(ip_err) = exe_linux_ip_route_cmd(name, &route_target) {
        if let Err(route_err) = run_linux_legacy_route("add", name, address, netmask) {
            return Err(io::Error::new(
                route_err.kind(),
                format!("ip route error: {ip_err}; fallback route error: {route_err}"),
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn delete_route(name: &str, address: Ipv4Addr, netmask: Ipv4Addr) -> io::Result<()> {
    use std::process::Command;

    validate_route_interface(name)?;
    let prefix_len = u32::from(netmask).count_ones();
    let route_target = if netmask.is_broadcast() {
        format!("{address}/32")
    } else {
        format!("{address}/{prefix_len}")
    };
    println!("exe cmd: ip route del {} dev {}", route_target, name);
    let out = super::command_timeout::output(
        Command::new("ip")
            .arg("route")
            .arg("del")
            .arg(&route_target)
            .arg("dev")
            .arg(name),
        super::command_timeout::NETWORK_COMMAND_TIMEOUT,
    )?;
    if !out.status.success() {
        if let Err(route_err) = run_linux_legacy_route("del", name, address, netmask) {
            return Err(io::Error::new(
                route_err.kind(),
                format!(
                    "ip route delete error: cmd=ip route del {} dev {},out={:?}; fallback route error: {route_err}",
                    route_target, name, out
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn exe_linux_ip_route_cmd(name: &str, route_target: &str) -> io::Result<()> {
    use std::process::Command;

    println!("exe cmd: ip route replace {} dev {}", route_target, name);
    let out = super::command_timeout::output(
        Command::new("ip")
            .arg("route")
            .arg("replace")
            .arg(route_target)
            .arg("dev")
            .arg(name),
        super::command_timeout::NETWORK_COMMAND_TIMEOUT,
    )?;
    if !out.status.success() {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!(
                "cmd=ip route replace {} dev {},out={:?}",
                route_target, name, out
            ),
        ));
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn run_linux_legacy_route(
    operation: &str,
    name: &str,
    address: Ipv4Addr,
    netmask: Ipv4Addr,
) -> io::Result<()> {
    let (target_kind, target) = if netmask.is_broadcast() {
        ("-host", address.to_string())
    } else {
        (
            "-net",
            format!("{address}/{}", u32::from(netmask).count_ones()),
        )
    };
    let mut command = std::process::Command::new("route");
    command.args([operation, target_kind, &target, name]);
    let out = super::command_timeout::output(
        &mut command,
        super::command_timeout::NETWORK_COMMAND_TIMEOUT,
    )?;
    if !out.status.success() {
        return Err(io::Error::other(format!("{command:?} failed: {out:?}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_route_passes_interface_as_a_separate_argument() {
        let command = macos_add_route_command(
            "utun9",
            Ipv4Addr::new(224, 0, 0, 0),
            Ipv4Addr::new(240, 0, 0, 0),
        );
        assert_eq!(command.get_program(), "route");
        assert!(command.get_args().eq([
            "-n",
            "add",
            "224.0.0.0",
            "-netmask",
            "240.0.0.0",
            "-interface",
            "utun9"
        ]));
    }
}
