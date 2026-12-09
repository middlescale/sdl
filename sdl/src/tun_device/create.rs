use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use tun_rs::SyncDevice;

use crate::net::system_route::add_route;
use crate::{DeviceConfig, ErrorInfo, ErrorType};

#[cfg(any(target_os = "windows", target_os = "linux"))]
const DEFAULT_TUN_NAME: &str = "sdl-tun";

pub fn create_device(config: DeviceConfig) -> Result<Arc<SyncDevice>, ErrorInfo> {
    let device = match create_sync_device(&config) {
        Ok(device) => device,
        Err(e) => {
            return Err(ErrorInfo::new_msg(
                ErrorType::FailedToCreateDevice,
                format!("create device {:?}", e),
            ));
        }
    };
    #[cfg(windows)]
    let index = device.if_index().unwrap();
    #[cfg(unix)]
    let index = &device.name().unwrap();
    if let Err(e) = add_route(index, Ipv4Addr::BROADCAST, Ipv4Addr::BROADCAST) {
        log::warn!("添加广播路由失败 ={:?}", e);
    }

    if let Err(e) = add_route(
        index,
        Ipv4Addr::from([224, 0, 0, 0]),
        Ipv4Addr::from([240, 0, 0, 0]),
    ) {
        log::warn!("添加组播路由失败 ={:?}", e);
    }

    Ok(device)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn validate_tun_name(name: &str) -> io::Result<()> {
    crate::net::validate_iface_name(name, "TUN device name")
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
    if name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "TUN device name must be at most {} bytes",
                libc::IFNAMSIZ - 1
            ),
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn create_sync_device(config: &DeviceConfig) -> io::Result<Arc<SyncDevice>> {
    #[cfg(target_os = "macos")]
    if let Some(name) = config.device_name.as_deref() {
        validate_tun_name(name)?;
    }
    let mut tun_builder = tun_rs::DeviceBuilder::new();
    tun_builder = tun_builder.ipv4(config.virtual_ip, config.virtual_netmask, None);

    match &config.device_name {
        None => {
            #[cfg(target_os = "windows")]
            {
                tun_builder = tun_builder.name(DEFAULT_TUN_NAME);
            }
        }
        Some(name) => {
            tun_builder = tun_builder.name(name);
        }
    }

    #[cfg(target_os = "windows")]
    {
        tun_builder = tun_builder.metric(0).ring_capacity(4 * 1024 * 1024);
    }

    let device = tun_builder.mtu(config.mtu as u16).build_sync()?;
    Ok(Arc::new(device))
}

#[cfg(target_os = "linux")]
fn create_sync_device(config: &DeviceConfig) -> io::Result<Arc<SyncDevice>> {
    let name = config.device_name.as_deref().unwrap_or(DEFAULT_TUN_NAME);
    let device = open_exclusive_tun(name)?;
    device.set_mtu(config.mtu as u16)?;
    device.set_network_address(config.virtual_ip, config.virtual_netmask, None)?;
    device.enabled(true)?;
    device.set_nonblocking(true)?;
    Ok(Arc::new(device))
}

#[cfg(target_os = "linux")]
fn open_exclusive_tun(name: &str) -> io::Result<SyncDevice> {
    use std::os::fd::{AsRawFd, IntoRawFd};

    validate_tun_name(name)?;
    let fd = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")?;
    // SAFETY: a zeroed ifreq is valid, and the validated name fits with a NUL terminator.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dest, src) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *dest = src as libc::c_char;
    }
    // The exclusive flag makes the kernel reject existing interfaces atomically.
    // Do not attach to or delete a device just because its name matches.
    req.ifr_ifru.ifru_flags =
        (libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL) as libc::c_short;
    // SAFETY: the descriptor is open and req has the layout required by TUNSETIFF.
    if unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF, &mut req) } < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::new(
            err.kind(),
            format!("cannot create exclusive TUN device {name}: {err}"),
        ));
    }
    // SAFETY: TUNSETIFF succeeded, and ownership of the descriptor moves to SyncDevice.
    unsafe { SyncDevice::from_fd(fd.into_raw_fd()) }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;

    #[test]
    fn tun_names_must_fit_in_ifreq_and_cannot_be_options_or_paths() {
        assert!(validate_tun_name("utun9").is_ok());
        assert!(validate_tun_name("sdl-tun.2").is_ok());
        assert!(validate_tun_name(&"a".repeat(libc::IFNAMSIZ - 1)).is_ok());
        for invalid in ["", "-tun", "..", "a/b", "a b", "a\nb", "a%u"] {
            assert_eq!(
                validate_tun_name(invalid).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert_eq!(
            validate_tun_name(&"a".repeat(libc::IFNAMSIZ))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires /dev/net/tun and CAP_NET_ADMIN in an isolated Linux network namespace"]
    fn linux_tun_refuses_existing_device_and_releases_its_name_on_drop() -> io::Result<()> {
        let name = format!("sdl-x{:08x}", rand::random::<u32>());
        let device = open_exclusive_tun(&name)?;
        assert_eq!(device.name()?, name);
        assert!(open_exclusive_tun(&name).is_err());
        assert_eq!(device.name()?, name);
        drop(device);
        open_exclusive_tun(&name)?;
        Ok(())
    }
}
