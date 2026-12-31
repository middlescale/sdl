#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
pub(crate) mod command_timeout;
pub(crate) mod dns;
pub mod exit_node;
pub(crate) mod path_classifier;
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
pub(crate) mod system_route;
pub(crate) mod underlay_monitor;

pub(crate) fn validate_iface_name(value: &str, label: &str) -> anyhow::Result<()> {
    if value.is_empty() {
        anyhow::bail!("{label} cannot be empty");
    }
    if value.len() > 64 {
        anyhow::bail!("{label} too long");
    }
    if value.starts_with('-')
        || matches!(value, "." | "..")
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b':' | b'_' | b'-'))
    {
        anyhow::bail!("{label} contains invalid characters");
    }
    Ok(())
}
