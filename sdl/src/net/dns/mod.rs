pub(crate) mod forward;
#[cfg(target_os = "linux")]
pub(crate) mod linux;
pub(crate) mod local;
#[cfg(any(test, target_os = "macos"))]
pub(crate) mod macos;
#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
pub(crate) mod platform;
pub(crate) mod query;
pub(crate) mod tunnel;
#[cfg(target_os = "windows")]
pub(crate) mod windows;

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn split_dns_domain(value: &str) -> std::io::Result<&str> {
    let domain = value.strip_prefix('~').unwrap_or(value);
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    // The root routing domain belongs to exit-node DNS, not split DNS.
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
        Ok(domain)
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid split DNS routing domain {value:?}"),
        ))
    }
}
