use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::IpAddr;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::DnsProfile;

const MANAGED_HEADER: &str = "# managed by sdl\n";

#[cfg(target_os = "macos")]
pub(crate) fn apply_split_dns(
    _interface_name: &str,
    previous_profile: Option<&DnsProfile>,
    profile: &DnsProfile,
) -> io::Result<Vec<String>> {
    apply_split_dns_in_dir(&resolver_dir(), previous_profile, profile)
}

#[cfg(target_os = "macos")]
pub(crate) fn revert_split_dns(previous_profile: Option<&DnsProfile>) -> io::Result<()> {
    revert_split_dns_in_dir(&resolver_dir(), previous_profile)
}

fn apply_split_dns_in_dir(
    resolver_dir: &Path,
    previous_profile: Option<&DnsProfile>,
    profile: &DnsProfile,
) -> io::Result<Vec<String>> {
    if profile.servers.is_empty() || profile.match_domains.is_empty() {
        return Ok(Vec::new());
    }
    let previous = ResolverProfile::prepare(previous_profile)?;
    let current = ResolverProfile::prepare(Some(profile))?;
    if let Err(err) = reconcile_resolver_files_in_dir(resolver_dir, &previous, &current) {
        return rollback_apply_failure_in_dir(resolver_dir, &previous, &current, err);
    }
    Ok(current.domains)
}

fn revert_split_dns_in_dir(
    resolver_dir: &Path,
    previous_profile: Option<&DnsProfile>,
) -> io::Result<()> {
    let previous = ResolverProfile::prepare(previous_profile)?;
    reconcile_resolver_files_in_dir(resolver_dir, &previous, &ResolverProfile::default())
}

#[derive(Default)]
struct ResolverProfile {
    domains: Vec<String>,
    content: String,
}

impl ResolverProfile {
    fn prepare(profile: Option<&DnsProfile>) -> io::Result<Self> {
        let Some(profile) = profile else {
            return Ok(Self::default());
        };
        Ok(Self {
            domains: normalize_match_domains(&profile.match_domains)?,
            content: build_resolver_contents(profile)?,
        })
    }
}

fn reconcile_resolver_files_in_dir(
    resolver_dir: &Path,
    previous: &ResolverProfile,
    current: &ResolverProfile,
) -> io::Result<()> {
    if !current.domains.is_empty() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o755);
        builder.create(resolver_dir)?;
    }
    // /etc is itself a symlink on macOS, so anchor the paths to the resolved directory.
    let resolver_dir = match resolver_dir.canonicalize() {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound && current.domains.is_empty() => {
            return Ok(())
        }
        Err(err) => return Err(err),
    };

    for domain in &current.domains {
        let path = resolver_path(&resolver_dir, domain)?;
        let replace = match resolver_file_status(&path)? {
            ResolverFileStatus::Managed => true,
            ResolverFileStatus::Missing => false,
            ResolverFileStatus::Unmanaged => {
                return Err(io::Error::other(format!(
                    "refuse to overwrite unmanaged resolver file {}",
                    path.display()
                )));
            }
        };
        write_resolver_file(&resolver_dir, &path, &current.content, replace)?;
    }
    for domain in &previous.domains {
        if current.domains.contains(domain) {
            continue;
        }
        let path = resolver_path(&resolver_dir, domain)?;
        match resolver_file_status(&path)? {
            ResolverFileStatus::Managed => fs::remove_file(path)?,
            ResolverFileStatus::Unmanaged => {
                log::warn!("skip unmanaged resolver file {}", path.display())
            }
            ResolverFileStatus::Missing => {}
        }
    }
    Ok(())
}

fn rollback_apply_failure_in_dir(
    resolver_dir: &Path,
    previous: &ResolverProfile,
    current: &ResolverProfile,
    err: io::Error,
) -> io::Result<Vec<String>> {
    let kind = err.kind();
    let err_msg = err.to_string();
    match reconcile_resolver_files_in_dir(resolver_dir, current, previous) {
        Ok(()) => Err(io::Error::new(kind, err_msg)),
        Err(rollback_err) => Err(io::Error::new(
            kind,
            format!("{err_msg}; rollback to previous split DNS state failed: {rollback_err}"),
        )),
    }
}

#[cfg(target_os = "macos")]
fn resolver_dir() -> PathBuf {
    std::env::var_os("SDL_MACOS_RESOLVER_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/resolver"))
}

fn resolver_path(resolver_dir: &Path, domain: &str) -> io::Result<PathBuf> {
    let path = resolver_dir.join(domain);
    if path.parent() != Some(resolver_dir) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "resolver path is not a direct child of the resolver directory",
        ));
    }
    Ok(path)
}

fn build_resolver_contents(profile: &DnsProfile) -> io::Result<String> {
    let mut content = String::from(MANAGED_HEADER);
    for server in &profile.servers {
        let server = server.parse::<IpAddr>().map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid DNS server IP {server:?}: {err}"),
            )
        })?;
        content.push_str("nameserver ");
        content.push_str(&server.to_string());
        content.push('\n');
    }
    Ok(content)
}

enum ResolverFileStatus {
    Missing,
    Unmanaged,
    Managed,
}

fn resolver_file_status(path: &Path) -> io::Result<ResolverFileStatus> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => return Ok(ResolverFileStatus::Unmanaged),
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(ResolverFileStatus::Missing)
        }
        Err(err) => return Err(err),
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Ok(ResolverFileStatus::Unmanaged);
    }
    let mut header = [0; MANAGED_HEADER.len()];
    match file.read_exact(&mut header) {
        Ok(()) if header == MANAGED_HEADER.as_bytes() => Ok(ResolverFileStatus::Managed),
        Ok(()) => Ok(ResolverFileStatus::Unmanaged),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(ResolverFileStatus::Unmanaged),
        Err(err) => Err(err),
    }
}

fn write_resolver_file(dir: &Path, path: &Path, content: &str, replace: bool) -> io::Result<()> {
    let temp = dir.join(format!(".sdl-resolver-{:016x}", rand::random::<u64>()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o644);
    let mut file = options.open(&temp)?;
    let result = file.write_all(content.as_bytes());
    drop(file);
    let result = result.and_then(|()| {
        if replace {
            // Replace the directory entry rather than writing through an existing link.
            fs::rename(&temp, path)
        } else {
            // Do not overwrite a file that appeared since the ownership check.
            fs::hard_link(&temp, path)
        }
    });
    if let Err(err) = fs::remove_file(&temp) {
        if err.kind() != io::ErrorKind::NotFound {
            log::warn!(
                "failed to remove temporary resolver file {}: {err}",
                temp.display()
            );
        }
    }
    result
}

fn normalize_match_domains(domains: &[String]) -> io::Result<Vec<String>> {
    let mut normalized = Vec::with_capacity(domains.len());
    for domain in domains {
        let domain = super::split_dns_domain(domain.trim_matches(' '))?.to_ascii_lowercase();
        if normalized.iter().all(|existing| existing != &domain) {
            normalized.push(domain);
        }
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::{
        apply_split_dns_in_dir, build_resolver_contents, normalize_match_domains,
        revert_split_dns_in_dir,
    };
    use crate::DnsProfile;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_resolver_dir() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("sdl-macos-dns-test-{nanos}"))
    }

    #[test]
    fn normalize_match_domains_dedups_and_trims() {
        let domains = normalize_match_domains(&[
            "~MS.NET".into(),
            "sales.ms.net.".into(),
            "sales.ms.net".into(),
        ])
        .unwrap();
        assert_eq!(domains, vec!["ms.net", "sales.ms.net"]);
    }

    #[test]
    fn build_resolver_contents_lists_nameservers() {
        let content = build_resolver_contents(&DnsProfile {
            servers: vec!["10.26.0.53".into(), "2001:db8:0::53".into()],
            match_domains: vec!["ms.net".into()],
            peer_name_domain: "ms.net".into(),
        })
        .unwrap();
        assert_eq!(
            content,
            "# managed by sdl\nnameserver 10.26.0.53\nnameserver 2001:db8::53\n"
        );
    }

    #[test]
    fn invalid_profile_is_rejected_before_touching_resolver_files() {
        let resolver_dir = temp_resolver_dir();
        for invalid_domain in ["", "~.", "corp..net", "corp/net", "corp\\net", "corp\nnet"] {
            let profile = DnsProfile {
                servers: vec!["10.26.0.53".into()],
                match_domains: vec!["ms.net".into(), invalid_domain.into()],
                peer_name_domain: "ms.net".into(),
            };
            assert_eq!(
                apply_split_dns_in_dir(&resolver_dir, None, &profile)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
            assert_eq!(
                revert_split_dns_in_dir(&resolver_dir, Some(&profile))
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
            assert!(!resolver_dir.exists());
        }
        let profile = DnsProfile {
            servers: vec!["10.26.0.53\ninvalid".into()],
            match_domains: vec!["ms.net".into()],
            peer_name_domain: "ms.net".into(),
        };
        assert_eq!(
            apply_split_dns_in_dir(&resolver_dir, None, &profile)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
        assert!(!resolver_dir.exists());
    }

    #[cfg(unix)]
    #[test]
    fn resolver_symlink_is_neither_written_through_nor_removed() {
        use std::os::unix::fs::symlink;

        let root = temp_resolver_dir();
        let resolver_dir = root.join("resolver");
        fs::create_dir_all(&resolver_dir).unwrap();
        let target = root.join("keep");
        let original = "# managed by sdl\nnameserver 192.0.2.1\n";
        fs::write(&target, original).unwrap();
        let link = resolver_dir.join("ms.net");
        symlink(&target, &link).unwrap();
        let profile = DnsProfile {
            servers: vec!["10.26.0.53".into()],
            match_domains: vec!["ms.net".into()],
            peer_name_domain: "ms.net".into(),
        };
        assert!(apply_split_dns_in_dir(&resolver_dir, None, &profile).is_err());
        revert_split_dns_in_dir(&resolver_dir, Some(&profile)).unwrap();
        assert!(fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_to_string(&target).unwrap(), original);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn replacing_managed_resolver_does_not_write_through_a_hard_link() {
        let root = temp_resolver_dir();
        let resolver_dir = root.join("resolver");
        let mut profile = DnsProfile {
            servers: vec!["192.0.2.1".into()],
            match_domains: vec!["ms.net".into()],
            peer_name_domain: "ms.net".into(),
        };
        apply_split_dns_in_dir(&resolver_dir, None, &profile).unwrap();
        let path = resolver_dir.join("ms.net");
        let alias = root.join("keep");
        fs::hard_link(&path, &alias).unwrap();

        let previous = profile.clone();
        profile.servers = vec!["192.0.2.2".into()];
        apply_split_dns_in_dir(&resolver_dir, Some(&previous), &profile).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            build_resolver_contents(&profile).unwrap()
        );
        assert_eq!(
            fs::read_to_string(&alias).unwrap(),
            build_resolver_contents(&previous).unwrap()
        );
        assert_eq!(fs::read_dir(&resolver_dir).unwrap().count(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn apply_and_revert_split_dns_manage_resolver_files() {
        let resolver_dir = temp_resolver_dir();
        let profile = DnsProfile {
            servers: vec!["10.26.0.53".into()],
            match_domains: vec!["~ms.net".into(), "sales.ms.net".into()],
            peer_name_domain: "sales.ms.net".into(),
        };

        let domains = apply_split_dns_in_dir(&resolver_dir, None, &profile).unwrap();
        assert_eq!(domains, vec!["ms.net", "sales.ms.net"]);
        assert_eq!(
            fs::read_to_string(resolver_dir.join("ms.net")).unwrap(),
            "# managed by sdl\nnameserver 10.26.0.53\n"
        );

        revert_split_dns_in_dir(&resolver_dir, Some(&profile)).unwrap();
        assert!(!resolver_dir.join("ms.net").exists());
        assert!(!resolver_dir.join("sales.ms.net").exists());

        let _ = fs::remove_dir_all(&resolver_dir);
    }

    #[test]
    fn apply_split_dns_rejects_unmanaged_file() {
        let resolver_dir = temp_resolver_dir();
        fs::create_dir_all(&resolver_dir).unwrap();
        fs::write(resolver_dir.join("ms.net"), "nameserver 1.1.1.1\n").unwrap();

        let err = apply_split_dns_in_dir(
            &resolver_dir,
            None,
            &DnsProfile {
                servers: vec!["10.26.0.53".into()],
                match_domains: vec!["ms.net".into()],
                peer_name_domain: "ms.net".into(),
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("unmanaged resolver file"));

        let _ = fs::remove_dir_all(&resolver_dir);
    }

    #[test]
    fn apply_split_dns_rolls_back_to_previous_profile_on_failure() {
        let resolver_dir = temp_resolver_dir();
        fs::create_dir_all(&resolver_dir).unwrap();

        let previous_profile = DnsProfile {
            servers: vec!["10.26.0.53".into()],
            match_domains: vec!["ms.net".into()],
            peer_name_domain: "ms.net".into(),
        };
        let next_profile = DnsProfile {
            servers: vec!["10.26.0.54".into()],
            match_domains: vec!["ms.net".into(), "sales.ms.net".into()],
            peer_name_domain: "sales.ms.net".into(),
        };

        apply_split_dns_in_dir(&resolver_dir, None, &previous_profile).unwrap();
        fs::write(resolver_dir.join("sales.ms.net"), "nameserver 1.1.1.1\n").unwrap();

        let err = apply_split_dns_in_dir(&resolver_dir, Some(&previous_profile), &next_profile)
            .unwrap_err();
        assert!(err.to_string().contains("unmanaged resolver file"));
        assert_eq!(
            fs::read_to_string(resolver_dir.join("ms.net")).unwrap(),
            "# managed by sdl\nnameserver 10.26.0.53\n"
        );
        assert_eq!(
            fs::read_to_string(resolver_dir.join("sales.ms.net")).unwrap(),
            "nameserver 1.1.1.1\n"
        );

        let _ = fs::remove_dir_all(&resolver_dir);
    }
}
