use anyhow::{anyhow, Context};
use ed25519_dalek::{Signature, Signer, SigningKey};
use rand::rngs::OsRng;
use std::path::PathBuf;

const DEVICE_KEY_LEN: usize = 32;
const DEVICE_KEY_ALG: &str = "ed25519";

pub fn device_key_alg() -> &'static str {
    DEVICE_KEY_ALG
}

pub fn load_or_create_device_public_key(device_id: &str) -> anyhow::Result<Vec<u8>> {
    Ok(load_or_create_device_signing_key(device_id)?
        .verifying_key()
        .to_bytes()
        .to_vec())
}

pub fn load_or_create_device_signing_key(device_id: &str) -> anyhow::Result<SigningKey> {
    let key_path = resolve_device_key_path(device_id)?;
    #[cfg(unix)]
    return load_or_create_unix_key(&key_path);
    #[cfg(not(unix))]
    {
        let signing_key = if key_path.exists() {
            let key_bytes = std::fs::read(&key_path)
                .with_context(|| format!("read device key failed: {:?}", key_path))?;
            let key_bytes: [u8; DEVICE_KEY_LEN] = key_bytes
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("invalid device key bytes"))?;
            SigningKey::from_bytes(&key_bytes)
        } else {
            if let Some(parent) = key_path.parent() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!("create device key parent dir failed: {:?}", parent)
                })?;
            }
            let signing_key = SigningKey::generate(&mut OsRng);
            std::fs::write(&key_path, signing_key.to_bytes())
                .with_context(|| format!("write device key failed: {:?}", key_path))?;
            signing_key
        };
        Ok(signing_key)
    }
}

#[cfg(unix)]
fn load_or_create_unix_key(path: &std::path::Path) -> anyhow::Result<SigningKey> {
    use std::fs::{self, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let read = || -> io::Result<SigningKey> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "insecure device key file",
            ));
        }
        let mut bytes = Vec::with_capacity(DEVICE_KEY_LEN);
        file.take((DEVICE_KEY_LEN + 1) as u64)
            .read_to_end(&mut bytes)?;
        let bytes: [u8; DEVICE_KEY_LEN] = bytes
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid device key bytes"))?;
        Ok(SigningKey::from_bytes(&bytes))
    };
    match read() {
        Ok(key) => return Ok(key),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err).with_context(|| format!("read device key {path:?}")),
    }
    let dir = path.parent().context("missing device key parent")?;
    let temporary = dir.join(format!(".sdl-key-{:016x}", rand::random::<u64>()));
    let key = SigningKey::generate(&mut OsRng);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)
        .with_context(|| format!("cannot create device key {path:?}; prepare the private parent directory {dir:?} before starting SDL"))?;
    let result = file
        .write_all(&key.to_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::hard_link(&temporary, path));
    let _ = fs::remove_file(&temporary);
    match result {
        Ok(()) => Ok(key),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            read().context("read concurrently created device key")
        }
        Err(err) => Err(err).with_context(|| format!("create device key {path:?}")),
    }
}

pub fn sign_device_payload(device_id: &str, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
    let signing_key = load_or_create_device_signing_key(device_id)?;
    let signature: Signature = signing_key.sign(payload);
    Ok(signature.to_bytes().to_vec())
}

fn resolve_device_key_path(device_id: &str) -> anyhow::Result<PathBuf> {
    if let Some(path) = std::env::var_os("SDL_DEVICE_KEY_PATH") {
        if !path.is_empty() {
            return Ok(PathBuf::from(path));
        }
    }
    Err(anyhow!(
        "SDL_DEVICE_KEY_PATH is not set for device_id={}",
        device_id
    ))
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn unix_device_key_requires_an_existing_parent_directory() {
        let dir = std::env::temp_dir().join(format!(
            "sdl-missing-key-dir-{:016x}",
            rand::random::<u64>()
        ));
        let path = dir.join("device.key");
        let err = super::load_or_create_unix_key(&path)
            .err()
            .expect("missing key directory must fail");
        assert!(err
            .to_string()
            .contains("prepare the private parent directory"));
        assert!(!dir.exists());
    }

    #[cfg(unix)]
    #[test]
    fn unix_device_key_is_private_and_not_read_through_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("sdl-key-test-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("device.key");
        let key = super::load_or_create_unix_key(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            super::load_or_create_unix_key(&path).unwrap().to_bytes(),
            key.to_bytes()
        );
        let alias = dir.join("alias");
        symlink(&path, &alias).unwrap();
        assert!(super::load_or_create_unix_key(&alias).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
