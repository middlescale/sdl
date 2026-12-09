use anyhow::{anyhow, Context};
use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::{Signature, Signer, SigningKey};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OnlineSessionKeyMaterial {
    private_key: [u8; 32],
    public_key: [u8; 32],
}

impl OnlineSessionKeyMaterial {
    pub fn generate() -> Self {
        let mut private_key = [0u8; 32];
        OsRng.fill_bytes(&mut private_key);
        let public_key = MontgomeryPoint::mul_base_clamped(private_key).to_bytes();
        Self {
            private_key,
            public_key,
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }
}

pub fn derive_peer_session_key(
    online_session_key: &OnlineSessionKeyMaterial,
    peer_online_kx_pub: &[u8],
    group: &str,
) -> anyhow::Result<[u8; 32]> {
    let peer_pub_key: [u8; 32] = peer_online_kx_pub
        .try_into()
        .map_err(|_| anyhow!("invalid peer online key length"))?;
    let peer_point = MontgomeryPoint(peer_pub_key);

    let shared = peer_point
        .mul_clamped(online_session_key.private_key)
        .to_bytes();
    if shared.iter().all(|byte| *byte == 0) {
        return Err(anyhow!("invalid peer shared secret"));
    }

    let local_pub_key = online_session_key.public_key();
    let (first_pub, second_pub) = if local_pub_key.as_slice() <= peer_online_kx_pub {
        (local_pub_key.as_slice(), peer_online_kx_pub)
    } else {
        (peer_online_kx_pub, local_pub_key.as_slice())
    };

    let mut hasher = Sha256::new();
    hasher.update(b"sdl-peer-session-v2");
    hasher.update((group.len() as u32).to_be_bytes());
    hasher.update(group.as_bytes());
    hasher.update(shared);
    hasher.update(first_pub);
    hasher.update(second_pub);
    Ok(hasher.finalize().into())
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
    use super::{derive_peer_session_key, OnlineSessionKeyMaterial};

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

    #[test]
    fn derive_peer_session_key_is_symmetric() {
        let alice = OnlineSessionKeyMaterial::generate();
        let bob = OnlineSessionKeyMaterial::generate();
        let token = "ms.net";

        let alice_key = derive_peer_session_key(&alice, &bob.public_key(), token)
            .expect("derive alice session key");
        let bob_key = derive_peer_session_key(&bob, &alice.public_key(), token)
            .expect("derive bob session key");

        assert_eq!(alice_key, bob_key);
    }

    #[test]
    fn online_session_key_is_random_per_generation() {
        let first = OnlineSessionKeyMaterial::generate();
        let second = OnlineSessionKeyMaterial::generate();
        assert_ne!(first.public_key(), second.public_key());
    }

    #[test]
    fn derive_peer_session_key_rejects_invalid_peer_key_length() {
        let alice = OnlineSessionKeyMaterial::generate();
        let err = derive_peer_session_key(&alice, &[1, 2, 3], "ms.net").unwrap_err();
        assert!(err.to_string().contains("invalid peer online key length"));
    }

    #[test]
    fn derive_peer_session_key_changes_with_group() {
        let alice = OnlineSessionKeyMaterial::generate();
        let bob = OnlineSessionKeyMaterial::generate();

        let first = derive_peer_session_key(&alice, &bob.public_key(), "group-a")
            .expect("derive key for group-a");
        let second = derive_peer_session_key(&alice, &bob.public_key(), "group-b")
            .expect("derive key for group-b");

        assert_ne!(first, second);
    }
}
