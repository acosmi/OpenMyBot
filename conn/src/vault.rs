use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::local::ensure_private_dir;

pub(crate) const VAULT_KEY_NAME: &str = "vault.key";
pub(crate) const VAULT_DATA_NAME: &str = "vault.enc";
const VAULT_AAD: &[u8] = b"connectors-gateway-vault-v1";
const VAULT_VERSION: u8 = 1;
const MAX_SECRET_BYTES: usize = 4096;

#[derive(Debug, thiserror::Error)]
pub(crate) enum VaultError {
    #[error("vault_io_error")]
    Io,
    #[error("vault_permissions_invalid")]
    Permissions,
    #[error("vault_invalid_key")]
    InvalidKey,
    #[error("vault_corrupted")]
    Corrupted,
    #[error("vault_decrypt_failed")]
    DecryptFailed,
    #[error("secret_not_found")]
    NotFound,
    #[error("invalid_secret")]
    InvalidSecret,
}

pub(crate) struct VaultKey(Zeroizing<[u8; 32]>);

impl VaultKey {
    pub fn generate() -> Result<Self, VaultError> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(bytes.as_mut()).map_err(|_| VaultError::Io)?;
        Ok(Self(bytes))
    }

    pub fn from_encoded(mut raw: Zeroizing<String>) -> Result<Self, VaultError> {
        let trimmed_len = raw.trim_end_matches(['\n', '\r']).len();
        raw.truncate(trimmed_len);
        let decoded = if raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut out = Zeroizing::new(Vec::with_capacity(32));
            for pair in raw.as_bytes().as_chunks::<2>().0 {
                let s = std::str::from_utf8(pair).map_err(|_| VaultError::InvalidKey)?;
                let byte = u8::from_str_radix(s, 16).map_err(|_| VaultError::InvalidKey)?;
                out.push(byte);
            }
            out
        } else {
            Zeroizing::new(
                STANDARD
                    .decode(raw.as_bytes())
                    .map_err(|_| VaultError::InvalidKey)?,
            )
        };
        if decoded.len() != 32 {
            return Err(VaultError::InvalidKey);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&decoded);
        Ok(Self(key))
    }

    fn load_or_create(state_dir: &Path) -> Result<Self, VaultError> {
        let key_path = state_dir.join(VAULT_KEY_NAME);
        match fs::symlink_metadata(&key_path) {
            Ok(meta) => {
                if !meta.file_type().is_file() || meta.permissions().mode() & 0o077 != 0 {
                    return Err(VaultError::Permissions);
                }
                let raw = Zeroizing::new(fs::read(&key_path).map_err(|_| VaultError::Io)?);
                if raw.len() != 32 {
                    return Err(VaultError::InvalidKey);
                }
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&raw);
                Ok(Self(key))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if fs::symlink_metadata(state_dir.join(VAULT_DATA_NAME)).is_ok() {
                    return Err(VaultError::InvalidKey);
                }
                let key = Self::generate()?;
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&key_path)
                    .map_err(|_| VaultError::Io)?;
                file.write_all(key.0.as_ref()).map_err(|_| VaultError::Io)?;
                file.sync_all().map_err(|_| VaultError::Io)?;
                Ok(key)
            }
            Err(_) => Err(VaultError::Io),
        }
    }
}

impl fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultKey(<redacted>)")
    }
}

#[derive(Deserialize, Serialize)]
struct VaultEnvelope {
    version: u8,
    nonce: String,
    ciphertext: String,
}

pub(crate) struct LocalVault {
    data_path: PathBuf,
    key: VaultKey,
    io_lock: Mutex<()>,
}

impl fmt::Debug for LocalVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalVault")
            .field("data_path", &self.data_path)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl LocalVault {
    pub fn open(state_dir: &Path) -> Result<Self, VaultError> {
        let dir = ensure_private_dir(state_dir).map_err(|_| VaultError::Permissions)?;
        let key = VaultKey::load_or_create(&dir)?;
        Ok(Self {
            data_path: dir.join(VAULT_DATA_NAME),
            key,
            io_lock: Mutex::new(()),
        })
    }

    pub fn open_with_key(state_dir: &Path, key: VaultKey) -> Result<Self, VaultError> {
        let dir = ensure_private_dir(state_dir).map_err(|_| VaultError::Permissions)?;
        Ok(Self {
            data_path: dir.join(VAULT_DATA_NAME),
            key,
            io_lock: Mutex::new(()),
        })
    }

    pub fn set_secret(&self, name: &str, mut secret: Zeroizing<String>) -> Result<(), VaultError> {
        let trimmed_len = secret.trim_end_matches(['\n', '\r']).len();
        secret.truncate(trimmed_len);
        if name.is_empty()
            || name.len() > 128
            || secret.is_empty()
            || secret.len() > MAX_SECRET_BYTES
            || secret.contains('\0')
        {
            return Err(VaultError::InvalidSecret);
        }
        let _guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut entries = self.read_all()?;
        entries.insert(name.to_owned(), secret);
        self.write_all(&entries)
    }

    pub fn get_secret(&self, name: &str) -> Result<Zeroizing<String>, VaultError> {
        let _guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut entries = self.read_all()?;
        entries.remove(name).ok_or(VaultError::NotFound)
    }

    pub fn has_secret(&self, name: &str) -> Result<bool, VaultError> {
        match self.get_secret(name) {
            Ok(_) => Ok(true),
            Err(VaultError::NotFound) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn read_all(&self) -> Result<BTreeMap<String, Zeroizing<String>>, VaultError> {
        match fs::symlink_metadata(&self.data_path) {
            Ok(meta) => {
                if !meta.file_type().is_file() || meta.permissions().mode() & 0o077 != 0 {
                    return Err(VaultError::Permissions);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(_) => return Err(VaultError::Io),
        }

        let raw = fs::read(&self.data_path).map_err(|_| VaultError::Io)?;
        let envelope: VaultEnvelope =
            serde_json::from_slice(&raw).map_err(|_| VaultError::Corrupted)?;
        if envelope.version != VAULT_VERSION {
            return Err(VaultError::Corrupted);
        }
        let nonce_bytes = STANDARD
            .decode(&envelope.nonce)
            .map_err(|_| VaultError::Corrupted)?;
        if nonce_bytes.len() != 12 {
            return Err(VaultError::Corrupted);
        }
        let ciphertext = STANDARD
            .decode(&envelope.ciphertext)
            .map_err(|_| VaultError::Corrupted)?;
        let cipher = Aes256Gcm::new(self.key.0.as_ref().into());
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_bytes),
                    Payload {
                        msg: &ciphertext,
                        aad: VAULT_AAD,
                    },
                )
                .map_err(|_| VaultError::DecryptFailed)?,
        );
        let decoded: BTreeMap<String, String> =
            serde_json::from_slice(&plaintext).map_err(|_| VaultError::Corrupted)?;
        Ok(decoded
            .into_iter()
            .map(|(k, v)| (k, Zeroizing::new(v)))
            .collect())
    }

    fn write_all(&self, entries: &BTreeMap<String, Zeroizing<String>>) -> Result<(), VaultError> {
        let map: BTreeMap<&str, &str> = entries
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let plaintext = Zeroizing::new(serde_json::to_vec(&map).map_err(|_| VaultError::Io)?);
        let mut nonce_bytes = [0u8; 12];
        getrandom::getrandom(&mut nonce_bytes).map_err(|_| VaultError::Io)?;
        let cipher = Aes256Gcm::new(self.key.0.as_ref().into());
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext.as_slice(),
                    aad: VAULT_AAD,
                },
            )
            .map_err(|_| VaultError::Io)?;
        let envelope = VaultEnvelope {
            version: VAULT_VERSION,
            nonce: STANDARD.encode(nonce_bytes),
            ciphertext: STANDARD.encode(ciphertext),
        };
        let encoded = serde_json::to_vec(&envelope).map_err(|_| VaultError::Io)?;

        let mut suffix = [0u8; 8];
        getrandom::getrandom(&mut suffix).map_err(|_| VaultError::Io)?;
        let tmp_name = format!("{VAULT_DATA_NAME}.{:x}.tmp", u64::from_le_bytes(suffix));
        let tmp_path = self.data_path.with_file_name(tmp_name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|_| VaultError::Io)?;
        if file.write_all(&encoded).is_err() || file.sync_all().is_err() {
            let _ = fs::remove_file(&tmp_path);
            return Err(VaultError::Io);
        }
        if fs::rename(&tmp_path, &self.data_path).is_err() {
            let _ = fs::remove_file(&tmp_path);
            return Err(VaultError::Io);
        }
        Ok(())
    }
}
