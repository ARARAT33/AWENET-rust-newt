use crate::erasure::{Field, Gf16, Gf8, ReedSolomon};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key, Nonce,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const MAGIC: &[u8] = b"AWE-DRIVE-V1";
const NONCE_LEN: usize = 12;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkRef {
    pub index: u32,
    pub hash: [u8; 32],
    pub size: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoragePolicy {
    pub data_shards: usize,
    pub parity_shards: usize,
    pub max_chunk_size: usize,
    pub replica_count: usize,
}

impl StoragePolicy {
    pub fn hyper_sovereign() -> Self {
        Self {
            data_shards: 450,
            parity_shards: 550,
            max_chunk_size: 4 * 1024 * 1024,
            replica_count: 3,
        }
    }

    pub fn total_shards(&self) -> usize {
        self.data_shards + self.parity_shards
    }

    /// Scale shard count to file size while preserving the 1000-shard ceiling
    /// used by the full-size network policy. Small files stay cheap instead of
    /// paying the CPU/network cost of thousands of mostly empty shards.
    pub fn for_file_size(bytes: usize) -> Self {
        let total = if bytes == 0 {
            12
        } else {
            let chunk_groups = bytes.saturating_add(4 * 1024 * 1024 - 1) / (4 * 1024 * 1024);
            (chunk_groups.saturating_mul(12)).clamp(12, 1000)
        };
        Self::custom_scaled(total)
    }

    pub fn custom_scaled(total_shards: usize) -> Self {
        let total = total_shards.clamp(12, 100_000_000);
        let data = (total as f64 * 0.45) as usize;
        let parity = total - data;
        Self {
            data_shards: data,
            parity_shards: parity,
            max_chunk_size: 4 * 1024 * 1024,
            replica_count: 3,
        }
    }
}

impl Default for StoragePolicy {
    fn default() -> Self {
        Self::custom_scaled(12)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrivateManifest {
    pub file_id: [u8; 32],
    pub original_size: u64,
    pub chunks: Vec<ChunkRef>,
    pub policy: StoragePolicy,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AsMap {
    pub file_id: [u8; 32],
    pub site_id: Option<String>,
    pub filename: String,
    pub total_shards: usize,
    pub data_shards: usize,
    pub parity_shards: usize,
    pub shard_nodes: Vec<Vec<String>>,
}

impl AsMap {
    /// Assign all 1000 shards to deterministic, distinct three-node replica sets.
    /// The node list must come from real discovered peers; this method never invents IDs.
    pub fn assign_all_replicas(&mut self, node_ids: &[String]) -> Result<(), String> {
        if self.total_shards != crate::replication::REQUIRED_SHARDS {
            return Err("AWEP2P storage policy must contain exactly 1000 shards".into());
        }
        if node_ids.len() < crate::replication::REQUIRED_REPLICAS {
            return Err("at least three distinct nodes are required".into());
        }
        for index in 0..self.total_shards {
            let replicas = crate::replication::select_replicas(&self.file_id, index, node_ids);
            if replicas.len() != crate::replication::REQUIRED_REPLICAS {
                return Err(format!("unable to place shard {index} on three nodes"));
            }
            self.assign_replicas(index, replicas)?;
        }
        Ok(())
    }

    pub fn validate_complete_placement(&self) -> Result<(), String> {
        if self.total_shards != crate::replication::REQUIRED_SHARDS
            || self.shard_nodes.len() != crate::replication::REQUIRED_SHARDS
        {
            return Err("manifest does not contain exactly 1000 shard entries".into());
        }
        for (index, replicas) in self.shard_nodes.iter().enumerate() {
            if replicas.len() != crate::replication::REQUIRED_REPLICAS {
                return Err(format!(
                    "shard {index} does not have exactly three replicas"
                ));
            }
            let mut unique = replicas.clone();
            unique.sort();
            unique.dedup();
            if unique.len() != crate::replication::REQUIRED_REPLICAS
                || unique.iter().any(|id| id.is_empty())
            {
                return Err(format!("shard {index} has invalid replica IDs"));
            }
        }
        Ok(())
    }
    pub fn new(file_id: [u8; 32], filename: String, site_id: Option<String>) -> Self {
        let policy = StoragePolicy::hyper_sovereign();
        Self {
            file_id,
            site_id,
            filename,
            total_shards: policy.data_shards + policy.parity_shards,
            data_shards: policy.data_shards,
            parity_shards: policy.parity_shards,
            // Placement is intentionally empty until actual peer IDs are selected.
            // Fabricated node IDs would make a local manifest look distributed without
            // corresponding real replicas on the network.
            shard_nodes: vec![Vec::new(); policy.data_shards + policy.parity_shards],
        }
    }

    pub fn assign_replicas(
        &mut self,
        shard_index: usize,
        node_ids: Vec<String>,
    ) -> Result<(), String> {
        if shard_index >= self.total_shards {
            return Err("shard index out of range".into());
        }
        if node_ids.len() != 3 {
            return Err("exactly three replica nodes are required".into());
        }
        let mut unique = node_ids;
        unique.sort();
        unique.dedup();
        if unique.len() != 3 || unique.iter().any(|id| id.is_empty()) {
            return Err("replica node IDs must be three distinct non-empty IDs".into());
        }
        self.shard_nodes[shard_index] = unique;
        Ok(())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec_pretty(self)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

pub const DAILY_UPLOAD_LIMIT_BYTES: u64 = 50 * 1024 * 1024 * 1024; // 50 GB

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DailyQuotaTracker {
    pub uploaded_today: u64,
    pub last_reset_timestamp: u64,
}

impl Default for DailyQuotaTracker {
    fn default() -> Self {
        Self {
            uploaded_today: 0,
            last_reset_timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        }
    }
}

impl DailyQuotaTracker {
    pub fn check_and_add(&mut self, bytes: u64) -> Result<(), String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now.saturating_sub(self.last_reset_timestamp) >= 86400 {
            self.uploaded_today = 0;
            self.last_reset_timestamp = now;
        }
        if self.uploaded_today.saturating_add(bytes) > DAILY_UPLOAD_LIMIT_BYTES {
            return Err(format!(
                "AWEDrive 50GB/day limit exceeded. Uploaded today: {} MB, requested: {} MB",
                self.uploaded_today / (1024 * 1024),
                bytes / (1024 * 1024)
            ));
        }
        self.uploaded_today += bytes;
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicManifest {
    pub file_id: [u8; 32],
    pub original_size: u64,
    pub chunks: Vec<ChunkRef>,
    pub policy: StoragePolicy,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeStorageStats {
    pub capacity: u64,
    pub used: u64,
    pub objects: u64,
    pub healthy_replicas: u64,
    pub repaired_chunks: u64,
}

pub fn content_id(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

pub fn choose_chunk_size(file_size: u64, max_chunk_size: usize) -> usize {
    let target = if file_size < 16 * 1024 * 1024 {
        256 * 1024
    } else if file_size < 1024 * 1024 * 1024 {
        1024 * 1024
    } else {
        4 * 1024 * 1024
    };
    target.min(max_chunk_size.max(64 * 1024))
}

pub fn encrypt_file(data: &[u8], key_bytes: &[u8; 32]) -> io::Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key_bytes));
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), data)
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "encryption failed"))?;
    let mut out = Vec::with_capacity(MAGIC.len() + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn decrypt_file(blob: &[u8], key_bytes: &[u8; 32]) -> io::Result<Vec<u8>> {
    if blob.len() < MAGIC.len() + NONCE_LEN || &blob[..MAGIC.len()] != MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid AWE Drive object",
        ));
    }
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key_bytes));
    cipher
        .decrypt(
            Nonce::from_slice(&blob[MAGIC.len()..MAGIC.len() + NONCE_LEN]),
            &blob[MAGIC.len() + NONCE_LEN..],
        )
        .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "authentication failed"))
}

pub fn encode_shards(data: &[u8], policy: &StoragePolicy) -> io::Result<Vec<Vec<u8>>> {
    if policy.data_shards == 0 || policy.parity_shards == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid erasure policy",
        ));
    }
    if data.is_empty() {
        return Ok(vec![
            vec![0u8; 1];
            policy.data_shards + policy.parity_shards
        ]);
    }
    let mut shard_len = data.len().div_ceil(policy.data_shards);
    // Policies above 256 total shards use GF(2^16) with 2-byte
    // symbols (see crate::erasure); round the shard length up to even
    // so symbols never straddle shard boundaries. The extra padding
    // sits after the payload in the concatenated data shards, so
    // callers truncating to the original size are unaffected. At or
    // below 256 shards the encoding is byte-identical to the previous
    // external Reed-Solomon crate.
    if policy.total_shards() > Gf8::ORDER && shard_len % 2 == 1 {
        shard_len += 1;
    }
    let mut shards = vec![vec![0u8; shard_len]; policy.data_shards + policy.parity_shards];
    for (i, byte) in data.iter().enumerate() {
        shards[i / shard_len][i % shard_len] = *byte;
    }
    fn encode_with<F: Field>(policy: &StoragePolicy, shards: &mut [Vec<u8>]) -> io::Result<()> {
        ReedSolomon::<F>::new(policy.data_shards, policy.parity_shards)
            .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid Reed-Solomon policy")
            })?
            .encode(shards)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "erasure encoding failed"))
    }
    if policy.total_shards() > Gf8::ORDER {
        encode_with::<Gf16>(policy, &mut shards)?;
    } else {
        encode_with::<Gf8>(policy, &mut shards)?;
    }
    Ok(shards)
}

pub fn recover_shards(
    shards: &mut [Option<Vec<u8>>],
    policy: &StoragePolicy,
) -> io::Result<Vec<u8>> {
    fn reconstruct_with<F: Field>(
        policy: &StoragePolicy,
        shards: &mut [Option<Vec<u8>>],
    ) -> io::Result<()> {
        let rs = ReedSolomon::<F>::new(policy.data_shards, policy.parity_shards).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid Reed-Solomon policy")
        })?;
        rs.reconstruct(shards)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "insufficient shards"))
    }
    // Same field dispatch as encode_shards, keyed on the policy in
    // the manifest so shards written by either path stay readable.
    if policy.total_shards() > Gf8::ORDER {
        reconstruct_with::<Gf16>(policy, shards)?;
    } else {
        reconstruct_with::<Gf8>(policy, shards)?;
    }
    let mut out = Vec::new();
    for shard in shards.iter().take(policy.data_shards) {
        out.extend_from_slice(
            shard
                .as_ref()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing data shard"))?,
        );
    }
    Ok(out)
}

pub struct LocalNodeStore {
    root: PathBuf,
    quota: u64,
}
impl LocalNodeStore {
    pub fn open(root: impl AsRef<Path>, quota: u64) -> io::Result<Self> {
        fs::create_dir_all(root.as_ref().join("objects"))?;
        Ok(Self {
            root: root.as_ref().to_path_buf(),
            quota,
        })
    }
    fn path(&self, id: &[u8; 32]) -> PathBuf {
        self.root.join("objects").join(hex::encode(id))
    }
    pub fn put(&self, data: &[u8]) -> io::Result<[u8; 32]> {
        let id = content_id(data);
        let path = self.path(&id);
        let existing_len = match fs::metadata(&path) {
            Ok(meta) => match self.get(&id) {
                Ok(_) => return Ok(id),
                Err(e) if e.kind() == io::ErrorKind::InvalidData => meta.len(),
                Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
                Err(e) => return Err(e),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e),
        };
        let used = self.stats()?.used.saturating_sub(existing_len);
        if used.saturating_add(data.len() as u64) > self.quota {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "AWE node storage quota exceeded",
            ));
        }
        if let Err(e) = atomic_write_file(&path, data) {
            if self.get(&id).is_ok() {
                return Ok(id);
            }
            return Err(e);
        }
        Ok(id)
    }
    pub fn get(&self, id: &[u8; 32]) -> io::Result<Vec<u8>> {
        let data = fs::read(self.path(id))?;
        if content_id(&data) != *id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "object integrity failure",
            ));
        }
        Ok(data)
    }
    pub fn remove(&self, id: &[u8; 32]) -> io::Result<()> {
        let _ = fs::remove_file(self.path(id));
        Ok(())
    }
    pub fn stats(&self) -> io::Result<NodeStorageStats> {
        let mut s = NodeStorageStats {
            capacity: self.quota,
            ..Default::default()
        };
        for entry in fs::read_dir(self.root.join("objects"))? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if hex::decode(name).map(|b| b.len() == 32).unwrap_or(false) {
                let meta = entry.metadata()?;
                s.used += meta.len();
                s.objects += 1;
            }
        }
        Ok(s)
    }
    pub fn gc(&self, live: &BTreeMap<[u8; 32], ()>) -> io::Result<u64> {
        let mut removed = 0;
        for e in fs::read_dir(self.root.join("objects"))? {
            let e = e?;
            let name = e.file_name().to_string_lossy().to_string();
            if let Ok(bytes) = hex::decode(name) {
                if bytes.len() == 32 {
                    let mut id = [0u8; 32];
                    id.copy_from_slice(&bytes);
                    if !live.contains_key(&id) {
                        fs::remove_file(e.path())?;
                        removed += 1;
                    }
                }
            }
        }
        Ok(removed)
    }
}

fn atomic_write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut opened = None;
    for _ in 0..8 {
        let mut nonce = [0u8; 16];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|e| io::Error::other(format!("secure temp name generation failed: {e}")))?;
        let temp = parent.join(format!(".awenet-state-{}.tmp", hex::encode(nonce)));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&temp) {
            Ok(file) => {
                opened = Some((temp, file));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let Some((temp, mut file)) = opened else {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "cannot allocate AWENET temp file",
        ));
    };
    if let Err(e) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&temp);
        return Err(e);
    }
    drop(file);
    if let Err(e) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(e);
    }
    #[cfg(unix)]
    if let Ok(dir) = OpenOptions::new().read(true).open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Atomically replace `path` with `bytes`: write a uniquely named temp file
/// in the same directory (0600 on Unix), fsync it, rename over the target,
/// then best-effort fsync the parent directory. On any failure before the
/// rename the previous file (if any) is left untouched and the temp file is
/// removed, so a crash or error never leaves a torn/partial state file.
pub fn atomic_write(path: impl AsRef<Path>, bytes: &[u8]) -> io::Result<()> {
    let path = path.as_ref();
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let filename = path
        .file_name()
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "manifest path has no filename")
        })?
        .to_string_lossy();
    let mut nonce = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| io::Error::other("secure randomness unavailable"))?;
    let temporary = parent.join(format!(
        ".{filename}.{}.{}.tmp",
        std::process::id(),
        hex::encode(nonce)
    ));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    let write_result = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()
    })();
    if let Err(error) = write_result {
        drop(file);
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    drop(file);

    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }

    #[cfg(unix)]
    {
        // The file itself is synced before rename. Parent-directory fsync is
        // best-effort because a failure after rename cannot roll back the
        // already-visible replacement.
        let _ = fs::File::open(parent).and_then(|directory| directory.sync_all());
    }
    Ok(())
}
/// Serialize `value` as pretty JSON and atomically replace `path` with it.
///
/// Fail-closed: serialization happens fully in memory before any file is
/// touched, so a serialization error propagates and leaves the previous
/// file byte-for-byte intact. Callers must never substitute
/// `serde_json::to_vec_pretty(..).unwrap_or_default()`, which would
/// truncate a good state file to empty bytes on serialization failure.
pub fn atomic_write_json_pretty<T: Serialize>(path: impl AsRef<Path>, value: &T) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("JSON serialization failed, existing file left untouched: {error}"),
        )
    })?;
    atomic_write(path, &bytes)
}

pub fn save_manifest(path: impl AsRef<Path>, manifest: &[u8]) -> io::Result<()> {
    atomic_write(path, manifest)
}
pub fn load_manifest(path: impl AsRef<Path>) -> io::Result<Vec<u8>> {
    let mut f = fs::File::open(path)?;
    let mut v = Vec::new();
    f.read_to_end(&mut v)?;
    Ok(v)
}

/// Password KDF identifiers stored in `SecretFilePackage::kdf`.
/// New packages always use Argon2id; the legacy single-SHA-256 identifier
/// exists only so packages written before this change stay readable. A
/// single fast hash let anyone holding a package brute-force its password
/// at billions of guesses per second.
pub const SECRET_FILE_KDF_ARGON2ID: &str = "argon2id-v1";
const SECRET_FILE_KDF_LEGACY_SHA256: &str = "sha256-legacy-v0";

fn legacy_secret_file_kdf() -> String {
    SECRET_FILE_KDF_LEGACY_SHA256.to_string()
}

fn argon2id_secret_file_key(password: &str, salt: &[u8; 16]) -> io::Result<[u8; 32]> {
    use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
    let salt_string = SaltString::encode_b64(salt)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid secret-file salt"))?;
    let password_hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt_string)
        .map_err(|_| io::Error::other("secret-file password hashing failed"))?;
    let digest = password_hash
        .hash
        .ok_or_else(|| io::Error::other("secret-file password hashing failed"))?;
    <[u8; 32]>::try_from(digest.as_bytes())
        .map_err(|_| io::Error::other("secret-file password hashing failed"))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretFilePackage {
    pub sfid: String,
    pub filename: String,
    pub salt: [u8; 16],
    pub encrypted_payload: Vec<u8>,
    /// KDF that derived the payload key from the password. Absent in
    /// packages written before Argon2id adoption, which used one SHA-256.
    #[serde(default = "legacy_secret_file_kdf")]
    pub kdf: String,
}

impl SecretFilePackage {
    pub fn create(filename: &str, plain_data: &[u8], password: &str) -> io::Result<Self> {
        if password.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "secret-file password must not be empty",
            ));
        }
        let mut salt = [0u8; 16];
        OsRng
            .try_fill_bytes(&mut salt)
            .map_err(|_| io::Error::other("secure randomness unavailable"))?;
        let key = argon2id_secret_file_key(password, &salt)?;
        let encrypted_payload = encrypt_file(plain_data, &key)?;
        let sfid = format!(
            "sfid-{}",
            &hex::encode(crate::crypto::hash(b"AWE-SFID", &salt))[..16]
        );

        Ok(Self {
            sfid,
            filename: filename.to_string(),
            salt,
            encrypted_payload,
            kdf: SECRET_FILE_KDF_ARGON2ID.to_string(),
        })
    }

    pub fn unlock_and_decrypt(&self, password: &str) -> io::Result<Vec<u8>> {
        let key = match self.kdf.as_str() {
            SECRET_FILE_KDF_ARGON2ID => argon2id_secret_file_key(password, &self.salt)?,
            SECRET_FILE_KDF_LEGACY_SHA256 => crate::crypto::hash(password.as_bytes(), &self.salt),
            // Unknown KDF: fail closed instead of guessing a derivation.
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsupported secret-file KDF",
                ))
            }
        };
        decrypt_file(&self.encrypted_payload, &key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn manifest_save_replaces_existing_file() {
        let root =
            std::env::temp_dir().join(format!("awe-manifest-replace-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("site.manifest.json");

        save_manifest(&path, br#"{"version":1}"#).unwrap();
        save_manifest(&path, br#"{"version":2}"#).unwrap();

        assert_eq!(fs::read(&path).unwrap(), br#"{"version":2}"#);
        let leftovers = fs::read_dir(&root)
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .any(|name| name.ends_with(".tmp"));
        assert!(!leftovers, "successful replacement left a temporary file");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn manifest_save_failure_cleans_temporary_file() {
        let root =
            std::env::temp_dir().join(format!("awe-manifest-failure-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let blocked_path = root.join("blocked.manifest.json");
        fs::create_dir(&blocked_path).unwrap();

        assert!(save_manifest(&blocked_path, b"manifest").is_err());
        let leftovers = fs::read_dir(&root)
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .any(|name| name.ends_with(".tmp"));
        assert!(!leftovers, "failed replacement leaked a temporary file");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn atomic_write_failure_preserves_previous_target_and_leaves_no_temp() {
        let root = std::env::temp_dir().join(format!("awe-atomic-failure-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        // Target is a non-empty directory: rename over it must fail, the
        // existing contents must survive, and no temp file may leak.
        let blocked = root.join("ledger.json");
        fs::create_dir(&blocked).unwrap();
        fs::write(blocked.join("keep"), b"previous").unwrap();
        assert!(atomic_write(&blocked, b"{\"version\":2}").is_err());
        assert_eq!(fs::read(blocked.join("keep")).unwrap(), b"previous");
        let leftovers = fs::read_dir(&root)
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .any(|name| name.ends_with(".tmp"));
        assert!(!leftovers, "failed atomic write leaked a temporary file");
        // Success path replaces content in place.
        let path = root.join("state.json");
        atomic_write(&path, b"one").unwrap();
        atomic_write(&path, b"two").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn atomic_write_json_pretty_serialization_failure_preserves_existing_file() {
        struct Failing;
        impl Serialize for Failing {
            fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("forced serialization failure"))
            }
        }
        let root = std::env::temp_dir().join(format!("awe-json-failclosed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let path = root.join("state.json");
        atomic_write(&path, b"{\"version\":1}").unwrap();
        let error = atomic_write_json_pretty(&path, &Failing).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(&path).unwrap(), b"{\"version\":1}");
        // Success path writes the serialized value.
        atomic_write_json_pretty(&path, &serde_json::json!({"version": 2})).unwrap();
        let written: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(written["version"], 2);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn empty_erasure_input_is_safe() {
        let p = StoragePolicy::default();
        let encoded = encode_shards(&[], &p).unwrap();
        assert_eq!(encoded.len(), p.total_shards());
    }

    #[test]
    fn encryption_roundtrip() {
        let key = [7u8; 32];
        let plain = b"AWE Drive secret";
        let enc = encrypt_file(plain, &key).unwrap();
        assert_ne!(enc, plain);
        assert_eq!(decrypt_file(&enc, &key).unwrap(), plain);
    }
    #[test]
    fn erasure_recovery() {
        let p = StoragePolicy::default();
        let data = vec![41u8; 100_000];
        let encoded = encode_shards(&data, &p).unwrap();
        let mut shards = encoded.into_iter().map(Some).collect::<Vec<_>>();
        shards[0] = None;
        shards[3] = None;
        shards[9] = None;
        let recovered = recover_shards(&mut shards, &p).unwrap();
        assert_eq!(&recovered[..data.len()], &data[..]);
    }

    #[test]
    fn hyper_sovereign_policy_spec() {
        let p = StoragePolicy::hyper_sovereign();
        assert_eq!(p.data_shards, 450);
        assert_eq!(p.parity_shards, 550);
        assert_eq!(p.data_shards + p.parity_shards, 1000);
        assert_eq!(p.replica_count, 3);

        let custom = StoragePolicy::custom_scaled(100_000_000);
        assert_eq!(custom.data_shards + custom.parity_shards, 100_000_000);
        assert_eq!(custom.replica_count, 3);
    }
    #[test]
    fn asmap_roundtrip() {
        let map = AsMap::new(
            [11u8; 32],
            "test.txt".to_string(),
            Some("site123".to_string()),
        );
        assert_eq!(map.total_shards, 1000);
        assert_eq!(map.shard_nodes.len(), 1000);
        assert!(map.shard_nodes.iter().all(|replicas| replicas.is_empty()));

        let mut map = map;
        map.assign_replicas(
            0,
            vec![
                "nid-real-a".into(),
                "nid-real-b".into(),
                "nid-real-c".into(),
            ],
        )
        .unwrap();
        assert_eq!(map.shard_nodes[0].len(), 3);
        assert!(map.assign_replicas(0, vec!["nid-real-a".into()]).is_err());
        let bytes = map.to_bytes().unwrap();
        let loaded = AsMap::from_bytes(&bytes).unwrap();
        assert_eq!(loaded.filename, "test.txt");
        let nodes = (0..8).map(|i| format!("node-{i}")).collect::<Vec<_>>();
        let mut placed = loaded;
        placed.assign_all_replicas(&nodes).unwrap();
        assert!(placed.validate_complete_placement().is_ok());
    }
    #[test]
    fn daily_quota_tracker_limits() {
        let mut tracker = DailyQuotaTracker::default();
        let ok_upload = 10 * 1024 * 1024 * 1024; // 10 GB
        assert!(tracker.check_and_add(ok_upload).is_ok());
        assert_eq!(tracker.uploaded_today, ok_upload);

        let excessive_upload = 45 * 1024 * 1024 * 1024; // 45 GB (total 55 GB > 50 GB)
        assert!(tracker.check_and_add(excessive_upload).is_err());
    }
    #[test]
    fn content_addressed_store() {
        let dir = std::env::temp_dir().join(format!("awe-drive-{}", std::process::id()));
        let s = LocalNodeStore::open(&dir, 1_000_000).unwrap();
        let id = s.put(b"hello").unwrap();
        assert_eq!(s.get(&id).unwrap(), b"hello");
        s.remove(&id).unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn secret_file_package_password_unlock() {
        let plain = b"Sovereign AWE Drive Secret File Data";
        let pwd = "SuperSecretPassword123";

        let sf_package = SecretFilePackage::create("secret_doc.pdf", plain, pwd).unwrap();
        assert!(sf_package.sfid.starts_with("sfid-"));

        // Correct password unlocks
        let decrypted = sf_package.unlock_and_decrypt(pwd).unwrap();
        assert_eq!(decrypted, plain);

        // Wrong password fails
        assert!(sf_package.unlock_and_decrypt("WrongPassword").is_err());
    }

    #[test]
    fn secret_file_package_uses_argon2id_and_rejects_empty_password() {
        let package = SecretFilePackage::create("doc.pdf", b"data", "correct horse").unwrap();
        assert_eq!(package.kdf, SECRET_FILE_KDF_ARGON2ID);
        assert_eq!(
            package.unlock_and_decrypt("correct horse").unwrap(),
            b"data"
        );
        // Flipping the KDF label to the legacy derivation must not unlock:
        // the AEAD key differs, so decryption fails rather than downgrading.
        let mut downgraded = package.clone();
        downgraded.kdf = SECRET_FILE_KDF_LEGACY_SHA256.to_string();
        assert!(downgraded.unlock_and_decrypt("correct horse").is_err());
        let mut unknown = package;
        unknown.kdf = "rot13".to_string();
        assert!(unknown.unlock_and_decrypt("correct horse").is_err());
        assert!(SecretFilePackage::create("doc.pdf", b"data", "").is_err());
    }

    #[test]
    fn legacy_secret_file_package_without_kdf_field_still_unlocks() {
        // Packages written before the kdf field existed derived the key
        // with a single SHA-256(password, salt); they must remain readable.
        let salt = [7u8; 16];
        let key = crate::crypto::hash(b"legacy-password", &salt);
        let encrypted_payload = encrypt_file(b"legacy data", &key).unwrap();
        let json = serde_json::json!({
            "sfid": "sfid-legacy",
            "filename": "old.pdf",
            "salt": salt.to_vec(),
            "encrypted_payload": encrypted_payload,
        });
        let package: SecretFilePackage = serde_json::from_value(json).unwrap();
        assert_eq!(package.kdf, SECRET_FILE_KDF_LEGACY_SHA256);
        assert_eq!(
            package.unlock_and_decrypt("legacy-password").unwrap(),
            b"legacy data"
        );
        assert!(package.unlock_and_decrypt("wrong").is_err());
    }

    #[test]
    fn for_file_size_scales_shards_with_file_size() {
        // Empty and small files must stay at the 12-shard floor instead of
        // paying for the 1000-shard network ceiling.
        assert_eq!(StoragePolicy::for_file_size(0).total_shards(), 12);
        assert_eq!(StoragePolicy::for_file_size(1).total_shards(), 12);
        assert_eq!(StoragePolicy::for_file_size(1024).total_shards(), 12);
        assert_eq!(
            StoragePolicy::for_file_size(4 * 1024 * 1024).total_shards(),
            12
        );

        // One extra byte past a 4 MiB chunk group adds another 12 shards.
        assert_eq!(
            StoragePolicy::for_file_size(4 * 1024 * 1024 + 1).total_shards(),
            24
        );
        assert_eq!(
            StoragePolicy::for_file_size(8 * 1024 * 1024).total_shards(),
            24
        );

        // Large files saturate at the 1000-shard ceiling.
        assert_eq!(
            StoragePolicy::for_file_size(1024 * 1024 * 1024).total_shards(),
            1000
        );
        assert_eq!(
            StoragePolicy::for_file_size(usize::MAX).total_shards(),
            1000
        );
    }

    #[test]
    fn for_file_size_keeps_data_and_parity_consistent() {
        for bytes in [0usize, 1, 4 * 1024 * 1024, 4 * 1024 * 1024 + 1, 1 << 30] {
            let policy = StoragePolicy::for_file_size(bytes);
            assert_eq!(
                policy.data_shards + policy.parity_shards,
                policy.total_shards(),
                "policy for {bytes} bytes is inconsistent"
            );
            assert!(
                policy.data_shards >= 1,
                "policy for {bytes} bytes has no data shards"
            );
            assert!(policy.total_shards() >= 12);
            assert!(policy.total_shards() <= 1000);
            assert_eq!(policy.replica_count, 3);
        }
    }

    #[test]
    fn small_file_policy_roundtrips_through_erasure_coding() {
        // Regression guard: the node API used to report 1000 shards for every
        // upload while the real policy for a small file is 12. Encoding with the
        // real policy must still recover the payload.
        let policy = StoragePolicy::for_file_size(2048);
        assert_eq!(policy.total_shards(), 12);
        let data = vec![9u8; 2048];
        let encoded = encode_shards(&data, &policy).unwrap();
        assert_eq!(encoded.len(), 12);
        let mut shards = encoded.into_iter().map(Some).collect::<Vec<_>>();
        shards[0] = None;
        shards[5] = None;
        let recovered = recover_shards(&mut shards, &policy).unwrap();
        assert_eq!(&recovered[..data.len()], &data[..]);
    }
    #[test]
    fn hyper_sovereign_policy_encodes_and_recovers() {
        // 450 data + 550 parity = 1000 shards. The previous external
        // Reed-Solomon crate rejected totals above 256, so this policy
        // could never encode; the in-tree GF(2^16) path must roundtrip
        // including recovery of every data shard from parity alone.
        let policy = StoragePolicy::hyper_sovereign();
        let data: Vec<u8> = (0..4500u32).map(|i| (i * 31 + 7) as u8).collect();
        let encoded = encode_shards(&data, &policy).unwrap();
        assert_eq!(encoded.len(), 1000);
        let mut shards = encoded.into_iter().map(Some).collect::<Vec<_>>();
        for shard in shards.iter_mut().take(policy.data_shards) {
            *shard = None;
        }
        let recovered = recover_shards(&mut shards, &policy).unwrap();
        assert_eq!(&recovered[..data.len()], &data[..]);
    }

    #[test]
    fn above_256_policy_with_odd_shard_len_roundtrips() {
        // 200 data + 100 parity; payload chosen so the natural shard
        // length is odd (ceil(1801/200) = 10 -> use 1601 => 9), which
        // the GF(2^16) path rounds up to even. Recovery truncated to
        // the original size must reproduce the payload exactly.
        let policy = StoragePolicy {
            data_shards: 200,
            parity_shards: 100,
            max_chunk_size: 4 * 1024 * 1024,
            replica_count: 3,
        };
        let data: Vec<u8> = (0..1601u32).map(|i| (i * 17 + 3) as u8).collect();
        let encoded = encode_shards(&data, &policy).unwrap();
        assert_eq!(encoded.len(), 300);
        assert!(encoded.iter().all(|shard| shard.len() == 10));
        let mut shards = encoded.into_iter().map(Some).collect::<Vec<_>>();
        for index in (0..300).step_by(3) {
            shards[index] = None;
        }
        let recovered = recover_shards(&mut shards, &policy).unwrap();
        assert_eq!(&recovered[..data.len()], &data[..]);
        // Insufficient shards still fail closed on this path.
        let mut too_few = shards;
        for shard in too_few.iter_mut().take(150) {
            *shard = None;
        }
        assert!(recover_shards(&mut too_few, &policy).is_err());
    }

    fn unique_storage_test_dir(label: &str) -> PathBuf {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        std::env::temp_dir().join(format!(
            "awenet-{label}-{}-{}",
            std::process::id(),
            hex::encode(nonce)
        ))
    }
    #[test]
    fn content_addressed_store_repairs_corrupt_existing_object() {
        let dir = unique_storage_test_dir("repair");
        let store = LocalNodeStore::open(&dir, 1_000_000).unwrap();
        let id = store.put(b"durable object").unwrap();
        fs::write(store.path(&id), b"corrupt bytes").unwrap();
        assert!(store.get(&id).is_err());
        assert_eq!(store.put(b"durable object").unwrap(), id);
        assert_eq!(store.get(&id).unwrap(), b"durable object");
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn storage_stats_ignore_temp_and_non_content_files() {
        let dir = unique_storage_test_dir("stats");
        let store = LocalNodeStore::open(&dir, 1_000_000).unwrap();
        let objects = dir.join("objects");
        fs::write(objects.join(".awenet-state-interrupted.tmp"), b"temp").unwrap();
        fs::write(objects.join("not-a-content-id"), b"junk").unwrap();
        store.put(b"count me").unwrap();
        let stats = store.stats().unwrap();
        assert_eq!(stats.objects, 1);
        assert_eq!(stats.used, 8);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn concurrent_content_addressed_writers_publish_one_verified_object() {
        let dir = unique_storage_test_dir("concurrent");
        let store = std::sync::Arc::new(LocalNodeStore::open(&dir, 1_000_000).unwrap());
        let writers = (0..8)
            .map(|_| {
                let store = store.clone();
                std::thread::spawn(move || store.put(b"shared object").unwrap())
            })
            .collect::<Vec<_>>();
        let ids = writers
            .into_iter()
            .map(|w| w.join().unwrap())
            .collect::<Vec<_>>();
        assert!(ids.iter().all(|id| *id == ids[0]));
        assert_eq!(store.get(&ids[0]).unwrap(), b"shared object");
        let stats = store.stats().unwrap();
        assert_eq!(stats.objects, 1);
        assert_eq!(stats.used, 13);
        fs::remove_dir_all(dir).unwrap();
    }
}
