use crate::{
    access::{AccessDescriptor, AccessMap},
    identity::Identity,
    namespace,
    registry::{Registry, RegistryStatus},
    storage::{content_id, LocalNodeStore},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

const MAX_SITE_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SITE_MANIFEST_FILES: usize = 4096;
const MAX_SITE_PATH_BYTES: usize = 1024;
const MAX_SITE_CONTENT_TYPE_BYTES: usize = 256;

fn hosted_file_metadata_is_bounded(file: &HostedFile) -> bool {
    file.path.len() <= MAX_SITE_PATH_BYTES
        && file.content_type.len() <= MAX_SITE_CONTENT_TYPE_BYTES
        && !file.path.chars().any(|character| character.is_control())
        && !file
            .content_type
            .chars()
            .any(|character| character.is_control())
}

fn open_regular_manifest(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);

    // Reject a final-component symlink atomically with the open operation.
    // A separate symlink_metadata() check followed by File::open() has a
    // time-of-check/time-of-use race if an untrusted local writer can replace
    // the directory entry between those calls.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = options.open(path)?;
    let file_type = file.metadata()?.file_type();
    if !file_type.is_file() || file_type.is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "site manifest is not a regular file",
        ));
    }
    Ok(file)
}

fn read_bounded_manifest(path: &Path) -> io::Result<Vec<u8>> {
    let file = open_regular_manifest(path)?;
    let file_len = file.metadata()?.len();
    if file_len > MAX_SITE_MANIFEST_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "site manifest exceeds the 16 MiB size limit",
        ));
    }

    let mut bytes = Vec::with_capacity(file_len as usize);
    file.take(MAX_SITE_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SITE_MANIFEST_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "site manifest grew beyond the 16 MiB size limit while reading",
        ));
    }
    Ok(bytes)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostPolicy {
    pub max_site_bytes: u64,
    pub max_file_bytes: u64,
    pub bandwidth_bytes_per_second: u64,
    pub cache_entries: usize,
    pub replica_count: usize,
}
impl Default for HostPolicy {
    fn default() -> Self {
        Self {
            max_site_bytes: 1 << 30,
            max_file_bytes: 64 << 20,
            bandwidth_bytes_per_second: 10 << 20,
            cache_entries: 4096,
            replica_count: 3,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostedFile {
    pub path: String,
    pub object_id: [u8; 32],
    pub size: u64,
    pub content_type: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SiteManifest {
    pub domain: String,
    pub version: u64,
    pub root_hash: [u8; 32],
    pub files: Vec<HostedFile>,
    pub owner_key: Vec<u8>,
    pub policy: HostPolicy,
    #[serde(default = "default_host_access")]
    pub access: AccessDescriptor,
    #[serde(default)]
    pub signature: Vec<u8>,
    // The authenticated AWEID account that owns this site. Empty/None is the
    // legacy node-owned format; these fields are appended and omitted when
    // empty so old manifest signatures remain verifiable.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner_awe_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_public_key: Option<[u8; 32]>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostHealth {
    pub available: bool,
    pub consecutive_failures: u32,
    pub last_check_unix: u64,
    pub latency_ms: u64,
}
fn default_host_access() -> AccessDescriptor {
    AccessDescriptor::open()
}

impl SiteManifest {
    fn calculate_root_hash(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(self.domain.as_bytes());
        hash.update(self.version.to_be_bytes());
        for file in &self.files {
            hash.update(file.path.as_bytes());
            hash.update(file.object_id);
            hash.update(file.size.to_be_bytes());
        }
        hash.finalize().into()
    }
    fn signing_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        let mut unsigned = self.clone();
        unsigned.signature.clear();
        serde_json::to_vec(&unsigned)
    }
    fn owner_identity_is_valid(&self) -> bool {
        match (self.owner_awe_id.as_str(), self.owner_public_key.as_ref()) {
            ("", None) => true,
            (awe_id, Some(public_key)) if !awe_id.is_empty() => {
                crate::identity::AweId::from_public_key(public_key).to_hex() == awe_id
            }
            _ => false,
        }
    }
    pub fn sign(&mut self, owner: &Identity) -> io::Result<()> {
        if self.files.len() > MAX_SITE_MANIFEST_FILES
            || self
                .files
                .iter()
                .any(|file| !hosted_file_metadata_is_bounded(file))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "site manifest exceeds file-count or metadata limits",
            ));
        }
        if !self.owner_identity_is_valid() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "site AWEID owner does not match its public key",
            ));
        }
        if self.owner_key.as_slice() != owner.public.public_key.as_slice() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "site owner key does not match the signing identity",
            ));
        }
        self.root_hash = self.calculate_root_hash();
        let bytes = self.signing_bytes().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "site manifest serialization failed",
            )
        })?;
        self.signature = owner.sign(&bytes).to_vec();
        Ok(())
    }
    pub fn verify(&self) -> bool {
        if !crate::registry::valid_name(&self.domain)
            || self.version == 0
            || self.files.is_empty()
            || self.files.len() > MAX_SITE_MANIFEST_FILES
            || self.root_hash != self.calculate_root_hash()
            || !self.owner_identity_is_valid()
        {
            return false;
        }
        let mut paths = BTreeSet::new();
        let mut total = 0u64;
        for file in &self.files {
            if !hosted_file_metadata_is_bounded(file)
                || normalize_path(&file.path).ok().as_deref() != Some(file.path.as_str())
                || !paths.insert(file.path.as_str())
                || file.size > self.policy.max_file_bytes
            {
                return false;
            }
            let Some(next) = total.checked_add(file.size) else {
                return false;
            };
            total = next;
            if total > self.policy.max_site_bytes {
                return false;
            }
        }
        let Ok(key) = <[u8; 32]>::try_from(self.owner_key.as_slice()) else {
            return false;
        };
        let Ok(sig) = <[u8; 64]>::try_from(self.signature.as_slice()) else {
            return false;
        };
        let Ok(message) = self.signing_bytes() else {
            return false;
        };
        Identity::verify(&key, &message, &sig)
    }
    pub fn open(&self) -> bool {
        self.access.mode == crate::access::AccessMode::Open
    }
    pub fn authorize(&self, map: Option<&AccessMap>) -> bool {
        self.verify() && self.access.authorize(map, &self.root_hash)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostRecord {
    pub node_id: [u8; 32],
    pub domain: String,
    pub version: u64,
    pub manifest_hash: [u8; 32],
    pub health: HostHealth,
}

pub struct AweHost {
    root: PathBuf,
    store: LocalNodeStore,
    policy: HostPolicy,
    cache: BTreeMap<([u8; 32], String), Vec<u8>>,
    cleanup_pending: bool,
}
impl AweHost {
    pub fn open(root: impl AsRef<Path>, quota: u64, policy: HostPolicy) -> io::Result<Self> {
        fs::create_dir_all(root.as_ref())?;
        let mut host = Self {
            root: root.as_ref().to_path_buf(),
            store: LocalNodeStore::open(root.as_ref().join("objects"), quota)?,
            policy,
            cache: BTreeMap::new(),
            cleanup_pending: false,
        };

        // Recover objects staged before a crash or left by an interrupted
        // publish/unpublish. Startup cleanup is best-effort: invalid manifests
        // or transient storage errors must not prevent the node from serving.
        // The pending state is exposed and later lifecycle operations retry.
        let _ = host.collect_garbage();
        Ok(host)
    }
    pub fn publish_file(
        &mut self,
        path: &str,
        data: &[u8],
        content_type: &str,
    ) -> io::Result<HostedFile> {
        let clean = normalize_path(path)?;
        if data.len() as u64 > self.policy.max_file_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "file exceeds host policy",
            ));
        }
        let id = self.store.put(data)?;
        Ok(HostedFile {
            path: clean,
            object_id: id,
            size: data.len() as u64,
            content_type: content_type.to_string(),
        })
    }
    pub fn publish_manifest(
        &self,
        domain: &str,
        version: u64,
        owner: &Identity,
        files: Vec<HostedFile>,
    ) -> io::Result<SiteManifest> {
        if !crate::registry::valid_name(domain)
            || version == 0
            || files.is_empty()
            || files.len() > MAX_SITE_MANIFEST_FILES
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid site manifest",
            ));
        }
        let mut paths = BTreeSet::new();
        let mut total = 0u64;
        for file in &files {
            if !hosted_file_metadata_is_bounded(file) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "site file path or content type exceeds metadata limits",
                ));
            }
            let normalized = normalize_path(&file.path)?;
            if normalized != file.path || !paths.insert(normalized) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "site manifest contains invalid or duplicate path",
                ));
            }
            if file.size > self.policy.max_file_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "site file exceeds host policy",
                ));
            }
            total = total
                .checked_add(file.size)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "site size overflow"))?;
        }
        if total > self.policy.max_site_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "site exceeds host policy",
            ));
        }
        let mut manifest = SiteManifest {
            domain: domain.to_string(),
            version,
            root_hash: [0u8; 32],
            files,
            owner_key: owner.public.public_key.to_vec(),
            policy: self.policy.clone(),
            access: AccessDescriptor::open(),
            signature: Vec::new(),
            owner_awe_id: String::new(),
            owner_public_key: None,
        };
        manifest.sign(owner)?;
        Ok(manifest)
    }
    /// Publishes a site for an authenticated AWEID while retaining the local
    /// node identity as the manifest publisher/signing key.
    pub fn publish_manifest_for_user(
        &self,
        domain: &str,
        version: u64,
        publisher: &Identity,
        owner_awe_id: &str,
        owner_public_key: &[u8; 32],
        files: Vec<HostedFile>,
    ) -> io::Result<SiteManifest> {
        let expected_awe_id = crate::identity::AweId::from_public_key(owner_public_key).to_hex();
        if owner_awe_id != expected_awe_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "site AWEID owner does not match its public key",
            ));
        }
        let mut manifest = self.publish_manifest(domain, version, publisher, files)?;
        manifest.owner_awe_id = owner_awe_id.to_string();
        manifest.owner_public_key = Some(*owner_public_key);
        manifest.sign(publisher)?;
        Ok(manifest)
    }
    pub fn policy(&self) -> &HostPolicy {
        &self.policy
    }
    pub fn authorize_domain(manifest: &SiteManifest, registry: &Registry) -> bool {
        let owner_key = manifest
            .owner_public_key
            .as_ref()
            .map(|key| key.as_slice())
            .unwrap_or(manifest.owner_key.as_slice());
        namespace::resolve(registry, &manifest.domain)
            .map(|record| {
                record.status == RegistryStatus::Active
                    && record.owner_public_key.as_slice() == owner_key
            })
            .unwrap_or(false)
    }
    pub fn get_authorized(
        &mut self,
        manifest: &SiteManifest,
        path: &str,
        map: Option<&AccessMap>,
    ) -> io::Result<Vec<u8>> {
        if !manifest.authorize(map) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "AWE site access denied",
            ));
        }
        self.get(manifest, path)
    }

    pub fn get(&mut self, manifest: &SiteManifest, path: &str) -> io::Result<Vec<u8>> {
        if !manifest.verify() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "site manifest signature or content hash is invalid",
            ));
        }
        let clean = normalize_path(path)?;
        let f = manifest
            .files
            .iter()
            .find(|f| f.path == clean)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "AWE host path not found"))?;
        // Cache by the content-addressed object, not URL path alone. A path
        // is reused across sites, while an object ID can only name its bytes.
        let cache_key = (f.object_id, clean.clone());
        if let Some(v) = self.cache.get(&cache_key) {
            return Ok(v.clone());
        }
        let data = self.store.get(&f.object_id)?;
        if data.len() as u64 != f.size || content_id(&data) != f.object_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "host object integrity failure",
            ));
        }
        if self.cache.len() >= self.policy.cache_entries {
            if let Some(k) = self.cache.keys().next().cloned() {
                self.cache.remove(&k);
            }
        }
        self.cache.insert(cache_key, data.clone());
        Ok(data)
    }
    /// Persist a verified site manifest without allowing a stored site to roll back
    /// or silently change owners. Exact retries are idempotent. AWEID-owned sites
    /// may be republished by another node only when the AWEID owner remains the same.
    pub fn save_manifest(&self, manifest: &SiteManifest) -> io::Result<()> {
        if !manifest.verify() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "site manifest signature or content hash is invalid",
            ));
        }
        match self.load_manifest(&manifest.domain) {
            Ok(existing) => {
                if manifest.version < existing.version {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "site manifest version rollback rejected",
                    ));
                }
                if manifest.version == existing.version {
                    if manifest == &existing {
                        return Ok(());
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "site manifest version equivocation rejected",
                    ));
                }

                let owner_unchanged =
                    if existing.owner_awe_id.is_empty() && existing.owner_public_key.is_none() {
                        if manifest.owner_awe_id.is_empty() && manifest.owner_public_key.is_none() {
                            // Legacy node-owned manifests stay with their original publisher.
                            manifest.owner_key == existing.owner_key
                        } else {
                            // Preserve the existing legacy upgrade path: the original
                            // publisher may bind the site to its matching Founder AWEID.
                            match <[u8; 32]>::try_from(existing.owner_key.as_slice()) {
                                Ok(legacy_owner_key) => {
                                    manifest.owner_key == existing.owner_key
                                        && manifest.owner_public_key == Some(legacy_owner_key)
                                        && manifest.owner_awe_id
                                            == crate::identity::AweId::from_public_key(
                                                &legacy_owner_key,
                                            )
                                            .to_hex()
                                }
                                Err(_) => false,
                            }
                        }
                    } else {
                        // Publisher keys may change as an AWEID-owned site moves between
                        // Nodes, but the authenticated account owner may not change here.
                        manifest.owner_awe_id == existing.owner_awe_id
                            && manifest.owner_public_key == existing.owner_public_key
                    };

                if !owner_unchanged {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "site manifest owner change rejected",
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }

        let path = self.manifest_path(&manifest.domain);
        let bytes = serde_json::to_vec_pretty(manifest).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "manifest serialization failed")
        })?;
        if bytes.len() as u64 > MAX_SITE_MANIFEST_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "site manifest exceeds the 16 MiB size limit",
            ));
        }
        crate::storage::save_manifest(path, &bytes)
    }
    pub fn load_manifest(&self, domain: &str) -> io::Result<SiteManifest> {
        if !crate::registry::valid_name(domain) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid site domain",
            ));
        }
        self.load_manifest_from_path(&self.manifest_path(domain), domain)
    }

    /// Load and verify the manifest at the exact path discovered by directory
    /// enumeration. Do not reconstruct a canonical filename here: on
    /// case-sensitive filesystems, distinct case-variant suffixes can refer
    /// to distinct files with different object references.
    fn load_manifest_from_path(
        &self,
        path: &Path,
        expected_domain: &str,
    ) -> io::Result<SiteManifest> {
        let bytes = read_bounded_manifest(path)?;
        let manifest: SiteManifest = serde_json::from_slice(&bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid host manifest"))?;
        if !crate::registry::valid_name(&manifest.domain)
            || manifest.version == 0
            || !manifest.domain.eq_ignore_ascii_case(expected_domain)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "host manifest identity mismatch",
            ));
        }
        if !manifest.verify() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "host manifest signature or content hash is invalid",
            ));
        }
        Ok(manifest)
    }
    pub fn list_manifests(&self) -> io::Result<Vec<SiteManifest>> {
        const MANIFEST_SUFFIX: &str = ".manifest.json";
        let mut manifests = Vec::new();
        let mut domains = BTreeSet::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let filename = entry.file_name();
            // Lossy conversion preserves an ASCII manifest suffix even when
            // the prefix contains invalid UTF-8. Such a path must be rejected
            // as an invalid manifest name, not silently omitted from GC.
            let filename = filename.to_string_lossy();
            let Some(domain_end) = filename.len().checked_sub(MANIFEST_SUFFIX.len()) else {
                continue;
            };
            let Some(suffix) = filename.get(domain_end..) else {
                continue;
            };
            // Windows paths are case-insensitive, but directory enumeration
            // preserves the spelling used when a file was renamed. Recognize
            // a case-variant manifest suffix so GC never skips a live manifest
            // and deletes the objects it references.
            if !suffix.eq_ignore_ascii_case(MANIFEST_SUFFIX) {
                continue;
            }
            let Some(domain) = filename.get(..domain_end) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid site manifest filename",
                ));
            };
            if !crate::registry::valid_name(domain) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid site manifest filename",
                ));
            }
            // A manifest-shaped directory or symlink is not safe to ignore:
            // it may be a damaged/replaced manifest whose references are
            // unknown. Garbage collection must fail closed rather than
            // treating the incomplete manifest set as authoritative.
            if !entry.file_type()?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "site manifest is not a regular file",
                ));
            }
            // A case-variant filename is the same logical DNS domain. If
            // both spellings exist as distinct files, their authority is
            // ambiguous; fail closed so GC preserves every referenced object.
            if !domains.insert(domain.to_ascii_lowercase()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate site manifest domain",
                ));
            }
            manifests.push(self.load_manifest_from_path(&entry.path(), domain)?);
        }
        manifests.sort_by(|a, b| a.domain.cmp(&b.domain));
        Ok(manifests)
    }
    pub fn find_manifest_by_id(&self, site_id: &str) -> io::Result<SiteManifest> {
        if site_id.len() != 64 || !site_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid AWE site ID",
            ));
        }
        let decoded = hex::decode(site_id)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid AWE site ID"))?;
        let expected: [u8; 32] = decoded
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid AWE site ID"))?;
        let mut found = None;
        for manifest in self.list_manifests()? {
            if manifest.root_hash == expected {
                if found.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "duplicate AWE site ID",
                    ));
                }
                found = Some(manifest)
            }
        }
        found.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "AWE site ID was not found on this node",
            )
        })
    }
    pub fn remove_manifest(&self, domain: &str) -> io::Result<()> {
        if !crate::registry::valid_name(domain) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid site domain",
            ));
        }
        let path = self.manifest_path(domain);
        fs::remove_file(&path)?;
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            let _ = fs::File::open(parent).and_then(|d| d.sync_all());
        }
        Ok(())
    }

    /// Remove content-addressed site objects that are not referenced by any
    /// valid, persisted site manifest. If even one manifest cannot be loaded
    /// or verified, collection aborts before deleting anything.
    ///
    /// Callers must serialize this with publish/unpublish operations. The node
    /// HTTP layer does so by holding the shared host mutex for the whole flow.
    pub fn collect_garbage(&mut self) -> io::Result<u64> {
        let manifests = match self.list_manifests() {
            Ok(manifests) => manifests,
            Err(error) => {
                self.cleanup_pending = true;
                return Err(error);
            }
        };
        let mut live = BTreeMap::new();
        for manifest in manifests {
            for file in manifest.files {
                live.insert(file.object_id, ());
            }
        }

        let removed = match self.store.gc(&live) {
            Ok(removed) => removed,
            Err(error) => {
                self.cleanup_pending = true;
                return Err(error);
            }
        };
        self.cache
            .retain(|(object_id, _), _| live.contains_key(object_id));
        self.cleanup_pending = false;
        Ok(removed)
    }

    /// Whether startup or a later collection pass could not safely finish.
    pub fn cleanup_pending(&self) -> bool {
        self.cleanup_pending
    }

    pub fn manifest_path(&self, domain: &str) -> PathBuf {
        // Valid site names are already constrained to DNS-safe ASCII labels.
        // Hash invalid input so even direct callers cannot escape the host root.
        let filename = if crate::registry::valid_name(domain) {
            domain.to_ascii_lowercase()
        } else {
            format!("invalid-{}", hex::encode(Sha256::digest(domain.as_bytes())))
        };
        self.root.join(format!("{filename}.manifest.json"))
    }
}
pub fn normalize_path(path: &str) -> io::Result<String> {
    if path.is_empty()
        || !path.starts_with('/')
        || path.contains('\\')
        || path.split('/').any(|x| x == "..")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid web path",
        ));
    }
    Ok(if path == "/" {
        "/index.html".into()
    } else {
        path.into()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn safe_paths() {
        assert!(normalize_path("/index.html").is_ok());
        assert!(normalize_path("/../secret").is_err())
    }
    #[test]
    fn site_domains_cannot_escape_the_host_root() {
        let root = std::env::temp_dir().join(format!("awe-host-path-{}", std::process::id()));
        let host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();

        let owner = Identity::generate(crate::identity::Username::new("host-owner").unwrap());
        assert!(host
            .publish_manifest("../outside", 1, &owner, Vec::new())
            .is_err());
        assert!(host.load_manifest("../outside").is_err());
        assert!(host.load_manifest("..\\\\outside").is_err());
        assert!(host.manifest_path("../outside").starts_with(&root));
        assert!(host.manifest_path("..\\\\outside").starts_with(&root));

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn load_manifest_rejects_a_different_embedded_domain() {
        let root =
            std::env::temp_dir().join(format!("awe-host-domain-mismatch-{}", std::process::id()));
        let mut host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let owner = Identity::generate(crate::identity::Username::new("host-owner").unwrap());
        let file = host
            .publish_file("/index.html", b"original", "text/html")
            .unwrap();
        let manifest = host
            .publish_manifest("example.awe", 1, &owner, vec![file])
            .unwrap();
        host.save_manifest(&manifest).unwrap();
        let mut tampered = manifest;
        tampered.domain = "other.awe".into();
        fs::write(
            host.manifest_path("example.awe"),
            serde_json::to_vec(&tampered).unwrap(),
        )
        .unwrap();

        let error = host.load_manifest("example.awe").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn load_manifest_rejects_fifo_manifest_files_without_blocking() {
        use std::os::unix::ffi::OsStrExt;

        let root = std::env::temp_dir().join(format!("awe-host-fifo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let path = host.manifest_path("fifo-site");
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();

        // SAFETY: c_path is NUL-terminated and remains alive for the mkfifo call.
        let result = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(result, 0);
        assert!(host.load_manifest("fifo-site").is_err());

        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn load_manifest_rejects_symlink_manifest_files() {
        let root =
            std::env::temp_dir().join(format!("awe-host-symlink-manifest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let mut host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let owner =
            Identity::generate(crate::identity::Username::new("symlink-site-owner").unwrap());
        let hosted = host
            .publish_file("/index.html", b"symlink target", "text/html")
            .unwrap();
        let manifest = host
            .publish_manifest("symlink-site", 1, &owner, vec![hosted])
            .unwrap();
        let target = root.join("target.json");
        fs::write(&target, serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
        let path = host.manifest_path("symlink-site");
        std::os::unix::fs::symlink(&target, &path).unwrap();

        assert!(host.load_manifest("symlink-site").is_err());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn load_manifest_rejects_manifest_directories() {
        let root = std::env::temp_dir().join(format!(
            "awe-host-manifest-directory-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let path = host.manifest_path("directory-site");
        fs::create_dir(&path).unwrap();

        assert!(host.load_manifest("directory-site").is_err());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn load_manifest_rejects_oversized_manifest_files() {
        let root = std::env::temp_dir().join(format!(
            "awe-host-oversized-manifest-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let path = host.manifest_path("oversized-site");
        let file = fs::File::create(&path).unwrap();
        file.set_len(MAX_SITE_MANIFEST_BYTES + 1).unwrap();

        let error = host.load_manifest("oversized-site").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn garbage_collection_preserves_objects_when_manifest_exceeds_size_limit() {
        let root =
            std::env::temp_dir().join(format!("awe-host-oversized-gc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let mut host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let owner = Identity::generate(crate::identity::Username::new("oversized-gc").unwrap());
        let live = host
            .publish_file("/index.html", b"live site object", "text/html")
            .unwrap();
        let orphan = host
            .publish_file(
                "/orphan.bin",
                b"must remain until safe",
                "application/octet-stream",
            )
            .unwrap();
        let manifest = host
            .publish_manifest("bounded-gc-site", 1, &owner, vec![live.clone()])
            .unwrap();
        host.save_manifest(&manifest).unwrap();
        drop(host);

        let oversized_path = root.join("oversized-site.manifest.json");
        let oversized = fs::File::create(&oversized_path).unwrap();
        oversized.set_len(MAX_SITE_MANIFEST_BYTES + 1).unwrap();

        let mut reopened = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        assert!(reopened.cleanup_pending());
        assert_eq!(
            reopened.store.get(&live.object_id).unwrap(),
            b"live site object"
        );
        assert_eq!(
            reopened.store.get(&orphan.object_id).unwrap(),
            b"must remain until safe"
        );

        fs::remove_file(&oversized_path).unwrap();
        assert_eq!(reopened.collect_garbage().unwrap(), 1);
        assert!(!reopened.cleanup_pending());
        assert_eq!(
            reopened.store.get(&live.object_id).unwrap(),
            b"live site object"
        );
        assert_eq!(
            reopened.store.get(&orphan.object_id).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn publish_manifest_rejects_excessive_file_count_and_metadata() {
        let root =
            std::env::temp_dir().join(format!("awe-host-manifest-limits-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let mut host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let owner = Identity::generate(crate::identity::Username::new("manifest-limits").unwrap());
        let file = host
            .publish_file("/index.html", b"bounded", "text/html")
            .unwrap();

        let too_many = vec![file.clone(); MAX_SITE_MANIFEST_FILES + 1];
        let count_error = host
            .publish_manifest("too-many-files", 1, &owner, too_many)
            .unwrap_err();
        assert_eq!(count_error.kind(), io::ErrorKind::InvalidInput);

        let mut long_path = file.clone();
        long_path.path = format!("/{}", "p".repeat(MAX_SITE_PATH_BYTES));
        let path_error = host
            .publish_manifest("long-path", 1, &owner, vec![long_path])
            .unwrap_err();
        assert_eq!(path_error.kind(), io::ErrorKind::InvalidInput);

        let mut long_content_type = file;
        long_content_type.content_type = "t".repeat(MAX_SITE_CONTENT_TYPE_BYTES + 1);
        let content_type_error = host
            .publish_manifest("long-content-type", 1, &owner, vec![long_content_type])
            .unwrap_err();
        assert_eq!(content_type_error.kind(), io::ErrorKind::InvalidInput);

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn site_cache_is_isolated_by_manifest_identity() {
        let root =
            std::env::temp_dir().join(format!("awe-host-cache-isolation-{}", std::process::id()));
        let mut host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let owner_a = Identity::generate(crate::identity::Username::new("first-owner").unwrap());
        let owner_b = Identity::generate(crate::identity::Username::new("second-owner").unwrap());
        let first_file = host
            .publish_file("/index.html", b"first site", "text/html")
            .unwrap();
        let first = host
            .publish_manifest("first.awe", 1, &owner_a, vec![first_file])
            .unwrap();
        let second_file = host
            .publish_file("/index.html", b"second site", "text/html")
            .unwrap();
        let second = host
            .publish_manifest("second.awe", 1, &owner_b, vec![second_file])
            .unwrap();

        assert_eq!(host.get(&first, "/").unwrap(), b"first site");
        assert_eq!(host.get(&second, "/").unwrap(), b"second site");
        assert_eq!(host.get(&first, "/index.html").unwrap(), b"first site");
        assert_eq!(host.get(&second, "/index.html").unwrap(), b"second site");

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn site_size_overflow_is_rejected_without_panicking() {
        let root =
            std::env::temp_dir().join(format!("awe-host-size-overflow-{}", std::process::id()));
        let host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let owner = Identity::generate(crate::identity::Username::new("overflow-owner").unwrap());
        let files = vec![
            HostedFile {
                path: "/large.bin".into(),
                object_id: [1; 32],
                size: u64::MAX,
                content_type: "application/octet-stream".into(),
            },
            HostedFile {
                path: "/small.bin".into(),
                object_id: [2; 32],
                size: 1,
                content_type: "application/octet-stream".into(),
            },
        ];

        let error = host
            .publish_manifest("overflow.awe", 1, &owner, files)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn startup_collection_reclaims_objects_staged_before_manifest_commit() {
        let root = std::env::temp_dir().join(format!("awe-host-gc-startup-{}", std::process::id()));
        let orphan_id = {
            let mut host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
            host.publish_file(
                "/staged.bin",
                b"staged before manifest",
                "application/octet-stream",
            )
            .unwrap()
            .object_id
        };

        let reopened = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        assert!(!reopened.cleanup_pending());
        assert_eq!(
            reopened.store.get(&orphan_id).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn garbage_collection_removes_orphans_and_preserves_shared_objects() {
        let root = std::env::temp_dir().join(format!("awe-host-gc-shared-{}", std::process::id()));
        let mut host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let owner_a = Identity::generate(crate::identity::Username::new("gc-owner-a").unwrap());
        let owner_b = Identity::generate(crate::identity::Username::new("gc-owner-b").unwrap());

        let shared = host
            .publish_file("/shared.css", b"shared stylesheet", "text/css")
            .unwrap();
        let orphan = host
            .publish_file("/private.js", b"site one only", "text/javascript")
            .unwrap();
        let first = host
            .publish_manifest(
                "first-gc.awe",
                1,
                &owner_a,
                vec![shared.clone(), orphan.clone()],
            )
            .unwrap();
        let second = host
            .publish_manifest("second-gc.awe", 1, &owner_b, vec![shared.clone()])
            .unwrap();
        host.save_manifest(&first).unwrap();
        host.save_manifest(&second).unwrap();

        host.remove_manifest("first-gc.awe").unwrap();
        assert_eq!(host.collect_garbage().unwrap(), 1);
        assert_eq!(
            host.store.get(&shared.object_id).unwrap(),
            b"shared stylesheet"
        );
        assert_eq!(
            host.store.get(&orphan.object_id).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        let remaining = host.load_manifest("second-gc.awe").unwrap();
        assert_eq!(
            host.get(&remaining, "/shared.css").unwrap(),
            b"shared stylesheet"
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn garbage_collection_fails_closed_when_any_manifest_is_invalid() {
        let root = std::env::temp_dir().join(format!("awe-host-gc-invalid-{}", std::process::id()));
        let mut host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let owner = Identity::generate(crate::identity::Username::new("gc-owner").unwrap());
        let live = host
            .publish_file("/index.html", b"live object", "text/html")
            .unwrap();
        let orphan = host
            .publish_file(
                "/orphan.bin",
                b"keep until safe",
                "application/octet-stream",
            )
            .unwrap();
        let manifest = host
            .publish_manifest("valid-gc.awe", 1, &owner, vec![live.clone()])
            .unwrap();
        host.save_manifest(&manifest).unwrap();
        fs::write(host.manifest_path("broken-gc.awe"), b"{invalid manifest").unwrap();

        let error = host.collect_garbage().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(host.cleanup_pending());
        assert_eq!(host.store.get(&live.object_id).unwrap(), b"live object");
        assert_eq!(
            host.store.get(&orphan.object_id).unwrap(),
            b"keep until safe"
        );

        fs::remove_file(host.manifest_path("broken-gc.awe")).unwrap();
        assert_eq!(host.collect_garbage().unwrap(), 1);
        assert!(!host.cleanup_pending());
        assert_eq!(
            host.store.get(&orphan.object_id).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn garbage_collection_fails_closed_when_manifest_entry_is_not_a_regular_file() {
        let root =
            std::env::temp_dir().join(format!("awe-host-gc-non-file-{}", std::process::id()));
        let mut host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let owner =
            Identity::generate(crate::identity::Username::new("gc-non-file-owner").unwrap());
        let live = host
            .publish_file("/live.html", b"must remain live", "text/html")
            .unwrap();
        let manifest = host
            .publish_manifest("hidden-gc.awe", 1, &owner, vec![live.clone()])
            .unwrap();
        host.save_manifest(&manifest).unwrap();
        let orphan = host
            .publish_file(
                "/orphan.bin",
                b"must remain until the manifest set is trustworthy",
                "application/octet-stream",
            )
            .unwrap();

        // Simulate a damaged manifest path replaced by a directory. Ignoring
        // this entry would make the collector believe the live object is
        // orphaned and delete it.
        let manifest_path = host.manifest_path("hidden-gc.awe");
        fs::remove_file(&manifest_path).unwrap();
        fs::create_dir(&manifest_path).unwrap();

        let error = host.collect_garbage().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(host.cleanup_pending());
        assert_eq!(
            host.store.get(&live.object_id).unwrap(),
            b"must remain live"
        );
        assert_eq!(
            host.store.get(&orphan.object_id).unwrap(),
            b"must remain until the manifest set is trustworthy"
        );

        fs::remove_dir(&manifest_path).unwrap();
        assert_eq!(host.collect_garbage().unwrap(), 2);
        assert!(!host.cleanup_pending());

        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn garbage_collection_fails_closed_on_non_utf8_manifest_filename() {
        use std::os::unix::ffi::OsStringExt;

        let root =
            std::env::temp_dir().join(format!("awe-host-gc-non-utf8-{}", std::process::id()));
        let mut host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let owner =
            Identity::generate(crate::identity::Username::new("gc-non-utf8-owner").unwrap());
        let live = host
            .publish_file("/live.html", b"must remain live", "text/html")
            .unwrap();
        let manifest = host
            .publish_manifest("valid-gc.awe", 1, &owner, vec![live.clone()])
            .unwrap();
        host.save_manifest(&manifest).unwrap();
        let orphan = host
            .publish_file(
                "/orphan.bin",
                b"must remain while an invalid manifest path exists",
                "application/octet-stream",
            )
            .unwrap();

        let mut invalid_name = vec![0xff];
        invalid_name.extend_from_slice(b".manifest.json");
        fs::write(
            root.join(std::ffi::OsString::from_vec(invalid_name)),
            b"invalid manifest path",
        )
        .unwrap();

        let error = host.collect_garbage().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(host.cleanup_pending());
        assert_eq!(
            host.store.get(&live.object_id).unwrap(),
            b"must remain live"
        );
        assert_eq!(
            host.store.get(&orphan.object_id).unwrap(),
            b"must remain while an invalid manifest path exists"
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn garbage_collection_recognizes_manifest_suffix_case_insensitively() {
        let root =
            std::env::temp_dir().join(format!("awe-host-gc-case-suffix-{}", std::process::id()));
        let mut host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let owner =
            Identity::generate(crate::identity::Username::new("gc-case-suffix-owner").unwrap());
        let live = host
            .publish_file("/live.html", b"must remain live", "text/html")
            .unwrap();
        let manifest = host
            .publish_manifest("case-gc.awe", 1, &owner, vec![live.clone()])
            .unwrap();
        host.save_manifest(&manifest).unwrap();
        let orphan = host
            .publish_file(
                "/orphan.bin",
                b"must remain unless the manifest is safely loaded",
                "application/octet-stream",
            )
            .unwrap();

        // Rename through a distinct path so this also works on case-insensitive
        // filesystems, where a case-only rename may be treated as a no-op.
        let canonical = host.manifest_path("case-gc.awe");
        let intermediate = root.join("case-gc.awe.manifest.rename");
        let renamed = root.join("case-gc.awe.MANIFEST.JSON");
        fs::rename(&canonical, &intermediate).unwrap();
        fs::rename(&intermediate, &renamed).unwrap();

        // Collection reads the enumerated path, so this is safe on both
        // case-sensitive and case-insensitive filesystems.
        assert_eq!(host.collect_garbage().unwrap(), 1);
        assert!(!host.cleanup_pending());
        assert_eq!(
            host.store.get(&live.object_id).unwrap(),
            b"must remain live"
        );
        assert_eq!(
            host.store.get(&orphan.object_id).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn garbage_collection_fails_closed_when_case_variant_manifests_duplicate_a_domain() {
        let root = std::env::temp_dir().join(format!(
            "awe-host-gc-duplicate-case-manifests-{}",
            std::process::id()
        ));
        let mut host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let owner =
            Identity::generate(crate::identity::Username::new("gc-case-duplicate-owner").unwrap());

        let first_file = host
            .publish_file("/first.html", b"first manifest object", "text/html")
            .unwrap();
        let first = host
            .publish_manifest("case-duplicate.awe", 1, &owner, vec![first_file.clone()])
            .unwrap();
        host.save_manifest(&first).unwrap();

        let second_file = host
            .publish_file("/second.html", b"second manifest object", "text/html")
            .unwrap();
        let second = host
            .publish_manifest("case-duplicate.awe", 2, &owner, vec![second_file.clone()])
            .unwrap();

        let canonical = host.manifest_path("case-duplicate.awe");
        let variant = root.join("case-duplicate.awe.MANIFEST.JSON");
        fs::write(&variant, serde_json::to_vec_pretty(&second).unwrap()).unwrap();

        // On a case-insensitive filesystem these two spellings address the
        // same file, so the distinct-entry regression is not applicable there.
        if fs::canonicalize(&canonical).unwrap() == fs::canonicalize(&variant).unwrap() {
            let _ = fs::remove_dir_all(root);
            return;
        }

        let orphan = host
            .publish_file(
                "/orphan.bin",
                b"must remain while duplicate manifests are unresolved",
                "application/octet-stream",
            )
            .unwrap();

        // The two directory entries claim the same logical domain but contain
        // different valid manifests. Do not choose one or union an ambiguous
        // authority set: fail closed and preserve every object until repaired.
        let error = host.collect_garbage().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(host.cleanup_pending());
        assert_eq!(
            host.store.get(&first_file.object_id).unwrap(),
            b"first manifest object"
        );
        assert_eq!(
            host.store.get(&second_file.object_id).unwrap(),
            b"second manifest object"
        );
        assert_eq!(
            host.store.get(&orphan.object_id).unwrap(),
            b"must remain while duplicate manifests are unresolved"
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn user_owned_manifest_binds_aweid_and_keeps_legacy_signatures_valid() {
        let root = std::env::temp_dir().join(format!("awe-host-user-owner-{}", std::process::id()));
        let mut host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let publisher =
            Identity::generate(crate::identity::Username::new("site-publisher").unwrap());
        let user = Identity::generate(crate::identity::Username::new("site-user").unwrap());
        let file = host
            .publish_file("/index.html", b"user-owned site", "text/html")
            .unwrap();
        let manifest = host
            .publish_manifest_for_user(
                "user-owned.awe",
                1,
                &publisher,
                &user.public.awe_id.to_hex(),
                &user.public.public_key,
                vec![file],
            )
            .unwrap();

        assert!(manifest.verify());
        assert_eq!(manifest.owner_awe_id, user.public.awe_id.to_hex());
        assert_eq!(manifest.owner_public_key, Some(user.public.public_key));

        let mut changed_owner = manifest.clone();
        changed_owner.owner_awe_id = publisher.public.awe_id.to_hex();
        assert!(!changed_owner.verify());

        let legacy_file = host
            .publish_file("/index.html", b"legacy site", "text/html")
            .unwrap();
        let legacy = host
            .publish_manifest("legacy-owned.awe", 1, &publisher, vec![legacy_file])
            .unwrap();
        let mut legacy_json = serde_json::to_value(&legacy).unwrap();
        let object = legacy_json.as_object_mut().unwrap();
        object.remove("owner_awe_id");
        object.remove("owner_public_key");
        let decoded: SiteManifest = serde_json::from_value(legacy_json).unwrap();
        assert!(decoded.owner_awe_id.is_empty());
        assert!(decoded.owner_public_key.is_none());
        assert!(
            decoded.verify(),
            "legacy manifest signature must remain valid"
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn save_manifest_rejects_rollback_and_same_version_equivocation() {
        let root = std::env::temp_dir().join(format!(
            "awe-host-manifest-monotonic-{}",
            std::process::id()
        ));
        let mut host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let publisher =
            Identity::generate(crate::identity::Username::new("manifest-owner").unwrap());

        let first_file = host
            .publish_file("/index.html", b"version one", "text/html")
            .unwrap();
        let first = host
            .publish_manifest("monotonic.awe", 1, &publisher, vec![first_file])
            .unwrap();
        host.save_manifest(&first).unwrap();
        // Retrying the exact durable write is safe and idempotent.
        host.save_manifest(&first).unwrap();

        let second_file = host
            .publish_file("/index.html", b"version two", "text/html")
            .unwrap();
        let second = host
            .publish_manifest("monotonic.awe", 2, &publisher, vec![second_file])
            .unwrap();
        host.save_manifest(&second).unwrap();

        let rollback = host.save_manifest(&first).unwrap_err();
        assert_eq!(rollback.kind(), io::ErrorKind::PermissionDenied);

        let equivocation_file = host
            .publish_file("/index.html", b"different version two", "text/html")
            .unwrap();
        let equivocation = host
            .publish_manifest("monotonic.awe", 2, &publisher, vec![equivocation_file])
            .unwrap();
        let conflict = host.save_manifest(&equivocation).unwrap_err();
        assert_eq!(conflict.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(host.load_manifest("monotonic.awe").unwrap(), second);

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn save_manifest_keeps_aweid_owner_stable_across_publishers() {
        let root = std::env::temp_dir().join(format!(
            "awe-host-manifest-owner-stable-{}",
            std::process::id()
        ));
        let mut host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let publisher_one =
            Identity::generate(crate::identity::Username::new("publisher-one").unwrap());
        let publisher_two =
            Identity::generate(crate::identity::Username::new("publisher-two").unwrap());
        let site_owner =
            Identity::generate(crate::identity::Username::new("site-account-owner").unwrap());
        let other_owner =
            Identity::generate(crate::identity::Username::new("other-site-owner").unwrap());

        let first_file = host
            .publish_file("/index.html", b"owner version one", "text/html")
            .unwrap();
        let first = host
            .publish_manifest_for_user(
                "owned-stable.awe",
                1,
                &publisher_one,
                &site_owner.public.awe_id.to_hex(),
                &site_owner.public.public_key,
                vec![first_file],
            )
            .unwrap();
        host.save_manifest(&first).unwrap();

        let second_file = host
            .publish_file("/index.html", b"owner version two", "text/html")
            .unwrap();
        let second = host
            .publish_manifest_for_user(
                "owned-stable.awe",
                2,
                &publisher_two,
                &site_owner.public.awe_id.to_hex(),
                &site_owner.public.public_key,
                vec![second_file],
            )
            .unwrap();
        // A site may move to a different publisher Node without changing its AWEID owner.
        host.save_manifest(&second).unwrap();

        let reassigned_file = host
            .publish_file("/index.html", b"attempted owner reassignment", "text/html")
            .unwrap();
        let reassigned = host
            .publish_manifest_for_user(
                "owned-stable.awe",
                3,
                &publisher_two,
                &other_owner.public.awe_id.to_hex(),
                &other_owner.public.public_key,
                vec![reassigned_file],
            )
            .unwrap();
        let error = host.save_manifest(&reassigned).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(host.load_manifest("owned-stable.awe").unwrap(), second);

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn save_manifest_allows_legacy_founder_owner_upgrade() {
        let root = std::env::temp_dir().join(format!(
            "awe-host-manifest-legacy-upgrade-{}",
            std::process::id()
        ));
        let mut host = AweHost::open(&root, 10_000_000, HostPolicy::default()).unwrap();
        let founder = Identity::generate(crate::identity::Username::new("legacy-founder").unwrap());

        let legacy_file = host
            .publish_file("/index.html", b"legacy version", "text/html")
            .unwrap();
        let legacy = host
            .publish_manifest("legacy-upgrade.awe", 1, &founder, vec![legacy_file])
            .unwrap();
        host.save_manifest(&legacy).unwrap();

        let upgraded_file = host
            .publish_file("/index.html", b"explicit AWEID owner", "text/html")
            .unwrap();
        let upgraded = host
            .publish_manifest_for_user(
                "legacy-upgrade.awe",
                2,
                &founder,
                &founder.public.awe_id.to_hex(),
                &founder.public.public_key,
                vec![upgraded_file],
            )
            .unwrap();
        host.save_manifest(&upgraded).unwrap();
        assert_eq!(host.load_manifest("legacy-upgrade.awe").unwrap(), upgraded);

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn host_roundtrip() {
        let r = std::env::temp_dir().join(format!("awe-host-{}", std::process::id()));
        let mut h = AweHost::open(&r, 10_000_000, HostPolicy::default()).unwrap();
        let owner = Identity::generate(crate::identity::Username::new("roundtrip-owner").unwrap());
        let f = h
            .publish_file("/index.html", b"<h1>AWE</h1>", "text/html")
            .unwrap();
        let m = h
            .publish_manifest("example.awe", 1, &owner, vec![f])
            .unwrap();
        h.save_manifest(&m).unwrap();
        let loaded = h.load_manifest("example.awe").unwrap();
        assert_eq!(loaded, m);
        assert!(loaded.verify());
        assert!(m.open());
        assert_eq!(h.get_authorized(&m, "/", None).unwrap(), b"<h1>AWE</h1>");
        let _ = fs::remove_dir_all(r);
    }
}
