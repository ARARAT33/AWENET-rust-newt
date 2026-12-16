//! AWE Store: signed, content-addressed, P2P-distributable application packages.
use crate::identity::{AweId, Identity};
use blake3::Hasher;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

const MAGIC: &[u8] = b"AWEAPP/1\0";
const MAX_PACKAGE: usize = 512 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum AppKind {
    Wasm,
    Windows,
    Linux,
    Android,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum AppCapability {
    Network,
    Storage,
    Identity,
    Media,
    Host,
    Process,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Dependency {
    pub id: String,
    pub min_version: String,
    pub max_version: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub kind: AppKind,
    pub developer_awe_id: [u8; 32],
    pub developer_public_key: [u8; 32],
    pub entry: String,
    pub dependencies: Vec<Dependency>,
    pub permissions: Vec<AppCapability>,
    pub payload_hash: [u8; 32],
    pub size: u64,
    pub protocol_version: u16,
    #[serde(default)]
    pub price_onecoin_atoms: Option<u128>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedManifest {
    pub manifest: AppManifest,
    pub signature: Vec<u8>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AWEPackage {
    pub magic: Vec<u8>,
    pub manifest: SignedManifest,
    pub files: BTreeMap<String, Vec<u8>>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledApp {
    pub id: String,
    pub version: String,
    pub package_hash: [u8; 32],
    pub permissions: Vec<AppCapability>,
}
#[derive(Clone, Debug, Default)]
pub struct Store {
    root: PathBuf,
}

fn canonical_manifest(m: &AppManifest) -> Vec<u8> {
    serde_json::to_vec(m).expect("manifest serialization")
}
fn payload_hash(files: &BTreeMap<String, Vec<u8>>) -> [u8; 32] {
    let mut h = Hasher::new();
    for (p, b) in files {
        h.update(&(p.len() as u64).to_be_bytes());
        h.update(p.as_bytes());
        h.update(&(b.len() as u64).to_be_bytes());
        h.update(b);
    }
    *h.finalize().as_bytes()
}
fn package_hash(p: &AWEPackage) -> [u8; 32] {
    let b = serde_json::to_vec(p).expect("package serialization");
    *blake3::hash(&b).as_bytes()
}
fn validate_path(p: &str) -> bool {
    !p.is_empty() && p.starts_with('/') && !p.contains('\\') && !p.split('/').any(|x| x == "..")
}
fn valid_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
}
fn valid_app_id(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        && !v.starts_with('/')
        && !v.contains("..")
}

pub fn validate_wasm(bytes: &[u8]) -> Result<(), &'static str> {
    if bytes.len() < 8 || &bytes[..4] != b"\0asm" || bytes[4..8] != [1, 0, 0, 0] {
        return Err("invalid WebAssembly module");
    }
    let mut i = 8;
    while i < bytes.len() {
        let id = bytes[i];
        i += 1;
        let (len, n) = read_leb(&bytes[i..])?;
        i += n;
        let end = i.checked_add(len as usize).ok_or("invalid wasm section")?;
        if end > bytes.len() {
            return Err("truncated wasm section");
        }
        if id == 2 {
            return Err("WASM host imports are forbidden; use declared capabilities");
        }
        i = end;
    }
    Ok(())
}
fn read_leb(b: &[u8]) -> Result<(u64, usize), &'static str> {
    let mut x = 0u64;
    let mut s = 0;
    for (i, &c) in b.iter().enumerate().take(10) {
        x |= ((c & 0x7f) as u64) << s;
        if c & 0x80 == 0 {
            return Ok((x, i + 1));
        }
        s += 7;
    }
    Err("invalid leb128")
}

impl AppManifest {
    pub fn verify(&self) -> Result<(), &'static str> {
        if !valid_app_id(&self.id) || !valid_version(&self.version) || self.protocol_version != 1 {
            return Err("invalid manifest");
        };
        if self.entry.is_empty() || !validate_path(&self.entry) {
            return Err("invalid entry path");
        };
        if self.size as usize > MAX_PACKAGE {
            return Err("package too large");
        };
        Ok(())
    }
}
impl AWEPackage {
    /// Set or replace the app's ONECOIN price and re-sign the manifest.
    pub fn set_price_onecoin(
        &mut self,
        identity: &Identity,
        price_atoms: Option<u128>,
    ) -> Result<(), &'static str> {
        let manifest = &mut self.manifest.manifest;
        if identity.public.awe_id.as_bytes() != &manifest.developer_awe_id
            || identity.public.public_key != manifest.developer_public_key
        {
            return Err("only the app developer can change its price");
        }
        if price_atoms == Some(0) {
            return Err("ONECOIN price must be positive or omitted");
        }
        manifest.price_onecoin_atoms = price_atoms;
        self.manifest.signature = identity.sign(&canonical_manifest(manifest)).to_vec();
        Ok(())
    }
}

impl SignedManifest {
    pub fn verify(&self) -> Result<(), &'static str> {
        self.manifest.verify()?;
        let signature: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| "invalid signature length")?;
        if AweId::from_public_key(&self.manifest.developer_public_key).as_bytes()
            != &self.manifest.developer_awe_id
        {
            return Err("developer AWEID does not match public key");
        }
        if !Identity::verify(
            &self.manifest.developer_public_key,
            &canonical_manifest(&self.manifest),
            &signature,
        ) {
            return Err("invalid developer signature");
        };
        Ok(())
    }
}
impl AWEPackage {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        identity: &Identity,
        id: &str,
        name: &str,
        version: &str,
        kind: AppKind,
        entry: &str,
        files: BTreeMap<String, Vec<u8>>,
        permissions: Vec<AppCapability>,
        dependencies: Vec<Dependency>,
    ) -> Result<Self, &'static str> {
        if files.values().map(|v| v.len()).sum::<usize>() > MAX_PACKAGE {
            return Err("package too large");
        };
        if !files.keys().all(|p| validate_path(p)) {
            return Err("invalid package path");
        };
        if matches!(kind, AppKind::Wasm) {
            let b = files.get(entry).ok_or("missing entry")?;
            validate_wasm(b)?;
        }
        let ph = payload_hash(&files);
        let m = AppManifest {
            id: id.into(),
            name: name.into(),
            version: version.into(),
            kind,
            developer_awe_id: *identity.public.awe_id.as_bytes(),
            developer_public_key: identity.public.public_key,
            entry: entry.into(),
            dependencies,
            permissions,
            size: files.values().map(|v| v.len() as u64).sum(),
            payload_hash: ph,
            protocol_version: 1,
            price_onecoin_atoms: None,
        };
        let sig = identity.sign(&canonical_manifest(&m));
        Ok(Self {
            magic: MAGIC.to_vec(),
            manifest: SignedManifest {
                manifest: m,
                signature: sig.to_vec(),
            },
            files,
        })
    }
    pub fn verify(&self) -> Result<(), &'static str> {
        if self.magic != MAGIC {
            return Err("invalid AWE package magic");
        };
        self.manifest.verify()?;
        if payload_hash(&self.files) != self.manifest.manifest.payload_hash {
            return Err("package integrity failure");
        };
        if self.manifest.manifest.size != self.files.values().map(|v| v.len() as u64).sum::<u64>() {
            return Err("package size mismatch");
        };
        if matches!(self.manifest.manifest.kind, AppKind::Wasm) {
            validate_wasm(
                self.files
                    .get(&self.manifest.manifest.entry)
                    .ok_or("missing WASM entry")?,
            )?;
        }
        Ok(())
    }
    pub fn bytes(&self) -> io::Result<Vec<u8>> {
        self.verify()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        serde_json::to_vec(self)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "serialization failed"))
    }
    pub fn from_bytes(b: &[u8]) -> io::Result<Self> {
        if b.len() > MAX_PACKAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "package too large",
            ));
        };
        let p: Self = serde_json::from_slice(b)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid package"))?;
        p.verify()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(p)
    }
}
impl Store {
    /// Return only packages that pass the same signature and integrity checks
    /// used by installation. Invalid cached packages never reach the UI.
    pub fn catalog(&self) -> io::Result<Vec<AppManifest>> {
        let mut out = Vec::new();
        let dir = self.root.join("packages");
        if !dir.exists() {
            return Ok(out);
        }
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            if let Ok(package) = AWEPackage::from_bytes(&fs::read(entry.path())?) {
                out.push(package.manifest.manifest);
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id).then(a.version.cmp(&b.version)));
        Ok(out)
    }

    pub fn open(root: impl AsRef<Path>) -> io::Result<Self> {
        fs::create_dir_all(root.as_ref().join("packages"))?;
        fs::create_dir_all(root.as_ref().join("installed"))?;
        fs::create_dir_all(root.as_ref().join("cache"))?;
        Ok(Self {
            root: root.as_ref().to_path_buf(),
        })
    }
    fn pkg(&self, h: &[u8; 32]) -> PathBuf {
        self.root.join("packages").join(hex::encode(h))
    }
    fn active(&self, id: &str) -> PathBuf {
        self.root.join("installed").join(format!("{}.json", id))
    }
    pub fn publish(&self, p: &AWEPackage) -> io::Result<[u8; 32]> {
        let b = p.bytes()?;
        let h = package_hash(p);
        // Atomic temp+fsync+rename (parent-dir fsync included): a crash
        // must not leave a torn package under its content hash, and a
        // failed write leaves any previously published package intact.
        crate::storage::atomic_write(self.pkg(&h), &b)?;
        Ok(h)
    }
    pub fn cache(&self, p: &AWEPackage) -> io::Result<[u8; 32]> {
        self.publish(p)
    }
    pub fn fetch_cached(&self, h: &[u8; 32]) -> io::Result<AWEPackage> {
        AWEPackage::from_bytes(&fs::read(self.pkg(h))?)
    }
    pub fn install(&self, h: &[u8; 32], granted: &[AppCapability]) -> io::Result<InstalledApp> {
        let p = self.fetch_cached(h)?;
        for cap in &p.manifest.manifest.permissions {
            if !granted.contains(cap) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "required capability not granted",
                ));
            }
        }
        let id = &p.manifest.manifest.id;
        let old = self.active(id);
        if old.exists() {
            let backup = old.with_extension("rollback.json");
            // Durable backup before replacing the active record: fs::copy
            // neither fsyncs nor writes atomically, so a crash could
            // destroy the only rollback copy.
            crate::storage::atomic_write(&backup, &fs::read(&old)?)?;
        }
        let rec = InstalledApp {
            id: id.clone(),
            version: p.manifest.manifest.version.clone(),
            package_hash: *h,
            permissions: p.manifest.manifest.permissions.clone(),
        };
        // Serialize fully before touching the filesystem (fail closed on
        // serialization error instead of panicking or truncating), then
        // atomically replace with fsync.
        let bytes = serde_json::to_vec(&rec).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("installed-record serialization failed: {error}"),
            )
        })?;
        crate::storage::atomic_write(&old, &bytes)?;
        Ok(rec)
    }
    pub fn installed(&self, id: &str) -> io::Result<InstalledApp> {
        serde_json::from_slice(&fs::read(self.active(id))?)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid installed record"))
    }
    pub fn uninstall(&self, id: &str) -> io::Result<()> {
        let active = self.active(id);
        let _ = fs::remove_file(&active);
        // Best-effort parent-directory fsync so the removal itself is
        // durable across a crash (Unix only, matching atomic_write).
        #[cfg(unix)]
        if let Some(parent) = active.parent() {
            let _ = fs::File::open(parent).and_then(|directory| directory.sync_all());
        }
        Ok(())
    }
    pub fn rollback(&self, id: &str) -> io::Result<InstalledApp> {
        let p = self.active(id);
        let b = p.with_extension("rollback.json");
        if !b.exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no rollback version",
            ));
        }
        // Atomic durable restore: fs::copy truncates the active record in
        // place, so a crash mid-rollback could leave neither version.
        crate::storage::atomic_write(&p, &fs::read(&b)?)?;
        self.installed(id)
    }
    pub fn update(&self, h: &[u8; 32], granted: &[AppCapability]) -> io::Result<InstalledApp> {
        self.install(h, granted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Username;
    #[test]
    fn developer_identity_mismatch_is_rejected() {
        let i = Identity::generate(Username::new("dev").unwrap());
        let other = Identity::generate(Username::new("other").unwrap());
        let mut f = BTreeMap::new();
        f.insert("/app.wasm".into(), b"\0asm\x01\0\0\0".to_vec());
        let mut p = AWEPackage::new(
            &i,
            "org_awe_test",
            "Test",
            "1.0.0",
            AppKind::Wasm,
            "/app.wasm",
            f,
            vec![],
            vec![],
        )
        .unwrap();
        p.manifest.manifest.developer_awe_id = *other.public.awe_id.as_bytes();
        assert!(p.verify().is_err());
    }

    #[test]
    fn signed_package_roundtrip() {
        let i = Identity::generate(Username::new("dev").unwrap());
        let mut f = BTreeMap::new();
        f.insert("/app.wasm".into(), b"\0asm\x01\0\0\0".to_vec());
        let p = AWEPackage::new(
            &i,
            "org.awe.test",
            "Test",
            "1.0.0",
            AppKind::Wasm,
            "/app.wasm",
            f,
            vec![AppCapability::Storage],
            vec![],
        )
        .unwrap();
        let b = p.bytes().unwrap();
        let q = AWEPackage::from_bytes(&b).unwrap();
        assert_eq!(q.manifest.manifest.id, "org.awe.test");
    }
    #[test]
    fn tamper_is_rejected() {
        let i = Identity::generate(Username::new("dev").unwrap());
        let mut f = BTreeMap::new();
        f.insert("/app.wasm".into(), b"\0asm\x01\0\0\0".to_vec());
        let mut p = AWEPackage::new(
            &i,
            "x",
            "X",
            "1",
            AppKind::Wasm,
            "/app.wasm",
            f,
            vec![],
            vec![],
        )
        .unwrap();
        p.files.get_mut("/app.wasm").unwrap().push(1);
        assert!(p.verify().is_err());
    }
    #[test]
    fn onecoin_price_is_signed_by_developer() {
        let i = Identity::generate(Username::new("dev").unwrap());
        let mut f = BTreeMap::new();
        f.insert("/app.wasm".into(), b"\0asm\x01\0\0\0".to_vec());
        let mut p = AWEPackage::new(
            &i,
            "paid",
            "Paid",
            "1",
            AppKind::Wasm,
            "/app.wasm",
            f,
            vec![],
            vec![],
        )
        .unwrap();
        p.set_price_onecoin(&i, Some(crate::onecoin::ATOMS_PER_COIN * 5))
            .unwrap();
        assert_eq!(
            p.manifest.manifest.price_onecoin_atoms,
            Some(crate::onecoin::ATOMS_PER_COIN * 5)
        );
        assert!(p.verify().is_ok());
    }

    #[test]
    fn install_rollback() {
        let root = std::env::temp_dir().join(format!("awe-store-{}", std::process::id()));
        let s = Store::open(&root).unwrap();
        let i = Identity::generate(Username::new("dev").unwrap());
        let mut f = BTreeMap::new();
        f.insert("/app.wasm".into(), b"\0asm\x01\0\0\0".to_vec());
        let p = AWEPackage::new(
            &i,
            "x",
            "X",
            "1",
            AppKind::Wasm,
            "/app.wasm",
            f.clone(),
            vec![],
            vec![],
        )
        .unwrap();
        let h = s.publish(&p).unwrap();
        s.install(&h, &[]).unwrap();
        assert_eq!(s.installed("x").unwrap().version, "1");
        // Stale fixed-name temp files from the old writer must be ignored,
        // not truncated or renamed over live state.
        let stale_part = root.join("installed").join("x.part");
        fs::write(&stale_part, b"stale-temp-sentinel").unwrap();
        let p2 = AWEPackage::new(
            &i,
            "x",
            "X",
            "2",
            AppKind::Wasm,
            "/app.wasm",
            f,
            vec![],
            vec![],
        )
        .unwrap();
        let h2 = s.publish(&p2).unwrap();
        s.install(&h2, &[]).unwrap();
        assert_eq!(s.installed("x").unwrap().version, "2");
        assert_eq!(fs::read(&stale_part).unwrap(), b"stale-temp-sentinel");
        // Rollback durably restores the previous active record.
        assert_eq!(s.rollback("x").unwrap().version, "1");
        assert_eq!(s.installed("x").unwrap().version, "1");
        for sub in ["packages", "installed"] {
            let leftovers: Vec<_> = fs::read_dir(root.join(sub))
                .unwrap()
                .filter_map(Result::ok)
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| name.ends_with(".tmp"))
                .collect();
            assert!(leftovers.is_empty(), "temp leak in {sub}: {leftovers:?}");
        }
        let _ = fs::remove_dir_all(root);
    }
}
