//! A registry of your own: `publish` and `refresh`, for a folder that any HTTPS server serves.
//!
//! A Godspeed machine reads a registry as plain files - `trust/`, `index/` and `packages/` - and checks every
//! one against signatures, so what stores them is the operator's choice (GodspeedOS
//! `docs/self-hosted-registry.md`, backlog/fixed/113). The official registry's Worker writes the indexes and signs
//! the snapshot and the timestamp; these two commands do the same for a folder on disk, so a registry can be
//! kept with no Worker at all and uploaded with whatever the storage uses.
//!
//! - `publish` checks each release exactly as the Worker does at finalisation - every file against the
//!   manifest, the publisher's signature against a key the signed namespaces list as active - writes its
//!   files write-once, writes the index last (the commit point), and refreshes.
//! - `refresh` rebuilds the snapshot from the index files on disk and re-signs it and the timestamp when they
//!   changed or near expiry, with the same lifetimes as the Worker; then it checks the result as a client would.
//!   Run it at least daily (the timestamp lasts one day), from whatever scheduler the operator has.
//!
//! The snapshot and timestamp keys these take are the registry's ONLINE keys: they sit wherever `refresh` runs.
//! The root and namespaces keys stay offline, as for the official registry. Never point these at the official
//! registry's bucket: its snapshot and timestamp are its catalog's alone.

use crate::{load_key, now_secs, rfc3339, secs_of, stdin_key, timestamp, Result};
use godspeed_package::trust::{
    self, verify_by, verify_index, verify_namespaces, verify_next_root, verify_snapshot, verify_timestamp,
    write_snapshot, write_timestamp, Namespaces, Role, Root, Snapshot, Timestamp,
};
use godspeed_package::{
    self as pkg, ArtifactVerifier, ManifestSignature, OwnedPackageIndex, PackageName, Sha256Digest, Version,
    CONTRACT_FILE, SIGNATURE_FILE,
};
use std::path::{Path, PathBuf};

/// How long a snapshot is valid, and when it is re-signed: the Worker's (`src/trust.rs`).
const SNAPSHOT_SECS: u64 = 7 * 86_400;
const SNAPSHOT_RENEW_SECS: u64 = 2 * 86_400;
/// How long a timestamp is valid - the longest a client can be shown a frozen registry - and when it is
/// re-signed: the Worker's.
const TIMESTAMP_SECS: u64 = 86_400;
const TIMESTAMP_RENEW_SECS: u64 = 12 * 3_600;
/// The manifest's file name in a package.
const MANIFEST_FILE: &str = "manifest.toml";

/// The keys given on the command line, read before anything is written.
pub fn seeds(files: &[PathBuf], from_stdin: bool) -> Result<Vec<[u8; 32]>> {
    let mut seeds = files.iter().map(|f| load_key(f)).collect::<Result<Vec<_>>>()?;
    if from_stdin {
        seeds.push(stdin_key()?);
    }
    if seeds.is_empty() {
        return Err("give the snapshot and timestamp keys: --key <file> (or --key-stdin)".into());
    }
    Ok(seeds)
}

fn now_or(now: Option<&str>) -> Result<u64> {
    match now {
        Some(n) => secs_of(&timestamp(n, "--now")?).ok_or(format!("--now \"{n}\" is not a time")),
        None => Ok(now_secs()),
    }
}

fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Write `bytes` to `path` in one step: beside it first, then renamed over it, so a reader never sees half.
fn put(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let tmp = path.with_extension("partial");
    std::fs::write(&tmp, bytes)
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| format!("{}: {e}", path.display()))
}

// ---- the offline trust: verified as a client verifies it ---------------------------------------------------

/// The latest root and the namespaces document, from `<registry>/trust`, each verified through the whole chain.
pub struct Offline {
    pub root: String,
    pub namespaces: String,
}

impl Offline {
    pub fn root(&self) -> Root<'_> {
        Root::parse(&self.root).expect("verified when loaded")
    }
    pub fn namespaces(&self) -> Namespaces<'_> {
        Namespaces::parse(&self.namespaces).expect("verified when loaded")
    }
}

/// Walk `<trust>/root/1.toml`, `2.toml`, ... as a client does. The number of the latest, and its text.
pub fn root_chain(trust: &Path) -> Result<(u64, String)> {
    let path = |v: u64| trust.join("root").join(format!("{v}.toml"));
    let sig = |v: u64| path(v).with_extension("sig");
    let first = read(&path(1)).map_err(|_| format!("no root in {}", trust.join("root").display()))?;
    let first_sig = read(&sig(1)).map_err(|_| "root 1 is not signed".to_string())?;
    let root1 = Root::parse(&first).map_err(|e| format!("root 1: {e}"))?;
    verify_by(&root1, Role::Root, first.as_bytes(), &first_sig).map_err(|e| format!("root 1: {e}"))?;
    let (mut version, mut current) = (1u64, first);
    while path(version + 1).exists() {
        let next = read(&path(version + 1))?;
        let next_sig = read(&sig(version + 1)).map_err(|_| format!("root {} is not signed", version + 1))?;
        let trusted = Root::parse(&current).expect("verified");
        verify_next_root(&trusted, &next, &next_sig).map_err(|e| format!("root {}: {e}", version + 1))?;
        current = next;
        version += 1;
    }
    Ok((version, current))
}

fn offline(registry: &Path, now: &str) -> Result<Offline> {
    let trust = registry.join("trust");
    let (version, root) = root_chain(&trust)?;
    Root::parse(&root)
        .expect("verified")
        .header
        .check_fresh(now)
        .map_err(|e| format!("root {version}: {e}; sign a new root"))?;
    let path = trust.join("namespaces.toml");
    let namespaces = read(&path).map_err(|_| "no namespaces document: no publisher can sign releases".to_string())?;
    let sigs = read(&path.with_extension("sig")).map_err(|_| "namespaces is not signed".to_string())?;
    let parsed = Namespaces::parse(&namespaces).map_err(|e| format!("namespaces: {e}"))?;
    verify_by(
        &Root::parse(&root).expect("verified"),
        Role::Namespaces,
        namespaces.as_bytes(),
        &sigs,
    )
    .map_err(|e| format!("namespaces: {e}"))?;
    parsed
        .header
        .check_fresh(now)
        .map_err(|e| format!("namespaces: {e}; sign a new one"))?;
    Ok(Offline { root, namespaces })
}

/// The given keys that `root` lists for `role`, which must reach its threshold.
fn keys_for(root: &Root<'_>, role: Role, seeds: &[[u8; 32]]) -> Result<Vec<[u8; 32]>> {
    let mut mine: Vec<[u8; 32]> = Vec::new();
    for s in seeds {
        let public = ManifestSignature::public_key(s);
        if root.has_key(role, &public) && !mine.iter().any(|m| ManifestSignature::public_key(m) == public) {
            mine.push(*s);
        }
    }
    let need = root.threshold(role) as usize;
    if mine.len() < need {
        return Err(format!(
            "the {role} role needs {need} of its keys and {} of the keys given is one; the root lists which",
            mine.len()
        ));
    }
    Ok(mine)
}

// ---- refresh -----------------------------------------------------------------------------------------------

/// Every package index under `<registry>/index`, as `(publisher/name, digest)`, each checked to be an index
/// of the package its path names.
fn indexes(registry: &Path) -> Result<Vec<(String, Sha256Digest)>> {
    let dir = registry.join("index");
    let mut out = Vec::new();
    let Ok(publishers) = std::fs::read_dir(&dir) else {
        return Ok(out);
    };
    for p in publishers {
        let p = p.map_err(|e| format!("{}: {e}", dir.display()))?;
        let publisher = p.file_name().to_string_lossy().to_string();
        let files = std::fs::read_dir(p.path()).map_err(|e| format!("{}: {e}", p.path().display()))?;
        for f in files {
            let f = f.map_err(|e| format!("{}: {e}", p.path().display()))?;
            let file = f.file_name().to_string_lossy().to_string();
            let Some(name) = file.strip_suffix(".toml") else {
                return Err(format!("{}: an index file ends .toml", f.path().display()));
            };
            let full = format!("{publisher}/{name}");
            let text = read(&f.path())?;
            let index = pkg::parse_index(&text).map_err(|e| format!("{}: {e:?}", f.path().display()))?;
            let releases = index.releases();
            if index.index(&releases).name.to_string() != full {
                return Err(format!("{} is not the index of {full}", f.path().display()));
            }
            out.push((full, Sha256Digest::of(text.as_bytes())));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// What `refresh` did.
#[derive(Debug, PartialEq, Eq)]
pub struct Refreshed {
    pub snapshot: (u64, bool),
    pub timestamp: (u64, bool),
    pub packages: usize,
}

/// Rebuild the snapshot from the index files and re-sign what needs it. Idempotent: with nothing changed and
/// plenty of life left it writes nothing.
pub fn refresh(registry: &Path, seeds: &[[u8; 32]], now: u64) -> Result<Refreshed> {
    let now_text = rfc3339(now);
    let offline = offline(registry, &now_text)?;
    let root = offline.root();
    let snapshot_keys = keys_for(&root, Role::Snapshot, seeds)?;
    let timestamp_keys = keys_for(&root, Role::Timestamp, seeds)?;
    let trust = registry.join("trust");
    let (snapshot_path, timestamp_path) = (trust.join("snapshot.toml"), trust.join("timestamp.toml"));

    let ns = (
        offline.namespaces().header.version,
        Sha256Digest::of(offline.namespaces.as_bytes()),
    );
    let listed = indexes(registry)?;
    let old = std::fs::read_to_string(&snapshot_path).ok();
    let old_snapshot = match &old {
        Some(t) => Some(Snapshot::parse(t).map_err(|e| format!("{}: {e}", snapshot_path.display()))?),
        None => None,
    };
    let snapshot_changed = match old_snapshot {
        None => true,
        Some(s) => {
            // The same inputs give the same document: compare it, re-rendered with the old version and expiry.
            let same = Some(write_snapshot(s.header.version, s.header.expires, ns, &listed)) == old;
            !same || s.header.expires < rfc3339(now + SNAPSHOT_RENEW_SECS).as_str()
        }
    };
    let mut snapshot_version = old_snapshot.map_or(0, |s| s.header.version);
    if snapshot_changed {
        snapshot_version += 1;
        let body = write_snapshot(snapshot_version, &rfc3339(now + SNAPSHOT_SECS), ns, &listed);
        Snapshot::parse(&body).map_err(|e| format!("wrote an invalid snapshot: {e}"))?;
        // Signature first, document second: a reader that sees the new document finds its signature.
        put(
            &snapshot_path.with_extension("sig"),
            trust::sign_document(Role::Snapshot, &body, &snapshot_keys).as_bytes(),
        )?;
        put(&snapshot_path, body.as_bytes())?;
    }

    let old_ts = std::fs::read_to_string(&timestamp_path).ok();
    let old_timestamp = match &old_ts {
        Some(t) => Some(Timestamp::parse(t).map_err(|e| format!("{}: {e}", timestamp_path.display()))?),
        None => None,
    };
    let timestamp_changed = snapshot_changed
        || old_timestamp.is_none_or(|t| t.header.expires < rfc3339(now + TIMESTAMP_RENEW_SECS).as_str());
    let mut timestamp_version = old_timestamp.map_or(0, |t| t.header.version);
    if timestamp_changed {
        timestamp_version += 1;
        let snapshot_body = read(&snapshot_path)?;
        let body = write_timestamp(
            timestamp_version,
            &rfc3339(now + TIMESTAMP_SECS),
            (snapshot_version, Sha256Digest::of(snapshot_body.as_bytes())),
        );
        Timestamp::parse(&body).map_err(|e| format!("wrote an invalid timestamp: {e}"))?;
        put(
            &timestamp_path.with_extension("sig"),
            trust::sign_document(Role::Timestamp, &body, &timestamp_keys).as_bytes(),
        )?;
        put(&timestamp_path, body.as_bytes())?;
    }

    check_as_a_client(registry, &offline, &listed, &now_text)?;
    Ok(Refreshed {
        snapshot: (snapshot_version, snapshot_changed),
        timestamp: (timestamp_version, timestamp_changed),
        packages: listed.len(),
    })
}

/// Read the folder back as a Godspeed machine would: timestamp, snapshot, namespaces and every index.
fn check_as_a_client(registry: &Path, offline: &Offline, listed: &[(String, Sha256Digest)], now: &str) -> Result<()> {
    let trust = registry.join("trust");
    let doc = |n: &str| read(&trust.join(n));
    let root = offline.root();
    let (ts, ts_sig) = (doc("timestamp.toml")?, doc("timestamp.sig")?);
    let t = verify_timestamp(&root, &ts, &ts_sig, now, None).map_err(|e| format!("the timestamp: {e}"))?;
    let (snap, snap_sig) = (doc("snapshot.toml")?, doc("snapshot.sig")?);
    let s = verify_snapshot(&root, &t, &snap, &snap_sig, now).map_err(|e| format!("the snapshot: {e}"))?;
    verify_namespaces(&root, &s, &offline.namespaces, &doc("namespaces.sig")?, now, None)
        .map_err(|e| format!("namespaces: {e}"))?;
    for (name, _) in listed {
        let (publisher, n) = name.split_once('/').expect("a package name");
        let text = read(&registry.join("index").join(publisher).join(format!("{n}.toml")))?;
        verify_index(&s, name, &text).map_err(|e| format!("the index of {name}: {e}"))?;
    }
    Ok(())
}

// ---- publish -----------------------------------------------------------------------------------------------

/// One release, read from a package file and checked.
pub struct Release {
    pub name: String,
    pub version: Version,
    pub manifest: Vec<u8>,
    /// Every other file, by its name in the release's folder.
    pub files: Vec<(String, Vec<u8>)>,
}

impl Release {
    fn folder(&self) -> String {
        let (publisher, name) = self.name.split_once('/').expect("a package name");
        format!("packages/{publisher}/{name}/{}", self.version)
    }
}

/// The entries of a `.gsp`: `(path, bytes)`, in the order they are held.
fn gsp_entries(bytes: &[u8], what: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let bad = |why: &str| format!("{what}: {why}");
    // The next line of `rest`, without its newline; `rest` moves past it.
    let line = |rest: &mut &[u8]| -> Result<String> {
        let end = rest.iter().position(|&b| b == b'\n').ok_or(bad("it ends early"))?;
        let text = std::str::from_utf8(&rest[..end])
            .map_err(|_| bad("a line is not text"))?
            .to_string();
        *rest = &rest[end + 1..];
        Ok(text)
    };
    let mut rest = bytes;
    pkg::gsp::header(&line(&mut rest)?).map_err(|e| bad(e.message()))?;
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    loop {
        let text = line(&mut rest)?;
        match pkg::gsp::line(&text).map_err(|e| bad(e.message()))? {
            pkg::gsp::Line::End => break,
            pkg::gsp::Line::Entry { size, path } => {
                let size = usize::try_from(size).map_err(|_| bad("an entry is too large"))?;
                if rest.len() < size + 1 || rest[size] != b'\n' {
                    return Err(bad("an entry is shorter than it says"));
                }
                if out.iter().any(|(p, _)| p == path) || out.len() == pkg::gsp::ENTRIES_MAX {
                    return Err(bad("it repeats a path, or holds too many"));
                }
                out.push((path.to_string(), rest[..size].to_vec()));
                rest = &rest[size + 1..];
            }
        }
    }
    Ok(out)
}

/// The release a `.gsp` carries. The registry documents a fetched one carries (`trust/`, `index/`) are another
/// registry's and are ignored: this registry's own trust decides.
pub fn read_release(path: &Path) -> Result<Release> {
    let what = path.display().to_string();
    let bytes = std::fs::read(path).map_err(|e| format!("{what}: {e}"))?;
    let mut folder: Option<String> = None;
    let mut manifest = None;
    let mut files = Vec::new();
    for (p, b) in gsp_entries(&bytes, &what)? {
        if p.starts_with("trust/") || p.starts_with("index/") {
            continue;
        }
        let (dir, file) = p
            .rsplit_once('/')
            .filter(|(d, _)| d.starts_with("packages/"))
            .ok_or(format!("{what}: {p} is not a file of a release"))?;
        match &folder {
            None => folder = Some(dir.to_string()),
            Some(f) if f != dir => return Err(format!("{what}: it holds more than one release")),
            Some(_) => {}
        }
        if file == MANIFEST_FILE {
            manifest = Some(b);
        } else {
            files.push((file.to_string(), b));
        }
    }
    let manifest = manifest.ok_or(format!("{what}: it holds no {MANIFEST_FILE}"))?;
    let text = std::str::from_utf8(&manifest).map_err(|_| format!("{what}: {MANIFEST_FILE} is not text"))?;
    let owned = pkg::parse(text).map_err(|e| format!("{what}: {MANIFEST_FILE}: {e:?}"))?;
    let m = owned.manifest();
    let release = Release {
        name: m.name.to_string(),
        version: m.version,
        manifest: manifest.clone(),
        files,
    };
    if folder.as_deref() != Some(release.folder().as_str()) {
        return Err(format!("{what}: its files are not under {}", release.folder()));
    }
    Ok(release)
}

/// Check a release as the Worker does at finalisation: every file is one the manifest names, with its bytes;
/// the contract agrees with the manifest; and `manifest.sig` verifies over the manifest by a key the signed
/// namespaces list as active for the publisher.
pub fn check_release(r: &Release, namespaces: &Namespaces<'_>) -> Result<()> {
    let at = format!("{}@{}", r.name, r.version);
    let text = std::str::from_utf8(&r.manifest).expect("parsed");
    let owned = pkg::parse(text).expect("parsed");
    let m = owned.manifest();
    let file = |f: &str| r.files.iter().find(|(n, _)| n == f).map(|(_, b)| b.as_slice());
    let mut expected: Vec<&str> = vec![SIGNATURE_FILE, CONTRACT_FILE];
    expected.extend(m.artifacts.iter().map(|a| a.arch.artifact_file()));
    for (name, _) in &r.files {
        if !expected.contains(&name.as_str()) {
            return Err(format!("{at}: {name} is not a file this package's manifest names"));
        }
    }
    for name in &expected {
        file(name).ok_or(format!("{at}: {name} is missing"))?;
    }

    let sig_text = std::str::from_utf8(file(SIGNATURE_FILE).expect("present"))
        .map_err(|_| format!("{at}: {SIGNATURE_FILE} is not text"))?;
    let sig = ManifestSignature::parse(sig_text)
        .and_then(|s| s.verify(&r.manifest).map(|()| s))
        .map_err(|e| format!("{at}: {SIGNATURE_FILE}: {e}"))?;
    let publisher = m.name.publisher();
    if !namespaces.may_sign(publisher, &sig.key) {
        return Err(format!(
            "{at}: it is signed by {}, which the signed namespaces do not list as an active key of {publisher}/",
            sig.key
        ));
    }

    let contract = file(CONTRACT_FILE).expect("present");
    let actual = Sha256Digest::of(contract);
    if actual != m.contract {
        return Err(format!("{at}: {CONTRACT_FILE}: expected {}, got {actual}", m.contract));
    }
    let table: toml::Table = std::str::from_utf8(contract)
        .ok()
        .and_then(|t| t.parse().ok())
        .ok_or(format!("{at}: {CONTRACT_FILE} is not valid TOML"))?;
    let field = |k: &str| table.get(k).and_then(|v| v.as_str()).unwrap_or_default().to_string();
    let mut problems = Vec::new();
    m.validate_against_contract(&field("name"), &field("version"), |p| problems.push(p.to_string()));
    if !problems.is_empty() {
        return Err(format!("{at}: {}", problems.join("; ")));
    }
    for a in m.artifacts {
        ArtifactVerifier::verify(*a, file(a.arch.artifact_file()).expect("present"))
            .map_err(|e| format!("{at}: {}: {e}", a.arch.artifact_file()))?;
    }
    Ok(())
}

/// Refuse to replace a published file with other bytes: a published version never changes.
fn unchanged_or_absent(path: &Path, bytes: &[u8]) -> Result<bool> {
    match std::fs::read(path) {
        Ok(there) if there == bytes => Ok(true),
        Ok(_) => Err(format!(
            "{} is already published with different bytes; published versions never change, so nothing was written",
            path.display()
        )),
        Err(_) => Ok(false),
    }
}

/// Publish each package file into the registry folder, then refresh. Every release is checked, and every file
/// it would write compared with what is there, before anything is written.
pub fn publish(registry: &Path, packages: &[PathBuf], seeds: &[[u8; 32]], now: u64) -> Result<Refreshed> {
    let now_text = rfc3339(now);
    let offline = offline(registry, &now_text)?;
    // The keys first, so a wrong key writes nothing.
    keys_for(&offline.root(), Role::Snapshot, seeds)?;
    keys_for(&offline.root(), Role::Timestamp, seeds)?;
    let releases = packages.iter().map(|p| read_release(p)).collect::<Result<Vec<_>>>()?;
    for r in &releases {
        check_release(r, &offline.namespaces())?;
        let dir = registry.join(r.folder());
        unchanged_or_absent(&dir.join(MANIFEST_FILE), &r.manifest)?;
        for (name, bytes) in &r.files {
            unchanged_or_absent(&dir.join(name), bytes)?;
        }
    }
    for r in &releases {
        let dir = registry.join(r.folder());
        for (name, bytes) in &r.files {
            if !unchanged_or_absent(&dir.join(name), bytes)? {
                put(&dir.join(name), bytes)?;
            }
        }
        // The manifest last of the files, then the index: the commit point.
        if !unchanged_or_absent(&dir.join(MANIFEST_FILE), &r.manifest)? {
            put(&dir.join(MANIFEST_FILE), &r.manifest)?;
        }
        let what = add_to_index(registry, r, &now_text)?;
        println!("{}@{}: {what}", r.name, r.version);
    }
    refresh(registry, seeds, now)
}

/// Add the release to its package's index, after the releases there; nothing if it is already listed with the
/// same manifest.
fn add_to_index(registry: &Path, r: &Release, now: &str) -> Result<&'static str> {
    let name = PackageName::parse(&r.name).map_err(|e| e.to_string())?;
    let path = registry
        .join("index")
        .join(name.publisher())
        .join(format!("{}.toml", name.name()));
    let digest = Sha256Digest::of(&r.manifest);
    let mut index = match std::fs::read_to_string(&path) {
        Ok(text) => pkg::parse_index(&text).map_err(|e| format!("{}: {e:?}", path.display()))?,
        Err(_) => OwnedPackageIndex::empty(&name),
    };
    let mut when = now.to_string();
    {
        let releases = index.releases();
        if let Some(there) = releases.iter().find(|x| x.version == r.version) {
            return if there.manifest == digest {
                Ok("already published, with the same manifest")
            } else {
                Err(format!(
                    "{}@{} is already published with another manifest",
                    r.name, r.version
                ))
            };
        }
        // Never earlier than the release before, so the index stays in publication order.
        if let Some(last) = releases.last() {
            if last.published > when.as_str() {
                when = last.published.to_string();
            }
        }
    }
    index.push(r.version, digest, &when, name.publisher());
    let releases = index.releases();
    let text = pkg::index_to_toml(&index.index(&releases));
    pkg::parse_index(&text).map_err(|e| format!("the index this would write is invalid: {e:?}"))?;
    put(&path, text.as_bytes())?;
    Ok("published")
}

/// `refresh`, from the command line.
pub fn refresh_command(registry: &Path, keys: &[PathBuf], key_stdin: bool, now: Option<&str>) -> Result<()> {
    let r = refresh(registry, &seeds(keys, key_stdin)?, now_or(now)?)?;
    report(&r);
    Ok(())
}

/// `publish`, from the command line.
pub fn publish_command(
    registry: &Path,
    packages: &[PathBuf],
    keys: &[PathBuf],
    key_stdin: bool,
    now: Option<&str>,
) -> Result<()> {
    if packages.is_empty() {
        return Err("give one or more package files (<name>-<version>.gsp)".into());
    }
    let r = publish(registry, packages, &seeds(keys, key_stdin)?, now_or(now)?)?;
    report(&r);
    Ok(())
}

fn report(r: &Refreshed) {
    let said = |(v, changed): (u64, bool)| {
        if changed {
            format!("signed version {v}")
        } else {
            format!("version {v}, unchanged")
        }
    };
    println!("snapshot: {} ({} package(s))", said(r.snapshot), r.packages);
    println!("timestamp: {}", said(r.timestamp));
    println!("OK: read back as a client reads it. Upload the folder; run refresh again within a day.");
}

#[cfg(test)]
mod tests {
    use super::*;
    use godspeed_package::trust::{write_namespaces, write_root, NamespaceKey};
    use godspeed_package::PublicKey;

    const ROOT: [u8; 32] = [1; 32];
    const NAMESPACES: [u8; 32] = [2; 32];
    const ONLINE: [u8; 32] = [3; 32];
    const ALICE: [u8; 32] = [4; 32];
    const STRANGER: [u8; 32] = [5; 32];
    const LONG: &str = "2030-01-01T00:00:00Z";

    fn pk(seed: &[u8; 32]) -> PublicKey {
        ManifestSignature::public_key(seed)
    }

    fn now() -> u64 {
        crate::secs_of("2026-12-12T00:00:00Z").unwrap()
    }

    /// A fresh registry folder with root 1 and namespaces signed, `alice` allowed to publish.
    fn registry(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("godspeed-trust-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let trust = dir.join("trust");
        let root = write_root(
            1,
            LONG,
            &[
                (Role::Root, 1, vec![pk(&ROOT)]),
                (Role::Namespaces, 1, vec![pk(&NAMESPACES)]),
                (Role::Snapshot, 1, vec![pk(&ONLINE)]),
                (Role::Timestamp, 1, vec![pk(&ONLINE)]),
            ],
        );
        put(&trust.join("root/1.toml"), root.as_bytes()).unwrap();
        put(
            &trust.join("root/1.sig"),
            trust::sign_document(Role::Root, &root, &[ROOT]).as_bytes(),
        )
        .unwrap();
        let ns = write_namespaces(
            1,
            LONG,
            &[NamespaceKey {
                publisher: "alice".into(),
                key: pk(&ALICE),
                ended: None,
            }],
        );
        put(&trust.join("namespaces.toml"), ns.as_bytes()).unwrap();
        put(
            &trust.join("namespaces.sig"),
            trust::sign_document(Role::Namespaces, &ns, &[NAMESPACES]).as_bytes(),
        )
        .unwrap();
        dir
    }

    /// A package file for alice/hello at `version`, its binary `elf`, signed by `signer`.
    fn package(dir: &Path, version: &str, elf: &[u8], signer: &[u8; 32]) -> PathBuf {
        let contract = format!("name = \"hello\"\nversion = \"{version}\"\n");
        let manifest = format!(
            "format = 1\n\n[package]\nname = \"alice/hello\"\nversion = \"{version}\"\nkind = \"service\"\n\n\
             [os]\nrelease = \"0.31.0\"\n\n[contract]\ndigest = \"{}\"\n\n[[artifact]]\narch = \"x86_64\"\n\
             size = {}\ndigest = \"{}\"\n",
            Sha256Digest::of(contract.as_bytes()),
            elf.len(),
            Sha256Digest::of(elf)
        );
        let mut sig = String::new();
        ManifestSignature::sign(signer, manifest.as_bytes())
            .write(&mut sig)
            .unwrap();
        let base = format!("packages/alice/hello/{version}");
        let entries: Vec<(String, Vec<u8>)> = vec![
            (format!("{base}/manifest.toml"), manifest.into_bytes()),
            (format!("{base}/manifest.sig"), sig.into_bytes()),
            (format!("{base}/contract.toml"), contract.into_bytes()),
            (format!("{base}/x86_64.elf"), elf.to_vec()),
        ];
        let borrowed: Vec<(&str, &[u8])> = entries.iter().map(|(p, b)| (p.as_str(), b.as_slice())).collect();
        let mut out = Vec::new();
        pkg::gsp::write(&mut out, &borrowed).unwrap();
        let path = dir.join(format!("hello-{version}-{}.gsp", elf.len()));
        std::fs::write(&path, out).unwrap();
        path
    }

    fn version_of(dir: &Path, doc: &str) -> u64 {
        let text = read(&dir.join("trust").join(doc)).unwrap();
        text.lines()
            .nth(2)
            .unwrap()
            .strip_prefix("version = ")
            .unwrap()
            .parse()
            .unwrap()
    }

    #[test]
    fn times_read_back() {
        for t in [
            "1970-01-01T00:00:00Z",
            "2026-12-12T19:49:07Z",
            "2028-02-29T23:59:59Z",
            "2100-03-01T00:00:00Z",
        ] {
            assert_eq!(crate::rfc3339(crate::secs_of(t).unwrap()), t);
        }
        for bad in [
            "2026-13-01T00:00:00Z",
            "1969-12-31T23:59:59Z",
            "2026-12-12 00:00:00Z",
            "soon",
        ] {
            assert_eq!(crate::secs_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_published_release_reads_back_as_a_client_reads_it() {
        let dir = registry("publish");
        let gsp = package(&dir, "1.0.0", b"\x7fELF one", &ALICE);
        let r = publish(&dir, std::slice::from_ref(&gsp), &[ONLINE], now()).unwrap();
        assert_eq!(
            r,
            Refreshed {
                snapshot: (1, true),
                timestamp: (1, true),
                packages: 1
            }
        );
        assert_eq!(
            read(&dir.join("packages/alice/hello/1.0.0/x86_64.elf")).unwrap(),
            "\x7fELF one"
        );
        let index = read(&dir.join("index/alice/hello.toml")).unwrap();
        assert!(
            index.contains("version = \"1.0.0\"") && index.contains("published_by = \"alice\""),
            "{index}"
        );

        // Again: nothing changes, and nothing is re-signed.
        let r = publish(&dir, &[gsp], &[ONLINE], now()).unwrap();
        assert_eq!(
            r,
            Refreshed {
                snapshot: (1, false),
                timestamp: (1, false),
                packages: 1
            }
        );

        // A second version joins the same index, after the first; both documents are re-signed.
        let two = package(&dir, "1.1.0", b"\x7fELF two", &ALICE);
        let r = publish(&dir, &[two], &[ONLINE], now() + 60).unwrap();
        assert_eq!(
            r,
            Refreshed {
                snapshot: (2, true),
                timestamp: (2, true),
                packages: 1
            }
        );
        let index = read(&dir.join("index/alice/hello.toml")).unwrap();
        assert!(index.find("1.0.0").unwrap() < index.find("1.1.0").unwrap(), "{index}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refresh_re_signs_only_what_is_near_its_end() {
        let dir = registry("refresh");
        refresh(&dir, &[ONLINE], now()).unwrap();
        let same = refresh(&dir, &[ONLINE], now() + 3600).unwrap();
        assert_eq!(
            (same.snapshot, same.timestamp),
            ((1, false), (1, false)),
            "an hour on: nothing"
        );
        let later = refresh(&dir, &[ONLINE], now() + 13 * 3600).unwrap();
        assert_eq!(
            (later.snapshot, later.timestamp),
            ((1, false), (2, true)),
            "13 hours on: the timestamp"
        );
        let week = refresh(&dir, &[ONLINE], now() + 6 * 86_400).unwrap();
        assert_eq!(
            (week.snapshot, week.timestamp),
            ((2, true), (3, true)),
            "6 days on: both"
        );
        assert_eq!(
            (version_of(&dir, "snapshot.toml"), version_of(&dir, "timestamp.toml")),
            (2, 3)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_release_the_namespaces_do_not_vouch_for_is_refused_and_nothing_is_written() {
        let dir = registry("stranger");
        let gsp = package(&dir, "1.0.0", b"\x7fELF", &STRANGER);
        let e = publish(&dir, &[gsp], &[ONLINE], now()).unwrap_err();
        assert!(e.contains("not list as an active key of alice/"), "{e}");
        assert!(
            !dir.join("packages").exists() && !dir.join("index").exists() && !dir.join("trust/snapshot.toml").exists()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_published_version_never_changes() {
        let dir = registry("immutable");
        publish(
            &dir,
            &[package(&dir, "1.0.0", b"\x7fELF first", &ALICE)],
            &[ONLINE],
            now(),
        )
        .unwrap();
        let other = package(&dir, "1.0.0", b"\x7fELF second!", &ALICE);
        let e = publish(&dir, &[other], &[ONLINE], now()).unwrap_err();
        assert!(e.contains("never change"), "{e}");
        assert_eq!(
            read(&dir.join("packages/alice/hello/1.0.0/x86_64.elf")).unwrap(),
            "\x7fELF first"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_that_is_not_the_one_the_manifest_names_is_refused() {
        let dir = registry("tampered");
        let gsp = package(&dir, "1.0.0", b"\x7fELF good", &ALICE);
        let mut bytes = std::fs::read(&gsp).unwrap();
        let at = bytes.windows(9).position(|w| w == b"\x7fELF good").unwrap();
        bytes[at + 5] = b'b'; // same size, other bytes
        std::fs::write(&gsp, bytes).unwrap();
        let e = publish(&dir, &[gsp], &[ONLINE], now()).unwrap_err();
        assert!(e.contains("x86_64.elf"), "{e}");
        assert!(!dir.join("packages").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn without_the_online_keys_nothing_is_written() {
        let dir = registry("keys");
        let gsp = package(&dir, "1.0.0", b"\x7fELF", &ALICE);
        let e = publish(&dir, &[gsp], &[ALICE], now()).unwrap_err();
        assert!(e.contains("snapshot role needs 1"), "{e}");
        assert!(!dir.join("packages").exists());
        let e = refresh(&dir, &[ROOT], now()).unwrap_err();
        assert!(e.contains("snapshot role"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn expired_offline_trust_stops_everything() {
        let dir = registry("expired");
        let e = refresh(&dir, &[ONLINE], crate::secs_of("2030-06-01T00:00:00Z").unwrap()).unwrap_err();
        assert!(e.contains("root 1") && e.contains("sign a new root"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
