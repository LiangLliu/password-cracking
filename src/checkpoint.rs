//! Versioned, content-bound checkpoints with atomic persistence.

use crate::formats::VerifyOptions;
use crate::generators::PasswordSource;
use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::fs::{File, Metadata};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const VERSION: u32 = 1;
const MAX_CHECKPOINT_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileFingerprint {
    path_base64: String,
    size: u64,
    sha256: String,
}

impl FileFingerprint {
    fn new(path: &Path) -> Result<Self> {
        let canonical = path
            .canonicalize()
            .with_context(|| format!("Cannot resolve input {}", path.display()))?;
        let mut file = File::open(&canonical)?;
        let before = file.metadata()?;
        ensure!(before.is_file(), "Not an input file: {}", path.display());
        let mut hash = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
        }
        let after = file.metadata()?;
        ensure!(
            before.len() == after.len()
                && before.modified().ok() == after.modified().ok()
                && file_id(&before) == file_id(&after),
            "Input changed while fingerprinting: {}",
            path.display()
        );
        Ok(Self {
            path_base64: base64::engine::general_purpose::STANDARD
                .encode(canonical.as_os_str().as_encoded_bytes()),
            size: before.len(),
            sha256: crate::utils::hex_bytes(&hash.finalize()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SessionIdentity {
    attack: String,
    source_signature: String,
    target: FileFingerprint,
    wordlists: Vec<FileFingerprint>,
    verify_options: VerifyOptions,
}

impl SessionIdentity {
    pub(crate) fn new(
        target: &Path,
        source: &dyn PasswordSource,
        verify_options: VerifyOptions,
    ) -> Result<Self> {
        let mut paths = source
            .input_paths()
            .into_iter()
            .filter(|p| p.is_file())
            .map(|p| p.canonicalize())
            .collect::<std::io::Result<Vec<_>>>()?;
        paths.sort();
        paths.dedup();
        let wordlists = paths
            .iter()
            .map(|p| FileFingerprint::new(p))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            attack: source.name().to_owned(),
            source_signature: crate::utils::hex_bytes(&Sha256::digest(
                source.config_signature().as_bytes(),
            )),
            target: FileFingerprint::new(target)?,
            wordlists,
            verify_options,
        })
    }

    fn validate(&self, saved: &Self) -> Result<()> {
        ensure!(
            saved.target == self.target,
            "Checkpoint belongs to a different target or the target contents changed"
        );
        ensure!(
            saved.attack == self.attack,
            "Checkpoint belongs to attack '{}', but this run is '{}'",
            saved.attack,
            self.attack
        );
        ensure!(
            saved.source_signature == self.source_signature && saved.wordlists == self.wordlists,
            "Checkpoint parameters do not match this run or wordlist contents changed"
        );
        ensure!(
            saved.verify_options == self.verify_options,
            "Checkpoint verification options do not match this run (including --pdf-owner)"
        );
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointDocument {
    application: String,
    version: u32,
    identity: SessionIdentity,
    state: String,
}

fn read_document(path: &Path) -> Result<CheckpointDocument> {
    let mut bytes = Vec::new();
    File::open(path)
        .with_context(|| format!("Cannot read checkpoint {}", path.display()))?
        .take(MAX_CHECKPOINT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_CHECKPOINT_BYTES,
        "Checkpoint exceeds the 4 MiB size limit"
    );
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        bail!("Unsupported legacy checkpoint format; start a new checkpoint");
    }
    let doc: CheckpointDocument = serde_json::from_slice(&bytes)
        .with_context(|| format!("Invalid checkpoint JSON in {}", path.display()))?;
    ensure!(
        doc.application == "password-cracking" && doc.version == VERSION,
        "Unsupported checkpoint application or version"
    );
    Ok(doc)
}

fn resolved_destination(path: &Path) -> Result<PathBuf> {
    if path.exists() {
        return path
            .canonicalize()
            .with_context(|| format!("Cannot resolve checkpoint {}", path.display()));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let filename = path
        .file_name()
        .context("Checkpoint must have a filename")?;
    Ok(parent
        .canonicalize()
        .with_context(|| format!("Cannot resolve checkpoint directory {}", parent.display()))?
        .join(filename))
}

/// Rejects input aliases, including hard links, symlinks and future .txt
/// wordlists inside an input directory.
pub fn validate_checkpoint_path(
    path: &Path,
    target: &Path,
    source: &dyn PasswordSource,
) -> Result<()> {
    let destination = resolved_destination(path)?;
    let destination_meta = std::fs::metadata(path).ok();
    let mut inputs = source.input_paths();
    inputs.push(target.to_path_buf());
    for input in inputs {
        let canonical = input.canonicalize()?;
        let meta = std::fs::metadata(&input)?;
        let aliases = destination == canonical
            || destination_meta
                .as_ref()
                .is_some_and(|m| file_id(m) == file_id(&meta));
        let future_wordlist = meta.is_dir()
            && destination.starts_with(&canonical)
            && destination
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("txt"));
        ensure!(
            !aliases && !future_wordlist,
            "Checkpoint path conflicts with input {}",
            input.display()
        );
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        ensure!(
            meta.is_file() && !meta.file_type().is_symlink(),
            "Checkpoint must be a regular file, not a directory or symlink"
        );
    }
    Ok(())
}

/// Saves a source position whose preceding candidates have been checked.
pub fn save_checkpoint(
    path: &Path,
    target: &Path,
    source: &dyn PasswordSource,
    options: VerifyOptions,
) -> Result<()> {
    validate_checkpoint_path(path, target, source)?;
    let state = source
        .checkpoint()
        .context("This source does not support checkpoints")?;
    let identity = SessionIdentity::new(target, source, options)?;
    CheckpointStore::new(path.to_path_buf(), identity)?.persist(&state)
}

/// Restores a complete checkpoint after checking contents and verification options.
pub fn restore_checkpoint(
    path: &Path,
    target: &Path,
    source: &mut dyn PasswordSource,
    options: VerifyOptions,
) -> Result<()> {
    validate_checkpoint_path(path, target, source)?;
    let doc = read_document(path)?;
    SessionIdentity::new(target, source, options)?.validate(&doc.identity)?;
    source
        .restore(&doc.state)
        .with_context(|| format!("Invalid checkpoint state in {}", path.display()))
}

pub(crate) struct CheckpointStore {
    path: PathBuf,
    identity: SessionIdentity,
    owned_file: Mutex<Option<FileId>>,
}

impl CheckpointStore {
    pub(crate) fn new(path: PathBuf, identity: SessionIdentity) -> Result<Self> {
        let owned_file = if path.exists() && std::fs::metadata(&path)?.len() > 0 {
            let doc = read_document(&path)?;
            identity.validate(&doc.identity)?;
            Some(file_id(&std::fs::metadata(&path)?))
        } else {
            None
        };
        Ok(Self {
            path,
            identity,
            owned_file: Mutex::new(owned_file),
        })
    }

    pub(crate) fn persist(&self, state: &str) -> Result<()> {
        let owner = *self
            .owned_file
            .lock()
            .map_err(|_| anyhow::anyhow!("Checkpoint ownership lock poisoned"))?;
        match std::fs::symlink_metadata(&self.path) {
            Ok(meta) => {
                ensure!(meta.is_file(), "Checkpoint destination is no longer a regular file");
                if let Some(owner) = owner {
                    ensure!(
                        file_id(&meta) == owner,
                        "Checkpoint destination was replaced by another file"
                    );
                    self.identity
                        .validate(&read_document(&self.path)?.identity)?;
                } else {
                    ensure!(
                        meta.len() == 0,
                        "Checkpoint destination was created by another writer"
                    );
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                ensure!(owner.is_none(), "Checkpoint destination disappeared during the run");
            }
            Err(error) => return Err(error).context("Cannot inspect checkpoint destination"),
        }
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut temp = tempfile::Builder::new()
            .prefix(".password-cracking-checkpoint-")
            .suffix(".tmp")
            .tempfile_in(parent)?;
        let doc = CheckpointDocument {
            application: "password-cracking".to_owned(),
            version: VERSION,
            identity: self.identity.clone(),
            state: state.to_owned(),
        };
        let mut bytes = serde_json::to_vec_pretty(&doc)?;
        bytes.push(b'\n');
        ensure!(
            bytes.len() as u64 <= MAX_CHECKPOINT_BYTES,
            "Checkpoint metadata exceeds the 4 MiB size limit"
        );
        temp.write_all(&bytes)?;
        temp.as_file_mut().flush()?;
        temp.as_file().sync_all()?;
        let own_id = file_id(&temp.as_file().metadata()?);
        temp.persist(&self.path)
            .map_err(|e| e.error)
            .with_context(|| format!("Cannot write checkpoint {}", self.path.display()))?;
        *self
            .owned_file
            .lock()
            .map_err(|_| anyhow::anyhow!("Checkpoint ownership lock poisoned"))? = Some(own_id);
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
        Ok(())
    }

    /// Removes only the checkpoint written or validated by this session.
    pub(crate) fn cleanup(&self) -> Result<()> {
        let owner = *self
            .owned_file
            .lock()
            .map_err(|_| anyhow::anyhow!("Checkpoint ownership lock poisoned"))?;
        let Ok(meta) = std::fs::symlink_metadata(&self.path) else {
            return Ok(());
        };
        if !meta.is_file() || owner != Some(file_id(&meta)) {
            return Ok(());
        }
        if let Ok(doc) = read_document(&self.path)
            && doc.identity == self.identity
        {
            std::fs::remove_file(&self.path)?;
        }
        Ok(())
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileId(u64, u64);

#[cfg(unix)]
fn file_id(meta: &Metadata) -> FileId {
    use std::os::unix::fs::MetadataExt;
    FileId(meta.dev(), meta.ino())
}

#[cfg(not(unix))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileId(u64, Option<std::time::SystemTime>);

#[cfg(not(unix))]
fn file_id(meta: &Metadata) -> FileId {
    FileId(meta.len(), meta.modified().ok())
}
