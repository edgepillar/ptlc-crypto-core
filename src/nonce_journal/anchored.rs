//! Host nonce-use records checked against an independently retained log.

use sha2::{Digest, Sha256};
use super::std::{
    collections::BTreeSet,
    fs::{self, File, Metadata, OpenOptions, TryLockError},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    vec::Vec,
};

use super::{JournalDirectory, NonceUseError, nonce_identity};
use crate::musig2_compat::round::RevealedRound;

pub(super) const LOG_NAME: &str = "nonce-chain-v1";
const MAGIC: &[u8] = b"PTLC-ANCHORED-NONCE-v1\0";
const HEADER_BYTES: usize = MAGIC.len() + 32;
const RECORD_BYTES: usize = 96;
const MAX_RECORDS: usize = 16_384;
const MAX_LOG_BYTES: usize = HEADER_BYTES + RECORD_BYTES * MAX_RECORDS;

#[derive(Debug)]
pub enum AnchorError {
    DirectoryOverlap,
    DirectoryNotEmpty,
    Busy,
    InvalidLog,
    Diverged,
    Quarantined,
    Capacity,
    Nonce(NonceUseError),
    Storage(io::Error),
}

impl From<NonceUseError> for AnchorError {
    fn from(error: NonceUseError) -> Self {
        Self::Nonce(error)
    }
}

impl From<io::Error> for AnchorError {
    fn from(error: io::Error) -> Self {
        Self::Storage(error)
    }
}

struct LockedLog {
    directory: JournalDirectory,
    path: PathBuf,
    file: File,
}

fn private_log(metadata: &Metadata) -> bool {
    metadata.is_file() && metadata.nlink() == 1 && metadata.mode() & 0o077 == 0
}

impl LockedLog {
    fn acquire(directory: JournalDirectory, create: bool) -> Result<Self, AnchorError> {
        let path = directory.path.join(LOG_NAME);
        if !create && !private_log(&fs::symlink_metadata(&path)?) {
            return Err(AnchorError::InvalidLog);
        }
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create_new(create)
            .mode(0o600)
            .open(&path)?;
        match file.try_lock() {
            Ok(()) => (),
            Err(TryLockError::WouldBlock) => return Err(AnchorError::Busy),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }
        let log = Self { directory, path, file };
        log.check_path()?;
        Ok(log)
    }

    fn check_path(&self) -> Result<Metadata, AnchorError> {
        self.directory.check(&fs::symlink_metadata(&self.directory.path)?)?;
        let stored = fs::symlink_metadata(&self.path)?;
        let opened = self.file.metadata()?;
        if !private_log(&stored) || (stored.dev(), stored.ino()) != (opened.dev(), opened.ino()) {
            return Err(AnchorError::InvalidLog);
        }
        Ok(opened)
    }

    fn check_size(&self, length: usize) -> Result<(), AnchorError> {
        if self.check_path()?.len() != length as u64 {
            return Err(AnchorError::Diverged);
        }
        Ok(())
    }

    fn read(&self) -> Result<Vec<u8>, AnchorError> {
        let mut bytes = Vec::new();
        (&self.file).take((MAX_LOG_BYTES + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() > MAX_LOG_BYTES {
            return Err(AnchorError::Capacity);
        }
        self.check_size(bytes.len())?;
        Ok(bytes)
    }

    fn append(&mut self, bytes: &[u8]) -> Result<(), AnchorError> {
        self.file.write_all(bytes)?;
        self.file.sync_all()?;
        Ok(())
    }
}

fn record_digest(previous: &[u8; 32], identity: &[u8], context: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"Zenon/PTLC/v1/musig2/anchored-use\0");
    hash.update(previous);
    hash.update(identity);
    hash.update(context);
    hash.finalize().into()
}

/// A single pool's append-only local journal and separate checkpoint log.
/// The caller retains the checkpoint outside the primary restore scope and
/// provides both stable, private directories under trusted control.
pub struct AnchoredNonceJournal {
    primary: LockedLog,
    anchor: LockedLog,
    used: BTreeSet<[u8; 32]>,
    tail: [u8; 32],
    poisoned: bool,
}

impl AnchoredNonceJournal {
    /// Provision an unused pool in two empty directories under exclusive
    /// administration. Failure leaves the partial files in place.
    pub fn initialize(primary: &Path, anchor: &Path, pool: &[u8; 32]) -> Result<Self, AnchorError> {
        Self::load(primary, anchor, pool, true)
    }

    /// Open both existing logs and refuse any divergent history.
    pub fn open(primary: &Path, anchor: &Path, pool: &[u8; 32]) -> Result<Self, AnchorError> {
        Self::load(primary, anchor, pool, false)
    }

    fn load(primary: &Path, anchor: &Path, pool: &[u8; 32], create: bool) -> Result<Self, AnchorError> {
        let primary = JournalDirectory::open(primary)?;
        let anchor = JournalDirectory::open(anchor)?;
        let primary_path = fs::canonicalize(&primary.path)?;
        let anchor_path = fs::canonicalize(&anchor.path)?;
        if primary_path.starts_with(&anchor_path) || anchor_path.starts_with(&primary_path) {
            return Err(AnchorError::DirectoryOverlap);
        }
        if create && (fs::read_dir(&primary.path)?.next().is_some()
            || fs::read_dir(&anchor.path)?.next().is_some())
        {
            return Err(AnchorError::DirectoryNotEmpty);
        }
        let mut primary = LockedLog::acquire(primary, create)?;
        let mut anchor = LockedLog::acquire(anchor, create)?;
        let mut header = [0; HEADER_BYTES];
        header[..MAGIC.len()].copy_from_slice(MAGIC);
        header[MAGIC.len()..].copy_from_slice(pool);
        let mut tail = Sha256::digest(header).into();
        let mut used = BTreeSet::new();
        if create {
            primary.append(&header)?;
            anchor.append(&header)?;
            primary.directory.file.sync_all()?;
            anchor.directory.file.sync_all()?;
        } else {
            let history = primary.read()?;
            if history != anchor.read()? {
                return Err(AnchorError::Diverged);
            }
            let entries = history.strip_prefix(header.as_slice()).ok_or(AnchorError::InvalidLog)?;
            if entries.len() % RECORD_BYTES != 0 {
                return Err(AnchorError::InvalidLog);
            }
            for entry in entries.chunks_exact(RECORD_BYTES) {
                let identity: [u8; 32] = entry[..32].try_into().map_err(|_| AnchorError::InvalidLog)?;
                tail = record_digest(&tail, &identity, &entry[32..64]);
                if tail != entry[64..] || !used.insert(identity) {
                    return Err(AnchorError::InvalidLog);
                }
            }
        }
        Ok(Self { primary, anchor, used, tail, poisoned: false })
    }

    /// Record one nonce use in both logs before entering the producer.
    pub fn consume_before<T>(
        &mut self,
        public_nonce: &[u8; 66],
        context_digest: &[u8; 32],
        produce: impl FnOnce() -> T,
    ) -> Result<T, AnchorError> {
        if self.poisoned {
            return Err(AnchorError::Quarantined);
        }
        let identity: [u8; 32] = nonce_identity(public_nonce)?.into();
        if self.used.contains(&identity) {
            return Err(NonceUseError::AlreadyUsed.into());
        }
        if self.used.len() == MAX_RECORDS {
            return Err(AnchorError::Capacity);
        }
        let next = record_digest(&self.tail, &identity, context_digest);
        let mut record = [0; RECORD_BYTES];
        record[..32].copy_from_slice(&identity);
        record[32..64].copy_from_slice(context_digest);
        record[64..].copy_from_slice(&next);
        let length = HEADER_BYTES + self.used.len() * RECORD_BYTES;
        self.poisoned = true;
        self.primary.check_size(length)?;
        self.anchor.check_size(length)?;
        self.primary.append(&record)?;
        self.anchor.append(&record)?;
        self.primary.check_size(length + RECORD_BYTES)?;
        self.anchor.check_size(length + RECORD_BYTES)?;
        self.used.insert(identity);
        self.tail = next;
        self.poisoned = false;
        Ok(produce())
    }

    /// Use the checked round digest and a nonce from the local producer.
    pub fn consume_round_before<T>(
        &mut self,
        round: &RevealedRound<'_>,
        signer_index: usize,
        local_nonce: &[u8; 66],
        produce: impl FnOnce() -> T,
    ) -> Result<T, AnchorError> {
        if round.public_nonce(signer_index) != Some(local_nonce) {
            return Err(NonceUseError::UnexpectedLocalNonce.into());
        }
        self.consume_before(local_nonce, round.digest(), produce)
    }
}
