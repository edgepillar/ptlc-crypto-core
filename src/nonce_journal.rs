//! Host proof of a durable one-use record for a public MuSig2 nonce.

extern crate std;

use sha2::{Digest, Sha256, digest::Output};
use std::{
    format,
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use crate::musig2_compat::{decode_public_nonce, round::RevealedRound};

const RECORD_VERSION: &[u8] = b"PTLC-NONCE-USE-v1\0";

pub mod anchored;

#[derive(Debug)]
pub enum NonceUseError {
    InvalidDirectory,
    InvalidPublicNonce,
    UnexpectedLocalNonce,
    AlreadyUsed,
    AnchoredDirectory,
    Storage(io::Error),
}

impl From<io::Error> for NonceUseError {
    fn from(error: io::Error) -> Self {
        Self::Storage(error)
    }
}

/// An append-only set of used public nonce pairs on a local Unix filesystem.
/// The caller provides one stable, private, durably provisioned directory for
/// every producer sharing the nonce pool. Its ancestors and contents must be
/// under trusted control. The directory must remain in place for the lifetime
/// of the pool.
pub struct NonceJournal {
    directory: JournalDirectory,
}

struct JournalDirectory {
    path: PathBuf,
    file: File,
}

impl JournalDirectory {
    fn open(path: &Path) -> Result<Self, NonceUseError> {
        let path = std::path::absolute(path)?;
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
            return Err(NonceUseError::InvalidDirectory);
        }
        let file = File::open(&path)?;
        let directory = Self { path, file };
        directory.check(&metadata)?;
        Ok(directory)
    }

    fn check(&self, path_metadata: &Metadata) -> Result<(), NonceUseError> {
        let opened = self.file.metadata()?;
        if !path_metadata.is_dir()
            || path_metadata.mode() & 0o077 != 0
            || (path_metadata.dev(), path_metadata.ino()) != (opened.dev(), opened.ino())
        {
            return Err(NonceUseError::InvalidDirectory);
        }
        Ok(())
    }
}

fn nonce_identity(public_nonce: &[u8; 66]) -> Result<Output<Sha256>, NonceUseError> {
    decode_public_nonce(public_nonce).ok_or(NonceUseError::InvalidPublicNonce)?;
    let mut identity = Sha256::new();
    identity.update(b"Zenon/PTLC/v1/musig2/nonce-use\0");
    identity.update(public_nonce);
    Ok(identity.finalize())
}

impl NonceJournal {
    pub fn open(path: &Path) -> Result<Self, NonceUseError> {
        let journal = Self {
            directory: JournalDirectory::open(path)?,
        };
        journal.check_unanchored()?;
        Ok(journal)
    }

    fn check_unanchored(&self) -> Result<(), NonceUseError> {
        self.directory
            .check(&fs::symlink_metadata(&self.directory.path)?)?;
        match fs::symlink_metadata(self.directory.path.join(anchored::LOG_NAME)) {
            Ok(_) => Err(NonceUseError::AnchoredDirectory),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Invoke a local producer only after the record and its directory sync.
    /// A record with the same nonce identity always blocks a new invocation,
    /// including after a producer failure or with a different context digest.
    /// The caller binds the producer's nonce to these canonical public bytes.
    pub fn consume_before<T>(
        &self,
        public_nonce: &[u8; 66],
        context_digest: &[u8; 32],
        produce: impl FnOnce() -> T,
    ) -> Result<T, NonceUseError> {
        let identity = nonce_identity(public_nonce)?;
        let path = self.directory.path.join(format!("used-{identity:x}"));
        self.check_unanchored()?;

        let mut record = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(NonceUseError::AlreadyUsed);
            }
            Err(error) => return Err(error.into()),
        };
        record.write_all(RECORD_VERSION)?;
        record.write_all(context_digest)?;
        record.sync_all()?;
        self.directory.file.sync_all()?;
        Ok(produce())
    }

    /// Bind the one-use record to a checked round and the locally held nonce.
    /// The local nonce must come from the producer's own custody state.
    pub fn consume_round_before<T>(
        &self,
        round: &RevealedRound<'_>,
        signer_index: usize,
        local_nonce: &[u8; 66],
        produce: impl FnOnce() -> T,
    ) -> Result<T, NonceUseError> {
        if round.public_nonce(signer_index) != Some(local_nonce) {
            return Err(NonceUseError::UnexpectedLocalNonce);
        }
        self.consume_before(local_nonce, round.digest(), produce)
    }
}
