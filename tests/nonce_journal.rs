#![cfg(all(feature = "nonce-journal", unix))]

use ptlc_crypto_core::nonce_journal::anchored::{AnchorError, AnchoredNonceJournal};
use ptlc_crypto_core::nonce_journal::{NonceJournal, NonceUseError};
use serde_json::Value;
use std::{
    env, fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process,
    sync::{Barrier, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard},
    thread,
};

#[path = "support/process.rs"]
mod process_fixture;
use process_fixture::{kill_synced_child, wait_after_sync};

const PUBLIC_NONCES: &str = include_str!("musig2_contributions_v1.json");
const FIRST_MARKER: &str = "used-ac044dccc968927a8af7bf889e51c6ac94c8abd56bd9070e01d01c5f8782de09";
const CHILD_ROOT: &str = "PTLC_NONCE_JOURNAL_TEST_CHILD_ROOT";
const ANCHORED_CHILD_ROOT: &str = "PTLC_ANCHORED_JOURNAL_TEST_CHILD_ROOT";
const CONTEXT: [u8; 32] = [0x14; 32];
const OTHER_CONTEXT: [u8; 32] = [0x72; 32];
const POOL: [u8; 32] = [0x39; 32];

/// A child that another test spawns can keep a copy of a lock's file
/// descriptor until it runs its own program, so a lock this process has
/// released can still read as held, and `Busy` comes back where the test
/// expects another answer. Tests that take and release journal locks hold
/// the shared guard; tests that spawn a child hold the exclusive one.
static SPAWNING: RwLock<()> = RwLock::new(());

fn without_spawns() -> RwLockReadGuard<'static, ()> {
    SPAWNING.read().unwrap_or_else(PoisonError::into_inner)
}

fn spawning() -> RwLockWriteGuard<'static, ()> {
    SPAWNING.write().unwrap_or_else(PoisonError::into_inner)
}

fn public_nonce(index: usize) -> [u8; 66] {
    let fixture: Value = serde_json::from_str(PUBLIC_NONCES).unwrap();
    let hex = fixture["vectors"][0]["public_nonces"][index]
        .as_str()
        .unwrap();
    assert_eq!(hex.len(), 132);
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn private_directory(case: &str) -> PathBuf {
    let path = env::temp_dir().join(format!("ptlc-nonce-{}-{case}", process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    path
}

fn assert_record(path: &Path) {
    let contents = fs::read(path.join(FIRST_MARKER)).unwrap();
    assert_eq!(
        contents,
        [b"PTLC-NONCE-USE-v1\0".as_slice(), &CONTEXT].concat()
    );
}

#[test]
fn seals_one_nonce_across_contexts_and_reopen() {
    let path = private_directory("reopen");
    let nonce = public_nonce(0);
    let journal = NonceJournal::open(&path).unwrap();
    let output = journal.consume_before(&nonce, &CONTEXT, || {
        assert_record(&path);
        b"synthetic output"
    });
    assert_eq!(output.unwrap(), b"synthetic output");
    drop(journal);

    let reopened = NonceJournal::open(&path).unwrap();
    for context in [&CONTEXT, &OTHER_CONTEXT] {
        assert!(matches!(
            reopened.consume_before(&nonce, context, || panic!("replayed producer")),
            Err(NonceUseError::AlreadyUsed)
        ));
    }
    assert_record(&path);
    let refused_output = reopened.consume_before(&public_nonce(1), &CONTEXT, || {
        Err::<(), _>("synthetic failure")
    });
    assert_eq!(refused_output.unwrap(), Err("synthetic failure"));
    assert!(matches!(
        reopened.consume_before(&public_nonce(1), &OTHER_CONTEXT, || panic!(
            "retried producer"
        )),
        Err(NonceUseError::AlreadyUsed)
    ));
}

#[test]
fn incomplete_record_still_blocks_production() {
    let path = private_directory("incomplete");
    fs::File::create(path.join(FIRST_MARKER)).unwrap();
    let journal = NonceJournal::open(&path).unwrap();
    assert!(matches!(
        journal.consume_before(&public_nonce(0), &CONTEXT, || panic!("replayed producer")),
        Err(NonceUseError::AlreadyUsed)
    ));
    assert_eq!(fs::metadata(path.join(FIRST_MARKER)).unwrap().len(), 0);
}

#[test]
fn refuses_invalid_nonce_before_creating_a_record() {
    let path = private_directory("invalid");
    let journal = NonceJournal::open(&path).unwrap();
    assert!(matches!(
        journal.consume_before(&[0; 66], &CONTEXT, || panic!("invalid producer")),
        Err(NonceUseError::InvalidPublicNonce)
    ));
    assert_eq!(path.read_dir().unwrap().count(), 0);
}

#[test]
fn concurrent_producers_have_one_winner() {
    let path = private_directory("concurrent");
    let nonce = public_nonce(0);
    let first_journal = NonceJournal::open(&path).unwrap();
    let second_journal = NonceJournal::open(&path).unwrap();
    let barrier = Barrier::new(2);
    let results = thread::scope(|scope| {
        let first = scope.spawn(|| {
            barrier.wait();
            first_journal.consume_before(&nonce, &CONTEXT, || ())
        });
        let second = scope.spawn(|| {
            barrier.wait();
            second_journal.consume_before(&nonce, &CONTEXT, || ())
        });
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Err(NonceUseError::AlreadyUsed)))
            .count(),
        1
    );
    assert_record(&path);
}

#[test]
fn crash_after_sync_blocks_production_after_reopen() {
    let nonce = public_nonce(0);
    if let Some(path) = env::var_os(CHILD_ROOT) {
        let journal = NonceJournal::open(Path::new(&path)).unwrap();
        journal
            .consume_before(&nonce, &CONTEXT, wait_after_sync)
            .unwrap();
        return;
    }

    let _guard = spawning();
    let path = private_directory("crash");
    kill_synced_child(
        "crash_after_sync_blocks_production_after_reopen",
        CHILD_ROOT,
        &path,
        || (),
    );
    assert_record(&path);

    let reopened = NonceJournal::open(&path).unwrap();
    assert!(matches!(
        reopened.consume_before(&nonce, &OTHER_CONTEXT, || panic!("replayed producer")),
        Err(NonceUseError::AlreadyUsed)
    ));
}

fn anchored_directories(case: &str) -> (PathBuf, PathBuf, PathBuf) {
    let root = private_directory(case);
    let primary = root.join("primary");
    let anchor = root.join("anchor");
    for path in [&primary, &anchor] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    (root, primary, anchor)
}

fn restore_fixture(path: &Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

#[test]
fn anchored_journal_refuses_either_stale_log() {
    let _guard = without_spawns();
    let (_, primary, anchor) = anchored_directories("rollback");
    let mut owner = AnchoredNonceJournal::initialize(&primary, &anchor, &POOL).unwrap();
    let local_log = primary.join("nonce-chain-v1");
    let anchor_log = anchor.join("nonce-chain-v1");
    let stale = fs::read(&local_log).unwrap();
    owner
        .consume_before(&public_nonce(0), &CONTEXT, || {
            let primary_bytes = fs::read(&local_log).unwrap();
            assert_eq!(primary_bytes, fs::read(&anchor_log).unwrap());
            assert_eq!(primary_bytes.len(), stale.len() + 96);
        })
        .unwrap();
    drop(owner);

    let current = fs::read(&anchor_log).unwrap();
    restore_fixture(&local_log, &stale);
    assert!(matches!(
        AnchoredNonceJournal::open(&primary, &anchor, &POOL),
        Err(AnchorError::Diverged)
    ));
    assert_eq!(fs::read(&anchor_log).unwrap(), current);
    assert_eq!(fs::read(&local_log).unwrap(), stale);

    restore_fixture(&local_log, &current);
    restore_fixture(&anchor_log, &stale);
    assert!(matches!(
        AnchoredNonceJournal::open(&primary, &anchor, &POOL),
        Err(AnchorError::Diverged)
    ));
    assert_eq!(fs::read(&anchor_log).unwrap(), stale);
}

#[test]
fn reconciliation_extends_either_valid_prefix_and_keeps_all_uses() {
    let _guard = without_spawns();
    let (_, primary, anchor) = anchored_directories("reconcile-both");
    let local_log = primary.join("nonce-chain-v1");
    let anchor_log = anchor.join("nonce-chain-v1");
    let first = public_nonce(0);
    let second = public_nonce(1);
    let mut owner = AnchoredNonceJournal::initialize(&primary, &anchor, &POOL).unwrap();
    let initial = fs::read(&local_log).unwrap();
    owner.consume_before(&first, &CONTEXT, || ()).unwrap();
    let prefix = fs::read(&local_log).unwrap();
    owner
        .consume_before(&second, &OTHER_CONTEXT, || ())
        .unwrap();
    drop(owner);

    let complete = fs::read(&anchor_log).unwrap();
    for (stale, snapshot) in [(&anchor_log, &initial), (&local_log, &prefix)] {
        restore_fixture(stale, snapshot);
        assert!(matches!(
            AnchoredNonceJournal::open(&primary, &anchor, &POOL),
            Err(AnchorError::Diverged)
        ));
        AnchoredNonceJournal::reconcile_prefix(&primary, &anchor, &POOL).unwrap();
        AnchoredNonceJournal::reconcile_prefix(&primary, &anchor, &POOL).unwrap();
        assert_eq!(fs::read(&local_log).unwrap(), complete);
        assert_eq!(fs::read(&anchor_log).unwrap(), complete);
        let mut reopened = AnchoredNonceJournal::open(&primary, &anchor, &POOL).unwrap();
        for nonce in [&first, &second] {
            assert!(matches!(
                reopened.consume_before(nonce, &[0x53; 32], || panic!("replayed nonce")),
                Err(AnchorError::Nonce(NonceUseError::AlreadyUsed))
            ));
        }
    }
}

#[test]
fn reconciliation_preserves_valid_forks_of_equal_or_unequal_length() {
    let _guard = without_spawns();
    let (_, primary, anchor) = anchored_directories("reconcile-fork");
    let (_, other_primary, other_anchor) = anchored_directories("reconcile-other-fork");
    let mut local = AnchoredNonceJournal::initialize(&primary, &anchor, &POOL).unwrap();
    let mut other = AnchoredNonceJournal::initialize(&other_primary, &other_anchor, &POOL).unwrap();
    local
        .consume_before(&public_nonce(0), &CONTEXT, || ())
        .unwrap();
    drop(local);
    other
        .consume_before(&public_nonce(1), &OTHER_CONTEXT, || ())
        .unwrap();
    let local_log = primary.join("nonce-chain-v1");
    let anchor_log = anchor.join("nonce-chain-v1");
    let original = fs::read(&local_log).unwrap();
    let same_length = fs::read(other_anchor.join("nonce-chain-v1")).unwrap();
    other
        .consume_before(&public_nonce(0), &OTHER_CONTEXT, || ())
        .unwrap();
    let longer = fs::read(other_anchor.join("nonce-chain-v1")).unwrap();
    drop(other);
    assert_eq!(same_length.len(), original.len());
    assert!(longer.len() > original.len());
    for competing in [same_length, longer] {
        restore_fixture(&anchor_log, &competing);
        assert!(matches!(
            AnchoredNonceJournal::reconcile_prefix(&primary, &anchor, &POOL),
            Err(AnchorError::Diverged)
        ));
        assert_eq!(fs::read(&local_log).unwrap(), original);
        assert_eq!(fs::read(&anchor_log).unwrap(), competing);
    }
}

#[test]
fn anchored_journal_refuses_torn_and_altered_records() {
    let _guard = without_spawns();
    let (_, primary, anchor) = anchored_directories("torn");
    let mut owner = AnchoredNonceJournal::initialize(&primary, &anchor, &POOL).unwrap();
    let local_log = primary.join("nonce-chain-v1");
    let anchor_log = anchor.join("nonce-chain-v1");
    owner
        .consume_before(&public_nonce(0), &CONTEXT, || ())
        .unwrap();
    drop(owner);
    let mut bytes = fs::read(&local_log).unwrap();
    let short = bytes.len() - 1;
    for log in [&local_log, &anchor_log] {
        restore_fixture(log, &bytes[..short]);
    }
    assert!(matches!(
        AnchoredNonceJournal::open(&primary, &anchor, &POOL),
        Err(AnchorError::InvalidLog)
    ));
    assert!(matches!(
        AnchoredNonceJournal::reconcile_prefix(&primary, &anchor, &POOL),
        Err(AnchorError::InvalidLog)
    ));
    assert_eq!(fs::read(&anchor_log).unwrap(), &bytes[..short]);
    let context_byte = bytes.len() - 64;
    bytes[context_byte] ^= 1;
    for log in [&local_log, &anchor_log] {
        restore_fixture(log, &bytes);
    }
    assert!(matches!(
        AnchoredNonceJournal::open(&primary, &anchor, &POOL),
        Err(AnchorError::InvalidLog)
    ));
    assert!(matches!(
        AnchoredNonceJournal::reconcile_prefix(&primary, &anchor, &POOL),
        Err(AnchorError::InvalidLog)
    ));
    assert_eq!(fs::read(&local_log).unwrap(), bytes);
}

#[test]
fn anchored_journal_refuses_unbound_provision_and_legacy_access() {
    let _guard = without_spawns();
    let (_, primary, anchor) = anchored_directories("provision");
    assert!(matches!(
        AnchoredNonceJournal::initialize(&primary, &primary, &POOL),
        Err(AnchorError::DirectoryOverlap)
    ));
    let legacy = NonceJournal::open(&primary).unwrap();
    let owner = AnchoredNonceJournal::initialize(&primary, &anchor, &POOL).unwrap();
    drop(owner);
    assert!(matches!(
        NonceJournal::open(&primary),
        Err(NonceUseError::AnchoredDirectory)
    ));
    assert!(matches!(
        legacy.consume_before(&public_nonce(0), &CONTEXT, || panic!("bypassed anchor")),
        Err(NonceUseError::AnchoredDirectory)
    ));
    assert!(matches!(
        AnchoredNonceJournal::open(&primary, &anchor, &OTHER_CONTEXT),
        Err(AnchorError::InvalidLog)
    ));
    assert!(matches!(
        AnchoredNonceJournal::reconcile_prefix(&primary, &anchor, &OTHER_CONTEXT),
        Err(AnchorError::InvalidLog)
    ));
    assert!(matches!(
        AnchoredNonceJournal::initialize(&primary, &anchor, &POOL),
        Err(AnchorError::DirectoryNotEmpty)
    ));
}

#[test]
fn anchored_journal_quarantines_a_live_log_length_change() {
    let _guard = without_spawns();
    let (_, primary, anchor) = anchored_directories("changed-size");
    let mut owner = AnchoredNonceJournal::initialize(&primary, &anchor, &POOL).unwrap();
    let local_log = primary.join("nonce-chain-v1");
    restore_fixture(&local_log, b"");
    assert!(matches!(
        owner.consume_before(&public_nonce(0), &CONTEXT, || panic!("accepted drift")),
        Err(AnchorError::Diverged)
    ));
    assert!(matches!(
        owner.consume_before(&public_nonce(0), &CONTEXT, || panic!("reused owner")),
        Err(AnchorError::Quarantined)
    ));
}

#[test]
fn anchored_journal_keeps_crash_record_and_excludes_a_second_owner() {
    let nonce = public_nonce(0);
    if let Some(root) = env::var_os(ANCHORED_CHILD_ROOT) {
        let root = Path::new(&root);
        let mut owner =
            AnchoredNonceJournal::open(&root.join("primary"), &root.join("anchor"), &POOL).unwrap();
        owner
            .consume_before(&nonce, &CONTEXT, wait_after_sync)
            .unwrap();
        return;
    }

    let _guard = spawning();
    let (root, primary, anchor) = anchored_directories("anchor-crash");
    drop(AnchoredNonceJournal::initialize(&primary, &anchor, &POOL).unwrap());
    kill_synced_child(
        "anchored_journal_keeps_crash_record_and_excludes_a_second_owner",
        ANCHORED_CHILD_ROOT,
        &root,
        || {
            assert!(matches!(
                AnchoredNonceJournal::open(&primary, &anchor, &POOL),
                Err(AnchorError::Busy)
            ))
        },
    );
    let mut reopened = AnchoredNonceJournal::open(&primary, &anchor, &POOL).unwrap();
    assert!(matches!(
        reopened.consume_before(&nonce, &OTHER_CONTEXT, || panic!("replayed producer")),
        Err(AnchorError::Nonce(NonceUseError::AlreadyUsed))
    ));
    reopened
        .consume_before(&public_nonce(1), &OTHER_CONTEXT, || ())
        .unwrap();
}
