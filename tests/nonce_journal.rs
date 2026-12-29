#![cfg(all(feature = "nonce-journal", unix))]

use ptlc_crypto_core::nonce_journal::anchored::{AnchorError, AnchoredNonceJournal};
use ptlc_crypto_core::nonce_journal::{NonceJournal, NonceUseError};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::Write,
    ops::Deref,
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt, symlink},
        net::UnixListener,
    },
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

/// A test's own directory. It goes with the test.
struct Folder(PathBuf);

impl Deref for Folder {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn create_private(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn private_directory(case: &str) -> Folder {
    let path = env::temp_dir().join(format!("ptlc-nonce-{}-{case}", process::id()));
    create_private(&path);
    Folder(path)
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

/// A nonce that starts with 5 is one with an even y in another spelling. With
/// a record of its own, that nonce could be used twice.
#[test]
fn refuses_invalid_nonce_before_creating_a_record() {
    let path = private_directory("invalid");
    let journal = NonceJournal::open(&path).unwrap();
    let mut respelled = [public_nonce(0); 2];
    respelled[0][0] = 5;
    respelled[1][33] = 5;
    for nonce in [&[0; 66], &respelled[0], &respelled[1]] {
        assert!(matches!(
            journal.consume_before(nonce, &CONTEXT, || panic!("invalid producer")),
            Err(NonceUseError::InvalidPublicNonce)
        ));
    }
    assert_eq!(path.read_dir().unwrap().count(), 0);
}

#[test]
fn a_journal_keeps_to_the_private_directory_that_it_opened() {
    let root = private_directory("replaced");
    let path = root.join("journal");
    create_private(&path);
    let journal = NonceJournal::open(&path).unwrap();
    let refused = |journal: &NonceJournal| {
        let result = journal.consume_before(&public_nonce(0), &CONTEXT, || panic!("went on"));
        matches!(result, Err(NonceUseError::InvalidDirectory))
    };
    set_mode(&path, 0o750);
    assert!(refused(&journal));
    assert!(matches!(
        NonceJournal::open(&path),
        Err(NonceUseError::InvalidDirectory)
    ));
    set_mode(&path, 0o700);

    // Another directory has taken its place, which knows of no use.
    fs::rename(&path, root.join("moved")).unwrap();
    create_private(&path);
    assert!(refused(&journal));
    assert_eq!(path.read_dir().unwrap().count(), 0);

    symlink(&path, root.join("link")).unwrap();
    assert!(matches!(
        NonceJournal::open(&root.join("link")),
        Err(NonceUseError::InvalidDirectory)
    ));
}

#[test]
fn a_record_is_for_its_owner_alone() {
    let path = private_directory("mode");
    let journal = NonceJournal::open(&path).unwrap();
    journal
        .consume_before(&public_nonce(0), &CONTEXT, || ())
        .unwrap();
    let record = fs::metadata(path.join(FIRST_MARKER)).unwrap();
    assert_eq!(record.permissions().mode() & 0o777, 0o600);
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

fn anchored_directories(case: &str) -> (Folder, PathBuf, PathBuf) {
    let root = private_directory(case);
    let primary = root.join("primary");
    let anchor = root.join("anchor");
    for path in [&primary, &anchor] {
        create_private(path);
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
    let (_root, primary, anchor) = anchored_directories("rollback");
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
    let (_root, primary, anchor) = anchored_directories("reconcile-both");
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
    let (_root, primary, anchor) = anchored_directories("reconcile-fork");
    let (_other_root, other_primary, other_anchor) = anchored_directories("reconcile-other-fork");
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
    let (_root, primary, anchor) = anchored_directories("torn");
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
    let (_root, primary, anchor) = anchored_directories("provision");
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
    let (_root, primary, anchor) = anchored_directories("changed-size");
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

/// A log of these uses, each a nonce's identity and a context, as the format
/// has it.
fn log_of(uses: &[([u8; 32], [u8; 32])]) -> Vec<u8> {
    let mut log = [b"PTLC-ANCHORED-NONCE-v1\0".as_slice(), &POOL].concat();
    let mut tail = Sha256::digest(&log);
    for (identity, context) in uses {
        tail = Sha256::new()
            .chain_update(b"Zenon/PTLC/v1/musig2/anchored-use\0")
            .chain_update(tail)
            .chain_update(identity)
            .chain_update(context)
            .finalize();
        log.extend_from_slice(identity);
        log.extend_from_slice(context);
        log.extend_from_slice(&tail);
    }
    log
}

fn identity(nonce: &[u8; 66]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"Zenon/PTLC/v1/musig2/nonce-use\0")
        .chain_update(nonce)
        .finalize()
        .into()
}

/// A pool in two new directories, with these logs.
fn pool_with(case: &str, local: &[u8], checkpoint: &[u8]) -> (Folder, PathBuf, PathBuf) {
    let (root, primary, anchor) = anchored_directories(case);
    drop(AnchoredNonceJournal::initialize(&primary, &anchor, &POOL).unwrap());
    restore_fixture(&primary.join("nonce-chain-v1"), local);
    restore_fixture(&anchor.join("nonce-chain-v1"), checkpoint);
    (root, primary, anchor)
}

#[test]
fn an_anchored_log_has_the_documented_format() {
    let _guard = without_spawns();
    let (_root, primary, anchor) = anchored_directories("format");
    let mut owner = AnchoredNonceJournal::initialize(&primary, &anchor, &POOL).unwrap();
    let log = primary.join("nonce-chain-v1");
    assert_eq!(fs::read(&log).unwrap(), log_of(&[]));
    let uses = [(public_nonce(0), CONTEXT), (public_nonce(1), OTHER_CONTEXT)];
    for (nonce, context) in &uses {
        owner.consume_before(nonce, context, || ()).unwrap();
    }
    let expected = log_of(&uses.map(|(nonce, context)| (identity(&nonce), context)));
    assert_eq!(fs::read(&log).unwrap(), expected);
    let mode = fs::metadata(&log).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn an_anchored_log_holds_each_nonce_once_and_has_a_limit() {
    let _guard = without_spawns();
    let open = |case: &str, log: &[u8]| {
        let (root, primary, anchor) = pool_with(case, log, log);
        let journal = AnchoredNonceJournal::open(&primary, &anchor, &POOL);
        (root, primary.join("nonce-chain-v1"), journal)
    };
    let twice = [([1; 32], CONTEXT), ([1; 32], OTHER_CONTEXT)];
    let (_root, _, journal) = open("twice", &log_of(&twice));
    assert!(matches!(journal, Err(AnchorError::InvalidLog)));

    let full: Vec<_> = (0..16_384u32)
        .map(|use_| {
            let mut identity = [0; 32];
            identity[..4].copy_from_slice(&use_.to_be_bytes());
            (identity, CONTEXT)
        })
        .collect();
    let mut full = log_of(&full);
    let (_root, log, journal) = open("full", &full);
    let mut journal = journal.unwrap();
    assert!(matches!(
        journal.consume_before(&public_nonce(0), &CONTEXT, || panic!("beyond the limit")),
        Err(AnchorError::Capacity)
    ));
    assert_eq!(fs::read(log).unwrap(), full);
    full.push(0);
    let (_root, _, journal) = open("overfull", &full);
    assert!(matches!(journal, Err(AnchorError::Capacity)));
}

/// Mending copies what one log has more than the other. What is no valid
/// record must not get into the log that was whole.
#[test]
fn reconciliation_copies_nothing_from_an_invalid_log() {
    let _guard = without_spawns();
    let good = log_of(&[([1; 32], CONTEXT)]);
    let bad = [good.as_slice(), &[7; 96]].concat();
    for (case, local, checkpoint) in [
        ("invalid-anchor", &good, &bad),
        ("invalid-primary", &bad, &good),
    ] {
        let (_root, primary, anchor) = pool_with(case, local, checkpoint);
        assert!(matches!(
            AnchoredNonceJournal::reconcile_prefix(&primary, &anchor, &POOL),
            Err(AnchorError::InvalidLog)
        ));
        for (path, log) in [(primary, local), (anchor, checkpoint)] {
            assert_eq!(&fs::read(path.join("nonce-chain-v1")).unwrap(), log);
        }
    }
}

#[test]
fn an_anchored_pool_starts_in_two_separate_empty_directories() {
    let _guard = without_spawns();
    let root = private_directory("separate");
    let outer = root.join("outer");
    let inner = outer.join("inner");
    create_private(&outer);
    create_private(&inner);
    for (primary, anchor) in [(&outer, &inner), (&inner, &outer)] {
        assert!(matches!(
            AnchoredNonceJournal::initialize(primary, anchor, &POOL),
            Err(AnchorError::DirectoryOverlap)
        ));
    }
    // `outer` is not empty.
    let empty = root.join("empty");
    create_private(&empty);
    for (primary, anchor) in [(&outer, &empty), (&empty, &outer)] {
        assert!(matches!(
            AnchoredNonceJournal::initialize(primary, anchor, &POOL),
            Err(AnchorError::DirectoryNotEmpty)
        ));
    }
    assert_eq!(empty.read_dir().unwrap().count(), 0);
}

/// What happens to a log, given with the root of its pool, and its name.
type Change = (&'static str, fn(&Path, &Path));

#[test]
fn an_anchored_log_is_a_private_file_with_one_name() {
    let _guard = without_spawns();
    let good = log_of(&[]);
    let changes: [Change; 3] = [
        ("shared", |log, _| set_mode(log, 0o640)),
        ("linked", |log, root| {
            fs::hard_link(log, root.join("second-name")).unwrap();
        }),
        ("socket", |log, root| {
            // A socket's path has a limit, so it gets its place later.
            let socket = root.join("s");
            UnixListener::bind(&socket).unwrap();
            set_mode(&socket, 0o600);
            fs::rename(socket, log).unwrap();
        }),
    ];
    for (case, change) in changes {
        for which in 0..2 {
            let (root, primary, anchor) = pool_with(&format!("{case}{which}"), &good, &good);
            let log = [&primary, &anchor][which].join("nonce-chain-v1");
            change(&log, &root);
            assert!(
                matches!(
                    AnchoredNonceJournal::open(&primary, &anchor, &POOL),
                    Err(AnchorError::InvalidLog)
                ),
                "{case} {which}"
            );
        }
    }
}

/// The owner of a pool looks at both logs before it writes to either.
#[test]
fn an_open_pool_notices_a_log_that_was_changed_or_replaced() {
    let _guard = without_spawns();
    let good = log_of(&[]);
    let changes: [Change; 3] = [
        ("open-shared", |log, _| set_mode(log, 0o640)),
        ("open-replaced", |log, root| {
            let copy = root.join("copy");
            fs::copy(log, &copy).unwrap();
            fs::rename(copy, log).unwrap();
        }),
        ("open-cut", |log, _| restore_fixture(log, b"")),
    ];
    for (case, change) in changes {
        for which in 0..2 {
            let (root, primary, anchor) = pool_with(&format!("{case}{which}"), &good, &good);
            let mut owner = AnchoredNonceJournal::open(&primary, &anchor, &POOL).unwrap();
            let logs = [&primary, &anchor].map(|path| path.join("nonce-chain-v1"));
            change(&logs[which], &root);
            let result = owner.consume_before(&public_nonce(0), &CONTEXT, || panic!("went on"));
            match case {
                "open-cut" => assert!(matches!(result, Err(AnchorError::Diverged))),
                _ => assert!(matches!(result, Err(AnchorError::InvalidLog)), "{case}"),
            }
            assert_eq!(fs::read(&logs[1 - which]).unwrap(), good, "{case} {which}");
        }
    }
}
