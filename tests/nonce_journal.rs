#![cfg(all(feature = "nonce-journal", unix))]

use ptlc_crypto_core::nonce_journal::{NonceJournal, NonceUseError};
use ptlc_crypto_core::nonce_journal::anchored::{AnchorError, AnchoredNonceJournal};
use serde_json::Value;
use std::{
    env, fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::{fs::DirBuilderExt, process::ExitStatusExt},
    path::{Path, PathBuf},
    process::{self, Child, Command, Stdio},
    sync::{Barrier, mpsc},
    thread,
    time::Duration,
};

const PUBLIC_NONCES: &str = include_str!("musig2_contributions_v1.json");
const FIRST_MARKER: &str = "used-ac044dccc968927a8af7bf889e51c6ac94c8abd56bd9070e01d01c5f8782de09";
const CHILD_ROOT: &str = "PTLC_NONCE_JOURNAL_TEST_CHILD_ROOT";
const ANCHORED_CHILD_ROOT: &str = "PTLC_ANCHORED_JOURNAL_TEST_CHILD_ROOT";
const CONTEXT: [u8; 32] = [0x14; 32];
const OTHER_CONTEXT: [u8; 32] = [0x72; 32];
const POOL: [u8; 32] = [0x39; 32];

fn public_nonce(index: usize) -> [u8; 66] {
    let fixture: Value = serde_json::from_str(PUBLIC_NONCES).unwrap();
    let hex = fixture["vectors"][0]["public_nonces"][index].as_str().unwrap();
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
    assert_eq!(contents, [b"PTLC-NONCE-USE-v1\0".as_slice(), &CONTEXT].concat());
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
        reopened.consume_before(&public_nonce(1), &OTHER_CONTEXT, || panic!("retried producer")),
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
        results.iter().filter(|result| matches!(result, Err(NonceUseError::AlreadyUsed))).count(),
        1
    );
    assert_record(&path);
}

struct TestChild(Child);

impl Drop for TestChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_after_sync() {
    let mut output = io::stdout().lock();
    output.write_all(b"NONCE_RECORD_SYNCED\n").unwrap();
    output.flush().unwrap();
    drop(output);
    io::stdin().read_exact(&mut [0]).unwrap();
    panic!("unexpected producer continuation");
}

fn kill_synced_child(test_name: &str, variable: &str, path: &Path, check: impl FnOnce()) {
    let mut child = TestChild(
        Command::new(env::current_exe().unwrap())
            .args(["--exact", test_name, "--nocapture"])
            .env(variable, path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = child.0.stdout.take().unwrap();
    let (send, receive) = mpsc::sync_channel(1);
    let reader = thread::spawn(move || {
        let ready = BufReader::new(stdout.take(4096))
            .lines()
            .any(|line| line.is_ok_and(|line| line == "NONCE_RECORD_SYNCED"));
        let _ = send.send(ready);
    });
    let ready = receive.recv_timeout(Duration::from_secs(10));
    if ready == Ok(true) {
        check();
    }
    child.0.kill().unwrap();
    let exit = child.0.wait().unwrap();
    reader.join().unwrap();
    assert_eq!(ready, Ok(true));
    assert_eq!(exit.signal(), Some(9));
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
    let mut file = fs::OpenOptions::new().write(true).truncate(true).open(path).unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

#[test]
fn anchored_journal_refuses_either_stale_log() {
    let (_, primary, anchor) = anchored_directories("rollback");
    let mut owner = AnchoredNonceJournal::initialize(&primary, &anchor, &POOL).unwrap();
    let local_log = primary.join("nonce-chain-v1");
    let anchor_log = anchor.join("nonce-chain-v1");
    let stale = fs::read(&local_log).unwrap();
    owner.consume_before(&public_nonce(0), &CONTEXT, || {
        let primary_bytes = fs::read(&local_log).unwrap();
        assert_eq!(primary_bytes, fs::read(&anchor_log).unwrap());
        assert_eq!(primary_bytes.len(), stale.len() + 96);
    }).unwrap();
    drop(owner);

    let current = fs::read(&anchor_log).unwrap();
    restore_fixture(&local_log, &stale);
    assert!(matches!(AnchoredNonceJournal::open(&primary, &anchor, &POOL), Err(AnchorError::Diverged)));
    assert_eq!(fs::read(&anchor_log).unwrap(), current);
    assert_eq!(fs::read(&local_log).unwrap(), stale);

    restore_fixture(&local_log, &current);
    restore_fixture(&anchor_log, &stale);
    assert!(matches!(AnchoredNonceJournal::open(&primary, &anchor, &POOL), Err(AnchorError::Diverged)));
    assert_eq!(fs::read(&anchor_log).unwrap(), stale);
}

#[test]
fn anchored_journal_refuses_torn_and_altered_records() {
    let (_, primary, anchor) = anchored_directories("torn");
    let mut owner = AnchoredNonceJournal::initialize(&primary, &anchor, &POOL).unwrap();
    let local_log = primary.join("nonce-chain-v1");
    let anchor_log = anchor.join("nonce-chain-v1");
    owner.consume_before(&public_nonce(0), &CONTEXT, || ()).unwrap();
    drop(owner);
    let mut bytes = fs::read(&local_log).unwrap();
    let short = bytes.len() - 1;
    for log in [&local_log, &anchor_log] {
        restore_fixture(log, &bytes[..short]);
    }
    assert!(matches!(AnchoredNonceJournal::open(&primary, &anchor, &POOL), Err(AnchorError::InvalidLog)));
    let context_byte = bytes.len() - 64;
    bytes[context_byte] ^= 1;
    for log in [&local_log, &anchor_log] {
        restore_fixture(log, &bytes);
    }
    assert!(matches!(AnchoredNonceJournal::open(&primary, &anchor, &POOL), Err(AnchorError::InvalidLog)));
}

#[test]
fn anchored_journal_refuses_unbound_provision_and_legacy_access() {
    let (_, primary, anchor) = anchored_directories("provision");
    assert!(matches!(AnchoredNonceJournal::initialize(&primary, &primary, &POOL),
        Err(AnchorError::DirectoryOverlap)));
    let legacy = NonceJournal::open(&primary).unwrap();
    let owner = AnchoredNonceJournal::initialize(&primary, &anchor, &POOL).unwrap();
    drop(owner);
    assert!(matches!(NonceJournal::open(&primary), Err(NonceUseError::AnchoredDirectory)));
    assert!(matches!(legacy.consume_before(&public_nonce(0), &CONTEXT, || panic!("bypassed anchor")),
        Err(NonceUseError::AnchoredDirectory)));
    assert!(matches!(AnchoredNonceJournal::open(&primary, &anchor, &OTHER_CONTEXT),
        Err(AnchorError::InvalidLog)));
    assert!(matches!(AnchoredNonceJournal::initialize(&primary, &anchor, &POOL),
        Err(AnchorError::DirectoryNotEmpty)));
}

#[test]
fn anchored_journal_quarantines_a_live_log_length_change() {
    let (_, primary, anchor) = anchored_directories("changed-size");
    let mut owner = AnchoredNonceJournal::initialize(&primary, &anchor, &POOL).unwrap();
    let local_log = primary.join("nonce-chain-v1");
    restore_fixture(&local_log, b"");
    assert!(matches!(owner.consume_before(&public_nonce(0), &CONTEXT, || panic!("accepted drift")),
        Err(AnchorError::Diverged)));
    assert!(matches!(owner.consume_before(&public_nonce(0), &CONTEXT, || panic!("reused owner")),
        Err(AnchorError::Quarantined)));
}

#[test]
fn anchored_journal_keeps_crash_record_and_excludes_a_second_owner() {
    let nonce = public_nonce(0);
    if let Some(root) = env::var_os(ANCHORED_CHILD_ROOT) {
        let root = Path::new(&root);
        let mut owner = AnchoredNonceJournal::open(&root.join("primary"), &root.join("anchor"), &POOL).unwrap();
        owner.consume_before(&nonce, &CONTEXT, wait_after_sync).unwrap();
        return;
    }

    let (root, primary, anchor) = anchored_directories("anchor-crash");
    drop(AnchoredNonceJournal::initialize(&primary, &anchor, &POOL).unwrap());
    kill_synced_child(
        "anchored_journal_keeps_crash_record_and_excludes_a_second_owner",
        ANCHORED_CHILD_ROOT,
        &root,
        || assert!(matches!(AnchoredNonceJournal::open(&primary, &anchor, &POOL), Err(AnchorError::Busy))),
    );
    let mut reopened = AnchoredNonceJournal::open(&primary, &anchor, &POOL).unwrap();
    assert!(matches!(
        reopened.consume_before(&nonce, &OTHER_CONTEXT, || panic!("replayed producer")),
        Err(AnchorError::Nonce(NonceUseError::AlreadyUsed))
    ));
    reopened.consume_before(&public_nonce(1), &OTHER_CONTEXT, || ()).unwrap();
}
