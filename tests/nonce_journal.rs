#![cfg(all(feature = "nonce-journal", unix))]

use ptlc_crypto_core::nonce_journal::{NonceJournal, NonceUseError};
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
const CONTEXT: [u8; 32] = [0x14; 32];
const OTHER_CONTEXT: [u8; 32] = [0x72; 32];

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

#[test]
fn crash_after_sync_blocks_production_after_reopen() {
    let nonce = public_nonce(0);
    if let Some(path) = env::var_os(CHILD_ROOT) {
        let journal = NonceJournal::open(Path::new(&path)).unwrap();
        journal
            .consume_before(&nonce, &CONTEXT, || {
                let mut output = io::stdout().lock();
                output.write_all(b"NONCE_RECORD_SYNCED\n").unwrap();
                output.flush().unwrap();
                drop(output);
                io::stdin().read_exact(&mut [0]).unwrap();
                panic!("unexpected producer continuation");
            })
            .unwrap();
        return;
    }

    let path = private_directory("crash");
    let mut child = TestChild(
        Command::new(env::current_exe().unwrap())
            .args(["--exact", "crash_after_sync_blocks_production_after_reopen", "--nocapture"])
            .env(CHILD_ROOT, &path)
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
    child.0.kill().unwrap();
    let exit = child.0.wait().unwrap();
    reader.join().unwrap();
    assert_eq!(ready, Ok(true));
    assert_eq!(exit.signal(), Some(9));
    assert_record(&path);

    let reopened = NonceJournal::open(&path).unwrap();
    assert!(matches!(
        reopened.consume_before(&nonce, &OTHER_CONTEXT, || panic!("replayed producer")),
        Err(NonceUseError::AlreadyUsed)
    ));
}
