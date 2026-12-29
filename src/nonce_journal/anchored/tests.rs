use super::super::std::{
    boxed::Box, cell::RefCell, env, format, fs, io::Write, os::unix::fs::DirBuilderExt, process,
    thread_local,
};
use super::{AnchorError, AnchoredNonceJournal, LOG_NAME, NonceUseError, Path, RECORD_BYTES};

#[path = "../../../tests/support/process.rs"]
mod process_fixture;
use process_fixture::{kill_synced_child, wait_after_sync};

const CHILD_ROOT: &str = "PTLC_ANCHORED_TEST_PRIMARY_SYNC_ROOT";
const POOL: [u8; 32] = [0x39; 32];
const CONTEXT: [u8; 32] = [0x14; 32];

thread_local! {
    /// What happens on this thread between the writes to the two logs.
    static BETWEEN: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

pub(super) fn after_primary_sync() {
    if let Some(happens) = BETWEEN.take() {
        happens();
    }
    if env::var_os(CHILD_ROOT).is_some() {
        wait_after_sync();
    }
}

fn public_nonce() -> [u8; 66] {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/musig2_contributions_v1.json")).unwrap();
    let hex = fixture["vectors"][0]["public_nonces"][0].as_str().unwrap();
    core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

/// A program that ignores the locks writes to a log while a use is recorded.
/// The log does not end with that use then, so the producer does not run.
#[test]
fn a_log_that_grows_during_a_use_stops_the_producer() {
    for grows in ["primary", "anchor"] {
        let root = env::temp_dir().join(format!("ptlc-grows-{grows}-{}", process::id()));
        for name in ["primary", "anchor"] {
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(root.join(name))
                .unwrap();
        }
        let mut journal =
            AnchoredNonceJournal::initialize(&root.join("primary"), &root.join("anchor"), &POOL)
                .unwrap();
        let log = root.join(grows).join(LOG_NAME);
        BETWEEN.set(Some(Box::new(move || {
            let mut log = fs::OpenOptions::new().append(true).open(log).unwrap();
            log.write_all(&[0]).unwrap();
        })));
        for expected in ["Diverged", "Quarantined"] {
            let result =
                journal.consume_before(&public_nonce(), &CONTEXT, || panic!("producer reached"));
            let error: Result<(), _> = result;
            assert_eq!(format!("{:?}", error.unwrap_err()), expected, "{grows}");
        }
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn process_crash_between_syncs_preserves_nonce_use() {
    let nonce = public_nonce();

    if let Some(root) = env::var_os(CHILD_ROOT) {
        let root = Path::new(&root);
        let mut journal =
            AnchoredNonceJournal::open(&root.join("primary"), &root.join("anchor"), &POOL).unwrap();
        journal
            .consume_before(&nonce, &CONTEXT, || -> () {
                panic!("producer reached before crash")
            })
            .unwrap();
        return;
    }

    let root = env::temp_dir().join(format!("ptlc-between-syncs-{}", process::id()));
    let primary = root.join("primary");
    let anchor = root.join("anchor");
    for path in [&primary, &anchor] {
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(path)
            .unwrap();
    }
    drop(AnchoredNonceJournal::initialize(&primary, &anchor, &POOL).unwrap());
    let local_log = primary.join(LOG_NAME);
    let anchor_log = anchor.join(LOG_NAME);
    let empty = fs::read(&anchor_log).unwrap();
    let test_name = format!(
        "{}::process_crash_between_syncs_preserves_nonce_use",
        module_path!()
    );
    let harness_name = test_name.split_once("::").unwrap().1;
    kill_synced_child(harness_name, CHILD_ROOT, &root, || {
        let local = fs::read(&local_log).unwrap();
        assert!(local.starts_with(&empty));
        assert_eq!(local.len(), empty.len() + RECORD_BYTES);
        assert_eq!(fs::read(&anchor_log).unwrap(), empty);
        assert!(matches!(
            AnchoredNonceJournal::reconcile_prefix(&primary, &anchor, &POOL),
            Err(AnchorError::Busy)
        ));
    });
    assert!(matches!(
        AnchoredNonceJournal::open(&primary, &anchor, &POOL),
        Err(AnchorError::Diverged)
    ));
    let durable = fs::read(&local_log).unwrap();
    AnchoredNonceJournal::reconcile_prefix(&primary, &anchor, &POOL).unwrap();
    assert_eq!(fs::read(&local_log).unwrap(), durable);
    assert_eq!(fs::read(&anchor_log).unwrap(), durable);
    let mut reopened = AnchoredNonceJournal::open(&primary, &anchor, &POOL).unwrap();
    assert!(matches!(
        reopened.consume_before(&nonce, &[0x41; 32], || panic!("replayed nonce")),
        Err(AnchorError::Nonce(NonceUseError::AlreadyUsed))
    ));
    fs::remove_dir_all(root).unwrap();
}
