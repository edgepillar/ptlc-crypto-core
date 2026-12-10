use super::super::std::{env, format, fs, os::unix::fs::DirBuilderExt, process};
use super::{AnchorError, AnchoredNonceJournal, LOG_NAME, NonceUseError, Path, RECORD_BYTES};

#[path = "../../../tests/support/process.rs"]
mod process_fixture;
use process_fixture::{kill_synced_child, wait_after_sync};

const CHILD_ROOT: &str = "PTLC_ANCHORED_TEST_PRIMARY_SYNC_ROOT";
const POOL: [u8; 32] = [0x39; 32];
const CONTEXT: [u8; 32] = [0x14; 32];

pub(super) fn after_primary_sync() {
    if env::var_os(CHILD_ROOT).is_some() {
        wait_after_sync();
    }
}

#[test]
fn process_crash_between_syncs_preserves_nonce_use() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/musig2_contributions_v1.json")).unwrap();
    let hex = fixture["vectors"][0]["public_nonces"][0].as_str().unwrap();
    let nonce = core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());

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
}
