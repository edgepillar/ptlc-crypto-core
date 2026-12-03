extern crate std;

use std::{
    env,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::process::ExitStatusExt,
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

struct TestChild(Child);

impl Drop for TestChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn wait_after_sync() {
    let mut output = io::stdout().lock();
    output.write_all(b"NONCE_RECORD_SYNCED\n").unwrap();
    output.flush().unwrap();
    drop(output);
    io::stdin().read_exact(&mut [0]).unwrap();
    panic!("unexpected producer continuation");
}

pub fn kill_synced_child(test_name: &str, variable: &str, path: &Path, check: impl FnOnce()) {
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
