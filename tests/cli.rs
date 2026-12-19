//! End-to-end checks of target selection and partial failure, run against the
//! real binary with an isolated Codex home.

use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);
const BLOCKED_LINE: &str = r#"{"type":"event_msg","payload":{"type":"task_complete","turn_id":"turn-1","error":{"message":"x","codex_error_info":"cyber_policy"}}}"#;

struct CodexHome(PathBuf);

impl CodexHome {
    /// A home whose DB holds `session-1` with one blocked turn.
    fn new() -> CodexHome {
        let dir = std::env::temp_dir().join(format!(
            "codex-cyber-cli-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(dir.join("sessions")).unwrap();
        let home = CodexHome(dir);
        Connection::open(home.db())
            .unwrap()
            .execute_batch(
                r#"CREATE TABLE thread_turns (thread_id TEXT, turn_id TEXT, rollout_ordinal INTEGER, status TEXT, error_json TEXT);
                   CREATE TABLE thread_items (thread_id TEXT, turn_id TEXT, item_id TEXT, item_json TEXT);
                   INSERT INTO thread_turns VALUES ('session-1', 'turn-1', 1, 'failed', '{"message":"x","codexErrorInfo":"cyberPolicy"}');"#,
            )
            .unwrap();
        home
    }

    fn db(&self) -> PathBuf {
        self.0.join("thread_history_1.sqlite")
    }

    fn rollout(&self, name: &str) -> PathBuf {
        let path = self.0.join("sessions").join(name);
        std::fs::write(&path, BLOCKED_LINE).unwrap();
        path
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_codex-cyber-fixer"))
            .args(args)
            .env("CODEX_HOME", &self.0)
            .env_remove("CODEX_SQLITE_HOME")
            .output()
            .unwrap()
    }

    fn turn_status(&self) -> String {
        Connection::open(self.db())
            .unwrap()
            .query_row("SELECT status FROM thread_turns", [], |r| r.get(0))
            .unwrap()
    }
}

impl Drop for CodexHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn target_options_without_a_value_never_reach_the_default_db() {
    let home = CodexHome::new();
    for args in [
        &["--all", "--db"][..],
        &["--all", "--db", ""],
        &["--all", "--sqlite-home"],
        &["--all", "-s", ""],
    ] {
        let out = home.run(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(stderr(&out).contains("needs a value"), "{args:?}");
        assert_eq!(home.turn_status(), "failed", "{args:?}");
    }
}

#[test]
fn rollout_out_without_a_value_does_not_overwrite_the_input() {
    let home = CodexHome::new();
    let rollout = home.rollout("rollout-session-1.jsonl");
    let out = home.run(&["rollout", rollout.to_str().unwrap(), "--out"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(read(&rollout), BLOCKED_LINE);
}

#[test]
fn unreadable_db_is_not_reported_as_a_missing_thread() {
    let home = CodexHome::new();
    std::fs::write(home.db(), "this is not a SQLite database file").unwrap();
    let out = home.run(&["session-1"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("cannot check"), "{}", stderr(&out));
    assert!(!stderr(&out).contains("thread not found"));
}

#[test]
fn full_leaves_the_rollout_alone_when_the_db_fix_fails() {
    let home = CodexHome::new();
    let rollout = home.rollout("rollout-session-1.jsonl");
    let lock = Connection::open(home.db()).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    let out = home.run(&["session-1", "--full"]);
    lock.execute_batch("ROLLBACK").unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(home.turn_status(), "failed");
    assert_eq!(read(&rollout), BLOCKED_LINE);
}

#[test]
fn full_cleans_the_rollout_after_a_successful_db_fix() {
    let home = CodexHome::new();
    let rollout = home.rollout("rollout-session-1.jsonl");
    let out = home.run(&["session-1", "--full"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(home.turn_status(), "interrupted");
    assert!(!read(&rollout).contains("cyber_policy"));
}

#[test]
fn dry_run_names_the_session_to_fix() {
    let home = CodexHome::new();
    let out = home.run(&["--all", "--dry-run"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("session session-1 turn turn-1"));
    assert_eq!(home.turn_status(), "failed");
}

#[test]
fn compressed_rollouts_are_reported_as_unsupported() {
    let home = CodexHome::new();
    let rollout = home.rollout("rollout-session-1.jsonl.zst");
    for input in ["session-1", rollout.to_str().unwrap()] {
        let out = home.run(&["rollout", input]);
        assert_eq!(out.status.code(), Some(1));
        assert!(stderr(&out).contains("compressed"), "{}", stderr(&out));
    }
    assert_eq!(read(&rollout), BLOCKED_LINE);
}
