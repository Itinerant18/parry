//! Worker event handling against a scripted parryd stand-in on a private
//! Unix socket. The real daemon is covered by parry-rpc's integration test.

use parry_gui::{
    state::{Request, Update},
    worker::Worker,
};
use parry_rpc::Client;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::PathBuf,
    sync::mpsc::Receiver,
    thread,
    time::Duration,
};

fn fake_daemon() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("parryd.sock");
    let listener = UnixListener::bind(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let conn = conn.unwrap();
            thread::spawn(move || serve(conn));
        }
    });
    (dir, path)
}

fn serve(conn: std::os::unix::net::UnixStream) {
    let mut out = conn.try_clone().unwrap();
    for line in BufReader::new(conn).lines() {
        let Ok(line) = line else { return };
        let req: Value = serde_json::from_str(&line).unwrap();
        let (id, p) = (req["id"].clone(), &req["params"]);
        let mut send = |v: Value| {
            let mut b = serde_json::to_vec(&v).unwrap();
            b.push(b'\n');
            out.write_all(&b).unwrap();
        };
        let result = match req["method"].as_str().unwrap() {
            "session.set_mode" => json!({"mode": p["mode"], "cwd": "/work",
                "sandbox": "bwrap", "sandbox_available": true}),
            "session.route" => json!({"kind": "shell", "payload": p["input"],
                "cwd": "/work", "mode": "ro"}),
            "safety.analyze" => json!({
                "command": p["command"], "mode": "ro", "cwd": "/work", "sandbox": "bwrap",
                "sandboxed": true, "approval_id": "a1", "confirmation": "yes", "reason": null,
                "verdict": {"risk_tier": "READ_ONLY", "approval_policy": "confirm_yn",
                    "parsed_binaries": null, "detected_hazards": null, "reasons": null,
                    "blocked_in_readonly_mode": false}}),
            "planner.plan" => {
                send(json!({"jsonrpc": "2.0", "id": id,
                    "error": {"code": -32003, "message": "planner unreachable"}}));
                continue;
            }
            "exec.run" => {
                let note = |m: &str, d: &str| {
                    json!({"jsonrpc": "2.0", "method": m,
                    "params": {"id": id, "data": d}})
                };
                send(note("exec.stdout", "\x1b[32mok\x1b[0m\n"));
                if p["command"] == "hang" {
                    continue; // Never finishes; the client must cancel.
                }
                send(note("exec.stderr", "warn\n"));
                json!({"exit_code": 0, "cwd": "/work", "timed_out": false,
                    "canceled": false, "can_diagnose": false})
            }
            m => panic!("unexpected {m}"),
        };
        send(json!({"jsonrpc": "2.0", "id": id, "result": result}));
    }
}

fn next(rx: &Receiver<Update>) -> Update {
    rx.recv_timeout(Duration::from_secs(5))
        .expect("worker update")
}

fn worker(path: PathBuf) -> Worker {
    Worker::spawn(Box::new(move || Client::connect_to(&path)))
}

fn review(w: &Worker, cmd: &str) -> parry_rpc::Review {
    w.send(Request::Analyze(cmd.into()));
    match next(&w.rx) {
        Update::Reviewed(r) => r,
        u => panic!("{u:?}"),
    }
}

#[test]
fn connect_route_review_run_stream() {
    let (_dir, path) = fake_daemon();
    let w = worker(path);
    assert!(matches!(next(&w.rx), Update::Connected(s) if s.cwd == "/work"));
    w.send(Request::Route("ls".into()));
    assert!(matches!(next(&w.rx), Update::Routed(r) if r.payload == "ls"));
    let r = review(&w, "ls");
    assert!(r.has_approval());
    w.send(Request::Run {
        review: r,
        confirmation: "yes",
    });
    assert!(matches!(next(&w.rx), Update::Stdout(s) if s == "\x1b[32mok\x1b[0m\n"));
    assert!(matches!(next(&w.rx), Update::Stderr(s) if s == "warn\n"));
    assert!(matches!(next(&w.rx), Update::Finished(f) if f.exit_code == 0));
}

#[test]
fn server_error_keeps_session() {
    let (_dir, path) = fake_daemon();
    let w = worker(path);
    next(&w.rx);
    w.send(Request::Plan("list files".into()));
    assert!(matches!(next(&w.rx), Update::Failed(m) if m.contains("-32003")));
    review(&w, "pwd"); // Same connection still usable.
}

#[test]
fn cancel_disconnects_then_new_session() {
    let (_dir, path) = fake_daemon();
    let w = worker(path);
    next(&w.rx);
    let r = review(&w, "hang");
    w.send(Request::Run {
        review: r,
        confirmation: "yes",
    });
    assert!(matches!(next(&w.rx), Update::Stdout(_)));
    w.send(Request::Cancel);
    assert!(matches!(next(&w.rx), Update::Disconnected(m) if m.starts_with("Canceled")));
    // The next request opens a fresh session; nothing is replayed.
    w.send(Request::Route("pwd".into()));
    assert!(matches!(next(&w.rx), Update::Connected(s) if s.mode == parry_rpc::Mode::Ro));
    assert!(matches!(next(&w.rx), Update::Routed(_)));
}

#[test]
fn unreachable_daemon_and_stale_review() {
    let (_dir, path) = fake_daemon();
    let w = worker(path.clone());
    next(&w.rx);
    let r = review(&w, "ls");
    drop(w);
    let w = worker(path.with_file_name("missing.sock"));
    assert!(matches!(next(&w.rx), Update::Disconnected(m) if m.contains("unavailable")));
    w.send(Request::Run {
        review: r,
        confirmation: "yes",
    });
    assert!(matches!(next(&w.rx), Update::Failed(m) if m.contains("Review the command again")));
}
