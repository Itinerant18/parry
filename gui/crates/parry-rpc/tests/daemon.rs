//! A real Go daemon, isolated from the user's socket, config and providers.
use parry_rpc::{Client, Error, Event, Mode, RiskTier, RouteKind, RpcError};
use std::{
    env,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

struct Daemon {
    process: Child,
    home: tempfile::TempDir,
}

impl Daemon {
    fn start() -> Self {
        let home = tempfile::tempdir().unwrap();
        let binary = home.path().join("parryd");
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let status = Command::new("go")
            .current_dir(repo)
            .env("CGO_ENABLED", "0")
            .args(["build", "-trimpath", "-ldflags=-s -w", "-o"])
            .arg(&binary)
            .arg("./cmd/parryd")
            .status()
            .expect("install Go and ensure go is on PATH");
        assert!(status.success(), "building parryd failed");
        let process = Command::new(binary)
            .current_dir(home.path())
            .env_clear()
            .env("HOME", home.path())
            .env("PATH", "/usr/bin:/bin:/usr/local/bin")
            .env("SHELL", "/bin/sh")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        Self { process, home }
    }

    fn connect(&mut self) -> Client {
        let path = self.home.path().join(".parry/parryd.sock");
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            assert!(self.process.try_wait().unwrap().is_none(), "parryd exited");
            match Client::connect_to(&path) {
                Ok(c) => return c,
                Err(Error::Io(_)) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(20))
                }
                Err(e) => panic!("connecting to isolated daemon failed: {e}"),
            }
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

#[test]
fn real_daemon_session() {
    let mut daemon = Daemon::start();
    let mut client = daemon.connect();
    let route = client.route("! pwd").unwrap();
    assert_eq!(
        (route.kind, route.mode, route.payload.as_str()),
        (RouteKind::Shell, Mode::Ro, "pwd")
    );
    assert_eq!(
        Path::new(&route.cwd),
        daemon.home.path().canonicalize().unwrap()
    );
    assert_eq!(client.route("? show files").unwrap().kind, RouteKind::Ai);
    assert_eq!(client.route("?? ls -a").unwrap().kind, RouteKind::Explain);
    assert_eq!(client.route(":plan").unwrap().kind, RouteKind::Builtin);

    let blocked = client.analyze("touch marker").unwrap();
    assert!(!blocked.has_approval());
    assert!(blocked.verdict.blocked_in_readonly_mode);
    assert!(matches!(client.run(blocked, "yes"), Err(Error::NoApproval)));
    assert_eq!(client.set_mode(Mode::Plan).unwrap().mode, Mode::Plan);
    assert!(!client.analyze("pwd").unwrap().has_approval());
    let ro = client.set_mode(Mode::Ro).unwrap();
    let pwd = client.analyze("pwd").unwrap();
    assert_eq!(pwd.verdict.risk_tier, RiskTier::ReadOnly);
    assert_eq!(pwd.has_approval(), ro.sandbox_available);
    if ro.sandbox_available {
        assert!(pwd.sandboxed);
        let events = client
            .run(pwd, "yes")
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            matches!(&events[..],[Event::Stdout(text),Event::Finished(done)] if text.trim_end()==ro.cwd && done.exit_code==0)
        );
    } else {
        assert_eq!(pwd.reason.as_deref(), Some("kernel sandbox unavailable"));
    }

    let session = client.set_mode(Mode::Rw).unwrap();
    assert_eq!(session.mode, Mode::Rw);
    assert_eq!(daemon.connect().route("pwd").unwrap().mode, Mode::Ro);
    let stale = client.analyze("touch marker").unwrap();
    assert!(stale.has_approval());
    client.set_mode(Mode::Rw).unwrap();
    let error = client
        .run(stale, "yes")
        .unwrap()
        .next()
        .unwrap()
        .unwrap_err();
    assert!(matches!(
        error,
        Error::Server(RpcError { code: -32001, .. })
    ));
    assert!(!daemon.home.path().join("marker").exists());

    let review = client
        .analyze("printf 'out'; printf 'error' >&2; false")
        .unwrap();
    let mut out = String::new();
    let mut err = String::new();
    let mut finished = None;
    for event in client.run(review, "yes").unwrap() {
        match event.unwrap() {
            Event::Stdout(s) => out += &s,
            Event::Stderr(s) => err += &s,
            Event::Finished(r) => finished = Some(r),
        }
    }
    assert_eq!((out.as_str(), err.as_str()), ("out", "error"));
    let done = finished.unwrap();
    assert_eq!(done.exit_code, 1);
    assert!(!done.can_diagnose && !done.canceled && !done.timed_out);
    assert!(matches!(
        client.diagnose(),
        Err(Error::Server(RpcError { code: -32004, .. }))
    ));
    assert!(matches!(
        client.analyze_targets(&["unknown".into()]),
        Err(Error::Server(RpcError { code: -32602, .. }))
    ));
    assert_eq!(client.route("pwd").unwrap().mode, Mode::Rw);

    // The daemon owns teardown. A PID emitted before exec lets us verify
    // cancellation of a process that is otherwise silent for 30 seconds.
    let review = client.analyze("echo $$; exec sleep 30").unwrap();
    let mut execution = client.run(review, "CONFIRM").unwrap();
    let Event::Stdout(line) = execution.next().unwrap().unwrap() else {
        panic!("missing PID")
    };
    let pid = line.trim().parse::<u32>().unwrap();
    let alive = || {
        Command::new("/bin/kill")
            .arg("-0")
            .arg(pid.to_string())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    };
    assert!(alive());
    drop(execution);
    assert!(matches!(client.route("pwd"), Err(Error::Disconnected)));
    let deadline = Instant::now() + Duration::from_secs(6);
    while alive() {
        assert!(Instant::now() < deadline, "daemon left command running");
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(daemon.connect().route("pwd").unwrap().mode, Mode::Ro);
}
