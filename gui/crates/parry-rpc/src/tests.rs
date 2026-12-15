use super::*;
use std::thread;

fn pair() -> (Client, BufReader<UnixStream>) {
    let (a, b) = UnixStream::pair().unwrap();
    (Client::new(a), BufReader::new(b))
}

fn request(peer: &mut BufReader<UnixStream>, id: u64, method: &str, params: Value) {
    let mut line = String::new();
    peer.read_line(&mut line).unwrap();
    assert!(line.ends_with('\n'));
    assert_eq!(
        serde_json::from_str::<Value>(&line).unwrap(),
        json!({
            "jsonrpc":"2.0","id":id,"method":method,"params":params
        })
    );
}

fn review() -> Value {
    json!({
        "command":"pwd", "cwd":"/work", "mode":"ro", "sandbox":"test", "sandboxed":true,
        "approval_id":"test-review","confirmation":"yes",
        "verdict":{"risk_tier":"READ_ONLY","approval_policy":"auto_allow",
          "parsed_binaries":["pwd"],"detected_hazards":null,"reasons":null,
          "blocked_in_readonly_mode":false}
    })
}

fn result(peer: &mut BufReader<UnixStream>, id: u64, value: Value) {
    writeln!(
        peer.get_mut(),
        "{}",
        json!({"jsonrpc":"2.0","id":id,"result":value})
    )
    .unwrap();
}

#[test]
fn planner_selection_and_diagnosis_contracts() {
    let (mut client, mut peer) = pair();
    let plan = json!({
        "needs_clarification":false,"target_os":"linux","summary":"Preview","is_two_phase":true,
        "discovery_command":"pwd","command":"docker stop <targets>",
        "tokens":[{"token":"pwd","role":"binary","explanation":"Show directory"}],
        "model_risk_hint":"MUTATING"
    });
    result(&mut peer, 1, json!({"plan":plan,"review":review()}));
    let proposal = client.plan("list\nfiles").unwrap();
    request(
        &mut peer,
        1,
        "planner.plan",
        json!({"prompt":"list\nfiles"}),
    );
    assert!(proposal.plan.is_two_phase);
    assert!(proposal.review.unwrap().has_approval());

    result(&mut peer, 2, review());
    client
        .analyze_targets(&["abc".into(), "def".into()])
        .unwrap();
    request(
        &mut peer,
        2,
        "safety.analyze",
        json!({"targets":["abc","def"]}),
    );

    result(
        &mut peer,
        3,
        json!({"diagnosis":{
        "error_category":"other","root_cause":"cause","plain_explanation":"details",
        "is_auto_fixable":true,"suggested_fix_command":"pwd","fix_diff_notes":[],
        "manual_next_steps":null
    },"review":review()}),
    );
    let diagnosis = client.diagnose().unwrap();
    request(&mut peer, 3, "diagnose.error", json!({}));
    assert_eq!(diagnosis.review.unwrap().command, "pwd");

    result(
        &mut peer,
        4,
        json!({"plan":{
            "needs_clarification":true,"target_os":"linux","summary":"","is_two_phase":false,
            "clarification_question":"Which folder?","model_risk_hint":"READ_ONLY","tokens":null
        }}),
    );
    assert!(client.plan("where?").unwrap().review.is_none());
    request(&mut peer, 4, "planner.plan", json!({"prompt":"where?"}));
}

#[test]
fn stream_interleaves_and_preserves_session() {
    let (mut client, mut peer) = pair();
    let review: Review = serde_json::from_value(review()).unwrap();
    assert!(!format!("{review:?}").contains("test-review"));
    let mut events = client.run(review, "user supplied").unwrap();
    request(
        &mut peer,
        1,
        "exec.run",
        json!({"command":"pwd","approval_id":"test-review","confirmation":"user supplied"}),
    );
    for (method, data) in [("exec.stderr", "warning\n"), ("exec.stdout", "one\ntwo\n")] {
        writeln!(
            peer.get_mut(),
            "{}",
            json!({"jsonrpc":"2.0","method":method,"params":{"id":1,"data":data}})
        )
        .unwrap();
    }
    result(
        &mut peer,
        1,
        json!({"exit_code":1,"cwd":"/work","timed_out":false,"canceled":false,"can_diagnose":true,
        "targets":[{"id":"abc","row":"display","over":true}]}),
    );
    assert_eq!(
        events.next().unwrap().unwrap(),
        Event::Stderr("warning\n".into())
    );
    assert_eq!(
        events.next().unwrap().unwrap(),
        Event::Stdout("one\ntwo\n".into())
    );
    let Event::Finished(done) = events.next().unwrap().unwrap() else {
        panic!()
    };
    assert!(done.can_diagnose && done.targets[0].over);
    assert_eq!(done.exit_code, 1);
    assert!(events.next().is_none());
    drop(events);
    result(
        &mut peer,
        2,
        json!({"mode":"plan","cwd":"/work","sandbox":"test","sandbox_available":true}),
    );
    assert_eq!(client.set_mode(Mode::Plan).unwrap().mode, Mode::Plan);
    request(&mut peer, 2, "session.set_mode", json!({"mode":"plan"}));
}

#[test]
fn refusal_and_large_requests_do_not_send_or_replay() {
    let (mut client, mut peer) = pair();
    let mut blocked = review();
    blocked.as_object_mut().unwrap().remove("approval_id");
    let denied = serde_json::from_value(blocked).unwrap();
    assert!(matches!(client.run(denied, "yes"), Err(Error::NoApproval)));
    assert!(matches!(
        client.route(&"\n".repeat(REQUEST_LIMIT / 2)),
        Err(Error::RequestTooLarge)
    ));
    result(&mut peer, 2, review());
    client.analyze("pwd").unwrap();
    request(&mut peer, 2, "safety.analyze", json!({"command":"pwd"}));
}

#[test]
fn invalid_frames_disconnect() {
    for frame in [
        "not json\n",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32001,\"message\":\"denied\"}}",
        r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32001,"message":"stale"}}"#,
        r#"{"jsonrpc":"1.0","id":1,"error":{"code":-32001,"message":"invalid"}}"#,
        r#"{"jsonrpc":"2.0","id":1,"id":1,"error":{"code":-32001,"message":"duplicate"}}"#,
        r#"{"jsonrpc":"2.0","method":"exec.stdout","params":{"id":1,"data":"unexpected"}}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{"kind":"ai","mode":"rw","payload":"x","cwd":"/"},"error":{"code":1,"message":"both"}}"#,
    ] {
        let (mut client, mut peer) = pair();
        peer.get_mut().write_all(frame.as_bytes()).unwrap();
        if !frame.starts_with("{\"jsonrpc\":\"2.0\",\"id\":1,\"error") {
            peer.get_mut().write_all(b"\n").unwrap();
        }
        peer.get_mut().shutdown(Shutdown::Write).unwrap();
        assert!(
            matches!(client.route("ls"), Err(Error::Protocol(_))),
            "{frame}"
        );
        assert!(matches!(client.route("ls"), Err(Error::Disconnected)));
    }
}

#[test]
fn oversized_reply_does_not_buffer_forever() {
    let (mut client, mut peer) = pair();
    let writer = thread::spawn(move || {
        request(&mut peer, 1, "session.route", json!({"input":"pwd"}));
        peer.get_mut()
            .write_all(&vec![b' '; RESPONSE_LIMIT as usize])
            .unwrap();
    });
    assert!(matches!(client.route("pwd"), Err(Error::Protocol(_))));
    writer.join().unwrap();
}

#[test]
fn rejects_unrelated_streams() {
    let (mut client, mut peer) = pair();
    let mut events = client
        .run(serde_json::from_value(review()).unwrap(), "yes")
        .unwrap();
    writeln!(
        peer.get_mut(),
        "{}",
        json!({"jsonrpc":"2.0","method":"exec.stdout","params":{"id":42,"data":"wrong command"}})
    )
    .unwrap();
    assert!(matches!(events.next(), Some(Err(Error::Protocol(_)))));
    assert!(events.next().is_none());
}

#[test]
fn guard_interrupts_a_silent_call_without_waiting_for_output() {
    let (mut client, mut peer) = pair();
    let guard = client.cancel_on_drop().unwrap();
    let waiter = thread::spawn(move || client.plan("prompt"));
    request(&mut peer, 1, "planner.plan", json!({"prompt":"prompt"}));
    drop(guard);
    assert!(matches!(waiter.join().unwrap(), Err(Error::Disconnected)));
}

#[test]
fn private_socket_required() {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("daemon.sock");
    let _socket = UnixListener::bind(&path).unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(
        matches!(Client::connect_to(&path),Err(Error::Io(e)) if e.kind()==io::ErrorKind::PermissionDenied)
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(Client::connect_to(link).is_err());
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Client::connect_to(&path).is_err());
}
