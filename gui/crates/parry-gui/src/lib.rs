//! parry-gui: a thin GPUI frontend for parryd. Routing, policy, approvals,
//! execution and redaction stay in the daemon; this crate displays reviews
//! and forwards explicit user consent.

pub mod state;
pub mod vt;
pub mod worker;

use parry_rpc::Client;
use std::{
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

/// Build the connector. `spawn` starts `parryd` (sibling binary first, then
/// PATH) when the default socket is not answering. parryd only listens on
/// `~/.parry/parryd.sock`, so spawning is refused with a custom socket.
pub fn connector(socket: Option<PathBuf>, spawn: bool) -> worker::Connect {
    Box::new(move || {
        let connect = || match &socket {
            Some(p) => Client::connect_to(p),
            None => Client::connect(),
        };
        match connect() {
            Err(e) if spawn && socket.is_none() => {
                spawn_daemon()?;
                let deadline = Instant::now() + Duration::from_secs(3);
                loop {
                    thread::sleep(Duration::from_millis(50));
                    match connect() {
                        Ok(c) => return Ok(c),
                        Err(_) if Instant::now() < deadline => continue,
                        Err(_) => return Err(e),
                    }
                }
            }
            r => r,
        }
    })
}

fn spawn_daemon() -> std::io::Result<()> {
    let sibling = std::env::current_exe()?.with_file_name("parryd");
    let bin = if sibling.is_file() {
        sibling
    } else {
        PathBuf::from("parryd")
    };
    let mut child = Command::new(bin)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    // Reap it if it exits while the GUI is open; it outlives the GUI otherwise.
    thread::spawn(move || child.wait());
    Ok(())
}
