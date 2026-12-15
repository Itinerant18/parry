//! Blocking, single-session client for parryd. Use on a worker thread.
//! One request owns the connection until its final response. Never reconnect
//! or replay implicitly, even if the connection fails before the first reply.

mod types;
pub use types::*;

use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    fmt, fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::Shutdown,
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
    },
    path::Path,
};

const REQUEST_LIMIT: usize = 64 * 1024;
// Output can expand when the daemon escapes control characters in JSON.
// Only one bounded response frame is held, regardless of total output.
const RESPONSE_LIMIT: u64 = 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Server(RpcError),
    Protocol(&'static str),
    RequestTooLarge,
    NoApproval,
    Disconnected,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => e.fmt(f),
            Self::Server(e) => write!(f, "parryd ({}): {}", e.code, e.message),
            Self::Protocol(msg) => write!(f, "Invalid parryd response: {msg}"),
            Self::RequestTooLarge => f.write_str("Request exceeds 64 KiB"),
            Self::NoApproval => f.write_str("Review has no approval ID"),
            Self::Disconnected => f.write_str("Session disconnected"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame<T> {
    jsonrpc: String,
    id: Option<u64>,
    result: Option<T>,
    error: Option<RpcError>,
    method: Option<String>,
    params: Option<Chunk>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Chunk {
    id: u64,
    data: String,
}

enum Reply<T> {
    Result(T),
    Stdout(String),
    Stderr(String),
}

pub struct Client {
    socket: BufReader<UnixStream>,
    id: u64,
    closed: bool,
}

impl Client {
    pub fn connect() -> Result<Self> {
        let home = std::env::home_dir().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "Cannot locate home directory")
        })?;
        Self::connect_to(home.join(".parry/parryd.sock"))
    }

    /// Require the private directory and socket modes used by parryd.
    pub fn connect_to(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let parent = fs::symlink_metadata(path.parent().unwrap_or(Path::new(".")))?;
        let socket = fs::symlink_metadata(path)?;
        let uid = rustix::process::geteuid().as_raw();
        if !parent.is_dir()
            || parent.uid() != uid
            || parent.mode() & 0o777 != 0o700
            || !socket.file_type().is_socket()
            || socket.uid() != uid
            || socket.mode() & 0o777 != 0o600
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Expected private, owned parryd socket and directory",
            )
            .into());
        }
        Ok(Self::new(UnixStream::connect(path)?))
    }

    fn new(socket: UnixStream) -> Self {
        Self {
            socket: BufReader::new(socket),
            id: 0,
            closed: false,
        }
    }

    fn close(&mut self) {
        self.closed = true;
        let _ = self.socket.get_ref().shutdown(Shutdown::Both);
    }

    /// Keep this guard on the UI thread when working on a blocking RPC.
    /// Dropping it interrupts even a silent call, invalidating the session.
    pub fn cancel_on_drop(&self) -> Result<CancelGuard> {
        if self.closed {
            return Err(Error::Disconnected);
        }
        Ok(CancelGuard(self.socket.get_ref().try_clone()?))
    }

    pub fn route(&mut self, input: &str) -> Result<Route> {
        self.call("session.route", json!({"input":input}))
    }

    pub fn set_mode(&mut self, mode: Mode) -> Result<Session> {
        self.call("session.set_mode", json!({"mode":mode}))
    }

    pub fn plan(&mut self, prompt: &str) -> Result<Plan> {
        self.call("planner.plan", json!({"prompt":prompt}))
    }

    pub fn analyze(&mut self, command: &str) -> Result<Review> {
        self.call("safety.analyze", json!({"command":command}))
    }

    pub fn analyze_targets(&mut self, targets: &[String]) -> Result<Review> {
        self.call("safety.analyze", json!({"targets":targets}))
    }

    pub fn diagnose(&mut self) -> Result<Diagnosis> {
        self.call("diagnose.error", json!({}))
    }

    /// Submit only after displaying the review and collecting fresh user
    /// consent. Never use the server's confirmation hint as user input.
    pub fn run(&mut self, review: Review, user_confirmation: &str) -> Result<Execution<'_>> {
        let id = review
            .approval_id
            .filter(|id| !id.0.is_empty())
            .ok_or(Error::NoApproval)?;
        self.send(
            "exec.run",
            json!({
                "command": review.command,
                "approval_id": id.0,
                "confirmation": user_confirmation,
            }),
        )?;
        Ok(Execution {
            client: self,
            finished: false,
        })
    }

    fn call<T: DeserializeOwned>(&mut self, method: &str, params: Value) -> Result<T> {
        self.send(method, params)?;
        match self.receive(false)? {
            Reply::Result(result) => Ok(result),
            _ => unreachable!("notifications require an execution"),
        }
    }

    fn send(&mut self, method: &str, params: Value) -> Result<()> {
        if self.closed {
            return Err(Error::Disconnected);
        }
        self.id = self.id.checked_add(1).ok_or(Error::Disconnected)?;
        let mut data = serde_json::to_vec(&json!({
            "jsonrpc":"2.0", "id":self.id, "method":method, "params":params
        }))
        .expect("JSON value is serializable");
        data.push(b'\n');
        if data.len() > REQUEST_LIMIT {
            return Err(Error::RequestTooLarge);
        }
        if let Err(e) = self.socket.get_mut().write_all(&data) {
            self.close();
            return Err(e.into());
        }
        Ok(())
    }

    fn receive<T: DeserializeOwned>(&mut self, streaming: bool) -> Result<Reply<T>> {
        let reply = self.read_frame(streaming);
        // Only a complete, correlated server error leaves framing intact.
        if !matches!(reply, Ok(_) | Err(Error::Server(_))) {
            self.close();
        }
        reply
    }

    fn read_frame<T: DeserializeOwned>(&mut self, streaming: bool) -> Result<Reply<T>> {
        let mut line = Vec::new();
        if self
            .socket
            .by_ref()
            .take(RESPONSE_LIMIT)
            .read_until(b'\n', &mut line)?
            == 0
        {
            return Err(Error::Disconnected);
        }
        if line.last() != Some(&b'\n') {
            return Err(Error::Protocol("oversized or unterminated frame"));
        }
        let frame: Frame<T> =
            serde_json::from_slice(&line).map_err(|_| Error::Protocol("malformed frame"))?;
        if frame.jsonrpc != "2.0" {
            return Err(Error::Protocol("wrong JSON-RPC version"));
        }
        match (
            frame.id,
            frame.result,
            frame.error,
            frame.method,
            frame.params,
        ) {
            (Some(id), Some(result), None, None, None) if id == self.id => {
                Ok(Reply::Result(result))
            }
            (Some(id), None, Some(error), None, None) if id == self.id => Err(Error::Server(error)),
            (None, None, None, Some(method), Some(chunk)) if streaming && chunk.id == self.id => {
                match method.as_str() {
                    "exec.stdout" => Ok(Reply::Stdout(chunk.data)),
                    "exec.stderr" => Ok(Reply::Stderr(chunk.data)),
                    _ => Err(Error::Protocol("unknown notification")),
                }
            }
            _ => Err(Error::Protocol("unexpected envelope or request ID")),
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.close();
    }
}

#[must_use = "dropping the guard disconnects the session"]
pub struct CancelGuard(UnixStream);

impl Drop for CancelGuard {
    fn drop(&mut self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
}

#[must_use = "dropping an unfinished execution cancels the session"]
pub struct Execution<'a> {
    client: &'a mut Client,
    finished: bool,
}

impl Iterator for Execution<'_> {
    type Item = Result<Event>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        Some(match self.client.receive(true) {
            Ok(Reply::Stdout(data)) => Ok(Event::Stdout(data)),
            Ok(Reply::Stderr(data)) => Ok(Event::Stderr(data)),
            Ok(Reply::Result(result)) => {
                self.finished = true;
                Ok(Event::Finished(result))
            }
            Err(e) => {
                self.finished = true;
                Err(e)
            }
        })
    }
}

impl Drop for Execution<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.client.close();
        }
    }
}

#[cfg(test)]
mod tests;
