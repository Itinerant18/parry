//! Owns the blocking parry-rpc session on a background thread.
//! Cancel drops the connection's `CancelGuard`, which makes parryd tear down
//! the session and any child. A later request opens a new session (starting
//! in ro); nothing is replayed.

use crate::state::{Request, Update};
use parry_rpc::{CancelGuard, Client, Error, Event, Mode};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver, Sender},
};

pub type Connect = Box<dyn Fn() -> Result<Client, Error> + Send>;

pub struct Worker {
    tx: Sender<Request>,
    pub rx: Receiver<Update>,
    guard: Arc<Mutex<Option<CancelGuard>>>,
    canceled: Arc<AtomicBool>,
}

impl Worker {
    pub fn spawn(connect: Connect) -> Self {
        let (tx, jobs) = mpsc::channel();
        let (out, rx) = mpsc::channel();
        let guard = Arc::new(Mutex::new(None));
        let canceled = Arc::new(AtomicBool::new(false));
        let mut session = Session {
            connect,
            client: None,
            out,
            guard: guard.clone(),
            canceled: canceled.clone(),
        };
        std::thread::spawn(move || {
            session.ensure();
            while let Ok(job) = jobs.recv() {
                session.handle(job);
            }
        });
        Self {
            tx,
            rx,
            guard,
            canceled,
        }
    }

    pub fn send(&self, req: Request) {
        if let Request::Cancel = req {
            self.canceled.store(true, Ordering::SeqCst);
            drop(self.guard.lock().unwrap().take());
        } else {
            let _ = self.tx.send(req);
        }
    }
}

struct Session {
    connect: Connect,
    client: Option<Client>,
    out: Sender<Update>,
    guard: Arc<Mutex<Option<CancelGuard>>>,
    canceled: Arc<AtomicBool>,
}

impl Session {
    fn emit(&self, u: Update) {
        let _ = self.out.send(u);
    }

    /// Connect if needed. A fresh session reports its mode via set_mode(ro),
    /// which matches the daemon's default and grants nothing.
    fn ensure(&mut self) -> bool {
        if self.client.is_some() {
            return true;
        }
        self.canceled.store(false, Ordering::SeqCst);
        let session = (self.connect)().and_then(|mut c| {
            *self.guard.lock().unwrap() = Some(c.cancel_on_drop()?);
            let s = c.set_mode(Mode::Ro)?;
            self.client = Some(c);
            Ok(s)
        });
        match session {
            Ok(s) => self.emit(Update::Connected(s)),
            Err(e) => self.emit(Update::Disconnected(format!("parryd unavailable: {e}"))),
        }
        self.client.is_some()
    }

    fn handle(&mut self, job: Request) {
        if let Request::Run { .. } = job
            && self.client.is_none()
        {
            // The review belonged to a session that no longer exists.
            return self.emit(Update::Failed(
                "Session was reset. Review the command again.".into(),
            ));
        }
        if !self.ensure() {
            return;
        }
        let c = self.client.as_mut().expect("connected");
        let result = match job {
            Request::Route(input) => c.route(&input).map(Update::Routed),
            Request::SetMode(m) => c.set_mode(m).map(Update::Mode),
            Request::Analyze(cmd) => c.analyze(&cmd).map(Update::Reviewed),
            Request::Plan(prompt) => c.plan(&prompt).map(Update::Planned),
            Request::Run {
                review,
                confirmation,
            } => run(c, review, confirmation, &self.out),
            Request::Cancel => return,
        };
        match result {
            Ok(u) => self.emit(u),
            Err(Error::Server(e)) => self.emit(Update::Failed(format!(
                "parryd ({}): {}",
                e.code, e.message
            ))),
            Err(e) => {
                self.client = None;
                let why = if self.canceled.load(Ordering::SeqCst) {
                    "Canceled. The next command starts a new [RO] session.".to_string()
                } else {
                    format!("Disconnected: {e}")
                };
                self.emit(Update::Disconnected(why));
            }
        }
    }
}

fn run(
    c: &mut Client,
    review: parry_rpc::Review,
    confirmation: &str,
    out: &Sender<Update>,
) -> Result<Update, Error> {
    for event in c.run(review, confirmation)? {
        match event? {
            Event::Stdout(s) => drop(out.send(Update::Stdout(s))),
            Event::Stderr(s) => drop(out.send(Update::Stderr(s))),
            Event::Finished(r) => return Ok(Update::Finished(r)),
        }
    }
    Err(Error::Disconnected)
}
