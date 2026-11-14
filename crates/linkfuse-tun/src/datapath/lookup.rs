//! Finding the program behind a flow, on one thread of its own.
//!
//! `procinfo::owner_exe` makes blocking system calls, so it never runs on the packet path. The
//! adapter reader and the DNS front queue their questions here ([`LookupQueue`], bounded); one
//! std thread takes them in batches, asks each socket once per batch, and sends the answers
//! back. A full queue never waits: the caller goes on without the program.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddrV4;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::time::Duration;

use linkfuse_core::procinfo::Proto;
use tokio::sync::{mpsc, oneshot};

use crate::splitter::FlowKey;

/// Questions waiting for the lookup thread. More are refused.
pub(crate) const LOOKUP_QUEUE: usize = 256;
/// Most questions the thread takes in one batch.
const LOOKUP_BATCH: usize = 64;
/// Answers for the splitter waiting to be applied.
pub(crate) const ANSWERS_QUEUE: usize = 256;

/// Finds the program that owns a local socket (`procinfo::owner_exe`; tests use a fake).
pub(crate) type OwnerFn = Arc<dyn Fn(Proto, SocketAddrV4) -> Option<String> + Send + Sync>;

/// One question for the lookup thread.
pub(crate) enum Ask {
    /// The program of a flow the splitter holds; answered over the answers channel.
    Flow(FlowKey),
    /// The program of one socket (a DNS question's source), answered here.
    Socket(Proto, SocketAddrV4, oneshot::Sender<Option<String>>),
}

/// The queue into the lookup thread. The thread ends once every copy is dropped.
#[derive(Clone)]
pub(crate) struct LookupQueue {
    tx: SyncSender<Ask>,
}

impl std::fmt::Debug for LookupQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LookupQueue").finish_non_exhaustive()
    }
}

impl LookupQueue {
    /// Starts the lookup thread. Flow answers go to `answers`.
    pub(crate) fn start(owner: OwnerFn, answers: mpsc::Sender<(FlowKey, Option<String>)>) -> io::Result<LookupQueue> {
        Self::start_with(owner, answers, LOOKUP_QUEUE)
    }

    pub(crate) fn start_with(
        owner: OwnerFn,
        answers: mpsc::Sender<(FlowKey, Option<String>)>,
        queue: usize,
    ) -> io::Result<LookupQueue> {
        let (tx, rx) = sync_channel(queue);
        std::thread::Builder::new().name("linkfuse-app-lookup".into()).spawn(move || run(&rx, &*owner, &answers))?;
        Ok(LookupQueue { tx })
    }

    /// A queue that is always full (nobody takes from it), and its other end.
    #[cfg(test)]
    pub(crate) fn unanswered() -> (LookupQueue, Receiver<Ask>) {
        let (tx, rx) = sync_channel(0);
        (LookupQueue { tx }, rx)
    }

    /// Asks for the program of a flow the splitter holds. `false`: the queue is full (or the
    /// thread is gone), so the caller must decide the flow without its program now.
    pub(crate) fn ask_flow(&self, key: FlowKey) -> bool {
        self.tx.try_send(Ask::Flow(key)).is_ok()
    }

    /// The program that owns `local`, if the thread answers within `wait`; else `None`.
    pub(crate) async fn app_of(&self, proto: Proto, local: SocketAddrV4, wait: Duration) -> Option<String> {
        let (tx, rx) = oneshot::channel();
        match self.tx.try_send(Ask::Socket(proto, local, tx)) {
            Ok(()) => {}
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => return None,
        }
        tokio::time::timeout(wait, rx).await.ok()?.ok()?
    }
}

/// The lookup thread: takes questions in batches until every queue copy is gone.
fn run(rx: &Receiver<Ask>, owner: &(dyn Fn(Proto, SocketAddrV4) -> Option<String> + Send + Sync), answers: &mpsc::Sender<(FlowKey, Option<String>)>) {
    while let Ok(first) = rx.recv() {
        let mut batch = vec![first];
        while batch.len() < LOOKUP_BATCH {
            match rx.try_recv() {
                Ok(ask) => batch.push(ask),
                Err(_) => break,
            }
        }
        // One table read per socket in a batch.
        let mut known: HashMap<(Proto, SocketAddrV4), Option<String>> = HashMap::new();
        let mut lookup = |proto: Proto, local: SocketAddrV4| known.entry((proto, local)).or_insert_with(|| owner(proto, local)).clone();
        let mut answered: HashSet<FlowKey> = HashSet::new();
        for ask in batch {
            match ask {
                Ask::Flow(key) => {
                    if !answered.insert(key) {
                        continue;
                    }
                    let app = key.owner_proto().and_then(|proto| lookup(proto, key.src));
                    // Not in a runtime: this thread may wait for room. Gone: we stop too.
                    if answers.blocking_send((key, app)).is_err() {
                        return;
                    }
                }
                Ask::Socket(proto, local, reply) => {
                    if reply.is_closed() {
                        continue; // the asker stopped waiting
                    }
                    let _ = reply.send(lookup(proto, local));
                }
            }
        }
    }
}
