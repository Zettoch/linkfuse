//! Multipath (0.8): what both ends need to spread one session's packets over several paths.
//! No I/O and no clock: callers pass the time in.

mod delivery;
pub mod limit;
#[cfg(test)]
mod model_tests;
pub mod rate;
mod reorder;
pub mod scheduler;
mod sent;
mod trial;

pub use delivery::DeliveryRate;
pub use limit::{DelayLimit, HeldQueue};
pub use rate::{PathRate, ReportInterval};
pub use reorder::{NOTE_AHEAD, ReorderBuffer};
pub use scheduler::Scheduler;
pub use sent::{SENT_LOG, SentLog};

use std::time::Duration;

/// The longest a bonded packet waits for a lower counter before it is released anyway.
pub const MAX_HOLD: Duration = Duration::from_millis(100);

/// The most bonded packets one session holds for reordering. Over it, the oldest are released.
pub const MAX_HELD: usize = 8_192;
