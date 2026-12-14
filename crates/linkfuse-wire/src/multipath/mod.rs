//! Multipath (0.8): what both ends need to spread one session's packets over several paths.
//! No I/O and no clock: callers pass the time in.

mod reorder;

pub use reorder::ReorderBuffer;

use std::time::Duration;

/// The longest a bonded packet waits for a lower counter before it is released anyway.
pub const MAX_HOLD: Duration = Duration::from_millis(100);

/// The most bonded packets one session holds for reordering. Over it, the oldest are released.
pub const MAX_HELD: usize = 1024;
