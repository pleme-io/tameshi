//! Wall-clock abstraction shared by every module that stamps time.
//!
//! [`crate::traits`] re-exports these under `full`; the `heartbeat` feature
//! links this module alone so a heartbeat chain can take an injected clock.

/// Abstraction over wall-clock time.
///
/// Used wherever `Utc::now()` is called to produce timestamps.
/// Injecting a [`FixedClock`] makes all tests fully deterministic.
pub trait Clock: Send + Sync {
    /// Return the current time.
    fn now(&self) -> chrono::DateTime<chrono::Utc>;
}

/// Real system clock.
#[derive(Clone, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        chrono::Utc::now()
    }
}

/// Fixed clock for deterministic testing.
///
/// Always returns the same timestamp.
#[derive(Clone, Debug)]
pub struct FixedClock(pub chrono::DateTime<chrono::Utc>);

impl FixedClock {
    /// Create a fixed clock at the given time.
    #[must_use]
    pub fn new(time: chrono::DateTime<chrono::Utc>) -> Self {
        Self(time)
    }

    /// Create a fixed clock at the current time (frozen).
    #[must_use]
    pub fn frozen_now() -> Self {
        Self(chrono::Utc::now())
    }
}

impl Clock for FixedClock {
    fn now(&self) -> chrono::DateTime<chrono::Utc> {
        self.0
    }
}
