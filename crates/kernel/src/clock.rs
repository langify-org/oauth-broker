use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};

/// Abstraction over wall-clock time for deterministic expiry and TTL logic.
pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

/// Production wall clock backed by `chrono::Utc::now()`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Adds a non-negative `std::time::Duration` to a UTC timestamp without
/// panicking on overflow (saturates to `DateTime::<Utc>::MAX_UTC`).
pub fn add_duration(ts: DateTime<Utc>, delta: Duration) -> DateTime<Utc> {
    let signed = TimeDelta::from_std(delta).unwrap_or(TimeDelta::MAX);
    ts.checked_add_signed(signed)
        .unwrap_or(DateTime::<Utc>::MAX_UTC)
}

/// Subtracts a non-negative `std::time::Duration` from a UTC timestamp without
/// panicking on underflow (saturates to `DateTime::<Utc>::MIN_UTC`).
pub fn sub_duration(ts: DateTime<Utc>, delta: Duration) -> DateTime<Utc> {
    let signed = TimeDelta::from_std(delta).unwrap_or(TimeDelta::MAX);
    ts.checked_sub_signed(signed)
        .unwrap_or(DateTime::<Utc>::MIN_UTC)
}

/// Thread-safe, clonable fake clock sharing an internal timestamp for tests.
#[derive(Clone, Debug)]
pub struct FakeClock {
    inner: Arc<Mutex<DateTime<Utc>>>,
}

impl FakeClock {
    pub fn new(initial: DateTime<Utc>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(initial)),
        }
    }

    pub fn from_timestamp_secs(secs: i64) -> Self {
        let dt = DateTime::from_timestamp(secs, 0).expect("valid unix timestamp");
        Self::new(dt)
    }

    pub fn set(&self, time: DateTime<Utc>) {
        let mut guard = self.inner.lock().expect("FakeClock mutex poisoned");
        *guard = time;
    }

    pub fn advance(&self, delta: Duration) {
        let mut guard = self.inner.lock().expect("FakeClock mutex poisoned");
        *guard = add_duration(*guard, delta);
    }

    pub fn rewind(&self, delta: Duration) {
        let mut guard = self.inner.lock().expect("FakeClock mutex poisoned");
        *guard = sub_duration(*guard, delta);
    }

    pub fn now(&self) -> DateTime<Utc> {
        *self.inner.lock().expect("FakeClock mutex poisoned")
    }
}

impl Clock for FakeClock {
    fn now(&self) -> DateTime<Utc> {
        FakeClock::now(self)
    }
}
