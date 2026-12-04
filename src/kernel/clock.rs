use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};

/// Abstraction over wall-clock time for deterministic expiry and TTL logic.
pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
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
        *guard += delta;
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
