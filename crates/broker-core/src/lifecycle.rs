use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::chain::{Chain, Displaced, Grant, Issuer, StoredRecord};
use crate::pipeline::Post;
use crate::refined::{clamp_expiry_secs, safe_mono_add};
use crate::secret::{ct_eq_bytes, Access, Pkce, Refresh, Secret};

pub(crate) const FORCED_REFRESH_COOLDOWN: Duration = Duration::from_secs(60);
pub(crate) const DEFAULT_WATCHDOG_TIMEOUT: Duration = Duration::from_secs(45);
pub(crate) const MAX_PENDING_PER_CRED: usize = 8;
pub(crate) const MAX_PENDING_GLOBAL: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialStateKind {
    Static,
    Active,
    Refreshing,
    NeedsLogin,
    Backoff,
}

// =============================================================================
// Definition #1 — Total 16-Cell `lease`, 32-Cell `on_401`, 16-Cell `view_state`
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Freshness {
    Missing,
    Fresh,
    Stale,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Repair {
    Spawn,
    Join,
    Cooling,
    Impossible,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeaseDecision {
    Serve,
    ServeAndSpawn,
    SpawnAndWait,
    Join,
    Backoff,
    NeedsLogin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplayDecision {
    RetryNow,
    Then(LeaseDecision),
}

pub(crate) const fn lease(f: Freshness, r: Repair) -> LeaseDecision {
    match (f, r) {
        (Freshness::Missing, _) => LeaseDecision::NeedsLogin,
        (Freshness::Fresh, _) => LeaseDecision::Serve,
        (Freshness::Stale, Repair::Spawn) => LeaseDecision::ServeAndSpawn,
        (Freshness::Stale, _) => LeaseDecision::Serve,
        (Freshness::Expired, Repair::Spawn) => LeaseDecision::SpawnAndWait,
        (Freshness::Expired, Repair::Join) => LeaseDecision::Join,
        (Freshness::Expired, Repair::Cooling) => LeaseDecision::Backoff,
        (Freshness::Expired, Repair::Impossible) => LeaseDecision::NeedsLogin,
    }
}

pub(crate) const fn observe_401(f: Freshness, held_cur: bool) -> Freshness {
    match (f, held_cur) {
        (Freshness::Missing, _) => Freshness::Missing,
        (_, true) => Freshness::Expired,
        (other, false) => other,
    }
}

pub(crate) const fn on_401(f: Freshness, r: Repair, held_cur: bool) -> ReplayDecision {
    if !held_cur && matches!(f, Freshness::Fresh | Freshness::Stale) {
        return ReplayDecision::RetryNow;
    }
    ReplayDecision::Then(lease(observe_401(f, held_cur), r))
}

pub(crate) const fn view_state(f: Freshness, r: Repair) -> CredentialStateKind {
    match (f, r) {
        (Freshness::Missing, _) | (Freshness::Expired, Repair::Impossible) => {
            CredentialStateKind::NeedsLogin
        }
        (Freshness::Expired, Repair::Cooling) => CredentialStateKind::Backoff,
        (_, Repair::Join) => CredentialStateKind::Refreshing,
        _ => CredentialStateKind::Active,
    }
}

// Compile-time exhaustive proof over all 16 `lease` + 32 `on_401` + 16 `view_state` cells (P1–P6).
const _: () = {
    use {CredentialStateKind as CS, Freshness as F, LeaseDecision as LD, Repair as R};
    const FS: [F; 4] = [F::Missing, F::Fresh, F::Stale, F::Expired];
    const RS: [R; 4] = [R::Spawn, R::Join, R::Cooling, R::Impossible];
    let mut fi = 0;
    while fi < 4 {
        let mut ri = 0;
        while ri < 4 {
            let (f, r) = (FS[fi], RS[ri]);
            let (d, vs) = (lease(f, r), view_state(f, r));
            if matches!(f, F::Missing | F::Expired) {
                assert!(!matches!(d, LD::Serve | LD::ServeAndSpawn));
            }
            if matches!(r, R::Join | R::Impossible | R::Cooling) {
                assert!(!matches!(d, LD::ServeAndSpawn | LD::SpawnAndWait));
            }
            assert!(matches!(vs, CS::NeedsLogin) == matches!(d, LD::NeedsLogin));
            assert!(matches!(vs, CS::Backoff) == matches!(d, LD::Backoff));
            let mut bi = 0;
            while bi < 2 {
                let cur = bi == 1;
                let rd = on_401(f, r, cur);
                if !cur && matches!(f, F::Fresh | F::Stale) {
                    assert!(matches!(rd, ReplayDecision::RetryNow));
                }
                if let ReplayDecision::Then(ld) = rd {
                    assert!(!matches!(ld, LD::Serve | LD::ServeAndSpawn));
                    if matches!(r, R::Join | R::Impossible | R::Cooling) {
                        assert!(!matches!(ld, LD::SpawnAndWait));
                    }
                }
                bi += 1;
            }
            ri += 1;
        }
        fi += 1;
    }
};

// =============================================================================
// Definition #3 — Pure Synchronous Mealy Machine `Slot::step`
// =============================================================================

#[derive(Debug)]
pub(crate) struct OAuthTokens {
    pub(crate) access: Secret<Access>,
    pub(crate) refresh: Option<Secret<Refresh>>,
    pub(crate) expires_in: Option<u64>,
}

#[derive(Debug)]
pub(crate) enum RefreshHttpOutcome {
    Ok(OAuthTokens),
    InvalidGrant(String, Secret<Refresh>),
    Transient(String, Secret<Refresh>),
}

#[derive(Debug)]
pub(crate) enum Event {
    Lease(u64),
    Upstream401 {
        held_gen: u64,
        margin: u64,
    },
    RefreshHttpDone {
        flight_epoch: u64,
        issuer: Arc<Issuer>,
        outcome: RefreshHttpOutcome,
    },
    HandshakeCommit {
        start_epoch: u64,
        issuer: Arc<Issuer>,
        tokens: OAuthTokens,
    },
    InstallInitialStage12(Arc<Issuer>),
    Persisted {
        txn: u64,
        ok: bool,
    },
    Revoke,
    Watchdog(u64),
}

#[derive(Debug)]
pub(crate) enum LeaseEffect {
    Serve(Arc<Secret<Access>>, u64),
    WaitFlight,
    Fail(Post),
}

#[derive(Debug)]
pub(crate) enum ReplayEffect {
    RetryNow(Arc<Secret<Access>>),
    WaitFlight,
    Fail(Post),
}

#[derive(Debug)]
pub(crate) struct RefreshJob {
    pub(crate) flight_epoch: u64,
    pub(crate) issuer: Arc<Issuer>,
    pub(crate) refresh: Secret<Refresh>,
    pub(crate) deadline: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HandshakeResult {
    Committed,
    StaleFlow,
    PersistFailed,
}

#[derive(Debug)]
pub(crate) enum Effect {
    LeaseReply(LeaseEffect),
    ReplayReply(ReplayEffect),
    SpawnRefresh(RefreshJob),
    Persist(u64, Box<StoredRecord>),
    RevokeRemote(Displaced),
    HandshakeReply(Option<u64>, HandshakeResult),
    WakeWaiters,
}

#[derive(Debug)]
struct ActiveFlight {
    epoch: u64,
    deadline: Instant,
}

#[derive(Debug)]
struct PendingCommit {
    txn: u64,
    epoch: u64,
    issuer: Arc<Issuer>,
    grant: Grant,
    is_handshake: bool,
}

#[derive(Debug)]
pub(crate) struct Slot {
    binding: [u8; 32],
    chain: Chain,
    flight: Option<ActiveFlight>,
    pending_commits: Vec<PendingCommit>,
    epoch: u64,
    next_gen: u64,
    next_txn: u64,
    backoff_until: Option<Instant>,
    backoff_failures: u32,
    last_forced_refresh: Option<Instant>,
    last_error: Option<String>,
    watchdog_timeout: Duration,
}

fn push_revoke(effects: &mut Vec<Effect>, d: Displaced) {
    if !d.0.is_empty() {
        effects.push(Effect::RevokeRemote(d));
    }
}

impl Slot {
    pub(crate) fn new(binding: [u8; 32], chain: Chain) -> Self {
        let next_gen = chain.grant().map_or(1, |g| g.token_gen + 1);
        Self {
            binding,
            chain,
            flight: None,
            pending_commits: Vec::new(),
            epoch: 0,
            next_gen,
            next_txn: 1,
            backoff_until: None,
            backoff_failures: 0,
            last_forced_refresh: None,
            last_error: None,
            watchdog_timeout: DEFAULT_WATCHDOG_TIMEOUT,
        }
    }
    pub(crate) fn set_watchdog_timeout(&mut self, d: Duration) {
        self.watchdog_timeout = d;
    }
    pub(crate) fn chain(&self) -> &Chain {
        &self.chain
    }
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }
    pub(crate) fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }
    pub(crate) fn backoff_active(&self, now: Instant) -> bool {
        self.backoff_until.is_some_and(|u| now < u)
    }
    pub(crate) fn is_refresh_in_flight(&self) -> bool {
        self.flight.is_some() || self.pending_commits.iter().any(|c| !c.is_handshake)
    }
    pub(crate) fn freshness(&self, now: Instant, margin: u64) -> Freshness {
        self.chain
            .grant()
            .map_or(Freshness::Missing, |g| grant_freshness(g, now, margin))
    }
    pub(crate) fn repair(&self, now: Instant, check_forced: bool) -> Repair {
        if self.is_refresh_in_flight() {
            return Repair::Join;
        }
        if self.chain.grant().is_none_or(|g| g.refresh.is_none()) {
            return Repair::Impossible;
        }
        let forced = check_forced
            && self
                .last_forced_refresh
                .is_some_and(|t| now.saturating_duration_since(t) < FORCED_REFRESH_COOLDOWN);
        if self.backoff_active(now) || forced {
            Repair::Cooling
        } else {
            Repair::Spawn
        }
    }
    pub(crate) fn state_kind(&self, now: Instant, margin: u64) -> CredentialStateKind {
        view_state(self.freshness(now, margin), self.repair(now, false))
    }
    pub(crate) fn has_refresh_capability(&self) -> bool {
        self.is_refresh_in_flight() || self.chain.grant().is_some_and(|g| g.refresh.is_some())
    }
    pub(crate) fn check_watchdog(&mut self, now: Instant) -> bool {
        if self.flight.as_ref().is_some_and(|f| now >= f.deadline) {
            self.flight = None;
            self.record_backoff(now, "token refresh timed out".into());
            return true;
        }
        false
    }

    fn alloc_txn(&mut self) -> u64 {
        let t = self.next_txn;
        self.next_txn += 1;
        t
    }
    fn take_chain(&mut self) -> Chain {
        std::mem::replace(&mut self.chain, Chain::Unpinned)
    }
    fn record_backoff(&mut self, now: Instant, msg: String) {
        self.backoff_failures = self.backoff_failures.saturating_add(1);
        let secs = 5u64
            .saturating_mul(1u64 << (self.backoff_failures - 1).min(6))
            .min(300);
        self.backoff_until = Some(safe_mono_add(now, secs));
        self.last_error = Some(msg);
    }
    fn clear_errors(&mut self) {
        self.backoff_until = None;
        self.backoff_failures = 0;
        self.last_error = None;
    }
    fn spawn_refresh(&mut self, now: Instant, forced: bool) -> Option<RefreshJob> {
        let Chain::Granted(issuer, g) = &mut self.chain else {
            return None;
        };
        let refresh = g.refresh.take()?;
        let deadline = now + self.watchdog_timeout;
        self.flight = Some(ActiveFlight {
            epoch: self.epoch,
            deadline,
        });
        if forced {
            self.last_forced_refresh = Some(now);
        }
        Some(RefreshJob {
            flight_epoch: self.epoch,
            issuer: Arc::clone(issuer),
            refresh,
            deadline,
        })
    }
    fn drain_stale_commits(&mut self, d: &mut Displaced, eff: &mut Vec<Effect>) {
        let cur = self.epoch;
        let mut kept = Vec::new();
        for c in self.pending_commits.drain(..) {
            if c.epoch != cur {
                d.0.extend(Displaced::from_grant(c.issuer, c.grant).0);
                if c.is_handshake {
                    eff.push(Effect::HandshakeReply(
                        Some(c.txn),
                        HandshakeResult::StaleFlow,
                    ));
                }
            } else {
                kept.push(c);
            }
        }
        self.pending_commits = kept;
    }
    fn stage_commit(
        &mut self,
        issuer: Arc<Issuer>,
        t: OAuthTokens,
        is_hs: bool,
        now_m: Instant,
        now_u: u64,
    ) -> Effect {
        let gen = self.next_gen;
        self.next_gen += 1;
        let life = t.expires_in.map(clamp_expiry_secs);
        let grant = Grant {
            access: Arc::new(t.access),
            expires_at: life.map(|s| now_u.saturating_add(s)),
            expires_mono: life.map(|s| safe_mono_add(now_m, s)),
            lifetime_secs: life,
            token_gen: gen,
            refresh: t.refresh,
        };
        let rec = StoredRecord::from_grant(self.binding, &issuer, &grant);
        let txn = self.alloc_txn();
        self.pending_commits.push(PendingCommit {
            txn,
            epoch: self.epoch,
            issuer,
            grant,
            is_handshake: is_hs,
        });
        Effect::Persist(txn, Box::new(rec))
    }
    /// Shared Stage-3 wipe preserving Stage 1 & 2 identically for `Revoke` and `InvalidGrant`.
    fn clear_and_persist(
        &mut self,
        err: Option<String>,
        extra: Option<(Arc<Issuer>, Secret<Refresh>)>,
        eff: &mut Vec<Effect>,
    ) {
        self.epoch += 1;
        self.flight = None;
        self.clear_errors();
        self.last_error = err;
        self.last_forced_refresh = None;
        let (next, mut d) = self.take_chain().clear_grant();
        self.chain = next;
        if let Some((iss, r)) = extra {
            d.0.extend(Displaced::from_parts(iss, None, Some(r)).0);
        }
        self.drain_stale_commits(&mut d, eff);
        let txn = self.alloc_txn();
        eff.push(Effect::Persist(
            txn,
            Box::new(self.chain.to_stored(self.binding)),
        ));
        push_revoke(eff, d);
        eff.push(Effect::WakeWaiters);
    }

    /// Pure deterministic transition function shared identically by `runtime.rs` and BFS.
    pub(crate) fn step(&mut self, now_m: Instant, now_u: u64, ev: Event) -> Vec<Effect> {
        let mut eff = Vec::new();
        match ev {
            Event::Lease(margin) => {
                if self.check_watchdog(now_m) {
                    eff.push(Effect::WakeWaiters);
                }
                let d = lease(self.freshness(now_m, margin), self.repair(now_m, false));
                let cur = self
                    .chain
                    .grant()
                    .map(|g| (Arc::clone(&g.access), g.token_gen));
                let r = match d {
                    LeaseDecision::Serve => cur
                        .map_or(LeaseEffect::Fail(Post::NeedsLogin), |(a, g)| {
                            LeaseEffect::Serve(a, g)
                        }),
                    LeaseDecision::ServeAndSpawn => {
                        if let Some(job) = self.spawn_refresh(now_m, false) {
                            eff.push(Effect::SpawnRefresh(job));
                        }
                        cur.map_or(LeaseEffect::Fail(Post::NeedsLogin), |(a, g)| {
                            LeaseEffect::Serve(a, g)
                        })
                    }
                    LeaseDecision::SpawnAndWait => match self.spawn_refresh(now_m, false) {
                        Some(job) => {
                            eff.push(Effect::SpawnRefresh(job));
                            LeaseEffect::WaitFlight
                        }
                        None => LeaseEffect::Fail(Post::NeedsLogin),
                    },
                    LeaseDecision::Join => LeaseEffect::WaitFlight,
                    LeaseDecision::Backoff => LeaseEffect::Fail(Post::Backoff),
                    LeaseDecision::NeedsLogin => LeaseEffect::Fail(Post::NeedsLogin),
                };
                eff.push(Effect::LeaseReply(r));
            }
            Event::Upstream401 { held_gen, margin } => {
                if self.check_watchdog(now_m) {
                    eff.push(Effect::WakeWaiters);
                }
                let held_cur = self.chain.grant().is_some_and(|g| g.token_gen == held_gen);
                let rd = on_401(
                    self.freshness(now_m, margin),
                    self.repair(now_m, true),
                    held_cur,
                );
                let r = match rd {
                    ReplayDecision::RetryNow => self
                        .chain
                        .grant()
                        .map_or(ReplayEffect::Fail(Post::NeedsLogin), |g| {
                            ReplayEffect::RetryNow(Arc::clone(&g.access))
                        }),
                    ReplayDecision::Then(LeaseDecision::SpawnAndWait) => {
                        match self.spawn_refresh(now_m, true) {
                            Some(job) => {
                                eff.push(Effect::SpawnRefresh(job));
                                ReplayEffect::WaitFlight
                            }
                            None => ReplayEffect::Fail(Post::NeedsLogin),
                        }
                    }
                    ReplayDecision::Then(LeaseDecision::Join) => ReplayEffect::WaitFlight,
                    ReplayDecision::Then(LeaseDecision::Backoff) => {
                        ReplayEffect::Fail(Post::Backoff)
                    }
                    ReplayDecision::Then(LeaseDecision::NeedsLogin) => {
                        ReplayEffect::Fail(Post::NeedsLogin)
                    }
                    ReplayDecision::Then(_) => ReplayEffect::Fail(Post::UpstreamUnauthorized),
                };
                eff.push(Effect::ReplayReply(r));
            }
            Event::RefreshHttpDone {
                flight_epoch,
                issuer,
                outcome,
            } => {
                let matched = self
                    .flight
                    .as_ref()
                    .is_some_and(|f| f.epoch == flight_epoch && self.epoch == flight_epoch);
                match outcome {
                    RefreshHttpOutcome::Ok(t) if !matched => {
                        push_revoke(
                            &mut eff,
                            Displaced::from_parts(issuer, Some(Arc::new(t.access)), t.refresh),
                        );
                    }
                    RefreshHttpOutcome::Ok(t) => {
                        self.flight = None;
                        let p = self.stage_commit(issuer, t, false, now_m, now_u);
                        eff.push(p);
                    }
                    RefreshHttpOutcome::InvalidGrant(_, r) if !matched => {
                        push_revoke(&mut eff, Displaced::from_parts(issuer, None, Some(r)));
                    }
                    RefreshHttpOutcome::InvalidGrant(msg, r) => {
                        self.clear_and_persist(Some(msg), Some((issuer, r)), &mut eff);
                    }
                    RefreshHttpOutcome::Transient(_, r) if self.epoch != flight_epoch => {
                        push_revoke(&mut eff, Displaced::from_parts(issuer, None, Some(r)));
                    }
                    RefreshHttpOutcome::Transient(msg, r) => {
                        if matched {
                            self.flight = None;
                        }
                        let ok = !self.pending_commits.iter().any(|c| !c.is_handshake)
                            && self.chain.grant().is_some_and(|g| g.refresh.is_none());
                        if ok {
                            if let Some(g) = self.chain.grant_mut() {
                                g.refresh = Some(r);
                            }
                        } else {
                            push_revoke(&mut eff, Displaced::from_parts(issuer, None, Some(r)));
                        }
                        self.record_backoff(now_m, msg);
                        eff.push(Effect::WakeWaiters);
                    }
                }
            }
            Event::HandshakeCommit {
                start_epoch,
                issuer,
                tokens,
            } => {
                if start_epoch != self.epoch {
                    push_revoke(
                        &mut eff,
                        Displaced::from_parts(
                            issuer,
                            Some(Arc::new(tokens.access)),
                            tokens.refresh,
                        ),
                    );
                    eff.push(Effect::HandshakeReply(None, HandshakeResult::StaleFlow));
                } else {
                    let p = self.stage_commit(issuer, tokens, true, now_m, now_u);
                    eff.push(p);
                }
            }
            Event::InstallInitialStage12(issuer) => {
                if self.pending_commits.is_empty() {
                    match self.take_chain().install_initial_stage12(issuer) {
                        Ok(next) => {
                            self.chain = next;
                            let txn = self.alloc_txn();
                            eff.push(Effect::Persist(
                                txn,
                                Box::new(self.chain.to_stored(self.binding)),
                            ));
                        }
                        Err(kept) => self.chain = kept,
                    }
                }
            }
            Event::Persisted { txn, ok } => {
                let Some(pos) = self.pending_commits.iter().position(|c| c.txn == txn) else {
                    return eff;
                };
                let mut c = self.pending_commits.remove(pos);
                if c.epoch != self.epoch {
                    push_revoke(&mut eff, Displaced::from_grant(c.issuer, c.grant));
                    if c.is_handshake {
                        eff.push(Effect::HandshakeReply(
                            Some(txn),
                            HandshakeResult::StaleFlow,
                        ));
                    }
                    eff.push(Effect::WakeWaiters);
                } else if !c.is_handshake {
                    if ok {
                        self.chain = Chain::Granted(c.issuer, c.grant);
                        self.clear_errors();
                    } else {
                        // Never serve unpersisted access token; retain surviving refresh token for retry.
                        (
                            c.grant.expires_mono,
                            c.grant.expires_at,
                            c.grant.lifetime_secs,
                        ) = (Some(now_m), Some(now_u), Some(0));
                        self.chain = Chain::Granted(c.issuer, c.grant);
                        self.record_backoff(now_m, "vault persist failed".into());
                    }
                    eff.push(Effect::WakeWaiters);
                } else if !ok {
                    push_revoke(&mut eff, Displaced::from_grant(c.issuer, c.grant));
                    eff.push(Effect::HandshakeReply(
                        Some(txn),
                        HandshakeResult::PersistFailed,
                    ));
                } else {
                    self.epoch += 1;
                    self.flight = None;
                    self.clear_errors();
                    self.last_forced_refresh = None;
                    let (next, mut d) = self.take_chain().rebase_grant(c.issuer, c.grant);
                    self.chain = next;
                    self.drain_stale_commits(&mut d, &mut eff);
                    push_revoke(&mut eff, d);
                    eff.push(Effect::WakeWaiters);
                    eff.push(Effect::HandshakeReply(
                        Some(txn),
                        HandshakeResult::Committed,
                    ));
                }
            }
            Event::Revoke => self.clear_and_persist(None, None, &mut eff),
            Event::Watchdog(ep) => {
                if self.flight.as_ref().is_some_and(|f| f.epoch == ep) {
                    self.flight = None;
                    self.record_backoff(now_m, "token refresh timed out".into());
                    eff.push(Effect::WakeWaiters);
                }
            }
        }
        eff
    }
}

pub(crate) fn grant_freshness(g: &Grant, now: Instant, margin: u64) -> Freshness {
    let Some(exp) = g.expires_mono else {
        return Freshness::Fresh;
    };
    if now >= exp {
        return Freshness::Expired;
    }
    let eff = g.lifetime_secs.map_or(margin, |l| margin.min(l / 2));
    if exp.saturating_duration_since(now) <= Duration::from_secs(eff) {
        Freshness::Stale
    } else {
        Freshness::Fresh
    }
}

// =============================================================================
// Non-Destructive Flow-Bound PendingTable (Owned Exclusively by Operator)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingError {
    UnknownState,
    FlowCookieMismatch,
    Expired,
    StaleEpoch,
    TooManyPending,
}

#[derive(Debug)]
pub(crate) struct PendingEntry {
    pub(crate) state: String,
    pub(crate) pkce_verifier: Secret<Pkce>,
    pub(crate) flow_hash: [u8; 32],
    pub(crate) issuer: Arc<Issuer>,
    pub(crate) redirect_uri: String,
    pub(crate) birth_epoch: u64,
    pub(crate) expires_mono: Instant,
}

#[derive(Debug, Default)]
pub(crate) struct PendingTable(VecDeque<PendingEntry>);

impl PendingTable {
    pub(crate) fn prune(&mut self, now: Instant) {
        self.0.retain(|e| now < e.expires_mono);
    }
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }
    pub(crate) fn insert(&mut self, entry: PendingEntry, now: Instant) {
        self.prune(now);
        while self.0.len() >= MAX_PENDING_PER_CRED {
            self.0.pop_front();
        }
        self.0.push_back(entry);
    }
    pub(crate) fn take_matching(
        &mut self,
        state: &str,
        flow: &[u8; 32],
        epoch: u64,
        now: Instant,
    ) -> Result<PendingEntry, PendingError> {
        let mut idx = None;
        for (i, e) in self.0.iter().enumerate() {
            if ct_eq_bytes(e.state.as_bytes(), state.as_bytes()) {
                idx = Some(i);
            }
        }
        let Some(i) = idx else {
            self.prune(now);
            return Err(PendingError::UnknownState);
        };
        if now >= self.0[i].expires_mono {
            self.0.remove(i);
            self.prune(now);
            return Err(PendingError::Expired);
        }
        if !ct_eq_bytes(&self.0[i].flow_hash, flow) {
            return Err(PendingError::FlowCookieMismatch);
        }
        if self.0[i].birth_epoch != epoch {
            self.0.remove(i);
            return Err(PendingError::StaleEpoch);
        }
        let entry = self.0.remove(i).ok_or(PendingError::UnknownState)?;
        self.prune(now);
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
    use std::str::FromStr;

    use zeroize::Zeroizing;

    use super::*;
    use crate::chain::{PinnedEndpoints, RegisteredClient, RevokeSecret};
    use crate::refined::OutboundUrl;
    use crate::secret::ExposeWitness;

    const TEST_MARGIN: u64 = 300;
    const TEST_LIFETIME: u64 = 1000;

    fn test_issuer(id: u8) -> Arc<Issuer> {
        Arc::new(Issuer {
            endpoints: PinnedEndpoints {
                issuer: Some(format!("https://idp{id}.example.com")),
                authorization_endpoint: OutboundUrl::from_str(&format!(
                    "https://idp{id}.example.com/auth"
                ))
                .unwrap(),
                token_endpoint: OutboundUrl::from_str(&format!(
                    "https://idp{id}.example.com/token"
                ))
                .unwrap(),
                revocation_endpoint: Some(
                    OutboundUrl::from_str(&format!("https://idp{id}.example.com/revoke")).unwrap(),
                ),
                registration_endpoint: None,
                iss_param_supported: true,
            },
            registration: Some(RegisteredClient {
                client_id: format!("cid-{id}"),
                redirect_uri: "https://broker.example.com/cb".into(),
            }),
        })
    }

    fn issuer_id(iss: &Issuer) -> u8 {
        iss.registration
            .as_ref()
            .and_then(|r| r.client_id.strip_prefix("cid-"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum TokenState {
        Live,
        Revoked,
        Invalidated,
    }

    #[derive(Clone, Debug)]
    struct GhostDisk {
        last_txn: u64,
        has_grant: bool,
        has_endpoints: bool,
        issuer_id: Option<u8>,
    }
    #[derive(Clone, Debug)]
    struct GhostPersistJob {
        txn: u64,
        has_grant: bool,
        grant_access: Option<String>,
        has_endpoints: bool,
        issuer_id: Option<u8>,
    }
    #[derive(Clone, Debug)]
    struct GhostRefreshFlight {
        flight_epoch: u64,
        issuer_id: u8,
        refresh_tok: String,
    }
    #[derive(Clone, Debug)]
    struct GhostHandshake {
        start_epoch: u64,
        issuer_id: u8,
        has_refresh: bool,
    }

    struct World {
        slot: Slot,
        now_mono: Instant,
        now_unix: u64,
        next_tok_id: u64,
        disk: Option<GhostDisk>,
        pending_persists: Vec<GhostPersistJob>,
        http_flights: Vec<GhostRefreshFlight>,
        handshakes: Vec<GhostHandshake>,
        ledger: BTreeMap<String, TokenState>,
        persisted_accesses: BTreeSet<String>,
    }

    impl World {
        fn new(base: Instant) -> Self {
            Self {
                slot: Slot::new([0x42; 32], Chain::Unpinned),
                now_mono: base,
                now_unix: 1_750_000_000,
                next_tok_id: 1,
                disk: None,
                pending_persists: Vec::new(),
                http_flights: Vec::new(),
                handshakes: Vec::new(),
                ledger: BTreeMap::new(),
                persisted_accesses: BTreeSet::new(),
            }
        }
        fn mint(&mut self, prefix: char) -> String {
            let id = self.next_tok_id;
            self.next_tok_id += 1;
            let s = format!("{prefix}:{id}");
            self.ledger.insert(s.clone(), TokenState::Live);
            s
        }
        fn snapshot_clone(&self) -> Self {
            let clone_grant = |issuer: &Arc<Issuer>, g: &Grant| {
                let rec = StoredRecord::from_grant(self.slot.binding, issuer, g);
                let Chain::Granted(_, mut cloned) =
                    rec.hydrate_chain(self.slot.binding, self.now_mono, self.now_unix)
                else {
                    panic!("hydrate_chain must preserve Granted");
                };
                cloned.expires_mono = g.expires_mono;
                cloned.token_gen = g.token_gen;
                cloned
            };
            let chain = match &self.slot.chain {
                Chain::Unpinned => Chain::Unpinned,
                Chain::Pinned(ep) => Chain::Pinned(ep.clone()),
                Chain::Registered(i) => Chain::Registered(Arc::clone(i)),
                Chain::Granted(i, g) => Chain::Granted(Arc::clone(i), clone_grant(i, g)),
            };
            let pending_commits = self
                .slot
                .pending_commits
                .iter()
                .map(|c| PendingCommit {
                    txn: c.txn,
                    epoch: c.epoch,
                    issuer: Arc::clone(&c.issuer),
                    grant: clone_grant(&c.issuer, &c.grant),
                    is_handshake: c.is_handshake,
                })
                .collect();
            Self {
                slot: Slot {
                    binding: self.slot.binding,
                    chain,
                    flight: self.slot.flight.as_ref().map(|f| ActiveFlight {
                        epoch: f.epoch,
                        deadline: f.deadline,
                    }),
                    pending_commits,
                    epoch: self.slot.epoch,
                    next_gen: self.slot.next_gen,
                    next_txn: self.slot.next_txn,
                    backoff_until: self.slot.backoff_until,
                    backoff_failures: self.slot.backoff_failures,
                    last_forced_refresh: self.slot.last_forced_refresh,
                    last_error: self.slot.last_error.clone(),
                    watchdog_timeout: self.slot.watchdog_timeout,
                },
                now_mono: self.now_mono,
                now_unix: self.now_unix,
                next_tok_id: self.next_tok_id,
                disk: self.disk.clone(),
                pending_persists: self.pending_persists.clone(),
                http_flights: self.http_flights.clone(),
                handshakes: self.handshakes.clone(),
                ledger: self.ledger.clone(),
                persisted_accesses: self.persisted_accesses.clone(),
            }
        }
        fn apply_effects(&mut self, effects: Vec<Effect>, metrics: &mut BfsMetrics) {
            for eff in effects {
                match eff {
                    Effect::LeaseReply(LeaseEffect::Serve(access, _))
                    | Effect::ReplayReply(ReplayEffect::RetryNow(access)) => {
                        let tok = access.expose(ExposeWitness::for_wire());
                        assert!(
                            self.persisted_accesses.contains(tok),
                            "persist-before-publish violated: {tok}"
                        );
                    }
                    Effect::SpawnRefresh(job) => {
                        let tok = job.refresh.expose(ExposeWitness::for_wire()).to_owned();
                        assert!(!self.http_flights.iter().any(|f| f.flight_epoch == job.flight_epoch || f.refresh_tok == tok), "singleflight violated");
                        self.http_flights.push(GhostRefreshFlight {
                            flight_epoch: job.flight_epoch,
                            issuer_id: issuer_id(&job.issuer),
                            refresh_tok: tok,
                        });
                    }
                    Effect::Persist(txn, record) => {
                        let grant_access = record
                            .grant
                            .as_ref()
                            .map(|g| g.access_token.as_str().to_owned());
                        let iss_id = record
                            .registration
                            .as_ref()
                            .and_then(|r| r.client_id.strip_prefix("cid-"))
                            .and_then(|s| s.parse().ok());
                        self.pending_persists.push(GhostPersistJob {
                            txn,
                            has_grant: record.grant.is_some(),
                            grant_access,
                            has_endpoints: record.endpoints.is_some(),
                            issuer_id: iss_id,
                        });
                    }
                    Effect::RevokeRemote(displaced) => {
                        for item in displaced.0 {
                            let tok = match item.token {
                                RevokeSecret::Access(a) => {
                                    a.expose(ExposeWitness::for_wire()).to_owned()
                                }
                                RevokeSecret::Refresh(r) => {
                                    r.expose(ExposeWitness::for_wire()).to_owned()
                                }
                            };
                            self.ledger.insert(tok, TokenState::Revoked);
                            metrics.orphan_or_displaced_revokes += 1;
                        }
                    }
                    _ => {}
                }
            }
        }
        fn check_invariants(&self, metrics: &mut BfsMetrics) {
            metrics.conservation_checks += 1;
            let mut live_found = Vec::new();
            if let Some(g) = self.slot.chain.grant() {
                live_found.push(g.access.expose(ExposeWitness::for_wire()).to_owned());
                if let Some(r) = &g.refresh {
                    live_found.push(r.expose(ExposeWitness::for_wire()).to_owned());
                }
            }
            for fl in &self.http_flights {
                live_found.push(fl.refresh_tok.clone());
            }
            for pc in &self.slot.pending_commits {
                live_found.push(pc.grant.access.expose(ExposeWitness::for_wire()).to_owned());
                if let Some(r) = &pc.grant.refresh {
                    live_found.push(r.expose(ExposeWitness::for_wire()).to_owned());
                }
            }
            let unique_live: BTreeSet<String> = live_found.iter().cloned().collect();
            assert_eq!(
                unique_live.len(),
                live_found.len(),
                "token linearity violated: {live_found:?}"
            );
            for (tok, st) in &self.ledger {
                match st {
                    TokenState::Live => assert!(
                        unique_live.contains(tok),
                        "TOKEN CONSERVATION VIOLATED: {tok} leaked"
                    ),
                    TokenState::Revoked | TokenState::Invalidated => {
                        assert!(!unique_live.contains(tok), "stale {tok} still live")
                    }
                }
            }
            if let Some(d) = &self.disk {
                assert!(!d.has_grant || d.has_endpoints, "disk telescope violated");
            }
            let pending_ref = self
                .slot
                .pending_commits
                .iter()
                .filter(|c| !c.is_handshake)
                .count();
            assert!(
                usize::from(self.slot.flight.is_some()) + pending_ref <= 1,
                "singleflight violated"
            );
        }
        fn canonical_key(&self) -> CanonicalKey {
            let chain_key = match &self.slot.chain {
                Chain::Unpinned => (0u8, 0u8, false, Freshness::Missing),
                Chain::Pinned(_) => (1, 0, false, Freshness::Missing),
                Chain::Registered(i) => (2, issuer_id(i), false, Freshness::Missing),
                Chain::Granted(i, g) => (
                    3,
                    issuer_id(i),
                    g.refresh.is_some(),
                    grant_freshness(g, self.now_mono, TEST_MARGIN),
                ),
            };
            let mut http_rel: Vec<_> = self
                .http_flights
                .iter()
                .map(|f| (f.flight_epoch == self.slot.epoch, f.issuer_id))
                .collect();
            http_rel.sort();
            let mut commits: Vec<_> = self
                .slot
                .pending_commits
                .iter()
                .map(|c| (c.is_handshake, c.epoch == self.slot.epoch))
                .collect();
            commits.sort();
            let mut hs: Vec<_> = self
                .handshakes
                .iter()
                .map(|h| (h.start_epoch == self.slot.epoch, h.issuer_id, h.has_refresh))
                .collect();
            hs.sort();
            CanonicalKey {
                chain_key,
                flight_rel: self
                    .slot
                    .flight
                    .as_ref()
                    .map(|f| f.epoch == self.slot.epoch),
                http_rel,
                commits,
                pending_persists: self.pending_persists.len().min(3) as u8,
                hs,
                backoff_active: self.slot.backoff_active(self.now_mono),
                cooldown_active: self.slot.last_forced_refresh.is_some_and(|t| {
                    self.now_mono.saturating_duration_since(t) < FORCED_REFRESH_COOLDOWN
                }),
                disk_key: self
                    .disk
                    .as_ref()
                    .map(|d| (d.has_endpoints, d.has_grant, d.issuer_id)),
            }
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    struct CanonicalKey {
        chain_key: (u8, u8, bool, Freshness),
        flight_rel: Option<bool>,
        http_rel: Vec<(bool, u8)>,
        commits: Vec<(bool, bool)>,
        pending_persists: u8,
        hs: Vec<(bool, u8, bool)>,
        backoff_active: bool,
        cooldown_active: bool,
        disk_key: Option<(bool, bool, Option<u8>)>,
    }

    #[derive(Default, Debug)]
    struct BfsMetrics {
        states: usize,
        transitions: usize,
        active_no_refresh: usize,
        watchdog_recoveries: usize,
        persist_failures: usize,
        orphan_or_displaced_revokes: usize,
        conservation_checks: usize,
    }

    #[derive(Clone, Copy, Debug)]
    enum Action {
        Lease,
        Upstream401Current,
        Upstream401Stale,
        StartHandshake { issuer: u8, has_refresh: bool },
        CommitHandshake(usize),
        InstallStage12(u8),
        RefreshOk { idx: usize, rotated: bool },
        RefreshInvalidGrant(usize),
        RefreshTransient(usize),
        WatchdogPanic(usize),
        PersistDone { idx: usize, ok: bool },
        Revoke,
        TickToStale,
        TickToExpired,
        TickCooldownAndBackoff,
    }

    fn apply_action(w: &mut World, act: Action, m: &mut BfsMetrics) {
        match act {
            Action::Lease => {
                let e = w
                    .slot
                    .step(w.now_mono, w.now_unix, Event::Lease(TEST_MARGIN));
                w.apply_effects(e, m);
            }
            Action::Upstream401Current => {
                let g = w.slot.chain.grant().map_or(0, |g| g.token_gen);
                let e = w.slot.step(
                    w.now_mono,
                    w.now_unix,
                    Event::Upstream401 {
                        held_gen: g,
                        margin: TEST_MARGIN,
                    },
                );
                w.apply_effects(e, m);
            }
            Action::Upstream401Stale => {
                let g = w
                    .slot
                    .chain
                    .grant()
                    .map_or(0, |g| g.token_gen.saturating_sub(1));
                let e = w.slot.step(
                    w.now_mono,
                    w.now_unix,
                    Event::Upstream401 {
                        held_gen: g,
                        margin: TEST_MARGIN,
                    },
                );
                w.apply_effects(e, m);
            }
            Action::StartHandshake {
                issuer,
                has_refresh,
            } => {
                if w.handshakes.len() < 2 {
                    w.handshakes.push(GhostHandshake {
                        start_epoch: w.slot.epoch,
                        issuer_id: issuer,
                        has_refresh,
                    });
                }
            }
            Action::CommitHandshake(idx) => {
                let hs = w.handshakes.remove(idx);
                let (acc, refr) = (w.mint('a'), hs.has_refresh.then(|| w.mint('r')));
                let e = w.slot.step(
                    w.now_mono,
                    w.now_unix,
                    Event::HandshakeCommit {
                        start_epoch: hs.start_epoch,
                        issuer: test_issuer(hs.issuer_id),
                        tokens: OAuthTokens {
                            access: Secret::new(Zeroizing::new(acc)),
                            refresh: refr.map(|r| Secret::new(Zeroizing::new(r))),
                            expires_in: Some(TEST_LIFETIME),
                        },
                    },
                );
                w.apply_effects(e, m);
            }
            Action::InstallStage12(iss) => {
                let e = w.slot.step(
                    w.now_mono,
                    w.now_unix,
                    Event::InstallInitialStage12(test_issuer(iss)),
                );
                w.apply_effects(e, m);
            }
            Action::RefreshOk { idx, rotated } => {
                let fl = w.http_flights.remove(idx);
                let new_acc = w.mint('a');
                let new_ref = if rotated {
                    w.ledger.insert(fl.refresh_tok, TokenState::Invalidated);
                    w.mint('r')
                } else {
                    fl.refresh_tok
                };
                let e = w.slot.step(
                    w.now_mono,
                    w.now_unix,
                    Event::RefreshHttpDone {
                        flight_epoch: fl.flight_epoch,
                        issuer: test_issuer(fl.issuer_id),
                        outcome: RefreshHttpOutcome::Ok(OAuthTokens {
                            access: Secret::new(Zeroizing::new(new_acc)),
                            refresh: Some(Secret::new(Zeroizing::new(new_ref))),
                            expires_in: Some(TEST_LIFETIME),
                        }),
                    },
                );
                w.apply_effects(e, m);
            }
            Action::RefreshInvalidGrant(idx) => {
                let fl = w.http_flights.remove(idx);
                let e = w.slot.step(
                    w.now_mono,
                    w.now_unix,
                    Event::RefreshHttpDone {
                        flight_epoch: fl.flight_epoch,
                        issuer: test_issuer(fl.issuer_id),
                        outcome: RefreshHttpOutcome::InvalidGrant(
                            "invalid_grant".into(),
                            Secret::new(Zeroizing::new(fl.refresh_tok)),
                        ),
                    },
                );
                w.apply_effects(e, m);
            }
            Action::RefreshTransient(idx) => {
                let fl = w.http_flights.remove(idx);
                let e = w.slot.step(
                    w.now_mono,
                    w.now_unix,
                    Event::RefreshHttpDone {
                        flight_epoch: fl.flight_epoch,
                        issuer: test_issuer(fl.issuer_id),
                        outcome: RefreshHttpOutcome::Transient(
                            "network".into(),
                            Secret::new(Zeroizing::new(fl.refresh_tok)),
                        ),
                    },
                );
                w.apply_effects(e, m);
            }
            Action::WatchdogPanic(idx) => {
                let fl = w.http_flights.remove(idx);
                w.ledger.insert(fl.refresh_tok, TokenState::Invalidated);
                let e = w
                    .slot
                    .step(w.now_mono, w.now_unix, Event::Watchdog(fl.flight_epoch));
                m.watchdog_recoveries += 1;
                w.apply_effects(e, m);
            }
            Action::PersistDone { idx, ok } => {
                let job = w.pending_persists.remove(idx);
                let mut effective_ok = false;
                if ok {
                    if w.disk.as_ref().is_none_or(|d| job.txn >= d.last_txn) {
                        effective_ok = true;
                        if let Some(ref acc) = job.grant_access {
                            w.persisted_accesses.insert(acc.clone());
                        }
                        w.disk = Some(GhostDisk {
                            last_txn: job.txn,
                            has_grant: job.has_grant,
                            has_endpoints: job.has_endpoints,
                            issuer_id: job.issuer_id,
                        });
                    }
                } else {
                    m.persist_failures += 1;
                }
                let is_ref = w
                    .slot
                    .pending_commits
                    .iter()
                    .find(|c| c.txn == job.txn)
                    .is_some_and(|c| !c.is_handshake && c.epoch == w.slot.epoch);
                let old_acc = if is_ref {
                    w.slot
                        .chain
                        .grant()
                        .map(|g| g.access.expose(ExposeWitness::for_wire()).to_owned())
                } else {
                    None
                };
                let e = w.slot.step(
                    w.now_mono,
                    w.now_unix,
                    Event::Persisted {
                        txn: job.txn,
                        ok: effective_ok,
                    },
                );
                if let Some(old) = old_acc {
                    w.ledger.insert(old, TokenState::Invalidated);
                }
                w.apply_effects(e, m);
            }
            Action::Revoke => {
                let e = w.slot.step(w.now_mono, w.now_unix, Event::Revoke);
                w.apply_effects(e, m);
            }
            Action::TickToStale => {
                w.now_mono += Duration::from_secs(TEST_LIFETIME - TEST_MARGIN + 1);
                w.now_unix += TEST_LIFETIME - TEST_MARGIN + 1;
            }
            Action::TickToExpired => {
                w.now_mono += Duration::from_secs(TEST_LIFETIME + 1);
                w.now_unix += TEST_LIFETIME + 1;
            }
            Action::TickCooldownAndBackoff => {
                w.now_mono += Duration::from_secs(305);
                w.now_unix += 305;
            }
        }
    }

    fn enabled_actions(w: &World) -> Vec<Action> {
        let mut acts = vec![
            Action::Lease,
            Action::Upstream401Current,
            Action::Upstream401Stale,
            Action::Revoke,
        ];
        if w.handshakes.is_empty() && w.http_flights.len() < 2 && w.pending_persists.len() < 2 {
            acts.push(Action::StartHandshake {
                issuer: 1,
                has_refresh: true,
            });
            acts.push(Action::StartHandshake {
                issuer: 2,
                has_refresh: false,
            });
        }
        for i in 0..w.handshakes.len() {
            acts.push(Action::CommitHandshake(i));
        }
        if matches!(w.slot.chain, Chain::Unpinned) {
            acts.push(Action::InstallStage12(1));
        } else if matches!(w.slot.chain, Chain::Granted(_, _)) {
            acts.push(Action::InstallStage12(2));
        }
        for i in 0..w.http_flights.len().min(2) {
            acts.extend([
                Action::RefreshOk {
                    idx: i,
                    rotated: true,
                },
                Action::RefreshOk {
                    idx: i,
                    rotated: false,
                },
                Action::RefreshInvalidGrant(i),
                Action::RefreshTransient(i),
                Action::WatchdogPanic(i),
            ]);
        }
        for i in 0..w.pending_persists.len().min(2) {
            acts.extend([
                Action::PersistDone { idx: i, ok: true },
                Action::PersistDone { idx: i, ok: false },
            ]);
        }
        match w.slot.freshness(w.now_mono, TEST_MARGIN) {
            Freshness::Fresh => acts.push(Action::TickToStale),
            Freshness::Stale => acts.push(Action::TickToExpired),
            _ => {}
        }
        if w.slot.backoff_active(w.now_mono)
            || w.slot
                .last_forced_refresh
                .is_some_and(|t| w.now_mono.saturating_duration_since(t) < FORCED_REFRESH_COOLDOWN)
        {
            acts.push(Action::TickCooldownAndBackoff);
        }
        acts
    }

    #[test]
    fn exhaustive_bisimilar_bfs_model_check_with_token_conservation() {
        let mut metrics = BfsMetrics::default();
        let init = World::new(Instant::now());
        let mut visited = HashSet::from([init.canonical_key()]);
        let mut queue = VecDeque::from([init]);
        while let Some(w) = queue.pop_front() {
            metrics.states += 1;
            if let Chain::Granted(_, g) = &w.slot.chain {
                if g.refresh.is_none() && !w.slot.is_refresh_in_flight() {
                    metrics.active_no_refresh += 1;
                }
            }
            for act in enabled_actions(&w) {
                metrics.transitions += 1;
                let mut next = w.snapshot_clone();
                apply_action(&mut next, act, &mut metrics);
                next.check_invariants(&mut metrics);
                if visited.insert(next.canonical_key()) {
                    queue.push_back(next);
                }
            }
        }
        assert!(
            metrics.states >= 50
                && metrics.active_no_refresh > 0
                && metrics.watchdog_recoveries > 0
                && metrics.persist_failures > 0
                && metrics.orphan_or_displaced_revokes > 0
        );
        assert_eq!(metrics.conservation_checks, metrics.transitions);
        eprintln!("BFS_METRICS: {metrics:?}");
    }

    #[test]
    fn multi_seed_schedule_fuzzer_verifies_token_conservation() {
        let base = Instant::now();
        let (mut metrics, mut steps) = (BfsMetrics::default(), 0usize);
        for seed in 1u64..=10 {
            let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A_F0F0_0F0F;
            let mut w = World::new(base);
            for _ in 0..1_000 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let acts = enabled_actions(&w);
                apply_action(&mut w, acts[(rng as usize) % acts.len()], &mut metrics);
                w.check_invariants(&mut metrics);
                steps += 1;
            }
        }
        assert_eq!(steps, 10_000);
        assert!(
            metrics.orphan_or_displaced_revokes > 0
                && metrics.watchdog_recoveries > 0
                && metrics.persist_failures > 0
        );
    }

    #[test]
    fn pending_table_is_non_destructive_and_checks_epoch_and_ttl() {
        let now = Instant::now();
        let mut tbl = PendingTable::default();
        tbl.insert(
            PendingEntry {
                state: "state-aaa".into(),
                pkce_verifier: Secret::new(Zeroizing::new("pkce".into())),
                flow_hash: [0x11; 32],
                issuer: test_issuer(1),
                redirect_uri: "https://broker.example.com/cb".into(),
                birth_epoch: 5,
                expires_mono: now + Duration::from_secs(60),
            },
            now,
        );
        assert_eq!(
            tbl.take_matching("state-aaa", &[0x22; 32], 5, now)
                .unwrap_err(),
            PendingError::FlowCookieMismatch
        );
        assert_eq!(tbl.len(), 1);
        assert_eq!(
            tbl.take_matching("state-aaa", &[0x11; 32], 6, now)
                .unwrap_err(),
            PendingError::StaleEpoch
        );
        assert_eq!(tbl.len(), 0);
    }
}
