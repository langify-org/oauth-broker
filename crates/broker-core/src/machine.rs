//! Pure synchronous sans-I/O state machine for per-credential OAuth lifecycles,
//! constant-time non-destructive pending-auth table, and 3-stage monotone Vault
//! snapshot DTOs.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::policy::{
    decide, ClientKind, Decision, Freshness, PolicyCell, RefreshCap, RegState, Trigger,
};
use crate::sealed::{SealedFile, VaultError};
use crate::secret::{ct_eq_bytes, AccessSecret, PkceSecret, RefreshSecret, VaultKey};
use crate::spec::{CredentialId, EndpointSource};
use crate::url::OutboundUrl;

pub(crate) const VAULT_SCHEMA_VERSION: u32 = 1;
pub(crate) const MAX_PENDING_PER_CRED: usize = 8;
pub(crate) const MAX_PENDING_GLOBAL: usize = 128;
pub(crate) const FORCED_REFRESH_COOLDOWN_SECS: u64 = 60;

const BACKOFF_BASE_SECS: u64 = 5;
const BACKOFF_MAX_SECS: u64 = 300;

/// Public non-secret summary of pinned or newly discovered OAuth endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EndpointsSummary {
    pub issuer: Option<String>,
    pub auth_url: String,
    pub token_url: String,
    pub revocation_url: Option<String>,
    pub registration_url: Option<String>,
    pub discovered: bool,
}

/// Stage 1 cache: pinned OAuth endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PinnedEndpoints {
    #[serde(default)]
    pub(crate) issuer: Option<String>,
    pub(crate) auth_url: OutboundUrl,
    pub(crate) token_url: OutboundUrl,
    #[serde(default)]
    pub(crate) revocation_url: Option<OutboundUrl>,
    #[serde(default)]
    pub(crate) registration_url: Option<OutboundUrl>,
    #[serde(default)]
    pub(crate) iss_response_supported: bool,
    #[serde(default)]
    pub(crate) discovered: bool,
}

impl PinnedEndpoints {
    pub(crate) fn from_explicit(source: &EndpointSource) -> Option<Self> {
        let EndpointSource::Explicit {
            auth_url,
            token_url,
            revocation_url,
            registration_url,
        } = source
        else {
            return None;
        };
        Some(Self {
            issuer: None,
            auth_url: auth_url.clone(),
            token_url: token_url.clone(),
            revocation_url: revocation_url.clone(),
            registration_url: registration_url.clone(),
            iss_response_supported: false,
            discovered: false,
        })
    }

    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"oauth-broker/endpoints/v1\0");
        hash_opt(&mut h, self.issuer.as_deref());
        hash_str(&mut h, self.auth_url.as_str());
        hash_str(&mut h, self.token_url.as_str());
        hash_opt(
            &mut h,
            self.revocation_url.as_ref().map(OutboundUrl::as_str),
        );
        hash_opt(
            &mut h,
            self.registration_url.as_ref().map(OutboundUrl::as_str),
        );
        h.update([
            u8::from(self.iss_response_supported),
            u8::from(self.discovered),
        ]);
        h.finalize().into()
    }

    pub(crate) fn fingerprint_hex(&self) -> String {
        encode_hex(&self.fingerprint())
    }

    pub(crate) fn summary(&self) -> EndpointsSummary {
        EndpointsSummary {
            issuer: self.issuer.clone(),
            auth_url: self.auth_url.as_str().to_string(),
            token_url: self.token_url.as_str().to_string(),
            revocation_url: self.revocation_url.as_ref().map(|u| u.as_str().to_string()),
            registration_url: self
                .registration_url
                .as_ref()
                .map(|u| u.as_str().to_string()),
            discovered: self.discovered,
        }
    }
}

/// Stage 2 cache: RFC 7591 dynamic client registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RegisteredClient {
    pub(crate) client_id: String,
    pub(crate) registered_at: u64,
    #[serde(default)]
    pub(crate) registration_endpoint: Option<OutboundUrl>,
}

/// Stage 3 cache: persisted OAuth tokens serialized ONLY via private serde
/// helpers inside `machine.rs`.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct StoredGrant {
    #[serde(with = "serde_access")]
    pub(crate) access: AccessSecret,
    #[serde(default, with = "serde_opt_refresh")]
    pub(crate) refresh: Option<RefreshSecret>,
    #[serde(default)]
    pub(crate) expires_at: Option<u64>,
    #[serde(default)]
    pub(crate) lifetime_secs: Option<u64>,
}

impl StoredGrant {
    pub(crate) fn snapshot_from(
        access: &AccessSecret,
        refresh: Option<&RefreshSecret>,
        expires_at: Option<u64>,
        lifetime_secs: Option<u64>,
    ) -> Self {
        Self {
            access: AccessSecret::new(access.expose()),
            refresh: refresh.map(|r| RefreshSecret::new(r.expose())),
            expires_at,
            lifetime_secs,
        }
    }
}

mod serde_access {
    use super::AccessSecret;
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub(super) fn serialize<S: Serializer>(v: &AccessSecret, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(v.expose())
    }
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<AccessSecret, D::Error> {
        Ok(AccessSecret::from_zeroizing(Zeroizing::new(
            String::deserialize(d)?,
        )))
    }
}

mod serde_opt_refresh {
    use super::RefreshSecret;
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub(super) fn serialize<S: Serializer>(
        v: &Option<RefreshSecret>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        match v {
            Some(sec) => s.serialize_some(sec.expose()),
            None => s.serialize_none(),
        }
    }
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<RefreshSecret>, D::Error> {
        Ok(Option::<String>::deserialize(d)?
            .map(|s| RefreshSecret::from_zeroizing(Zeroizing::new(s))))
    }
}

/// 3-stage monotone Vault record per configured OAuth credential.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct StoredRecord {
    pub(crate) binding: [u8; 32],
    #[serde(default)]
    pub(crate) endpoints: Option<PinnedEndpoints>,
    #[serde(default)]
    pub(crate) registration: Option<RegisteredClient>,
    #[serde(default)]
    pub(crate) grant: Option<StoredGrant>,
}

/// Top-level AEAD-sealed Vault payload.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct VaultSnapshot {
    pub(crate) version: u32,
    #[serde(default)]
    pub(crate) records: BTreeMap<CredentialId, StoredRecord>,
}

impl Default for VaultSnapshot {
    fn default() -> Self {
        Self {
            version: VAULT_SCHEMA_VERSION,
            records: BTreeMap::new(),
        }
    }
}

/// Atomic Vault store holding the on-disk shadow so saving one credential never
/// drops another credential's persisted refresh token while it is in flight.
#[derive(Debug)]
pub(crate) struct VaultStore {
    file: SealedFile<VaultSnapshot>,
    snapshot: VaultSnapshot,
}

impl VaultStore {
    pub(crate) fn open(
        dir: &Path,
        key: VaultKey,
        expected_bindings: &BTreeMap<CredentialId, [u8; 32]>,
    ) -> Result<Self, VaultError> {
        let (file, loaded) = SealedFile::<VaultSnapshot>::open(dir, key)?;
        let mut snapshot = VaultSnapshot::default();
        if let Some(raw) = loaded {
            if raw.version != VAULT_SCHEMA_VERSION {
                tracing::warn!(
                    found = raw.version,
                    expected = VAULT_SCHEMA_VERSION,
                    "ignoring vault with unsupported version"
                );
            } else {
                for (id, rec) in raw.records {
                    match expected_bindings.get(&id) {
                        None => {
                            tracing::warn!(credential = %id, "dropping vault record for unknown credential")
                        }
                        Some(exp) if rec.binding != *exp => {
                            tracing::warn!(credential = %id, "dropping vault record with mismatched binding")
                        }
                        Some(_) => {
                            snapshot.records.insert(id, rec);
                        }
                    }
                }
            }
        }
        Ok(Self { file, snapshot })
    }

    pub(crate) fn record(&self, id: &CredentialId) -> Option<&StoredRecord> {
        self.snapshot.records.get(id)
    }

    pub(crate) fn save_stage12(
        &mut self,
        id: &CredentialId,
        binding: [u8; 32],
        endpoints: Option<PinnedEndpoints>,
        registration: Option<RegisteredClient>,
    ) -> Result<(), VaultError> {
        let grant = self
            .snapshot
            .records
            .get(id)
            .filter(|r| r.binding == binding)
            .and_then(|r| r.grant.as_ref())
            .map(|g| {
                StoredGrant::snapshot_from(
                    &g.access,
                    g.refresh.as_ref(),
                    g.expires_at,
                    g.lifetime_secs,
                )
            });
        self.save_record(
            id,
            StoredRecord {
                binding,
                endpoints,
                registration,
                grant,
            },
        )
    }

    pub(crate) fn save_record(
        &mut self,
        id: &CredentialId,
        next: StoredRecord,
    ) -> Result<(), VaultError> {
        let prev = self.snapshot.records.insert(id.clone(), next);
        if let Err(err) = self.file.save(&self.snapshot) {
            self.snapshot.records.remove(id);
            if let Some(old) = prev {
                self.snapshot.records.insert(id.clone(), old);
            }
            return Err(err);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct TokenSet {
    pub(crate) access: AccessSecret,
    pub(crate) refresh: Option<RefreshSecret>,
    pub(crate) expires_in: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RefreshFailure {
    InvalidGrant(String),
    Transient(String),
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct GrantMeta {
    pub(crate) expires_at: Option<u64>,
    pub(crate) expires_mono: Option<Instant>,
    pub(crate) lifetime_secs: Option<u64>,
    pub(crate) token_gen: u64,
}

/// Live in-memory OAuth grant state. Moving `!Clone` [`RefreshSecret`] out of
/// `Active` into a refresh flight structurally enforces singleflight.
#[derive(Debug)]
pub(crate) enum GrantState {
    Empty,
    Active {
        access: Arc<AccessSecret>,
        meta: GrantMeta,
        refresh: Option<RefreshSecret>,
    },
    Refreshing {
        access: Option<Arc<AccessSecret>>,
        meta: GrantMeta,
        flight_epoch: u64,
    },
}

#[derive(Debug)]
pub(crate) struct PendingEntry {
    pub(crate) state: String,
    pub(crate) flow_cookie_hash: [u8; 32],
    pub(crate) pkce_verifier: PkceSecret,
    pub(crate) endpoints: PinnedEndpoints,
    pub(crate) registration: Option<RegisteredClient>,
    pub(crate) birth_epoch: u64,
    pub(crate) expires_at: Instant,
    pub(crate) redirect_uri: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingError {
    UnknownState,
    FlowCookieMismatch,
    Expired,
    StaleEpoch,
}

/// Bounded per-credential pending authorization table with constant-time
/// non-destructive verification.
#[derive(Debug, Default)]
pub(crate) struct PendingTable {
    entries: VecDeque<PendingEntry>,
}

impl PendingTable {
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }
    pub(crate) fn prune_expired(&mut self, now_mono: Instant) {
        self.entries.retain(|e| now_mono < e.expires_at);
    }
    pub(crate) fn evict_oldest(&mut self) -> bool {
        self.entries.pop_front().is_some()
    }

    pub(crate) fn insert(&mut self, entry: PendingEntry, now_mono: Instant) {
        self.prune_expired(now_mono);
        while self.entries.len() >= MAX_PENDING_PER_CRED {
            self.entries.pop_front();
        }
        self.entries.push_back(entry);
    }

    pub(crate) fn take_matching(
        &mut self,
        state: &str,
        flow_cookie_hash: &[u8; 32],
        current_epoch: u64,
        now_mono: Instant,
    ) -> Result<PendingEntry, PendingError> {
        let mut matched_idx = None;
        for (idx, entry) in self.entries.iter().enumerate() {
            if ct_eq_bytes(entry.state.as_bytes(), state.as_bytes()) && matched_idx.is_none() {
                matched_idx = Some(idx);
            }
        }
        let idx = matched_idx.ok_or(PendingError::UnknownState)?;
        if !ct_eq_bytes(&self.entries[idx].flow_cookie_hash, flow_cookie_hash) {
            return Err(PendingError::FlowCookieMismatch);
        }
        if now_mono >= self.entries[idx].expires_at {
            self.entries.remove(idx);
            return Err(PendingError::Expired);
        }
        if self.entries[idx].birth_epoch != current_epoch {
            self.entries.remove(idx);
            return Err(PendingError::StaleEpoch);
        }
        Ok(self.entries.remove(idx).expect("valid matched index"))
    }
}

#[derive(Debug, Clone)]
pub(crate) struct SlotStatusView {
    pub(crate) is_empty: bool,
    pub(crate) is_refreshing: bool,
    pub(crate) is_expired_without_refresh: bool,
    pub(crate) expires_at: Option<u64>,
    pub(crate) has_refresh_token: bool,
    pub(crate) has_dcr_registration: bool,
    pub(crate) pinned_endpoints: Option<EndpointsSummary>,
    pub(crate) last_error: Option<String>,
    pub(crate) backoff_active: bool,
}

#[derive(Debug)]
pub(crate) struct RefreshFlight {
    pub(crate) flight_epoch: u64,
    pub(crate) refresh: RefreshSecret,
    pub(crate) endpoints: PinnedEndpoints,
    pub(crate) registration: Option<RegisteredClient>,
}

#[derive(Debug)]
pub(crate) struct RefreshDraft {
    pub(crate) flight_epoch: u64,
    pub(crate) access: AccessSecret,
    pub(crate) refresh: RefreshSecret,
    pub(crate) expires_at: Option<u64>,
    pub(crate) expires_mono: Option<Instant>,
    pub(crate) lifetime_secs: Option<u64>,
    pub(crate) endpoints: Option<PinnedEndpoints>,
    pub(crate) registration: Option<RegisteredClient>,
}

#[derive(Debug)]
pub(crate) enum LeaseAction {
    Serve {
        access: Arc<AccessSecret>,
        token_gen: u64,
    },
    ServeAndSpawn {
        access: Arc<AccessSecret>,
        token_gen: u64,
        flight: Box<RefreshFlight>,
    },
    SpawnAndWait(Box<RefreshFlight>),
    JoinFlight,
    NeedsLogin,
    Reject502,
}

#[derive(Debug)]
pub(crate) enum Replay401Action {
    RetryImmediately { access: Arc<AccessSecret> },
    SpawnAndWait(Box<RefreshFlight>),
    JoinFlightThenRetry,
    Reject502,
}

#[derive(Debug)]
pub(crate) enum RefreshPhase1Action {
    OrphanRevoke {
        access: AccessSecret,
        refresh: Option<RefreshSecret>,
    },
    Ignore,
    PersistThenPublish(Box<RefreshDraft>),
    PersistCleared(Box<(Option<PinnedEndpoints>, Option<RegisteredClient>)>),
    TransientRecorded,
}

#[derive(Debug)]
pub(crate) enum CommitResult {
    Published,
    OrphanRevoke {
        access: AccessSecret,
        refresh: Option<RefreshSecret>,
    },
}

#[derive(Debug)]
pub(crate) enum PersistFailAction {
    RestoredWithBackoff,
    OrphanRevoke { refresh: RefreshSecret },
}

#[derive(Debug)]
pub(crate) struct RevokeAction {
    pub(crate) new_epoch: u64,
    pub(crate) access_to_revoke: Option<Arc<AccessSecret>>,
    pub(crate) refresh_to_revoke: Option<RefreshSecret>,
    pub(crate) endpoints: Option<PinnedEndpoints>,
    pub(crate) registration: Option<RegisteredClient>,
}

/// Pure synchronous state machine for one OAuth credential.
#[derive(Debug)]
pub(crate) struct SlotState {
    client_kind: ClientKind,
    pub(crate) endpoints: Option<PinnedEndpoints>,
    pub(crate) registration: Option<RegisteredClient>,
    grant: GrantState,
    pub(crate) epoch: u64,
    next_gen: u64,
    backoff_until: Option<Instant>,
    backoff_failures: u32,
    last_forced_refresh_at: Option<Instant>,
    last_error: Option<String>,
    pub(crate) pending: PendingTable,
}

impl SlotState {
    pub(crate) fn new(client_kind: ClientKind, endpoints: Option<PinnedEndpoints>) -> Self {
        Self {
            client_kind,
            endpoints,
            registration: None,
            grant: GrantState::Empty,
            epoch: 0,
            next_gen: 1,
            backoff_until: None,
            backoff_failures: 0,
            last_forced_refresh_at: None,
            last_error: None,
            pending: PendingTable::default(),
        }
    }

    pub(crate) fn from_stored(
        client_kind: ClientKind,
        default_endpoints: Option<PinnedEndpoints>,
        record: &StoredRecord,
        now_mono: Instant,
        now_unix: u64,
    ) -> Self {
        let mut slot = Self::new(client_kind, record.endpoints.clone().or(default_endpoints));
        slot.registration = record.registration.clone();
        if let Some(g) = &record.grant {
            let expires_mono = g.expires_at.map(|exp| {
                if exp > now_unix {
                    now_mono + Duration::from_secs(exp - now_unix)
                } else {
                    now_mono
                }
            });
            let token_gen = slot.alloc_gen();
            slot.grant = GrantState::Active {
                access: Arc::new(AccessSecret::new(g.access.expose())),
                meta: GrantMeta {
                    expires_at: g.expires_at,
                    expires_mono,
                    lifetime_secs: g.lifetime_secs,
                    token_gen,
                },
                refresh: g.refresh.as_ref().map(|r| RefreshSecret::new(r.expose())),
            };
        }
        slot
    }

    pub(crate) fn set_stage12(
        &mut self,
        endpoints: PinnedEndpoints,
        registration: Option<RegisteredClient>,
    ) {
        self.endpoints = Some(endpoints);
        self.registration = registration;
    }

    pub(crate) fn status_view(&self, now_mono: Instant) -> SlotStatusView {
        let (is_empty, is_refreshing, is_expired_without_refresh, expires_at, has_refresh_token) =
            match &self.grant {
                GrantState::Empty => (true, false, false, None, false),
                GrantState::Active { meta, refresh, .. } => {
                    let expired = meta.expires_mono.is_some_and(|e| now_mono >= e);
                    (
                        false,
                        false,
                        expired && refresh.is_none(),
                        meta.expires_at,
                        refresh.is_some(),
                    )
                }
                GrantState::Refreshing { meta, .. } => (false, true, false, meta.expires_at, true),
            };
        SlotStatusView {
            is_empty,
            is_refreshing,
            is_expired_without_refresh,
            expires_at,
            has_refresh_token,
            has_dcr_registration: self.registration.is_some(),
            pinned_endpoints: self.endpoints.as_ref().map(PinnedEndpoints::summary),
            last_error: self.last_error.clone(),
            backoff_active: self.backoff_until.is_some_and(|u| now_mono < u),
        }
    }

    fn alloc_gen(&mut self) -> u64 {
        let g = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        g
    }

    fn policy_cell(
        &self,
        now_mono: Instant,
        margin: u64,
        refresh_cap: RefreshCap,
        trigger: Trigger,
    ) -> PolicyCell {
        PolicyCell {
            freshness: self.freshness(now_mono, margin),
            refresh_cap,
            client_kind: self.client_kind,
            reg_state: if self.registration.is_some() {
                RegState::Present
            } else {
                RegState::Absent
            },
            trigger,
        }
    }

    pub(crate) fn freshness(&self, now_mono: Instant, refresh_margin_secs: u64) -> Freshness {
        match &self.grant {
            GrantState::Empty => Freshness::Missing,
            GrantState::Refreshing { access: None, .. } => Freshness::Expired,
            GrantState::Active { meta, .. }
            | GrantState::Refreshing {
                access: Some(_),
                meta,
                ..
            } => {
                let Some(exp) = meta.expires_mono else {
                    return Freshness::Fresh;
                };
                if now_mono >= exp {
                    return Freshness::Expired;
                }
                let window = meta
                    .lifetime_secs
                    .map_or(refresh_margin_secs, |l| refresh_margin_secs.min(l / 2));
                if exp.saturating_duration_since(now_mono) <= Duration::from_secs(window) {
                    Freshness::Stale
                } else {
                    Freshness::Fresh
                }
            }
        }
    }

    pub(crate) fn refresh_cap(&self, now_mono: Instant) -> RefreshCap {
        match &self.grant {
            GrantState::Refreshing { .. } => RefreshCap::InFlight,
            GrantState::Empty | GrantState::Active { refresh: None, .. } => RefreshCap::NoRefresh,
            GrantState::Active {
                refresh: Some(_), ..
            } => {
                if self.backoff_until.is_some_and(|u| now_mono < u) {
                    RefreshCap::Backoff
                } else {
                    RefreshCap::HasRefresh
                }
            }
        }
    }

    fn current_access(&self) -> Option<(Arc<AccessSecret>, u64)> {
        match &self.grant {
            GrantState::Active { access, meta, .. }
            | GrantState::Refreshing {
                access: Some(access),
                meta,
                ..
            } => Some((Arc::clone(access), meta.token_gen)),
            _ => None,
        }
    }

    fn current_gen(&self) -> Option<u64> {
        match &self.grant {
            GrantState::Empty => None,
            GrantState::Active { meta, .. } | GrantState::Refreshing { meta, .. } => {
                Some(meta.token_gen)
            }
        }
    }

    fn start_refresh_flight(&mut self) -> Option<Box<RefreshFlight>> {
        let endpoints = self.endpoints.clone()?;
        let prev = std::mem::replace(&mut self.grant, GrantState::Empty);
        match prev {
            GrantState::Active {
                access,
                meta,
                refresh: Some(refresh),
            } => {
                let flight_epoch = self.epoch;
                self.grant = GrantState::Refreshing {
                    access: Some(access),
                    meta,
                    flight_epoch,
                };
                Some(Box::new(RefreshFlight {
                    flight_epoch,
                    refresh,
                    endpoints,
                    registration: self.registration.clone(),
                }))
            }
            other => {
                self.grant = other;
                None
            }
        }
    }

    pub(crate) fn lease(&mut self, now_mono: Instant, refresh_margin_secs: u64) -> LeaseAction {
        let cap = self.refresh_cap(now_mono);
        match decide(self.policy_cell(now_mono, refresh_margin_secs, cap, Trigger::Lease)) {
            Decision::Serve => self
                .current_access()
                .map_or(LeaseAction::NeedsLogin, |(access, token_gen)| {
                    LeaseAction::Serve { access, token_gen }
                }),
            Decision::ServeAndSpawnRefresh => {
                let Some((access, token_gen)) = self.current_access() else {
                    return LeaseAction::NeedsLogin;
                };
                match self.start_refresh_flight() {
                    Some(flight) => LeaseAction::ServeAndSpawn {
                        access,
                        token_gen,
                        flight,
                    },
                    None => LeaseAction::Serve { access, token_gen },
                }
            }
            Decision::SpawnAndWait => self
                .start_refresh_flight()
                .map_or(LeaseAction::NeedsLogin, LeaseAction::SpawnAndWait),
            Decision::JoinFlight => LeaseAction::JoinFlight,
            Decision::NeedsLogin => LeaseAction::NeedsLogin,
            Decision::Reject502 => LeaseAction::Reject502,
            _ => unreachable!("invalid Lease decision"),
        }
    }

    pub(crate) fn on_upstream_401(
        &mut self,
        seen_gen: u64,
        now_mono: Instant,
        refresh_margin_secs: u64,
        cooldown_secs: u64,
    ) -> Replay401Action {
        let trigger = if self.current_gen().is_some_and(|g| g != seen_gen) {
            Trigger::Upstream401StaleGen
        } else {
            Trigger::Upstream401Fresh
        };
        let mut cap = self.refresh_cap(now_mono);
        if matches!(trigger, Trigger::Upstream401Fresh)
            && matches!(cap, RefreshCap::HasRefresh)
            && self.last_forced_refresh_at.is_some_and(|t| {
                now_mono.saturating_duration_since(t) < Duration::from_secs(cooldown_secs)
            })
        {
            cap = RefreshCap::Backoff;
        }
        match decide(self.policy_cell(now_mono, refresh_margin_secs, cap, trigger)) {
            Decision::RetryWithNewGen => self
                .current_access()
                .map_or(Replay401Action::Reject502, |(access, _)| {
                    Replay401Action::RetryImmediately { access }
                }),
            Decision::JoinFlight => Replay401Action::JoinFlightThenRetry,
            Decision::SpawnAndWait => match self.start_refresh_flight() {
                Some(flight) => {
                    self.last_forced_refresh_at = Some(now_mono);
                    Replay401Action::SpawnAndWait(flight)
                }
                None => Replay401Action::Reject502,
            },
            Decision::Reject502 | Decision::NeedsLogin => Replay401Action::Reject502,
            _ => unreachable!("invalid Upstream401 decision"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn on_refresh_http_done(
        &mut self,
        flight_epoch: u64,
        outcome: Result<TokenSet, RefreshFailure>,
        old_refresh: RefreshSecret,
        now_mono: Instant,
        now_unix: u64,
        refresh_margin_secs: u64,
        jitter_secs: u64,
    ) -> RefreshPhase1Action {
        if flight_epoch != self.epoch {
            return match outcome {
                Ok(t) => RefreshPhase1Action::OrphanRevoke {
                    access: t.access,
                    refresh: t.refresh,
                },
                Err(_) => RefreshPhase1Action::Ignore,
            };
        }
        let cap = self.refresh_cap(now_mono);
        match outcome {
            Ok(tokens) => RefreshPhase1Action::PersistThenPublish(Box::new(RefreshDraft {
                flight_epoch,
                access: tokens.access,
                refresh: tokens.refresh.unwrap_or(old_refresh),
                expires_at: tokens.expires_in.map(|d| now_unix.saturating_add(d)),
                expires_mono: tokens.expires_in.map(|d| now_mono + Duration::from_secs(d)),
                lifetime_secs: tokens.expires_in,
                endpoints: self.endpoints.clone(),
                registration: self.registration.clone(),
            })),
            Err(RefreshFailure::InvalidGrant(msg)) => {
                debug_assert_eq!(
                    decide(self.policy_cell(
                        now_mono,
                        refresh_margin_secs,
                        cap,
                        Trigger::InvalidGrant
                    )),
                    Decision::ClearGrantKeepStage12
                );
                self.grant = GrantState::Empty;
                self.backoff_until = None;
                self.backoff_failures = 0;
                self.last_error = Some(msg);
                drop(old_refresh);
                RefreshPhase1Action::PersistCleared(Box::new((
                    self.endpoints.clone(),
                    self.registration.clone(),
                )))
            }
            Err(RefreshFailure::Transient(msg)) => {
                debug_assert_eq!(
                    decide(self.policy_cell(
                        now_mono,
                        refresh_margin_secs,
                        cap,
                        Trigger::TransientRefreshErr
                    )),
                    Decision::RecordTransientKeepGrant
                );
                self.restore_refresh_with_backoff(old_refresh, msg, now_mono, jitter_secs);
                RefreshPhase1Action::TransientRecorded
            }
        }
    }

    pub(crate) fn commit_refresh_persisted(&mut self, draft: RefreshDraft) -> CommitResult {
        if draft.flight_epoch != self.epoch
            || !matches!(self.grant, GrantState::Refreshing { flight_epoch: fe, .. } if fe == draft.flight_epoch)
        {
            return CommitResult::OrphanRevoke {
                access: draft.access,
                refresh: Some(draft.refresh),
            };
        }
        let token_gen = self.alloc_gen();
        self.grant = GrantState::Active {
            access: Arc::new(draft.access),
            meta: GrantMeta {
                expires_at: draft.expires_at,
                expires_mono: draft.expires_mono,
                lifetime_secs: draft.lifetime_secs,
                token_gen,
            },
            refresh: Some(draft.refresh),
        };
        self.backoff_until = None;
        self.backoff_failures = 0;
        self.last_error = None;
        CommitResult::Published
    }

    pub(crate) fn commit_refresh_persist_failed(
        &mut self,
        flight_epoch: u64,
        returned_refresh: RefreshSecret,
        err_msg: String,
        now_mono: Instant,
        jitter_secs: u64,
    ) -> PersistFailAction {
        if flight_epoch != self.epoch {
            return PersistFailAction::OrphanRevoke {
                refresh: returned_refresh,
            };
        }
        self.restore_refresh_with_backoff(returned_refresh, err_msg, now_mono, jitter_secs);
        PersistFailAction::RestoredWithBackoff
    }

    fn restore_refresh_with_backoff(
        &mut self,
        refresh: RefreshSecret,
        err_msg: String,
        now_mono: Instant,
        jitter_secs: u64,
    ) {
        self.grant = match std::mem::replace(&mut self.grant, GrantState::Empty) {
            GrantState::Refreshing {
                access: Some(access),
                meta,
                ..
            } => GrantState::Active {
                access,
                meta,
                refresh: Some(refresh),
            },
            GrantState::Refreshing {
                access: None, meta, ..
            } => GrantState::Active {
                access: Arc::new(AccessSecret::new("")),
                meta: GrantMeta {
                    expires_at: None,
                    expires_mono: Some(now_mono),
                    lifetime_secs: Some(0),
                    ..meta
                },
                refresh: Some(refresh),
            },
            other => other,
        };
        let delay = BACKOFF_BASE_SECS
            .saturating_mul(1u64 << self.backoff_failures.min(6))
            .min(BACKOFF_MAX_SECS)
            .saturating_add(jitter_secs);
        self.backoff_failures = self.backoff_failures.saturating_add(1);
        self.backoff_until = Some(now_mono + Duration::from_secs(delay));
        self.last_error = Some(err_msg);
    }

    pub(crate) fn begin_revoke(&mut self) -> RevokeAction {
        debug_assert_eq!(
            decide(PolicyCell {
                freshness: Freshness::Missing,
                refresh_cap: RefreshCap::NoRefresh,
                client_kind: self.client_kind,
                reg_state: if self.registration.is_some() {
                    RegState::Present
                } else {
                    RegState::Absent
                },
                trigger: Trigger::Revoke,
            }),
            Decision::ClearGrantKeepStage12
        );
        self.epoch = self.epoch.wrapping_add(1);
        self.pending.clear();
        self.backoff_until = None;
        self.backoff_failures = 0;
        self.last_forced_refresh_at = None;
        self.last_error = None;

        let (access_to_revoke, refresh_to_revoke) =
            match std::mem::replace(&mut self.grant, GrantState::Empty) {
                GrantState::Empty => (None, None),
                GrantState::Active {
                    access, refresh, ..
                } => (Some(access), refresh),
                GrantState::Refreshing { access, .. } => (access, None),
            };
        RevokeAction {
            new_epoch: self.epoch,
            access_to_revoke,
            refresh_to_revoke,
            endpoints: self.endpoints.clone(),
            registration: self.registration.clone(),
        }
    }

    pub(crate) fn commit_handshake(
        &mut self,
        start_epoch: u64,
        endpoints: PinnedEndpoints,
        registration: Option<RegisteredClient>,
        tokens: TokenSet,
        now_mono: Instant,
        now_unix: u64,
    ) -> CommitResult {
        if start_epoch != self.epoch {
            return CommitResult::OrphanRevoke {
                access: tokens.access,
                refresh: tokens.refresh,
            };
        }
        self.epoch = self.epoch.wrapping_add(1);
        self.endpoints = Some(endpoints);
        if registration.is_some() {
            self.registration = registration;
        }
        let token_gen = self.alloc_gen();
        self.grant = GrantState::Active {
            access: Arc::new(tokens.access),
            meta: GrantMeta {
                expires_at: tokens.expires_in.map(|d| now_unix.saturating_add(d)),
                expires_mono: tokens.expires_in.map(|d| now_mono + Duration::from_secs(d)),
                lifetime_secs: tokens.expires_in,
                token_gen,
            },
            refresh: tokens.refresh,
        };
        self.backoff_until = None;
        self.backoff_failures = 0;
        self.last_forced_refresh_at = None;
        self.last_error = None;
        CommitResult::Published
    }
}

fn hash_str(h: &mut Sha256, s: &str) {
    h.update((s.len() as u64).to_be_bytes());
    h.update(s.as_bytes());
}

fn hash_opt(h: &mut Sha256, opt: Option<&str>) {
    match opt {
        None => h.update([0u8]),
        Some(s) => {
            h.update([1u8]);
            hash_str(h, s);
        }
    }
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub(crate) fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
    let bytes = raw.trim().as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (nibble(bytes[2 * i])? << 4) | nibble(bytes[2 * i + 1])?;
    }
    Some(out)
}

fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use tempfile::TempDir;

    fn sample_endpoints() -> PinnedEndpoints {
        PinnedEndpoints {
            issuer: Some("https://idp.example.com".into()),
            auth_url: OutboundUrl::parse("https://idp.example.com/authorize").unwrap(),
            token_url: OutboundUrl::parse("https://idp.example.com/token").unwrap(),
            revocation_url: Some(OutboundUrl::parse("https://idp.example.com/revoke").unwrap()),
            registration_url: Some(OutboundUrl::parse("https://idp.example.com/register").unwrap()),
            iss_response_supported: true,
            discovered: true,
        }
    }

    fn sample_reg() -> RegisteredClient {
        RegisteredClient {
            client_id: "dcr-client-1".into(),
            registered_at: 1_700_000_000,
            registration_endpoint: Some(
                OutboundUrl::parse("https://idp.example.com/register").unwrap(),
            ),
        }
    }

    fn mk_pending(state: &str, cookie: [u8; 32], birth_epoch: u64, exp: Instant) -> PendingEntry {
        PendingEntry {
            state: state.into(),
            flow_cookie_hash: cookie,
            pkce_verifier: PkceSecret::new("verifier-1234567890123456789012345678901234567"),
            endpoints: sample_endpoints(),
            registration: Some(sample_reg()),
            birth_epoch,
            expires_at: exp,
            redirect_uri: "https://auth.example.com/auth/callback/demo".into(),
        }
    }

    #[test]
    fn pending_table_non_destructive_and_capped() {
        let t0 = Instant::now();
        let mut table = PendingTable::default();
        let cookie_a = [0xAA; 32];
        let cookie_b = [0xBB; 32];

        table.insert(
            mk_pending("st-live", cookie_a, 0, t0 + Duration::from_secs(600)),
            t0,
        );
        assert_eq!(
            table
                .take_matching("st-wrong", &cookie_a, 0, t0)
                .unwrap_err(),
            PendingError::UnknownState
        );
        assert_eq!(table.len(), 1);
        assert_eq!(
            table
                .take_matching("st-live", &cookie_b, 0, t0)
                .unwrap_err(),
            PendingError::FlowCookieMismatch
        );
        assert_eq!(table.len(), 1);

        let taken = table.take_matching("st-live", &cookie_a, 0, t0).unwrap();
        assert_eq!(taken.state, "st-live");
        assert_eq!(table.len(), 0);
        assert_eq!(
            table
                .take_matching("st-live", &cookie_a, 0, t0)
                .unwrap_err(),
            PendingError::UnknownState
        );

        table.insert(
            mk_pending("expired", cookie_a, 0, t0 + Duration::from_secs(5)),
            t0,
        );
        for i in 0..MAX_PENDING_PER_CRED {
            table.insert(
                mk_pending(
                    &format!("live-{i}"),
                    cookie_a,
                    0,
                    t0 + Duration::from_secs(600),
                ),
                t0 + Duration::from_secs(10),
            );
        }
        assert_eq!(table.len(), MAX_PENDING_PER_CRED);
        table.insert(
            mk_pending("live-new", cookie_a, 0, t0 + Duration::from_secs(600)),
            t0 + Duration::from_secs(10),
        );
        assert_eq!(table.len(), MAX_PENDING_PER_CRED);
        assert_eq!(
            table
                .take_matching("live-0", &cookie_a, 0, t0 + Duration::from_secs(10))
                .unwrap_err(),
            PendingError::UnknownState
        );
        assert!(table
            .take_matching("live-1", &cookie_a, 0, t0 + Duration::from_secs(10))
            .is_ok());
    }

    #[test]
    fn vault_store_drops_unknown_and_mismatched_bindings() {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("vault");
        let id_keep = CredentialId::parse("keep").unwrap();
        let id_mismatch = CredentialId::parse("mismatch").unwrap();
        let id_unknown = CredentialId::parse("unknown").unwrap();

        let bindings1 = BTreeMap::from([
            (id_keep.clone(), [1u8; 32]),
            (id_mismatch.clone(), [2u8; 32]),
            (id_unknown.clone(), [3u8; 32]),
        ]);
        let mut store =
            VaultStore::open(&vault_dir, VaultKey::from_bytes([9u8; 32]), &bindings1).unwrap();
        for (id, b) in &bindings1 {
            store
                .save_record(
                    id,
                    StoredRecord {
                        binding: *b,
                        endpoints: Some(sample_endpoints()),
                        registration: Some(sample_reg()),
                        grant: Some(StoredGrant::snapshot_from(
                            &AccessSecret::new("acc"),
                            Some(&RefreshSecret::new("ref")),
                            Some(2_000_000_000),
                            Some(3600),
                        )),
                    },
                )
                .unwrap();
        }
        drop(store);

        let bindings2 = BTreeMap::from([
            (id_keep.clone(), [1u8; 32]),
            (id_mismatch.clone(), [0xFF; 32]),
        ]);
        let reopened =
            VaultStore::open(&vault_dir, VaultKey::from_bytes([9u8; 32]), &bindings2).unwrap();
        assert!(reopened.record(&id_keep).is_some());
        assert!(reopened.record(&id_mismatch).is_none());
        assert!(reopened.record(&id_unknown).is_none());
    }

    // -------------------------------------------------------------------------
    // Exhaustive BFS Model Checker + 5,000-step Deterministic Schedule Fuzzer
    // -------------------------------------------------------------------------

    #[derive(Clone, Debug)]
    struct InFlightRefresh {
        flight_epoch: u64,
        refresh_tag: u8,
    }
    #[derive(Clone, Debug)]
    struct PendingPersist {
        flight_epoch: u64,
        access_tag: u8,
        refresh_tag: u8,
        expires_in: u64,
    }
    #[derive(Clone, Debug)]
    struct InFlightHandshake {
        birth_epoch: u64,
        has_refresh: bool,
    }
    #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
    enum RelEpoch {
        None,
        Current,
        Stale,
    }

    #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
    struct CanonicalState {
        freshness: Freshness,
        refresh_cap: RefreshCap,
        stage12_present: bool,
        in_cooldown: bool,
        pending_count: u8,
        flight_current: bool,
        flight_stale: bool,
        persist: RelEpoch,
        hs_current: bool,
        hs_stale: bool,
        seen_gen_stale: bool,
    }

    struct ModelNode {
        slot: SlotState,
        t0: Instant,
        elapsed_secs: u64,
        now_unix: u64,
        flights: Vec<InFlightRefresh>,
        pending_persist: Option<PendingPersist>,
        handshakes: Vec<InFlightHandshake>,
        last_seen_gen: u64,
        next_tag: u8,
    }

    impl ModelNode {
        fn now_mono(&self) -> Instant {
            self.t0 + Duration::from_secs(self.elapsed_secs)
        }

        fn clone_node(&self) -> Self {
            let grant = match &self.slot.grant {
                GrantState::Empty => GrantState::Empty,
                GrantState::Active {
                    access,
                    meta,
                    refresh,
                } => GrantState::Active {
                    access: Arc::clone(access),
                    meta: *meta,
                    refresh: refresh.as_ref().map(|r| RefreshSecret::new(r.expose())),
                },
                GrantState::Refreshing {
                    access,
                    meta,
                    flight_epoch,
                } => GrantState::Refreshing {
                    access: access.clone(),
                    meta: *meta,
                    flight_epoch: *flight_epoch,
                },
            };
            let mut pending = PendingTable::default();
            for e in &self.slot.pending.entries {
                pending.entries.push_back(PendingEntry {
                    state: e.state.clone(),
                    flow_cookie_hash: e.flow_cookie_hash,
                    pkce_verifier: PkceSecret::new(e.pkce_verifier.expose()),
                    endpoints: e.endpoints.clone(),
                    registration: e.registration.clone(),
                    birth_epoch: e.birth_epoch,
                    expires_at: e.expires_at,
                    redirect_uri: e.redirect_uri.clone(),
                });
            }
            Self {
                slot: SlotState {
                    client_kind: self.slot.client_kind,
                    endpoints: self.slot.endpoints.clone(),
                    registration: self.slot.registration.clone(),
                    grant,
                    epoch: self.slot.epoch,
                    next_gen: self.slot.next_gen,
                    backoff_until: self.slot.backoff_until,
                    backoff_failures: self.slot.backoff_failures,
                    last_forced_refresh_at: self.slot.last_forced_refresh_at,
                    last_error: self.slot.last_error.clone(),
                    pending,
                },
                t0: self.t0,
                elapsed_secs: self.elapsed_secs,
                now_unix: self.now_unix,
                flights: self.flights.clone(),
                pending_persist: self.pending_persist.clone(),
                handshakes: self.handshakes.clone(),
                last_seen_gen: self.last_seen_gen,
                next_tag: self.next_tag,
            }
        }

        fn canonical_key(&self) -> CanonicalState {
            let now = self.now_mono();
            let cur = self.slot.epoch;
            CanonicalState {
                freshness: self.slot.freshness(now, 30),
                refresh_cap: self.slot.refresh_cap(now),
                stage12_present: self.slot.endpoints.is_some() && self.slot.registration.is_some(),
                in_cooldown: self.slot.last_forced_refresh_at.is_some_and(|t| {
                    now.saturating_duration_since(t)
                        < Duration::from_secs(FORCED_REFRESH_COOLDOWN_SECS)
                }),
                pending_count: self.slot.pending.len().min(2) as u8,
                flight_current: self.flights.iter().any(|f| f.flight_epoch == cur),
                flight_stale: self.flights.iter().any(|f| f.flight_epoch != cur),
                persist: match &self.pending_persist {
                    None => RelEpoch::None,
                    Some(p) if p.flight_epoch == cur => RelEpoch::Current,
                    Some(_) => RelEpoch::Stale,
                },
                hs_current: self.handshakes.iter().any(|h| h.birth_epoch == cur),
                hs_stale: self.handshakes.iter().any(|h| h.birth_epoch != cur),
                seen_gen_stale: self
                    .slot
                    .current_gen()
                    .is_some_and(|g| self.last_seen_gen != 0 && self.last_seen_gen != g),
            }
        }

        fn assert_invariants(&self) {
            let cur = self.slot.epoch;
            let cur_flights = self
                .flights
                .iter()
                .filter(|f| f.flight_epoch == cur)
                .count();
            let cur_persists = usize::from(
                self.pending_persist
                    .as_ref()
                    .is_some_and(|p| p.flight_epoch == cur),
            );
            assert!(cur_flights + cur_persists <= 1, "singleflight violated");
            match &self.slot.grant {
                GrantState::Refreshing { flight_epoch, .. } => {
                    assert_eq!(*flight_epoch, cur);
                    assert_eq!(cur_flights + cur_persists, 1);
                }
                GrantState::Empty | GrantState::Active { .. } => {
                    assert_eq!(cur_flights + cur_persists, 0)
                }
            }
            assert!(self.slot.endpoints.is_some() && self.slot.registration.is_some());
        }
    }

    #[test]
    fn bfs_exhaustive_model_check_all_invariants() {
        const MARGIN: u64 = 30;
        const LIFETIME: u64 = 60;
        let t0 = Instant::now();
        let mut init_slot = SlotState::new(ClientKind::DcrClient, Some(sample_endpoints()));
        init_slot.set_stage12(sample_endpoints(), Some(sample_reg()));

        let root = ModelNode {
            slot: init_slot,
            t0,
            elapsed_secs: 0,
            now_unix: 1_700_000_000,
            flights: Vec::new(),
            pending_persist: None,
            handshakes: Vec::new(),
            last_seen_gen: 0,
            next_tag: 1,
        };
        root.assert_invariants();

        let mut visited: HashSet<CanonicalState> = HashSet::from([root.canonical_key()]);
        let mut queue: VecDeque<ModelNode> = VecDeque::from([root]);
        let (mut transitions, mut orphan_ref, mut orphan_hs, mut persist_fails) = (0, 0, 0, 0);

        while let Some(node) = queue.pop_front() {
            let mut push = |next: ModelNode| {
                next.assert_invariants();
                transitions += 1;
                if visited.insert(next.canonical_key()) {
                    queue.push_back(next);
                }
            };

            // 1. Lease
            {
                let mut n = node.clone_node();
                let now = n.now_mono();
                let bad_fresh = matches!(
                    n.slot.freshness(now, MARGIN),
                    Freshness::Expired | Freshness::Missing
                );
                match n.slot.lease(now, MARGIN) {
                    LeaseAction::Serve { token_gen, .. } => {
                        assert!(!bad_fresh);
                        n.last_seen_gen = token_gen;
                    }
                    LeaseAction::ServeAndSpawn {
                        token_gen, flight, ..
                    } => {
                        assert!(!bad_fresh);
                        n.last_seen_gen = token_gen;
                        n.flights.push(InFlightRefresh {
                            flight_epoch: flight.flight_epoch,
                            refresh_tag: n.next_tag,
                        });
                        n.next_tag = n.next_tag.wrapping_add(1);
                    }
                    LeaseAction::SpawnAndWait(flight) => {
                        n.flights.push(InFlightRefresh {
                            flight_epoch: flight.flight_epoch,
                            refresh_tag: n.next_tag,
                        });
                        n.next_tag = n.next_tag.wrapping_add(1);
                    }
                    _ => {}
                }
                push(n);
            }

            // 2. Upstream401
            for &use_stale in &[false, true] {
                let Some(cur_gen) = node.slot.current_gen() else {
                    break;
                };
                let seen = if use_stale {
                    if node.last_seen_gen != 0 && node.last_seen_gen != cur_gen {
                        node.last_seen_gen
                    } else {
                        continue;
                    }
                } else {
                    cur_gen
                };
                let mut n = node.clone_node();
                let now = n.now_mono();
                if let Replay401Action::SpawnAndWait(flight) =
                    n.slot
                        .on_upstream_401(seen, now, MARGIN, FORCED_REFRESH_COOLDOWN_SECS)
                {
                    n.flights.push(InFlightRefresh {
                        flight_epoch: flight.flight_epoch,
                        refresh_tag: n.next_tag,
                    });
                    n.next_tag = n.next_tag.wrapping_add(1);
                }
                push(n);
            }

            // 3. Refresh HTTP done (Ok, InvalidGrant, Transient)
            for idx in 0..node.flights.len() {
                let is_stale = node.flights[idx].flight_epoch != node.slot.epoch;
                if node.pending_persist.is_none() || is_stale {
                    let mut n = node.clone_node();
                    let f = n.flights.remove(idx);
                    let now = n.now_mono();
                    let (pe, pg) = (n.slot.epoch, n.slot.current_gen());
                    let act = n.slot.on_refresh_http_done(
                        f.flight_epoch,
                        Ok(TokenSet {
                            access: AccessSecret::new(format!("a-{}", n.next_tag)),
                            refresh: Some(RefreshSecret::new(format!("r-{}", n.next_tag))),
                            expires_in: Some(LIFETIME),
                        }),
                        RefreshSecret::new(format!("o-{}", f.refresh_tag)),
                        now,
                        n.now_unix,
                        MARGIN,
                        0,
                    );
                    if is_stale {
                        assert!(matches!(act, RefreshPhase1Action::OrphanRevoke { .. }));
                        assert_eq!((n.slot.epoch, n.slot.current_gen()), (pe, pg));
                        orphan_ref += 1;
                    } else if let RefreshPhase1Action::PersistThenPublish(d) = act {
                        assert_eq!(n.slot.current_gen(), pg);
                        n.pending_persist = Some(PendingPersist {
                            flight_epoch: d.flight_epoch,
                            access_tag: n.next_tag,
                            refresh_tag: n.next_tag,
                            expires_in: LIFETIME,
                        });
                        n.next_tag = n.next_tag.wrapping_add(1);
                    } else {
                        panic!("expected PersistThenPublish");
                    }
                    push(n);
                }
                for is_invalid in [true, false] {
                    let mut n = node.clone_node();
                    let f = n.flights.remove(idx);
                    let now = n.now_mono();
                    let (pe, pg) = (n.slot.epoch, n.slot.current_gen());
                    let err = if is_invalid {
                        RefreshFailure::InvalidGrant("invalid_grant".into())
                    } else {
                        RefreshFailure::Transient("503".into())
                    };
                    let act = n.slot.on_refresh_http_done(
                        f.flight_epoch,
                        Err(err),
                        RefreshSecret::new("o"),
                        now,
                        n.now_unix,
                        MARGIN,
                        0,
                    );
                    if is_stale {
                        assert!(matches!(act, RefreshPhase1Action::Ignore));
                        assert_eq!((n.slot.epoch, n.slot.current_gen()), (pe, pg));
                    } else if is_invalid {
                        assert!(matches!(act, RefreshPhase1Action::PersistCleared(_)));
                        assert!(matches!(n.slot.grant, GrantState::Empty));
                    } else {
                        assert!(matches!(act, RefreshPhase1Action::TransientRecorded));
                        assert_eq!(n.slot.current_gen(), pg);
                        assert!(matches!(
                            n.slot.grant,
                            GrantState::Active {
                                refresh: Some(_),
                                ..
                            }
                        ));
                    }
                    push(n);
                }
            }

            // 4. PendingPersist (Ok / Fail)
            if let Some(pp) = node.pending_persist.clone() {
                let is_stale = pp.flight_epoch != node.slot.epoch;
                {
                    let mut n = node.clone_node();
                    let p = n.pending_persist.take().unwrap();
                    let now = n.now_mono();
                    let (pe, pg) = (n.slot.epoch, n.slot.current_gen());
                    let res = n.slot.commit_refresh_persisted(RefreshDraft {
                        flight_epoch: p.flight_epoch,
                        access: AccessSecret::new(format!("a-{}", p.access_tag)),
                        refresh: RefreshSecret::new(format!("r-{}", p.refresh_tag)),
                        expires_at: Some(n.now_unix + p.expires_in),
                        expires_mono: Some(now + Duration::from_secs(p.expires_in)),
                        lifetime_secs: Some(p.expires_in),
                        endpoints: Some(sample_endpoints()),
                        registration: Some(sample_reg()),
                    });
                    if is_stale {
                        assert!(matches!(res, CommitResult::OrphanRevoke { .. }));
                        assert_eq!((n.slot.epoch, n.slot.current_gen()), (pe, pg));
                        orphan_ref += 1;
                    } else {
                        assert!(matches!(res, CommitResult::Published));
                        assert_ne!(n.slot.current_gen(), pg);
                    }
                    push(n);
                }
                {
                    let mut n = node.clone_node();
                    let p = n.pending_persist.take().unwrap();
                    let now = n.now_mono();
                    let pg = n.slot.current_gen();
                    let pa = n.slot.current_access().map(|(a, _)| a.expose().to_string());
                    let res = n.slot.commit_refresh_persist_failed(
                        p.flight_epoch,
                        RefreshSecret::new("r"),
                        "disk full".into(),
                        now,
                        0,
                    );
                    persist_fails += 1;
                    if is_stale {
                        assert!(matches!(res, PersistFailAction::OrphanRevoke { .. }));
                    } else {
                        assert!(matches!(res, PersistFailAction::RestoredWithBackoff));
                        assert_eq!(n.slot.current_gen(), pg);
                        assert_eq!(
                            n.slot.current_access().map(|(a, _)| a.expose().to_string()),
                            pa
                        );
                    }
                    push(n);
                }
            }

            // 5. HandshakeStart (verifies non-destructive wrong state/cookie)
            if node.handshakes.len() < 2 {
                for &has_refresh in &[true, false] {
                    let mut n = node.clone_node();
                    let now = n.now_mono();
                    let st = format!("st-{}", n.next_tag);
                    n.next_tag = n.next_tag.wrapping_add(1);
                    let birth = n.slot.epoch;
                    n.slot.pending.insert(
                        mk_pending(&st, [0x42; 32], birth, now + Duration::from_secs(600)),
                        now,
                    );
                    let len = n.slot.pending.len();
                    assert_eq!(
                        n.slot
                            .pending
                            .take_matching("wrong", &[0x42; 32], birth, now)
                            .unwrap_err(),
                        PendingError::UnknownState
                    );
                    assert_eq!(
                        n.slot
                            .pending
                            .take_matching(&st, &[0x99; 32], birth, now)
                            .unwrap_err(),
                        PendingError::FlowCookieMismatch
                    );
                    assert_eq!(n.slot.pending.len(), len);
                    n.handshakes.push(InFlightHandshake {
                        birth_epoch: birth,
                        has_refresh,
                    });
                    push(n);
                }
            }

            // 6. HandshakeCommit
            for idx in 0..node.handshakes.len() {
                let mut n = node.clone_node();
                let hs = n.handshakes.remove(idx);
                let is_stale = hs.birth_epoch != n.slot.epoch;
                let now = n.now_mono();
                let (pe, pg) = (n.slot.epoch, n.slot.current_gen());
                let res = n.slot.commit_handshake(
                    hs.birth_epoch,
                    sample_endpoints(),
                    Some(sample_reg()),
                    TokenSet {
                        access: AccessSecret::new(format!("h-{}", n.next_tag)),
                        refresh: hs.has_refresh.then(|| RefreshSecret::new("hr")),
                        expires_in: Some(LIFETIME),
                    },
                    now,
                    n.now_unix,
                );
                n.next_tag = n.next_tag.wrapping_add(1);
                if is_stale {
                    assert!(matches!(res, CommitResult::OrphanRevoke { .. }));
                    assert_eq!((n.slot.epoch, n.slot.current_gen()), (pe, pg));
                    orphan_hs += 1;
                } else {
                    assert!(matches!(res, CommitResult::Published));
                    assert_eq!(n.slot.epoch, pe + 1);
                }
                push(n);
            }

            // 7. Revoke & 8. Tick
            {
                let mut n = node.clone_node();
                let pe = n.slot.epoch;
                assert_eq!(n.slot.begin_revoke().new_epoch, pe + 1);
                assert!(matches!(n.slot.grant, GrantState::Empty));
                assert_eq!(n.slot.pending.len(), 0);
                push(n);
            }
            for &delta in &[31u64, 310u64] {
                let mut n = node.clone_node();
                n.elapsed_secs = n.elapsed_secs.saturating_add(delta);
                n.now_unix = n.now_unix.saturating_add(delta);
                push(n);
            }
        }

        assert!(visited.len() > 200);
        assert!(orphan_ref > 0 && orphan_hs > 0 && persist_fails > 0);
        eprintln!(
            "BFS_REPORT reachable_states={} transitions={} orphan_refresh_revokes={} orphan_handshake_revokes={} persist_failures={}",
            visited.len(), transitions, orphan_ref, orphan_hs, persist_fails
        );
    }

    #[test]
    fn deterministic_5000_step_randomized_schedule_fuzzer() {
        const MARGIN: u64 = 30;
        const LIFETIME: u64 = 60;
        let t0 = Instant::now();
        let mut init_slot = SlotState::new(ClientKind::DcrClient, Some(sample_endpoints()));
        init_slot.set_stage12(sample_endpoints(), Some(sample_reg()));
        let mut node = ModelNode {
            slot: init_slot,
            t0,
            elapsed_secs: 0,
            now_unix: 1_700_000_000,
            flights: Vec::new(),
            pending_persist: None,
            handshakes: Vec::new(),
            last_seen_gen: 0,
            next_tag: 1,
        };
        let mut rng: u64 = 0xD1B5_4A32_D192_ED03;
        let mut next_u64 = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        for step in 0..5_000 {
            let now = node.now_mono();
            match next_u64() % 10 {
                0 | 1 => {
                    let bad = matches!(
                        node.slot.freshness(now, MARGIN),
                        Freshness::Expired | Freshness::Missing
                    );
                    match node.slot.lease(now, MARGIN) {
                        LeaseAction::Serve { token_gen, .. } => {
                            assert!(!bad);
                            node.last_seen_gen = token_gen;
                        }
                        LeaseAction::ServeAndSpawn {
                            token_gen, flight, ..
                        } => {
                            assert!(!bad);
                            node.last_seen_gen = token_gen;
                            node.flights.push(InFlightRefresh {
                                flight_epoch: flight.flight_epoch,
                                refresh_tag: node.next_tag,
                            });
                            node.next_tag = node.next_tag.wrapping_add(1);
                        }
                        LeaseAction::SpawnAndWait(flight) => {
                            node.flights.push(InFlightRefresh {
                                flight_epoch: flight.flight_epoch,
                                refresh_tag: node.next_tag,
                            });
                            node.next_tag = node.next_tag.wrapping_add(1);
                        }
                        _ => {}
                    }
                }
                2 => {
                    if let Some(cur) = node.slot.current_gen() {
                        let seen = if next_u64() % 2 == 0 && node.last_seen_gen != 0 {
                            node.last_seen_gen
                        } else {
                            cur
                        };
                        if let Replay401Action::SpawnAndWait(flight) = node.slot.on_upstream_401(
                            seen,
                            now,
                            MARGIN,
                            FORCED_REFRESH_COOLDOWN_SECS,
                        ) {
                            node.flights.push(InFlightRefresh {
                                flight_epoch: flight.flight_epoch,
                                refresh_tag: node.next_tag,
                            });
                            node.next_tag = node.next_tag.wrapping_add(1);
                        }
                    }
                }
                3 | 4 => {
                    if !node.flights.is_empty() {
                        let idx = (next_u64() as usize) % node.flights.len();
                        let f = node.flights.remove(idx);
                        let outcome = match next_u64() % 3 {
                            0 => Ok(TokenSet {
                                access: AccessSecret::new(format!("f-{step}")),
                                refresh: (next_u64() % 2 == 0).then(|| RefreshSecret::new("fr")),
                                expires_in: Some(LIFETIME),
                            }),
                            1 => Err(RefreshFailure::InvalidGrant("invalid_grant".into())),
                            _ => Err(RefreshFailure::Transient("timeout".into())),
                        };
                        let pg = node.slot.current_gen();
                        let act = node.slot.on_refresh_http_done(
                            f.flight_epoch,
                            outcome,
                            RefreshSecret::new("old"),
                            now,
                            node.now_unix,
                            MARGIN,
                            next_u64() % 4,
                        );
                        if let RefreshPhase1Action::PersistThenPublish(d) = act {
                            assert_eq!(node.slot.current_gen(), pg);
                            node.pending_persist = Some(PendingPersist {
                                flight_epoch: d.flight_epoch,
                                access_tag: node.next_tag,
                                refresh_tag: node.next_tag,
                                expires_in: LIFETIME,
                            });
                            node.next_tag = node.next_tag.wrapping_add(1);
                        }
                    }
                }
                5 => {
                    if let Some(p) = node.pending_persist.take() {
                        let pg = node.slot.current_gen();
                        if next_u64() % 3 == 0 {
                            let _ = node.slot.commit_refresh_persist_failed(
                                p.flight_epoch,
                                RefreshSecret::new("r"),
                                "io".into(),
                                now,
                                0,
                            );
                            assert_eq!(node.slot.current_gen(), pg);
                        } else {
                            let _ = node.slot.commit_refresh_persisted(RefreshDraft {
                                flight_epoch: p.flight_epoch,
                                access: AccessSecret::new("a"),
                                refresh: RefreshSecret::new("r"),
                                expires_at: Some(node.now_unix + p.expires_in),
                                expires_mono: Some(now + Duration::from_secs(p.expires_in)),
                                lifetime_secs: Some(p.expires_in),
                                endpoints: Some(sample_endpoints()),
                                registration: Some(sample_reg()),
                            });
                        }
                    }
                }
                6 => {
                    if node.handshakes.len() < 4 {
                        let birth = node.slot.epoch;
                        let st = format!("fuzz-{step}");
                        node.slot.pending.insert(
                            mk_pending(&st, [0x11; 32], birth, now + Duration::from_secs(300)),
                            now,
                        );
                        let len = node.slot.pending.len();
                        assert!(node
                            .slot
                            .pending
                            .take_matching(&st, &[0x22; 32], birth, now)
                            .is_err());
                        assert_eq!(node.slot.pending.len(), len);
                        node.handshakes.push(InFlightHandshake {
                            birth_epoch: birth,
                            has_refresh: next_u64() % 4 != 0,
                        });
                    }
                }
                7 => {
                    if !node.handshakes.is_empty() {
                        let idx = (next_u64() as usize) % node.handshakes.len();
                        let hs = node.handshakes.remove(idx);
                        let stale = hs.birth_epoch != node.slot.epoch;
                        let pg = node.slot.current_gen();
                        let act = node.slot.commit_handshake(
                            hs.birth_epoch,
                            sample_endpoints(),
                            Some(sample_reg()),
                            TokenSet {
                                access: AccessSecret::new("h"),
                                refresh: hs.has_refresh.then(|| RefreshSecret::new("hr")),
                                expires_in: Some(LIFETIME),
                            },
                            now,
                            node.now_unix,
                        );
                        if stale {
                            assert!(matches!(act, CommitResult::OrphanRevoke { .. }));
                            assert_eq!(node.slot.current_gen(), pg);
                        }
                    }
                }
                8 => {
                    let _ = node.slot.begin_revoke();
                    assert!(matches!(node.slot.grant, GrantState::Empty));
                }
                _ => {
                    let dt = (next_u64() % 120) + 1;
                    node.elapsed_secs += dt;
                    node.now_unix += dt;
                }
            }
            node.assert_invariants();
        }
    }
}
