//! Compile-time model-checked finite decision table for OAuth grant lifecycle.
//!
//! Every combination of the 5 finite axes (`4 * 4 * 2 * 2 * 6 = 384` cells) is
//! exhaustively verified at compile time by the `const _: () = { ... };` proof
//! block below. Violating any theorem P1–P7 fails compilation.

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Freshness {
    Missing,
    Fresh,
    Stale,
    Expired,
}

impl Freshness {
    pub const ALL: [Self; 4] = [Self::Missing, Self::Fresh, Self::Stale, Self::Expired];
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum RefreshCap {
    NoRefresh,
    HasRefresh,
    InFlight,
    Backoff,
}

impl RefreshCap {
    pub const ALL: [Self; 4] = [
        Self::NoRefresh,
        Self::HasRefresh,
        Self::InFlight,
        Self::Backoff,
    ];
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ClientKind {
    StaticClient,
    DcrClient,
}

impl ClientKind {
    pub const ALL: [Self; 2] = [Self::StaticClient, Self::DcrClient];
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum RegState {
    Absent,
    Present,
}

impl RegState {
    pub const ALL: [Self; 2] = [Self::Absent, Self::Present];
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Trigger {
    Lease,
    Upstream401Fresh,
    Upstream401StaleGen,
    InvalidGrant,
    TransientRefreshErr,
    Revoke,
}

impl Trigger {
    pub const ALL: [Self; 6] = [
        Self::Lease,
        Self::Upstream401Fresh,
        Self::Upstream401StaleGen,
        Self::InvalidGrant,
        Self::TransientRefreshErr,
        Self::Revoke,
    ];
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Decision {
    Serve,
    ServeAndSpawnRefresh,
    SpawnAndWait,
    JoinFlight,
    NeedsLogin,
    RetryWithNewGen,
    Reject502,
    ClearGrantKeepStage12,
    RecordTransientKeepGrant,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct PolicyCell {
    pub freshness: Freshness,
    pub refresh_cap: RefreshCap,
    pub client_kind: ClientKind,
    pub reg_state: RegState,
    pub trigger: Trigger,
}

impl PolicyCell {
    /// Total number of cells in the finite policy state space (`384`).
    pub const fn all_count() -> usize {
        Freshness::ALL.len()
            * RefreshCap::ALL.len()
            * ClientKind::ALL.len()
            * RegState::ALL.len()
            * Trigger::ALL.len()
    }
}

/// Total, pure decision function over the finite OAuth grant policy table.
pub const fn decide(c: PolicyCell) -> Decision {
    match c.trigger {
        Trigger::Revoke | Trigger::InvalidGrant => Decision::ClearGrantKeepStage12,
        Trigger::TransientRefreshErr => Decision::RecordTransientKeepGrant,
        Trigger::Lease => match (c.freshness, c.refresh_cap) {
            (Freshness::Missing, _) => Decision::NeedsLogin,
            (Freshness::Fresh, _) => Decision::Serve,
            (Freshness::Stale, RefreshCap::HasRefresh) => Decision::ServeAndSpawnRefresh,
            (
                Freshness::Stale,
                RefreshCap::NoRefresh | RefreshCap::InFlight | RefreshCap::Backoff,
            ) => Decision::Serve,
            (Freshness::Expired, RefreshCap::NoRefresh) => Decision::NeedsLogin,
            (Freshness::Expired, RefreshCap::HasRefresh) => Decision::SpawnAndWait,
            (Freshness::Expired, RefreshCap::InFlight) => Decision::JoinFlight,
            (Freshness::Expired, RefreshCap::Backoff) => Decision::Reject502,
        },
        Trigger::Upstream401StaleGen => match (c.freshness, c.refresh_cap) {
            (Freshness::Fresh | Freshness::Stale, _) => Decision::RetryWithNewGen,
            (Freshness::Missing, _) => Decision::NeedsLogin,
            (Freshness::Expired, RefreshCap::NoRefresh) => Decision::NeedsLogin,
            (Freshness::Expired, RefreshCap::HasRefresh) => Decision::SpawnAndWait,
            (Freshness::Expired, RefreshCap::InFlight) => Decision::JoinFlight,
            (Freshness::Expired, RefreshCap::Backoff) => Decision::Reject502,
        },
        Trigger::Upstream401Fresh => match (c.freshness, c.refresh_cap) {
            (Freshness::Missing, _) => Decision::NeedsLogin,
            (Freshness::Fresh | Freshness::Stale | Freshness::Expired, RefreshCap::NoRefresh) => {
                Decision::NeedsLogin
            }
            (Freshness::Fresh | Freshness::Stale | Freshness::Expired, RefreshCap::HasRefresh) => {
                Decision::SpawnAndWait
            }
            (Freshness::Fresh | Freshness::Stale | Freshness::Expired, RefreshCap::InFlight) => {
                Decision::JoinFlight
            }
            (Freshness::Fresh | Freshness::Stale | Freshness::Expired, RefreshCap::Backoff) => {
                Decision::Reject502
            }
        },
    }
}

// Exhaustive compile-time model checker over all 384 policy cells.
const _: () = {
    let mut checked = 0usize;

    let mut fi = 0;
    while fi < Freshness::ALL.len() {
        let freshness = Freshness::ALL[fi];
        let mut ri = 0;
        while ri < RefreshCap::ALL.len() {
            let refresh_cap = RefreshCap::ALL[ri];
            let mut ci = 0;
            while ci < ClientKind::ALL.len() {
                let client_kind = ClientKind::ALL[ci];
                let mut gi = 0;
                while gi < RegState::ALL.len() {
                    let reg_state = RegState::ALL[gi];
                    let mut ti = 0;
                    while ti < Trigger::ALL.len() {
                        let trigger = Trigger::ALL[ti];
                        let cell = PolicyCell {
                            freshness,
                            refresh_cap,
                            client_kind,
                            reg_state,
                            trigger,
                        };
                        let d = decide(cell);
                        checked += 1;

                        // Theorem P1: Expired or Missing NEVER produces Serve or ServeAndSpawnRefresh.
                        if matches!(freshness, Freshness::Expired | Freshness::Missing) {
                            assert!(!matches!(
                                d,
                                Decision::Serve | Decision::ServeAndSpawnRefresh
                            ));
                        }

                        // Theorem P2: Revoke and InvalidGrant ALWAYS produce ClearGrantKeepStage12
                        // identically regardless of ClientKind or RegState.
                        if matches!(trigger, Trigger::Revoke | Trigger::InvalidGrant) {
                            assert!(matches!(d, Decision::ClearGrantKeepStage12));
                            let d_revoke = decide(PolicyCell {
                                trigger: Trigger::Revoke,
                                ..cell
                            });
                            let d_invalid = decide(PolicyCell {
                                trigger: Trigger::InvalidGrant,
                                ..cell
                            });
                            assert!(d_revoke as u8 == d_invalid as u8);
                        }

                        // Theorem P3: InFlight NEVER spawns a second refresh; on Lease it
                        // returns Serve (Fresh/Stale), JoinFlight (Expired), or NeedsLogin (Missing).
                        if matches!(refresh_cap, RefreshCap::InFlight) {
                            assert!(!matches!(
                                d,
                                Decision::SpawnAndWait | Decision::ServeAndSpawnRefresh
                            ));
                            if matches!(trigger, Trigger::Lease) {
                                match freshness {
                                    Freshness::Fresh | Freshness::Stale => {
                                        assert!(matches!(d, Decision::Serve));
                                    }
                                    Freshness::Expired => {
                                        assert!(matches!(d, Decision::JoinFlight));
                                    }
                                    Freshness::Missing => {
                                        assert!(matches!(d, Decision::NeedsLogin));
                                    }
                                }
                            }
                        }

                        // Theorem P4: NoRefresh NEVER emits SpawnAndWait or ServeAndSpawnRefresh.
                        if matches!(refresh_cap, RefreshCap::NoRefresh) {
                            assert!(!matches!(
                                d,
                                Decision::SpawnAndWait | Decision::ServeAndSpawnRefresh
                            ));
                        }

                        // Theorem P5: TransientRefreshErr NEVER clears a Fresh or Stale grant.
                        if matches!(trigger, Trigger::TransientRefreshErr) {
                            assert!(!matches!(d, Decision::ClearGrantKeepStage12));
                            assert!(matches!(d, Decision::RecordTransientKeepGrant));
                        }

                        // Theorem P6: Upstream401StaleGen ALWAYS retries with the newer generation
                        // when Fresh/Stale instead of spawning a redundant refresh.
                        if matches!(trigger, Trigger::Upstream401StaleGen)
                            && matches!(freshness, Freshness::Fresh | Freshness::Stale)
                        {
                            assert!(matches!(d, Decision::RetryWithNewGen));
                        }

                        // Theorem P7: Backoff NEVER spawns a refresh during cooldown
                        // (on Lease: Serve if Fresh/Stale, NeedsLogin/Reject502 otherwise).
                        if matches!(refresh_cap, RefreshCap::Backoff) {
                            assert!(!matches!(
                                d,
                                Decision::SpawnAndWait | Decision::ServeAndSpawnRefresh
                            ));
                            if matches!(trigger, Trigger::Lease) {
                                match freshness {
                                    Freshness::Fresh | Freshness::Stale => {
                                        assert!(matches!(d, Decision::Serve));
                                    }
                                    Freshness::Missing => {
                                        assert!(matches!(d, Decision::NeedsLogin));
                                    }
                                    Freshness::Expired => {
                                        assert!(matches!(d, Decision::Reject502));
                                    }
                                }
                            }
                        }

                        ti += 1;
                    }
                    gi += 1;
                }
                ci += 1;
            }
            ri += 1;
        }
        fi += 1;
    }

    assert!(checked == PolicyCell::all_count());
    assert!(checked == 384);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_space_size_is_384() {
        assert_eq!(PolicyCell::all_count(), 384);
    }

    #[test]
    fn spot_check_critical_transitions() {
        let base = PolicyCell {
            freshness: Freshness::Stale,
            refresh_cap: RefreshCap::HasRefresh,
            client_kind: ClientKind::DcrClient,
            reg_state: RegState::Present,
            trigger: Trigger::Lease,
        };
        assert_eq!(decide(base), Decision::ServeAndSpawnRefresh);

        assert_eq!(
            decide(PolicyCell {
                refresh_cap: RefreshCap::InFlight,
                ..base
            }),
            Decision::Serve
        );
        assert_eq!(
            decide(PolicyCell {
                freshness: Freshness::Expired,
                refresh_cap: RefreshCap::InFlight,
                ..base
            }),
            Decision::JoinFlight
        );
        assert_eq!(
            decide(PolicyCell {
                freshness: Freshness::Fresh,
                trigger: Trigger::Upstream401Fresh,
                ..base
            }),
            Decision::SpawnAndWait
        );
        assert_eq!(
            decide(PolicyCell {
                freshness: Freshness::Fresh,
                trigger: Trigger::Upstream401StaleGen,
                ..base
            }),
            Decision::RetryWithNewGen
        );
        assert_eq!(
            decide(PolicyCell {
                trigger: Trigger::Revoke,
                ..base
            }),
            Decision::ClearGrantKeepStage12
        );
        assert_eq!(
            decide(PolicyCell {
                trigger: Trigger::InvalidGrant,
                ..base
            }),
            Decision::ClearGrantKeepStage12
        );
    }

    #[test]
    fn dcr_and_static_behave_identically_across_all_cells() {
        for &freshness in &Freshness::ALL {
            for &refresh_cap in &RefreshCap::ALL {
                for &trigger in &Trigger::ALL {
                    let ref_d = decide(PolicyCell {
                        freshness,
                        refresh_cap,
                        client_kind: ClientKind::StaticClient,
                        reg_state: RegState::Absent,
                        trigger,
                    });
                    for &client_kind in &ClientKind::ALL {
                        for &reg_state in &RegState::ALL {
                            assert_eq!(
                                decide(PolicyCell {
                                    freshness,
                                    refresh_cap,
                                    client_kind,
                                    reg_state,
                                    trigger,
                                }),
                                ref_d
                            );
                        }
                    }
                }
            }
        }
    }
}
