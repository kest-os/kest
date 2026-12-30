//! Least-privilege capability broker, sandboxed launcher, and negative escape probe library.
//!
//! Broker and launcher interact with OS facilities strictly through `kest-pal` traits (`Clock`,
//! `Process`) with `#![forbid(unsafe_code)]` and zero third-party crates. `probe` is a pure-safe
//! guest-side escape probe module intended to execute inside sandboxed child processes, verifying
//! namespace isolation through `kest-pal::Sandbox::current_namespaces`.

#![forbid(unsafe_code)]

pub mod audit;
pub mod broker;
pub mod launcher;
pub mod policy;
pub mod probe;

pub use audit::{
    AuditAction, AuditEntry, AuditRing, DEFAULT_AUDIT_CAPACITY, MAX_AUDIT_CAPACITY,
    MIN_AUDIT_CAPACITY,
};
pub use broker::{CapBroker, MAX_ACTIVE_LEASES, MAX_DELEGATION_DEPTH, MAX_REVOKED_TOMBSTONES};
pub use launcher::{LaunchOptions, spawn_sandboxed, spawn_sandboxed_with_options};
pub use policy::{
    AppId, LeaseId, MAX_APP_ID_LEN, ProfileSpec, app_data_profile, normalize_policy,
    policy_is_subset, readonly_service_profile, sandbox_empty_profile,
};
pub use probe::{
    PROBE_WIRE_MAGIC, ProbeConfig, ProbeOutcome, ProbeReport, ProbeStatus, REQUIRED_PROBES,
    run_escape_probes,
};
