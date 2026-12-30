//! Deterministic Wi-Fi 6 (`nl80211`) scan, profile, and association state machine.

use std::collections::BTreeMap;

use kest_pal::{Clock, Storage};
use kest_proto::{Error, Result};
use kest_state::{OwnedStateValue, StateStore};

use crate::types::{MacAddr, WifiState};

pub const MAX_SSID_LEN: usize = 32;
pub const MAX_WIFI_PROFILES: usize = 32;

/// Supported Wi-Fi security suites (Intel AX201/AX210 Wi-Fi 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WifiSecurity {
    Open,
    Wpa2Psk,
    Wpa3Sae,
}

/// Saved Wi-Fi network profile (credentials stored separately; never logged in `Debug`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WifiProfile {
    pub ssid: String,
    pub security: WifiSecurity,
    pub auto_connect: bool,
}

impl WifiProfile {
    pub fn new(
        ssid: impl Into<String>,
        security: WifiSecurity,
        auto_connect: bool,
    ) -> Result<Self> {
        let ssid = ssid.into();
        validate_ssid(&ssid)?;
        Ok(Self {
            ssid,
            security,
            auto_connect,
        })
    }
}

/// Single observed AP from a Wi-Fi scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WifiScanResult {
    pub ssid: String,
    pub bssid: MacAddr,
    pub signal_dbm: i8,
    pub freq_mhz: u32,
    pub security: WifiSecurity,
}

pub fn validate_ssid(ssid: &str) -> Result<()> {
    if ssid.is_empty() || ssid.len() > MAX_SSID_LEN || ssid.as_bytes().contains(&0) {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

/// Deterministic Wi-Fi 6 profile and association manager.
#[derive(Clone, Debug, Default)]
pub struct WifiManager {
    state: WifiState,
    profiles: BTreeMap<String, WifiProfile>,
    last_scan: Vec<WifiScanResult>,
}

impl WifiManager {
    pub fn new() -> Self {
        Self {
            state: WifiState::Disconnected,
            profiles: BTreeMap::new(),
            last_scan: Vec::new(),
        }
    }

    pub fn state(&self) -> &WifiState {
        &self.state
    }

    pub fn profiles(&self) -> Vec<&WifiProfile> {
        self.profiles.values().collect()
    }

    pub fn last_scan(&self) -> &[WifiScanResult] {
        &self.last_scan
    }

    pub fn add_profile(&mut self, profile: WifiProfile) -> Result<()> {
        validate_ssid(&profile.ssid)?;
        if self.profiles.len() >= MAX_WIFI_PROFILES && !self.profiles.contains_key(&profile.ssid) {
            return Err(Error::WouldBlock);
        }
        self.profiles.insert(profile.ssid.clone(), profile);
        Ok(())
    }

    pub fn remove_profile(&mut self, ssid: &str) -> Result<()> {
        self.profiles
            .remove(ssid)
            .map(|_| ())
            .ok_or(Error::NotFound)
    }

    /// Record scan results and return the strongest matching auto-connect SSID if disconnected.
    pub fn ingest_scan(&mut self, results: Vec<WifiScanResult>) -> Option<String> {
        self.last_scan = results;
        if !matches!(self.state, WifiState::Disconnected | WifiState::Scanning) {
            return None;
        }
        self.last_scan
            .iter()
            .filter(|ap| {
                self.profiles
                    .get(&ap.ssid)
                    .is_some_and(|p| p.auto_connect && p.security == ap.security)
            })
            .max_by_key(|ap| ap.signal_dbm)
            .map(|ap| ap.ssid.clone())
    }

    /// Begin associating with `ssid` (must exist in saved profiles and latest scan).
    pub fn connect(&mut self, ssid: &str) -> Result<()> {
        validate_ssid(ssid)?;
        let profile = self.profiles.get(ssid).ok_or(Error::NotFound)?;
        let best = self
            .last_scan
            .iter()
            .filter(|ap| ap.ssid == ssid && ap.security == profile.security)
            .max_by_key(|ap| ap.signal_dbm)
            .ok_or(Error::Unavailable)?;
        self.state = WifiState::Connected {
            ssid: best.ssid.clone(),
            signal_dbm: best.signal_dbm,
        };
        Ok(())
    }

    /// Disconnect from the active AP.
    pub fn disconnect(&mut self) {
        self.state = WifiState::Disconnected;
    }

    /// Publish Wi-Fi state into `kest-state` in a single atomic transaction.
    pub fn publish_state<P: Storage + Clock>(
        &self,
        pal: &mut P,
        store: &mut StateStore,
    ) -> Result<()> {
        let mut tx = store.begin();
        match &self.state {
            WifiState::Connected { ssid, signal_dbm } => {
                tx.set("net.wifi.state", OwnedStateValue::text("connected")?)?;
                tx.set("net.wifi.ssid", OwnedStateValue::text(ssid.clone())?)?;
                tx.set(
                    "net.wifi.signal_dbm",
                    OwnedStateValue::Int(i64::from(*signal_dbm)),
                )?;
            }
            WifiState::Associating { ssid } => {
                tx.set("net.wifi.state", OwnedStateValue::text("associating")?)?;
                tx.set("net.wifi.ssid", OwnedStateValue::text(ssid.clone())?)?;
                tx.delete("net.wifi.signal_dbm")?;
            }
            WifiState::Scanning => {
                tx.set("net.wifi.state", OwnedStateValue::text("scanning")?)?;
                tx.delete("net.wifi.ssid")?;
                tx.delete("net.wifi.signal_dbm")?;
            }
            WifiState::Disconnected => {
                tx.set("net.wifi.state", OwnedStateValue::text("disconnected")?)?;
                tx.delete("net.wifi.ssid")?;
                tx.delete("net.wifi.signal_dbm")?;
            }
            WifiState::Unavailable => {
                tx.set("net.wifi.state", OwnedStateValue::text("unavailable")?)?;
                tx.delete("net.wifi.ssid")?;
                tx.delete("net.wifi.signal_dbm")?;
            }
        }
        let _ = store.commit(pal, tx)?;
        Ok(())
    }
}
