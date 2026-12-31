//! Local persistence for saved routers and TOFU TLS certificate SHA-256 pins.
//!
//! By design, **passwords are never written to disk**. Only endpoint metadata,
//! username, group/notes, and pinned SHA-256 server certificate fingerprints are stored.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedRouter {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    pub username: String,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub note: String,
}

impl SavedRouter {
    pub fn endpoint_key(&self) -> String {
        format!("{}:{}", self.host.trim(), self.port)
    }

    pub fn base_url(&self) -> String {
        let scheme = if self.use_tls { "https" } else { "http" };
        let host = self.host.trim();
        if host.contains(':') && !host.starts_with('[') {
            format!("{scheme}://[{host}]:{}", self.port)
        } else {
            format!("{scheme}://{host}:{}", self.port)
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeskStore {
    #[serde(default)]
    pub routers: Vec<SavedRouter>,
    /// Map of `"host:port"` -> lowercase hex SHA-256 fingerprint of pinned server cert.
    #[serde(default)]
    pub tls_pins: BTreeMap<String, String>,
}

impl DeskStore {
    pub fn config_path() -> Option<PathBuf> {
        dirs::config_dir().map(|d| d.join("openros-desk").join("config.json"))
    }

    pub fn load() -> Self {
        let Some(path) = Self::config_path() else {
            return Self::default();
        };
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save(&self) -> Result<(), String> {
        let path = Self::config_path().ok_or_else(|| "config directory unavailable".to_string())?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create config dir failed: {e}"))?;
        }
        let body =
            serde_json::to_string_pretty(self).map_err(|e| format!("serialize failed: {e}"))?;
        fs::write(&path, body).map_err(|e| format!("write config failed: {e}"))?;
        Ok(())
    }

    pub fn upsert_router(&mut self, router: SavedRouter) {
        let key = router.endpoint_key();
        if let Some(existing) = self.routers.iter_mut().find(|r| r.endpoint_key() == key) {
            *existing = router;
        } else {
            self.routers.push(router);
        }
    }

    pub fn remove_router(&mut self, endpoint_key: &str) {
        self.routers.retain(|r| r.endpoint_key() != endpoint_key);
    }

    pub fn pin_fingerprint(&mut self, endpoint_key: &str, sha256_hex: &str) {
        self.tls_pins
            .insert(endpoint_key.to_string(), sha256_hex.to_ascii_lowercase());
    }

    pub fn pinned_fingerprint(&self, endpoint_key: &str) -> Option<&str> {
        self.tls_pins.get(endpoint_key).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_router_base_url_handles_ipv4_and_ipv6() {
        let r4 = SavedRouter {
            name: "Core".into(),
            host: "192.168.88.1".into(),
            port: 443,
            use_tls: true,
            username: "admin".into(),
            group: "POP".into(),
            note: String::new(),
        };
        assert_eq!(r4.base_url(), "https://192.168.88.1:443");

        let r6 = SavedRouter {
            host: "fe80::1".into(),
            use_tls: false,
            port: 80,
            ..r4
        };
        assert_eq!(r6.base_url(), "http://[fe80::1]:80");
    }

    #[test]
    fn store_round_trips_without_password_field() {
        let mut store = DeskStore::default();
        store.upsert_router(SavedRouter {
            name: "Edge".into(),
            host: "10.0.0.1".into(),
            port: 443,
            use_tls: true,
            username: "dionipe".into(),
            group: "Core".into(),
            note: "Main gateway".into(),
        });
        store.pin_fingerprint("10.0.0.1:443", "ABCDEF");

        let json = serde_json::to_string(&store).expect("serialize");
        assert!(!json.contains("password"));

        let parsed: DeskStore = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed.routers.len(), 1);
        assert_eq!(parsed.pinned_fingerprint("10.0.0.1:443"), Some("abcdef"));
    }
}
