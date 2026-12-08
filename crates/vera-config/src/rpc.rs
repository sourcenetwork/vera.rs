//! RPC configuration.

use serde::{Deserialize, Serialize};
use std::num::NonZeroU32;

use crate::AllowedOrigins;

/// Default HTTP RPC address.
pub const DEFAULT_HTTP_ADDR: &str = "0.0.0.0:8545";

/// Default WebSocket RPC address.
pub const DEFAULT_WS_ADDR: &str = "0.0.0.0:8546";

/// RPC server configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RpcConfig {
    /// HTTP JSON-RPC server address.
    #[serde(default = "default_http_addr")]
    pub http_addr: String,

    /// WebSocket server address.
    #[serde(default = "default_ws_addr")]
    pub ws_addr: String,

    /// Maximum simultaneous RPC connections; excess connections receive HTTP 429.
    #[serde(default = "default_max_connections")]
    pub max_connections: NonZeroU32,

    /// Browser origins whose pages may call the listener across origins.
    /// Empty, the default, refuses cross-origin calls.
    #[serde(default, skip_serializing_if = "AllowedOrigins::is_empty")]
    pub allowed_origins: AllowedOrigins,
}

impl Default for RpcConfig {
    fn default() -> Self {
        Self {
            http_addr: DEFAULT_HTTP_ADDR.to_string(),
            ws_addr: DEFAULT_WS_ADDR.to_string(),
            max_connections: default_max_connections(),
            allowed_origins: AllowedOrigins::default(),
        }
    }
}

const fn default_max_connections() -> NonZeroU32 {
    NonZeroU32::new(100).unwrap()
}

fn default_http_addr() -> String {
    DEFAULT_HTTP_ADDR.to_string()
}

fn default_ws_addr() -> String {
    DEFAULT_WS_ADDR.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_rpc_config() {
        let config = RpcConfig::default();
        assert_eq!(config.http_addr, DEFAULT_HTTP_ADDR);
        assert_eq!(config.ws_addr, DEFAULT_WS_ADDR);
    }

    #[test]
    fn test_rpc_config_serde_roundtrip() {
        let config = RpcConfig {
            http_addr: "127.0.0.1:8080".to_string(),
            ws_addr: "127.0.0.1:8081".to_string(),
            max_connections: NonZeroU32::new(512).unwrap(),
            allowed_origins: AllowedOrigins::new(["https://app.example"]).unwrap(),
        };
        let serialized = serde_json::to_string(&config).expect("serialize");
        let deserialized: RpcConfig = serde_json::from_str(&serialized).expect("deserialize");
        assert_eq!(config, deserialized);
    }

    #[test]
    fn test_rpc_config_toml_roundtrip() {
        let config = RpcConfig {
            http_addr: "0.0.0.0:9545".to_string(),
            ws_addr: "0.0.0.0:9546".to_string(),
            ..Default::default()
        };
        let serialized = toml::to_string(&config).expect("serialize toml");
        let deserialized: RpcConfig = toml::from_str(&serialized).expect("deserialize toml");
        assert_eq!(config, deserialized);
    }

    #[test]
    fn test_rpc_config_serde_defaults() {
        let config: RpcConfig = serde_json::from_str("{}").expect("deserialize");
        assert_eq!(config.http_addr, DEFAULT_HTTP_ADDR);
        assert_eq!(config.ws_addr, DEFAULT_WS_ADDR);
    }

    #[test]
    fn test_rpc_config_partial_defaults() {
        let config: RpcConfig =
            serde_json::from_str(r#"{"http_addr": "1.2.3.4:8545"}"#).expect("deserialize");
        assert_eq!(config.http_addr, "1.2.3.4:8545");
        assert_eq!(config.ws_addr, DEFAULT_WS_ADDR);

        let config: RpcConfig =
            serde_json::from_str(r#"{"ws_addr": "5.6.7.8:8546"}"#).expect("deserialize");
        assert_eq!(config.http_addr, DEFAULT_HTTP_ADDR);
        assert_eq!(config.ws_addr, "5.6.7.8:8546");
    }

    #[test]
    fn connection_limit_defaults_and_rejects_zero() {
        assert_eq!(
            serde_json::from_str::<RpcConfig>("{}")
                .unwrap()
                .max_connections
                .get(),
            100
        );
        assert!(serde_json::from_str::<RpcConfig>(r#"{"max_connections":0}"#).is_err());
        assert!(serde_json::from_str::<RpcConfig>(r#"{"max_connections":4294967296}"#).is_err());
    }

    #[test]
    fn allowed_origins_default_empty_and_validated() {
        let config: RpcConfig = toml::from_str("").unwrap();
        assert!(config.allowed_origins.is_empty());
        assert!(
            !toml::to_string(&config)
                .unwrap()
                .contains("allowed_origins")
        );
        let config: RpcConfig =
            toml::from_str(r#"allowed_origins = ["https://app.example", "http://localhost:5173"]"#)
                .unwrap();
        assert_eq!(config.allowed_origins.entries().len(), 2);
        let config: RpcConfig = toml::from_str(r#"allowed_origins = ["*"]"#).unwrap();
        assert!(config.allowed_origins.is_any());
        for refused in [
            r#"allowed_origins = ["https://app.example/"]"#,
            r#"allowed_origins = ["https://app.example/rpc"]"#,
            r#"allowed_origins = [""]"#,
            r#"allowed_origins = ["null"]"#,
            r#"allowed_origins = ["*", "https://app.example"]"#,
            r#"allowed_origin = ["https://app.example"]"#,
        ] {
            assert!(toml::from_str::<RpcConfig>(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn test_rpc_config_clone_and_eq() {
        let config = RpcConfig {
            http_addr: "custom:1111".to_string(),
            ws_addr: "custom:2222".to_string(),
            ..Default::default()
        };
        assert_eq!(config, config.clone());
        assert_ne!(config, RpcConfig::default());
    }
}
