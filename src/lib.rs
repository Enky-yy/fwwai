//! FWWAI - AI-Powered Firewall Library
//!
//! This library provides the core firewall functionality:
//! packet capture, feature extraction, detection, guardrails,
//! and iptables integration. The binary crate (`main.rs`) provides the CLI.

pub mod bridge;
pub mod config;
pub mod detection;
pub mod firewall;
pub mod guardrails;
pub mod audit;

// Re-export commonly used types
pub use config::{get_config_value, set_config_value, show_config, load_config, save_config};
pub use detection::FeatureVector;
pub use detection::DetectionResult;
pub use detection::heuristics::HeuristicDetector;
pub use detection::scoring::EnsembleScorer;
pub use firewall::Severity;
pub use firewall::FirewallState;
pub use firewall::iptables;
pub use firewall::nfqueue;
pub use firewall::rules;
pub use guardrails::{Action, ActionType, Guardrails};
pub use audit::{AuditEntry, log_event, init as audit_init, verify_log};
