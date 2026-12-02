use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub llm: LlmConfig,
    pub detection: DetectionConfig,
    pub network: NetworkConfig,
    pub safety: SafetyConfig,
    pub audit: AuditConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmConfig {
    pub provider: String, // "nvidia"
    pub model: String,    // e.g. "llama-3.1-nemotron-70b"
    pub base_url: String, // NVIDIA NIM endpoint
    pub api_key_env: String,
    pub temperature: f32,
    pub max_tokens: u32,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionConfig {
    pub default_severity: String,
    pub confidence_threshold: f32,
    pub enable_heuristics: bool,
    pub enable_ml: bool,
    pub enable_llm: bool,
    pub geoip_enabled: bool,
    pub geoip_db_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    pub interface: Option<String>,
    pub nfqueue_num: u16,
    pub egress_filtering: bool,
    pub ingress_filtering: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyConfig {
    pub fail_closed: bool,
    pub circuit_breaker_threshold: u32,
    pub require_confirmation_critical: bool,
    pub max_llm_calls_per_sec: u32,
    pub dry_run_default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditConfig {
    pub log_path: PathBuf,
    pub max_size_mb: u64,
    pub rotate: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            llm: LlmConfig {
                provider: "nvidia".to_string(),
                model: "llama-3.1-nemotron-70b".to_string(),
                base_url: "https://integrate.api.nvidia.com/v1".to_string(),
                api_key_env: "NVIDIA_API_KEY".to_string(),
                temperature: 0.1,
                max_tokens: 512,
                timeout_secs: 30,
            },
            detection: DetectionConfig {
                default_severity: "medium".to_string(),
                confidence_threshold: 0.8,
                enable_heuristics: true,
                enable_ml: false,
                enable_llm: true,
                geoip_enabled: true,
                geoip_db_path: None,
            },
            network: NetworkConfig {
                interface: None,
                nfqueue_num: 1,
                egress_filtering: true,
                ingress_filtering: true,
            },
            safety: SafetyConfig {
                fail_closed: true,
                circuit_breaker_threshold: 5,
                require_confirmation_critical: true,
                max_llm_calls_per_sec: 10,
                dry_run_default: true,
            },
            audit: AuditConfig {
                log_path: PathBuf::from("/var/log/fwwai/audit.log"),
                max_size_mb: 100,
                rotate: true,
            },
        }
    }
}

pub async fn load_config(path: Option<&std::path::Path>) -> Result<AppConfig> {
    let config = match path {
        Some(p) => {
            let contents = std::fs::read_to_string(p)?;
            serde_yaml::from_str(&contents)?
        }
        None => AppConfig::default(),
    };
    Ok(config)
}

pub async fn save_config(config: &AppConfig, path: &std::path::Path) -> Result<()> {
    let yaml = serde_yaml::to_string(config)?;
    std::fs::write(path, yaml)?;
    Ok(())
}

/// Set a configuration value by key.
pub async fn set_config_value(key: &str, value: &str) -> Result<()> {
    let mut config = load_config(None).await?;
    match key {
        "llm.model" => config.llm.model = value.to_string(),
        "detection.default_severity" => config.detection.default_severity = value.to_string(),
        "detection.confidence_threshold" => {
            config.detection.confidence_threshold = value.parse()?
        }
        "safety.fail_closed" => config.safety.fail_closed = value.parse()?,
        "safety.dry_run_default" => config.safety.dry_run_default = value.parse()?,
        _ => anyhow::bail!("Unknown config key: {}", key),
    }
    save_config(&config, std::path::Path::new("fwwai.yaml")).await?;
    Ok(())
}

/// Get a configuration value by key.
pub async fn get_config_value(key: &str) -> Result<String> {
    let config = load_config(None).await?;
    let value = match key {
        "llm.model" => config.llm.model,
        "detection.default_severity" => config.detection.default_severity,
        "detection.confidence_threshold" => config.detection.confidence_threshold.to_string(),
        "safety.fail_closed" => config.safety.fail_closed.to_string(),
        "safety.dry_run_default" => config.safety.dry_run_default.to_string(),
        _ => anyhow::bail!("Unknown config key: {}", key),
    };
    Ok(value)
}

/// Show the full configuration as YAML.
pub async fn show_config() -> Result<()> {
    let config = load_config(None).await?;
    println!("{}", serde_yaml::to_string(&config)?);
    Ok(())
}
