pub mod nfqueue;
pub mod iptables;
pub mod rules;

use crate::guardrails::Guardrails;
use crate::bridge::BridgeClient;
use anyhow::Result;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::info;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "low" => Some(Severity::Low),
            "medium" | "med" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" | "crit" => Some(Severity::Critical),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn rank(&self) -> u8 {
        match self {
            Severity::Low => 1,
            Severity::Medium => 2,
            Severity::High => 3,
            Severity::Critical => 4,
        }
    }
}

#[derive(Debug, Clone)]
pub struct FirewallState {
    pub enabled: bool,
    pub dry_run: bool,
    pub min_block_severity: Severity,
    pub kill_switch: bool,
    pub require_confirmation_for_critical: bool,
}

impl Default for FirewallState {
    fn default() -> Self {
        Self {
            enabled: false,
            dry_run: true,
            min_block_severity: Severity::Medium,
            kill_switch: false,
            require_confirmation_for_critical: true,
        }
    }
}

pub struct FirewallEngine {
    state: Arc<RwLock<FirewallState>>,
    bridge: Option<BridgeClient>,
    guardrails: Guardrails,
    nfqueue_num: u16,
}

impl FirewallEngine {
    pub async fn new(nfqueue_num: u16, dry_run: bool, min_severity: Severity) -> Result<Self> {
        let bridge = BridgeClient::connect(); // Optional - firewall works without LLM bridge
        let guardrails = Guardrails::new()?;

        Ok(Self {
            state: Arc::new(RwLock::new(FirewallState {
                enabled: true,
                dry_run,
                min_block_severity: min_severity,
                kill_switch: false,
                require_confirmation_for_critical: true,
            })),
            bridge,
            guardrails,
            nfqueue_num,
        })
    }

    pub async fn start(dry_run: bool, severity_str: &str, interface: Option<&str>) -> Result<()> {
        let min_severity = Severity::from_str(severity_str)
            .unwrap_or(Severity::Medium);

        let mut engine = Self::new(1, dry_run, min_severity).await?;

        // Set up iptables rules to redirect traffic to NFQUEUE
        iptables::setup_nfqueue_rules(engine.nfqueue_num, interface)?;

        info!("Firewall engine started. NFQUEUE #{}", engine.nfqueue_num);

        // Start packet processing loop
        engine.run().await?;

        Ok(())
    }

    pub async fn stop() -> Result<()> {
        iptables::flush_nfqueue_rules()?;
        info!("Firewall engine stopped.");
        Ok(())
    }

    pub async fn print_status() -> Result<()> {
        println!("=== AI Firewall Status ===");
        println!("NFQUEUE rules: active (check with: iptables -L -n -v)");
        println!("Audit log: /var/log/fwwai/audit.log");
        Ok(())
    }

    async fn run(&mut self) -> Result<()> {
        // Main packet processing loop via NFQUEUE
        nfqueue::process_packets(
            self.nfqueue_num,
            self.state.clone(),
            self.bridge.as_mut(),
            &mut self.guardrails,
        )
        .await
    }
}
