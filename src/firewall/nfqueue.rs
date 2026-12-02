use crate::detection::{extract_features, DetectionEngine, FeatureVector};
use crate::firewall::{iptables, Severity};
use crate::guardrails::{self, ActionType, Guardrails};
use crate::bridge::BridgeClient;
use anyhow::Result;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};

use super::FirewallState;

pub async fn process_packets(
    queue_num: u16,
    state: Arc<RwLock<FirewallState>>,
    mut bridge: Option<&mut BridgeClient>,
    guardrails: &mut Guardrails,
) -> Result<()> {
    info!("Starting packet inspection loop on NFQUEUE #{}", queue_num);

    let mut detection_engine = DetectionEngine::new()?;
    let mut pcap = pcap::Capture::from_device(pcap::Device::lookup()?)
        .map_err(|e| anyhow::anyhow!("Failed to open pcap device: {}", e))?
        .promisc(true)
        .snaplen(65535)
        .timeout(100)
        .open()?;

    // Filter: capture TCP/UDP/ICMP only
    let filter = "tcp or udp or icmp";
    pcap.filter(filter)?;

    info!("Packet capture active. Filter: {}", filter);

    loop {
        match pcap.next() {
            Ok(packet) => {
                let data = packet.data;
                let header = packet.header;

                // Extract features from raw packet (sync operation)
                match extract_features(&data, &header) {
                    Ok(features) => {
                        // Run heuristic detection first
                        let heuristic_result = detection_engine.detect_heuristics(&features);

                        // If heuristics say clean and threshold is low, skip LLM
                        let needs_llm = heuristic_result.severity >= Severity::Medium
                            || !heuristic_result.is_clean;

                        let mut final_severity = heuristic_result.severity;
                        let mut confidence = heuristic_result.confidence;
                        let mut reason = heuristic_result.reason.clone();

                        // Send to LLM agent if needed and bridge is available
                        if needs_llm && bridge.is_some() {
                            if let Some(ref mut b) = bridge {
                                match b.classify_threat(&features).await {
                                    Ok(llm_verdict) => {
                                        // Combine heuristic + LLM via ensemble scoring
                                        let combined = detection_engine.combine_scores(
                                            &heuristic_result,
                                            &llm_verdict,
                                        );
                                        final_severity = combined.0;
                                        confidence = combined.1;
                                        reason = combined.2;
                                    }
                                    Err(e) => {
                                        warn!("LLM classification failed: {}", e);
                                        // Fall back to heuristics only
                                    }
                                }
                            }
                        }

                        // Get a clone of the state for guardrails evaluation
                        let state_guard = state.read().await;
                        let state_copy = state_guard.clone();

                        // Apply guardrails (prompt injection protection, hard rules)
                        let action = guardrails.evaluate(
                            &features,
                            final_severity,
                            confidence,
                            &reason,
                            &state_copy,
                        )?;

                        // Execute action
                        execute_action(&features, action, &state_copy).await?;
                    }
                    Err(e) => {
                        debug!("Feature extraction failed: {}", e);
                    }
                }
            }
            Err(pcap::Error::TimeoutExpired) => {
                // No packet within timeout, check if we should continue
                continue;
            }
            Err(e) => {
                error!("Packet capture error: {}", e);
                continue;
            }
        }
    }
}

async fn execute_action(
    features: &FeatureVector,
    action: guardrails::Action,
    state: &FirewallState,
) -> Result<()> {
    if state.dry_run {
        tracing::info!(
            "[DRY-RUN] Would {:?} IP {} (severity: {:?}, confidence: {:.2})",
            action.action_type,
            features.src_ip,
            action.severity,
            action.confidence
        );
        return Ok(());
    }

    match action.action_type {
        ActionType::Allow => {
            // No action needed - packet passes
        }
        ActionType::Alert => {
            tracing::warn!(
                "ALERT: Suspicious traffic from {} - {} (confidence: {:.2})",
                features.src_ip, action.reason, action.confidence
            );
        }
        ActionType::Block { duration_secs } => {
            iptables::block_ip(
                &features.src_ip,
                Some(&format!(
                    "FWWAI block: {} (conf: {:.2})",
                    action.reason, action.confidence
                )),
            )?;
            tracing::warn!(
                "BLOCKED IP {} for {:?}s - {} (conf: {:.2})",
                features.src_ip,
                duration_secs.unwrap_or(3600),
                action.reason,
                action.confidence
            );
        }
        ActionType::RateLimit { limit } => {
            iptables::rate_limit_ip(
                &features.src_ip,
                &limit.unwrap_or_else(|| "10/minute".to_string()),
            )?;
            tracing::warn!(
                "RATE-LIMITED IP {} - {} (conf: {:.2})",
                features.src_ip, action.reason, action.confidence
            );
        }
    }

    Ok(())
}
