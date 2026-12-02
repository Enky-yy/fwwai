pub mod features;
pub mod heuristics;
pub mod scoring;

pub use features::{FeatureVector, calculate_entropy};

use crate::firewall::Severity;
use heuristics::HeuristicDetector;
use scoring::EnsembleScorer;

#[derive(Debug, Clone)]
pub struct DetectionResult {
    pub severity: Severity,
    pub confidence: f32,
    pub reason: String,
    pub is_clean: bool,
}

pub struct DetectionEngine {
    heuristic_detector: HeuristicDetector,
    ensemble_scorer: EnsembleScorer,
}

impl DetectionEngine {
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self {
            heuristic_detector: HeuristicDetector::new(),
            ensemble_scorer: EnsembleScorer::new(),
        })
    }

    pub fn detect_heuristics(&mut self, features: &FeatureVector) -> DetectionResult {
        self.heuristic_detector.detect(features)
    }

    pub fn combine_scores(
        &self,
        heuristic: &DetectionResult,
        llm_verdict: &crate::bridge::LlmVerdict,
    ) -> (Severity, f32, String) {
        self.ensemble_scorer.combine(heuristic, llm_verdict)
    }
}

pub fn extract_features(
    data: &[u8],
    header: &pcap::PacketHeader,
) -> anyhow::Result<FeatureVector> {
    features::extract(data, header)
}
