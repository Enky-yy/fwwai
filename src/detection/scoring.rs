use crate::detection::DetectionResult;
use crate::bridge::LlmVerdict;
use crate::firewall::Severity;

pub struct EnsembleScorer {
    heuristic_weight: f32,
    llm_weight: f32,
}

impl EnsembleScorer {
    pub fn new() -> Self {
        Self {
            heuristic_weight: 0.4,
            llm_weight: 0.6,
        }
    }

    pub fn combine(
        &self,
        heuristic: &DetectionResult,
        llm: &LlmVerdict,
    ) -> (Severity, f32, String) {
        // Convert LLM severity to our enum
        let llm_severity = Severity::from_str(&llm.severity).unwrap_or(Severity::Medium);

        // Weighted confidence
        let combined_confidence =
            (heuristic.confidence * self.heuristic_weight)
                + (llm.confidence * self.llm_weight);

        // Take the higher severity
        let final_severity = if heuristic.severity.rank() >= llm_severity.rank() {
            heuristic.severity
        } else {
            llm_severity
        };

        // Combine reasons
        let reason = format!(
            "Heuristic: {} | LLM: {}",
            heuristic.reason, llm.reason
        );

        (final_severity, combined_confidence.min(1.0), reason)
    }
}

impl Default for EnsembleScorer {
    fn default() -> Self {
        Self::new()
    }
}
