use crate::detection::features::FeatureVector;

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct ClassifyRequest {
    pub features: FeatureVector,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct ClassifyResponse {
    pub verdict: super::LlmVerdict,
}
