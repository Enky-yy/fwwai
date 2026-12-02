pub mod protocol;

use crate::detection::FeatureVector;
use anyhow::Result;
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

const SOCKET_PATH: &str = "/tmp/fwwai_agent.sock";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LlmVerdict {
    pub severity: String,
    pub confidence: f32,
    pub reason: String,
    pub action: String, // "allow", "alert", "block", "rate_limit"
    pub recommended_duration_secs: Option<u64>,
}

pub struct BridgeClient {
    socket_path: PathBuf,
}

impl BridgeClient {
    pub fn connect() -> Option<Self> {
        if std::path::Path::new(SOCKET_PATH).exists() {
            Some(Self {
                socket_path: PathBuf::from(SOCKET_PATH),
            })
        } else {
            None
        }
    }

    pub async fn classify_threat(&self, features: &FeatureVector) -> Result<LlmVerdict> {
        let mut stream = UnixStream::connect(&self.socket_path).await?;

        let request = crate::bridge::protocol::ClassifyRequest {
            features: features.clone(),
        };

        let json = serde_json::to_string(&request)?;
        let json_bytes = json.into_bytes();
        let len = json_bytes.len() as u32;

        // Send 4-byte length prefix + JSON body
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(&json_bytes).await?;
        stream.flush().await?;

        // Read 4-byte length prefix
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).await?;
        let response_len = u32::from_be_bytes(len_buf) as usize;

        // Read JSON response
        let mut response_bytes = vec![0u8; response_len];
        stream.read_exact(&mut response_bytes).await?;

        let response_str = String::from_utf8(response_bytes)?;
        let response: crate::bridge::protocol::ClassifyResponse =
            serde_json::from_str(&response_str)?;

        Ok(response.verdict)
    }
}
