use anyhow::Result;
use chrono::Utc;
use serde::Serialize;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use tracing::{info, warn};

#[derive(Debug, Clone, Serialize)]
pub struct AuditEntry {
    pub timestamp: i64,
    pub event_type: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub severity: String,
    pub action: String,
    pub reason: String,
    pub confidence: f32,
}

pub struct AuditLogger {
    log_path: PathBuf,
}

impl AuditLogger {
    pub fn new(log_path: PathBuf) -> Result<Self> {
        // Ensure directory exists
        if let Some(parent) = log_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        Ok(Self { log_path })
    }

    pub fn log(&self, entry: &AuditEntry) -> Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)?;
        let json = serde_json::to_string(entry)?;
        writeln!(file, "{}", json)?;
        Ok(())
    }
}

static mut LOGGER: Option<AuditLogger> = None;

pub fn init(log_path: PathBuf) -> Result<()> {
    unsafe {
        LOGGER = Some(AuditLogger::new(log_path)?);
    }
    Ok(())
}

pub fn log_event(
    event_type: &str,
    src_ip: &str,
    dst_ip: &str,
    severity: &str,
    action: &str,
    reason: &str,
    confidence: f32,
) {
    let entry = AuditEntry {
        timestamp: Utc::now().timestamp(),
        event_type: event_type.to_string(),
        src_ip: src_ip.to_string(),
        dst_ip: dst_ip.to_string(),
        severity: severity.to_string(),
        action: action.to_string(),
        reason: reason.to_string(),
        confidence,
    };

    unsafe {
        if let Some(ref logger) = LOGGER {
            if let Err(e) = logger.log(&entry) {
                warn!("Failed to write audit log: {}", e);
            }
        }
    }
    info!(
        "AUDIT: {} | {} -> {} | {} | {} | {} | conf={:.2}",
        event_type, src_ip, dst_ip, severity, action, reason, confidence
    );
}

pub async fn print_logs(follow: bool, tail: usize) -> Result<()> {
    let path = PathBuf::from("/var/log/fwwai/audit.log");
    if !path.exists() {
        println!("No audit log found at {:?}", path);
        return Ok(());
    }

    let contents = std::fs::read_to_string(&path)?;
    let lines: Vec<&str> = contents.lines().collect();
    let start = if lines.len() > tail { lines.len() - tail } else { 0 };

    for line in &lines[start..] {
        println!("{}", line);
    }

    if follow {
        println!("--- Following new entries (Ctrl+C to stop) ---");
        // Simple polling follow
        let mut last_len = contents.len();
        loop {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
            if let Ok(new_contents) = std::fs::read_to_string(&path) {
                if new_contents.len() > last_len {
                    let new_lines: Vec<&str> = new_contents[last_len..].lines().collect();
                    for line in new_lines {
                        println!("{}", line);
                    }
                    last_len = new_contents.len();
                }
            }
        }
    }

    Ok(())
}

/// Verify audit log integrity (check each line is valid JSON).
pub fn verify_log(log_path: &std::path::Path) -> Result<(), String> {
    if !log_path.exists() {
        return Err("No audit log found".to_string());
    }
    let contents = std::fs::read_to_string(log_path)
        .map_err(|e| e.to_string())?;
    let mut errors = 0;
    for (i, line) in contents.lines().enumerate() {
        if serde_json::from_str::<serde_json::Value>(line).is_err() {
            errors += 1;
        }
    }
    if errors == 0 {
        Ok(())
    } else {
        Err(format!("Found {} invalid lines", errors))
    }
}
