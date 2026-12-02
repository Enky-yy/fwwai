use anyhow::Result;
use std::process::Command;
use tracing::{info, warn};

const CHAIN_NAME: &str = "FWWAI";

/// Set up iptables rules to redirect traffic to NFQUEUE for inspection.
/// Creates the FWWAI chain and jumps INPUT/FORWARD/OUTPUT to it.
pub fn setup_nfqueue_rules(nfqueue_num: u16, interface: Option<&str>) -> Result<()> {
    // Create the FWWAI chain if it doesn't exist
    run_iptables(&["-N", CHAIN_NAME])?;

    // Jump from INPUT, FORWARD, OUTPUT to FWWAI chain
    for chain in &["INPUT", "FORWARD", "OUTPUT"] {
        let _ = run_iptables(&["-A", chain, "-j", CHAIN_NAME]);
    }

    // In the FWWAI chain, send unmatched packets to NFQUEUE
    let queue_num_str = nfqueue_num.to_string();
    let mut nfqueue_args = vec![
        "-A", CHAIN_NAME,
        "-j", "NFQUEUE",
        "--queue-num", &queue_num_str,
        "--queue-bypass", // Allow packets through if NFQUEUE is not listening
    ];

    if let Some(iface) = interface {
        nfqueue_args.insert(2, "-i");
        nfqueue_args.insert(3, iface);
    }

    run_iptables(&nfqueue_args)?;

    info!("iptables NFQUEUE rules installed (queue #{})", nfqueue_num);
    Ok(())
}

/// Flush all FWWAI-related iptables rules.
pub fn flush_nfqueue_rules() -> Result<()> {
    // Remove jumps from built-in chains
    for chain in &["INPUT", "FORWARD", "OUTPUT"] {
        let _ = run_iptables(&["-D", chain, "-j", CHAIN_NAME]);
    }

    // Flush and delete the FWWAI chain
    let _ = run_iptables(&["-F", CHAIN_NAME]);
    let _ = run_iptables(&["-X", CHAIN_NAME]);

    info!("iptables FWWAI rules flushed.");
    Ok(())
}

/// Block an IP address by adding a DROP rule in the FWWAI chain.
pub fn block_ip(ip: &str, comment: Option<&str>) -> Result<()> {
    let mut args = vec!["-A", CHAIN_NAME, "-s", ip, "-j", "DROP"];
    if let Some(c) = comment {
        args.extend_from_slice(&["-m", "comment", "--comment", c]);
    }
    run_iptables(&args)?;
    info!("Blocked IP: {}", ip);
    Ok(())
}

/// Unblock an IP by removing the DROP rule.
pub fn unblock_ip(ip: &str) -> Result<()> {
    let args = vec!["-D", CHAIN_NAME, "-s", ip, "-j", "DROP"];
    run_iptables(&args)?;
    info!("Unblocked IP: {}", ip);
    Ok(())
}

/// Rate-limit an IP (limit connections per minute).
pub fn rate_limit_ip(ip: &str, limit: &str) -> Result<()> {
    run_iptables(&[
        "-A", CHAIN_NAME, "-s", ip, "-m", "limit",
        "--limit", limit, "-j", "ACCEPT",
    ])?;
    run_iptables(&["-A", CHAIN_NAME, "-s", ip, "-j", "DROP"])?;
    info!("Rate-limited IP: {} (limit: {})", ip, limit);
    Ok(())
}

/// Emergency kill switch: drop all new inbound connections.
pub fn set_kill_switch(enable: bool) -> Result<()> {
    if enable {
        // Drop all new connections not in FWWAI whitelist
        run_iptables(&["-A", CHAIN_NAME, "-m", "conntrack", "--ctstate", "NEW", "-j", "DROP"])?;
        info!("KILL SWITCH ENABLED - all new inbound connections dropped.");
    } else {
        // Remove the kill switch rule (best effort)
        let _ = run_iptables(&["-D", CHAIN_NAME, "-m", "conntrack", "--ctstate", "NEW", "-j", "DROP"]);
        info!("Kill switch disabled.");
    }
    Ok(())
}

/// Whitelist an IP: never block it.
pub fn whitelist_ip(ip: &str) -> Result<()> {
    // Insert at top of FWWAI chain to accept before any DROP rules
    run_iptables(&["-I", CHAIN_NAME, "1", "-s", ip, "-j", "ACCEPT"])?;
    info!("Whitelisted IP: {}", ip);
    Ok(())
}

fn run_iptables(args: &[&str]) -> Result<()> {
    let output = Command::new("iptables").args(args).output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        warn!("iptables command failed: {:?} -> {}", args, stderr);
        // Don't fail hard for non-critical operations
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chain_name() {
        assert_eq!(CHAIN_NAME, "FWWAI");
    }
}
