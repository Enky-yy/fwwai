use crate::firewall::iptables;
use anyhow::Result;

/// Add an IP to the whitelist (never block).
pub fn whitelist_add(ip: &str, comment: Option<&str>) -> Result<()> {
    iptables::whitelist_ip(ip)?;
    Ok(())
}

/// Remove an IP from the whitelist.
pub fn whitelist_remove(ip: &str) -> Result<()> {
    let _ = std::process::Command::new("iptables")
        .args(&["-D", "FWWAI", "-s", ip, "-j", "ACCEPT"])
        .output();
    Ok(())
}

/// List whitelist entries.
pub fn whitelist_list() -> Result<()> {
    let output = std::process::Command::new("iptables")
        .args(&["-L", "FWWAI", "-n", "-v", "--line-numbers"])
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if line.contains("ACCEPT") {
            println!("{}", line);
        }
    }
    Ok(())
}

/// Add an IP to the blacklist (block).
pub fn blacklist_add(ip: &str, comment: Option<&str>) -> Result<()> {
    iptables::block_ip(ip, comment)?;
    Ok(())
}

/// Remove an IP from the blacklist.
pub fn blacklist_remove(ip: &str) -> Result<()> {
    iptables::unblock_ip(ip)?;
    Ok(())
}

/// List blacklist entries.
pub fn blacklist_list() -> Result<()> {
    let output = std::process::Command::new("iptables")
        .args(&["-L", "FWWAI", "-n", "-v", "--line-numbers"])
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        if line.contains("DROP") {
            println!("{}", line);
        }
    }
    Ok(())
}

/// Set the kill switch.
pub fn set_kill_switch(enable: bool) -> Result<()> {
    iptables::set_kill_switch(enable)
}
