use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "fwwai")]
#[command(author, about = "AI Firewall - LLM-powered threat detection and neutralization", long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Start the firewall engine (packet inspection + AI detection)
    Start {
        /// Run in dry-run mode (detect but do not block)
        #[arg(long)]
        dry_run: bool,

        /// Minimum severity to auto-block: low, medium, high, critical
        #[arg(long, default_value = "medium")]
        severity: String,

        /// Network interface to monitor (default: all)
        #[arg(long)]
        interface: Option<String>,
    },

    /// Stop the firewall engine
    Stop,

    /// Show current firewall status (active rules, switches, recent threats)
    Status,

    /// Manage the whitelist (trusted IPs that are never blocked)
    Whitelist {
        #[command(subcommand)]
        subcommand: WhitelistSubcommand,
    },

    /// Manage the blacklist (manually blocked IPs)
    Blacklist {
        #[command(subcommand)]
        subcommand: BlacklistSubcommand,
    },

    /// View audit logs
    Logs {
        /// Follow new log entries in real-time
        #[arg(short, long)]
        follow: bool,

        /// Number of recent entries to show
        #[arg(short, long, default_value = "50")]
        tail: usize,
    },

    /// Launch the terminal UI dashboard
    Tui,

    /// Emergency kill switch (drop all new inbound connections)
    KillSwitch {
        /// Enable or disable the kill switch
        #[arg(long)]
        enable: bool,
    },

    /// Manage configuration (set/get LLM model, thresholds, etc.)
    Config {
        #[command(subcommand)]
        subcommand: ConfigSubcommand,
    },

    /// Manage audit log settings
    Audit {
        #[command(subcommand)]
        subcommand: AuditSubcommand,
    },
}

#[derive(Subcommand, Debug)]
pub enum WhitelistSubcommand {
    Add {
        ip: String,
        comment: Option<String>,
    },
    Remove {
        ip: String,
    },
    List,
}

#[derive(Subcommand, Debug)]
pub enum BlacklistSubcommand {
    Add {
        ip: String,
        comment: Option<String>,
        duration: Option<String>,
    },
    Remove {
        ip: String,
    },
    List,
}

#[derive(Subcommand, Debug)]
pub enum ConfigSubcommand {
    Set {
        key: String,
        value: String,
    },
    Get {
        key: String,
    },
    Show,
}

#[derive(Subcommand, Debug)]
pub enum AuditSubcommand {
    Export {
        path: PathBuf,
    },
    Clear,
    Verify,
}
