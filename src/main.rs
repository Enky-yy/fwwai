mod cli;
mod tui;

use fwwai::audit;
use fwwai::firewall;
use anyhow::Result;
use clap::Parser;
use tracing::info;

#[tokio::main]
async fn main() -> Result<()> {
    // Initialize logging
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let cli = cli::Cli::parse();

    match cli.command {
        cli::Commands::Start {
            dry_run,
            severity,
            interface,
        } => {
            info!("Starting AI Firewall in {} mode", if dry_run { "dry-run" } else { "live" });
            firewall::FirewallEngine::start(dry_run, &severity, interface.as_deref()).await?
        }
        cli::Commands::Stop => {
            firewall::FirewallEngine::stop().await?
        }
        cli::Commands::Status => {
            firewall::FirewallEngine::print_status().await?
        }
        cli::Commands::Whitelist { subcommand } => {
            match subcommand {
                cli::WhitelistSubcommand::Add { ip, comment } => {
                    firewall::rules::whitelist_add(&ip, comment.as_deref())?;
                    println!("Whitelisted IP: {}", ip);
                }
                cli::WhitelistSubcommand::Remove { ip } => {
                    firewall::rules::whitelist_remove(&ip)?;
                    println!("Removed IP from whitelist: {}", ip);
                }
                cli::WhitelistSubcommand::List => {
                    firewall::rules::whitelist_list()?;
                }
            }
        }
        cli::Commands::Blacklist { subcommand } => {
            match subcommand {
                cli::BlacklistSubcommand::Add { ip, comment, duration } => {
                    firewall::rules::blacklist_add(&ip, comment.as_deref())?;
                    if let Some(d) = duration {
                        println!("Blacklisted IP: {} for {}", ip, d);
                    } else {
                        println!("Blacklisted IP: {}", ip);
                    }
                }
                cli::BlacklistSubcommand::Remove { ip } => {
                    firewall::rules::blacklist_remove(&ip)?;
                    println!("Removed IP from blacklist: {}", ip);
                }
                cli::BlacklistSubcommand::List => {
                    firewall::rules::blacklist_list()?;
                }
            }
        }
        cli::Commands::Logs { follow, tail } => {
            audit::print_logs(follow, tail).await?
        }
        cli::Commands::Tui => {
            tui::run_tui().await?
        }
        cli::Commands::KillSwitch { enable } => {
            firewall::rules::set_kill_switch(enable)?
        }
        cli::Commands::Config { subcommand } => {
            match subcommand {
                cli::ConfigSubcommand::Set { key, value } => {
                    fwwai::config::set_config_value(&key, &value).await?;
                    println!("Set {} = {}", key, value);
                }
                cli::ConfigSubcommand::Get { key } => {
                    let value = fwwai::config::get_config_value(&key).await?;
                    println!("{} = {}", key, value);
                }
                cli::ConfigSubcommand::Show => {
                    fwwai::config::show_config().await?;
                }
            }
        }
        cli::Commands::Audit { subcommand } => {
            use std::path::PathBuf;
            match subcommand {
                cli::AuditSubcommand::Export { path } => {
                    let source = PathBuf::from("/var/log/fwwai/audit.log");
                    if source.exists() {
                        std::fs::copy(&source, &path)?;
                        println!("Audit log exported to {:?}", path);
                    } else {
                        println!("No audit log to export");
                    }
                }
                cli::AuditSubcommand::Clear => {
                    let path = PathBuf::from("/var/log/fwwai/audit.log");
                    if path.exists() {
                        std::fs::write(&path, "")?;
                        println!("Audit log cleared");
                    }
                }
                cli::AuditSubcommand::Verify => {
                    match fwwai::audit::verify_log(&PathBuf::from("/var/log/fwwai/audit.log")) {
                        Ok(()) => println!("Audit log integrity verified - all lines valid JSON"),
                        Err(e) => println!("Audit log verification failed: {}", e),
                    }
                }
            }
        }
    }

    Ok(())
}
