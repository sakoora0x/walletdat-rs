//! `walletdat` command-line interface.

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use walletdat::{extract, WalletReport};

#[derive(Parser)]
#[command(
    name = "walletdat",
    version,
    about = "Inspect Bitcoin Core wallet.dat files"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Sniff, dump and analyze a wallet.dat file
    Inspect {
        /// path to the wallet.dat file
        file: PathBuf,
        /// print the full report as JSON
        #[arg(long)]
        json: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Inspect { file, json } => {
            let report = extract(&file)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{report}");
                print_hints(&report, &file);
            }
        }
    }
    Ok(())
}

fn print_hints(report: &WalletReport, file: &std::path::Path) {
    if report.encrypted {
        println!(
            "\nwallet is encrypted: {} encrypted key(s), mkey present",
            report.keys_encrypted.len()
        );
    } else if !report.keys_unencrypted.is_empty() {
        println!(
            "\nwallet is unencrypted: {} WIF key(s) extracted from {}",
            report.keys_unencrypted.len(),
            file.display()
        );
    }
}
