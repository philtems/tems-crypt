use clap::{CommandFactory, Parser};

use tems_crypt::cli::args::Cli;
use tems_crypt::error::{validation_with_hint, Result};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const AUTHOR: &str = "Philippe TEMESI";
const WEBSITE: &str = "https://www.tems.be";
const YEAR: &str = "2026";

fn main() {
    let cli = Cli::parse();

    if let Err(error) = run(cli) {
        eprintln!("Error: {}", error);
        if let Some(hint) = error.hint() {
            eprintln!("Hint: {}", hint);
        }
        std::process::exit(error.exit_code());
    }
}

fn run(cli: Cli) -> Result<()> {
    if cli.version {
        println!(
            "tems-crypt {} ({}) - {} {}",
            VERSION, YEAR, AUTHOR, WEBSITE
        );
        return Ok(());
    }

    if !cli.console {
        if cli.command.is_some() {
            return Err(validation_with_hint(
                "--console",
                "command-line subcommands are only available in console mode",
                "re-run with --console, for example: tems-crypt --console encrypt -i input -o output",
            ));
        }
        return tems_crypt::gui::run();
    }

    match cli.command {
        Some(command) => tems_crypt::cli::commands::execute(command),
        None => {
            Cli::command().print_help().ok();
            println!();
            Ok(())
        }
    }
}
