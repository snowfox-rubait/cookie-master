use anyhow::Result;
use clap::Parser;
use cookie_jar::cli::{Cli, Commands};

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match &cli.command {
        Commands::Init => cookie_jar::cli::handle_init()?,
        Commands::List => cookie_jar::cli::handle_list()?,
        Commands::Use { id, password } => cookie_jar::cli::handle_use(*id, password.clone())?,
        Commands::Export { id, all, out, password } => {
            cookie_jar::cli::handle_export(*id, *all, out.clone(), password.clone())?
        }
        Commands::Listen => cookie_jar::cli::handle_listen().await?,
        Commands::Token => cookie_jar::cli::handle_token()?,
        Commands::Pubkey => cookie_jar::cli::handle_pubkey()?,
        Commands::Delete { id } => cookie_jar::cli::handle_delete(*id)?,
        Commands::Rename { id, name } => cookie_jar::cli::handle_rename(*id, name)?,
        Commands::Tui => cookie_jar::tui::run()?,
    }

    Ok(())
}
