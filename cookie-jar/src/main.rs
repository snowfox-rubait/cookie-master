use anyhow::Result;
use clap::Parser;
use cookie_jar::cli::{Cli, Commands};

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match &cli.command {
        Commands::Init => cookie_jar::cli::handle_init()?,
        Commands::List => cookie_jar::cli::handle_list()?,
        Commands::Use { id } => cookie_jar::cli::handle_use(*id).await?,
        Commands::Export { id, all, out } => {
            cookie_jar::cli::handle_export(*id, *all, out.clone()).await?
        }
        Commands::Unlock => cookie_jar::cli::handle_unlock().await?,
        Commands::Update => cookie_jar::cli::handle_update().await?,
        Commands::Listen => cookie_jar::cli::handle_listen().await?,
        Commands::Token => cookie_jar::cli::handle_token()?,
        Commands::Pubkey => cookie_jar::cli::handle_pubkey()?,
        Commands::Rotate => cookie_jar::cli::handle_rotate()?,
        Commands::Delete { id } => cookie_jar::cli::handle_delete(*id)?,
        Commands::Rename { id, name } => cookie_jar::cli::handle_rename(*id, name)?,
        Commands::Tui => cookie_jar::tui::run()?,
    }

    Ok(())
}
