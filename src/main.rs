mod adapters;
mod config;
mod notify;
mod registry;
mod runner;
mod scheduler;
mod store;
mod web;

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "authd",
    about = "CLI token guardian daemon with web dashboard and one-hop OAuth re-authorization"
)]
struct Cli {
    #[arg(long, default_value = "config.toml")]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the daemon: scheduler + web server
    Serve {
        /// Disable Cloudflare Access JWT validation (for local dev or trusted private networks)
        #[arg(long)]
        no_auth: bool,
    },
    /// Run one target's check immediately and print the result (client name or client:account)
    Check { client: String },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let cfg = config::Config::load(&cli.config)?;
    let state_path = cfg.server.resolved_state_path();
    match cli.cmd {
        Cmd::Serve { no_auth } => {
            let shared = std::sync::Arc::new(scheduler::Shared {
                cfg: cfg.clone(),
                store: std::sync::Mutex::new(store::StatusStore::load(state_path)),
                in_flight: std::sync::Mutex::new(std::collections::HashSet::new()),
            });
            let state = std::sync::Arc::new(web::AppState {
                shared: shared.clone(),
                no_auth,
                access: web::access::AccessValidator::new(
                    cfg.server.access_team_domain.clone(),
                    cfg.server.access_aud.clone(),
                ),
                pending_oauth: std::sync::Mutex::new(std::collections::HashMap::new()),
                pending_nest: std::sync::Mutex::new(std::collections::HashMap::new()),
                pending_spotify: std::sync::Mutex::new(std::collections::HashMap::new()),
                pending_google_ads: std::sync::Mutex::new(std::collections::HashMap::new()),
                alexa_login: tokio::sync::Mutex::new(None),
            });
            {
                let groups = registry::groups(&cfg);
                if registry::safe_to_prune(&groups) {
                    let keys: Vec<String> = groups
                        .into_iter()
                        .flat_map(|g| g.targets)
                        .map(|t| t.key)
                        .collect();
                    shared.store.lock().unwrap().prune(&keys);
                } else {
                    eprintln!(
                        "authd: skipping startup state prune — a configured client produced zero \
                         targets this run (account discovery may have failed transiently rather \
                         than there genuinely being none); stale-state cleanup deferred this run \
                         to avoid destroying live state such as error_notified flags"
                    );
                }
            }
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(async {
                tokio::select! {
                    _ = scheduler::run(shared) => {},
                    r = web::serve(state, cfg.server.port) => {
                        if let Err(e) = r {
                            eprintln!("authd: web error: {e:#}");
                        }
                    },
                }
            });
            Ok(())
        }
        Cmd::Check { client } => {
            let targets = registry::expand(&cfg);
            let key = registry::resolve_key(&targets, &client).ok_or_else(|| {
                let known: Vec<&str> = targets.iter().map(|t| t.key.as_str()).collect();
                anyhow::anyhow!(
                    "unknown or ambiguous target '{client}'; known: {}",
                    known.join(", ")
                )
            })?;
            let shared = scheduler::Shared {
                cfg,
                store: std::sync::Mutex::new(store::StatusStore::load(state_path)),
                in_flight: std::sync::Mutex::new(std::collections::HashSet::new()),
            };
            let status = scheduler::check_target_blocking(&shared, &key)?;
            println!("{key}: {status:?}");
            Ok(())
        }
    }
}
