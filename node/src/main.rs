use std::{io::Error, path::PathBuf};

use clap::Parser;
use serde::Deserialize;
use tokio::net::{TcpListener, UdpSocket};

use lib::{
    NodePossibleArchitecture,
    node::{NodeSettings, neighbour::NeighbourNode, serve_ping, shout::ShoutNode},
};

/// Template written by `--init-config`.
const CONFIG_TEMPLATE: &str = include_str!("node.template.json");
const DEFAULT_BIND: &str = "0.0.0.0:7777";

/// Settings that can be loaded from a JSON file with `--config`. Anything given as a flag wins over the file.
#[derive(Deserialize, Debug, Default)]
#[serde(default, deny_unknown_fields)]
struct ConfigFile {
    target_type: Option<String>,
    bind: Option<String>,
    rate_limit: Option<u32>,
    user_count: Option<u32>,
    timeout: Option<u32>,
    userid_format_rule: Option<String>,
    max_message_length: Option<u32>,
    pair: Vec<String>,
}
impl ConfigFile {
    fn load(path: &PathBuf) -> Result<Self, Error> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error::new(e.kind(), format!("{}: {e}", path.display())))?;
        serde_json::from_str(&text)
            .map_err(|e| Error::other(format!("invalid config {}: {e}", path.display())))
    }
}

/// HashMesh Node (server). Serves one architecture over TCP and answers pings over UDP on the same address.
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    /// JSON file with the settings of the Node (see --init-config). Flags override it
    #[arg(short, long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Writes a template config file (default: node.json) and exits. Never overwrites an existing file
    #[arg(long, value_name = "FILE", num_args = 0..=1, default_missing_value = "node.json")]
    init_config: Option<PathBuf>,

    /// Type of architecture to host: "shout" or "neighbour"
    #[arg(short, long)]
    target_type: Option<NodePossibleArchitecture>,

    /// Address to listen on (TCP for users and Nodes, UDP for pings) [default: 0.0.0.0:7777]
    #[arg(short, long)]
    bind: Option<String>,

    /// Minimum seconds between two messages of the same user (0 disables it)
    #[arg(long)]
    rate_limit: Option<u32>,

    /// Maximum amount of users connected at once (unlimited if not set)
    #[arg(long)]
    user_count: Option<u32>,

    /// Seconds to wait for a peer to complete a handshake
    #[arg(long)]
    timeout: Option<u32>,

    /// Regex that every user ID has to match (defaults to UUID v7)
    #[arg(long)]
    userid_format_rule: Option<String>,

    /// Maximum length of an encrypted message, in bytes
    #[arg(long)]
    max_message_length: Option<u32>,

    /// Address of another Node to pair with (Neighbour only), can be given many times
    #[arg(long)]
    pair: Vec<String>,
}

/// Everything the Node needs, once the flags, the config file and the defaults are merged.
struct Resolved {
    target_type: NodePossibleArchitecture,
    bind: String,
    settings: NodeSettings,
    pair: Vec<String>,
}

impl Args {
    fn resolve(self) -> Result<Resolved, Error> {
        let file = match &self.config {
            Some(path) => ConfigFile::load(path)?,
            None => ConfigFile::default(),
        };

        let target_type = match (self.target_type, file.target_type) {
            (Some(flag), _) => flag,
            (None, Some(text)) => text
                .parse::<NodePossibleArchitecture>()
                .map_err(|e| Error::other(format!("invalid target_type {text:?}: {e}")))?,
            (None, None) => {
                return Err(Error::other(
                    "the architecture is required: --target-type or \"target_type\" in the config",
                ));
            }
        };
        let bind = self
            .bind
            .or(file.bind)
            .unwrap_or_else(|| DEFAULT_BIND.to_string());
        bind.parse::<std::net::SocketAddr>()
            .map_err(|e| Error::other(format!("invalid bind address {bind:?}: {e}")))?;

        let mut settings = NodeSettings::new(target_type);
        if let Some(seconds) = self.rate_limit.or(file.rate_limit) {
            settings = settings.with_rate_limit(seconds);
        }
        if let Some(seconds) = self.timeout.or(file.timeout) {
            settings = settings.with_timeout(seconds);
        }
        if let Some(length) = self.max_message_length.or(file.max_message_length) {
            settings = settings.with_max_message_length(length);
        }
        if let Some(max_users) = self.user_count.or(file.user_count) {
            settings = settings.with_user_count(max_users);
        }
        if let Some(rule) = self.userid_format_rule.or(file.userid_format_rule) {
            settings = settings.with_userid_format_rule(rule);
        }
        settings.validate()?;

        let pair = if self.pair.is_empty() { file.pair } else { self.pair };
        if !pair.is_empty() && target_type != NodePossibleArchitecture::Neighbour {
            return Err(Error::other(
                "pairing only makes sense for the neighbour architecture",
            ));
        }

        Ok(Resolved {
            target_type,
            bind,
            settings,
            pair,
        })
    }
}

/// Writes the template, refusing to touch a file that already exists.
fn init_config(path: &PathBuf) -> Result<(), Error> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    file.write_all(CONFIG_TEMPLATE.as_bytes())?;
    println!("wrote {}", path.display());
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let args = Args::parse();
    if let Some(path) = &args.init_config {
        return init_config(path);
    }
    let Resolved {
        target_type,
        bind,
        settings,
        pair,
    } = args.resolve()?;

    let listener = TcpListener::bind(&bind).await?;
    let ping_socket = UdpSocket::bind(&bind).await?;
    println!("{target_type} node listening on {bind}");

    let ping = tokio::spawn(serve_ping(ping_socket, settings.clone()));

    let serving = async {
        match target_type {
            NodePossibleArchitecture::Shout => ShoutNode::new(settings)?.serve(listener).await,
            NodePossibleArchitecture::Neighbour => {
                let node = NeighbourNode::new(settings)?;
                for addr in &pair {
                    match node.pair_with(addr.clone()).await {
                        Ok(()) => println!("paired with {addr}"),
                        Err(e) => eprintln!("could not pair with {addr}: {e}"),
                    }
                }
                node.serve(listener).await
            }
        }
    };

    tokio::select! {
        result = serving => result,
        result = ping => result.map_err(Error::other)?,
    }
}
