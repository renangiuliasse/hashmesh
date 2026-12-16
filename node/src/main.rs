use std::{io::Error, path::PathBuf, sync::Arc};

use clap::Parser;
use serde::Deserialize;
use tokio::net::{TcpListener, UdpSocket};

use lib::{
    NodePossibleArchitecture,
    node::{
        DEFAULT_RELOAD_NOTICE, NodeSettings, log::NodeLog, neighbour::NeighbourNode,
        serve_ping_logged, shout::ShoutNode,
    },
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
    /// Log connections, handshakes, pings and ID changes to stdout.
    verbose: Option<bool>,
    /// What users are told when a reload of the settings disconnects them.
    reload_notice: Option<String>,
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

    /// Log to stdout who connects and disconnects, handshakes, pings and ID changes (never message contents)
    #[arg(short, long)]
    verbose: bool,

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
    verbose: bool,
    notice: String,
}

impl Args {
    /// Merges the flags, the config file (read again every time) and the defaults. A flag always wins.
    fn resolve(&self) -> Result<Resolved, Error> {
        let file = match &self.config {
            Some(path) => ConfigFile::load(path)?,
            None => ConfigFile::default(),
        };

        let target_type = match (self.target_type, file.target_type.clone()) {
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
            .clone()
            .or(file.bind.clone())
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
        if let Some(rule) = self.userid_format_rule.clone().or(file.userid_format_rule) {
            settings = settings.with_userid_format_rule(rule);
        }
        settings.validate()?;

        let pair = if self.pair.is_empty() {
            file.pair
        } else {
            self.pair.clone()
        };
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
            verbose: self.verbose || file.verbose.unwrap_or(false),
            notice: file
                .reload_notice
                .unwrap_or_else(|| DEFAULT_RELOAD_NOTICE.to_string()),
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

/// The Node that is running, whatever architecture it serves.
#[derive(Clone)]
enum Running {
    Shout(ShoutNode),
    Neighbour(NeighbourNode),
}
impl Running {
    fn log(&self) -> NodeLog {
        match self {
            Running::Shout(node) => node.log().clone(),
            Running::Neighbour(node) => node.log().clone(),
        }
    }

    fn reload(&self, settings: NodeSettings, notice: &str) -> Result<bool, Error> {
        match self {
            Running::Shout(node) => node.reload(settings, notice),
            Running::Neighbour(node) => node.reload(settings, notice),
        }
    }
}

/// What a SIGHUP does: the config file is read again and, if the settings changed, the Node enforces them and
/// disconnects its users (they are told why). Nothing changes if the file can't be used.
#[cfg(unix)]
fn reload_on_sighup(args: Arc<Args>, running: Running, started: Resolved) {
    use tokio::signal::unix::{SignalKind, signal};

    tokio::spawn(async move {
        let mut hangups = match signal(SignalKind::hangup()) {
            Ok(hangups) => hangups,
            Err(e) => return eprintln!("can't listen for SIGHUP, settings can't be reloaded: {e}"),
        };
        while hangups.recv().await.is_some() {
            if args.config.is_none() {
                println!("SIGHUP: no --config file, nothing to reload");
                continue;
            }
            let new = match args.resolve() {
                Ok(new) => new,
                Err(e) => {
                    eprintln!("reload failed, keeping the current settings: {e}");
                    continue;
                }
            };

            if new.bind != started.bind {
                eprintln!(
                    "reload: changing bind needs a restart, still on {}",
                    started.bind
                );
            }
            if new.target_type != started.target_type {
                eprintln!(
                    "reload: changing target_type needs a restart, still {}",
                    started.target_type
                );
            }
            if new.pair != started.pair {
                eprintln!("reload: pair is only read at start");
            }

            let log = running.log();
            let was_verbose = log.is_verbose();
            if was_verbose && !new.verbose {
                log.info(format_args!("verbose logging off"));
            }
            log.set_verbose(new.verbose);
            if !was_verbose && new.verbose {
                log.info(format_args!("verbose logging on"));
            }

            match running.reload(new.settings, &new.notice) {
                Ok(true) => println!("reloaded the settings, users were disconnected"),
                Ok(false) => println!("reloaded, the settings did not change"),
                Err(e) => eprintln!("reload failed, keeping the current settings: {e}"),
            }
        }
    });
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let args = Args::parse();
    if let Some(path) = &args.init_config {
        return init_config(path);
    }
    let args = Arc::new(args);
    let started = args.resolve()?;

    let (running, serving_node) = match started.target_type {
        NodePossibleArchitecture::Shout => {
            let node = ShoutNode::new(started.settings.clone())?;
            (Running::Shout(node.clone()), Running::Shout(node))
        }
        NodePossibleArchitecture::Neighbour => {
            let node = NeighbourNode::new(started.settings.clone())?;
            (Running::Neighbour(node.clone()), Running::Neighbour(node))
        }
    };
    running.log().set_verbose(started.verbose);

    let listener = TcpListener::bind(&started.bind).await?;
    let ping_socket = UdpSocket::bind(&started.bind).await?;
    println!(
        "{} node listening on {}{}",
        started.target_type,
        started.bind,
        if started.verbose { " (verbose)" } else { "" }
    );

    let ping = tokio::spawn(serve_ping_logged(
        ping_socket,
        started.settings.clone(),
        running.log(),
    ));

    let pair = started.pair.clone();
    #[cfg(unix)]
    reload_on_sighup(args, running.clone(), started);

    let serving = async {
        match serving_node {
            Running::Shout(node) => node.serve(listener).await,
            Running::Neighbour(node) => {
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
