use std::io::Error;

use clap::Parser;
use tokio::net::{TcpListener, UdpSocket};

use lib::{
    NodePossibleArchitecture,
    node::{NodeSettings, neighbour::NeighbourNode, serve_ping, shout::ShoutNode},
};

/// HashMesh Node (server). Serves one architecture over TCP and answers pings over UDP on the same address.
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    /// Type of architecture to host: "shout" or "neighbour"
    #[arg(short, long)]
    target_type: NodePossibleArchitecture,

    /// Address to listen on (TCP for users and Nodes, UDP for pings)
    #[arg(short, long, default_value = "0.0.0.0:7777")]
    bind: String,

    /// Minimum seconds between two messages of the same user (0 disables it)
    #[arg(long, default_value_t = 0)]
    rate_limit: u32,

    /// Maximum amount of users connected at once (unlimited if not set)
    #[arg(long)]
    user_count: Option<u32>,

    /// Seconds to wait for a peer to complete a handshake
    #[arg(long, default_value_t = 30)]
    timeout: u32,

    /// Regex that every user ID has to match (defaults to UUID v7)
    #[arg(long)]
    userid_format_rule: Option<String>,

    /// Maximum length of an encrypted message, in bytes
    #[arg(long, default_value_t = lib::MESSAGE_MAX_SIZE as u32)]
    max_message_length: u32,

    /// Address of another Node to pair with (Neighbour only), can be given many times
    #[arg(long)]
    pair: Vec<String>,
}

impl Args {
    fn settings(&self) -> NodeSettings {
        let mut settings = NodeSettings::new(self.target_type)
            .with_rate_limit(self.rate_limit)
            .with_timeout(self.timeout)
            .with_max_message_length(self.max_message_length);
        if let Some(max_users) = self.user_count {
            settings = settings.with_user_count(max_users);
        }
        if let Some(rule) = &self.userid_format_rule {
            settings = settings.with_userid_format_rule(rule.clone());
        }
        settings
    }
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let args = Args::parse();
    let settings = args.settings();
    settings.validate()?;

    if !args.pair.is_empty() && args.target_type != NodePossibleArchitecture::Neighbour {
        return Err(Error::other(
            "--pair only makes sense for the neighbour architecture",
        ));
    }

    let listener = TcpListener::bind(&args.bind).await?;
    let ping_socket = UdpSocket::bind(&args.bind).await?;
    println!("{} node listening on {}", args.target_type, args.bind);

    let ping = tokio::spawn(serve_ping(ping_socket, settings.clone()));

    let serving = async {
        match args.target_type {
            NodePossibleArchitecture::Shout => ShoutNode::new(settings)?.serve(listener).await,
            NodePossibleArchitecture::Neighbour => {
                let node = NeighbourNode::new(settings)?;
                for addr in &args.pair {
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
