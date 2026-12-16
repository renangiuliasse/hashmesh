use gpui_kit::{
    AppContext, ClipboardItem, Context, Entity, Subscription, Task, Window,
    base::input::{InputEvent, InputState},
};
use lib::client::User;
use tokio::sync::mpsc::UnboundedSender;

use crate::{
    model::{self, Arch, Bubble, ConnId, Connection, Filter, Status},
    net::{self, Command, Event},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Messages,
    General,
    Peers,
    Log,
}

impl Tab {
    pub const ALL: [Tab; 4] = [Tab::Messages, Tab::General, Tab::Peers, Tab::Log];

    pub fn label(self) -> &'static str {
        match self {
            Tab::Messages => "Messages",
            Tab::General => "General",
            Tab::Peers => "Peers",
            Tab::Log => "Log",
        }
    }
}

pub struct Sheet {
    pub arch: Arch,
    pub listen: bool,
    pub name: Entity<InputState>,
    pub addr: Entity<InputState>,
    pub key: Entity<InputState>,
    pub error: Option<String>,
}

pub struct Workspace {
    pub me: String,
    pub conns: Vec<Connection>,
    pub selected: Option<ConnId>,
    pub filter: Filter,
    pub tab: Tab,
    pub sheet: Option<Sheet>,
    pub composer_error: Option<String>,
    pub search: Entity<InputState>,
    pub composer: Entity<InputState>,
    pub dest: Entity<InputState>,
    next_id: ConnId,
    commands: UnboundedSender<Command>,
    _pump: Task<()>,
    _subscriptions: Vec<Subscription>,
}

impl Workspace {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let me = User::new().id_string();
        let (commands, mut events) = net::start(me.clone());

        let pump = cx.spawn(async move |this, cx| {
            while let Some(event) = events.recv().await {
                if this
                    .update(cx, |ws, cx| {
                        ws.apply(event);
                        cx.notify();
                    })
                    .is_err()
                {
                    break;
                }
            }
        });

        let search = cx.new(|cx| InputState::new(window, cx).placeholder("Search connections"));
        let composer = cx.new(|cx| InputState::new(window, cx).placeholder("Message"));
        let dest = cx.new(|cx| InputState::new(window, cx).placeholder("Recipient ID"));

        let subscriptions = vec![
            cx.subscribe_in(&search, window, |_, _, _: &InputEvent, _, cx| cx.notify()),
            cx.subscribe_in(
                &composer,
                window,
                |ws, _, event: &InputEvent, window, cx| {
                    if let InputEvent::PressEnter { .. } = event {
                        ws.send(window, cx);
                    }
                },
            ),
        ];

        let mut ws = Workspace {
            me,
            conns: Vec::new(),
            selected: None,
            filter: Filter::All,
            tab: Tab::Messages,
            sheet: None,
            composer_error: None,
            search,
            composer,
            dest,
            next_id: 1,
            commands,
            _pump: pump,
            _subscriptions: subscriptions,
        };
        ws.connect_from_args();
        ws
    }

    /// `hashmesh shout@127.0.0.1:7777 neighbour@host:7777 --key secret`
    fn connect_from_args(&mut self) {
        let mut args = std::env::args().skip(1);
        let mut targets = Vec::new();
        let mut key = String::new();
        while let Some(arg) = args.next() {
            if arg == "--key" {
                key = args.next().unwrap_or_default();
            } else if let Some((arch, addr)) = arg.split_once('@') {
                let arch = Arch::ALL
                    .into_iter()
                    .find(|a| a.label().eq_ignore_ascii_case(arch));
                if let Some(arch) = arch {
                    targets.push((arch, addr.to_string()));
                }
            }
        }
        for (arch, addr) in targets {
            self.connect(arch, String::new(), addr, key.clone(), false);
        }
    }

    pub fn selected(&self) -> Option<&Connection> {
        self.selected
            .and_then(|id| self.conns.iter().find(|c| c.id == id))
    }

    fn conn_mut(&mut self, id: ConnId) -> Option<&mut Connection> {
        self.conns.iter_mut().find(|c| c.id == id)
    }

    pub fn visible(&self, cx: &gpui_kit::App) -> Vec<&Connection> {
        let query = self.search.read(cx).value();
        model::visible(&self.conns, self.filter, &query)
    }

    fn apply(&mut self, event: Event) {
        match event {
            Event::Status(id, status) => {
                if let Some(conn) = self.conn_mut(id) {
                    let note = match &status {
                        Status::Failed(reason) => Some(reason.clone()),
                        Status::Closed => Some("Connection closed".into()),
                        _ => None,
                    };
                    conn.status = status;
                    conn.log.extend(note);
                }
            }
            Event::Node(id, settings) => {
                if let Some(conn) = self.conn_mut(id) {
                    conn.node = Some(settings);
                }
            }
            Event::Incoming(id, bubble) => {
                if let Some(conn) = self.conn_mut(id) {
                    conn.received += 1;
                    conn.chat.push(bubble);
                }
            }
            Event::Peers(id, peers) => {
                if let Some(conn) = self.conn_mut(id) {
                    conn.peers = peers;
                }
            }
            Event::Latency(id, latency) => {
                if let Some(conn) = self.conn_mut(id) {
                    conn.latency = Some(latency);
                }
            }
            Event::Log(id, line) => {
                if let Some(conn) = self.conn_mut(id) {
                    conn.log.push(line);
                }
            }
        }
    }

    pub fn connect(&mut self, arch: Arch, name: String, addr: String, key: String, listen: bool) {
        if arch == Arch::WorstFlood
            && let Some(mesh) = self
                .conns
                .iter()
                .find(|c| c.arch == Arch::WorstFlood && c.status == Status::Online)
        {
            let id = mesh.id;
            self.selected = Some(id);
            let _ = self.commands.send(Command::Connect {
                id,
                arch,
                addr,
                key,
                listen,
            });
            return;
        }

        let id = self.next_id;
        self.next_id += 1;
        let name = if name.trim().is_empty() {
            default_name(arch, &addr)
        } else {
            name
        };
        self.conns
            .push(Connection::new(id, name, arch, addr.clone()));
        self.selected = Some(id);
        let _ = self.commands.send(Command::Connect {
            id,
            arch,
            addr,
            key,
            listen,
        });
    }

    pub fn open_sheet(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let input = |placeholder: &'static str, cx: &mut Context<Self>, window: &mut Window| {
            cx.new(|cx| InputState::new(window, cx).placeholder(placeholder))
        };
        self.sheet = Some(Sheet {
            arch: Arch::Shout,
            listen: false,
            name: input("Optional", cx, window),
            addr: input("127.0.0.1:7777", cx, window),
            key: input("Shared out of band", cx, window),
            error: None,
        });
        cx.notify();
    }

    pub fn submit_sheet(&mut self, cx: &mut Context<Self>) {
        let Some(sheet) = &mut self.sheet else { return };
        let addr = sheet.addr.read(cx).value().trim().to_string();
        let key = sheet.key.read(cx).value().to_string();
        let name = sheet.name.read(cx).value().to_string();

        if addr.is_empty() && sheet.arch != Arch::WorstFlood {
            sheet.error = Some("Enter an address".into());
        } else if key.is_empty() {
            sheet.error = Some("Without a key, the MAC proves nothing".into());
        } else {
            let (arch, listen) = (sheet.arch, sheet.listen);
            self.sheet = None;
            self.connect(arch, name, addr, key, listen);
        }
        cx.notify();
    }

    pub fn send(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(conn) = self.selected() else { return };
        let text = self.composer.read(cx).value().to_string();
        let dest = self.dest.read(cx).value().to_string();

        if let Err(reason) = model::check_outgoing(conn, &text, &dest) {
            self.composer_error = Some(reason);
            cx.notify();
            return;
        }

        let id = conn.id;
        let to = conn
            .arch
            .needs_destination()
            .then(|| dest.trim().to_string());
        let _ = self.commands.send(Command::Send {
            id,
            text: text.clone(),
            dest,
        });
        if let Some(conn) = self.conn_mut(id) {
            conn.sent += 1;
            conn.chat.push(Bubble {
                text,
                mine: true,
                verified: true,
                to,
            });
        }
        self.composer_error = None;
        self.composer
            .update(cx, |input, cx| input.set_value("", window, cx));
        cx.notify();
    }

    pub fn ping_selected(&mut self) {
        if let Some(conn) = self.selected() {
            let _ = self.commands.send(Command::Ping {
                id: conn.id,
                addr: conn.addr.clone(),
            });
        }
    }

    pub fn close_selected(&mut self) {
        if let Some(id) = self.selected {
            let _ = self.commands.send(Command::Close { id });
        }
    }

    pub fn remove_selected(&mut self) {
        if let Some(id) = self.selected.take() {
            let _ = self.commands.send(Command::Close { id });
            self.conns.retain(|c| c.id != id);
        }
    }

    pub fn copy_id(&self, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(self.me.clone()));
    }

    pub fn totals(&self) -> (usize, usize, usize) {
        let online = model::count(&self.conns, Filter::Online);
        let sent = self.conns.iter().map(|c| c.sent).sum();
        let received = self.conns.iter().map(|c| c.received).sum();
        (online, sent, received)
    }
}

fn default_name(arch: Arch, addr: &str) -> String {
    match arch {
        Arch::WorstFlood => "Local mesh".into(),
        _ if addr.is_empty() => arch.label().into(),
        _ => addr.into(),
    }
}
