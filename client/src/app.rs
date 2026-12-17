use gpui_kit::{
    AppContext, Context, Entity, Subscription, Task, Window,
    base::input::{InputEvent, InputState},
    component::{WindowExt, notification::Notification},
};
use lib::{
    DenialReason,
    client::{User, gpg},
};
use tokio::sync::mpsc::UnboundedSender;

use crate::{
    model::{self, Arch, Bubble, ConnId, Connection, Filter, Secure, Status},
    net::{self, Command, Event},
    store::{self, Saved},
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

/// Asks for the ID the user wants on a connection.
pub struct IdSheet {
    pub conn: ConnId,
    pub input: Entity<InputState>,
    pub error: Option<String>,
}

/// Picks the GPG keys of a connection.
pub struct GpgSheet {
    pub conn: ConnId,
    /// Still asking gpg for the keys.
    pub loading: bool,
    pub secret: Vec<gpg::Key>,
    pub public: Vec<gpg::Key>,
    pub my: Option<usize>,
    pub to: Option<usize>,
    pub error: Option<String>,
}

pub struct Sheet {
    /// The connection being edited, `None` when creating a new one.
    pub editing: Option<ConnId>,
    pub arch: Arch,
    pub listen: bool,
    pub temporary: bool,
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
    pub id_sheet: Option<IdSheet>,
    pub gpg_sheet: Option<GpgSheet>,
    /// `gpg` was found on this machine.
    pub gpg_ready: bool,
    pub composer_error: Option<String>,
    /// Keeps the chat pinned to the newest message.
    pub auto_scroll: bool,
    pub chat_scroll: gpui_kit::ScrollHandle,
    /// Height of the details pane, changed by dragging the splitter.
    pub details_h: f32,
    pub resizing: bool,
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

        let pump = cx.spawn_in(window, async move |this, cx| {
            while let Some(event) = events.recv().await {
                if this
                    .update_in(cx, |ws, window, cx| {
                        ws.apply(event, window, cx);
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
            id_sheet: None,
            gpg_sheet: None,
            gpg_ready: false,
            composer_error: None,
            auto_scroll: true,
            chat_scroll: gpui_kit::ScrollHandle::new(),
            details_h: 300.,
            resizing: false,
            search,
            composer,
            dest,
            next_id: 1,
            commands,
            _pump: pump,
            _subscriptions: subscriptions,
        };
        ws.load_saved();
        ws.connect_from_args();
        ws.probe_gpg(cx);
        ws
    }

    // checks if gpg can be actually used
    fn probe_gpg(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            let ready = cx
                .background_executor()
                .spawn(async { gpg::available() })
                .await;
            let _ = this.update(cx, |ws, cx| {
                ws.gpg_ready = ready;
                cx.notify();
            });
        })
        .detach();
    }

    pub fn open_gpg_sheet(&mut self, id: ConnId, cx: &mut Context<Self>) {
        let current = self
            .conns
            .iter()
            .find(|c| c.id == id)
            .and_then(|c| c.gpg.clone());
        self.gpg_sheet = Some(GpgSheet {
            conn: id,
            loading: true,
            secret: Vec::new(),
            public: Vec::new(),
            my: None,
            to: None,
            error: None,
        });
        self.selected = Some(id);
        cx.spawn(async move |this, cx| {
            let keys = cx
                .background_executor()
                .spawn(async { (gpg::secret_keys(), gpg::public_keys()) })
                .await;
            let _ = this.update(cx, |ws, cx| {
                if let Some(sheet) = &mut ws.gpg_sheet
                    && sheet.conn == id
                {
                    sheet.loading = false;
                    match keys {
                        (Ok(secret), Ok(public)) => {
                            sheet.my = current
                                .as_ref()
                                .and_then(|c| secret.iter().position(|k| *k == c.my));
                            sheet.to = current
                                .as_ref()
                                .and_then(|c| public.iter().position(|k| *k == c.to));
                            sheet.secret = secret;
                            sheet.public = public;
                        }
                        (Err(e), _) | (_, Err(e)) => sheet.error = Some(e),
                    }
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    pub fn submit_gpg_sheet(&mut self, cx: &mut Context<Self>) {
        let Some(sheet) = &mut self.gpg_sheet else {
            return;
        };
        let (Some(my), Some(to)) = (sheet.my, sheet.to) else {
            sheet.error = Some("Pick your key and the key to encrypt to".into());
            cx.notify();
            return;
        };
        let choice = gpg::Choice {
            my: sheet.secret[my].clone(),
            to: sheet.public[to].clone(),
        };
        let id = sheet.conn;
        self.gpg_sheet = None;
        if let Some(conn) = self.conn_mut(id) {
            conn.log.push(format!(
                "GPG on: signing as {}, encrypting to {}",
                choice.my.uid, choice.to.uid
            ));
            conn.gpg = Some(choice);
        }
        cx.notify();
    }

    pub fn gpg_off(&mut self, id: ConnId, cx: &mut Context<Self>) {
        self.gpg_sheet = None;
        if let Some(conn) = self.conn_mut(id) {
            conn.gpg = None;
            conn.log.push("GPG off".into());
        }
        cx.notify();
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
            self.connect(arch, String::new(), addr, key.clone(), false, true);
        }
    }

    /// Saved connections come back closed, they are opened by the user (double click or the menu).
    fn load_saved(&mut self) {
        for saved in store::load() {
            let Some(arch) = saved.arch() else { continue };
            let id = self.next_id;
            self.next_id += 1;
            let mut conn = Connection::new(id, saved.name, arch, saved.addr);
            conn.status = Status::Closed;
            conn.key = saved.key;
            conn.listen = saved.listen;
            conn.my_id = saved.my_id;
            conn.temporary = false;
            conn.me = conn.my_id.clone().unwrap_or_else(|| self.me.clone());
            self.conns.push(conn);
        }
    }

    /// Writes every connection that is not temporary.
    fn persist(&mut self) {
        let saved: Vec<Saved> = self
            .conns
            .iter()
            .filter(|c| !c.temporary)
            .map(Saved::from_connection)
            .collect();
        if let Err(e) = store::save(&saved) {
            let note = format!("Could not save connections: {e}");
            if let Some(conn) = self.selected.and_then(|id| self.conn_mut(id)) {
                conn.log.push(note);
            }
        }
    }

    /// The ID of the selected connection, or the default one.
    pub fn current_me(&self) -> String {
        self.selected()
            .map(|c| c.me.clone())
            .filter(|me| !me.is_empty())
            .unwrap_or_else(|| self.me.clone())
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

    fn apply(&mut self, event: Event, window: &mut Window, cx: &mut Context<Self>) {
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
                    // a Node that changed its rules since the last time is worth knowing
                    if let Some(before) = &conn.node {
                        for line in model::differences(before, &settings) {
                            conn.log.push(format!("Node setting changed: {line}"));
                        }
                    }
                    conn.node = Some(settings);
                }
            }
            Event::Disconnected(id, reason) => {
                if let Some(conn) = self.conn_mut(id) {
                    conn.log
                        .push(format!("Node disconnected this session: {reason}"));
                    if let Some(node) = &conn.node {
                        conn.log.push("Node settings were:".into());
                        conn.log
                            .extend(model::describe(node).into_iter().map(|l| format!("  {l}")));
                    }
                }
                window.push_notification(Notification::warning(reason), cx);
            }
            Event::Incoming(id, bubble) => {
                if let Some(conn) = self.conn_mut(id) {
                    conn.received += 1;
                    let armored = bubble.text.starts_with(gpg::ARMOR_START);
                    let mut bubble = bubble;
                    if armored {
                        bubble.secure = if conn.gpg.is_some() {
                            Secure::Working
                        } else {
                            Secure::Failed("GPG is off for this connection".into())
                        };
                    }
                    let working = armored && conn.gpg.is_some();
                    let text = bubble.text.clone();
                    conn.chat.push(bubble);
                    if working {
                        let index = conn.chat.len() - 1;
                        cx.spawn(async move |this, cx| {
                            let result = cx
                                .background_executor()
                                .spawn(async move { gpg::decrypt(&text) })
                                .await;
                            let _ = this.update(cx, |ws, cx| {
                                if let Some(bubble) =
                                    ws.conn_mut(id).and_then(|c| c.chat.get_mut(index))
                                {
                                    match result {
                                        Ok((plain, signer)) => {
                                            bubble.text = plain;
                                            bubble.secure = Secure::Encrypted { signer };
                                        }
                                        Err(e) => bubble.secure = Secure::Failed(e),
                                    }
                                }
                                cx.notify();
                            });
                        })
                        .detach();
                    }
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
            Event::Me(id, me) => {
                if let Some(conn) = self.conn_mut(id) {
                    conn.me = me;
                }
            }
            Event::IdChanged(id, me) => {
                if let Some(conn) = self.conn_mut(id) {
                    conn.log.push(format!("Your ID is now {me}"));
                    conn.me = me.clone();
                    conn.my_id = Some(me);
                }
                self.persist();
            }
            Event::NodeRefused(id, denial) => {
                let reasons = [
                    DenialReason::NodeInvalidUserIDFormatRule,
                    DenialReason::MessageTooLong,
                    DenialReason::MessageToSelf,
                ];

                if !reasons.iter().any(|reason| matches!(denial.reason, reason)) {
                    return;
                }

                if let Some(conn) = self.conn_mut(id) {
                    if let Some(mut bubble) = conn.chat.pop() {
                        bubble.node_refused = true;
                        conn.chat.push(bubble);
                    }
                    cx.notify();
                }
            }
        }
    }

    pub fn connect(
        &mut self,
        arch: Arch,
        name: String,
        addr: String,
        key: String,
        listen: bool,
        temporary: bool,
    ) {
        if arch == Arch::WorstFlood
            && let Some(mesh) = self
                .conns
                .iter()
                .find(|c| c.arch == Arch::WorstFlood && c.status == Status::Online)
        {
            let id = mesh.id;
            self.selected = Some(id);
            let me = mesh.my_id.clone();
            let _ = self.commands.send(Command::Connect {
                id,
                arch,
                addr,
                key,
                listen,
                me,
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
        let mut conn = Connection::new(id, name, arch, addr.clone());
        conn.key = key.clone();
        conn.listen = listen;
        conn.temporary = temporary;
        conn.me = self.me.clone();
        self.conns.push(conn);
        self.selected = Some(id);
        let _ = self.commands.send(Command::Connect {
            id,
            arch,
            addr,
            key,
            listen,
            me: None,
        });
        self.persist();
    }

    /// Opens the connection `id` again with what it was created with. Chats and logs are kept.
    pub fn reconnect(&mut self, id: ConnId, cx: &mut Context<Self>) {
        let Some(conn) = self.conn_mut(id) else {
            return;
        };
        if conn.status == Status::Connecting || conn.status == Status::Listening {
            return;
        }
        conn.status = if conn.listen {
            Status::Listening
        } else {
            Status::Connecting
        };

        // the settings the Node had are kept: if it announces other ones, the difference is logged
        conn.latency = None;
        conn.log.push("Reconnecting".into());
        let command = Command::Connect {
            id,
            arch: conn.arch,
            addr: conn.addr.clone(),
            key: conn.key.clone(),
            listen: conn.listen,
            me: conn.my_id.clone(),
        };
        self.selected = Some(id);
        // ends whatever is left of the old session first
        let _ = self.commands.send(Command::Close { id });
        let sending = self.commands.send(command);

        // refresh the UI after the send event finishes (asyncronously)
        let _ = sending.and_then(|_| {
            cx.notify();
            Ok(())
        });

        // refresh as soon as we're done here (syncronously)
        cx.notify();
    }

    pub fn close(&mut self, id: ConnId, cx: &mut Context<Self>) {
        let _ = self.commands.send(Command::Close { id });
        cx.notify();
    }

    pub fn remove(&mut self, id: ConnId, cx: &mut Context<Self>) {
        let _ = self.commands.send(Command::Close { id });
        self.conns.retain(|c| c.id != id);
        if self.selected == Some(id) {
            self.selected = None;
        }
        self.persist();
        cx.notify();
    }

    /// Only saved connections survive a restart
    pub fn set_temporary(&mut self, id: ConnId, temporary: bool, cx: &mut Context<Self>) {
        if let Some(conn) = self.conn_mut(id) {
            conn.temporary = temporary;
        }
        self.persist();
        cx.notify();
    }

    pub fn open_sheet(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let input = |placeholder: &'static str, cx: &mut Context<Self>, window: &mut Window| {
            cx.new(|cx| InputState::new(window, cx).placeholder(placeholder))
        };
        self.sheet = Some(Sheet {
            editing: None,
            arch: Arch::Shout,
            listen: false,
            temporary: true,
            name: input("Optional", cx, window),
            addr: input("127.0.0.1:7777", cx, window),
            key: input("Shared out of band", cx, window),
            error: None,
        });
        cx.notify();
    }

    /// the connect sheet, filled with what connection id has now
    pub fn edit_sheet(&mut self, id: ConnId, window: &mut Window, cx: &mut Context<Self>) {
        let Some(conn) = self.conns.iter().find(|c| c.id == id).cloned() else {
            return;
        };
        self.open_sheet(window, cx);
        if let Some(sheet) = &mut self.sheet {
            sheet.editing = Some(id);
            sheet.arch = conn.arch;
            sheet.listen = conn.listen;
            sheet.temporary = conn.temporary;
            for (input, value) in [
                (&sheet.name, conn.name),
                (&sheet.addr, conn.addr),
                (&sheet.key, conn.key),
            ] {
                input.update(cx, |input, cx| input.set_value(value, window, cx));
            }
        }
        self.selected = Some(id);
        cx.notify();
    }

    pub fn open_id_sheet(&mut self, id: ConnId, window: &mut Window, cx: &mut Context<Self>) {
        let current = self
            .conns
            .iter()
            .find(|c| c.id == id)
            .map(|c| c.me.clone())
            .unwrap_or_default();
        let input = cx.new(|cx| InputState::new(window, cx).placeholder("Your new ID"));
        input.update(cx, |input, cx| input.set_value(current, window, cx));
        self.id_sheet = Some(IdSheet {
            conn: id,
            input,
            error: None,
        });
        self.selected = Some(id);
        cx.notify();
    }

    /// Asks the Node for the ID and answer is shown in the log
    pub fn submit_id_sheet(&mut self, cx: &mut Context<Self>) {
        let Some(sheet) = &mut self.id_sheet else {
            return;
        };
        let new_id = sheet.input.read(cx).value().trim().to_string();
        let online = self
            .conns
            .iter()
            .find(|c| c.id == sheet.conn)
            .is_some_and(|c| c.status == Status::Online);

        if let Err(reason) = check_id(&new_id) {
            sheet.error = Some(reason.into());
        } else if !online {
            sheet.error = Some("Connect first, the Node has to accept the ID".into());
        } else {
            let id = sheet.conn;
            self.id_sheet = None;
            let _ = self.commands.send(Command::SetId { id, new_id });
        }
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
            let (arch, listen, temporary, editing) =
                (sheet.arch, sheet.listen, sheet.temporary, sheet.editing);
            self.sheet = None;
            match editing {
                Some(id) => {
                    if let Some(conn) = self.conn_mut(id) {
                        conn.name = if name.trim().is_empty() {
                            default_name(arch, &addr)
                        } else {
                            name
                        };
                        conn.arch = arch;
                        conn.addr = addr;
                        conn.key = key;
                        conn.listen = listen;
                        conn.temporary = temporary;
                    }
                    self.persist();
                    self.reconnect(id, cx);
                }
                None => self.connect(arch, name, addr, key, listen, temporary),
            }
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
        let choice = conn.gpg.clone();
        let limit = conn.max_message_len();

        let Some(choice) = choice else {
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
                    node_refused: false,
                    to,
                    secure: Secure::Plain,
                });
            }
            self.composer_error = None;
            self.composer
                .update(cx, |input, cx| input.set_value("", window, cx));
            cx.notify();
            return;
        };

        // encrypted: the bubble keeps what was typed, and the message leaves once gpg is done
        let index = {
            let Some(conn) = self.conn_mut(id) else {
                return;
            };
            conn.chat.push(Bubble {
                text: text.clone(),
                mine: true,
                verified: true,
                node_refused: false,
                to,
                secure: Secure::Working,
            });
            conn.chat.len() - 1
        };
        self.composer_error = None;
        self.composer
            .update(cx, |input, cx| input.set_value("", window, cx));
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { gpg::encrypt(&choice, &text) })
                .await
                .and_then(|sealed| {
                    if sealed.len() > limit {
                        Err(format!(
                            "The encrypted message is {} bytes, the limit is {limit}",
                            sealed.len()
                        ))
                    } else {
                        Ok(sealed)
                    }
                });
            let _ = this.update(cx, |ws, cx| {
                let outcome = match &result {
                    Ok(_) => Secure::Encrypted { signer: None },
                    Err(e) => Secure::Failed(e.clone()),
                };
                if let Some(conn) = ws.conn_mut(id) {
                    if let Some(bubble) = conn.chat.get_mut(index) {
                        bubble.secure = outcome;
                    }
                    match &result {
                        Ok(_) => conn.sent += 1,
                        Err(e) => conn.log.push(format!("Not sent: {e}")),
                    }
                }
                match result {
                    Ok(sealed) => {
                        let _ = ws.commands.send(Command::Send {
                            id,
                            text: sealed,
                            dest,
                        });
                    }
                    Err(e) => ws.composer_error = Some(e),
                }
                cx.notify();
            });
        })
        .detach();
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
            self.persist();
        }
    }

    pub fn copy_id(&self, window: &mut Window, cx: &mut Context<Self>) {
        crate::ui::copy(self.current_me(), window, cx);
    }

    pub fn totals(&self) -> (usize, usize, usize) {
        let online = model::count(&self.conns, Filter::Online);
        let sent = self.conns.iter().map(|c| c.sent).sum();
        let received = self.conns.iter().map(|c| c.received).sum();
        (online, sent, received)
    }
}

/// What the Node accepts at most: the ID is padded to this many bytes, so a longer one would be cut.
fn check_id(id: &str) -> Result<(), &'static str> {
    if id.is_empty() {
        Err("Enter an ID")
    } else if id.len() > lib::USER_ID_SIZE {
        Err("An ID has at most 32 characters")
    } else if !id.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        Err("An ID is printable ASCII, without spaces")
    } else {
        Ok(())
    }
}

fn default_name(arch: Arch, addr: &str) -> String {
    match arch {
        Arch::WorstFlood => "Local mesh".into(),
        _ if addr.is_empty() => arch.label().into(),
        _ => addr.into(),
    }
}
