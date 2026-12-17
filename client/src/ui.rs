use gpui_kit::{
    Animation, AnimationExt, AnyElement, App, ClickEvent, ClipboardItem, Context, Div, ElementId,
    FontWeight, Hsla, InteractiveElement, IntoElement, MouseButton, MouseDownEvent, MouseMoveEvent,
    MouseUpEvent, ParentElement, Render, SharedString, Stateful, StatefulInteractiveElement,
    Styled, Window,
    component::{
        Icon, IconName, Sizable, TitleBar, WindowExt,
        input::Input,
        menu::{ContextMenuExt, PopupMenuItem},
        notification::Notification,
    },
    div,
    prelude::FluentBuilder,
    px, relative,
};

use crate::{
    app::{Tab, Workspace},
    model::{Arch, Bubble, ConnId, Connection, Filter, Secure, Status, count},
    theme::{self, SPRING, spring, tint},
};

const TOOLBAR_H: f32 = 52.;
const ROW_H: f32 = 32.;

impl Render for Workspace {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .size_full()
            .relative()
            .flex()
            .flex_col()
            .bg(theme::window())
            .text_color(theme::label())
            .text_size(px(13.))
            .when(self.resizing, |el| el.cursor_row_resize())
            .on_mouse_move(cx.listener(|ws, e: &MouseMoveEvent, window, cx| {
                if ws.resizing {
                    // everything below the splitter: the details pane and the 26px status bar
                    let below = window.viewport_size().height - e.position.y - px(26.);
                    let max = f32::from(window.viewport_size().height) * 0.7;
                    ws.details_h = f32::from(below).clamp(140., max.max(140.));
                    cx.notify();
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|ws, _: &MouseUpEvent, _, cx| {
                    if ws.resizing {
                        ws.resizing = false;
                        cx.notify();
                    }
                }),
            )
            .child(self.toolbar(cx))
            .child(
                div()
                    .flex()
                    .flex_1()
                    .min_h_0()
                    .child(self.sidebar(cx))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .child(self.table(cx))
                            .child(self.splitter(cx))
                            .child(self.details(cx)),
                    ),
            )
            .child(self.status_bar())
            .when(self.sheet.is_some(), |el| el.child(self.sheet_view(cx)))
            .when(self.id_sheet.is_some(), |el| {
                el.child(self.id_sheet_view(cx))
            })
            .when(self.gpg_sheet.is_some(), |el| {
                el.child(self.gpg_sheet_view(cx))
            })
    }
}

fn pressable(id: impl Into<ElementId>) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .items_center()
        .gap_1p5()
        .cursor_pointer()
        .rounded(px(8.))
        .hover(|s| s.bg(theme::hairline()))
        .active(|s| s.opacity(0.6))
}

pub fn copy(text: String, window: &mut Window, cx: &mut App) {
    cx.write_to_clipboard(ClipboardItem::new_string(text));
    window.push_notification(Notification::success("Copied to clipboard"), cx);
}

/// Shown wherever the user is about to open a connection.
fn trust_notice() -> Div {
    div()
        .text_size(px(11.))
        .text_color(theme::tertiary())
        .child(
            "Nodes can log and save connection details such as your IP address, ID and timing. \
             Only connect to Nodes you know and trust.",
        )
}

fn caption(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(11.))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(theme::tertiary())
        .child(text.into())
}

fn dot(color: Hsla) -> Div {
    div().size(px(8.)).rounded_full().bg(color)
}

fn icon(name: IconName, color: Hsla) -> Icon {
    Icon::new(name).small().text_color(color)
}

impl Workspace {
    fn toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let has_selection = self.selected.is_some();
        let tool = |id: &'static str, name: IconName, label: &'static str, enabled: bool| {
            pressable(id)
                .px_2p5()
                .py_1p5()
                .when(!enabled, |el| el.opacity(0.35))
                .child(icon(
                    name,
                    if enabled {
                        theme::blue()
                    } else {
                        theme::secondary()
                    },
                ))
                .child(label)
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        };

        TitleBar::new()
            .h(px(TOOLBAR_H))
            .bg(theme::chrome())
            .border_b_1()
            .border_color(theme::separator())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1()
                    .pl_3()
                    .child(
                        div()
                            .font_weight(FontWeight::BOLD)
                            .text_size(px(15.))
                            .mr_3()
                            .child("HashMesh"),
                    )
                    .child(tool("connect", IconName::Plus, "Connect", true).on_click(
                        cx.listener(|ws, _: &ClickEvent, window, cx| ws.open_sheet(window, cx)),
                    ))
                    .child(
                        tool("ping", IconName::RefreshCw, "Ping", has_selection).on_click(
                            cx.listener(|ws, _: &ClickEvent, _, cx| {
                                ws.ping_selected();
                                cx.notify();
                            }),
                        ),
                    )
                    .child(
                        tool("close", IconName::CircleX, "Disconnect", has_selection).on_click(
                            cx.listener(|ws, _: &ClickEvent, _, cx| {
                                ws.close_selected();
                                cx.notify();
                            }),
                        ),
                    )
                    .child(
                        tool("remove", IconName::Delete, "Remove", has_selection).on_click(
                            cx.listener(|ws, _: &ClickEvent, _, cx| {
                                ws.remove_selected();
                                cx.notify();
                            }),
                        ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .mr_3()
                    .child(
                        div()
                            .w(px(240.))
                            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                            .child(
                                Input::new(&self.search)
                                    .small()
                                    .prefix(icon(IconName::Search, theme::tertiary())),
                            ),
                    )
                    .child(
                        pressable("me")
                            .px_2p5()
                            .py_1()
                            .bg(theme::hairline())
                            .rounded_full()
                            .child(icon(IconName::User, theme::secondary()))
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .text_color(theme::secondary())
                                    .child(short_id(&self.current_me())),
                            )
                            .child(icon(IconName::Copy, theme::tertiary()))
                            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                            .on_click(
                                cx.listener(|ws, _: &ClickEvent, window, cx| {
                                    ws.copy_id(window, cx)
                                }),
                            ),
                    ),
            )
    }

    fn sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let item = |filter: Filter, label: &str, color: Hsla, cx: &mut Context<Self>| {
            let active = self.filter == filter;
            pressable(SharedString::from(format!("filter-{label}")))
                .h(px(28.))
                .px_2()
                .rounded(px(7.))
                .when(active, |el| el.bg(tint(theme::blue(), 0.28)))
                .child(dot(color))
                .child(div().flex_1().child(label.to_string()))
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(theme::secondary())
                        .child(count(&self.conns, filter).to_string()),
                )
                .on_click(cx.listener(move |ws, _: &ClickEvent, _, cx| {
                    ws.filter = filter;
                    cx.notify();
                }))
        };

        div()
            .w(px(212.))
            .flex_shrink_0()
            .flex()
            .flex_col()
            .gap_0p5()
            .p_2()
            .bg(theme::sidebar())
            .border_r_1()
            .border_color(theme::separator())
            .child(caption("STATUS").px_2().pt_2().pb_1())
            .child(item(Filter::All, "All", theme::blue(), cx))
            .child(item(Filter::Online, "Online", theme::green(), cx))
            .child(item(Filter::Connecting, "Connecting", theme::orange(), cx))
            .child(item(Filter::Failed, "Error", theme::red(), cx))
            .child(caption("ARCHITECTURES").px_2().pt_4().pb_1())
            .children(
                Arch::ALL.map(|arch| item(Filter::Arch(arch), arch.label(), theme::arch(arch), cx)),
            )
    }

    fn table(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let header = div()
            .flex()
            .items_center()
            .h(px(28.))
            .px_4()
            .border_b_1()
            .border_color(theme::separator())
            .text_size(px(11.))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(theme::secondary())
            .child(div().flex_1().child("Name"))
            .child(div().w(px(110.)).child("Architecture"))
            .child(div().w(px(170.)).child("Address"))
            .child(div().w(px(104.)).child("Status"))
            .child(div().w(px(56.)).text_right().child("Peers"))
            .child(div().w(px(70.)).text_right().child("Ping"))
            .child(div().w(px(80.)).text_right().child("↑ / ↓"));

        let rows = self.visible(cx);
        let body: AnyElement = if rows.is_empty() {
            self.empty_table(cx).into_any_element()
        } else {
            let mut list = Vec::with_capacity(rows.len());
            for (i, conn) in rows.into_iter().enumerate() {
                list.push(self.row(i, conn, cx));
            }
            let rows = list;
            div()
                .id("rows")
                .flex_1()
                .overflow_y_scroll()
                .children(rows)
                .into_any_element()
        };

        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .child(header)
            .child(body)
    }

    fn empty_table(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let first_time = self.conns.is_empty();
        div()
            .flex_1()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .gap_2()
            .child(
                Icon::new(IconName::Network)
                    .large()
                    .text_color(theme::tertiary()),
            )
            .child(
                div()
                    .text_size(px(15.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(if first_time {
                        "No connections yet"
                    } else {
                        "Nothing matches this filter"
                    }),
            )
            .when(first_time, |el| {
                el.child(
                    div()
                        .text_color(theme::secondary())
                        .child("Connect to a node, a peer or open a local mesh."),
                )
                .child(
                    pressable("empty-connect")
                        .mt_2()
                        .px_4()
                        .py_1p5()
                        .rounded_full()
                        .bg(theme::blue())
                        .text_color(gpui_kit::white())
                        .font_weight(FontWeight::MEDIUM)
                        .child("New connection")
                        .on_click(
                            cx.listener(|ws, _: &ClickEvent, window, cx| ws.open_sheet(window, cx)),
                        ),
                )
            })
    }

    fn row(
        &self,
        index: usize,
        conn: &Connection,
        cx: &mut Context<Self>,
    ) -> impl IntoElement + use<> {
        let id = conn.id;
        let selected = self.selected == Some(id);
        let latency = conn
            .latency
            .map_or("–".to_string(), |d| format!("{} ms", d.as_millis()));
        let peers = match conn.arch {
            Arch::WorstFlood => conn.peers.len().to_string(),
            _ => conn
                .node
                .as_ref()
                .and_then(|n| n.user_count)
                .map_or("–".into(), |n| format!("≤{n}")),
        };

        let ws = cx.entity();
        let (status, temporary, arch) = (conn.status.clone(), conn.temporary, conn.arch);

        div()
            .id(("row", id as usize))
            .flex()
            .items_center()
            .h(px(ROW_H))
            .mx_2()
            .px_2()
            .rounded(px(7.))
            .cursor_pointer()
            .when(index % 2 == 1 && !selected, |el| {
                el.bg(theme::tint(theme::label(), 0.025))
            })
            .when(selected, |el| el.bg(theme::blue()))
            .when(!selected, |el| el.hover(|s| s.bg(theme::hairline())))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .font_weight(FontWeight::MEDIUM)
                    .child(conn.name.clone()),
            )
            .child(
                div()
                    .w(px(110.))
                    .flex()
                    .items_center()
                    .gap_1p5()
                    .child(dot(theme::arch(conn.arch)))
                    .child(conn.arch.label()),
            )
            .child(
                div()
                    .w(px(170.))
                    .truncate()
                    .text_color(if selected {
                        theme::label()
                    } else {
                        theme::secondary()
                    })
                    .child(if conn.addr.is_empty() {
                        "listening".to_string()
                    } else {
                        conn.addr.clone()
                    }),
            )
            .child(div().w(px(104.)).child(status_pill(&conn.status, selected)))
            .child(div().w(px(56.)).text_right().child(peers))
            .child(div().w(px(70.)).text_right().child(latency))
            .child(
                div()
                    .w(px(80.))
                    .text_right()
                    .child(format!("{} / {}", conn.sent, conn.received)),
            )
            .on_click(cx.listener(move |ws, e: &ClickEvent, _, cx| {
                ws.selected = Some(id);
                ws.composer_error = None;
                if e.click_count() == 2 {
                    ws.reconnect(id, cx);
                }
                cx.notify();
            }))
            .context_menu(move |menu, _, _| {
                type Action = fn(&mut Workspace, ConnId, &mut Window, &mut Context<Workspace>);
                let item = |label: &'static str, disabled: bool, action: Action| {
                    let ws = ws.clone();
                    PopupMenuItem::new(label).disabled(disabled).on_click(
                        move |_, window, cx: &mut App| {
                            ws.update(cx, |ws, cx| action(ws, id, window, cx));
                        },
                    )
                };
                let open = matches!(
                    status,
                    Status::Connecting | Status::Online | Status::Listening
                );
                menu.item(item(
                    "Reconnect",
                    status == Status::Connecting || status == Status::Listening,
                    |ws, id, _, cx| ws.reconnect(id, cx),
                ))
                .item(item("Edit settings…", false, |ws, id, window, cx| {
                    ws.edit_sheet(id, window, cx)
                }))
                .when(arch != Arch::P2P, |menu| {
                    menu.item(item(
                        "Set my ID…",
                        status != Status::Online,
                        |ws, id, window, cx| ws.open_id_sheet(id, window, cx),
                    ))
                })
                .item(if temporary {
                    item("Save connection", false, |ws, id, _, cx| {
                        ws.set_temporary(id, false, cx)
                    })
                } else {
                    item("Make temporary", false, |ws, id, _, cx| {
                        ws.set_temporary(id, true, cx)
                    })
                })
                .separator()
                .item(item("Close", !open, |ws, id, _, cx| ws.close(id, cx)))
                .item(item("Remove", false, |ws, id, _, cx| ws.remove(id, cx)))
                .separator()
                .item(
                    PopupMenuItem::element(|_, _| trust_notice().max_w(px(260.)).px_1())
                        .disabled(true),
                )
            })
    }

    /// The bar between the table and the details; dragging it resizes both.
    fn splitter(&self, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .id("splitter")
            .h(px(6.))
            .flex_shrink_0()
            .cursor_row_resize()
            .bg(if self.resizing {
                theme::blue()
            } else {
                theme::separator()
            })
            .hover(|s| s.bg(theme::blue()))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|ws, _: &MouseDownEvent, _, cx| {
                    ws.resizing = true;
                    cx.notify();
                }),
            )
    }

    fn details(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let segmented = div()
            .flex()
            .p(px(2.))
            .gap(px(2.))
            .rounded(px(9.))
            .bg(theme::surface())
            .children(Tab::ALL.map(|tab| {
                let active = self.tab == tab;
                pressable(SharedString::from(format!("tab-{}", tab.label())))
                    .justify_center()
                    .w(px(96.))
                    .py(px(4.))
                    .rounded(px(7.))
                    .text_size(px(12.))
                    .font_weight(if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::NORMAL
                    })
                    .when(active, |el| el.bg(theme::raised()).shadow_sm())
                    .child(tab.label())
                    .on_click(cx.listener(move |ws, _: &ClickEvent, _, cx| {
                        ws.tab = tab;
                        cx.notify();
                    }))
            }));

        let body: AnyElement = match self.selected() {
            None => div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_color(theme::tertiary())
                .child("Pick a connection to see its details")
                .into_any_element(),
            Some(conn) => match self.tab {
                Tab::Messages => self.messages(conn, cx).into_any_element(),
                Tab::General => general(conn, &self.current_me()).into_any_element(),
                Tab::Peers => received(conn).into_any_element(),
                Tab::Log => log(conn).into_any_element(),
            },
        };

        let tab_key = self.tab.label();
        div()
            .h(px(self.details_h))
            .flex_shrink_0()
            .flex()
            .flex_col()
            .border_t_1()
            .border_color(theme::separator())
            .bg(theme::tint(theme::c(0x000000), 0.12))
            .child(div().flex().justify_center().py_2().child(segmented))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .child(body)
                    .with_animation(
                        SharedString::from(format!("tab-body-{tab_key}-{:?}", self.selected)),
                        Animation::new(SPRING).with_easing(spring),
                        |el, t| el.opacity(t).mt(px(6. * (1. - t))),
                    ),
            )
    }

    fn messages(&self, conn: &Connection, cx: &mut Context<Self>) -> impl IntoElement {
        let bubbles: Vec<_> = conn
            .chat
            .iter()
            .enumerate()
            .map(|(i, b)| bubble(i, b))
            .collect();
        if self.auto_scroll {
            self.chat_scroll.scroll_to_bottom();
        }
        let chat: AnyElement = if bubbles.is_empty() {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_color(theme::tertiary())
                .child(match conn.status {
                    Status::Online => "No messages yet. Say hi.",
                    _ => "Messages show up once the connection is online.",
                })
                .into_any_element()
        } else {
            div()
                .id("chat")
                .flex_1()
                .overflow_y_scroll()
                .track_scroll(&self.chat_scroll)
                .px_4()
                .py_2()
                .flex()
                .flex_col()
                .gap_1p5()
                .children(bubbles)
                .into_any_element()
        };

        let send = pressable("send")
            .justify_center()
            .size(px(28.))
            .rounded_full()
            .bg(theme::blue())
            .child(icon(IconName::ArrowUp, gpui_kit::white()))
            .on_click(cx.listener(|ws, _: &ClickEvent, window, cx| ws.send(window, cx)));

        let on = self.auto_scroll;
        let auto = pressable("auto-scroll")
            .px_2()
            .py(px(4.))
            .rounded_full()
            .text_size(px(11.))
            .when(on, |el| {
                el.bg(theme::tint(theme::blue(), 0.18))
                    .text_color(theme::blue())
            })
            .when(!on, |el| el.text_color(theme::secondary()))
            .child(icon(
                IconName::ArrowDown,
                if on { theme::blue() } else { theme::tertiary() },
            ))
            .child("Auto-scroll")
            .on_click(cx.listener(|ws, _: &ClickEvent, _, cx| {
                ws.auto_scroll = !ws.auto_scroll;
                cx.notify();
            }));

        let gpg_on = conn.gpg.is_some();
        let conn_id = conn.id;
        let gpg_pill = self.gpg_ready.then(|| {
            pressable("gpg-pill")
                .px_2()
                .py(px(4.))
                .rounded_full()
                .text_size(px(11.))
                .when(gpg_on, |el| {
                    el.bg(theme::tint(theme::green(), 0.18))
                        .text_color(theme::green())
                })
                .when(!gpg_on, |el| el.text_color(theme::secondary()))
                .child(if gpg_on { "GPG on" } else { "GPG" })
                .on_click(
                    cx.listener(move |ws, _: &ClickEvent, _, cx| ws.open_gpg_sheet(conn_id, cx)),
                )
        });

        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .child(chat)
            .when_some(self.composer_error.clone(), |el, error| {
                el.child(
                    div()
                        .px_4()
                        .pb_1()
                        .text_size(px(12.))
                        .text_color(theme::red())
                        .child(error),
                )
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .px_4()
                    .pb_3()
                    .when(conn.arch.needs_destination(), |el| {
                        el.child(div().w(px(220.)).child(Input::new(&self.dest)))
                    })
                    .child(div().flex_1().child(Input::new(&self.composer)))
                    .child(auto)
                    .children(gpg_pill)
                    .child(send),
            )
    }

    fn status_bar(&self) -> impl IntoElement {
        let (online, sent, received) = self.totals();
        div()
            .flex()
            .items_center()
            .gap_4()
            .h(px(26.))
            .px_4()
            .bg(theme::chrome())
            .border_t_1()
            .border_color(theme::separator())
            .text_size(px(11.))
            .text_color(theme::secondary())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_1p5()
                    .child(dot(if online > 0 {
                        theme::green()
                    } else {
                        theme::gray()
                    }))
                    .child(format!("{online} online")),
            )
            .child(format!("↑ {sent} sent"))
            .child(format!("↓ {received} received"))
            .child(div().flex_1())
            .child(format!("Protocol v{}", env!("CARGO_PKG_VERSION")))
    }

    fn sheet_view(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let sheet = self.sheet.as_ref().expect("sheet is open");

        let arch_picker = div()
            .flex()
            .p(px(2.))
            .gap(px(2.))
            .rounded(px(9.))
            .bg(theme::window())
            .children(Arch::ALL.map(|arch| {
                let active = sheet.arch == arch;
                pressable(SharedString::from(format!("arch-{}", arch.label())))
                    .flex_1()
                    .justify_center()
                    .py(px(5.))
                    .rounded(px(7.))
                    .text_size(px(12.))
                    .when(active, |el| {
                        el.bg(theme::raised()).font_weight(FontWeight::SEMIBOLD)
                    })
                    .child(dot(theme::arch(arch)))
                    .child(arch.label())
                    .on_click(cx.listener(move |ws, _: &ClickEvent, _, cx| {
                        if let Some(sheet) = &mut ws.sheet {
                            sheet.arch = arch;
                            sheet.error = None;
                        }
                        cx.notify();
                    }))
            }));

        let field = |label: &'static str, input: AnyElement| {
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .text_size(px(12.))
                        .text_color(theme::secondary())
                        .child(label),
                )
                .child(input)
        };

        let addr_label = match (sheet.arch, sheet.listen) {
            (Arch::WorstFlood, _) => "Pair with (optional)",
            (Arch::P2P, true) => "Listen on",
            _ => "Address",
        };

        let card = div()
            .id("sheet-card")
            .w(px(440.))
            .flex()
            .flex_col()
            .gap_4()
            .p_5()
            .rounded(px(16.))
            .bg(theme::surface())
            .border_1()
            .border_color(theme::hairline())
            .shadow_2xl()
            .on_click(|_, _, cx: &mut App| cx.stop_propagation())
            .child(
                div()
                    .text_size(px(17.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(if sheet.editing.is_some() {
                        "Edit connection"
                    } else {
                        "New connection"
                    }),
            )
            .child(arch_picker)
            .child(
                div()
                    .text_size(px(12.))
                    .text_color(theme::secondary())
                    .child(sheet.arch.blurb()),
            )
            .child(field("Name", Input::new(&sheet.name).into_any_element()))
            .child(field(
                addr_label,
                Input::new(&sheet.addr).into_any_element(),
            ))
            .child(field(
                "Shared key",
                Input::new(&sheet.key).mask_toggle().into_any_element(),
            ))
            .when(sheet.arch == Arch::P2P, |el| {
                let listen = sheet.listen;
                el.child(
                    pressable("listen")
                        .gap_2()
                        .child(toggle(listen))
                        .child("Wait for the peer to connect to me")
                        .on_click(cx.listener(|ws, _: &ClickEvent, _, cx| {
                            if let Some(sheet) = &mut ws.sheet {
                                sheet.listen = !sheet.listen;
                            }
                            cx.notify();
                        })),
                )
            })
            .child(
                pressable("temporary")
                    .gap_2()
                    .child(toggle(sheet.temporary))
                    .child("Temporary, forget it when the app closes")
                    .on_click(cx.listener(|ws, _: &ClickEvent, _, cx| {
                        if let Some(sheet) = &mut ws.sheet {
                            sheet.temporary = !sheet.temporary;
                        }
                        cx.notify();
                    })),
            )
            .when_some(sheet.error.clone(), |el, error| {
                el.child(
                    div()
                        .text_size(px(12.))
                        .text_color(theme::red())
                        .child(error),
                )
            })
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .child(
                        pressable("cancel")
                            .px_4()
                            .py_1p5()
                            .rounded_full()
                            .bg(theme::raised())
                            .child("Cancel")
                            .on_click(cx.listener(|ws, _: &ClickEvent, _, cx| {
                                ws.sheet = None;
                                cx.notify();
                            })),
                    )
                    .child(
                        pressable("submit")
                            .px_4()
                            .py_1p5()
                            .rounded_full()
                            .bg(theme::blue())
                            .text_color(gpui_kit::white())
                            .font_weight(FontWeight::MEDIUM)
                            .child(if sheet.editing.is_some() {
                                "Save and reconnect"
                            } else {
                                "Connect"
                            })
                            .on_click(cx.listener(|ws, _: &ClickEvent, _, cx| ws.submit_sheet(cx))),
                    ),
            )
            .child(trust_notice())
            .with_animation(
                "sheet-in",
                Animation::new(SPRING).with_easing(spring),
                |el, t| el.opacity(t).mt(px(18. * (1. - t))),
            );

        div()
            .id("scrim")
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(tint(theme::c(0x000000), 0.45))
            .on_click(cx.listener(|ws, _: &ClickEvent, _, cx| {
                ws.sheet = None;
                cx.notify();
            }))
            .child(card)
    }
}

impl Workspace {
    /// Sheet asking for the ID wanted on a connection. The Node accepts or denies it.
    fn id_sheet_view(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let sheet = self.id_sheet.as_ref().expect("id sheet is open");

        let card = div()
            .id("id-sheet-card")
            .w(px(440.))
            .flex()
            .flex_col()
            .gap_4()
            .p_5()
            .rounded(px(16.))
            .bg(theme::surface())
            .border_1()
            .border_color(theme::hairline())
            .shadow_2xl()
            .on_click(|_, _, cx: &mut App| cx.stop_propagation())
            .child(
                div()
                    .text_size(px(17.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Set my ID"),
            )
            .child(
                div()
                    .text_size(px(12.))
                    .text_color(theme::secondary())
                    .child(
                        "The node checks the ID against its rules and denies it if it is taken.",
                    ),
            )
            .child(Input::new(&sheet.input))
            .when_some(sheet.error.clone(), |el, error| {
                el.child(
                    div()
                        .text_size(px(12.))
                        .text_color(theme::red())
                        .child(error),
                )
            })
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .child(
                        pressable("id-cancel")
                            .px_4()
                            .py_1p5()
                            .rounded_full()
                            .bg(theme::raised())
                            .child("Cancel")
                            .on_click(cx.listener(|ws, _: &ClickEvent, _, cx| {
                                ws.id_sheet = None;
                                cx.notify();
                            })),
                    )
                    .child(
                        pressable("id-submit")
                            .px_4()
                            .py_1p5()
                            .rounded_full()
                            .bg(theme::blue())
                            .text_color(gpui_kit::white())
                            .font_weight(FontWeight::MEDIUM)
                            .child("Ask the node")
                            .on_click(
                                cx.listener(|ws, _: &ClickEvent, _, cx| ws.submit_id_sheet(cx)),
                            ),
                    ),
            );

        div()
            .id("id-scrim")
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(tint(theme::c(0x000000), 0.45))
            .on_click(cx.listener(|ws, _: &ClickEvent, _, cx| {
                ws.id_sheet = None;
                cx.notify();
            }))
            .child(card)
    }
    fn gpg_sheet_view(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let sheet = self.gpg_sheet.as_ref().expect("gpg sheet is open");
        let id = sheet.conn;
        let enabled = self
            .conns
            .iter()
            .find(|c| c.id == id)
            .is_some_and(|c| c.gpg.is_some());

        let list = |title: &'static str,
                    prefix: &'static str,
                    keys: &[lib::client::gpg::Key],
                    chosen: Option<usize>,
                    cx: &mut Context<Self>| {
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(caption(title).px_1())
                .child(
                    div()
                        .id(prefix)
                        .max_h(px(150.))
                        .overflow_y_scroll()
                        .rounded(px(10.))
                        .bg(theme::raised())
                        .children(keys.iter().enumerate().map(|(i, key)| {
                            let on = chosen == Some(i);
                            pressable(SharedString::from(format!("{prefix}-{i}")))
                                .px_3()
                                .py_1p5()
                                .gap_2()
                                .when(on, |el| el.bg(theme::blue()).text_color(gpui_kit::white()))
                                .child(div().flex_1().min_w_0().truncate().child(key.uid.clone()))
                                .child(div().text_size(px(10.)).opacity(0.7).child(key.short()))
                                .on_click(cx.listener(move |ws, _: &ClickEvent, _, cx| {
                                    if let Some(sheet) = &mut ws.gpg_sheet {
                                        if prefix == "gpg-my" {
                                            sheet.my = Some(i);
                                        } else {
                                            sheet.to = Some(i);
                                        }
                                        sheet.error = None;
                                    }
                                    cx.notify();
                                }))
                        }))
                        .when(keys.is_empty(), |el| {
                            el.child(
                                div()
                                    .px_3()
                                    .py_2()
                                    .text_color(theme::tertiary())
                                    .child("No usable keys"),
                            )
                        }),
                )
        };

        let card = div()
            .id("gpg-sheet-card")
            .w(px(480.))
            .flex()
            .flex_col()
            .gap_3()
            .p_5()
            .rounded(px(16.))
            .bg(theme::surface())
            .border_1()
            .border_color(theme::hairline())
            .shadow_2xl()
            .on_click(|_, _, cx: &mut App| cx.stop_propagation())
            .child(
                div()
                    .text_size(px(17.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("GPG encryption"),
            )
            .child(
                div()
                    .text_size(px(12.))
                    .text_color(theme::secondary())
                    .child(
                        "Messages are signed with your key and encrypted to the other key before they are sent. \
                         Incoming GPG messages are decrypted with your key. Your keyring is only read, never changed, \
                         and the choice is kept in memory only.",
                    ),
            )
            .when(sheet.loading, |el| {
                el.child(div().text_color(theme::tertiary()).child("Asking gpg for your keys…"))
            })
            .when(!sheet.loading, |el| {
                el.child(list("YOUR KEY (SIGNS AND DECRYPTS)", "gpg-my", &sheet.secret, sheet.my, cx))
                    .child(list("ENCRYPT TO", "gpg-to", &sheet.public, sheet.to, cx))
            })
            .when_some(sheet.error.clone(), |el, error| {
                el.child(div().text_size(px(12.)).text_color(theme::red()).child(error))
            })
            .child(
                div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .when(enabled, |el| {
                        el.child(
                            pressable("gpg-off")
                                .px_4()
                                .py_1p5()
                                .rounded_full()
                                .bg(theme::raised())
                                .text_color(theme::red())
                                .child("Turn off")
                                .on_click(cx.listener(move |ws, _: &ClickEvent, _, cx| ws.gpg_off(id, cx))),
                        )
                    })
                    .child(
                        pressable("gpg-cancel")
                            .px_4()
                            .py_1p5()
                            .rounded_full()
                            .bg(theme::raised())
                            .child("Cancel")
                            .on_click(cx.listener(|ws, _: &ClickEvent, _, cx| {
                                ws.gpg_sheet = None;
                                cx.notify();
                            })),
                    )
                    .child(
                        pressable("gpg-apply")
                            .px_4()
                            .py_1p5()
                            .rounded_full()
                            .bg(theme::blue())
                            .text_color(gpui_kit::white())
                            .font_weight(FontWeight::MEDIUM)
                            .child("Use these keys")
                            .on_click(cx.listener(|ws, _: &ClickEvent, _, cx| ws.submit_gpg_sheet(cx))),
                    ),
            );

        div()
            .id("gpg-scrim")
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(tint(theme::c(0x000000), 0.45))
            .on_click(cx.listener(|ws, _: &ClickEvent, _, cx| {
                ws.gpg_sheet = None;
                cx.notify();
            }))
            .child(card)
    }
}

fn status_pill(status: &Status, on_blue: bool) -> impl IntoElement {
    let color = theme::status(status);
    div()
        .flex()
        .items_center()
        .gap_1p5()
        .px_2()
        .py(px(1.))
        .rounded_full()
        .w(relative(0.92))
        .bg(tint(color, if on_blue { 0.35 } else { 0.16 }))
        .text_color(if on_blue { theme::label() } else { color })
        .text_size(px(12.))
        .font_weight(FontWeight::MEDIUM)
        .child(dot(color))
        .child(status.label().to_string())
}

fn toggle(on: bool) -> impl IntoElement {
    div()
        .w(px(38.))
        .h(px(22.))
        .p(px(2.))
        .rounded_full()
        .flex()
        .when(on, |el| el.justify_end())
        .bg(if on { theme::green() } else { theme::raised() })
        .child(
            div()
                .size(px(18.))
                .rounded_full()
                .bg(gpui_kit::white())
                .shadow_sm(),
        )
}

fn bubble(index: usize, b: &Bubble) -> impl IntoElement {
    let badge = match (b.mine, b.verified) {
        (true, _) => None,
        (false, true) => Some(("MAC verified", theme::green())),
        (false, false) => Some(("MAC does not match", theme::orange())),
    };
    let lock: Option<(String, Hsla)> = match &b.secure {
        Secure::Plain => None,
        Secure::Working => Some(("GPG…".into(), theme::secondary())),
        Secure::Encrypted { signer } => Some((
            match (b.mine, signer) {
                (true, _) => "GPG encrypted".into(),
                (false, Some(who)) => format!("GPG decrypted, signed by {who}"),
                (false, None) => "GPG decrypted, not signed".into(),
            },
            theme::green(),
        )),
        Secure::Failed(why) => Some((format!("GPG: {why}"), theme::orange())),
    };

    div()
        .flex()
        .flex_col()
        .map(|el| {
            if b.mine {
                el.items_end()
            } else {
                el.items_start()
            }
        })
        .child(
            div()
                .id(SharedString::from(format!("msg-{index}")))
                .max_w(relative(0.7))
                .min_w_0()
                .px_3()
                .py_1p5()
                .rounded(px(16.))
                .bg(if b.mine {
                    if b.node_refused {
                        theme::red()
                    } else {
                        theme::blue()
                    }
                } else {
                    theme::raised()
                })
                .when(b.mine, |el| el.text_color(gpui_kit::white()))
                .child(
                    pressable(SharedString::from(format!("copy-msg-{index}")))
                        .min_w_0()
                        .items_start()
                        .child(div().min_w_0().whitespace_normal().child(b.text.clone()))
                        .on_click({
                            let text = b.text.clone();
                            move |_, window, cx: &mut App| copy(text.clone(), window, cx)
                        }),
                ),
        )
        .child(
            div()
                .flex()
                .gap_2()
                .px_2()
                .text_size(px(10.))
                .text_color(theme::tertiary())
                .when_some(b.to.clone(), |el, to| {
                    let label = format!("{} {}", if b.mine { "to" } else { "from" }, short_id(&to));
                    el.child(
                        pressable(SharedString::from(format!("copy-to-{index}")))
                            .child(label)
                            .on_click(move |_, window, cx: &mut App| copy(to.clone(), window, cx)),
                    )
                })
                .when_some(badge, |el, (text, color)| {
                    el.child(div().text_color(color).child(text))
                })
                .when_some(lock, |el, (text, color)| {
                    el.child(div().text_color(color).child(text))
                }),
        )
}

fn group(prefix: &'static str, rows: Vec<(&'static str, String)>) -> impl IntoElement {
    let last = rows.len().saturating_sub(1);
    div()
        .rounded(px(10.))
        .bg(theme::surface())
        .children(rows.into_iter().enumerate().map(|(i, (key, value))| {
            div()
                .flex()
                .justify_between()
                .gap_4()
                .px_3()
                .py_2()
                .when(i != last, |el| {
                    el.border_b_1().border_color(theme::separator())
                })
                .child(div().text_color(theme::secondary()).child(key))
                .child(
                    pressable(SharedString::from(format!("copy-{prefix}-{i}")))
                        .min_w_0()
                        .px_1()
                        .gap_1p5()
                        .child(div().truncate().child(value.clone()))
                        .child(icon(IconName::Copy, theme::tertiary()))
                        .on_click(move |_, window, cx: &mut App| copy(value.clone(), window, cx)),
                )
        }))
}

fn general(conn: &Connection, me: &str) -> impl IntoElement {
    let mut connection = vec![
        ("Architecture", conn.arch.label().to_string()),
        (
            "Address",
            if conn.addr.is_empty() {
                "–".into()
            } else {
                conn.addr.clone()
            },
        ),
        (
            "Status",
            match &conn.status {
                Status::Failed(reason) => format!("Error: {reason}"),
                other => other.label().to_string(),
            },
        ),
        ("Your ID", me.to_string()),
    ];
    if let Some(latency) = conn.latency {
        connection.push(("Ping", ms(latency)));
    }

    let node = conn.node.as_ref().map(|n| {
        group(
            "node",
            vec![
                (
                    "Rate limit",
                    if n.rate_limit == 0 {
                        "Off".into()
                    } else {
                        format!("1 message every {}s", n.rate_limit)
                    },
                ),
                (
                    "User cap",
                    n.user_count.map_or("Unlimited".into(), |c| c.to_string()),
                ),
                ("Handshake timeout", format!("{}s", n.timeout)),
                ("Max length", format!("{} bytes", n.max_message_length)),
                ("ID rule", n.userid_format_rule.clone()),
            ],
        )
    });

    let column = |title: &'static str, body: AnyElement| {
        div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .gap_2()
            .child(caption(title).px_1())
            .child(body)
    };

    div()
        .id("general")
        .flex_1()
        .overflow_y_scroll()
        .px_4()
        .pb_3()
        .flex()
        .gap_4()
        .child(column(
            "CONNECTION",
            group("conn", connection).into_any_element(),
        ))
        .when_some(node, |el, node| {
            el.child(column("NODE SETTINGS", node.into_any_element()))
        })
}

/// Messages that reached the user, each with the (cropped) ID it was addressed to.
fn received(conn: &Connection) -> impl IntoElement {
    let rows: Vec<_> = conn.chat.iter().filter(|b| !b.mine).collect();
    if rows.is_empty() {
        return div()
            .flex_1()
            .px_4()
            .pb_3()
            .text_color(theme::tertiary())
            .child("Nothing has reached you yet.")
            .into_any_element();
    }
    div()
        .id("received")
        .flex_1()
        .overflow_y_scroll()
        .px_4()
        .pb_3()
        .flex()
        .flex_col()
        .gap_1()
        .children(rows.into_iter().enumerate().map(|(i, b)| {
            let text = b.text.clone();
            let to = b.to.clone().unwrap_or_default();
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(
                    pressable(SharedString::from(format!("copy-rx-{i}")))
                        .flex_1()
                        .min_w_0()
                        .px_1()
                        .child(div().truncate().child(text.clone()))
                        .on_click(move |_, window, cx: &mut App| copy(text.clone(), window, cx)),
                )
                .when(!to.is_empty(), |el| {
                    let label = short_id(&to);
                    el.child(
                        pressable(SharedString::from(format!("copy-rx-to-{i}")))
                            .px_1()
                            .text_size(px(11.))
                            .text_color(theme::tertiary())
                            .child(label)
                            .on_click(move |_, window, cx: &mut App| copy(to.clone(), window, cx)),
                    )
                })
        }))
        .into_any_element()
}

fn log(conn: &Connection) -> impl IntoElement {
    div()
        .id("log")
        .flex_1()
        .overflow_y_scroll()
        .px_4()
        .pb_3()
        .flex()
        .flex_col()
        .gap_1()
        .text_size(px(12.))
        .children(conn.log.iter().rev().enumerate().map(|(i, line)| {
            let text = line.clone();
            pressable(SharedString::from(format!("copy-log-{i}")))
                .gap_2()
                .px_1()
                .child(div().text_color(theme::tertiary()).child("•"))
                .child(div().text_color(theme::secondary()).child(line.clone()))
                .on_click(move |_, window, cx: &mut App| copy(text.clone(), window, cx))
        }))
}

fn short_id(id: &str) -> String {
    if id.len() > 12 {
        format!("{}…{}", &id[..6], &id[id.len() - 4..])
    } else {
        id.to_string()
    }
}

fn ms(latency: std::time::Duration) -> String {
    match latency.as_millis() {
        0 => "<1 ms".into(),
        n => format!("{n} ms"),
    }
}
