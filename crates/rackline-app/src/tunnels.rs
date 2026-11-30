//! SSH tunnels (`ssh -L`) on the terminal screen, and the suggestion bar.
//! Tunnels listen on 127.0.0.1 only and last for this session: nothing
//! reopens a port on its own after a restart.

use gpui_kit::prelude::*;
use gpui_kit::*;

use crate::field::FieldId;
use crate::hints::{self, Hint};
use crate::live::rt;
use crate::rack::c;
use crate::theme::{Mode, MONO};
use crate::{icon, Rackline, Screen};

pub struct Tunnel {
    pub ix: usize,
    pub local: u16,
    pub host: String,
    pub port: u16,
    pub task: tokio::task::AbortHandle,
}

/// `5432`, `db:5432` or `[::1]:5432` → (host, port).
pub fn parse_target(s: &str) -> Result<(String, u16), String> {
    let s = s.trim();
    let (host, port) = match s.rsplit_once(':') {
        Some((h, p)) => (h.trim_start_matches('[').trim_end_matches(']'), p),
        None => ("localhost", s),
    };
    let port: u16 = port
        .parse()
        .ok()
        .filter(|p| *p > 0)
        .ok_or("Give the remote side as host:port, for example localhost:5432.")?;
    let host = if host.is_empty() { "localhost" } else { host };
    if host.len() > 253
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'))
    {
        return Err("That host name has characters a host cannot have.".into());
    }
    Ok((host.to_string(), port))
}

impl Rackline {
    pub fn open_tunnel(&mut self, cx: &mut Context<Self>) {
        let ix = self.selected;
        let local_s = self.fields[&FieldId::TunnelLocal]
            .as_str()
            .trim()
            .to_string();
        let remote_s = self.fields[&FieldId::TunnelRemote]
            .as_str()
            .trim()
            .to_string();
        let remote_s = if remote_s.is_empty() {
            format!("localhost:{local_s}")
        } else {
            remote_s
        };
        let (host, port) = match parse_target(&remote_s) {
            Ok(x) => x,
            Err(e) => {
                self.tunnel_msg = Some(e);
                cx.notify();
                return;
            }
        };
        let local: u16 = match local_s.parse() {
            Ok(p) if p > 0 => p,
            _ if local_s.is_empty() => port,
            _ => {
                self.tunnel_msg = Some("The local side is a port number, like 5432.".into());
                cx.notify();
                return;
            }
        };
        if self.tunnels.iter().any(|t| t.local == local) {
            self.tunnel_msg = Some(format!("Port {local} is already tunneled."));
            cx.notify();
            return;
        }
        let Some(conn) = self.live.get(&ix).and_then(|l| l.conn.clone()) else {
            self.tunnel_msg = Some(format!(
                "{} is not connected.",
                self.fleet
                    .get(ix)
                    .map(|u| u.server.name.as_str())
                    .unwrap_or("This server")
            ));
            cx.notify();
            return;
        };
        self.tunnel_msg = None;
        let ep = self.epoch;
        let h = host.clone();
        cx.spawn(async move |this, cx| {
            let r = rt()
                .spawn(async move { conn.forward_local(local, h, port).await })
                .await;
            let _ = this.update(cx, |this, cx| {
                match r {
                    Ok(Ok((bound, task))) => {
                        if this.epoch != ep {
                            task.abort();
                            return;
                        }
                        let name = this.fleet[ix].server.name.clone();
                        this.tunnels.push(Tunnel {
                            ix,
                            local: bound,
                            host: host.clone(),
                            port,
                            task: task.abort_handle(),
                        });
                        if let Some(l) = this.live.get_mut(&ix) {
                            l.log(format!("Tunnel opened: 127.0.0.1:{bound} → {host}:{port}"));
                        }
                        let _ = name;
                        for id in [FieldId::TunnelLocal, FieldId::TunnelRemote] {
                            if let Some(f) = this.fields.get_mut(&id) {
                                f.clear();
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        let e = e.to_string();
                        this.tunnel_msg = Some(if e.contains("in use") {
                            format!("Port {local} is in use on this computer.")
                        } else if e.contains("ermission") {
                            format!("Port {local} needs admin rights here. Use 1024 or above.")
                        } else {
                            format!("Could not open the tunnel: {e}")
                        });
                    }
                    Err(e) => this.tunnel_msg = Some(e.to_string()),
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn close_tunnel(&mut self, local: u16, cx: &mut Context<Self>) {
        if let Some(i) = self.tunnels.iter().position(|t| t.local == local) {
            let t = self.tunnels.remove(i);
            t.task.abort();
            if let Some(l) = self.live.get_mut(&t.ix) {
                l.log(format!("Tunnel closed: 127.0.0.1:{}", t.local));
            }
        }
        cx.notify();
    }

    pub fn close_all_tunnels(&mut self) {
        for t in self.tunnels.drain(..) {
            t.task.abort();
        }
    }

    /// The TUNNELS block under the snippets.
    pub fn tunnels_section(&self, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let dark = t.mode == Mode::Dark;
        let rows = self.tunnels.iter().map(|tn| {
            let name = self
                .fleet
                .get(tn.ix)
                .map(|u| u.server.name.clone())
                .unwrap_or_default();
            let to = if tn.host == "localhost" || tn.host == "127.0.0.1" {
                if tn.port == tn.local {
                    name
                } else {
                    format!("{name}:{}", tn.port)
                }
            } else {
                format!("{}:{} via {name}", tn.host, tn.port)
            };
            let local = tn.local;
            div()
                .id(("tunnel", tn.local as usize))
                .group("tunnel")
                .h(px(34.))
                .px(px(11.))
                .rounded(px(9.))
                .border_1()
                .border_color(t.glass_line)
                .bg(if dark {
                    hsla(0., 0., 1., 0.02)
                } else {
                    c(0xFFFFFF)
                })
                .flex()
                .items_center()
                .gap(px(8.))
                .font_family(MONO)
                .text_size(px(10.5))
                .child(div().size(px(6.)).rounded_full().bg(t.ok))
                .child(div().text_color(t.ink).child(format!(":{}", tn.local)))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_color(t.faint)
                        .child(format!("→ {to}")),
                )
                .child(
                    div()
                        .id(("tunnel-x", tn.local as usize))
                        .text_color(t.faint)
                        .cursor_pointer()
                        .hover(|d| d.text_color(t.danger))
                        .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.close_tunnel(local, cx)
                        }))
                        .child("local ×"),
                )
        });
        let field = |id: FieldId, w: f32, cx: &mut Context<Self>| {
            self.input(id, true, 11., window, cx)
                .w(px(w))
                .flex_none()
                .h(px(28.))
                .px(px(8.))
                .rounded(px(7.))
                .border_1()
                .border_color(if self.focused(id, window) {
                    t.accent.opacity(0.7)
                } else {
                    t.glass_line
                })
                .bg(if dark {
                    hsla(0., 0., 0., 0.3)
                } else {
                    c(0xFFFFFF)
                })
                .flex()
                .items_center()
                .overflow_hidden()
        };
        let up = self.tunnels.len();
        div()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .pt(px(18.))
                    .pb(px(8.))
                    .px(px(4.))
                    .child(
                        div()
                            .text_size(px(9.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(t.muted)
                            .child(crate::theme::caps(&t, "TUNNELS")),
                    )
                    .child(div().flex_1().h(px(1.)).bg(t.glass_line))
                    .child(
                        div()
                            .font_family(MONO)
                            .text_size(px(9.5))
                            .text_color(t.faint)
                            .child(format!("{up} up")),
                    ),
            )
            .child(div().flex().flex_col().gap(px(6.)).children(rows))
            .child(
                div()
                    .mt(px(6.))
                    .flex()
                    .items_center()
                    .gap(px(5.))
                    .child(field(FieldId::TunnelLocal, 54., cx))
                    .child(div().text_size(px(11.)).text_color(t.faint).child("→"))
                    .child(field(FieldId::TunnelRemote, 112., cx))
                    .child(
                        div()
                            .id("tunnel-open")
                            .size(px(28.))
                            .rounded(px(7.))
                            .border_1()
                            .border_color(t.accent.opacity(0.4))
                            .bg(t.accent_soft)
                            .flex()
                            .items_center()
                            .justify_center()
                            .cursor_pointer()
                            .on_click(
                                cx.listener(|this, _: &ClickEvent, _, cx| this.open_tunnel(cx)),
                            )
                            .child(icon("plus", 12., t.accent)),
                    ),
            )
            .child(
                div()
                    .pt(px(5.))
                    .px(px(2.))
                    .text_size(px(10.))
                    .text_color(if self.tunnel_msg.is_some() {
                        t.danger
                    } else {
                        t.faint
                    })
                    .child(self.tunnel_msg.clone().unwrap_or_else(|| {
                        "this computer's port → the server's side, 127.0.0.1 only".into()
                    })),
            )
            .into_any_element()
    }

    /// What the suggestion bar would say for this terminal screen.
    pub fn term_hint(&self, ix: usize, screen: &str) -> Option<Hint> {
        let disk = self
            .live
            .get(&ix)
            .and_then(|l| l.stats.as_ref())
            .and_then(|s| match (s.disk_used, s.disk_total) {
                (Some(u), Some(t)) if t > 0 => Some((u * 100 / t) as u8),
                _ => None,
            });
        let os = self
            .fleet
            .get(ix)
            .and_then(|u| u.facts.os.clone())
            .unwrap_or_default();
        hints::suggest(screen, disk, &os).filter(|h| !self.hint_dismissed.contains(&h.headline))
    }

    /// The bar at the bottom of the terminal.
    pub fn hint_bar(&self, ix: usize, h: Hint, cx: &mut Context<Self>) -> AnyElement {
        let t = self.theme;
        let cmd = h.cmd.clone();
        let headline = h.headline.clone();
        let agent_on = self.data.settings.agent.enabled;
        let ask = format!(
            "The terminal shows: {}. What should I do?",
            h.headline.trim_end_matches('.')
        );
        div()
            .mx(px(12.))
            .mb(px(12.))
            .px(px(16.))
            .py(px(12.))
            .rounded(px(12.))
            .border_1()
            .border_color(t.accent.opacity(0.45))
            .bg(linear_gradient(
                90.,
                linear_color_stop(t.accent.opacity(0.12), 0.),
                linear_color_stop(t.accent.opacity(0.03), 1.),
            ))
            .flex()
            .items_center()
            .gap(px(14.))
            .font_family(crate::theme::SANS)
            .child(icon("sparkles", 18., t.accent))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(t.ink)
                            .child(h.headline.clone()),
                    )
                    .child(
                        div()
                            .flex()
                            .gap(px(5.))
                            .text_size(px(11.))
                            .text_color(t.muted)
                            .child("Suggested:")
                            .child(
                                div()
                                    .flex_none()
                                    .font_family(MONO)
                                    .text_color(t.ink)
                                    .child(h.cmd.clone()),
                            )
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_color(t.faint)
                                    .child(format!("· {}", h.note)),
                            ),
                    ),
            )
            .when(agent_on, |d| {
                d.child(
                    div()
                        .id("hint-agent")
                        .text_size(px(12.))
                        .text_color(t.muted)
                        .cursor_pointer()
                        .hover(|d| d.text_color(t.ink))
                        .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                            if let Some(f) = this.fields.get_mut(&FieldId::AgentAsk) {
                                f.text = zeroize::Zeroizing::new(ask.clone());
                            }
                            this.selected = ix;
                            this.screen = Screen::Agent;
                            cx.notify();
                        }))
                        .child("Ask the agent"),
                )
            })
            .child(
                div()
                    .id("hint-x")
                    .text_size(px(12.))
                    .text_color(t.faint)
                    .cursor_pointer()
                    .hover(|d| d.text_color(t.ink))
                    .on_click(cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.hint_dismissed.push(headline.clone());
                        cx.notify();
                    }))
                    .child("Dismiss"),
            )
            .child(
                crate::server::glow_button("hint-run", "Review & run", "typed").on_click(
                    cx.listener(move |this, _: &ClickEvent, w, cx| {
                        // Typed at the prompt, not run: you read it and press Enter.
                        if let Some(sh) = this.live.get_mut(&ix).and_then(|l| l.shell.as_mut()) {
                            let _ = sh
                                .input
                                .send(rackline_ssh::ShellInput::Bytes(cmd.as_bytes().to_vec()));
                        }
                        this.term_focus.focus(w, cx);
                    }),
                ),
            )
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::parse_target;

    #[test]
    fn targets() {
        assert_eq!(parse_target("5432").unwrap(), ("localhost".into(), 5432));
        assert_eq!(parse_target("db:5432").unwrap(), ("db".into(), 5432));
        assert_eq!(parse_target("[::1]:80").unwrap(), ("::1".into(), 80));
        assert!(parse_target("db:0").is_err());
        assert!(parse_target("a b:22").is_err());
        assert!(parse_target("x;rm:22").is_err());
    }
}
