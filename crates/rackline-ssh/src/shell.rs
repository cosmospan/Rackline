//! Interactive shell over a PTY.

use russh::ChannelMsg;
use tokio::sync::mpsc;

use crate::client::{Connection, SshError};

/// What the UI sends to the shell.
#[derive(Debug, Clone)]
pub enum ShellInput {
    Bytes(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Close,
}

/// What the shell sends back to the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellEvent {
    Data(Vec<u8>),
    /// The remote shell ended, with its exit status if it sent one.
    Exit(Option<u32>),
}

/// A running remote shell. Drop `input` (or send `Close`) to end it.
pub struct Shell {
    pub input: mpsc::UnboundedSender<ShellInput>,
    pub output: mpsc::UnboundedReceiver<ShellEvent>,
}

impl Connection {
    /// Open a login shell on a PTY of `cols` x `rows`.
    ///
    /// The returned task runs on the current tokio runtime and lives until the
    /// remote side exits or the UI closes it.
    pub async fn open_shell(&self, cols: u16, rows: u16) -> Result<Shell, SshError> {
        let mut ch = self.handle.channel_open_session().await?;
        ch.request_pty(
            true,
            "xterm-256color",
            u32::from(cols.max(1)),
            u32::from(rows.max(1)),
            0,
            0,
            &[],
        )
        .await?;
        ch.request_shell(true).await?;

        let (in_tx, mut in_rx) = mpsc::unbounded_channel::<ShellInput>();
        let (out_tx, out_rx) = mpsc::unbounded_channel::<ShellEvent>();

        tokio::spawn(async move {
            let mut status = None;
            loop {
                tokio::select! {
                    msg = ch.wait() => match msg {
                        Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                            if out_tx.send(ShellEvent::Data(data.to_vec())).is_err() {
                                break;
                            }
                        }
                        Some(ChannelMsg::ExitStatus { exit_status }) => status = Some(exit_status),
                        // Exit status usually follows Eof, so wait for Close.
                        Some(ChannelMsg::Close) | None => break,
                        Some(_) => {}
                    },
                    input = in_rx.recv() => match input {
                        Some(ShellInput::Bytes(b)) => {
                            if ch.data_bytes(b).await.is_err() {
                                break;
                            }
                        }
                        Some(ShellInput::Resize { cols, rows }) => {
                            let _ = ch
                                .window_change(u32::from(cols.max(1)), u32::from(rows.max(1)), 0, 0)
                                .await;
                        }
                        Some(ShellInput::Close) | None => {
                            let _ = ch.eof().await;
                            let _ = ch.close().await;
                            break;
                        }
                    },
                }
            }
            let _ = out_tx.send(ShellEvent::Exit(status));
        });

        Ok(Shell {
            input: in_tx,
            output: out_rx,
        })
    }
}
