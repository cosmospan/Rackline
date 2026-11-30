<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/brand/banner-light.png">
  <img alt="Rackline. Every server you run, racked in one native app." src="docs/brand/banner-dark.png">
</picture>

<p align="center">
  <a href="https://github.com/cosmospan/Rackline/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/cosmospan/Rackline/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-FFB224">
  <img alt="Rust" src="https://img.shields.io/badge/rust-stable-FF8A3D">
  <img alt="unsafe forbidden" src="https://img.shields.io/badge/unsafe-forbidden-3DD68C">
  <img alt="macOS, Windows, Linux" src="https://img.shields.io/badge/macOS%20·%20Windows%20·%20Linux-native-89959A">
</p>

<p align="center">
  <b>Rackline</b> is a native desktop app for developers and indie hackers who run their own VPSs.<br>
  It shows each server as a unit in a rack, scores how exposed it is, and fixes the risky parts<br>
  with every change previewed, reversible and impossible to lock you out.
</p>

<p align="center">
  <a href="#see-it">See it</a> ·
  <a href="#why-rackline">Why</a> ·
  <a href="#security-model">Security model</a> ·
  <a href="#status">Status</a> ·
  <a href="#download">Download</a> ·
  <a href="#build-and-run">Build</a>
</p>

<br>

## See it

<p align="center">
  <img src="docs/screens/rack.png" alt="The rack: every server is a faceplate with LEDs, meters and an LCD showing its score and worst problem">
</p>
<p align="center"><sub><b>Your rack.</b> Every server is a faceplate. The LCD shows its score and worst problem, red ports are open to the internet, and the riskiest box sits on top. Click one to pull it out.</sub></p>

<table>
  <tr>
    <td width="50%"><img src="docs/screens/set-the-pins.png" alt="Set the pins: hardening a new server as a pin-tumbler lock"></td>
    <td width="50%"><img src="docs/screens/security.png" alt="Threat radar and a blocked host-key change"></td>
  </tr>
  <tr>
    <td><sub><b>Set the pins.</b> Each fix lines up one pin on the shear line and shows the files it touches first. A second session stays open and everything undoes itself unless you confirm.</sub></td>
    <td><sub><b>Threat radar.</b> Closer to the centre means worse. A changed host key blocks the connection and shows you both fingerprints before you decide.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screens/backups.png" alt="Backups audit with blast radius"></td>
    <td><img src="docs/screens/terminal.png" alt="Terminal with hop chain and diagnosis"></td>
  </tr>
  <tr>
    <td><sub><b>Would you survive a bad day?</b> A read-only audit of every database and volume, plus the blast radius if one provider account gets locked.</sub></td>
    <td><sub><b>Terminal.</b> A real session: the path from your laptop to the box with the host key check, a file browser over SFTP, and snippets that type without running.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screens/keys.png" alt="Keys: who can reach which server"></td>
    <td><img src="docs/screens/agent.png" alt="AI agent with a guarded seat"></td>
  </tr>
  <tr>
    <td><sub><b>Keys.</b> See which key reaches which box and revoke one everywhere in a single step.</sub></td>
    <td><sub><b>A guarded seat for AI.</b> Bring your own model. It sees one host, never your keys, and every command that changes something waits for your yes.</sub></td>
  </tr>
</table>

<p align="center">
  <img src="docs/screens/daylight.png" alt="Server dashboard in the Daylight theme" width="85%">
</p>
<p align="center"><sub><b>Night shift and Daylight.</b> Switch from the title bar, or follow your system.</sub></p>

> [!NOTE]
> Every screenshot here is the real app. The terminal is a live session on a test server; the others use the built-in demo rack (`RACKLINE_DEMO=1`), so the servers and numbers are made up.

## Why Rackline

If you run a handful of servers, the same things keep going wrong.

| The pain | What Rackline does |
|---|---|
| Servers are scattered across Hetzner, DigitalOcean, AWS and others, and you lose track of what's where | One rack for all of them, imported from the `~/.ssh/config` you already have. No account and no cloud. |
| A fresh VPS ships with root login, passwords and every port open | **Set the pins** hardens it in about 90 seconds, and nothing can lock you out |
| Backups fail silently, or live in the same account as the server | A read-only audit finds every database and asks whether the copy would survive |
| Keys outlive the laptops and people that held them | See which key reaches which box, and revoke one everywhere |
| "Was that host key change me, or someone in the middle?" | Strict by default. You see both fingerprints and decide. |
| Monitoring tools want an agent on every box | Nothing is installed. One read-only SSH session per scan. |
| AI on production feels like handing over root | A guarded seat with per-server rules, masked secrets and a kill switch |

## Security model

Security is the first feature, not a settings page.

- **Nothing on your servers.** There's no agent, daemon or cron job. The probe is one read-only script ([`probe.rs`](crates/rackline-ssh/src/probe.rs)), and a test fails the build if it ever contains `sudo`, a write redirect, `rm`, `chmod`, `curl` or `wget`.
- **Nothing leaves your machine.** No account, no telemetry, no sync unless you turn it on.
- **Strict host keys.** Unknown, changed and revoked keys are refused, with the SHA256 fingerprint and a plain explanation. There is no "accept anything" switch.
- **Your keys stay yours.** Rackline uses ssh-agent first (YubiKey/FIDO and password-manager agents work), then your `IdentityFile`. Private keys never enter the vault.
- **Vault.** One local file sealed with XChaCha20-Poly1305 under a key from Argon2id (64 MiB, t=3). The header is authenticated, so tampering with the KDF parameters breaks decryption instead of weakening it. Weak parameters are refused. Writes are atomic with mode `0600`.
- **Every change is shown first.** Hardening, fixes, key revokes and backup jobs show the exact commands before they run, keep a backup, and can be undone. Hardening checks that a second SSH login still works and undoes itself after 60 s if it doesn't.
- **The AI agent is off by default.** You bring the endpoint and key (kept in the vault, sent only over HTTPS unless the model is on your computer). Rackline reads every proposed command itself: only provably read-only commands run on their own, anything else waits for your yes, and `sudo rm` can never be automatic. Passwords, tokens, URL credentials, private keys and password hashes are masked before output is shown or sent. Esc kills the step's whole process group on the server. Prompts, plans, commands and output go to a hash-chained audit log in the vault.
- **Tunnels listen on 127.0.0.1 only** and close when the vault locks.
- **Supply chain.** `cargo deny` checks advisories, licenses and sources on every push. `unsafe_code` is forbidden in every Rackline crate.

## Status

**Every screen in the design is built** and runs natively on macOS, Windows and Linux.

<table>
  <tr>
    <td width="50%"><img src="docs/rack.png" alt="The native Rackline app, dark"></td>
    <td width="50%"><img src="docs/rack-light.png" alt="The native Rackline app, light"></td>
  </tr>
  <tr><td colspan="2" align="center"><sub>The real app today, rendered by GPUI: no web view, no Electron.</sub></td></tr>
</table>

| | Feature | Where |
|---|---|---|
| ✅ | Rack home screen with faceplates, LCD scores, drive and NIC lights, pull-out inspector | `rackline-app` |
| ✅ | Night shift and Daylight themes, switchable from the title bar | `rackline-app` |
| ✅ | Agentless read-only probe over SSH, turned into findings and a 0–100 score | `rackline-ssh`, `rackline-core` |
| ✅ | Strict known_hosts checking (unknown, changed, revoked) | `rackline-ssh` |
| ✅ | ssh-agent and IdentityFile auth | `rackline-ssh` |
| ✅ | `~/.ssh/config` and `known_hosts` import with OpenSSH semantics | `rackline-import` |
| ✅ | Encrypted local vault | `rackline-vault` |
| ✅ | Real servers from `~/.ssh/config` scanned live, with refusals shown on the rack | `rackline-app` |
| ✅ | Server dashboard with live CPU, memory, disk and network, plus findings worst first | `rackline-app`, `rackline-ssh` |
| ✅ | Terminal: xterm-256color PTY, alt screen (vim, top), scrollback, bracketed paste, resize | `rackline-app`, `rackline-ssh` |
| ✅ | SFTP browser: hostile names refused, owner-only downloads, no silent overwrites, secrets flagged | `rackline-ssh` |
| ✅ | Welcome and import, vault unlock, master password change | `rackline-app` |
| ✅ | Add a server, check its host key, then **Set the pins** with a second-session check and 60 s auto-undo | `rackline-app` |
| ✅ | Security radar with one-click fixes, each shown as exact commands first and undoable | `rackline-app` |
| ✅ | Keys: who can get in where, and revoke a key everywhere with a backup and a login check | `rackline-ssh`, `rackline-app` |
| ✅ | Backups: read-only audit of databases, jobs and dumps, a nightly dump on request, restore checks | `rackline-ssh`, `rackline-app` |
| ✅ | AI agent seat: your model and key, your rules, masked secrets, Esc kills the step on the server | `rackline-app` |
| ✅ | Terminal tunnels (`ssh -L`, 127.0.0.1 only) and a local suggestion bar that types, never runs | `rackline-app`, `rackline-ssh` |
| ✅ | Settings: themes, accent, schedule, terminal font, lock timer, shortcuts | `rackline-app` |
| ✅ | Guided connecting: sign in with a key, passphrase or password inline, compare a changed host key side by side | `rackline-ssh`, `rackline-app` |

## Download

Get the latest build for macOS, Windows or Linux from [Releases](https://github.com/cosmospan/Rackline/releases/latest). The builds are not code-signed yet, so the first launch needs one extra click; the release notes say how.

## Build and run

```sh
git clone https://github.com/cosmospan/Rackline && cd Rackline
cargo run -p rackline                        # the app
RACKLINE_THEME=light cargo run -p rackline   # in light mode
RACKLINE_LOOK=rack cargo run -p rackline     # the Server rack look
cargo test --workspace                       # 99 tests
RACKLINE_DEMO=1 cargo run -p rackline        # a demo rack, nothing saved
```

On Linux, install `libxkbcommon-dev libxkbcommon-x11-dev libxcb1-dev libfreetype-dev libfontconfig-dev` first.

To probe one real server from the command line (its host key must already be in `~/.ssh/known_hosts`):

```sh
cargo run -p rackline-ssh --example probe -- HOST USER [PORT] [IDENTITY_FILE]
```

<details>
<summary><b>Workspace layout</b></summary>

```
crates/
  rackline-core     servers, probe facts, findings and the score (pure, no I/O)
  rackline-vault    encrypted local vault
  rackline-import   ~/.ssh/config and known_hosts
  rackline-ssh      agentless read-only probe over SSH (russh)
  rackline-app      the GPUI desktop app (binary: rackline)
packaging/          icons, the macOS bundle, the Windows installer and the Linux .desktop file
docs/               screens, brand and screenshots
```

</details>

## Built with

[GPUI](https://www.gpui.rs) and [GPUI Kit](https://gpui-kit.com) for a GPU-rendered native UI · [russh](https://github.com/Eugeny/russh) for SSH · [RustCrypto](https://github.com/RustCrypto) for Argon2id and XChaCha20-Poly1305 · [Geist](https://vercel.com/font) and [Lucide](https://lucide.dev) for type and icons.

## License

Apache-2.0. See [LICENSE](LICENSE). The bundled Geist fonts are under the SIL Open Font License and the Lucide icons under the ISC license. Their license files sit next to them in `crates/rackline-app/assets/`.

<p align="center"><br><img src="docs/brand/rackline-macos-256.png" width="72" alt=""></p>
