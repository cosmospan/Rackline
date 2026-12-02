<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/brand/rackline-banner-light.png">
  <img alt="Rackline. Every server you run, in one native app. Find what's risky. Fix it without locking yourself out." src="docs/brand/rackline-banner-dark.png">
</picture>

<p align="center">
  <a href="https://github.com/cosmospan/Rackline/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/cosmospan/Rackline?include_prereleases&label=release&color=3B82F6"></a>
  <a href="https://github.com/cosmospan/Rackline/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/cosmospan/Rackline/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="macOS, Windows, Linux" src="https://img.shields.io/badge/macOS%20·%20Windows%20·%20Linux-native-64748B">
  <img alt="Rust" src="https://img.shields.io/badge/rust-stable-F97316">
  <img alt="unsafe forbidden" src="https://img.shields.io/badge/unsafe-forbidden-22C55E">
  <img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-3B82F6">
</p>

<p align="center">
  <b>Rackline</b> is a native desktop app for developers and indie hackers who run their own VPSs.<br>
  It puts every server in one sidebar, scores how exposed each one is, and fixes the risky parts<br>
  with every change previewed, reversible and impossible to lock you out.
</p>

<p align="center">
  <a href="https://github.com/cosmospan/Rackline/releases/latest"><b>Download for macOS, Windows or Linux</b></a>
  &nbsp;·&nbsp; <a href="#tour">Tour</a>
  &nbsp;·&nbsp; <a href="#features">Features</a>
  &nbsp;·&nbsp; <a href="#security-model">Security model</a>
  &nbsp;·&nbsp; <a href="#roadmap">Roadmap</a>
  &nbsp;·&nbsp; <a href="#build-from-source">Build</a>
</p>

<br>

<picture>
  <source media="(prefers-color-scheme: light)" srcset="docs/screens/overview-light.png">
  <img alt="Rackline Overview: a sidebar of servers grouped into Production, Staging and Personal, four health tiles, and a fleet table with status, CPU, memory, disk, score and the top issue for each server" src="docs/screens/overview-dark.png">
</picture>

<p align="center"><sub><b>Overview.</b> Fleet health at a glance, the riskiest server on top, and one button to fix what's safe to fix. This image follows your GitHub theme.</sub></p>

## What's new in 0.2

**A new look called Clean.** One sidebar holds Overview, Findings, Backups, Keys & access and the AI agent, with your servers grouped by environment underneath. Every server opens in the same place, with **Overview**, **Terminal** and **Files** tabs. The original hardware rack is still there as a theme under **Settings → Personalisation**. See the [v0.2.0 release notes](docs/release-notes/v0.2.0.md).

## Tour

<table>
  <tr>
    <td width="50%"><img src="docs/screens/server-light.png" alt="A server's overview: what's running and who can reach it, memory, disk, security score and live activity"></td>
    <td width="50%"><img src="docs/screens/findings-dark.png" alt="Threat radar with every finding across the fleet and a Fix button for each"></td>
  </tr>
  <tr>
    <td><sub><b>Every server, one place.</b> What's running and who can reach it, memory, disk and score, a plain-language diagnosis, and live CPU and network. <b>Open terminal</b> and <b>Fix 8 issues</b> sit in the header.</sub></td>
    <td><sub><b>Threat radar.</b> Every finding across the fleet, closer to the centre means worse. Each one has a fix, shown as exact commands before it runs.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screens/set-the-pins-light.png" alt="Set the pins: hardening a new server as a pin-tumbler lock"></td>
    <td><img src="docs/screens/backups-dark.png" alt="Backups audit: every database and volume, last good copy, and the blast radius if one provider account is locked"></td>
  </tr>
  <tr>
    <td><sub><b>Set the pins.</b> Harden a fresh VPS in about 90 seconds. Each fix lines up one pin and shows the files it touches first. A second session stays open and everything undoes itself unless you confirm.</sub></td>
    <td><sub><b>Would you survive a bad day?</b> A read-only audit of every database and volume, plus what you'd lose if one provider account got locked tomorrow.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/screens/keys-light.png" alt="Keys: which key reaches which server, with a one-step revoke"></td>
    <td><img src="docs/screens/agent-dark.png" alt="AI agent with a guarded seat: a plan of commands, read-only ones run, risky ones wait for approval"></td>
  </tr>
  <tr>
    <td><sub><b>Keys &amp; access.</b> See which key reaches which box, and revoke one everywhere in a single step with a backup and a login check.</sub></td>
    <td><sub><b>The agent drives. You hold the brake.</b> Bring your own model. It sees one host, never your keys, and anything that changes the server waits for your yes.</sub></td>
  </tr>
</table>

### Light, dark, or match your system

<table>
  <tr>
    <td width="50%"><img src="docs/screens/server-dark.png" alt="Server page in dark mode"></td>
    <td width="50%"><img src="docs/screens/personalisation-dark.png" alt="Settings, Personalisation: pick the Clean or Server rack look, then Night shift, Daylight or Match system"></td>
  </tr>
  <tr>
    <td><sub><b>Night shift and Daylight.</b> Switch from the title bar, or press <kbd>Ctrl</kbd>+<kbd>Shift</kbd>+<kbd>Alt</kbd>+<kbd>L</kbd>.</sub></td>
    <td><sub><b>Settings → Personalisation.</b> Pick a look, a mode and an accent colour.</sub></td>
  </tr>
</table>

### Prefer hardware? Turn on the Server rack look

<table>
  <tr>
    <td width="50%"><img src="docs/screens/rack-look-dark.png" alt="The Server rack look: every server is a 1U faceplate with LEDs, meters and an LCD showing its score and worst problem"></td>
    <td width="50%"><img src="docs/screens/rack-look-server-light.png" alt="The Server rack look in Daylight, showing one server's dashboard"></td>
  </tr>
  <tr>
    <td colspan="2" align="center"><sub>Every server becomes a 1U faceplate. The LCD shows its score and worst problem, red ports are open to the internet, and the riskiest box sits on top.</sub></td>
  </tr>
</table>

> [!NOTE]
> Every screenshot is the real app, captured from the built-in demo (`RACKLINE_DEMO=1`), so the servers and numbers are made up.

## Download

Grab the latest build from **[Releases](https://github.com/cosmospan/Rackline/releases/latest)**.

| System | File |
|---|---|
| <img src="https://img.shields.io/badge/-macOS-000000?logo=apple&logoColor=white" alt=""> Apple silicon (M1 and later) | `Rackline-<version>-macos-apple-silicon.dmg` |
| <img src="https://img.shields.io/badge/-macOS-000000?logo=apple&logoColor=white" alt=""> Intel | `Rackline-<version>-macos-intel.dmg` |
| <img src="https://img.shields.io/badge/-Windows-0078D4?logo=windows&logoColor=white" alt=""> 10/11, x64 | `Rackline-<version>-windows-x64-setup.exe` or the portable `.zip` |
| <img src="https://img.shields.io/badge/-Windows-0078D4?logo=windows&logoColor=white" alt=""> 11, ARM | `Rackline-<version>-windows-arm64-setup.exe` or the portable `.zip` |
| <img src="https://img.shields.io/badge/-Linux-FCC624?logo=linux&logoColor=black" alt=""> Debian, Ubuntu | `rackline_<version>_amd64.deb` or `_arm64.deb` |
| <img src="https://img.shields.io/badge/-Linux-FCC624?logo=linux&logoColor=black" alt=""> Other (glibc 2.35+) | `rackline-<version>-linux-x86_64.tar.gz` or `-aarch64.tar.gz` |

A universal macOS `.dmg` that runs on both chips is there too. Check any download against `SHA256SUMS.txt`.

> [!IMPORTANT]
> The builds are **not code-signed yet**, so the first launch needs one extra click.
> - **macOS:** right-click Rackline in Applications, choose **Open**, then **Open** again. Or run `xattr -dr com.apple.quarantine /Applications/Rackline.app`.
> - **Windows:** if SmartScreen appears, click **More info**, then **Run anyway**.

## Why Rackline

If you run a handful of servers, the same things keep going wrong.

| The pain | What Rackline does |
|---|---|
| Servers are scattered across Hetzner, DigitalOcean, AWS and others, and you lose track of what's where | One sidebar for all of them, grouped by environment and imported from the `~/.ssh/config` you already have. No account and no cloud. |
| A fresh VPS ships with root login, passwords and every port open | **Set the pins** hardens it in about 90 seconds, and nothing can lock you out |
| Backups fail silently, or live in the same account as the server | A read-only audit finds every database and asks whether the copy would survive |
| Keys outlive the laptops and people that held them | See which key reaches which box, and revoke one everywhere |
| "Was that host key change me, or someone in the middle?" | Strict by default. You see both fingerprints and decide. |
| Monitoring tools want an agent on every box | Nothing is installed. One read-only SSH session per scan. |
| AI on production feels like handing over root | A guarded seat with per-server rules, masked secrets and a kill switch |

## Features

<table>
  <tr>
    <td width="33%" valign="top">
      <h4>🗂️ Fleet</h4>
      <ul>
        <li>Sidebar grouped into Production, Staging and Personal, with a filter</li>
        <li>Overview tiles and a fleet table, riskiest on top</li>
        <li>Agentless read-only probe, scored 0 to 100</li>
        <li>Import from <code>~/.ssh/config</code> and <code>known_hosts</code></li>
      </ul>
    </td>
    <td width="33%" valign="top">
      <h4>🛡️ Fix safely</h4>
      <ul>
        <li><b>Set the pins</b> hardening with a 60 s auto-undo</li>
        <li>One-click fixes, shown as exact commands first</li>
        <li>Revoke a key everywhere with a login check</li>
        <li>Backup audit, nightly dumps and restore checks</li>
      </ul>
    </td>
    <td width="33%" valign="top">
      <h4>⌨️ Work on the box</h4>
      <ul>
        <li>Real terminal: xterm-256color, vim and top, scrollback, resize</li>
        <li>SFTP files tab with safe downloads</li>
        <li>Tunnels on 127.0.0.1 only</li>
        <li>Snippets that type, never run</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td valign="top">
      <h4>🤖 AI agent</h4>
      <ul>
        <li>Your model: an API key, a local model, or a Claude or ChatGPT subscription through the official CLI</li>
        <li>Per-server rules and masked secrets</li>
        <li><kbd>Esc</kbd> kills the step on the server</li>
      </ul>
    </td>
    <td valign="top">
      <h4>🔐 Vault</h4>
      <ul>
        <li>One local file, XChaCha20-Poly1305 and Argon2id</li>
        <li>Auto-lock timer, master password change</li>
        <li>ssh-agent, YubiKey and FIDO keys work</li>
      </ul>
    </td>
    <td valign="top">
      <h4>🎨 Make it yours</h4>
      <ul>
        <li>Clean or Server rack look</li>
        <li>Night shift, Daylight or match system</li>
        <li>Accent colour, terminal font, shortcuts</li>
        <li>GPU-rendered with GPUI. No web view, no Electron.</li>
      </ul>
    </td>
  </tr>
</table>

## Security model

Security is the first feature, not a settings page.

- **Nothing on your servers.** There's no agent, daemon or cron job. The probe is one read-only script ([`probe.rs`](crates/rackline-ssh/src/probe.rs)), and a test fails the build if it ever contains `sudo`, a write redirect, `rm`, `chmod`, `curl` or `wget`.
- **Nothing leaves your machine.** No account, no telemetry and no sync.
- **Strict host keys.** Unknown, changed and revoked keys are refused, with the SHA256 fingerprint and a plain explanation. There is no "accept anything" switch.
- **Your keys stay yours.** Rackline uses ssh-agent first (YubiKey/FIDO and password-manager agents work), then your `IdentityFile`. Private keys never enter the vault.
- **Vault.** One local file sealed with XChaCha20-Poly1305 under a key from Argon2id (64 MiB, t=3). The header is authenticated, so tampering with the KDF parameters breaks decryption instead of weakening it. Weak parameters are refused. Writes are atomic with mode `0600`.
- **Every change is shown first.** Hardening, fixes, key revokes and backup jobs show the exact commands before they run, keep a backup, and can be undone. Hardening checks that a second SSH login still works and undoes itself after 60 s if it doesn't.
- **The AI agent is off by default.** You bring the endpoint and key (kept in the vault, sent only over HTTPS unless the model is on your computer). Rackline reads every proposed command itself: only provably read-only commands run on their own, anything else waits for your yes, and `sudo rm` can never be automatic. Passwords, tokens, URL credentials, private keys and password hashes are masked before output is shown or sent. Esc kills the step's whole process group on the server. Prompts, plans, commands and output go to a hash-chained audit log in the vault.
- **Tunnels listen on 127.0.0.1 only** and close when the vault locks.
- **Supply chain.** `cargo deny` checks advisories, licenses and sources on every push. `unsafe_code` is forbidden in every Rackline crate.

## Release history

| Version | What it brought |
|---|---|
| [**0.2.0**](docs/release-notes/v0.2.0.md) | The **Clean** workspace look: one sidebar with servers grouped by environment, a fleet table on Overview, and every server opening with Overview, Terminal and Files tabs. The hardware rack became a theme under Personalisation. Also shipped everything from 0.1.2 below. |
| [0.1.2](docs/release-notes/v0.1.2.md) | The agent can use a Claude or ChatGPT subscription through the official CLI, a grouped provider list with setup first, a key-file picker on sign-in, a fix for "Channel send error" with many agent keys, and a dashboard that explains itself. Never published on its own; it went out as part of 0.2.0. |
| [0.1.1](docs/release-notes/v0.1.1.md) | Guided connecting: sign in inline, passphrase-protected keys, changed host keys compared side by side, plain reasons for failures, and Daylight across the whole app. |
| [0.1.0](docs/release-notes/v0.1.0.md) | The first release: the rack, agentless scan and score, strict host keys, dashboard, terminal with tunnels, SFTP files, Set the pins, the security radar, Keys, Backups, the AI agent seat, the encrypted vault, and installers for macOS, Windows and Linux. |

The app icon (the "Keyhole Unit") ships in every installer, in `packaging/icons/`.

## Roadmap

What's done is everything above. This is what's still open, so nobody has to dig through branches to find it.

### Waiting on a decision

- **The v0.1.2 draft release.** It's still an unpublished draft on GitHub with no tag. Everything in it is already in 0.2.0, so it can be deleted, or published to keep the history complete.
- **Code signing.** macOS builds aren't signed or notarised, and Windows builds aren't signed, which is why first launch needs an extra click. This needs an Apple Developer ID and a Windows code-signing certificate.

### Planned, not built yet

- **Jump hosts.** `ProxyJump` is read from `~/.ssh/config` and shown on import, but Rackline doesn't connect through the jump host yet.
- **Unlock with Touch ID or Windows Hello**, and keeping the vault key in the OS keychain. Today the vault opens with the master password.
- **Import from Termius.** Only `~/.ssh/config` and `known_hosts` are imported today.
- **Alerts** when a disk fills up, a certificate is about to expire or a server stops answering.
- **Services and logs.** Start, stop and restart services and read their logs from the server page, instead of from the terminal.
- **Docker and Compose** controls. Today there is only a `docker ps` snippet in the terminal.
- **Domains and HTTPS.** A wizard that sets up the reverse proxy and certificate for an app.
- **Scheduled jobs.** Edit cron jobs and backup schedules visually.
- **Run one command on many servers** at once, with the same preview and approval as fixes.
- **In-app updates**, signed, so a new version doesn't mean a new download.
- **Optional sync** between your computers, end-to-end encrypted. Off unless you turn it on.

### On hold

- **Phones and tablets.** GPUI only runs on desktop, so iOS and Android are out of scope for now.

## Build from source

```sh
git clone https://github.com/cosmospan/Rackline && cd Rackline
cargo run -p rackline                        # the app
RACKLINE_DEMO=1 cargo run -p rackline        # a demo fleet, nothing saved
RACKLINE_THEME=light cargo run -p rackline   # start in Daylight
RACKLINE_LOOK=rack cargo run -p rackline     # the Server rack look
cargo test --workspace                       # the test suite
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
docs/               brand, screenshots and release notes
```

</details>

## Built with

[GPUI](https://www.gpui.rs) and [GPUI Kit](https://gpui-kit.com) for a GPU-rendered native UI · [russh](https://github.com/Eugeny/russh) for SSH · [RustCrypto](https://github.com/RustCrypto) for Argon2id and XChaCha20-Poly1305 · [Geist](https://vercel.com/font) and [Lucide](https://lucide.dev) for type and icons.

## License

Apache-2.0. See [LICENSE](LICENSE). The bundled Geist fonts are under the SIL Open Font License and the Lucide icons under the ISC license. Their license files sit next to them in `crates/rackline-app/assets/`.

<p align="center"><br><img src="docs/brand/rackline-macos-256.png" width="72" alt=""><br><sub>Made for people who run their own servers.</sub></p>
