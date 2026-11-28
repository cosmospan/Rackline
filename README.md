# Rackline

**A native desktop app for the servers you run.** See every VPS as a server in a
rack, find what is risky, and fix it safely, without installing anything on
your servers and without an account.

Built in Rust with [GPUI](https://www.gpui.rs) and [GPUI Kit](https://gpui-kit.com).
No web view. Licensed under Apache-2.0.

![The rack home screen](docs/rack.png)

## Why

Developers and indie hackers who run a handful of VPSs keep hitting the same
problems: they can't see all their servers in one place, fresh boxes ship with
unsafe defaults, backups fail silently, keys outlive the people who held them,
and it's easy to run a command on the wrong server. Rackline puts all of that
in one native app that treats security as the first feature.

## What works today (milestone 1)

| Area | Status |
|---|---|
| **The rack.** Each server is a faceplate with an LCD showing its score and its worst problem, drive bay and NIC lights, DSK/RAM meters, riskiest on top. Click one to pull it out and inspect it. | ✅ native GPUI UI |
| **Agentless check.** One SSH session runs a read-only probe (no sudo, nothing written) and turns the output into findings and a 0–100 score. | ✅ `rackline-ssh` |
| **Strict host keys.** Unknown, changed or revoked host keys are refused with the fingerprint and a plain explanation. There is no "accept anything". | ✅ |
| **Auth.** Uses ssh-agent first (YubiKey/FIDO and password-manager agents work), then `IdentityFile`. | ✅ |
| **Import, no account.** Reads `~/.ssh/config` (OpenSSH first-value-wins rules, `Host *`, negated patterns, `ProxyJump`) and `known_hosts`. Root and password hosts are flagged, git forges are skipped. | ✅ `rackline-import` |
| **Vault.** One local file, Argon2id (64 MiB, t=3) + XChaCha20-Poly1305, header authenticated, written atomically with mode 0600. | ✅ `rackline-vault` |
| Dark and light themes, switchable from the title bar | ✅ |
| Terminal, SFTP, "Set the pins" hardening with 60 s auto-undo, backups audit, revoke a key everywhere, AI agent seat | 🗺 next milestones |

## Security model

* **Nothing on your servers.** No agent, no daemon, no cron job. The exact
  probe is in [`crates/rackline-ssh/src/probe.rs`](crates/rackline-ssh/src/probe.rs),
  and a test fails the build if it ever contains `sudo`, a redirect into a
  file, `rm`, `chmod`, `curl` or `wget`.
* **Nothing leaves your machine.** No account, no telemetry, no cloud sync.
* **Private keys are never copied.** Rackline uses your agent or reads the
  key file you already point SSH at. Keys never enter the vault.
* **Secrets at rest** are sealed with XChaCha20-Poly1305 using a key from
  Argon2id. Changing any KDF parameter or the salt breaks decryption instead of
  silently weakening it, and weak parameters are refused.
* **Supply chain.** `cargo deny` checks licenses, advisories and sources in CI.
  `unsafe_code` is forbidden in every Rackline crate.

## Layout

```
crates/
  rackline-core     servers, probe facts, findings and the score (pure, no I/O)
  rackline-vault    encrypted local vault
  rackline-import   ~/.ssh/config and known_hosts
  rackline-ssh      agentless read-only probe over SSH (russh)
  rackline-app      the GPUI desktop app (binary: rackline)
```

## Build and run

```sh
# Linux needs: libxkbcommon-dev libxkbcommon-x11-dev libxcb1-dev libfreetype-dev libfontconfig-dev
cargo run -p rackline            # the app
cargo test --workspace           # 35 tests
RACKLINE_THEME=light cargo run -p rackline
```

Probe one real server from the command line (host key must already be in
`~/.ssh/known_hosts`):

```sh
cargo run -p rackline-ssh --example probe -- HOST USER [PORT] [IDENTITY_FILE]
```

## Design

The screens were designed first in Doop, and the app follows them. The rack,
the "Set the pins" lock and the Daylight theme all come from there.

## License

Apache-2.0. See [LICENSE](LICENSE). The bundled Geist fonts are under the SIL
Open Font License and the Lucide icons under the ISC license. Their license
files are next to them in `crates/rackline-app/assets/`.
