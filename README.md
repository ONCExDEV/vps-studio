<div align="center">

<img src="docs/logo.png" width="96" alt="VPS Studio logo">

# VPS Studio

**Your Linux servers, one fast native app.**<br>
Terminal, files, editor, live monitoring, services, logs and a security check, over plain SSH.<br>
Nothing to install on the server. Free and open source.

[![Windows](https://img.shields.io/badge/Download-Windows-8B5CF6?style=for-the-badge&logo=windows&logoColor=white)](https://github.com/ONCExDEV/vps-studio/releases/latest/download/VPS-Studio.exe)
[![Linux](https://img.shields.io/badge/Download-Linux-8B5CF6?style=for-the-badge&logo=linux&logoColor=white)](https://github.com/ONCExDEV/vps-studio/releases/latest/download/VPS-Studio-linux-x86_64.tar.gz)
[![macOS](https://img.shields.io/badge/Download-macOS-8B5CF6?style=for-the-badge&logo=apple&logoColor=white)](https://github.com/ONCExDEV/vps-studio/releases/latest/download/VPS-Studio-macos.zip)

![Release](https://img.shields.io/github/v/release/ONCExDEV/vps-studio?style=flat-square&color=8B5CF6&label=version)
![Systems](https://img.shields.io/badge/Windows%20%7C%20Linux%20%7C%20macOS-3B82F6?style=flat-square)
![Size](https://img.shields.io/badge/download-~12%20MB-22C55E?style=flat-square)
![Built with Rust](https://img.shields.io/badge/built%20with-Rust-F97316?style=flat-square&logo=rust&logoColor=white)
![License](https://img.shields.io/github/license/ONCExDEV/vps-studio?style=flat-square&color=4ADE80)

<br>

<img src="docs/overview.png" width="820" alt="VPS Studio showing live server metrics">

</div>

## Contents

[Quick start](#quick-start) · [Features](#features) · [Screenshots](#screenshots) · [Download](#download) · [AI assistants (MCP)](#ai-assistants-mcp) · [Root and sudo](#root-and-sudo) · [Privacy and security](#privacy-and-security) · [Updating](#updating) · [Building from source](#building-from-source)

## Quick start

1. **Download** the file for your system from the buttons above and start it. Nothing to install.
2. On first start, VPS Studio offers to put a shortcut on your desktop, so you can find it again.
3. Press **Add server**, fill in the host and user, and pick a password, a key file or your SSH agent. Or press **Import** to bring in the hosts from your `~/.ssh/config`.
4. Click the server. Within a second you see live CPU, memory, disk and network, straight from `/proc`. No agent, no daemon, nothing left behind on the server.

> [!TIP]
> Press <kbd>Ctrl</kbd> + <kbd>K</kbd> anywhere to jump to a panel, open a file by path, or connect to a server.

## Features

| | |
|---|---|
| 📈 **Live monitoring** | Per-second metrics with an hour of history: CPU per core, memory, swap, load, disks, disk I/O, network and temperatures. |
| 🚨 **Alerts and anomalies** | Warning and critical levels with hysteresis, so alerts don't flap. Values that suddenly break from their recent baseline are flagged. |
| 💻 **Terminal** | A real terminal, so `htop`, `vim` and `tmux` just work. Several tabs per server, full colours, mouse support and scroll-back. |
| 📁 **Files** | Browse over SFTP with breadcrumbs, sorting and filtering. Drag and drop to upload, folders included. Download, rename, permissions. One click shows how big every folder is, or everything on the whole server. |
| 📝 **Editor for big files** | Opens files of hundreds of megabytes without slowing down. Syntax highlighting, find and replace, go to line, undo. It won't overwrite changes someone else made in the meantime. |
| ⚙️ **Processes** | Live table sorted by CPU or memory. Send `TERM`, `KILL`, `HUP` and other signals. |
| 🧩 **Services** | Start, stop, restart, enable and disable services, with their logs one click away. Works with systemd, OpenRC, runit and SysV. |
| 📜 **Logs** | The systemd journal with real priorities, plain files in `/var/log`, or BusyBox `logread`. Follow mode, level filter, search. |
| 🛡️ **Security check** | A read-only audit with a score: SSH settings and ciphers, firewall (ufw, firewalld, nftables, iptables), exposed databases, Docker ports, sudo rules, failed logins. Sorted by what to fix first, in plain words, with why it matters and a command to copy. |
| 🔗 **Tunnels** | Forward a local port to a service on the server, such as PostgreSQL, MySQL or Redis, in one click. |
| 🤖 **AI assistants** | A built-in [MCP](https://modelcontextprotocol.io) server lets Claude and other assistants read health, alerts, logs and files. Commands and file changes stay off until you turn them on. |
| 🔐 **Encrypted vault** | Passwords and passphrases are encrypted (XChaCha20-Poly1305), with the key in your system keychain or behind an app password (Argon2id). |
| 🪶 **Light and native** | One small program written in Rust. No Electron, no browser engine. Idle CPU is 0%. |

## Screenshots

<div align="center">
<table>
<tr>
<td align="center"><img src="docs/home.png" width="400" alt="Servers"><br><sub><b>All your servers, grouped and searchable</b></sub></td>
<td align="center"><img src="docs/terminal.png" width="400" alt="Terminal"><br><sub><b>A real terminal: htop, vim and tmux work</b></sub></td>
</tr>
<tr>
<td align="center"><img src="docs/files.png" width="400" alt="Files"><br><sub><b>Files over SFTP, with drag and drop</b></sub></td>
<td align="center"><img src="docs/editor.png" width="400" alt="Editor"><br><sub><b>An editor that opens big files instantly</b></sub></td>
</tr>
<tr>
<td align="center"><img src="docs/security.png" width="400" alt="Security"><br><sub><b>A security score, with fixes to copy</b></sub></td>
<td align="center"><img src="docs/processes.png" width="400" alt="Processes"><br><sub><b>Processes, live</b></sub></td>
</tr>
<tr>
<td align="center"><img src="docs/palette.png" width="400" alt="Command palette"><br><sub><b>Everything one <kbd>Ctrl</kbd> + <kbd>K</kbd> away</b></sub></td>
<td align="center"><img src="docs/ai.png" width="400" alt="AI assistants"><br><sub><b>Connect Claude and other AI assistants</b></sub></td>
</tr>
</table>
</div>

## Download

| File | For |
|---|---|
| **[`VPS-Studio.exe`](https://github.com/ONCExDEV/vps-studio/releases/latest/download/VPS-Studio.exe)** | Windows 10 and 11, 64-bit |
| **[`VPS-Studio-linux-x86_64.tar.gz`](https://github.com/ONCExDEV/vps-studio/releases/latest/download/VPS-Studio-linux-x86_64.tar.gz)** | Linux, 64-bit (X11 or Wayland) |
| **[`VPS-Studio-macos.zip`](https://github.com/ONCExDEV/vps-studio/releases/latest/download/VPS-Studio-macos.zip)** | macOS 11 or newer, Apple silicon and Intel |
| `VPS-Studio-windows.zip` | The Windows app with a short read-me, zipped |
| `SHA256SUMS.txt` | Checksums, to [check your download](#check-your-download) |

All files are on the [Releases](https://github.com/ONCExDEV/vps-studio/releases/latest) page.

**Your servers** can run any Linux with SSH: Debian, Ubuntu, Fedora, RHEL, Rocky, Alma, Arch, openSUSE, Alpine and others. VPS Studio uses the tools that are already there (`/proc`, `ps`, `systemctl`, `journalctl` and friends) and installs nothing.

> [!NOTE]
> The green **Code → Download ZIP** button only contains the source code, not the app.

### Windows

Double-click `VPS-Studio.exe`. If Windows shows **"Windows protected your PC"**, click **More info → Run anyway**. That appears because the app is not signed with a paid certificate; you only need to do it once.

### Linux

```sh
tar -xzf VPS-Studio-linux-x86_64.tar.gz
./vps-studio
```

Keep `vps-studio` in a folder where it can stay, such as `~/.local/bin`. On first start it can add itself to your app menu. Saved passwords go to your keyring (GNOME Keyring or KWallet) when there is one.

### macOS

1. Unzip `VPS-Studio-macos.zip` and drag **VPS Studio** to **Applications**.
2. Open it. macOS stops it once because the app is not signed with a paid Apple account: open **System Settings → Privacy & Security** and press **Open Anyway**.

### Check your download

Every release is built by [GitHub Actions](.github/workflows/build.yml) straight from this source code and comes with a signed build attestation.

- **Checksum:** compare `Get-FileHash VPS-Studio.exe` (PowerShell) or `shasum -a 256 <file>` (Linux, macOS) with the line in `SHA256SUMS.txt`.
- **Attestation:** with the [GitHub CLI](https://cli.github.com), run `gh attestation verify VPS-Studio.exe -R ONCExDEV/vps-studio`.

## AI assistants (MCP)

VPS Studio can act as a [Model Context Protocol](https://modelcontextprotocol.io) server, so an AI assistant can answer questions like *"why is web-01 slow?"* with real data.

1. Open **Settings → AI assistants (MCP)** and turn on **Enable MCP server**.
2. Copy the setup for your assistant from that page:
   - **Claude Desktop** and other stdio clients use `vps-studio --mcp`.
   - **Claude Code** and other HTTP clients connect to `http://127.0.0.1:7337/mcp` with the token shown there.

| Tool | What it does |
|---|---|
| `list_servers`, `get_server_overview` | Connected servers, their health and current metrics |
| `query_metrics`, `find_anomalous_metrics` | Metric history and values that break from their baseline |
| `list_alerts`, `list_alert_transitions` | Raised alerts and their history |
| `list_processes`, `list_services`, `read_logs` | What is running and what it logs |
| `list_directory`, `read_file` | Files, with `.env` files and keys refused |
| `security_scan` | The read-only security check |
| `run_command`, `write_file` | **Off by default.** Only offered when you allow them in Settings |

The MCP server only listens on `127.0.0.1`, needs a token for every request, rejects requests from websites, and writes every call to the activity log.

## Root and sudo

VPS Studio works the same whether you log in as `root` or as a normal user:

| You log in as | What happens |
|---|---|
| `root` | Everything works right away. |
| A user with sudo **without** a password | Admin tasks use `sudo -n`. Nothing to set up. |
| A user with sudo **with** a password | Read-only views work right away. For admin tasks, click **Admin locked** in the status bar once and enter your sudo password. Tick **Remember for this server** and it is stored in the encrypted vault and used automatically the next time you connect. |
| A user with `doas` | Used like sudo without a password. |

With admin rights unlocked you can also edit files that belong to root, such as `/etc/nginx/nginx.conf`. VPS Studio saves them through sudo and keeps their owner and permissions.

## Privacy and security

| It does | It does not |
|---|---|
| Talk to your servers over SSH only, checking host keys the way OpenSSH does | Install agents, scripts or anything else on your servers |
| Keep passwords and passphrases in an encrypted vault | Store secrets in plain text, or send them anywhere |
| Hide files that usually hold secrets (`.env`, keys) until you choose to show them | Collect telemetry or analytics |
| Ask GitHub for a new version when it starts (you can turn this off) | Download or replace anything until you press **Update** |
| Write the changes it makes (and every AI request) to a local activity log | Run AI commands or file changes unless you allow them |

Your settings, saved servers and the vault live in `%APPDATA%\vps-studio` (Windows), `~/.local/share/vps-studio` (Linux) or `~/Library/Application Support/vps-studio` (macOS).

## Updating

When a new version is out, a small **Update** button appears at the top right. Press it and VPS Studio downloads the new version from this project's releases, checks its size and SHA-256 against what GitHub lists, replaces the old version and restarts. If anything doesn't match, the old version stays. Your servers and settings are kept separately and are never touched.

You can check by hand, or turn the automatic check off, in **Settings → About**.

## Keyboard shortcuts

On macOS, use <kbd>Cmd</kbd> where this says <kbd>Ctrl</kbd>.

| | |
|---|---|
| <kbd>Ctrl</kbd> + <kbd>K</kbd> | Command palette |
| <kbd>Ctrl</kbd> + <kbd>1</kbd> … <kbd>9</kbd> | Overview, Terminal, Files, Editor, Processes, Services, Logs, Security, Tunnels |
| <kbd>Ctrl</kbd> + <kbd>S</kbd> | Save the file in the editor |
| <kbd>Ctrl</kbd> + <kbd>F</kbd> / <kbd>Ctrl</kbd> + <kbd>H</kbd> | Find / replace |
| <kbd>Ctrl</kbd> + <kbd>G</kbd> | Go to line |
| <kbd>F2</kbd>, <kbd>Del</kbd>, <kbd>F5</kbd> | Rename, delete, refresh in Files |

## Building from source

Install [Rust](https://rustup.rs). On Windows you also need the Visual Studio Build Tools (*Desktop development with C++*). On Linux, install the development packages for X11, Wayland and xkbcommon (on Debian and Ubuntu: `libx11-dev libxkbcommon-dev libwayland-dev libgl1-mesa-dev libdbus-1-dev`). Then:

```sh
cargo test
cargo build --release
```

The program is in `target/release`. Pushing a tag such as `v2.0.0` makes GitHub Actions build, attest and publish a release for all three systems.

<details>
<summary><b>How it works</b></summary>

- The interface is drawn with [egui](https://github.com/emilk/egui) on OpenGL, so the app starts fast and stays small.
- SSH and SFTP are [russh](https://github.com/Eugeny/russh), pure Rust, on a Tokio runtime. One connection per server carries everything: the terminal, file transfers and the per-second metrics.
- The terminal is [alacritty_terminal](https://github.com/alacritty/alacritty), the engine of Alacritty.
- The editor keeps files in a rope ([ropey](https://github.com/cessen/ropey)) and only lays out the lines you see, which is why large files open instantly.
- Metrics come from one small read of `/proc` and `/sys` per second. History is kept in memory for an hour.

</details>

## License

Copyright (C) 2026 ONCExDEV

Licensed under the [Apache License 2.0](LICENSE). You may use, change and share it, also commercially, as long as you keep the license and the [NOTICE](NOTICE) with the author's name.
