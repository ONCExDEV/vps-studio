## VPS Studio 2.0.0

**Download:** [Windows](https://github.com/ONCExDEV/vps-studio/releases/latest/download/VPS-Studio.exe) · [Linux](https://github.com/ONCExDEV/vps-studio/releases/latest/download/VPS-Studio-linux-x86_64.tar.gz) · [macOS](https://github.com/ONCExDEV/vps-studio/releases/latest/download/VPS-Studio-macos.zip)

A full rebuild of VPS Studio as a native app, written in Rust. It starts in a moment, uses a fraction of the memory, and runs on Windows, Linux and macOS.

### New
- **Native and fast.** No browser engine inside: one small program, nothing to install.
- **Live monitoring** with alerts: CPU, memory, disks, network, disk I/O, temperatures.
- **Terminal** with tabs, full colour and mouse support (htop, vim, tmux).
- **Files and editor.** Browse, upload, download, and edit files of any size; huge logs open instantly.
- **Processes, services, logs, security checks and tunnels**, each on its own page.
- **Admin rights that just work.** Root, passwordless sudo, doas, or sudo with a password that is saved encrypted and used for you.
- **AI assistants (MCP).** Let Claude and other assistants read your servers' health, off by default.
- **One-click updates** from this page, checked against GitHub's checksum.

### Which file do I need?
| File | |
|---|---|
| **`VPS-Studio.exe`** | Windows 10 and 11 |
| **`VPS-Studio-linux-x86_64.tar.gz`** | Linux (x86-64) |
| **`VPS-Studio-macos.zip`** | macOS 11 or newer, Apple and Intel |
| `VPS-Studio-windows.zip` | The Windows app, zipped with a short read-me |
| `SHA256SUMS.txt` | Checksums to check your download |

**Check your download:** `gh attestation verify VPS-Studio.exe -R ONCExDEV/vps-studio`, or compare `Get-FileHash VPS-Studio.exe` with `SHA256SUMS.txt`.
