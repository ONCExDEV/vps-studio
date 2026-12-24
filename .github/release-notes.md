## VPS Studio 2.1.0

**Download:** [Windows](https://github.com/ONCExDEV/vps-studio/releases/latest/download/VPS-Studio.exe) · [Linux](https://github.com/ONCExDEV/vps-studio/releases/latest/download/VPS-Studio-linux-x86_64.tar.gz) · [macOS](https://github.com/ONCExDEV/vps-studio/releases/latest/download/VPS-Studio-macos.zip)

Clearer, quicker, and easier on your server.

### New
- **Folder sizes in one click.** The new Sizes button in Files shows how big every folder is. *Measure the whole server* in the menu does it for everything at once, and you can sort by biggest first.
- **A security page you can read.** What to fix first is on top. Every finding says why it matters and what to do, with a command to copy.
- **Logs in plain words.** Firewall and common kernel messages are explained, and harmless network noise no longer hides the real warnings.
- **Checkboxes you can see**, with a clear outline and a filled tick.

### Better
- A slow command no longer holds up the other pages.
- Folders are deleted on the server itself where possible, instead of file by file.
- Long file lists and logs take less work to draw.
- Folder downloads show how much there is to go.

### Fixed
- Stop, cancel and timeouts now really end the command on the server.
- Automatic updates were shown as turned on when they were only installed.
- An outdated package list is now pointed out, instead of just saying there are no updates.
- Following a log now shows the same lines as reloading it when admin is unlocked.

VPS Studio is now under the Apache 2.0 license.

### Which file do I need?
| File | |
|---|---|
| **`VPS-Studio.exe`** | Windows 10 and 11 |
| **`VPS-Studio-linux-x86_64.tar.gz`** | Linux (x86-64) |
| **`VPS-Studio-macos.zip`** | macOS 11 or newer, Apple and Intel |
| `VPS-Studio-windows.zip` | The Windows app, zipped with a short read-me |
| `SHA256SUMS.txt` | Checksums to check your download |

**Check your download:** `gh attestation verify VPS-Studio.exe -R ONCExDEV/vps-studio`, or compare `Get-FileHash VPS-Studio.exe` with `SHA256SUMS.txt`.
