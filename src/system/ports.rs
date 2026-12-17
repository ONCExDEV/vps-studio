//! Listening sockets, read from /proc/net (no `ss` or `netstat` needed).
//! With root rights, `ss -p` adds the program behind each port.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::Serialize;

use super::block;

#[derive(Serialize, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub struct Listener {
    pub protocol: String,
    pub address: String,
    pub port: u16,
    /// Reachable from other machines (not only loopback).
    pub public: bool,
    pub program: String,
}

pub const SCRIPT: &str = "echo '@@S:tcp'; cat /proc/net/tcp /proc/net/tcp6 2>/dev/null\n\
echo '@@S:udp'; cat /proc/net/udp /proc/net/udp6 2>/dev/null\n\
echo '@@S:owners'; ss -tulpnH 2>/dev/null || ss -tulpn 2>/dev/null | tail -n +2 || true\n";

fn decode_address(hex: &str) -> Option<String> {
    match hex.len() {
        8 => {
            let n = u32::from_str_radix(hex, 16).ok()?;
            Some(Ipv4Addr::from(n.swap_bytes()).to_string())
        }
        32 => {
            // Four 32-bit words, each in host (little-endian) byte order.
            let mut bytes = [0u8; 16];
            for word in 0..4 {
                let n = u32::from_str_radix(&hex[word * 8..word * 8 + 8], 16).ok()?;
                bytes[word * 4..word * 4 + 4].copy_from_slice(&n.swap_bytes().to_be_bytes());
            }
            let v6 = Ipv6Addr::from(bytes);
            Some(match v6.to_ipv4_mapped() {
                Some(v4) => v4.to_string(),
                None => v6.to_string(),
            })
        }
        _ => None,
    }
}

fn is_loopback(address: &str) -> bool {
    address.starts_with("127.") || address == "::1"
}

/// Parses /proc/net/{tcp,udp}{,6}. TCP only counts sockets in LISTEN state
/// (0A); UDP counts unconnected sockets (state 07) bound to a port.
pub fn parse_proc(text: &str, protocol: &str) -> Vec<Listener> {
    let mut out = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 || fields[0] == "sl" {
            continue;
        }
        let state = fields[3];
        if (protocol == "tcp" && state != "0A") || (protocol == "udp" && state != "07") {
            continue;
        }
        let Some((address, port)) = fields[1].split_once(':') else { continue };
        let Ok(port) = u16::from_str_radix(port, 16) else { continue };
        let Some(address) = decode_address(address) else { continue };
        if port == 0 {
            continue;
        }
        out.push(Listener { protocol: protocol.into(), public: !is_loopback(&address), address, port, program: String::new() });
    }
    out
}

/// "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))"
fn parse_owners(text: &str) -> HashMap<(String, u16), String> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        let protocol = fields[0].to_lowercase();
        let Some(port) = fields[4].rsplit(':').next().and_then(|p| p.parse::<u16>().ok()) else { continue };
        if let Some(users) = line.split("users:((\"").nth(1) {
            if let Some(name) = users.split('"').next() {
                out.insert((protocol, port), name.to_owned());
            }
        }
    }
    out
}

pub fn parse(data: &HashMap<String, String>) -> Vec<Listener> {
    let owners = parse_owners(block(data, "owners"));
    let mut all = parse_proc(block(data, "tcp"), "tcp");
    all.extend(parse_proc(block(data, "udp"), "udp"));
    for listener in all.iter_mut() {
        if let Some(name) = owners.get(&(listener.protocol.clone(), listener.port)) {
            listener.program = name.clone();
        }
    }
    all.sort();
    all.dedup();
    all
}

/// One entry per protocol and port, preferring the public binding.
pub fn unique_public(listeners: &[Listener]) -> Vec<Listener> {
    let mut seen: HashMap<(String, u16), Listener> = HashMap::new();
    for l in listeners.iter().filter(|l| l.public) {
        seen.entry((l.protocol.clone(), l.port)).or_insert_with(|| l.clone());
    }
    let mut out: Vec<Listener> = seen.into_values().collect();
    out.sort_by(|a, b| a.port.cmp(&b.port).then(a.protocol.cmp(&b.protocol)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_ipv4_and_ipv6_listeners() {
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1\n\
   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   106        0 2 1\n\
   2: 0F02000A:01BB 0A00020F:C350 01 00000000:00000000 00:00000000 00000000     0        0 3 1\n\
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 0 0 0 0 0 0 0 0\n\
   1: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 0 0 0 0 0 0 0 0\n";
        let list = parse_proc(tcp, "tcp");
        assert_eq!(list.len(), 4, "established connections are skipped");
        assert_eq!((list[0].address.as_str(), list[0].port, list[0].public), ("0.0.0.0", 22, true));
        assert_eq!((list[1].address.as_str(), list[1].port, list[1].public), ("127.0.0.1", 3306, false));
        assert_eq!((list[2].address.as_str(), list[2].port), ("::", 80));
        assert_eq!((list[3].address.as_str(), list[3].port, list[3].public), ("::1", 8080, false));
    }

    #[test]
    fn adds_program_names_from_ss() {
        let mut data = HashMap::new();
        data.insert("tcp".to_owned(), "0: 00000000:0016 00000000:0000 0A 0 0 0 0 0 0 0".to_owned());
        data.insert("udp".to_owned(), "0: 00000000:0035 00000000:0000 07 0 0 0 0 0 0 0".to_owned());
        data.insert("owners".to_owned(), "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=812,fd=3))".to_owned());
        let list = parse(&data);
        assert_eq!(list.len(), 2);
        let ssh = list.iter().find(|l| l.port == 22).unwrap();
        assert_eq!(ssh.program, "sshd");
        assert_eq!(unique_public(&list).len(), 2);
    }
}
