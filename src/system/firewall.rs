//! Understanding the firewall, whichever one the server uses.
//!
//! ufw and firewalld are read through their own tools, because their rules are
//! what the user typed. Hand-written nftables or iptables rules are evaluated:
//! for every listening port we walk the input chains like the kernel would
//! (first match wins, jumps, returns, default policy) and decide whether a new
//! connection from the internet gets in. Rules that depend on state we cannot
//! know (rate limits, connection tracking of existing connections) are skipped,
//! which is what happens to the first packet of a new connection anyway.

use std::collections::HashMap;

use serde::Serialize;

use super::ports::Listener;
use super::{block, blocks};

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct FirewallRule {
    /// allow, deny, reject or limit
    pub action: String,
    pub protocol: String,
    /// "22", "80,443", "6000:6007", "any", or an app/service name with its ports.
    pub ports: String,
    pub from: String,
    pub interface: String,
    pub ipv6: bool,
    pub comment: String,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase", tag = "status")]
pub enum Exposure {
    Open,
    Restricted { sources: Vec<String> },
    Blocked,
    Unknown,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PortExposure {
    pub protocol: String,
    pub port: u16,
    pub program: String,
    pub exposure: Exposure,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DetectedFirewall {
    pub name: String,
    /// active, inactive, installed, unknown
    pub state: String,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct FirewallReport {
    /// ufw, firewalld, nftables, iptables or none
    pub manager: String,
    /// None when it could not be determined (no permission).
    pub active: Option<bool>,
    /// allow, deny or reject for new incoming connections.
    pub default_incoming: Option<String>,
    pub rules_known: bool,
    pub rules: Vec<FirewallRule>,
    pub ports: Vec<PortExposure>,
    pub detected: Vec<DetectedFirewall>,
    /// Ports Docker publishes past the host firewall.
    pub docker_published: Vec<u16>,
    pub notes: Vec<String>,
    /// True when reading more needs root rights.
    pub needs_root: bool,
}

pub const SCRIPT: &str = "echo '@@S:ufw'; ufw status verbose 2>&1 || true\n\
echo '@@S:ufwconf'; grep -h '^ENABLED=' /etc/ufw/ufw.conf 2>/dev/null\n\
echo '@@S:ufwapps'; cat /etc/ufw/applications.d/* 2>/dev/null\n\
echo '@@S:fwdstate'; firewall-cmd --state 2>&1 || true\n\
echo '@@S:fwdzones'; firewall-cmd --list-all-zones 2>/dev/null\n\
echo '@@S:fwdservices'; grep -H 'port=' /usr/lib/firewalld/services/*.xml /etc/firewalld/services/*.xml 2>/dev/null\n\
echo '@@S:nft'; nft -j list ruleset 2>&1\n\
echo '@@S:iptables'; iptables-save 2>&1\n\
echo '@@S:units'; for u in ufw firewalld nftables netfilter-persistent iptables docker; do echo \"$u $(systemctl is-active $u 2>/dev/null || echo none)\"; done\n\
echo '@@S:installed'; for c in ufw firewall-cmd nft iptables docker; do command -v $c >/dev/null 2>&1 && echo $c; done\n";

fn denied(text: &str) -> bool {
    let lower = text.to_lowercase();
    lower.contains("need to be root")
        || lower.contains("permission denied")
        || lower.contains("operation not permitted")
        || lower.contains("authorization failed")
        || lower.contains("not authorized")
        || lower.contains("you must be root")
        || lower.contains("must be run as root")
}

// ------------------------------------------------------------- port ranges

#[derive(Clone, Debug, PartialEq)]
struct PortSet(Vec<(u16, u16)>);

impl PortSet {
    fn contains(&self, port: u16) -> bool {
        self.0.iter().any(|(a, b)| port >= *a && port <= *b)
    }

    /// "22", "80,443", "6000:6007", "60000-61000"
    fn parse(text: &str) -> Option<PortSet> {
        let mut out = Vec::new();
        for part in text.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (a, b) = match part.split_once([':', '-']) {
                Some((a, b)) => (a.parse().ok()?, b.parse().ok()?),
                None => {
                    let p = part.parse().ok()?;
                    (p, p)
                }
            };
            out.push((a, b));
        }
        (!out.is_empty()).then_some(PortSet(out))
    }
}

// ------------------------------------------------------- generic evaluator

#[derive(Clone, Debug, PartialEq)]
enum Verdict {
    Accept,
    Drop,
    Jump(String),
    Goto(String),
    Return,
    /// LOG, counters and the like: the packet goes on to the next rule.
    Continue,
}

#[derive(Clone, Debug, Default)]
struct Rule {
    protocols: Option<Vec<String>>,
    ports: Option<PortSet>,
    sources: Option<Vec<String>>,
    /// Only for one interface (e.g. "lo").
    interface: Option<String>,
    /// Depends on something we cannot know for a new connection.
    conditional: bool,
    verdict: Option<Verdict>,
}

#[derive(Clone, Debug, Default)]
struct Chain {
    /// Only base chains have a policy; None means ACCEPT.
    policy: Option<Verdict>,
    rules: Vec<Rule>,
}

#[derive(Debug, PartialEq)]
enum Walk {
    Accepted,
    Dropped,
    FellThrough,
}

struct Evaluation<'a> {
    chains: &'a HashMap<String, Chain>,
    restricted: Vec<String>,
}

impl Evaluation<'_> {
    fn walk(&mut self, name: &str, protocol: &str, port: u16, depth: u8) -> Walk {
        let Some(chain) = self.chains.get(name) else { return Walk::FellThrough };
        if depth > 24 {
            return Walk::FellThrough;
        }
        for rule in &chain.rules {
            if rule.conditional {
                continue;
            }
            if rule.interface.as_deref() == Some("lo") {
                continue;
            }
            if let Some(protocols) = &rule.protocols {
                if !protocols.iter().any(|p| p == protocol) {
                    continue;
                }
            }
            if let Some(ports) = &rule.ports {
                if !ports.contains(port) {
                    continue;
                }
            }
            let Some(verdict) = &rule.verdict else { continue };
            let limited = rule.sources.is_some() || rule.interface.is_some();
            match verdict {
                Verdict::Continue => {}
                Verdict::Accept if limited => {
                    let mut from = rule.sources.clone().unwrap_or_default();
                    if let Some(interface) = &rule.interface {
                        from.push(format!("via {interface}"));
                    }
                    for source in from {
                        if !self.restricted.contains(&source) {
                            self.restricted.push(source);
                        }
                    }
                }
                Verdict::Accept => return Walk::Accepted,
                // A drop for some sources only says nothing about everyone else.
                Verdict::Drop if limited => {}
                Verdict::Drop => return Walk::Dropped,
                Verdict::Return => return Walk::FellThrough,
                Verdict::Jump(target) => match self.walk(target, protocol, port, depth + 1) {
                    Walk::FellThrough => {}
                    decided => return decided,
                },
                Verdict::Goto(target) => return self.walk(target, protocol, port, depth + 1),
            }
        }
        Walk::FellThrough
    }
}

/// Whether a new connection to `port` gets through every base chain.
fn evaluate(chains: &HashMap<String, Chain>, base: &[String], protocol: &str, port: u16) -> Exposure {
    if base.is_empty() {
        return Exposure::Open;
    }
    let mut restricted = Vec::new();
    let mut all_open = true;
    for name in base {
        let mut evaluation = Evaluation { chains, restricted: Vec::new() };
        let outcome = match evaluation.walk(name, protocol, port, 0) {
            Walk::FellThrough => match chains.get(name).and_then(|c| c.policy.clone()) {
                Some(Verdict::Drop) => Walk::Dropped,
                _ => Walk::Accepted,
            },
            decided => decided,
        };
        match outcome {
            Walk::Accepted => {}
            _ => {
                all_open = false;
                restricted.extend(evaluation.restricted);
            }
        }
        if outcome == Walk::Dropped && restricted.is_empty() {
            return Exposure::Blocked;
        }
    }
    if all_open {
        Exposure::Open
    } else if restricted.is_empty() {
        Exposure::Blocked
    } else {
        restricted.dedup();
        Exposure::Restricted { sources: restricted }
    }
}

// --------------------------------------------------------------- iptables

fn parse_iptables(text: &str) -> (HashMap<String, Chain>, Vec<u16>) {
    let mut chains: HashMap<String, Chain> = HashMap::new();
    let mut table = "";
    let mut docker_ports = Vec::new();
    for line in text.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix('*') {
            table = if name == "filter" {
                "filter"
            } else if name == "nat" {
                "nat"
            } else {
                "other"
            };
            continue;
        }
        if table == "nat" {
            // Ports Docker publishes: -A DOCKER ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT ...
            if line.starts_with("-A DOCKER ") && line.contains("DNAT") {
                let tokens: Vec<&str> = line.split_whitespace().collect();
                if let Some(i) = tokens.iter().position(|t| *t == "--dport") {
                    if let Some(port) = tokens.get(i + 1).and_then(|p| p.parse().ok()) {
                        docker_ports.push(port);
                    }
                }
            }
            continue;
        }
        if table != "filter" {
            continue;
        }
        if let Some(rest) = line.strip_prefix(':') {
            let mut parts = rest.split_whitespace();
            let name = parts.next().unwrap_or_default().to_owned();
            let policy = match parts.next() {
                Some("DROP") | Some("REJECT") => Some(Verdict::Drop),
                Some("ACCEPT") => Some(Verdict::Accept),
                _ => None,
            };
            chains.entry(name).or_default().policy = policy;
            continue;
        }
        let Some(rest) = line.strip_prefix("-A ") else { continue };
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let Some(chain_name) = tokens.first() else { continue };
        let mut rule = Rule::default();
        let mut i = 1;
        let mut negate = false;
        while i < tokens.len() {
            let token = tokens[i];
            let value = tokens.get(i + 1).copied().unwrap_or("");
            match token {
                "!" => {
                    negate = true;
                    i += 1;
                    continue;
                }
                "-p" | "--protocol" => {
                    if negate {
                        rule.conditional = true;
                    } else {
                        rule.protocols = Some(vec![value.to_lowercase()]);
                    }
                    i += 1;
                }
                "--dport" | "--destination-port" | "--dports" | "--destination-ports" => {
                    match PortSet::parse(value) {
                        Some(set) if !negate => rule.ports = Some(set),
                        _ => rule.conditional = true,
                    }
                    i += 1;
                }
                "-s" | "--source" | "--src-range" => {
                    if negate {
                        rule.conditional = true;
                    } else if value != "0.0.0.0/0" {
                        rule.sources = Some(value.split(',').map(str::to_owned).collect());
                    }
                    i += 1;
                }
                "-i" | "--in-interface" => {
                    if negate {
                        // "! -i lo" just means "not loopback": it applies to internet traffic.
                        if value != "lo" {
                            rule.conditional = true;
                        }
                    } else {
                        rule.interface = Some(value.to_owned());
                    }
                    i += 1;
                }
                "--ctstate" | "--state" => {
                    let states = value.to_uppercase();
                    if negate || !states.split(',').any(|s| s == "NEW") {
                        rule.conditional = true;
                    }
                    i += 1;
                }
                "--update" | "--rcheck" | "--limit" | "--hashlimit-upto" | "--hashlimit-above" | "--connlimit-above" | "--mark" | "--uid-owner" | "--set-xmark" | "--match-set"
                | "--icmp-type" | "--tcp-flags" | "--syn" | "--src-type" | "--dst-type" | "--pkt-type" | "--string" => {
                    if !(token == "--dst-type" && value == "LOCAL") {
                        rule.conditional = true;
                    }
                }
                "-j" | "--jump" | "-g" | "--goto" => {
                    rule.verdict = Some(match value {
                        "ACCEPT" => Verdict::Accept,
                        "DROP" | "REJECT" => Verdict::Drop,
                        "RETURN" => Verdict::Return,
                        "LOG" | "NFLOG" | "ULOG" | "MARK" | "CONNMARK" | "AUDIT" => Verdict::Continue,
                        chain if token.starts_with("-g") || token == "--goto" => Verdict::Goto(chain.to_owned()),
                        chain => Verdict::Jump(chain.to_owned()),
                    });
                    i += 1;
                }
                _ => {}
            }
            negate = false;
            i += 1;
        }
        chains.entry((*chain_name).to_owned()).or_default().rules.push(rule);
    }
    (chains, docker_ports)
}

/// True when iptables holds rules beyond an empty, accept-everything setup.
fn iptables_in_use(chains: &HashMap<String, Chain>) -> bool {
    chains.get("INPUT").is_some_and(|c| c.policy == Some(Verdict::Drop) || !c.rules.is_empty())
}

// ---------------------------------------------------------------- nftables

fn nft_ports(value: &serde_json::Value, sets: &HashMap<String, Vec<serde_json::Value>>) -> Option<PortSet> {
    let mut out = Vec::new();
    let mut add = |v: &serde_json::Value| -> Option<()> {
        if let Some(n) = v.as_u64() {
            out.push((n as u16, n as u16));
        } else {
            let range = v.get("range").and_then(|r| r.as_array())?;
            out.push((range.first()?.as_u64()? as u16, range.get(1)?.as_u64()? as u16));
        }
        Some(())
    };
    match value {
        serde_json::Value::Number(_) => add(value)?,
        serde_json::Value::String(name) if name.starts_with('@') => {
            for element in sets.get(&name[1..])? {
                add(element)?;
            }
        }
        other => {
            if let Some(items) = other.get("set").and_then(|s| s.as_array()) {
                for item in items {
                    add(item)?;
                }
            } else {
                add(other)?;
            }
        }
    }
    (!out.is_empty()).then_some(PortSet(out))
}

fn nft_strings(value: &serde_json::Value) -> Vec<String> {
    match value {
        serde_json::Value::String(s) => vec![s.clone()],
        serde_json::Value::Array(items) => items.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect(),
        other => other
            .get("set")
            .and_then(|s| s.as_array())
            .map(|items| {
                items
                    .iter()
                    .map(|v| match v.get("prefix") {
                        Some(prefix) => format!("{}/{}", prefix["addr"].as_str().unwrap_or("?"), prefix["len"]),
                        None => v.as_str().map(str::to_owned).unwrap_or_else(|| v.to_string()),
                    })
                    .collect()
            })
            .or_else(|| other.get("prefix").map(|p| vec![format!("{}/{}", p["addr"].as_str().unwrap_or("?"), p["len"])]))
            .unwrap_or_default(),
    }
}

/// Parses `nft -j list ruleset`. Returns the chains keyed "family table name"
/// and the names of the input base chains.
fn parse_nft(text: &str) -> Option<(HashMap<String, Chain>, Vec<String>, bool)> {
    let value: serde_json::Value = serde_json::from_str(text.trim()).ok()?;
    let items = value.get("nftables")?.as_array()?;
    let mut chains: HashMap<String, Chain> = HashMap::new();
    let mut base = Vec::new();
    let mut sets: HashMap<String, Vec<serde_json::Value>> = HashMap::new();
    let mut only_compat = true;

    for item in items {
        if let Some(set) = item.get("set") {
            let name = set["name"].as_str().unwrap_or_default().to_owned();
            let elements = set["elem"].as_array().cloned().unwrap_or_default();
            sets.insert(name, elements);
        }
    }
    for item in items {
        if let Some(chain) = item.get("chain") {
            let key = format!("{} {} {}", chain["family"].as_str().unwrap_or(""), chain["table"].as_str().unwrap_or(""), chain["name"].as_str().unwrap_or(""));
            let entry = chains.entry(key.clone()).or_default();
            if chain["hook"].as_str() == Some("input") && chain["type"].as_str().unwrap_or("filter") == "filter" {
                let family = chain["family"].as_str().unwrap_or("");
                if matches!(family, "ip" | "ip6" | "inet") {
                    base.push(key);
                    entry.policy = Some(if chain["policy"].as_str() == Some("drop") { Verdict::Drop } else { Verdict::Accept });
                }
            }
        }
        if let Some(rule) = item.get("rule") {
            let key = format!("{} {} {}", rule["family"].as_str().unwrap_or(""), rule["table"].as_str().unwrap_or(""), rule["chain"].as_str().unwrap_or(""));
            let family = rule["family"].as_str().unwrap_or("");
            let table = rule["table"].as_str().unwrap_or("");
            let mut parsed = Rule::default();
            for expr in rule["expr"].as_array().into_iter().flatten() {
                if let Some(m) = expr.get("match") {
                    let left = &m["left"];
                    let right = &m["right"];
                    let negated = m["op"].as_str() == Some("!=");
                    let payload_field = left.get("payload").and_then(|p| p["field"].as_str());
                    let meta_key = left.get("meta").and_then(|p| p["key"].as_str());
                    if payload_field == Some("dport") {
                        let protocol = left["payload"]["protocol"].as_str().unwrap_or("").to_owned();
                        match nft_ports(right, &sets) {
                            Some(set) if !negated => parsed.ports = Some(set),
                            _ => parsed.conditional = true,
                        }
                        if protocol == "tcp" || protocol == "udp" {
                            parsed.protocols = Some(vec![protocol]);
                        }
                    } else if payload_field == Some("saddr") {
                        if negated {
                            parsed.conditional = true;
                        } else {
                            parsed.sources = Some(nft_strings(right));
                        }
                    } else if matches!(meta_key, Some("l4proto") | Some("protocol")) || payload_field == Some("protocol") || payload_field == Some("nexthdr") {
                        if negated {
                            parsed.conditional = true;
                        } else {
                            parsed.protocols = Some(nft_strings(right));
                        }
                    } else if matches!(meta_key, Some("iifname") | Some("iif")) {
                        let names = nft_strings(right);
                        if negated {
                            if names != ["lo"] {
                                parsed.conditional = true;
                            }
                        } else {
                            parsed.interface = names.first().cloned();
                        }
                    } else if left.get("ct").is_some() {
                        let states = nft_strings(right);
                        if negated || !states.iter().any(|s| s == "new") {
                            parsed.conditional = true;
                        }
                    } else if meta_key == Some("nfproto") {
                        // ipv4/ipv6 split: applies to one of them, still a real rule.
                    } else {
                        parsed.conditional = true;
                    }
                } else if expr.get("accept").is_some() {
                    parsed.verdict = Some(Verdict::Accept);
                } else if expr.get("drop").is_some() || expr.get("reject").is_some() {
                    parsed.verdict = Some(Verdict::Drop);
                } else if let Some(jump) = expr.get("jump") {
                    parsed.verdict = Some(Verdict::Jump(format!("{family} {table} {}", jump["target"].as_str().unwrap_or(""))));
                } else if let Some(goto) = expr.get("goto") {
                    parsed.verdict = Some(Verdict::Goto(format!("{family} {table} {}", goto["target"].as_str().unwrap_or(""))));
                } else if expr.get("return").is_some() {
                    parsed.verdict = Some(Verdict::Return);
                } else if expr.get("limit").is_some() || expr.get("xt").is_some() || expr.get("vmap").is_some() {
                    parsed.conditional = true;
                } else if expr.get("counter").is_some() || expr.get("log").is_some() {
                    parsed.verdict = parsed.verdict.or(None);
                }
            }
            // Tables iptables-nft creates are mirrors of iptables rules.
            if !(table == "filter" && (family == "ip" || family == "ip6")) {
                only_compat = false;
            }
            chains.entry(key).or_default().rules.push(parsed);
        }
    }
    Some((chains, base, only_compat))
}

// --------------------------------------------------------------------- ufw

fn parse_ufw_apps(text: &str) -> HashMap<String, (String, PortSet)> {
    let mut out = HashMap::new();
    let mut name = String::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') && line.ends_with(']') {
            name = line[1..line.len() - 1].to_owned();
        } else if let Some(ports) = line.strip_prefix("ports=") {
            // "80,443/tcp" or "22/tcp|60000:61000/udp"
            let mut ranges = Vec::new();
            for part in ports.split('|') {
                let spec = part.split('/').next().unwrap_or("");
                if let Some(set) = PortSet::parse(spec) {
                    ranges.extend(set.0);
                }
            }
            if !ranges.is_empty() {
                out.insert(name.clone(), (ports.to_owned(), PortSet(ranges)));
            }
        }
    }
    out
}

struct UfwRule {
    shown: FirewallRule,
    protocols: Option<Vec<String>>,
    ports: Option<PortSet>,
    general: bool,
    allows: bool,
    /// Set when the rule only lets in traffic to a multicast address (mDNS
    /// uses 224.0.0.251). Routers never forward that from the internet.
    multicast: bool,
}

fn is_multicast(address: &str) -> bool {
    let address = address.split('/').next().unwrap_or(address);
    if let Ok(v4) = address.parse::<std::net::Ipv4Addr>() {
        return v4.is_multicast();
    }
    address.parse::<std::net::Ipv6Addr>().is_ok_and(|v6| v6.is_multicast())
}

/// Parses `ufw status verbose`.
fn parse_ufw(text: &str, apps: &HashMap<String, (String, PortSet)>) -> (bool, Option<String>, Vec<UfwRule>) {
    let active = text.lines().any(|l| l.trim().eq_ignore_ascii_case("status: active"));
    let default_incoming = text.lines().find_map(|l| {
        let rest = l.trim().strip_prefix("Default:")?;
        let incoming = rest.split(',').find(|p| p.contains("(incoming)"))?;
        Some(incoming.split_whitespace().next()?.to_lowercase())
    });
    let mut rules = Vec::new();
    let mut in_table = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("--") {
            in_table = true;
            continue;
        }
        if !in_table || trimmed.is_empty() {
            continue;
        }
        let (body, comment) = match trimmed.split_once(" # ") {
            Some((b, c)) => (b.trim(), c.trim().to_owned()),
            None => (trimmed, String::new()),
        };
        let columns: Vec<&str> = body.split("  ").map(str::trim).filter(|c| !c.is_empty()).collect();
        if columns.len() < 3 {
            continue;
        }
        // `ufw status numbered` prefixes rules with "[ 1] ".
        let to = match columns[0].strip_prefix('[') {
            Some(rest) => rest.split_once(']').map(|(_, r)| r).unwrap_or(rest).trim(),
            None => columns[0],
        };
        let mut action_parts = columns[1].split_whitespace();
        let action = action_parts.next().unwrap_or("").to_lowercase();
        let direction = action_parts.next().unwrap_or("IN").to_uppercase();
        if direction != "IN" {
            continue;
        }
        let from = columns[2..].join(" ");
        let ipv6 = to.contains("(v6)") || from.contains("(v6)");
        let to_clean = to.replace("(v6)", "");
        let (to_spec, interface) = match to_clean.split_once(" on ") {
            Some((spec, iface)) => (spec.trim().to_owned(), iface.trim().to_owned()),
            None => (to_clean.trim().to_owned(), String::new()),
        };
        // "To" may start with a destination address: "10.0.0.1 22/tcp".
        let spec = to_spec.split_whitespace().last().unwrap_or("").to_owned();
        let multicast = is_multicast(to_spec.split_whitespace().next().unwrap_or(""));
        let (ports, protocols, label, proto_label) =
            if spec.eq_ignore_ascii_case("Anywhere") || spec.contains('.') && !spec.contains('/') || spec.contains(':') && spec.contains("::") {
                (None, None, "any".to_owned(), "any".to_owned())
            } else if let Some((port_text, proto)) = spec.split_once('/') {
                (PortSet::parse(port_text), Some(vec![proto.to_lowercase()]), port_text.to_owned(), proto.to_lowercase())
            } else if let Some(set) = PortSet::parse(&spec) {
                (Some(set), None, spec.clone(), "any".to_owned())
            } else {
                // An application profile such as "OpenSSH" or "Nginx Full".
                let name = to_spec.trim();
                match apps.get(name) {
                    Some((text, set)) => (Some(set.clone()), None, format!("{name} ({})", text.replace('|', ", ")), "any".to_owned()),
                    None => (Some(PortSet(vec![])), None, name.to_owned(), "any".to_owned()),
                }
            };
        let from_clean = from.replace("(v6)", "").trim().to_owned();
        let general = from_clean.eq_ignore_ascii_case("Anywhere") && interface.is_empty() && !multicast;
        rules.push(UfwRule {
            allows: action == "allow" || action == "limit",
            general,
            multicast,
            protocols,
            ports,
            shown: FirewallRule {
                action,
                protocol: proto_label,
                ports: label,
                from: if from_clean.eq_ignore_ascii_case("Anywhere") { "anywhere".into() } else { from_clean },
                interface,
                ipv6,
                comment,
            },
        });
    }
    (active, default_incoming, rules)
}

fn ufw_exposure(rules: &[UfwRule], default_incoming: Option<&str>, protocol: &str, port: u16) -> Exposure {
    let mut restricted: Vec<String> = Vec::new();
    for rule in rules {
        if let Some(protocols) = &rule.protocols {
            if !protocols.iter().any(|p| p == protocol) {
                continue;
            }
        }
        if let Some(ports) = &rule.ports {
            if !ports.contains(port) {
                continue;
            }
        }
        if !rule.general {
            if rule.allows {
                let source = if rule.multicast {
                    "the local network (multicast)".to_owned()
                } else if rule.shown.interface.is_empty() {
                    rule.shown.from.clone()
                } else {
                    format!("via {}", rule.shown.interface)
                };
                if !restricted.contains(&source) {
                    restricted.push(source);
                }
            }
            continue;
        }
        return if rule.allows {
            Exposure::Open
        } else if restricted.is_empty() {
            Exposure::Blocked
        } else {
            Exposure::Restricted { sources: restricted }
        };
    }
    match default_incoming {
        Some("allow") => Exposure::Open,
        _ if !restricted.is_empty() => Exposure::Restricted { sources: restricted },
        Some(_) => Exposure::Blocked,
        None => Exposure::Unknown,
    }
}

// ---------------------------------------------------------------- firewalld

struct Zone {
    name: String,
    target: String,
    interfaces: Vec<String>,
    sources: Vec<String>,
    services: Vec<String>,
    ports: Vec<String>,
    rich: Vec<String>,
}

fn parse_firewalld_zones(text: &str) -> Vec<Zone> {
    let mut zones = Vec::new();
    let mut current: Option<Zone> = None;
    let mut in_rich = false;
    for line in text.lines() {
        if !line.starts_with(' ') && !line.starts_with('\t') && !line.trim().is_empty() {
            if let Some(zone) = current.take() {
                zones.push(zone);
            }
            in_rich = false;
            let active = line.contains("(active)") || line.contains("(default, active)");
            let name = line.split_whitespace().next().unwrap_or("").to_owned();
            if active {
                current = Some(Zone { name, target: "default".into(), interfaces: vec![], sources: vec![], services: vec![], ports: vec![], rich: vec![] });
            }
            continue;
        }
        let Some(zone) = current.as_mut() else { continue };
        let trimmed = line.trim();
        if in_rich && trimmed.starts_with("rule ") {
            zone.rich.push(trimmed.to_owned());
            continue;
        }
        let Some((key, value)) = trimmed.split_once(':') else { continue };
        let words: Vec<String> = value.split_whitespace().map(str::to_owned).collect();
        in_rich = key == "rich rules";
        match key {
            "target" => zone.target = value.trim().to_owned(),
            "interfaces" => zone.interfaces = words,
            "sources" => zone.sources = words,
            "services" => zone.services = words,
            "ports" => zone.ports = words,
            _ => {}
        }
    }
    if let Some(zone) = current {
        zones.push(zone);
    }
    zones
}

fn parse_firewalld_services(text: &str) -> HashMap<String, Vec<(String, PortSet)>> {
    let mut out: HashMap<String, Vec<(String, PortSet)>> = HashMap::new();
    for line in text.lines() {
        let Some((path, rest)) = line.split_once(':') else { continue };
        let name = path.rsplit('/').next().unwrap_or("").trim_end_matches(".xml").to_owned();
        let attribute = |key: &str| rest.split(&format!("{key}=\"")).nth(1).and_then(|s| s.split('"').next()).map(str::to_owned);
        let (Some(protocol), Some(port)) = (attribute("protocol"), attribute("port")) else { continue };
        if let Some(set) = PortSet::parse(&port) {
            out.entry(name).or_default().push((protocol, set));
        }
    }
    out
}

fn rich_value(rule: &str, key: &str) -> Option<String> {
    rule.split(&format!("{key}=\"")).nth(1).and_then(|s| s.split('"').next()).map(str::to_owned)
}

fn firewalld_report(zones: &[Zone], services: &HashMap<String, Vec<(String, PortSet)>>, listeners: &[Listener]) -> (Vec<FirewallRule>, Vec<PortExposure>, Option<String>) {
    let mut rules = Vec::new();
    for zone in zones {
        let from = if zone.sources.is_empty() { "anywhere".to_owned() } else { zone.sources.join(", ") };
        let interface = zone.interfaces.join(", ");
        for service in &zone.services {
            let ports = services
                .get(service)
                .map(|list| {
                    list.iter()
                        .map(|(p, s)| format!("{}/{p}", s.0.iter().map(|(a, b)| if a == b { a.to_string() } else { format!("{a}-{b}") }).collect::<Vec<_>>().join(",")))
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            rules.push(FirewallRule {
                action: "allow".into(),
                protocol: "any".into(),
                ports: if ports.is_empty() { service.clone() } else { format!("{service} ({ports})") },
                from: from.clone(),
                interface: interface.clone(),
                ipv6: false,
                comment: format!("zone {}", zone.name),
            });
        }
        for port in &zone.ports {
            let (number, protocol) = port.split_once('/').unwrap_or((port, "any"));
            rules.push(FirewallRule {
                action: "allow".into(),
                protocol: protocol.into(),
                ports: number.into(),
                from: from.clone(),
                interface: interface.clone(),
                ipv6: false,
                comment: format!("zone {}", zone.name),
            });
        }
        for rich in &zone.rich {
            rules.push(FirewallRule {
                action: if rich.ends_with("accept") {
                    "allow"
                } else if rich.ends_with("reject") {
                    "reject"
                } else {
                    "deny"
                }
                .into(),
                protocol: rich_value(rich, "protocol").unwrap_or_else(|| "any".into()),
                ports: rich_value(rich, "port").or_else(|| rich_value(rich, "name")).unwrap_or_else(|| "any".into()),
                from: rich_value(rich, "address").unwrap_or_else(|| "anywhere".into()),
                interface: interface.clone(),
                ipv6: rich.contains("ipv6"),
                comment: format!("rich rule, zone {}", zone.name),
            });
        }
    }

    let allows = |zone: &Zone, protocol: &str, port: u16| -> bool {
        if zone.target.eq_ignore_ascii_case("ACCEPT") {
            return true;
        }
        let by_service = zone.services.iter().any(|s| services.get(s).is_some_and(|list| list.iter().any(|(p, set)| p == protocol && set.contains(port))));
        let by_port = zone.ports.iter().any(|spec| {
            let (number, proto) = spec.split_once('/').unwrap_or((spec, ""));
            proto == protocol && PortSet::parse(number).is_some_and(|set| set.contains(port))
        });
        by_service || by_port
    };

    let mut exposures = Vec::new();
    for listener in listeners {
        let mut open = false;
        let mut sources = Vec::new();
        for zone in zones {
            if allows(zone, &listener.protocol, listener.port) {
                if zone.sources.is_empty() {
                    open = true;
                } else {
                    sources.extend(zone.sources.iter().cloned());
                }
            }
            for rich in &zone.rich {
                if !rich.ends_with("accept") {
                    continue;
                }
                let port_match = rich_value(rich, "port").and_then(|p| PortSet::parse(&p)).is_some_and(|s| s.contains(listener.port))
                    && rich_value(rich, "protocol").is_none_or(|p| p == listener.protocol);
                let service_match = rich_value(rich, "name")
                    .is_some_and(|s| services.get(&s).is_some_and(|list| list.iter().any(|(p, set)| *p == listener.protocol && set.contains(listener.port))));
                if port_match || service_match {
                    match rich_value(rich, "address") {
                        Some(address) => sources.push(address),
                        None => open = true,
                    }
                }
            }
        }
        sources.dedup();
        exposures.push(PortExposure {
            protocol: listener.protocol.clone(),
            port: listener.port,
            program: listener.program.clone(),
            exposure: if open {
                Exposure::Open
            } else if !sources.is_empty() {
                Exposure::Restricted { sources }
            } else {
                Exposure::Blocked
            },
        });
    }
    let default = zones.iter().find(|z| !z.interfaces.is_empty()).map(|z| match z.target.to_uppercase().as_str() {
        "ACCEPT" => "allow".to_owned(),
        "DROP" => "deny".to_owned(),
        _ => "reject".to_owned(),
    });
    (rules, exposures, default)
}

// -------------------------------------------------------------- the report

fn exposures_with(listeners: &[Listener], decide: impl Fn(&str, u16) -> Exposure) -> Vec<PortExposure> {
    listeners.iter().map(|l| PortExposure { protocol: l.protocol.clone(), port: l.port, program: l.program.clone(), exposure: decide(&l.protocol, l.port) }).collect()
}

/// Builds the report from the firewall script's output and the public listeners.
pub fn analyse(output: &str, listeners: &[Listener], elevated: bool) -> FirewallReport {
    let data = blocks(output);
    let units: HashMap<&str, &str> = block(&data, "units").lines().filter_map(|l| l.split_once(' ')).map(|(name, state)| (name, state.trim())).collect();
    let installed: Vec<&str> = block(&data, "installed").lines().map(str::trim).collect();
    let is_installed = |tool: &str| installed.contains(&tool);
    let unit_active = |name: &str| units.get(name).is_some_and(|s| *s == "active");

    let mut report = FirewallReport {
        manager: "none".into(),
        active: Some(false),
        default_incoming: None,
        rules_known: false,
        rules: Vec::new(),
        ports: Vec::new(),
        detected: Vec::new(),
        docker_published: Vec::new(),
        notes: Vec::new(),
        needs_root: false,
    };

    // ---- what is there at all
    let ufw_text = block(&data, "ufw");
    let ufw_denied = denied(ufw_text);
    let ufw_enabled_conf = block(&data, "ufwconf").to_lowercase().contains("enabled=yes");
    let (ufw_active, ufw_default, ufw_rules) = parse_ufw(ufw_text, &parse_ufw_apps(block(&data, "ufwapps")));
    if is_installed("ufw") {
        let state = if ufw_active {
            "active"
        } else if ufw_text.to_lowercase().contains("status: inactive") {
            "inactive"
        } else if ufw_enabled_conf || unit_active("ufw") {
            "active"
        } else if ufw_denied {
            "unknown"
        } else {
            "inactive"
        };
        report.detected.push(DetectedFirewall { name: "ufw".into(), state: state.into() });
    }
    let fwd_state = block(&data, "fwdstate").trim().to_lowercase();
    let firewalld_running = fwd_state == "running" || unit_active("firewalld");
    if is_installed("firewall-cmd") {
        report.detected.push(DetectedFirewall { name: "firewalld".into(), state: if firewalld_running { "active" } else { "inactive" }.into() });
    }
    let nft_text = block(&data, "nft");
    let nft = parse_nft(nft_text);
    let iptables_text = block(&data, "iptables");
    let (ipt_chains, docker_ports) = parse_iptables(iptables_text);
    report.docker_published = docker_ports;
    report.docker_published.sort();
    report.docker_published.dedup();

    // ---- ufw
    let ufw_on = ufw_active || (!ufw_text.to_lowercase().contains("status: inactive") && (ufw_enabled_conf || unit_active("ufw")) && is_installed("ufw"));
    if ufw_on {
        report.manager = "ufw".into();
        report.active = Some(true);
        if ufw_active {
            report.rules_known = true;
            report.default_incoming = ufw_default.clone();
            report.rules = ufw_rules.iter().map(|r| r.shown.clone()).collect();
            report.ports = exposures_with(listeners, |p, n| ufw_exposure(&ufw_rules, ufw_default.as_deref(), p, n));
        } else {
            report.needs_root = !elevated;
            report.notes.push("ufw is switched on, but its rules can only be read with administrator rights.".into());
            report.ports = exposures_with(listeners, |_, _| Exposure::Unknown);
        }
        if !report.docker_published.is_empty() {
            report.notes.push(format!(
                "Docker publishes port{} {} directly through iptables. ufw rules do not apply to these ports.",
                if report.docker_published.len() == 1 { "" } else { "s" },
                report.docker_published.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
            ));
        }
        return finish(report);
    }

    // ---- firewalld
    if firewalld_running {
        report.manager = "firewalld".into();
        report.active = Some(true);
        let zones = parse_firewalld_zones(block(&data, "fwdzones"));
        if zones.is_empty() {
            report.needs_root = !elevated;
            report.notes.push("firewalld is running, but its zones could not be read. Administrator rights are probably needed.".into());
            report.ports = exposures_with(listeners, |_, _| Exposure::Unknown);
        } else {
            let services = parse_firewalld_services(block(&data, "fwdservices"));
            let (rules, ports, default) = firewalld_report(&zones, &services, listeners);
            report.rules_known = true;
            report.rules = rules;
            report.ports = ports;
            report.default_incoming = default;
        }
        return finish(report);
    }

    // ---- hand-written nftables
    if let Some((chains, base, only_compat)) = &nft {
        let has_rules = chains.values().any(|c| !c.rules.is_empty()) || base.iter().any(|b| chains.get(b).is_some_and(|c| c.policy == Some(Verdict::Drop)));
        if !base.is_empty() && has_rules && !(*only_compat && iptables_in_use(&ipt_chains)) {
            report.detected.push(DetectedFirewall { name: "nftables".into(), state: "active".into() });
            report.manager = "nftables".into();
            report.active = Some(true);
            report.rules_known = true;
            let any_drop = base.iter().any(|b| chains.get(b).is_some_and(|c| c.policy == Some(Verdict::Drop)));
            report.default_incoming = Some(if any_drop { "deny" } else { "allow" }.into());
            report.ports = exposures_with(listeners, |p, n| evaluate(chains, base, p, n));
            report.notes.push("Rules were evaluated from the nftables ruleset. Rate limits and connection-state rules are not taken into account.".into());
            return finish(report);
        }
    }

    // ---- hand-written iptables
    if iptables_in_use(&ipt_chains) {
        report.detected.push(DetectedFirewall { name: "iptables".into(), state: "active".into() });
        report.manager = "iptables".into();
        report.active = Some(true);
        report.rules_known = true;
        let policy_drop = ipt_chains.get("INPUT").is_some_and(|c| c.policy == Some(Verdict::Drop));
        report.default_incoming = Some(if policy_drop { "deny" } else { "allow" }.into());
        let base = vec!["INPUT".to_owned()];
        report.ports = exposures_with(listeners, |p, n| evaluate(&ipt_chains, &base, p, n));
        report.notes.push("Rules were evaluated from iptables (IPv4). Rate limits and connection-state rules are not taken into account.".into());
        return finish(report);
    }

    // ---- nothing found: is that real, or could we just not look?
    let could_not_read =
        (denied(nft_text) || nft_text.trim().is_empty() && is_installed("nft")) && (denied(iptables_text) || iptables_text.trim().is_empty() && is_installed("iptables"));
    if could_not_read && !elevated {
        report.manager = "unknown".into();
        report.active = None;
        report.needs_root = true;
        report.notes.push("No ufw or firewalld is active. Whether there are nftables or iptables rules can only be checked with administrator rights.".into());
        report.ports = exposures_with(listeners, |_, _| Exposure::Unknown);
        return finish(report);
    }
    if is_installed("ufw") && ufw_text.to_lowercase().contains("status: inactive") {
        report.notes.push("ufw is installed but switched off.".into());
    }
    report.default_incoming = Some("allow".into());
    report.ports = exposures_with(listeners, |_, _| Exposure::Open);
    finish(report)
}

fn finish(mut report: FirewallReport) -> FirewallReport {
    report.ports.sort_by(|a, b| a.port.cmp(&b.port).then(a.protocol.cmp(&b.protocol)));
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::MARKER;

    fn listeners(ports: &[(&str, u16)]) -> Vec<Listener> {
        ports.iter().map(|(p, n)| Listener { protocol: (*p).into(), address: "0.0.0.0".into(), port: *n, public: true, program: String::new() }).collect()
    }

    fn output(sections: &[(&str, &str)]) -> String {
        sections.iter().map(|(name, body)| format!("{MARKER}{name}\n{body}\n")).collect()
    }

    fn status(report: &FirewallReport, port: u16) -> &Exposure {
        &report.ports.iter().find(|p| p.port == port).unwrap().exposure
    }

    const UFW_ACTIVE: &str = "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\nNew profiles: skip\n\n\
To                         Action      From\n--                         ------      ----\n\
22/tcp                     LIMIT IN    Anywhere\n\
OpenSSH                    ALLOW IN    Anywhere\n\
80,443/tcp                 ALLOW IN    Anywhere                   # web\n\
5432/tcp                   ALLOW IN    10.0.0.0/8\n\
6000:6007/tcp              ALLOW IN    Anywhere\n\
3306                       DENY IN     Anywhere\n\
8080/tcp on eth1           ALLOW IN    Anywhere\n\
9000/tcp                   ALLOW OUT   Anywhere\n\
22/tcp (v6)                LIMIT IN    Anywhere (v6)\n\
224.0.0.251 5353/udp       ALLOW IN    Anywhere\n\
ff02::fb 5353/udp          ALLOW IN    Anywhere (v6)\n";

    #[test]
    fn ufw_active_is_understood() {
        let out = output(&[("ufw", UFW_ACTIVE), ("ufwapps", "[OpenSSH]\ntitle=Secure shell\nports=22/tcp\n"), ("installed", "ufw\niptables\nnft"), ("units", "ufw active")]);
        let report =
            analyse(&out, &listeners(&[("tcp", 22), ("tcp", 443), ("tcp", 5432), ("tcp", 6005), ("tcp", 3306), ("tcp", 8080), ("tcp", 9000), ("udp", 53), ("udp", 5353)]), true);
        assert_eq!(report.manager, "ufw");
        assert_eq!(report.active, Some(true));
        assert_eq!(report.default_incoming.as_deref(), Some("deny"));
        assert!(report.rules_known);
        assert_eq!(status(&report, 22), &Exposure::Open, "LIMIT still lets connections in");
        assert_eq!(status(&report, 443), &Exposure::Open);
        assert_eq!(status(&report, 5432), &Exposure::Restricted { sources: vec!["10.0.0.0/8".into()] });
        assert_eq!(status(&report, 5353), &Exposure::Restricted { sources: vec!["the local network (multicast)".into()] }, "mDNS rule only admits multicast");
        assert_eq!(status(&report, 6005), &Exposure::Open, "port ranges");
        assert_eq!(status(&report, 3306), &Exposure::Blocked);
        assert_eq!(status(&report, 8080), &Exposure::Restricted { sources: vec!["via eth1".into()] });
        assert_eq!(status(&report, 9000), &Exposure::Blocked, "outgoing rules do not open a port");
        assert_eq!(status(&report, 53), &Exposure::Blocked);
        let web = report.rules.iter().find(|r| r.comment == "web").unwrap();
        assert_eq!((web.ports.as_str(), web.protocol.as_str()), ("80,443", "tcp"));
        assert!(report.rules.iter().any(|r| r.ports.starts_with("OpenSSH (22/tcp)")));
    }

    #[test]
    fn ufw_with_default_allow_leaves_everything_open() {
        let text = "Status: active\nDefault: allow (incoming), allow (outgoing)\n\nTo  Action  From\n--  ------  ----\n3306   DENY IN   Anywhere\n";
        let report = analyse(&output(&[("ufw", text), ("installed", "ufw")]), &listeners(&[("tcp", 3306), ("tcp", 6379)]), true);
        assert_eq!(status(&report, 3306), &Exposure::Blocked);
        assert_eq!(status(&report, 6379), &Exposure::Open);
    }

    #[test]
    fn ufw_enabled_but_not_readable_without_root() {
        // The case that confused the old app: a normal user after `sudo ufw enable`.
        let out = output(&[
            ("ufw", "ERROR: You need to be root to run this script"),
            ("ufwconf", "ENABLED=yes"),
            ("installed", "ufw\nnft\niptables"),
            ("nft", "Operation not permitted"),
            ("iptables", "iptables-save v1.8.10 (nf_tables): Could not fetch rule set generation id: Permission denied (you must be root)"),
            ("units", "ufw active"),
        ]);
        let report = analyse(&out, &listeners(&[("tcp", 22)]), false);
        assert_eq!(report.manager, "ufw");
        assert_eq!(report.active, Some(true), "enabled is enabled, even if the rules cannot be read");
        assert!(!report.rules_known);
        assert!(report.needs_root);
        assert_eq!(status(&report, 22), &Exposure::Unknown);
        assert_eq!(report.detected[0], DetectedFirewall { name: "ufw".into(), state: "active".into() });
    }

    #[test]
    fn ufw_inactive_and_nothing_else_means_open() {
        let out = output(&[
            ("ufw", "Status: inactive"),
            ("installed", "ufw\niptables"),
            ("iptables", "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n"),
            ("units", "ufw inactive"),
        ]);
        let report = analyse(&out, &listeners(&[("tcp", 22)]), true);
        assert_eq!(report.manager, "none");
        assert_eq!(report.active, Some(false));
        assert_eq!(status(&report, 22), &Exposure::Open);
        assert!(report.notes.iter().any(|n| n.contains("switched off")));
    }

    #[test]
    fn docker_bypassing_ufw_is_reported() {
        let ipt = "*nat\n:DOCKER - [0:0]\n-A DOCKER ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 172.17.0.2:80\nCOMMIT\n*filter\n:INPUT DROP [0:0]\nCOMMIT\n";
        let out = output(&[("ufw", UFW_ACTIVE), ("installed", "ufw\niptables\ndocker"), ("iptables", ipt)]);
        let report = analyse(&out, &listeners(&[]), true);
        assert_eq!(report.docker_published, vec![8080]);
        assert!(report.notes.iter().any(|n| n.contains("Docker publishes port 8080")));
    }

    #[test]
    fn firewalld_zones_services_and_rich_rules() {
        let zones = "public (active)\n  target: default\n  interfaces: eth0\n  sources: \n  services: dhcpv6-client ssh\n  ports: 8080/tcp 60000-61000/udp\n  rich rules: \n\trule family=\"ipv4\" source address=\"10.0.0.0/8\" port port=\"5432\" protocol=\"tcp\" accept\n\
internal (active)\n  target: default\n  sources: 192.168.1.0/24\n  services: mysql\n\
trusted\n  target: ACCEPT\n";
        let services = "/usr/lib/firewalld/services/ssh.xml:  <port protocol=\"tcp\" port=\"22\"/>\n/usr/lib/firewalld/services/mysql.xml:  <port protocol=\"tcp\" port=\"3306\"/>\n/usr/lib/firewalld/services/dhcpv6-client.xml:  <port protocol=\"udp\" port=\"546\"/>\n";
        let out = output(&[("fwdstate", "running"), ("fwdzones", zones), ("fwdservices", services), ("installed", "firewall-cmd\nnft")]);
        let report = analyse(&out, &listeners(&[("tcp", 22), ("tcp", 8080), ("udp", 60500), ("tcp", 5432), ("tcp", 3306), ("tcp", 9999)]), false);
        assert_eq!(report.manager, "firewalld");
        assert_eq!(report.default_incoming.as_deref(), Some("reject"));
        assert_eq!(status(&report, 22), &Exposure::Open);
        assert_eq!(status(&report, 8080), &Exposure::Open);
        assert_eq!(status(&report, 60500), &Exposure::Open);
        assert_eq!(status(&report, 5432), &Exposure::Restricted { sources: vec!["10.0.0.0/8".into()] });
        assert_eq!(status(&report, 3306), &Exposure::Restricted { sources: vec!["192.168.1.0/24".into()] });
        assert_eq!(status(&report, 9999), &Exposure::Blocked);
        assert!(report.rules.iter().any(|r| r.ports == "ssh (22/tcp)"));
    }

    #[test]
    fn handwritten_iptables_with_jumps_and_state() {
        let ipt = "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n:services - [0:0]\n\
-A INPUT -i lo -j ACCEPT\n\
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n\
-A INPUT -p tcp -m tcp --dport 3306 -s 10.0.0.5/32 -j ACCEPT\n\
-A INPUT -j services\n\
-A services -p tcp -m multiport --dports 80,443 -j ACCEPT\n\
-A services -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -j ACCEPT\n\
-A services -p tcp -m tcp --dport 2222 -m recent --update --seconds 60 -j DROP\n\
-A services -p tcp -m tcp --dport 2222 -j ACCEPT\n\
-A services -j RETURN\n\
COMMIT\n";
        let out = output(&[("ufw", ""), ("installed", "iptables"), ("iptables", ipt), ("nft", "")]);
        let report = analyse(&out, &listeners(&[("tcp", 22), ("tcp", 80), ("tcp", 3306), ("tcp", 2222), ("tcp", 25), ("udp", 53)]), true);
        assert_eq!(report.manager, "iptables");
        assert_eq!(report.default_incoming.as_deref(), Some("deny"));
        assert_eq!(status(&report, 22), &Exposure::Open);
        assert_eq!(status(&report, 80), &Exposure::Open);
        assert_eq!(status(&report, 2222), &Exposure::Open, "a rate limit does not stop the first connection");
        assert_eq!(status(&report, 3306), &Exposure::Restricted { sources: vec!["10.0.0.5/32".into()] });
        assert_eq!(status(&report, 25), &Exposure::Blocked);
        assert_eq!(status(&report, 53), &Exposure::Blocked);
    }

    #[test]
    fn handwritten_nftables() {
        let nft = r#"{"nftables":[{"metainfo":{"version":"1.0.9"}},
{"table":{"family":"inet","name":"filter","handle":1}},
{"set":{"family":"inet","name":"web","table":"filter","type":"inet_service","elem":[80,443]}},
{"chain":{"family":"inet","table":"filter","name":"input","handle":1,"type":"filter","hook":"input","prio":0,"policy":"drop"}},
{"chain":{"family":"inet","table":"filter","name":"admin","handle":2}},
{"rule":{"family":"inet","table":"filter","chain":"input","expr":[{"match":{"op":"==","left":{"ct":{"key":"state"}},"right":{"set":["established","related"]}}},{"accept":null}]}},
{"rule":{"family":"inet","table":"filter","chain":"input","expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lo"}},{"accept":null}]}},
{"rule":{"family":"inet","table":"filter","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":"@web"}},{"counter":{"packets":0,"bytes":0}},{"accept":null}]}},
{"rule":{"family":"inet","table":"filter","chain":"input","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":{"set":[22,{"range":[8000,8100]}]}}},{"accept":null}]}},
{"rule":{"family":"inet","table":"filter","chain":"input","expr":[{"jump":{"target":"admin"}}]}},
{"rule":{"family":"inet","table":"filter","chain":"admin","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":{"prefix":{"addr":"192.168.0.0","len":16}}}},{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":9090}},{"accept":null}]}}
]}"#;
        let out = output(&[("nft", nft), ("installed", "nft"), ("iptables", "")]);
        let report = analyse(&out, &listeners(&[("tcp", 22), ("tcp", 443), ("tcp", 8050), ("tcp", 9090), ("tcp", 5432)]), true);
        assert_eq!(report.manager, "nftables");
        assert_eq!(report.default_incoming.as_deref(), Some("deny"));
        assert_eq!(status(&report, 22), &Exposure::Open);
        assert_eq!(status(&report, 443), &Exposure::Open, "named sets are resolved");
        assert_eq!(status(&report, 8050), &Exposure::Open, "ranges inside sets");
        assert_eq!(status(&report, 9090), &Exposure::Restricted { sources: vec!["192.168.0.0/16".into()] });
        assert_eq!(status(&report, 5432), &Exposure::Blocked);
    }

    #[test]
    fn no_permission_for_anything_is_unknown_not_risky() {
        let out = output(&[("installed", "nft\niptables"), ("nft", "Error: Operation not permitted"), ("iptables", "Permission denied (you must be root)")]);
        let report = analyse(&out, &listeners(&[("tcp", 22)]), false);
        assert_eq!(report.manager, "unknown");
        assert_eq!(report.active, None);
        assert!(report.needs_root);
        assert_eq!(status(&report, 22), &Exposure::Unknown);
    }

    #[test]
    fn port_set_parsing() {
        let set = PortSet::parse("22,80:90,60000-61000").unwrap();
        assert!(set.contains(22) && set.contains(85) && set.contains(60500));
        assert!(!set.contains(91));
        assert!(PortSet::parse("http").is_none());
    }
}
