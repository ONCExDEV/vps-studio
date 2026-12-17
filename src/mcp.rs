//! A Model Context Protocol server, so AI assistants can look at connected
//! servers: metrics, alerts, anomalies, processes, services, logs and files.
//!
//! Transport: Streamable HTTP (JSON responses) on 127.0.0.1 only, every
//! request needs the bearer token from Settings. `vps-studio --mcp` is a
//! stdio bridge for clients that start a command (Claude Desktop).
//! Running commands and writing files are separate opt-ins, off by default.
//! Every tool call is shown in the app and written to the activity log.

use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::backend::{Backend, Live};
use crate::monitor::{Level, Metric};
use crate::system;

const PROTOCOLS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_BODY: usize = 4 * 1024 * 1024;

static SERVER: Mutex<Option<tokio::task::JoinHandle<()>>> = Mutex::new(None);

pub fn start(backend: Arc<Backend>) {
    stop(&backend);
    let port = backend.settings.read().mcp_port;
    let b = backend.clone();
    let handle = crate::rt::rt().spawn(async move {
        let listener = match TcpListener::bind(("127.0.0.1", port)).await {
            Ok(l) => l,
            Err(e) => {
                *b.mcp_status.lock() = format!("Could not listen on port {port}: {e}");
                b.ctx.request_repaint();
                return;
            }
        };
        *b.mcp_status.lock() = format!("Listening on http://127.0.0.1:{port}/mcp");
        b.ctx.request_repaint();
        loop {
            let Ok((stream, peer)) = listener.accept().await else { continue };
            if !peer.ip().is_loopback() {
                continue;
            }
            let b = b.clone();
            tokio::spawn(async move {
                let _ = serve(stream, b).await;
            });
        }
    });
    *SERVER.lock() = Some(handle);
}

pub fn stop(backend: &Backend) {
    if let Some(h) = SERVER.lock().take() {
        h.abort();
    }
    *backend.mcp_status.lock() = String::new();
}

struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

async fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        let n = tokio::time::timeout(Duration::from_secs(30), stream.read(&mut chunk)).await.ok()?.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split_whitespace();
    let method = first.next()?.to_owned();
    let path = first.next()?.to_owned();
    let headers: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned())).collect();
    let length: usize = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.parse().ok()).unwrap_or(0);
    if length > MAX_BODY {
        return None;
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < length {
        let n = tokio::time::timeout(Duration::from_secs(30), stream.read(&mut chunk)).await.ok()?.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(length);
    Some(Request { method, path, headers, body })
}

async fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8], extra: &str) -> std::io::Result<()> {
    let head = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n{extra}\r\n", body.len());
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn local_name(value: &str) -> bool {
    let host = value.trim_start_matches("http://").trim_start_matches("https://");
    let host = host.split('/').next().unwrap_or("");
    let host = if host.starts_with('[') { host.split(']').next().map(|h| h.trim_start_matches('[')).unwrap_or("") } else { host.split(':').next().unwrap_or("") };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

async fn serve(mut stream: TcpStream, backend: Arc<Backend>) -> std::io::Result<()> {
    let Some(req) = read_request(&mut stream).await else { return Ok(()) };
    // Browsers must not be able to reach this (DNS rebinding, CSRF).
    if !req.header("host").map(local_name).unwrap_or(false) || req.header("origin").map(|o| !local_name(o)).unwrap_or(false) {
        return respond(&mut stream, "403 Forbidden", "text/plain", b"Forbidden", "").await;
    }
    if req.path.split('?').next() != Some("/mcp") {
        return respond(&mut stream, "404 Not Found", "text/plain", b"Not found", "").await;
    }
    let token = backend.settings.read().mcp_token.clone();
    let given = req.header("authorization").and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer "))).unwrap_or("");
    if token.is_empty() || !constant_eq(given.trim().as_bytes(), token.as_bytes()) {
        return respond(&mut stream, "401 Unauthorized", "application/json", br#"{"error":"A valid bearer token is required"}"#, "WWW-Authenticate: Bearer\r\n").await;
    }
    match req.method.as_str() {
        "POST" => {}
        "DELETE" => return respond(&mut stream, "200 OK", "text/plain", b"", "").await,
        _ => return respond(&mut stream, "405 Method Not Allowed", "text/plain", b"", "Allow: POST\r\n").await,
    }
    let message: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(e) => {
            let err = json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": format!("Parse error: {e}")}});
            return respond(&mut stream, "400 Bad Request", "application/json", err.to_string().as_bytes(), "").await;
        }
    };
    let reply = if let Value::Array(batch) = message {
        let mut out = Vec::new();
        for m in batch {
            if let Some(r) = handle(&backend, m).await {
                out.push(r);
            }
        }
        if out.is_empty() {
            None
        } else {
            Some(Value::Array(out))
        }
    } else {
        handle(&backend, message).await
    };
    match reply {
        Some(r) => respond(&mut stream, "200 OK", "application/json", r.to_string().as_bytes(), "").await,
        None => respond(&mut stream, "202 Accepted", "application/json", b"", "").await,
    }
}

/// Handles one JSON-RPC message; None for notifications.
pub async fn handle(backend: &Arc<Backend>, message: Value) -> Option<Value> {
    let id = message.get("id").cloned();
    let method = message.get("method").and_then(Value::as_str).unwrap_or("").to_owned();
    let params = message.get("params").cloned().unwrap_or(Value::Null);
    let id = id?; // notifications get no answer
    let result: Result<Value, (i64, String)> = match method.as_str() {
        "initialize" => {
            let asked = params.get("protocolVersion").and_then(Value::as_str).unwrap_or("");
            let version = if PROTOCOLS.contains(&asked) { asked } else { PROTOCOLS[0] };
            Ok(json!({
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": "vps-studio", "title": "VPS Studio", "version": crate::brand::VERSION},
                "instructions": "Tools to inspect Linux servers that are connected in VPS Studio. Start with list_servers. Metrics are sampled every second and kept for an hour; alerts have warning and critical levels. Pass `server` as the name, host or id from list_servers (it can be left out when only one server is connected)."
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": tool_list(backend)})),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("").to_owned();
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            let outcome = call(backend, &name, &args).await;
            let server = args.get("server").and_then(Value::as_str).unwrap_or("").to_owned();
            let detail = summarize(&args);
            backend.log_ai(&name, &server, &detail, outcome.is_ok());
            Ok(match outcome {
                Ok(v) => {
                    let text = if let Value::String(s) = &v { s.clone() } else { serde_json::to_string_pretty(&v).unwrap_or_default() };
                    json!({"content": [{"type": "text", "text": text}], "isError": false})
                }
                Err(e) => json!({"content": [{"type": "text", "text": e}], "isError": true}),
            })
        }
        "resources/list" => Ok(json!({"resources": []})),
        "prompts/list" => Ok(json!({"prompts": []})),
        _ => Err((-32601, format!("Unknown method {method}"))),
    };
    Some(match result {
        Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
        Err((code, msg)) => json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": msg}}),
    })
}

fn summarize(args: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(o) = args.as_object() {
        for (k, v) in o {
            if k == "server" || k == "content" {
                continue;
            }
            let v = match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            parts.push(format!("{k}={}", v.chars().take(80).collect::<String>()));
        }
    }
    parts.join(" ")
}

fn tool(name: &str, title: &str, description: &str, properties: Value, required: &[&str], read_only: bool) -> Value {
    json!({
        "name": name,
        "title": title,
        "description": description,
        "inputSchema": {"type": "object", "properties": properties, "required": required},
        "annotations": {"readOnlyHint": read_only, "openWorldHint": false}
    })
}

fn tool_list(backend: &Arc<Backend>) -> Vec<Value> {
    let server = json!({"type": "string", "description": "Server name, host or id from list_servers. Optional when one server is connected."});
    let settings = backend.settings.read().clone();
    let metric_keys: Vec<&str> = Metric::ALL.iter().map(|m| m.key()).collect();
    let mut tools = vec![
        tool("list_servers", "List servers", "Connected servers with their health, plus saved servers that are not connected.", json!({}), &[], true),
        tool("get_server_overview", "Server overview", "Current CPU, memory, swap, load, disks, network, temperatures, uptime and raised alerts of a server.", json!({"server": server}), &[], true),
        tool(
            "query_metrics",
            "Query metrics",
            "Per-second history of one metric (up to the last hour), downsampled to at most `points` values. Returns min, max, average and the series.",
            json!({"server": server, "metric": {"type": "string", "enum": metric_keys}, "seconds": {"type": "integer", "minimum": 10, "maximum": 3600, "default": 300}, "points": {"type": "integer", "minimum": 5, "maximum": 300, "default": 60}}),
            &["metric"],
            true,
        ),
        tool("list_alerts", "Raised alerts", "Alerts at warning or critical level, for one server or all.", json!({"server": server}), &[], true),
        tool("list_alert_transitions", "Alert history", "Recent alert level changes (raised, escalated, cleared).", json!({"server": server, "limit": {"type": "integer", "default": 50, "maximum": 500}}), &[], true),
        tool("find_anomalous_metrics", "Anomalies", "Metrics whose last 10 seconds differ strongly from the previous five minutes.", json!({"server": server}), &[], true),
        tool("list_processes", "Processes", "Top processes by CPU or memory.", json!({"server": server, "sort": {"type": "string", "enum": ["cpu", "memory"], "default": "cpu"}, "limit": {"type": "integer", "default": 25, "maximum": 200}, "filter": {"type": "string"}}), &[], true),
        tool("list_services", "Services", "System services and their state (systemd, OpenRC, SysV or runit).", json!({"server": server, "state": {"type": "string", "enum": ["all", "running", "failed", "stopped"], "default": "all"}, "filter": {"type": "string"}}), &[], true),
        tool(
            "read_logs",
            "Read logs",
            "Recent log lines from the systemd journal (optionally one service) or a file under /var/log.",
            json!({"server": server, "unit": {"type": "string", "description": "Service name, e.g. nginx"}, "file": {"type": "string", "description": "A path under /var/log"}, "lines": {"type": "integer", "default": 200, "maximum": 2000}, "max_priority": {"type": "integer", "description": "0 emerg … 3 err, 4 warning, 6 info", "maximum": 7}, "grep": {"type": "string"}}),
            &[],
            true,
        ),
        tool("list_directory", "List directory", "Files and folders at a path, with size, owner and permissions.", json!({"server": server, "path": {"type": "string", "default": "~"}}), &[], true),
        tool("read_file", "Read file", "The text of a file (up to max_bytes). Files that usually hold secrets (.env, keys) are refused.", json!({"server": server, "path": {"type": "string"}, "max_bytes": {"type": "integer", "default": 262144, "maximum": 4194304}}), &["path"], true),
        tool("security_scan", "Security check", "Read-only security audit: SSH settings, firewall, exposed ports, updates, brute-force protection. Returns a score and findings with suggested fixes.", json!({"server": server}), &[], true),
    ];
    if settings.mcp_allow_commands {
        tools.push(tool("run_command", "Run command", "Runs a shell command as the logged-in user and returns its output. Enabled by the user in VPS Studio settings.", json!({"server": server, "command": {"type": "string"}, "timeout_seconds": {"type": "integer", "default": 30, "maximum": 600}}), &["command"], false));
    }
    if settings.mcp_allow_file_writes {
        tools.push(tool("write_file", "Write file", "Replaces the content of a text file (atomically). Enabled by the user in VPS Studio settings.", json!({"server": server, "path": {"type": "string"}, "content": {"type": "string"}}), &["path", "content"], false));
    }
    tools
}

fn arg_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}

fn arg_u64(args: &Value, key: &str, default: u64, max: u64) -> u64 {
    args.get(key).and_then(Value::as_u64).unwrap_or(default).min(max)
}

fn target(backend: &Arc<Backend>, args: &Value) -> Result<Arc<Live>, String> {
    let needle = arg_str(args, "server").unwrap_or("");
    backend.find(needle).ok_or_else(|| {
        let count = backend.sessions.read().len();
        if count == 0 {
            "No server is connected in VPS Studio. Ask the user to connect one first.".to_owned()
        } else if needle.is_empty() {
            "Several servers are connected; pass `server` (see list_servers).".to_owned()
        } else {
            format!("No connected server matches '{needle}'. See list_servers.")
        }
    })
}

fn level(l: Level) -> &'static str {
    crate::backend::level_word(l)
}

async fn call(backend: &Arc<Backend>, name: &str, args: &Value) -> Result<Value, String> {
    let e = |e: crate::error::AppError| e.to_string();
    match name {
        "list_servers" => {
            let live: Vec<Arc<Live>> = backend.sessions.read().clone();
            let mut connected = Vec::new();
            for l in &live {
                let profile = l.session.profile.read().await.clone();
                let state = l.monitor.state.read();
                connected.push(json!({
                    "id": l.id(),
                    "name": l.name(),
                    "target": l.session.target,
                    "os": profile.pretty_name,
                    "health": level(state.worst()),
                    "raised_alerts": state.raised().count(),
                    "cpu_percent": state.latest.as_ref().map(|o| (o.cpu_percent * 10.0).round() / 10.0),
                    "memory_percent": state.latest.as_ref().map(|o| (o.memory.percent * 10.0).round() / 10.0),
                    "connected_since_ms": l.session.connected_at,
                }));
            }
            let open: Vec<Option<String>> = live.iter().map(|l| l.session.connection_id.clone()).collect();
            let saved: Vec<Value> = crate::store::list_connections()
                .unwrap_or_default()
                .into_iter()
                .filter(|c| !open.contains(&Some(c.id.clone())))
                .map(|c| json!({"name": c.name, "host": c.host, "group": c.group}))
                .collect();
            Ok(json!({"connected": connected, "saved_not_connected": saved}))
        }
        "get_server_overview" => {
            let l = target(backend, args)?;
            let profile = l.session.profile.read().await.clone();
            let state = l.monitor.state.read();
            let Some(o) = &state.latest else { return Err("No metrics yet; the first sample is still being collected.".into()) };
            Ok(json!({
                "server": l.name(),
                "os": profile.pretty_name,
                "overview": o,
                "health": level(state.worst()),
                "raised_alerts": state.raised().cloned().collect::<Vec<_>>(),
                "anomalies": state.anomalies.iter().map(|m| m.key()).collect::<Vec<_>>(),
            }))
        }
        "query_metrics" => {
            let l = target(backend, args)?;
            let key = arg_str(args, "metric").ok_or("metric is required")?;
            let metric = Metric::from_key(key).ok_or_else(|| format!("Unknown metric '{key}'. Use one of: {}", Metric::ALL.iter().map(|m| m.key()).collect::<Vec<_>>().join(", ")))?;
            let seconds = arg_u64(args, "seconds", 300, 3600).max(10) as usize;
            let points = arg_u64(args, "points", 60, 300).max(5) as usize;
            let state = l.monitor.state.read();
            let Some(series) = state.series(metric) else { return Err("No data for that metric on this server.".into()) };
            let values: Vec<f32> = series.tail(seconds).collect();
            let times: Vec<u64> = state.times.iter().skip(state.times.len().saturating_sub(values.len())).copied().collect();
            if values.is_empty() {
                return Err("No samples yet.".into());
            }
            let bucket = values.len().div_ceil(points).max(1);
            let mut out = Vec::new();
            for (i, chunk) in values.chunks(bucket).enumerate() {
                let avg = chunk.iter().sum::<f32>() / chunk.len() as f32;
                let t = times.get(i * bucket).copied().unwrap_or(0);
                out.push(json!([t, (avg * 100.0).round() / 100.0]));
            }
            let min = values.iter().copied().fold(f32::MAX, f32::min);
            let max = values.iter().copied().fold(f32::MIN, f32::max);
            let avg = values.iter().sum::<f32>() / values.len() as f32;
            Ok(json!({
                "server": l.name(), "metric": metric.key(), "label": metric.label(), "unit": metric.unit(),
                "seconds_covered": values.len(), "min": min, "max": max, "average": avg, "latest": values.last(),
                "points": out, "point_format": "[unix_ms, value]"
            }))
        }
        "list_alerts" | "list_alert_transitions" | "find_anomalous_metrics" => {
            let lives: Vec<Arc<Live>> = if arg_str(args, "server").is_some() { vec![target(backend, args)?] } else { backend.sessions.read().clone() };
            let limit = arg_u64(args, "limit", 50, 500) as usize;
            let mut out = Vec::new();
            for l in lives {
                let state = l.monitor.state.read();
                let v = match name {
                    "list_alerts" => json!(state.raised().cloned().collect::<Vec<_>>()),
                    "list_alert_transitions" => json!(state.transitions.iter().rev().take(limit).cloned().collect::<Vec<_>>()),
                    _ => json!(state
                        .anomalies
                        .iter()
                        .map(|m| json!({"metric": m.key(), "label": m.label(), "latest": state.series(*m).map(|s| s.last()), "five_minute_average": state.series(*m).map(|s| s.mean(300))}))
                        .collect::<Vec<_>>()),
                };
                out.push(json!({"server": l.name(), "items": v}));
            }
            Ok(json!(out))
        }
        "list_processes" => {
            let l = target(backend, args)?;
            let session = &l.session;
            let mut previous = session.process_sample.lock().await.clone();
            if previous.is_none() {
                let (_, s) = system::processes::read(session.ssh.as_ref(), None).await.map_err(e)?;
                previous = Some(s);
                tokio::time::sleep(Duration::from_millis(1000)).await;
            }
            let (mut list, sample) = system::processes::read(session.ssh.as_ref(), previous.as_ref()).await.map_err(e)?;
            *session.process_sample.lock().await = Some(sample);
            if let Some(f) = arg_str(args, "filter") {
                let f = f.to_lowercase();
                list.retain(|p| p.name.to_lowercase().contains(&f) || p.command.to_lowercase().contains(&f));
            }
            if arg_str(args, "sort") == Some("memory") {
                list.sort_by(|a, b| b.memory.cmp(&a.memory));
            } else {
                list.sort_by(|a, b| b.cpu.total_cmp(&a.cpu));
            }
            let total = list.len();
            list.truncate(arg_u64(args, "limit", 25, 200) as usize);
            Ok(json!({"server": l.name(), "total": total, "processes": list}))
        }
        "list_services" => {
            let l = target(backend, args)?;
            let privilege = l.session.privilege.lock().await;
            let profile = l.session.profile.read().await.clone();
            let mut list = system::services::list(l.session.ssh.as_ref(), &privilege, &profile).await.map_err(e)?;
            let state = arg_str(args, "state").unwrap_or("all");
            if state != "all" {
                list.services.retain(|s| s.state == state);
            }
            if let Some(f) = arg_str(args, "filter") {
                let f = f.to_lowercase();
                list.services.retain(|s| s.name.to_lowercase().contains(&f) || s.description.to_lowercase().contains(&f));
            }
            Ok(json!({"server": l.name(), "count": list.services.len(), "services": list.services}))
        }
        "read_logs" => {
            let l = target(backend, args)?;
            let (kind, id) = if let Some(file) = arg_str(args, "file") {
                ("file", file.to_owned())
            } else {
                let profile = l.session.profile.read().await.clone();
                if profile.has_journal {
                    ("journal", arg_str(args, "unit").unwrap_or("").trim_end_matches(".service").to_owned())
                } else if profile.has("logread") {
                    ("logread", String::new())
                } else {
                    ("file", "/var/log/syslog".to_owned())
                }
            };
            let query = system::logs::LogQuery { kind: kind.into(), id, lines: arg_u64(args, "lines", 200, 2000) as u32, max_priority: args.get("max_priority").and_then(Value::as_u64).map(|p| p.min(7) as u8), since: String::new(), boot: false };
            let privilege = l.session.privilege.lock().await;
            let mut result = system::logs::read(l.session.ssh.as_ref(), &privilege, &query).await.map_err(e)?;
            if let Some(g) = arg_str(args, "grep") {
                let g = g.to_lowercase();
                result.entries.retain(|x| x.message.to_lowercase().contains(&g));
            }
            if let Some(p) = query.max_priority {
                result.entries.retain(|x| x.priority <= p);
            }
            let lines: Vec<String> = result.entries.iter().map(|x| format!("{} {}[{}] p{}: {}", x.time_text, x.source, x.pid.map(|p| p.to_string()).unwrap_or_default(), x.priority, x.message)).collect();
            Ok(json!({"server": l.name(), "notice": result.notice, "count": lines.len(), "lines": lines}))
        }
        "list_directory" => {
            let l = target(backend, args)?;
            let path = arg_str(args, "path").unwrap_or("~").to_owned();
            let sftp = l.session.sftp().await.map_err(e)?;
            let listing = crate::files::list(&sftp, &path, &l.session.home().await, &l.session.names().await).await.map_err(e)?;
            let entries: Vec<Value> = listing.entries.iter().map(|x| json!({"name": x.name, "kind": x.kind, "size": x.size, "modified": x.modified, "permissions": x.permissions, "owner": x.owner})).collect();
            Ok(json!({"server": l.name(), "path": listing.path, "entries": entries}))
        }
        "read_file" => {
            let l = target(backend, args)?;
            let path = arg_str(args, "path").ok_or("path is required")?.to_owned();
            if crate::ui::editor::is_sensitive(&path) {
                return Err("This file usually holds secrets, so it is not shared with assistants. The user can open it in VPS Studio.".into());
            }
            let max = arg_u64(args, "max_bytes", 256 * 1024, 4 * 1024 * 1024);
            let sftp = l.session.sftp().await.map_err(e)?;
            let file = crate::files::read_text(&sftp, &path, max).await.map_err(e)?;
            if file.binary {
                return Err(format!("{} is a binary file ({} bytes).", file.path, file.size));
            }
            let truncated = file.size > file.content.len() as u64;
            Ok(json!({"server": l.name(), "path": file.path, "size": file.size, "truncated": truncated, "content": file.content}))
        }
        "security_scan" => {
            let l = target(backend, args)?;
            let privilege = l.session.privilege.lock().await;
            let profile = l.session.profile.read().await.clone();
            let report = system::security::scan(l.session.ssh.as_ref(), &privilege, &profile).await.map_err(e)?;
            Ok(json!(report))
        }
        "run_command" => {
            if !backend.settings.read().mcp_allow_commands {
                return Err("Running commands is turned off in VPS Studio settings.".into());
            }
            let l = target(backend, args)?;
            let command = arg_str(args, "command").ok_or("command is required")?;
            let timeout = arg_u64(args, "timeout_seconds", 30, 600).max(1);
            let out = l.session.ssh.exec(command, None, Duration::from_secs(timeout)).await.map_err(e)?;
            let cut = |s: &str| -> String { s.chars().take(200_000).collect() };
            Ok(json!({"server": l.name(), "exit_code": out.code, "stdout": cut(&out.stdout), "stderr": cut(&out.stderr)}))
        }
        "write_file" => {
            if !backend.settings.read().mcp_allow_file_writes {
                return Err("Writing files is turned off in VPS Studio settings.".into());
            }
            let l = target(backend, args)?;
            let path = arg_str(args, "path").ok_or("path is required")?.to_owned();
            let content = args.get("content").and_then(Value::as_str).ok_or("content is required")?;
            let sftp = l.session.sftp().await.map_err(e)?;
            crate::files::write_text(&l.session.ssh, &sftp, &path, content, None, true).await.map_err(e)?;
            Ok(json!({"server": l.name(), "path": path, "bytes": content.len()}))
        }
        other => Err(format!("Unknown tool '{other}'")),
    }
}

/// `vps-studio --mcp`: relays JSON-RPC lines between stdin/stdout and the
/// running app's HTTP endpoint.
pub fn stdio_bridge() {
    use std::io::{BufRead, Read, Write};
    let settings = crate::settings::Settings::load();
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let id = serde_json::from_str::<Value>(&line).ok().and_then(|v| v.get("id").cloned());
        let result = (|| -> std::io::Result<(u16, String)> {
            let mut s = std::net::TcpStream::connect(("127.0.0.1", settings.mcp_port))?;
            s.set_read_timeout(Some(Duration::from_secs(900)))?;
            let req = format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                settings.mcp_port,
                settings.mcp_token,
                line.len()
            );
            s.write_all(req.as_bytes())?;
            s.write_all(line.as_bytes())?;
            let mut resp = Vec::new();
            s.read_to_end(&mut resp)?;
            let text = String::from_utf8_lossy(&resp).into_owned();
            let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
            let status = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
            Ok((status, body.to_owned()))
        })();
        let out = match result {
            Ok((200, body)) => Some(body),
            Ok((202, _)) => None,
            Ok((401, _)) => id.map(|id| json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32001, "message": "VPS Studio refused the token. Copy the current token from Settings → AI assistants."}}).to_string()),
            Ok((code, body)) => id.map(|id| json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32603, "message": format!("HTTP {code}: {body}")}}).to_string()),
            Err(_) => id.map(|id| json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32002, "message": "VPS Studio is not running, or the MCP server is turned off (Settings → AI assistants)."}}).to_string()),
        };
        if let Some(out) = out {
            let _ = writeln!(stdout, "{}", out.trim());
            let _ = stdout.flush();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_checks() {
        assert!(local_name("127.0.0.1:7337"));
        assert!(local_name("localhost"));
        assert!(local_name("http://localhost:3000"));
        assert!(local_name("[::1]:7337"));
        assert!(!local_name("evil.example:7337"));
        assert!(!local_name("http://127.0.0.1.evil.example"));
    }

    #[test]
    fn token_compare() {
        assert!(constant_eq(b"abc", b"abc"));
        assert!(!constant_eq(b"abc", b"abd"));
        assert!(!constant_eq(b"abc", b"abcd"));
    }
}
