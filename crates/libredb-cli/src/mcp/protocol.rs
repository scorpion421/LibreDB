//! JSON-RPC 2.0 stream transport, `initialize` root discovery, and dynamic `roots/list` sync.

use super::tools::dispatch_tool;
use super::{
    canonical_brain_cache_key, read_bounded_jsonrpc_line, BoundedLineRead, McpServerState,
    MAX_MCP_LINE_BYTES,
};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            let b = ((hi << 4) | lo) as u8;
            if b == 0 {
                return None;
            }
            out.push(b);
            i += 3;
        } else {
            if bytes[i] == 0 {
                return None;
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

pub(crate) fn parse_file_uri_or_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path_str = if let Some(rest) = trimmed.strip_prefix("file://") {
        let after_host = rest.strip_prefix("localhost").unwrap_or(rest);
        let decoded = percent_decode_utf8(after_host)?;
        let b = decoded.as_bytes();
        if b.len() >= 3 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':' {
            decoded[1..].to_owned()
        } else {
            decoded
        }
    } else if trimmed.contains("://") {
        return None;
    } else {
        trimmed.to_owned()
    };
    let p = PathBuf::from(path_str);
    let canon = crate::security::canonicalize_with_missing_tail(&p).unwrap_or(p);
    if canon.is_dir() && !crate::security::is_forbidden_mcp_workspace_root(&canon) {
        Some(canon)
    } else {
        None
    }
}

pub(super) fn has_explicit_root_fields(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    obj.contains_key("roots")
        || obj.contains_key("workspaceFolders")
        || obj.contains_key("rootUri")
        || obj.contains_key("rootPath")
}

pub(super) fn extract_workspace_roots_from_value(val: &Value) -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    for key in ["rootUri", "rootPath"] {
        if let Some(s) = val.get(key).and_then(Value::as_str) {
            if let Some(p) = parse_file_uri_or_path(s) {
                candidates.push(p);
            }
        }
    }
    for arr_key in ["workspaceFolders", "roots"] {
        if let Some(arr) = val.get(arr_key).and_then(Value::as_array) {
            for item in arr {
                if let Some(u) = item
                    .get("uri")
                    .or_else(|| item.get("path"))
                    .and_then(Value::as_str)
                {
                    if let Some(p) = parse_file_uri_or_path(u) {
                        candidates.push(p);
                    }
                }
            }
        }
    }
    candidates
}

impl McpServerState {
    pub(crate) fn replace_client_workspace_roots(&mut self, candidates: Vec<PathBuf>) {
        let mut next_roots: Vec<PathBuf> = Vec::new();
        for cand in candidates {
            if let Some(ref pin) = self.pinned_workspace_root {
                if crate::security::check_mcp_workspace_containment(&cand, pin).is_some() {
                    continue;
                }
            }
            let cand_norm = crate::security::normalize_workspace_key(&cand);
            if !next_roots
                .iter()
                .any(|existing| crate::security::normalize_workspace_key(existing) == cand_norm)
            {
                next_roots.push(cand);
            }
        }

        let old_roots_snapshot = self.client_workspace_roots.clone();
        for old_root in &old_roots_snapshot {
            let old_norm = crate::security::normalize_workspace_key(old_root);
            let still_present = next_roots
                .iter()
                .any(|nr| crate::security::normalize_workspace_key(nr) == old_norm);
            if !still_present {
                let old_ldb = old_root.join(".agents").join("memory.ldb");
                let old_ldb_key = canonical_brain_cache_key(&old_ldb);
                self.brains.remove(&old_ldb_key);
                self.clear_ram_sessions_for_cache_key(&old_ldb_key);
                if let Some(ref dir) = self.ephemeral_dir {
                    let eph_file =
                        dir.join(crate::security::ephemeral_workspace_ldb_filename(old_root));
                    let eph_key = canonical_brain_cache_key(&eph_file);
                    self.brains.remove(&eph_key);
                    self.clear_ram_sessions_for_cache_key(&eph_key);
                    let _ = std::fs::remove_file(&eph_file);
                }
                let stale_keys: Vec<String> = self
                    .brains
                    .iter()
                    .filter_map(|(k, b)| {
                        let p = b.project_db().path()?;
                        let in_old =
                            crate::security::check_mcp_workspace_containment(p, old_root).is_none();
                        let in_next = next_roots
                            .iter()
                            .any(|nr| {
                                crate::security::check_mcp_workspace_containment(p, nr).is_none()
                            });
                        (in_old && !in_next).then(|| k.clone())
                    })
                    .collect();
                for sk in stale_keys {
                    self.brains.remove(&sk);
                    self.clear_ram_sessions_for_cache_key(&sk);
                }
            }
        }

        self.client_workspace_roots = next_roots;
    }

    pub(crate) fn register_initialize_roots(&mut self, params: &Value) {
        self.client_supports_roots = params
            .get("capabilities")
            .and_then(|c| c.get("roots"))
            .is_some();
        self.pending_roots_request_id = None;
        self.client_roots_refresh_pending = false;
        let candidates = extract_workspace_roots_from_value(params);
        self.replace_client_workspace_roots(candidates);
    }

    pub(super) fn issue_roots_list_request(&mut self) -> Value {
        self.next_server_req_seq = self.next_server_req_seq.saturating_add(1);
        let req_id = format!("libredb-roots-{}", self.next_server_req_seq);
        self.pending_roots_request_id = Some(req_id.clone());
        json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "roots/list",
            "params": {}
        })
    }
}

fn read_next_jsonrpc_line<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
) -> io::Result<Option<String>> {
    loop {
        match read_bounded_jsonrpc_line(reader, MAX_MCP_LINE_BYTES) {
            Ok(BoundedLineRead::Eof) => return Ok(None),
            Ok(BoundedLineRead::Oversized) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": "Parse error: JSON-RPC line exceeded 16 MiB limit" }
                });
                writeln!(writer, "{err_resp}")?;
                writer.flush()?;
            }
            Ok(BoundedLineRead::Line(l)) => {
                let trimmed = l.trim();
                if !trimmed.is_empty() {
                    return Ok(Some(trimmed.to_owned()));
                }
            }
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                writeln!(writer, "{err_resp}")?;
                writer.flush()?;
            }
        }
    }
}

fn dispatch_jsonrpc_line<W: Write>(
    trimmed: &str,
    writer: &mut W,
    state: &mut McpServerState,
) -> io::Result<()> {
    let req: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            let err_resp = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("Parse error: {e}") }
            });
            writeln!(writer, "{err_resp}")?;
            writer.flush()?;
            return Ok(());
        }
    };

    // Handle JSON-RPC responses from the MCP host client to server-initiated `roots/list` queries:
    if req.get("method").is_none() {
        if let (Some(resp_id), Some(expected_id)) = (
            req.get("id").and_then(Value::as_str),
            state.pending_roots_request_id.as_deref(),
        ) {
            if resp_id == expected_id {
                state.pending_roots_request_id = None;
                state.client_roots_refresh_pending = false;
                if let Some(result_obj) = req.get("result") {
                    let updated = extract_workspace_roots_from_value(result_obj);
                    state.replace_client_workspace_roots(updated);
                } else {
                    state.replace_client_workspace_roots(Vec::new());
                }
            }
        }
        return Ok(());
    }

    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    // Handle JSON-RPC notifications (no `id` member):
    let Some(req_id) = id else {
        match method {
            "notifications/roots/list_changed" => {
                state.client_supports_roots = true;
                if has_explicit_root_fields(&params) {
                    state.pending_roots_request_id = None;
                    state.client_roots_refresh_pending = false;
                    let updated = extract_workspace_roots_from_value(&params);
                    state.replace_client_workspace_roots(updated);
                } else {
                    // Suspend client-root authorization fail-closed immediately while preserving
                    // cached `OverlayBrain`s, `SessionState`s, and ephemeral `.ldb` files for
                    // workspaces that remain open when the `roots/list` response arrives.
                    state.client_roots_refresh_pending = true;
                    let roots_req = state.issue_roots_list_request();
                    writeln!(writer, "{roots_req}")?;
                    writer.flush()?;
                }
            }
            "notifications/initialized" => {
                if state.client_supports_roots
                    && state.client_workspace_roots.is_empty()
                    && state.pending_roots_request_id.is_none()
                {
                    state.client_roots_refresh_pending = true;
                    let roots_req = state.issue_roots_list_request();
                    writeln!(writer, "{roots_req}")?;
                    writer.flush()?;
                }
            }
            _ => {}
        }
        return Ok(());
    };

    let response = match handle_rpc_method(method, &params, state) {
        Ok(result_val) => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": result_val
        }),
        Err(err_msg) => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": { "code": -32000, "message": err_msg }
        }),
    };

    writeln!(writer, "{response}")?;
    writer.flush()
}

/// Processes a newline-delimited JSON-RPC 2.0 MCP stream, handling requests, client notifications
/// (`notifications/initialized`, `notifications/roots/list_changed`), and client responses to
/// server-initiated `roots/list` refreshes.
#[cfg(test)]
pub fn process_mcp_stream<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    state: &mut McpServerState,
) -> io::Result<()> {
    while let Some(trimmed) = read_next_jsonrpc_line(reader, writer)? {
        dispatch_jsonrpc_line(&trimmed, writer, state)?;
    }
    Ok(())
}

/// Processes a JSON-RPC 2.0 MCP stream backed by a shared `Mutex<McpServerState>`, locking the
/// shared state ONLY after a complete line arrives and releasing the mutex across heavy disk/git
/// operations (`index`, `grep`, `diff`) so concurrent IPC hooks never stall waiting for the lock.
pub(super) fn process_mcp_stream_shared<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    shared_state: &parking_lot::Mutex<McpServerState>,
) -> io::Result<()> {
    while let Some(trimmed) = read_next_jsonrpc_line(reader, writer)? {
        if let Ok(req) = serde_json::from_str::<Value>(&trimmed) {
            if req.get("method").and_then(Value::as_str) == Some("tools/call") {
                if let Some(req_id) = req.get("id").cloned() {
                    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
                    let tool_name = params
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                    if let Some(fast_res) =
                        super::tools::try_dispatch_heavy_tool_unlocked(tool_name, &args, shared_state)
                    {
                        let response = match fast_res {
                            Ok(text_out) => json!({
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": {
                                    "content": [{ "type": "text", "text": text_out }]
                                }
                            }),
                            Err(err_msg) => json!({
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "error": { "code": -32000, "message": err_msg.to_string() }
                            }),
                        };
                        writeln!(writer, "{response}")?;
                        writer.flush()?;
                        continue;
                    }
                }
            }
        }
        let mut state = shared_state.lock();
        dispatch_jsonrpc_line(&trimmed, writer, &mut state)?;
    }
    Ok(())
}

pub fn handle_rpc_method(
    method: &str,
    params: &Value,
    state: &mut McpServerState,
) -> Result<Value, String> {
    match method {
        "initialize" => {
            state.register_initialize_roots(params);
            Ok(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "libredb-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }))
        }
        "notifications/roots/list_changed" => {
            if has_explicit_root_fields(params) {
                state.pending_roots_request_id = None;
                let updated = extract_workspace_roots_from_value(params);
                state.replace_client_workspace_roots(updated);
            } else {
                state.replace_client_workspace_roots(Vec::new());
            }
            Ok(json!({}))
        }
        "ping" => Ok(json!({})),
        "tools/list" => {
            let pulse_tool = json!({
                "name": "libredb_pulse",
                "description": "Dual-layer recall (global + workspace .agents/memory.ldb) with Zero-Repeat Delta dedup, reflexes, and /compact epoch sync.",
                "annotations": {
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "openWorldHint": false
                },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string", "description": "Concept, symbol, or task query" },
                        "cwd": { "type": "string", "description": "Workspace dir" },
                        "cid": { "type": "string", "description": "Conversation ID" },
                        "budget": { "type": "integer", "default": 600 },
                        "error": { "type": "string", "description": "Error text for pitfall reflexes" }
                    },
                    "required": ["query"]
                }
            });
            let code_tool = json!({
                "name": "libredb_code",
                "description": "Code-graph navigation and DB portability. Quick calls: {\"action\":\"locate\",\"symbols\":[\"fn_a\"]}, {\"action\":\"fim\",\"symbol\":\"fn_a\"}, {\"action\":\"diff\",\"staged\":true}. Actions: skeleton (file map; target/files), locate (symbol ranges; target/symbols), impact (callers/callees + decisions; target/symbols), fim (edit slice; target/symbol/symbols/slices), grep (symbol-annotated search), diff (compact git diff), index, savings, backup (ask destination if omitted), restore, migrate, read.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": { "type": "string", "enum": ["skeleton", "locate", "impact", "fim", "grep", "diff", "index", "savings", "backup", "restore", "migrate", "read"] },
                        "target": { "type": "string", "description": "File, dir, symbol, grep pattern, or .ldb path" },
                        "destination": { "type": "string", "description": "Backup export dir (ask user if omitted)" },
                        "source": { "type": "string", "description": "Source path (restore/migrate)" },
                        "from_path": { "type": "string", "description": "Old dir for moved project (migrate)" },
                        "move_to": { "type": "string", "description": "Target workspace for chat migration" },
                        "summary": { "type": "string", "description": "Handoff Snapshot summary (migrate)" },
                        "include_artifacts": { "type": "boolean", "description": "Copy chat artifacts (migrate)" },
                        "query": { "type": "string", "description": "Substring filter (read)" },
                        "files": { "type": "array", "items": { "type": "string" }, "description": "Batch files (skeleton) or subpath filter (grep/diff)" },
                        "symbols": { "type": "array", "items": { "type": "string" }, "description": "Batch symbols (locate/impact/fim, max 64)" },
                        "slices": {
                            "type": "array",
                            "description": "Batch FIM slices (max 32)",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "target": { "type": "string" },
                                    "symbol": { "type": "string" },
                                    "line": { "type": "integer" },
                                    "pad": { "type": "integer" }
                                },
                                "required": ["target"]
                            }
                        },
                        "cwd": { "type": "string" },
                        "subpath": { "type": "string", "description": "Relative dir/file filter (grep/diff)" },
                        "cid": { "type": "string", "description": "Conversation ID (skeleton/savings)" },
                        "force": { "type": "boolean", "description": "Bypass Zero-Repeat cache (skeleton)" },
                        "symbol": { "type": "string", "description": "Symbol filter or file-less FIM target" },
                        "line": { "type": "integer" },
                        "pad": { "type": "integer", "default": 12 },
                        "ignore_case": { "type": "boolean", "description": "Case-insensitive (grep)" },
                        "fixed_strings": { "type": "boolean", "description": "Literal match (grep)" },
                        "word_boundary": { "type": "boolean", "description": "Whole-word match (grep)" },
                        "context": { "type": "integer", "description": "Context lines (grep/diff)" },
                        "max_matches": { "type": "integer", "description": "Max matches (grep, default 80)" },
                        "extensions": { "type": "array", "items": { "type": "string" }, "description": "Ext filter (grep)" },
                        "staged": { "type": "boolean", "description": "Staged diff (diff)" },
                        "git_ref": { "type": "string", "description": "Git ref/range (diff)" },
                        "max_lines": { "type": "integer", "description": "Line cap (diff, default 160)" },
                        "format": { "type": "string", "enum": ["compact", "json"], "description": "Output format (default compact)" },
                        "days": { "type": "integer", "description": "Lookback days (savings, 0=today)" }
                    },
                    "required": ["action"]
                }
            });
            let memorize_tool = json!({
                "name": "libredb_memorize",
                "description": "Atomically persists facts, decisions (auto-linked to symbols), tasks, rolling snapshots (cap 5), deprecations, Hebbian bridges, reflexes, or error fixes after verification. Quick call: {\"facts\":{\"active_version\":\"1.0.0\"},\"decisions\":{\"key\":\"rationale\"},\"tasks\":[{\"key\":\"t1\",\"title\":\"...\",\"status\":\"done\"}],\"snapshot\":\"...\",\"deprecate_facts\":[],\"close_tasks\":[],\"cwd\":\"...\",\"cid\":\"...\"}.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "cwd": { "type": "string" },
                        "cid": { "type": "string" },
                        "facts": { "type": "object" },
                        "decisions": { "type": "object" },
                        "tasks": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "key": { "type": "string" },
                                    "title": { "type": "string" },
                                    "status": { "type": "string" },
                                    "priority": { "type": "string" }
                                },
                                "required": ["key", "title"]
                            }
                        },
                        "snapshot": { "type": "string" },
                        "deprecate_facts": { "type": "array", "items": { "type": "string" }, "description": "Fact keys to deprecate" },
                        "close_tasks": { "type": "array", "items": { "type": "string" }, "description": "Task keys to close/deprecate" },
                        "learn_assoc": {
                            "type": "object",
                            "properties": {
                                "cue": { "type": "string" },
                                "target_ids": { "type": "array", "items": { "type": "integer" } }
                            }
                        },
                        "learn_reflex": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "string" },
                                "directive": { "type": "string" },
                                "stack": { "type": "array", "items": { "type": "string" } },
                                "action": { "type": "array", "items": { "type": "string" } },
                                "env": { "type": "array", "items": { "type": "string" } },
                                "anchors": { "type": "array", "items": { "type": "string" } },
                                "context_tags": { "type": "array", "items": { "type": "string" } },
                                "supersedes": { "type": "array", "items": { "type": "string" } },
                                "base_utility": { "type": "number" },
                                "outcome": { "type": "string", "enum": ["pass", "fail"] }
                            }
                        },
                        "learn_error": {
                            "type": "object",
                            "properties": {
                                "error_text": { "type": "string" },
                                "fix_directive": { "type": "string" },
                                "action_hint": { "type": "string" },
                                "symbols": { "type": "array", "items": { "type": "string" } },
                                "supersedes": { "type": "array", "items": { "type": "string" } }
                            },
                            "required": ["error_text", "fix_directive"]
                        }
                    }
                }
            });
            Ok(json!({ "tools": [pulse_tool, code_tool, memorize_tool] }))
        }
        "tools/call" => {
            let tool_name = params
                .get("name")
                .and_then(Value::as_str)
                .ok_or("Missing tool name")?;
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let text_out = dispatch_tool(tool_name, &args, state).map_err(|e| e.to_string())?;
            Ok(json!({
                "content": [{ "type": "text", "text": text_out }]
            }))
        }
        other => Err(format!("Unsupported RPC method '{other}'")),
    }
}
