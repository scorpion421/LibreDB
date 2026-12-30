//! O(1) Transcript Compaction Epoch Detector (`detect_transcript_epoch`) and Atomic Episodic
//! Task/Fact/Decision/Handoff Board (`MemoryBoard`).

use libredb_core::{EdgeKind, LibreDb, LibreDbError, NodeKind, PreparedWrite, Result, WriteRequest};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Incremental cursor tracking `transcript.jsonl` byte offsets and `/compact` epochs inside `.ldb`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TranscriptEpochState {
    pub conversation_id: String,
    pub last_byte_offset: u64,
    #[serde(default)]
    pub epoch_start_byte_offset: Option<u64>,
    pub checkpoint_count: u32,
    /// `1 + checkpoint_count` - increments automatically whenever Antigravity compacts context!
    pub active_epoch: u32,
}

/// Returns true if a single JSONL line from `transcript.jsonl` represents a genuine
/// Antigravity context compaction checkpoint (`"type": "CHECKPOINT"` or a `USER_INPUT`
/// step whose `content` begins with the context summary header), ignoring any mentions
/// of those strings inside model thinking, tool call arguments, or `read_file` outputs.
pub fn is_compaction_checkpoint_line(line: &str) -> bool {
    let summary_tag = concat!("<CONTEXT", "_SUMMARY>");
    if !line.contains("CHECKPOINT") && !line.contains(summary_tag) {
        return false;
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
        let step_type = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if step_type == "CHECKPOINT" {
            return true;
        }
        if step_type == "USER_INPUT" {
            if let Some(content) = val.get("content").and_then(|v| v.as_str()) {
                if content.trim_start().starts_with(summary_tag) {
                    return true;
                }
            }
        }
        return false;
    }
    false
}

/// Inspects an Antigravity `transcript.jsonl` incrementally from `last_byte_offset` (`O(delta_bytes)`!)
/// to detect `/compact` checkpoints automatically without false positives from tool outputs or thinking.
pub fn sync_transcript_epoch(
    db: &LibreDb,
    conversation_id: &str,
    transcript_jsonl: &Path,
) -> Result<u32> {
    let cursor_key = format!("sys::transcript_epoch::{conversation_id}");
    let mut migrated_epoch_start = false;
    let mut state = match db.get_by_key(NodeKind::TranscriptCursor, &cursor_key) {
        Ok(rec) => {
            let mut st = serde_json::from_slice::<TranscriptEpochState>(&rec.payload)
                .map_err(|_| LibreDbError::CorruptFormat("corrupt transcript_epoch json"))?;
            if st.epoch_start_byte_offset.is_none() {
                st.epoch_start_byte_offset = Some(st.last_byte_offset);
                migrated_epoch_start = true;
            }
            st
        }
        Err(LibreDbError::KeyNotFound { .. }) => TranscriptEpochState {
            conversation_id: conversation_id.to_owned(),
            last_byte_offset: 0,
            epoch_start_byte_offset: Some(0),
            checkpoint_count: 0,
            active_epoch: 1,
        },
        Err(other) => return Err(other),
    };

    if !transcript_jsonl.exists() {
        return Ok(state.active_epoch.max(1));
    }

    let mut file = File::open(transcript_jsonl)?;
    let file_len = file.metadata()?.len();
    if file_len < state.last_byte_offset {
        // Transcript was truncated/recreated; reset offset safely.
        state.last_byte_offset = 0;
        state.epoch_start_byte_offset = Some(0);
        state.checkpoint_count = 0;
    }

    if file_len == state.last_byte_offset {
        if migrated_epoch_start {
            if let Ok(encoded) = serde_json::to_vec(&state) {
                let _ = db.put(
                    WriteRequest::new(NodeKind::TranscriptCursor, encoded)
                        .with_key(cursor_key)
                        .with_importance(32),
                );
            }
        }
        return Ok(state.active_epoch.max(1));
    }

    file.seek(SeekFrom::Start(state.last_byte_offset))?;
    let mut delta_bytes = Vec::with_capacity((file_len - state.last_byte_offset) as usize);
    file.read_to_end(&mut delta_bytes)?;
    let delta_str = String::from_utf8_lossy(&delta_bytes);

    let mut added_checkpoints = 0u32;
    let mut cursor_offset = state.last_byte_offset;
    for raw_line in delta_str.split_inclusive('\n') {
        cursor_offset = cursor_offset.saturating_add(raw_line.len() as u64);
        let line = raw_line.trim_end_matches(['\r', '\n']);
        if is_compaction_checkpoint_line(line) {
            added_checkpoints += 1;
            state.epoch_start_byte_offset = Some(cursor_offset);
        }
    }

    state.last_byte_offset = file_len;
    state.checkpoint_count += added_checkpoints;
    state.active_epoch = 1 + state.checkpoint_count;

    if let Ok(encoded) = serde_json::to_vec(&state) {
        db.put(
            WriteRequest::new(NodeKind::TranscriptCursor, encoded)
                .with_key(cursor_key)
                .with_importance(32),
        )?;
    }

    Ok(state.active_epoch)
}

/// Returns the number of bytes appended to `transcript.jsonl` since the current compaction
/// epoch began (`0` if no cursor or epoch start offset exists yet).
pub fn transcript_epoch_bytes_grown(db: &LibreDb, conversation_id: &str) -> u64 {
    let cursor_key = format!("sys::transcript_epoch::{conversation_id}");
    let Ok(rec) = db.get_by_key(NodeKind::TranscriptCursor, &cursor_key) else {
        return 0;
    };
    let Ok(state) = serde_json::from_slice::<TranscriptEpochState>(&rec.payload) else {
        return 0;
    };
    let Some(epoch_start) = state.epoch_start_byte_offset else {
        return 0;
    };
    state.last_byte_offset.saturating_sub(epoch_start)
}

/// Structured task record stored natively as `NodeKind::Task`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskCapsule {
    pub title: String,
    pub status: String,
    pub priority: String,
    pub notes: String,
}

/// Input specification for a single atomic `execute_batch` call (`< 2 ms` single `fsync`).
#[derive(Debug, Clone, Default)]
pub struct AtomicBatchSpec {
    /// `(key, value)` facts (`Supersedes` prior value automatically).
    pub facts: Vec<(String, String)>,
    /// `(title, rationale_body)` architectural decisions (`Pinned` + auto-governs matching symbols).
    pub decisions: Vec<(String, String)>,
    /// `(task_key, title, status, priority)` task upserts.
    pub tasks: Vec<(String, String, String, String)>,
    /// Optional milestone snapshot summary (stored under canonical `latest_snapshot`, rolling cap 5).
    pub snapshot: Option<String>,
    /// Optional fact keys to explicitly deprecate in the same atomic transaction.
    pub deprecate_facts: Vec<String>,
    /// Optional task keys to close (deprecate) in the same atomic transaction.
    pub close_tasks: Vec<String>,
}

/// Summary returned after committing an `AtomicBatchSpec`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AtomicBatchReport {
    pub nodes_committed: usize,
    pub assigned_node_ids: Vec<u64>,
    pub governance_edges_wired: usize,
    #[serde(default)]
    pub deprecated_count: usize,
}

/// Report returned by `consolidate_workspace_memory`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConsolidateReport {
    pub version_facts_merged: usize,
    pub repo_path_facts_merged: usize,
    pub snapshots_pruned: usize,
    pub typo_pitfalls_pruned: usize,
    pub orphaned_working_set_pruned: usize,
    pub conflicting_version_facts: Vec<(String, String)>,
}

const MAX_ACTIVE_SNAPSHOTS: usize = 5;
const LATEST_SNAPSHOT_KEY: &str = "latest_snapshot";

fn is_legacy_direct_version_synonym(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "current_version" | "release_version"
    )
}

fn is_advisory_version_fact_key(key: &str) -> bool {
    let low = key.trim().to_ascii_lowercase();
    if !(low == "version" || low.ends_with("_version")) {
        return false;
    }
    !matches!(
        low.as_str(),
        "schema_version"
            | "protocol_version"
            | "rust_version"
            | "msrv_version"
            | "min_rust_version"
            | "python_version"
            | "node_version"
            | "edition_version"
            | "format_version"
            | "api_version"
    ) && !low.ends_with("_schema_version")
        && !low.ends_with("_protocol_version")
        && !low.ends_with("_format_version")
        && !low.ends_with("_api_version")
}

fn is_repo_path_alias_fact_key(key: &str) -> bool {
    let low = key.trim().to_ascii_lowercase();
    low == "repo_path" || low.ends_with("_repo_path")
}

fn is_generic_governs_stopword(tok_low: &str) -> bool {
    matches!(
        tok_low,
        "open"
            | "read"
            | "save"
            | "load"
            | "init"
            | "main"
            | "test"
            | "path"
            | "mode"
            | "view"
            | "file"
            | "data"
            | "name"
            | "node"
            | "list"
            | "sync"
            | "lock"
            | "plan"
            | "size"
            | "kind"
            | "type"
            | "time"
            | "step"
            | "stop"
            | "done"
            | "from"
            | "into"
            | "default"
            | "build"
            | "check"
            | "write"
            | "parse"
            | "state"
            | "entry"
            | "value"
            | "error"
            | "index"
            | "query"
            | "match"
            | "reset"
            | "clear"
            | "count"
            | "start"
            | "close"
            | "flush"
            | "merge"
            | "split"
            | "clone"
            | "strip"
            | "clean"
            | "fetch"
            | "store"
            | "print"
            | "debug"
            | "apply"
            | "valid"
            | "empty"
            | "total"
            | "limit"
            | "cache"
            | "scope"
            | "guard"
            | "batch"
            | "token"
            | "files"
            | "lines"
            | "items"
            | "bytes"
            | "flags"
            | "rules"
            | "facts"
            | "tasks"
            | "stats"
            | "score"
            | "edges"
            | "roots"
            | "hooks"
            | "local"
            | "global"
            | "false"
            | "true"
            | "none"
            | "some"
            | "self"
    )
}

/// Extracts candidate identifier mentions with strict word boundaries in `O(text.len())`.
fn extract_governs_identifier_candidates(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &text[start..i];
            let low = ident.to_ascii_lowercase();
            if is_generic_governs_stopword(&low) {
                continue;
            }
            let prev_is_backtick_or_colon = (start >= 1 && bytes[start - 1] == b'`')
                || (start >= 2 && bytes[start - 1] == b':' && bytes[start - 2] == b':');
            let next_is_backtick = i < bytes.len() && bytes[i] == b'`';
            let has_underscore = ident.contains('_');
            let has_camel = ident.as_bytes().iter().skip(1).any(|c| c.is_ascii_uppercase())
                && ident.as_bytes().iter().any(|c| c.is_ascii_lowercase());
            let eligible = low.len() >= 6
                || (low.len() >= 4
                    && (has_underscore
                        || has_camel
                        || (prev_is_backtick_or_colon && next_is_backtick)
                        || (start >= 2 && bytes[start - 1] == b':' && bytes[start - 2] == b':')));
            if eligible && seen.insert(low.clone()) {
                out.push(low);
            }
        } else {
            i += 1;
        }
    }
    out
}

fn prune_excess_active_snapshots(db: &LibreDb, max_active: usize) -> usize {
    let mut active: Vec<(u64, Option<String>)> = db
        .list_inodes(Some(NodeKind::Snapshot), false)
        .into_iter()
        .map(|(ino, key_opt, _)| (ino.node_id, key_opt))
        .collect();
    if active.len() <= max_active {
        return 0;
    }
    // Keep `latest_snapshot` first, then newest by `node_id` descending.
    active.sort_by(|a, b| {
        let a_latest = a.1.as_deref() == Some(LATEST_SNAPSHOT_KEY);
        let b_latest = b.1.as_deref() == Some(LATEST_SNAPSHOT_KEY);
        b_latest.cmp(&a_latest).then_with(|| b.0.cmp(&a.0))
    });
    let to_prune: Vec<u64> = active.into_iter().skip(max_active).map(|(nid, _)| nid).collect();
    if to_prune.is_empty() {
        0
    } else {
        db.deprecate_nodes(&to_prune).unwrap_or(0)
    }
}

/// Commits multiple facts, decisions, tasks, snapshots, and explicit deprecations in ONE atomic
/// `fsync` transaction and automatically wires word-boundary `Governs` synapses to code symbols.
pub fn execute_atomic_batch(db: &LibreDb, spec: &AtomicBatchSpec) -> Result<AtomicBatchReport> {
    let _deferred = db.begin_deferred_sync();
    let mut prepared: Vec<PreparedWrite> = Vec::new();
    let mut decision_indices: Vec<(usize, String)> = Vec::new();
    let mut auto_deprecate_fact_keys: Vec<String> = Vec::new();

    // Detect singleton repo_path alias collisions (`repo_path` / `*_repo_path`) without ever
    // guessing across version keys (`latest_release_tag`, `latest_release_commit`, `crate_version`,
    // `latest_beta_version`, etc. remain untouched unless explicitly listed in `deprecate_facts`).
    let writing_repo_path_alias = spec
        .facts
        .iter()
        .any(|(k, _)| is_repo_path_alias_fact_key(k));
    if writing_repo_path_alias {
        let incoming_low: std::collections::HashSet<String> = spec
            .facts
            .iter()
            .map(|(k, _)| k.trim().to_ascii_lowercase())
            .collect();
        for (_, key_opt, _) in db.list_inodes(Some(NodeKind::Fact), false) {
            let Some(existing_k) = key_opt else { continue };
            let low = existing_k.trim().to_ascii_lowercase();
            if incoming_low.contains(&low) {
                continue;
            }
            if is_repo_path_alias_fact_key(&existing_k) {
                auto_deprecate_fact_keys.push(existing_k);
            }
        }
    }

    for (k, v) in &spec.facts {
        let idx = prepared.len();
        let body = format!("{k} = {v}");
        prepared.push(db.prepare(
            WriteRequest::new(NodeKind::Fact, body.into_bytes())
                .with_key(k.clone())
                .with_importance(200),
            idx,
        )?);
    }

    for (title, body) in &spec.decisions {
        let idx = prepared.len();
        let full = format!("[Decision: {title}]\n{body}");
        decision_indices.push((idx, full.clone()));
        prepared.push(db.prepare(
            WriteRequest::new(NodeKind::Decision, full.into_bytes())
                .with_key(title.clone())
                .with_importance(235)
                .with_pinned(true),
            idx,
        )?);
    }

    for (tkey, title, status, prio) in &spec.tasks {
        let idx = prepared.len();
        let formatted = format!("[Task {tkey} | {status} | {prio}]: {title}");
        decision_indices.push((idx, formatted.clone()));
        prepared.push(db.prepare(
            WriteRequest::new(NodeKind::Task, formatted.into_bytes())
                .with_key(format!("task::{tkey}"))
                .with_importance(210),
            idx,
        )?);
    }

    if let Some(ref snap_txt) = spec.snapshot {
        // Archive previous canonical `latest_snapshot` under a rolling history key before replacing it.
        if let Ok(prev) = db.get_by_key(NodeKind::Snapshot, LATEST_SNAPSHOT_KEY) {
            if prev.payload != snap_txt.as_bytes() {
                let archive_key = format!("snapshot::prev::{}", prev.node_id);
                let _ = db.put(
                    WriteRequest::new(NodeKind::Snapshot, prev.payload)
                        .with_key(archive_key)
                        .with_importance(150),
                );
            }
        }
        let idx = prepared.len();
        prepared.push(db.prepare(
            WriteRequest::new(NodeKind::Snapshot, snap_txt.as_bytes().to_vec())
                .with_key(LATEST_SNAPSHOT_KEY)
                .with_importance(175),
            idx,
        )?);
    }

    let mut deprecated_count = 0usize;
    for fk in &spec.deprecate_facts {
        let clean = fk.trim();
        if !clean.is_empty() && db.deprecate_key(NodeKind::Fact, clean).unwrap_or(false) {
            deprecated_count += 1;
        }
    }
    for fk in &auto_deprecate_fact_keys {
        if db.deprecate_key(NodeKind::Fact, fk).unwrap_or(false) {
            deprecated_count += 1;
        }
    }
    for tk in &spec.close_tasks {
        let clean = tk.trim();
        if clean.is_empty() {
            continue;
        }
        let prefixed = if clean.starts_with("task::") {
            clean.to_owned()
        } else {
            format!("task::{clean}")
        };
        let closed = db.deprecate_key(NodeKind::Task, &prefixed).unwrap_or(false)
            || (!clean.starts_with("task::")
                && db.deprecate_key(NodeKind::Task, clean).unwrap_or(false));
        if closed {
            deprecated_count += 1;
        }
    }

    if prepared.is_empty() {
        return Ok(AtomicBatchReport {
            nodes_committed: 0,
            assigned_node_ids: Vec::new(),
            governance_edges_wired: 0,
            deprecated_count,
        });
    }

    let ids = db.commit_batch(&prepared)?;

    if spec.snapshot.is_some() {
        deprecated_count += prune_excess_active_snapshots(db, MAX_ACTIVE_SNAPSHOTS);
    }

    // Auto-wire `Decision/Task --[Governs]--> Symbol` using O(text_len) word-boundary lookup.
    let sym_inodes = db.list_inodes(Some(NodeKind::Symbol), false);
    let mut edges = Vec::new();
    if !sym_inodes.is_empty() && !decision_indices.is_empty() {
        let mut sym_by_short: std::collections::HashMap<String, Vec<u64>> =
            std::collections::HashMap::with_capacity(sym_inodes.len());
        for (s_ino, s_key_opt, _) in &sym_inodes {
            if let Some(ref sk) = s_key_opt {
                if let Some((_, raw_short)) = sk.rsplit_once("::") {
                    let short_name = raw_short.split('@').next().unwrap_or(raw_short);
                    let short_low = short_name.to_ascii_lowercase();
                    if short_low.len() >= 4 && !is_generic_governs_stopword(&short_low) {
                        sym_by_short.entry(short_low).or_default().push(s_ino.node_id);
                    }
                }
            }
        }
        for (b_idx, text) in &decision_indices {
            let gov_id = ids[*b_idx];
            let mut linked_syms = std::collections::HashSet::new();
            for cand_tok in extract_governs_identifier_candidates(text) {
                if let Some(target_ids) = sym_by_short.get(&cand_tok) {
                    for &sym_id in target_ids {
                        if linked_syms.insert(sym_id) {
                            edges.push((gov_id, EdgeKind::Governs, sym_id, 240));
                            edges.push((sym_id, EdgeKind::CausedBy, gov_id, 230));
                        }
                    }
                }
            }
        }
    }

    let gov_cnt = if edges.is_empty() {
        0
    } else {
        db.link_batch(&edges)?
    };
    let _ = db.maybe_auto_compact();

    Ok(AtomicBatchReport {
        nodes_committed: ids.len(),
        assigned_node_ids: ids,
        governance_edges_wired: gov_cnt,
        deprecated_count,
    })
}

/// Consolidates workspace cognitive memory hygiene in one pass:
/// 1. Merges competing version / repo_path alias facts into canonical `active_version` / `repo_path`.
/// 2. Promotes the newest snapshot to canonical `latest_snapshot` and caps active snapshots to 5.
/// 3. Prunes one-off auto-harvested compiler-typo pitfalls from `sys::error_pitfall_book`.
/// 4. Prunes orphaned `WorkingSet` entries pointing to deleted files or stale session deltas.
pub fn consolidate_workspace_memory(
    db: &LibreDb,
    ws_root: Option<&Path>,
) -> Result<ConsolidateReport> {
    let _deferred = db.begin_deferred_sync();
    let mut rep = ConsolidateReport::default();

    // 1. Consolidate repo_path aliases and audit version facts non-destructively (never overwrite
    //    an existing `active_version` or touch `latest_release_tag` / `latest_release_commit`!).
    let fact_inodes = db.list_inodes(Some(NodeKind::Fact), false);
    let mut version_entries: Vec<(String, String)> = Vec::new();
    let mut repo_group: Vec<(u64, u64, String)> = Vec::new();
    for (ino, key_opt, _) in fact_inodes {
        let Some(k) = key_opt else { continue };
        if is_advisory_version_fact_key(&k) {
            if let Ok(rec) = db.get(ino.node_id) {
                let raw = String::from_utf8_lossy(&rec.payload);
                let val = raw
                    .split_once('=')
                    .map(|(_, v)| v.trim().to_owned())
                    .unwrap_or_else(|| raw.trim().to_owned());
                version_entries.push((k, val));
            }
        } else if is_repo_path_alias_fact_key(&k) {
            repo_group.push((ino.updated_ns, ino.node_id, k));
        }
    }
    let active_ver_opt = version_entries
        .iter()
        .find(|(k, _)| k == "active_version")
        .map(|(_, v)| v.clone());
    if let Some(ref active_val) = active_ver_opt {
        // Safe lossless deduplication: retire `current_version` / `release_version` ONLY when its
        // value is already identical to `active_version`.
        let mut retained = Vec::with_capacity(version_entries.len());
        for (k, v) in version_entries {
            if k != "active_version" && is_legacy_direct_version_synonym(&k) && &v == active_val {
                if db.deprecate_key(NodeKind::Fact, &k).unwrap_or(false) {
                    rep.version_facts_merged += 1;
                    continue;
                }
            }
            retained.push((k, v));
        }
        version_entries = retained;
    } else if version_entries.len() == 1 && is_legacy_direct_version_synonym(&version_entries[0].0)
    {
        // Unambiguous single legacy synonym (`current_version` / `release_version`) when
        // `active_version` does not exist yet: promote without guessing across competing values.
        let (old_k, val) = version_entries[0].clone();
        let body = format!("active_version = {val}");
        db.put(
            WriteRequest::new(NodeKind::Fact, body.into_bytes())
                .with_key("active_version")
                .with_importance(200),
        )?;
        if db.deprecate_key(NodeKind::Fact, &old_k).unwrap_or(false) {
            rep.version_facts_merged += 1;
        }
        version_entries = vec![("active_version".to_owned(), val)];
    }
    if version_entries.len() > 1 {
        let mut distinct_vals: Vec<&str> = version_entries.iter().map(|(_, v)| v.as_str()).collect();
        distinct_vals.sort_unstable();
        distinct_vals.dedup();
        if distinct_vals.len() > 1 || active_ver_opt.is_none() {
            version_entries.sort_by(|a, b| a.0.cmp(&b.0));
            rep.conflicting_version_facts = version_entries;
        }
    }
    if repo_group.len() > 1 || (repo_group.len() == 1 && repo_group[0].2 != "repo_path") {
        repo_group.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        if let Some((_, best_id, best_k)) = repo_group.first().cloned() {
            if let Ok(rec) = db.get(best_id) {
                let raw = String::from_utf8_lossy(&rec.payload);
                let val = raw
                    .split_once('=')
                    .map(|(_, v)| v.trim().to_owned())
                    .unwrap_or_else(|| raw.trim().to_owned());
                if best_k != "repo_path" {
                    let body = format!("repo_path = {val}");
                    db.put(
                        WriteRequest::new(NodeKind::Fact, body.into_bytes())
                            .with_key("repo_path")
                            .with_importance(200),
                    )?;
                }
            }
            for (_, _, k) in repo_group {
                if k != "repo_path" && db.deprecate_key(NodeKind::Fact, &k).unwrap_or(false) {
                    rep.repo_path_facts_merged += 1;
                }
            }
        }
    }

    // 2. Promote newest active snapshot to `latest_snapshot` if missing, then cap active to 5.
    let mut snap_inodes: Vec<(u64, Option<String>)> = db
        .list_inodes(Some(NodeKind::Snapshot), false)
        .into_iter()
        .map(|(ino, key_opt, _)| (ino.node_id, key_opt))
        .collect();
    if !snap_inodes.is_empty() {
        let has_latest = snap_inodes
            .iter()
            .any(|(_, k)| k.as_deref() == Some(LATEST_SNAPSHOT_KEY));
        if !has_latest {
            snap_inodes.sort_by(|a, b| b.0.cmp(&a.0));
            if let Some(&(newest_id, _)) = snap_inodes.first() {
                if let Ok(rec) = db.get(newest_id) {
                    db.put(
                        WriteRequest::new(NodeKind::Snapshot, rec.payload)
                            .with_key(LATEST_SNAPSHOT_KEY)
                            .with_importance(175),
                    )?;
                    let _ = db.deprecate_nodes(&[newest_id]);
                }
            }
        }
        rep.snapshots_pruned = prune_excess_active_snapshots(db, MAX_ACTIVE_SNAPSHOTS);
    }

    // 3. Prune one-off auto-harvested compiler-typo pitfalls.
    rep.typo_pitfalls_pruned = crate::learning::prune_one_off_typo_pitfalls(db).unwrap_or(0);

    // 4. Prune orphaned WorkingSet entries for deleted files and expired session_delta entries.
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let session_ttl_ns: u64 = 7 * 24 * 3600 * 1_000_000_000;
    let mut ws_prune_ids: Vec<u64> = Vec::new();
    for (ino, key_opt, _) in db.list_inodes(Some(NodeKind::WorkingSet), false) {
        let Some(k) = key_opt else { continue };
        let should_prune = if k.starts_with("session_delta::")
            || k.starts_with(crate::workspace::TENTATIVE_EDIT_PREFIX)
        {
            now_ns.saturating_sub(ino.updated_ns) > session_ttl_ns
        } else if let Some(root) = ws_root {
            let stripped_opt = k
                .strip_prefix(crate::skeleton::SKELETON_KEY_PREFIX)
                .or_else(|| k.strip_prefix("edit_count::"));
            if let Some(rel) = stripped_opt {
                let clean_rel = rel.trim().trim_start_matches("./");
                !clean_rel.is_empty()
                    && !clean_rel.contains(':')
                    && !clean_rel.starts_with("..")
                    && !root.join(clean_rel).exists()
            } else if !k.contains("::") {
                let clean_rel = k.trim().trim_start_matches("./");
                let looks_like_workspace_file = clean_rel.contains('/')
                    || clean_rel.contains('.')
                    || matches!(
                        clean_rel,
                        "Makefile" | "Dockerfile" | "LICENSE" | "VERSION"
                    );
                !clean_rel.is_empty()
                    && looks_like_workspace_file
                    && !clean_rel.contains(':')
                    && !clean_rel.starts_with("..")
                    && !root.join(clean_rel).exists()
            } else {
                false
            }
        } else {
            false
        };
        if should_prune {
            ws_prune_ids.push(ino.node_id);
        }
    }
    if !ws_prune_ids.is_empty() {
        rep.orphaned_working_set_pruned = db.deprecate_nodes(&ws_prune_ids).unwrap_or(0);
    }

    Ok(rep)
}

/// Creates a compact, deterministic subagent handoff capsule (`Delegates -> Task`) containing only
/// active facts and governing architectural decisions without transcript bloat.
pub fn create_subagent_handoff(
    db: &LibreDb,
    handoff_id: &str,
    task_key: &str,
    target_role: &str,
    instructions: &str,
) -> Result<(u64, String)> {
    let task_rec = db.get_by_key(NodeKind::Task, &format!("task::{task_key}"))?;
    let task_text = String::from_utf8_lossy(&task_rec.payload);

    let fact_inodes = db.list_inodes(Some(NodeKind::Fact), false);
    let recent_fact_ids: Vec<u64> = fact_inodes
        .iter()
        .rev()
        .take(6)
        .map(|(i, _, _)| i.node_id)
        .collect();
    let (fact_recs, _) = db.get_many_coalesced(&recent_fact_ids)?;

    let dec_inodes = db.list_inodes(Some(NodeKind::Decision), false);
    let recent_dec_ids: Vec<u64> = dec_inodes
        .iter()
        .rev()
        .take(4)
        .map(|(i, _, _)| i.node_id)
        .collect();
    let (dec_recs, _) = db.get_many_coalesced(&recent_dec_ids)?;

    let mut block = format!(
        "=== SUBAGENT HANDOFF: {handoff_id} -> [{target_role}] ===\nActive Task: {task_text}\nInstructions: {instructions}\n"
    );
    if !fact_recs.is_empty() {
        block.push_str("Active Facts:\n");
        for f in &fact_recs {
            block.push_str(&format!("  * {}\n", String::from_utf8_lossy(&f.payload)));
        }
    }
    if !dec_recs.is_empty() {
        block.push_str("Architectural Invariants:\n");
        for d in &dec_recs {
            let one_line = String::from_utf8_lossy(&d.payload)
                .lines()
                .collect::<Vec<_>>()
                .join(" | ");
            block.push_str(&format!("  * {one_line}\n"));
        }
    }

    let h_id = db.put(
        WriteRequest::new(NodeKind::Handoff, block.as_bytes().to_vec())
            .with_key(handoff_id.to_owned())
            .with_importance(205)
            .with_synapses(vec![libredb_core::Synapse::new(
                EdgeKind::Delegates,
                240,
                task_rec.node_id,
            )
            .map_err(|e| LibreDbError::NodeIdOverflow(match e {
                LibreDbError::NodeIdOverflow(v) => v,
                _ => 0,
            }))?]),
    )?;

    Ok((h_id, block))
}
