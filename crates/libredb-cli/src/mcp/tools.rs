//! MCP tool dispatch (`libredb_pulse`, `libredb_code`, `libredb_memorize`, and legacy aliases)
//! including fail-closed `SessionState` loading and explicit in-RAM Zero-Repeat degradation on
//! storage write failures.

use super::authz::{default_libredb_home, infer_antigravity_transcript_path};
use super::{canonical_brain_cache_key, McpServerState};
use crate::telemetry::{
    build_savings_report, format_savings_report, record_event, record_workspace_event,
    SavingsQueryOptions, TelemetryEvent, MAX_SAVINGS_DAYS,
};
use libredb_cognitive::skeleton::{
    read_bounded_source_file, SKELETON_HASH_SEED, SKELETON_KEY_PREFIX,
};
use libredb_cognitive::{
    create_subagent_handoff, execute_atomic_batch, extract_fim_slice, extract_fim_slices_batch,
    format_fim_batch_compact, format_grep_report_compact, format_impact_batch_compact,
    format_impact_compact, format_locate_compact, grep_workspace, locate_symbols,
    normalize_workspace_display_label, query_symbol_impact, query_symbols_impact_batch,
    reconcile_tentative_edits, sync_transcript_epoch, AtomicBatchSpec, CognitiveEngine,
    FileSkeleton, FimSliceBundle, FimSliceRequest, PulseRequest, ReflexEngine, ReflexRule,
    SessionState, WorkspaceGrepOptions, MAX_BATCH_FIM_SLICES, MAX_BATCH_SYMBOL_QUERIES,
};
use libredb_core::crc::hash_key;
use libredb_core::{LibreDb, LibreDbError, NodeKind, PreparedWrite, WriteRequest};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[inline]
fn is_degradable_db_write_error(err: &LibreDbError) -> bool {
    matches!(err, LibreDbError::Io(_) | LibreDbError::SimulatedPowerLoss(_))
}

/// Extracts hash-cached `FileSkeleton`s and updates per-`cid` `SessionState` with strict error
/// semantics:
/// - Source file read errors, symlink violations, and DB read/format corruptions (`CorruptFormat`,
///   `ChecksumMismatch`, corrupt `session_delta::<cid>` JSON) ALWAYS fail closed (`Err`).
/// - Storage write errors (`LibreDbError::Io` / `LibreDbError::SimulatedPowerLoss`) during skeleton
///   cache commits or `sess.save(&proj_db)` NEVER fail silently: the server retains the updated
///   `SessionState` in bounded RAM (`state.ram_session_fallback`) so subsequent turns in the same
///   session still suppress duplicate skeleton tokens, and appends an explicit `[WARN: ...]` line.
fn execute_skeleton_with_zero_repeat(
    state: &mut McpServerState,
    proj_db: &Arc<LibreDb>,
    ws_root: &Path,
    requested_paths: &[PathBuf],
    sym_filter: Option<&str>,
    force: bool,
    cid_arg: Option<&str>,
) -> Result<String, Box<dyn std::error::Error>> {
    if let Ok((promoted, avoided_tok)) = reconcile_tentative_edits(proj_db, ws_root) {
        if promoted > 0 {
            record_workspace_event(
                ws_root,
                TelemetryEvent::HookSymbolShift {
                    reread_tokens_avoided: avoided_tok,
                },
            );
        }
    }
    let mut skeletons: Vec<FileSkeleton> = Vec::with_capacity(requested_paths.len());
    let mut pending_cache_writes: Vec<PreparedWrite> = Vec::new();
    let mut degraded_write_err: Option<String> = None;

    for (idx, path) in requested_paths.iter().enumerate() {
        let raw_bytes = read_bounded_source_file(path)?;
        let current_hash = hash_key(SKELETON_HASH_SEED, &raw_bytes);
        let label = normalize_workspace_display_label(Some(ws_root), path);
        let cache_key = format!("{SKELETON_KEY_PREFIX}{label}");

        match proj_db.get_by_key(NodeKind::WorkingSet, &cache_key) {
            Ok(rec) => {
                if let Ok(cached) = serde_json::from_slice::<FileSkeleton>(&rec.payload) {
                    if cached.content_hash == current_hash {
                        skeletons.push(cached);
                        continue;
                    }
                }
            }
            Err(LibreDbError::KeyNotFound { .. }) => {}
            Err(other) => return Err(other.into()),
        }

        let skel = FileSkeleton::extract_from_bytes(label, &raw_bytes);
        let encoded = serde_json::to_vec(&skel)
            .map_err(|_| LibreDbError::CorruptFormat("skeleton json serialize"))?;
        let prep = proj_db.prepare(
            WriteRequest::new(NodeKind::WorkingSet, encoded)
                .with_key(cache_key)
                .with_importance(200),
            idx,
        )?;
        pending_cache_writes.push(prep);
        skeletons.push(skel);
    }

    if !pending_cache_writes.is_empty() {
        match proj_db.commit_batch(&pending_cache_writes) {
            Ok(_) => {
                let _ = proj_db.maybe_auto_compact();
            }
            Err(e) if is_degradable_db_write_error(&e) => {
                degraded_write_err.get_or_insert_with(|| e.to_string());
            }
            Err(e) => return Err(e.into()),
        }
    }

    let brain_cache_key = proj_db
        .path()
        .map(canonical_brain_cache_key)
        .unwrap_or_else(|| crate::security::normalize_workspace_key(ws_root));

    let mut session_opt: Option<(String, SessionState)> = if let Some(cid) = cid_arg
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mut epoch = 1u32;
        if let Some(tp) = infer_antigravity_transcript_path(cid) {
            if tp.exists() {
                match sync_transcript_epoch(proj_db, cid, &tp) {
                    Ok(ep) => epoch = ep,
                    Err(e) if is_degradable_db_write_error(&e) => {
                        degraded_write_err.get_or_insert_with(|| e.to_string());
                    }
                    Err(other) => return Err(other.into()),
                }
            }
        }
        // Fail closed on genuine DB read/corruption errors (`?` instead of `.ok()`):
        let mut sess = SessionState::load_or_init(proj_db, cid, epoch)?;
        let ram_key = (brain_cache_key.clone(), cid.to_owned());
        if let Some(ram_sess) = state.ram_session_fallback.get(&ram_key) {
            if ram_sess.active_epoch == epoch {
                for (lbl, hash) in &ram_sess.delivered_skeletons {
                    sess.delivered_skeletons.insert(lbl.clone(), *hash);
                }
                for (nid, gen) in &ram_sess.delivered_generations {
                    let entry = sess.delivered_generations.entry(*nid).or_insert(*gen);
                    if *gen > *entry {
                        *entry = *gen;
                    }
                }
                sess.cumulative_tokens_saved =
                    sess.cumulative_tokens_saved.max(ram_sess.cumulative_tokens_saved);
                sess.duplicate_hits_suppressed =
                    sess.duplicate_hits_suppressed.max(ram_sess.duplicate_hits_suppressed);
            }
        }
        Some((cid.to_owned(), sess))
    } else {
        None
    };

    let mut out_blocks: Vec<String> = Vec::with_capacity(skeletons.len() + 1);
    let mut session_dirty = false;
    let mut zr_hits = 0u64;
    let mut baseline_raw_tokens = 0u64;
    let mut emitted_tokens = 0u64;

    for skel in skeletons {
        baseline_raw_tokens = baseline_raw_tokens.saturating_add(skel.raw_tokens as u64);
        if !force && sym_filter.is_none() {
            if let Some((_, ref mut sess)) = session_opt {
                if sess.is_skeleton_in_context(&skel.file_label, skel.content_hash) {
                    sess.record_suppression(skel.raw_tokens, 16);
                    session_dirty = true;
                    zr_hits += 1;
                    emitted_tokens = emitted_tokens.saturating_add(16);
                    out_blocks.push(format!(
                        "=== [Zero-Repeat Skeleton]: {} (unchanged in session, hash={:016x}, L1-L{}, {} contracts, saved ~{} tok) ===\n",
                        skel.file_label,
                        skel.content_hash,
                        skel.total_lines,
                        skel.symbols.len(),
                        skel.raw_tokens.saturating_sub(16)
                    ));
                    continue;
                }
                sess.mark_skeleton_delivered(skel.file_label.clone(), skel.content_hash);
                session_dirty = true;
            }
        }
        let rendered = skel.render_compact(sym_filter, sym_filter.is_some());
        emitted_tokens = emitted_tokens.saturating_add(((rendered.len() + 3) / 4) as u64);
        out_blocks.push(rendered);
    }

    record_workspace_event(
        ws_root,
        TelemetryEvent::Skeleton {
            zero_repeat_hits: zr_hits,
            baseline_tokens: baseline_raw_tokens.max(emitted_tokens),
            emitted_tokens,
        },
    );

    if session_dirty {
        if let Some((cid, sess)) = session_opt {
            let ram_key = (brain_cache_key, cid);
            match sess.save(proj_db) {
                Ok(_) => {
                    state.ram_session_fallback.remove(&ram_key);
                }
                Err(e) if is_degradable_db_write_error(&e) => {
                    degraded_write_err = Some(e.to_string());
                    state.insert_ram_session_bounded(ram_key, sess);
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    if let Some(err_msg) = degraded_write_err {
        out_blocks.push(format!(
            "[WARN: Zero-Repeat persistence degraded to in-RAM session mode; disk save failed: {err_msg}]"
        ));
    }

    Ok(out_blocks.join("\n"))
}

fn is_forbidden_external_readonly_path(path: &Path, unrestricted_personal: bool) -> bool {
    if path.as_os_str().is_empty() {
        return true;
    }
    let canon =
        crate::security::canonicalize_with_missing_tail(path).unwrap_or_else(|| path.to_path_buf());
    if canon.parent().is_none() {
        return true;
    }
    let norm = crate::security::normalize_workspace_key(&canon);
    if norm.is_empty() || norm == "/" {
        return true;
    }
    let low = norm.to_ascii_lowercase();
    if unrestricted_personal {
        // On `--profile personal` impose zero user/config path restrictions; only guard infinite
        // kernel pseudo-filesystems that would hang unbounded readers.
        return low == "/proc"
            || low.starts_with("/proc/")
            || low == "/sys"
            || low.starts_with("/sys/")
            || low == "/dev"
            || low.starts_with("/dev/");
    }
    let home_norm = crate::security::normalize_workspace_key(&crate::hooks::user_home_dir());
    let home_low = home_norm.to_ascii_lowercase();
    if low == home_low
        || low == format!("{home_low}/.gemini")
        || low.starts_with(&format!("{home_low}/.gemini/libredb"))
        || low.starts_with(&format!("{home_low}/.gemini/config"))
        || low.starts_with(&format!("{home_low}/.gemini/database"))
        || low == "/etc"
        || low.starts_with("/etc/")
    {
        return true;
    }
    low == "/proc"
        || low.starts_with("/proc/")
        || low == "/sys"
        || low.starts_with("/sys/")
        || low == "/dev"
        || low.starts_with("/dev/")
        || low == "/run"
        || low.starts_with("/run/")
        || low.contains(":/windows/system32/config")
}

/// Strictly read-only external code inspection (`skeleton`, `fim`, `grep`) enabled ONLY when
/// unpinned and `mcp:allow_external_readonly = true` (set on `--profile personal`).
/// Never opens or creates `.agents/memory.ldb`.
fn try_external_readonly_code_action(
    action: &str,
    args: &Value,
    state: &McpServerState,
    raw_cwd_arg: Option<&str>,
    target_opt: Option<&str>,
    files_arr: &[String],
    slices_arr: &[FimSliceRequest],
    sym: Option<&str>,
    line: Option<usize>,
    pad: usize,
    want_json: bool,
) -> Option<Result<String, Box<dyn std::error::Error>>> {
    if !matches!(action, "skeleton" | "fim" | "grep") || state.pinned_workspace_root.is_some() {
        return None;
    }
    if !state
        .global_db
        .as_deref()
        .is_some_and(crate::security::is_mcp_external_readonly_allowed)
    {
        return None;
    }
    let unrestricted_personal =
        crate::security::is_unrestricted_personal_access(state.global_db.as_deref());
    let protected = state.custom_protected_paths(None);
    let base_dir_opt: Option<PathBuf> = raw_cwd_arg
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let resolve_ext = |raw_p: &str| -> Result<PathBuf, String> {
        let p = Path::new(raw_p.trim());
        let joined = if p.is_relative() {
            let Some(ref base) = base_dir_opt else {
                return Err(
                    "External read-only MCP access requires an absolute path or explicit 'cwd'"
                        .to_owned(),
                );
            };
            base.join(p)
        } else {
            p.to_path_buf()
        };
        let canon = crate::security::canonicalize_with_missing_tail(&joined).unwrap_or(joined);
        if is_forbidden_external_readonly_path(&canon, unrestricted_personal) {
            return Err(format!(
                "LibreDB MCP access denied for restricted system/control-plane path: {}",
                p.display()
            ));
        }
        if let Some(err) = crate::security::check_mcp_read_path_policy_with_options(
            &canon,
            &protected,
            unrestricted_personal,
        ) {
            return Err(err);
        }
        Ok(canon)
    };

    match action {
        "skeleton" => {
            let mut paths = Vec::new();
            if let Some(t) = target_opt.filter(|s| !s.trim().is_empty()) {
                match resolve_ext(t) {
                    Ok(p) => paths.push(p),
                    Err(e) => return Some(Err(e.into())),
                }
            }
            for f in files_arr {
                match resolve_ext(f) {
                    Ok(p) => {
                        if !paths.contains(&p) {
                            paths.push(p);
                        }
                    }
                    Err(e) => return Some(Err(e.into())),
                }
            }
            if paths.is_empty() {
                return None;
            }
            let mut blocks = Vec::with_capacity(paths.len());
            for rp in &paths {
                let raw_bytes = match read_bounded_source_file(rp) {
                    Ok(b) => b,
                    Err(e) => return Some(Err(e.into())),
                };
                let label = normalize_workspace_display_label(base_dir_opt.as_deref(), rp);
                let skel = FileSkeleton::extract_from_bytes(label, &raw_bytes);
                blocks.push(skel.render_compact(sym, sym.is_some()));
            }
            Some(Ok(blocks.join("\n")))
        }
        "fim" => {
            let mut reqs: Vec<FimSliceRequest> = Vec::new();
            if !slices_arr.is_empty() {
                reqs.extend_from_slice(slices_arr);
            } else if let Some(t) = target_opt.filter(|s| !s.trim().is_empty()) {
                reqs.push(FimSliceRequest {
                    target: t.to_owned(),
                    symbol: sym.map(ToOwned::to_owned),
                    line,
                    pad,
                });
            } else {
                return None;
            }
            if reqs.len() > MAX_BATCH_FIM_SLICES {
                return Some(Err(format!(
                    "Requested FIM slice batch ({}) exceeds maximum allowed ({MAX_BATCH_FIM_SLICES})",
                    reqs.len()
                )
                .into()));
            }
            let mut bundles: Vec<FimSliceBundle> = Vec::with_capacity(reqs.len());
            for mut req in reqs {
                if req.line.is_none() && req.symbol.is_none() {
                    let (stripped, ln_opt) = crate::split_path_and_line_suffix(&req.target);
                    if let Some(ln) = ln_opt {
                        if !Path::new(&req.target).exists() {
                            req.target = stripped.to_owned();
                            req.line = Some(ln);
                        }
                    }
                }
                let rp = match resolve_ext(&req.target) {
                    Ok(p) => p,
                    Err(e) => return Some(Err(e.into())),
                };
                let raw_bytes = match read_bounded_source_file(&rp) {
                    Ok(b) => b,
                    Err(e) => return Some(Err(e.into())),
                };
                let text = String::from_utf8_lossy(&raw_bytes);
                let lines: Vec<&str> = text.lines().collect();
                let total_lines = lines.len();
                let label = normalize_workspace_display_label(base_dir_opt.as_deref(), &rp);
                let skel = FileSkeleton::extract_from_bytes(label.clone(), &raw_bytes);
                let (win_start, win_end, matched_sym) = if let Some(ref sym_q) = req.symbol {
                    let q_low = sym_q.to_lowercase();
                    let Some(found) = skel
                        .symbols
                        .iter()
                        .find(|s| {
                            s.qualified_name().to_lowercase() == q_low
                                || s.name.to_lowercase() == q_low
                        })
                        .or_else(|| {
                            skel.symbols.iter().find(|s| {
                                s.qualified_name().to_lowercase().contains(&q_low)
                                    || s.name.to_lowercase().contains(&q_low)
                            })
                        })
                    else {
                        return Some(Err(format!(
                            "Symbol '{sym_q}' not found in external file '{}'",
                            rp.display()
                        )
                        .into()));
                    };
                    (
                        found.start_line.saturating_sub(req.pad).max(1),
                        (found.end_line + req.pad).min(total_lines.max(1)),
                        Some(found.qualified_name()),
                    )
                } else if let Some(ln) = req.line {
                    let c = ln.clamp(1, total_lines.max(1));
                    (
                        c.saturating_sub(req.pad).max(1),
                        (c + req.pad).min(total_lines.max(1)),
                        None,
                    )
                } else {
                    (1, total_lines.min(50).max(1), None)
                };
                let mut numbered = String::new();
                if total_lines > 0 && win_start <= win_end {
                    for ln in win_start..=win_end {
                        numbered.push_str(&format!("{ln:>5}: {}\n", lines[ln - 1]));
                    }
                }
                bundles.push(FimSliceBundle {
                    file_label: label,
                    target_symbol: matched_sym,
                    window_start_line: win_start,
                    window_end_line: win_end,
                    total_file_lines: total_lines,
                    slice_text: numbered,
                    callers: Vec::new(),
                    related_tests: Vec::new(),
                    implementors: Vec::new(),
                    governing_decisions: Vec::new(),
                    known_pitfalls: Vec::new(),
                });
            }
            let rendered = if want_json {
                if bundles.len() == 1 {
                    match serde_json::to_string_pretty(&bundles[0]) {
                        Ok(s) => s,
                        Err(e) => return Some(Err(e.into())),
                    }
                } else {
                    match serde_json::to_string_pretty(&bundles) {
                        Ok(s) => s,
                        Err(e) => return Some(Err(e.into())),
                    }
                }
            } else {
                format_fim_batch_compact(&bundles)
            };
            Some(Ok(rendered))
        }
        "grep" => run_external_readonly_grep_unlocked(
            args,
            raw_cwd_arg,
            target_opt,
            files_arr,
            sym,
            want_json,
            &protected,
            unrestricted_personal,
        ),
        _ => None,
    }
}

/// Lock-free external read-only `grep` helper usable both after releasing `shared_state` in
/// `try_dispatch_heavy_tool_unlocked` and from direct `dispatch_tool` calls.
#[allow(clippy::too_many_arguments)]
fn run_external_readonly_grep_unlocked(
    args: &Value,
    raw_cwd_arg: Option<&str>,
    target_opt: Option<&str>,
    files_arr: &[String],
    sym: Option<&str>,
    want_json: bool,
    protected: &[String],
    unrestricted_personal: bool,
) -> Option<Result<String, Box<dyn std::error::Error>>> {
    let base_dir_opt: Option<PathBuf> = raw_cwd_arg
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let resolve_ext = |raw_p: &str| -> Result<PathBuf, String> {
        let p = Path::new(raw_p.trim());
        let joined = if p.is_relative() {
            let Some(ref base) = base_dir_opt else {
                return Err(
                    "External read-only MCP access requires an absolute path or explicit 'cwd'"
                        .to_owned(),
                );
            };
            base.join(p)
        } else {
            p.to_path_buf()
        };
        let canon = crate::security::canonicalize_with_missing_tail(&joined).unwrap_or(joined);
        if is_forbidden_external_readonly_path(&canon, unrestricted_personal) {
            return Err(format!(
                "LibreDB MCP access denied for restricted system/control-plane path: {}",
                p.display()
            ));
        }
        if let Some(err) = crate::security::check_mcp_read_path_policy_with_options(
            &canon,
            protected,
            unrestricted_personal,
        ) {
            return Err(err);
        }
        Ok(canon)
    };

    let root_raw = base_dir_opt
        .as_deref()
        .map(|p| p.to_string_lossy().into_owned())
        .or_else(|| {
            args.get("subpath")
                .and_then(Value::as_str)
                .or_else(|| files_arr.first().map(String::as_str))
                .map(ToOwned::to_owned)
        })?;
    let ext_root = match resolve_ext(&root_raw) {
        Ok(p) => p,
        Err(e) => return Some(Err(e.into())),
    };
    if !ext_root.is_dir() {
        return None;
    }
    let pattern = target_opt.or(sym)?;
    let ext_list: Vec<String> = args
        .get("extensions")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let opts = WorkspaceGrepOptions {
        fixed_strings: args.get("fixed_strings").and_then(Value::as_bool).unwrap_or(false),
        ignore_case: args.get("ignore_case").and_then(Value::as_bool).unwrap_or(false),
        word_boundary: args.get("word_boundary").and_then(Value::as_bool).unwrap_or(false),
        max_matches: args.get("max_matches").and_then(Value::as_u64).unwrap_or(80) as usize,
        context_lines: args.get("context").and_then(Value::as_u64).unwrap_or(0) as usize,
        extensions: ext_list,
        include_symbols: false,
    };
    let mut report = match grep_workspace(&ext_root, None, pattern, None, &opts) {
        Ok(r) => r,
        Err(e) => return Some(Err(e.into())),
    };
    let prev_len = report.matches.len();
    report.matches.retain(|m| {
        let rp = ext_root.join(&m.file_path);
        !is_forbidden_external_readonly_path(&rp, unrestricted_personal)
            && crate::security::check_mcp_read_path_policy_with_options(
                &rp,
                protected,
                unrestricted_personal,
            )
            .is_none()
    });
    if report.matches.len() != prev_len {
        let uniq: std::collections::HashSet<&str> =
            report.matches.iter().map(|m| m.file_path.as_str()).collect();
        report.files_matched = uniq.len();
        report.total_matches = report.matches.len();
    }
    let rendered = if want_json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => s,
            Err(e) => return Some(Err(e.into())),
        }
    } else {
        format_grep_report_compact(&report)
    };
    Some(Ok(rendered))
}

/// Releases `shared_state` around heavy disk/git operations (`grep`, `diff`, `index`) so
/// concurrent IPC lifecycle hooks (`PreToolUse`, `PreInvocation`) never stall waiting for the
/// outer `McpServerState` mutex. Returns `None` to fall back to regular locked `dispatch_tool`.
pub(super) fn try_dispatch_heavy_tool_unlocked(
    name: &str,
    args: &Value,
    shared_state: &parking_lot::Mutex<McpServerState>,
) -> Option<Result<String, Box<dyn std::error::Error>>> {
    if name != "libredb_code" {
        return None;
    }
    let action = args.get("action").and_then(Value::as_str).unwrap_or("");
    if !matches!(action, "grep" | "diff" | "index") {
        return None;
    }

    let raw_cwd_arg = args.get("cwd").and_then(Value::as_str);
    let target_opt = args.get("target").and_then(Value::as_str);
    let cid_arg = args.get("cid").and_then(Value::as_str);
    let files_arr: Vec<String> = args
        .get("files")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let sym = args.get("symbol").and_then(Value::as_str);
    let want_json = args
        .get("format")
        .and_then(Value::as_str)
        .is_some_and(|f| f.eq_ignore_ascii_case("json"));
    let first_file_hint = if action == "grep" {
        args.get("subpath")
            .and_then(Value::as_str)
            .or_else(|| files_arr.first().map(String::as_str))
    } else {
        target_opt.or_else(|| files_arr.first().map(String::as_str))
    };

    // Short critical section: authorize workspace, clone `Arc<LibreDb>`, and collect boundary metadata.
    let (
        ws_root,
        containment_root,
        proj_db,
        global_db_opt,
        protected_paths,
        nested_children,
        ws_root_str,
    ) = {
        let mut st = shared_state.lock();
        let allow_ws_infer = matches!(action, "grep" | "diff");
        let Ok((ws_root, containment_root)) = st.resolve_authorized_code_workspace_with_cid(
            raw_cwd_arg,
            first_file_hint,
            cid_arg,
            allow_ws_infer,
        ) else {
            if action == "grep"
                && st.pinned_workspace_root.is_none()
                && st
                    .global_db
                    .as_deref()
                    .is_some_and(crate::security::is_mcp_external_readonly_allowed)
            {
                let protected = st.custom_protected_paths(None);
                let unrestricted =
                    crate::security::is_unrestricted_personal_access(st.global_db.as_deref());
                drop(st);
                return run_external_readonly_grep_unlocked(
                    args,
                    raw_cwd_arg,
                    target_opt,
                    &files_arr,
                    sym,
                    want_json,
                    &protected,
                    unrestricted,
                );
            }
            return None;
        };
        let ws_root_str = ws_root.to_string_lossy().into_owned();
        let proj_db = match st.resolve_brain_mut(Some(&ws_root_str), cid_arg, false) {
            Ok(brain) => Arc::clone(brain.project_db()),
            Err(_) => return None,
        };
        if st.is_quarantined_db(&proj_db) {
            return None;
        }
        if let Some(cid) = cid_arg {
            if proj_db
                .path()
                .is_some_and(|p| p.ends_with(Path::new(".agents").join("memory.ldb")))
            {
                st.record_verified_cid_workspace(cid, &ws_root);
            }
        }
        let protected_paths = st.custom_protected_paths(Some(&proj_db));
        let nested_children = st.collect_nested_child_workspaces(&ws_root);
        let global_db_opt = st.global_db.clone();
        (
            ws_root,
            containment_root,
            proj_db,
            global_db_opt,
            protected_paths,
            nested_children,
            ws_root_str,
        )
    };
    // `shared_state` lock is NOW RELEASED for the entire heavy I/O / Git / indexing execution!

    let expected_norm = crate::security::normalize_workspace_key(&ws_root);
    let nested_children_norm: Vec<(String, PathBuf)> = nested_children
        .iter()
        .map(|p| (crate::security::normalize_workspace_key(p), p.clone()))
        .collect();
    let resolve_rel = |raw_p: &str| -> PathBuf {
        let tp = Path::new(raw_p);
        if tp.is_relative() {
            containment_root.join(tp)
        } else {
            tp.to_path_buf()
        }
    };
    let unrestricted_personal =
        crate::security::is_unrestricted_personal_access(global_db_opt.as_deref());
    let check_target_access = |p: &Path| -> Result<(), String> {
        if let Some(err) = crate::security::check_mcp_read_path_policy_with_options(
            p,
            &protected_paths,
            unrestricted_personal,
        ) {
            return Err(err);
        }
        if let Some(err) = crate::security::check_mcp_workspace_containment(p, &containment_root) {
            return Err(err);
        }
        if let Some(err) = crate::security::check_mcp_workspace_containment(p, &ws_root) {
            return Err(err);
        }
        Ok(())
    };

    match action {
        "grep" => {
            if let Err(e) = check_target_access(&ws_root) {
                return Some(Err(e.into()));
            }
            let Some(pattern) = target_opt.or(sym) else {
                return Some(Err("Missing 'target' search pattern for action='grep'".into()));
            };
            let sub_rp = if let Some(sub) = args
                .get("subpath")
                .and_then(Value::as_str)
                .or_else(|| files_arr.first().map(String::as_str))
            {
                let rp = resolve_rel(sub);
                if let Err(e) = check_target_access(&rp) {
                    return Some(Err(e.into()));
                }
                if let Err(e) = McpServerState::verify_target_belongs_to_workspace_with_children(
                    &rp,
                    &ws_root,
                    &expected_norm,
                    &nested_children_norm,
                ) {
                    return Some(Err(e.into()));
                }
                Some(rp)
            } else {
                None
            };
            let ext_list: Vec<String> = args
                .get("extensions")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let opts = WorkspaceGrepOptions {
                fixed_strings: args.get("fixed_strings").and_then(Value::as_bool).unwrap_or(false),
                ignore_case: args.get("ignore_case").and_then(Value::as_bool).unwrap_or(false),
                word_boundary: args.get("word_boundary").and_then(Value::as_bool).unwrap_or(false),
                max_matches: args.get("max_matches").and_then(Value::as_u64).unwrap_or(80) as usize,
                context_lines: args.get("context").and_then(Value::as_u64).unwrap_or(0) as usize,
                extensions: ext_list,
                include_symbols: true,
            };
            let mut report = match grep_workspace(&ws_root, sub_rp.as_deref(), pattern, Some(&proj_db), &opts) {
                Ok(r) => r,
                Err(e) => return Some(Err(e.into())),
            };
            let prev_len = report.matches.len();
            report.matches.retain(|m| {
                let rp = resolve_rel(&m.file_path);
                check_target_access(&rp).is_ok()
                    && McpServerState::verify_target_belongs_to_workspace_with_children(
                        &rp,
                        &ws_root,
                        &expected_norm,
                        &nested_children_norm,
                    )
                    .is_ok()
            });
            if report.matches.len() != prev_len {
                let uniq: std::collections::HashSet<&str> =
                    report.matches.iter().map(|m| m.file_path.as_str()).collect();
                report.files_matched = uniq.len();
                report.total_matches = report.matches.len();
            }
            let rendered = if want_json {
                match serde_json::to_string_pretty(&report) {
                    Ok(s) => s,
                    Err(e) => return Some(Err(e.into())),
                }
            } else {
                format_grep_report_compact(&report)
            };
            let emitted_tok = ((rendered.len() + 3) / 4) as u64;
            let baseline_tok = ((report.files_matched.max(1) * 320)
                .max(report.files_searched * 18)) as u64;
            record_workspace_event(
                &ws_root,
                TelemetryEvent::Impact {
                    baseline_tokens: baseline_tok.max(emitted_tok),
                    emitted_tokens: emitted_tok,
                },
            );
            Some(Ok(rendered))
        }
        "diff" => {
            if let Err(e) = check_target_access(&ws_root) {
                return Some(Err(e.into()));
            }
            if !crate::security::is_safe_auto_git_dir(global_db_opt.as_deref(), &ws_root) {
                return Some(Err(
                    "LibreDB MCP access denied: workspace is not a trusted Git directory for action='diff'"
                        .into(),
                ));
            }
            let mut raw_subs: Vec<String> = Vec::new();
            if let Some(sub) = args
                .get("subpath")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                raw_subs.push(sub.trim().to_owned());
            }
            for f in &files_arr {
                if !f.trim().is_empty() {
                    raw_subs.push(f.trim().to_owned());
                }
            }
            if raw_subs.is_empty() {
                if let Some(t) = target_opt.filter(|s| !s.trim().is_empty()) {
                    raw_subs.push(t.trim().to_owned());
                }
            }
            let canon_ws = crate::security::canonicalize_with_missing_tail(&ws_root)
                .unwrap_or_else(|| ws_root.clone());
            let mut validated_subs: Vec<String> = Vec::new();
            for raw_sub in &raw_subs {
                let rp = resolve_rel(raw_sub);
                if let Err(e) = check_target_access(&rp) {
                    return Some(Err(e.into()));
                }
                if let Err(e) = McpServerState::verify_target_belongs_to_workspace_with_children(
                    &rp,
                    &ws_root,
                    &expected_norm,
                    &nested_children_norm,
                ) {
                    return Some(Err(e.into()));
                }
                let canon_rp = crate::security::canonicalize_with_missing_tail(&rp)
                    .unwrap_or_else(|| rp.clone());
                let rel = match canon_rp
                    .strip_prefix(&canon_ws)
                    .or_else(|_| rp.strip_prefix(&ws_root))
                {
                    Ok(r) => r,
                    Err(_) => {
                        return Some(Err(format!(
                            "LibreDB MCP access denied: diff subpath '{raw_sub}' escapes workspace"
                        )
                        .into()));
                    }
                };
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if !rel_str.is_empty() && !validated_subs.iter().any(|x| x == &rel_str) {
                    validated_subs.push(rel_str);
                }
            }
            let max_lines = args
                .get("max_lines")
                .and_then(Value::as_u64)
                .map(|n| n as usize)
                .unwrap_or(crate::output_fold::DEFAULT_DIFF_MAX_LINES);
            let context_lines = args
                .get("context")
                .and_then(Value::as_u64)
                .map(|n| n as usize)
                .unwrap_or(1);
            let opts = crate::output_fold::CompactDiffOptions {
                staged: args.get("staged").and_then(Value::as_bool).unwrap_or(false),
                git_ref: args.get("git_ref").and_then(Value::as_str).map(ToOwned::to_owned),
                subpaths: validated_subs,
                max_lines,
                context_lines,
                include_symbols: true,
            };
            let report = match crate::output_fold::compute_compact_git_diff(
                &ws_root,
                &opts,
                &protected_paths,
            ) {
                Ok(r) => r,
                Err(e) => return Some(Err(e.into())),
            };
            let rendered = if want_json {
                match serde_json::to_string_pretty(&report) {
                    Ok(s) => s,
                    Err(e) => return Some(Err(e.into())),
                }
            } else {
                crate::output_fold::format_diff_report_compact(&report, opts.max_lines)
            };
            let emitted_tok = ((rendered.len() + 3) / 4) as u64;
            let baseline_tok = ((report.raw_diff_bytes.saturating_add(3)) / 4) as u64;
            record_workspace_event(
                &ws_root,
                TelemetryEvent::OutputFold {
                    baseline_tokens: baseline_tok.max(emitted_tok),
                    emitted_tokens: emitted_tok,
                },
            );
            Some(Ok(rendered))
        }
        "index" => {
            let Some(target) = target_opt else {
                return Some(Err("Missing target".into()));
            };
            let resolved_target = resolve_rel(target);
            if let Err(e) = check_target_access(&resolved_target) {
                return Some(Err(e.into()));
            }
            if let Err(e) = McpServerState::verify_target_belongs_to_workspace_with_children(
                &resolved_target,
                &ws_root,
                &expected_norm,
                &nested_children_norm,
            ) {
                return Some(Err(e.into()));
            }
            let lock_root = super::authz::resolve_canonical_workspace_lock_root(&proj_db, &ws_root);
            let _idx_lock = match global_db_opt
                .as_deref()
                .filter(|_| !crate::security::is_private_brain_workspace(&lock_root))
            {
                Some(gdb) => match crate::security::WorkspaceTrustLockGuard::acquire(gdb, &lock_root)
                {
                    Ok(g) => Some(g),
                    Err(e) => return Some(Err(e.into())),
                },
                None => None,
            };
            let rep = match libredb_cognitive::index_workspace_with_exclusions(
                &proj_db,
                &resolved_target,
                false,
                &nested_children,
            ) {
                Ok(r) => r,
                Err(e) => return Some(Err(e.into())),
            };
            if !rep.fast_path_hit
                || proj_db
                    .get_by_key(NodeKind::Generic, "sys::index_snapshot")
                    .is_err()
            {
                if let Ok(mut cog) = CognitiveEngine::open_db(Arc::clone(&proj_db)) {
                    let _ = cog.save_index_snapshot();
                }
            }
            drop(_idx_lock);
            {
                let mut st = shared_state.lock();
                if let Ok(brain) = st.resolve_brain_mut(Some(&ws_root_str), cid_arg, false) {
                    let _ = brain.refresh_if_needed();
                }
            }
            Some(serde_json::to_string_pretty(&rep).map_err(|e| e.into()))
        }
        _ => None,
    }
}

pub(super) fn dispatch_tool(
    name: &str,
    args: &Value,
    state: &mut McpServerState,
) -> Result<String, Box<dyn std::error::Error>> {
    let cwd_hint = args
        .get("cwd")
        .and_then(Value::as_str)
        .or_else(|| args.get("file_path").and_then(Value::as_str))
        .or_else(|| args.get("target").and_then(Value::as_str));
    let cid_arg = args.get("cid").and_then(Value::as_str);

    match name {
        "libredb_pulse" => {
            let query = args.get("query").and_then(Value::as_str).unwrap_or("");
            let budget = args.get("budget").and_then(Value::as_u64).unwrap_or(600) as u32;
            let mut req = PulseRequest::new(query, budget);
            let requested_ws_dir = args
                .get("cwd")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .or_else(|| state.pinned_workspace_root.clone())
                .filter(|ws| !crate::security::is_private_brain_workspace(ws));
            if let Some(err) = args.get("error").and_then(Value::as_str) {
                req.error_context = Some(err.to_owned());
            }

            let q_key = canonical_brain_cache_key(
                &default_libredb_home().join("quarantined_workspace.ldb"),
            );
            let brain = state.resolve_brain_mut(cwd_hint, cid_arg, false)?;
            let is_quarantined = brain
                .project_db()
                .path()
                .is_some_and(|p| canonical_brain_cache_key(p) == q_key);
            if !is_quarantined {
                req.workspace_dir = requested_ws_dir;
            }
            if let Some(cid) = cid_arg {
                req.conversation_id = Some(cid.to_owned());
                let tp_opt = infer_antigravity_transcript_path(cid);
                if let Some(tp) = tp_opt {
                    if tp.exists() {
                        req.epoch = sync_transcript_epoch(brain.project_db(), cid, &tp)?;
                    }
                }
            }

            let resp = brain.pulse(&req)?;
            let pulse_ws_dir = req.workspace_dir.clone();
            let proj_is_real_ws = !is_quarantined
                && brain
                    .project_db()
                    .path()
                    .is_some_and(|p| p.ends_with(Path::new(".agents").join("memory.ldb")));
            if proj_is_real_ws {
                if let (Some(cid), Some(ref ws)) = (cid_arg, &pulse_ws_dir) {
                    state.record_verified_cid_workspace(cid, ws);
                }
            }
            let formatted = resp.format_compact();
            let emitted_tok = ((formatted.len() + 3) / 4) as u64;
            let baseline_tok = (resp.candidate_pool_tokens as u64)
                .max(emitted_tok.saturating_add(resp.tokens_saved_by_delta as u64))
                .max((resp.tokens_emitted + resp.tokens_saved_by_delta) as u64);
            let evt = TelemetryEvent::Pulse {
                baseline_tokens: baseline_tok,
                emitted_tokens: emitted_tok,
            };
            if let Some(ref ws) = pulse_ws_dir {
                record_workspace_event(ws, evt);
            } else {
                record_event(evt);
            }
            Ok(formatted)
        }
        "libredb_code" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("skeleton");
            let raw_cwd_arg = args.get("cwd").and_then(Value::as_str);
            let target_opt = args.get("target").and_then(Value::as_str);
            if matches!(action, "backup" | "restore" | "migrate" | "read") {
                state.sync_global_db_or_purge()?;
                let want_json = args
                    .get("format")
                    .and_then(Value::as_str)
                    .is_some_and(|f| f.eq_ignore_ascii_case("json"));
                let instance_flag = args.get("instance").and_then(Value::as_bool).unwrap_or(false);
                let all_flag = args.get("all").and_then(Value::as_bool).unwrap_or(false);
                let protected = state.custom_protected_paths(None);

                if instance_flag || all_flag {
                    return Err(
                        "LibreDB MCP access denied: '--instance' and '--all' backup/restore operations decrypt or replace global credentials and system rules; run 'libredb backup' or 'libredb restore' via the CLI instead."
                            .into(),
                    );
                }

                if let Some(ref pin_root) = state.pinned_workspace_root {
                    if let Some(raw_c) = raw_cwd_arg.filter(|s| !s.trim().is_empty()) {
                        let c_path = Path::new(raw_c);
                        let abs_c = if c_path.is_relative() {
                            pin_root.join(c_path)
                        } else {
                            c_path.to_path_buf()
                        };
                        let canon_c = crate::security::canonicalize_with_missing_tail(&abs_c)
                            .unwrap_or(abs_c);
                        if let Some(err) =
                            crate::security::check_mcp_workspace_containment(&canon_c, pin_root)
                        {
                            return Err(err.into());
                        }
                    }
                }

                match action {
                    "backup" => {
                        let project_dir = if cid_arg.is_none() {
                            let cand_ws = raw_cwd_arg
                                .filter(|s| !s.trim().is_empty())
                                .map(PathBuf::from)
                                .or_else(|| state.pinned_workspace_root.clone())
                                .unwrap_or_else(|| state.default_project_path.clone());
                            let ws_root = state.authorize_mcp_workspace_path(&cand_ws, false)?;
                            Some(ws_root)
                        } else {
                            None
                        };
                        let base_for_rel = project_dir
                            .as_deref()
                            .or(state.pinned_workspace_root.as_deref())
                            .unwrap_or(&state.default_project_path);
                        let dest = args
                            .get("destination")
                            .and_then(Value::as_str)
                            .or(target_opt)
                            .filter(|s| !s.trim().is_empty())
                            .map(|raw| {
                                let p = Path::new(raw);
                                if p.is_relative() {
                                    base_for_rel.join(p)
                                } else {
                                    p.to_path_buf()
                                }
                            });
                        let unrestricted_personal =
                            crate::security::is_unrestricted_personal_access(
                                state.global_db.as_deref(),
                            );
                        if let Some(ref d) = dest {
                            if let Some(err) =
                                crate::security::check_mcp_read_path_policy_with_options(
                                    d,
                                    &protected,
                                    unrestricted_personal,
                                )
                            {
                                return Err(err.into());
                            }
                            if let Some(err) =
                                crate::security::check_tool_write_path_policy_with_options(
                                    &d.to_string_lossy(),
                                    None,
                                    &protected,
                                    unrestricted_personal,
                                )
                            {
                                return Err(err.into());
                            }
                        }
                        let opts = crate::security::BackupOptions {
                            destination: dest,
                            project_dir,
                            cid: cid_arg.map(str::to_owned),
                            instance: false,
                            all: false,
                            global_path: state.global_path.clone(),
                            allow_prompt: false,
                        };
                        let rep = crate::security::execute_backup_command(&opts)?;
                        return if want_json {
                            Ok(serde_json::to_string_pretty(&rep)?)
                        } else {
                            Ok(format!(
                                "[WARN] {}\n[OK] Portable {} backup written to '{}' (instance={}, telemetry={}, chat={}, projects={}, decrypted_secrets={}, total_capsules={})",
                                rep.unencrypted_warning,
                                rep.scope,
                                rep.destination,
                                rep.instance_exported,
                                rep.telemetry_exported,
                                rep.chat_exported,
                                rep.projects_exported.len(),
                                rep.secrets_decrypted,
                                rep.total_capsules
                            ))
                        };
                    }
                    "restore" => {
                        let raw_src = args
                            .get("source")
                            .and_then(Value::as_str)
                            .or(target_opt)
                            .filter(|s| !s.trim().is_empty())
                            .ok_or("Missing 'source' backup path for action='restore'")?;
                        let cand_ws = raw_cwd_arg
                            .filter(|s| !s.trim().is_empty())
                            .map(PathBuf::from)
                            .or_else(|| state.pinned_workspace_root.clone())
                            .unwrap_or_else(|| state.default_project_path.clone());
                        let ws_root =
                            state.authorize_mcp_workspace_path_ext(&cand_ws, false, false)?;
                        let src_path = {
                            let p = Path::new(raw_src);
                            if p.is_relative() {
                                ws_root.join(p)
                            } else {
                                p.to_path_buf()
                            }
                        };
                        let unrestricted_personal =
                            crate::security::is_unrestricted_personal_access(
                                state.global_db.as_deref(),
                            );
                        if let Some(err) =
                            crate::security::check_mcp_read_path_policy_with_options(
                                &src_path,
                                &protected,
                                unrestricted_personal,
                            )
                        {
                            return Err(err.into());
                        }
                        let opts = crate::security::RestoreOptions {
                            source: src_path,
                            project_dir: Some(ws_root),
                            instance: false,
                            all: false,
                            global_path: state.global_path.clone(),
                        };
                        let rep = crate::security::execute_restore_command(&opts)?;
                        state.brains.clear();
                        state.ram_session_fallback.clear();
                        state.sync_global_db_or_purge()?;
                        return if want_json {
                            Ok(serde_json::to_string_pretty(&rep)?)
                        } else {
                            Ok(format!(
                                "[OK] Restored {} backup from '{}' (instance={}, telemetry={}, projects_restored={}, skipped_missing={}, reencrypted_secrets={})",
                                rep.scope,
                                rep.source,
                                rep.instance_restored,
                                rep.telemetry_restored,
                                rep.projects_restored.len(),
                                rep.projects_skipped_missing_dir.len(),
                                rep.secrets_reencrypted
                            ))
                        };
                    }
                    "migrate" => {
                        let move_to_arg = args
                            .get("move_to")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        let summary_arg = args
                            .get("summary")
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let cand_ws = move_to_arg
                            .or(raw_cwd_arg)
                            .filter(|s| !s.trim().is_empty())
                            .map(PathBuf::from)
                            .or_else(|| state.pinned_workspace_root.clone())
                            .unwrap_or_else(|| state.default_project_path.clone());
                        let ws_root =
                            state.authorize_mcp_workspace_path_ext(&cand_ws, false, false)?;
                        let source = args
                            .get("source")
                            .and_then(Value::as_str)
                            .or(target_opt)
                            .filter(|s| !s.trim().is_empty())
                            .map(|raw| {
                                let p = Path::new(raw);
                                if p.is_relative() {
                                    ws_root.join(p)
                                } else {
                                    p.to_path_buf()
                                }
                            });
                        let unrestricted_personal =
                            crate::security::is_unrestricted_personal_access(
                                state.global_db.as_deref(),
                            );
                        if let Some(ref sp) = source {
                            if let Some(err) =
                                crate::security::check_mcp_read_path_policy_with_options(
                                    sp,
                                    &protected,
                                    unrestricted_personal,
                                )
                            {
                                return Err(err.into());
                            }
                        }
                        let from_path = args
                            .get("from_path")
                            .and_then(Value::as_str)
                            .filter(|s| !s.trim().is_empty())
                            .map(PathBuf::from);
                        if let Some(ref fp) = from_path {
                            if let Some(err) =
                                crate::security::check_mcp_read_path_policy_with_options(
                                    fp,
                                    &protected,
                                    unrestricted_personal,
                                )
                            {
                                return Err(err.into());
                            }
                        }
                        let include_artifacts = args
                            .get("include_artifacts")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let effective_cid = cid_arg.map(str::to_owned).or_else(|| {
                            if move_to_arg.is_some() && from_path.is_none() {
                                std::env::var("ANTIGRAVITY_CONVERSATION_ID")
                                    .ok()
                                    .map(|s| s.trim().to_owned())
                                    .filter(|s| !s.is_empty())
                            } else {
                                None
                            }
                        });
                        let opts = crate::security::MigrateOptions {
                            source,
                            cid: effective_cid,
                            target_project: Some(ws_root),
                            from_path,
                            include_artifacts,
                            summary: summary_arg,
                            global_path: state.global_path.clone(),
                        };
                        let rep = crate::security::execute_migrate_command(&opts)?;
                        state.brains.clear();
                        state.ram_session_fallback.clear();
                        state.sync_global_db_or_purge()?;
                        return if want_json {
                            Ok(serde_json::to_string_pretty(&rep)?)
                        } else {
                            Ok(format!(
                                "[OK] Migration ({}) completed for '{}' (nodes_merged={}, synapses_merged={}, skipped_older={}, artifacts_copied={}, summary_written={}, legacy_cleaned={})",
                                rep.mode,
                                rep.target_project,
                                rep.nodes_merged,
                                rep.synapses_merged,
                                rep.nodes_skipped_older,
                                rep.artifacts_copied,
                                rep.summary_written,
                                rep.legacy_brain_db_cleaned
                            ))
                        };
                    }
                    "read" => {
                        let show_secrets = args
                            .get("show_secrets")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        if show_secrets {
                            return Err(
                                "LibreDB MCP access denied: 'show_secrets' is disabled over MCP to keep credentials out of model context; run 'libredb read --show-secrets' in a local terminal instead."
                                    .into(),
                            );
                        }
                        let raw_target = target_opt
                            .or_else(|| args.get("source").and_then(Value::as_str))
                            .filter(|s| !s.trim().is_empty())
                            .ok_or("Missing 'target' path or directory for action='read'")?;
                        let base_dir = state
                            .pinned_workspace_root
                            .as_deref()
                            .unwrap_or(&state.default_project_path);
                        let resolved_target = {
                            let p = Path::new(raw_target);
                            if p.is_relative() {
                                base_dir.join(p)
                            } else {
                                p.to_path_buf()
                            }
                        };
                        let unrestricted_personal =
                            crate::security::is_unrestricted_personal_access(
                                state.global_db.as_deref(),
                            );
                        if let Some(err) =
                            crate::security::check_mcp_read_path_policy_with_options(
                                &resolved_target,
                                &protected,
                                unrestricted_personal,
                            )
                        {
                            return Err(err.into());
                        }
                        if !unrestricted_personal
                            && crate::security::is_forbidden_mcp_workspace_root(&resolved_target)
                        {
                            return Err(format!(
                                "LibreDB MCP access denied: reading control-plane or broad root '{}' is forbidden.",
                                resolved_target.display()
                            )
                            .into());
                        }
                        if let Some(ref pin_root) = state.pinned_workspace_root {
                            let canon_t = crate::security::canonicalize_with_missing_tail(
                                &resolved_target,
                            )
                            .unwrap_or_else(|| resolved_target.clone());
                            if let Some(err) =
                                crate::security::check_mcp_workspace_containment(&canon_t, pin_root)
                            {
                                return Err(err.into());
                            }
                        }
                        let opts = crate::security::ReadLdbOptions {
                            target: resolved_target,
                            query: args
                                .get("query")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                            show_secrets: false,
                            global_path: state.global_path.clone(),
                        };
                        let rep = crate::security::execute_read_ldb_command(&opts)?;
                        return if want_json {
                            Ok(serde_json::to_string_pretty(&rep)?)
                        } else {
                            Ok(crate::security::format_read_ldb_report(&rep))
                        };
                    }
                    _ => {}
                }
            }
            if action == "savings" {
                let days_opt: Option<u32> = match args.get("days") {
                    None | Some(Value::Null) => None,
                    Some(v) => {
                        let Some(raw_d) = v.as_u64() else {
                            return Err(format!(
                                "Invalid 'days' parameter: expected integer in 0..={MAX_SAVINGS_DAYS}"
                            )
                            .into());
                        };
                        if raw_d > MAX_SAVINGS_DAYS {
                            return Err(format!(
                                "Requested 'days' ({raw_d}) exceeds maximum allowed window ({MAX_SAVINGS_DAYS} days)"
                            )
                            .into());
                        }
                        Some(raw_d as u32)
                    }
                };

                // Enforce the exact same server-side workspace authorization boundary as all other
                // `libredb_code` actions (`resolve_authorized_code_workspace` + quarantine check),
                // unless an unpinned host explicitly opted into `mcp:allow_global_savings=true` with `cwd="*"`.
                let proj_filter: Option<PathBuf> = if raw_cwd_arg.map(str::trim) == Some("*") {
                    state.sync_global_db_or_purge()?;
                    if state.pinned_workspace_root.is_some()
                        || !crate::security::load_bool_config(
                            state.global_db.as_deref(),
                            None,
                            "mcp:allow_global_savings",
                            false,
                        )
                    {
                        return Err(
                            "LibreDB MCP access denied: global cross-workspace savings ('cwd=\"*\"') is disabled by policy; pass an authorized workspace 'cwd' or use the local 'libredb savings' CLI."
                                .into(),
                        );
                    }
                    None
                } else {
                    let (ws_root, _containment_root) = state.resolve_authorized_code_workspace(
                        raw_cwd_arg,
                        target_opt,
                        true,
                    )?;
                    let ws_root_str = ws_root.to_string_lossy().into_owned();
                    let proj_db = {
                        let brain = state.resolve_brain_mut(Some(&ws_root_str), cid_arg, false)?;
                        Arc::clone(brain.project_db())
                    };
                    if state.is_quarantined_db(&proj_db) {
                        return Err(format!(
                            "LibreDB MCP access denied: workspace '{}' is quarantined; run 'libredb trust' in a terminal first.",
                            ws_root.display()
                        )
                        .into());
                    }
                    Some(ws_root)
                };

                let opts = SavingsQueryOptions {
                    today_only: days_opt == Some(0),
                    days: days_opt.filter(|&d| d > 0),
                    cid_filter: cid_arg,
                    project_filter: proj_filter.as_deref(),
                    custom_brain_dir: None,
                    custom_telemetry_ldb: None,
                };
                let rep = build_savings_report(&opts);
                let want_json = args
                    .get("format")
                    .and_then(Value::as_str)
                    .is_some_and(|f| f.eq_ignore_ascii_case("json"));
                return if want_json {
                    Ok(serde_json::to_string_pretty(&rep)?)
                } else {
                    Ok(format_savings_report(&rep))
                };
            }
            let files_arr: Vec<String> = args
                .get("files")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let symbols_arr: Vec<String> = args
                .get("symbols")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let pad = args.get("pad").and_then(Value::as_u64).unwrap_or(12) as usize;
            let slices_arr: Vec<FimSliceRequest> = match args.get("slices") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Array(arr)) => {
                    let mut parsed = Vec::with_capacity(arr.len());
                    for item in arr {
                        let t = item
                            .get("target")
                            .or_else(|| item.get("file"))
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .ok_or("Each item in 'slices' must specify a non-empty 'target' file path")?;
                        let s = item
                            .get("symbol")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|v| !v.is_empty())
                            .map(ToOwned::to_owned);
                        let l = item.get("line").and_then(Value::as_u64).map(|n| n as usize);
                        let p = item
                            .get("pad")
                            .and_then(Value::as_u64)
                            .map_or(pad, |n| n as usize);
                        parsed.push(FimSliceRequest {
                            target: t.to_owned(),
                            symbol: s,
                            line: l,
                            pad: p,
                        });
                    }
                    parsed
                }
                Some(_) => return Err("Invalid 'slices' parameter: expected array of slice objects".into()),
            };
            let first_file_hint = if action == "grep" {
                args.get("subpath")
                    .and_then(Value::as_str)
                    .or_else(|| files_arr.first().map(String::as_str))
            } else {
                target_opt
                    .or_else(|| files_arr.first().map(String::as_str))
                    .or_else(|| slices_arr.first().map(|s| s.target.as_str()))
            };
            let sym = args.get("symbol").and_then(Value::as_str);
            let line = args.get("line").and_then(Value::as_u64).map(|n| n as usize);
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            let want_json = args
                .get("format")
                .and_then(Value::as_str)
                .is_some_and(|f| f.eq_ignore_ascii_case("json"));

            let allow_ws_infer = matches!(action, "impact" | "locate" | "grep" | "diff")
                || (action == "fim"
                    && first_file_hint.is_none()
                    && (sym.is_some() || !symbols_arr.is_empty()));
            let (ws_root, containment_root) = match state.resolve_authorized_code_workspace_with_cid(
                raw_cwd_arg,
                first_file_hint,
                cid_arg,
                allow_ws_infer,
            ) {
                Ok(pair) => pair,
                Err(auth_err) => {
                    if let Some(ext_res) = try_external_readonly_code_action(
                        action,
                        args,
                        state,
                        raw_cwd_arg,
                        target_opt,
                        &files_arr,
                        &slices_arr,
                        sym,
                        line,
                        pad,
                        want_json,
                    ) {
                        return ext_res;
                    }
                    return Err(auth_err.into());
                }
            };
            let ws_root_str = ws_root.to_string_lossy().into_owned();
            let proj_db = {
                let brain = state.resolve_brain_mut(Some(&ws_root_str), cid_arg, false)?;
                Arc::clone(brain.project_db())
            };
            if state.is_quarantined_db(&proj_db) {
                return Err(format!(
                    "LibreDB MCP access denied: workspace '{}' is quarantined; run 'libredb trust' in a terminal first.",
                    ws_root.display()
                )
                .into());
            }
            if let Some(cid) = cid_arg {
                if proj_db
                    .path()
                    .is_some_and(|p| p.ends_with(Path::new(".agents").join("memory.ldb")))
                {
                    state.record_verified_cid_workspace(cid, &ws_root);
                }
            }
            let expected_ws_norm = crate::security::normalize_workspace_key(&ws_root);
            let nested_children_norm: Vec<(String, PathBuf)> = state
                .collect_nested_child_workspaces(&ws_root)
                .into_iter()
                .map(|p| (crate::security::normalize_workspace_key(&p), p))
                .collect();
            let protected_paths = state.custom_protected_paths(Some(&proj_db));
            let resolve_rel = |raw_p: &str| -> PathBuf {
                let tp = Path::new(raw_p);
                if tp.is_relative() {
                    containment_root.join(tp)
                } else {
                    tp.to_path_buf()
                }
            };
            let unrestricted_personal =
                crate::security::is_unrestricted_personal_access(state.global_db.as_deref());
            let check_target_access = |p: &Path| -> Result<(), String> {
                if let Some(err) = crate::security::check_mcp_read_path_policy_with_options(
                    p,
                    &protected_paths,
                    unrestricted_personal,
                )
                {
                    return Err(err);
                }
                if let Some(err) =
                    crate::security::check_mcp_workspace_containment(p, &containment_root)
                {
                    return Err(err);
                }
                if let Some(err) = crate::security::check_mcp_workspace_containment(p, &ws_root) {
                    return Err(err);
                }
                Ok(())
            };
            let collect_symbol_queries = || -> Result<Vec<String>, String> {
                let mut queries: Vec<String> = Vec::new();
                let mut push_unique = |raw: &str| {
                    let t = raw.trim();
                    if !t.is_empty() && !queries.iter().any(|q| q == t) {
                        queries.push(t.to_owned());
                    }
                };
                if let Some(t) = target_opt {
                    if symbols_arr.is_empty() && t.contains(',') && !t.contains('(') {
                        for part in t.split(',') {
                            push_unique(part);
                        }
                    } else {
                        push_unique(t);
                    }
                }
                if let Some(s) = sym {
                    push_unique(s);
                }
                for s in &symbols_arr {
                    push_unique(s);
                }
                if queries.is_empty() {
                    return Err(format!(
                        "Missing 'target' or 'symbols' for action='{action}'"
                    ));
                }
                if queries.len() > MAX_BATCH_SYMBOL_QUERIES {
                    return Err(format!(
                        "Requested symbol batch ({}) exceeds maximum allowed ({MAX_BATCH_SYMBOL_QUERIES})",
                        queries.len()
                    ));
                }
                Ok(queries)
            };

            match action {
                "skeleton" => {
                    let mut requested_paths: Vec<PathBuf> = Vec::new();
                    if let Some(t) = target_opt {
                        if !t.trim().is_empty() {
                            requested_paths.push(resolve_rel(t));
                        }
                    }
                    for f in &files_arr {
                        let rp = resolve_rel(f);
                        if !requested_paths.contains(&rp) {
                            requested_paths.push(rp);
                        }
                    }
                    if requested_paths.is_empty() {
                        return Err("Missing 'target' or 'files' for action='skeleton'".into());
                    }
                    for rp in &requested_paths {
                        check_target_access(rp)?;
                        McpServerState::verify_target_belongs_to_workspace_with_children(
                            rp,
                            &ws_root,
                            &expected_ws_norm,
                            &nested_children_norm,
                        )?;
                    }
                    execute_skeleton_with_zero_repeat(
                        state,
                        &proj_db,
                        &ws_root,
                        &requested_paths,
                        sym,
                        force,
                        cid_arg,
                    )
                }
                "locate" => {
                    let queries = collect_symbol_queries()?;
                    check_target_access(&ws_root)?;
                    state.run_locked_workspace_index(
                        &proj_db,
                        &ws_root,
                        &ws_root,
                        Some(&ws_root_str),
                        cid_arg,
                    )?;
                    let matches = locate_symbols(&proj_db, &queries)?;
                    let rendered = if want_json {
                        serde_json::to_string_pretty(&matches)?
                    } else {
                        format_locate_compact(&queries, &matches)
                    };
                    let emitted_tok = ((rendered.len() + 3) / 4) as u64;
                    let baseline_tok = ((matches.len().max(queries.len()) * 140)
                        .max(rendered.len() / 4)) as u64;
                    record_workspace_event(
                        &ws_root,
                        TelemetryEvent::Impact {
                            baseline_tokens: baseline_tok.max(emitted_tok),
                            emitted_tokens: emitted_tok,
                        },
                    );
                    Ok(rendered)
                }
                "impact" => {
                    let queries = collect_symbol_queries()?;
                    check_target_access(&ws_root)?;
                    state.run_locked_workspace_index(
                        &proj_db,
                        &ws_root,
                        &ws_root,
                        Some(&ws_root_str),
                        cid_arg,
                    )?;
                    let (rendered, total_refs) = if queries.len() == 1 {
                        let reports = query_symbol_impact(&proj_db, &queries[0])?;
                        let refs: usize = reports
                            .iter()
                            .map(|r| r.total_callers.max(r.callers.len()))
                            .sum();
                        let txt = if want_json {
                            serde_json::to_string_pretty(&reports)?
                        } else {
                            format_impact_compact(&queries[0], &reports)
                        };
                        (txt, refs)
                    } else {
                        let batches = query_symbols_impact_batch(&proj_db, &queries)?;
                        let refs: usize = batches
                            .iter()
                            .flat_map(|(_, reps)| reps.iter())
                            .map(|r| r.total_callers.max(r.callers.len()))
                            .sum();
                        let txt = if want_json {
                            let json_batches: Vec<Value> = batches
                                .iter()
                                .map(|(q, reps)| {
                                    serde_json::json!({
                                        "query": q,
                                        "reports": reps,
                                    })
                                })
                                .collect();
                            serde_json::to_string_pretty(&json_batches)?
                        } else {
                            format_impact_batch_compact(&batches)
                        };
                        (txt, refs)
                    };
                    let emitted_tok = ((rendered.len() + 3) / 4) as u64;
                    let baseline_grep_tok = ((total_refs.max(queries.len()) * 180)
                        .max(rendered.len() / 4)) as u64;
                    record_workspace_event(
                        &ws_root,
                        TelemetryEvent::Impact {
                            baseline_tokens: baseline_grep_tok.max(emitted_tok),
                            emitted_tokens: emitted_tok,
                        },
                    );
                    Ok(rendered)
                }
                "fim" => {
                    check_target_access(&ws_root)?;
                    let mut requests: Vec<FimSliceRequest> = Vec::new();
                    let resolved_explicit: Vec<(PathBuf, FimSliceRequest)>;

                    if !slices_arr.is_empty() {
                        requests.extend(slices_arr);
                    } else if !symbols_arr.is_empty() {
                        if let Some(target) = target_opt.or_else(|| files_arr.first().map(String::as_str)) {
                            for s in &symbols_arr {
                                requests.push(FimSliceRequest {
                                    target: target.to_owned(),
                                    symbol: Some(s.clone()),
                                    line: None,
                                    pad,
                                });
                            }
                        }
                    } else if let Some(target) = target_opt {
                        let mut final_target = target.to_owned();
                        let mut final_line = line;
                        if final_line.is_none() && sym.is_none() {
                            let (stripped, line_suffix) = crate::split_path_and_line_suffix(target);
                            if let Some(ln) = line_suffix {
                                if !resolve_rel(target).exists() {
                                    final_target = stripped.to_owned();
                                    final_line = Some(ln);
                                }
                            }
                        }
                        requests.push(FimSliceRequest {
                            target: final_target,
                            symbol: sym.map(ToOwned::to_owned),
                            line: final_line,
                            pad,
                        });
                    } else if sym.is_none() {
                        return Err("Missing 'target' file path or 'symbol'/'symbols' query for action='fim'".into());
                    }

                    if requests.is_empty() {
                        // File-less symbol resolution across workspace code graph
                        state.run_locked_workspace_index(
                            &proj_db,
                            &ws_root,
                            &ws_root,
                            Some(&ws_root_str),
                            cid_arg,
                        )?;
                        let queries: Vec<String> = if !symbols_arr.is_empty() {
                            symbols_arr.clone()
                        } else if let Some(s) = sym {
                            vec![s.to_owned()]
                        } else {
                            Vec::new()
                        };
                        if queries.len() > MAX_BATCH_SYMBOL_QUERIES {
                            return Err(format!(
                                "Requested FIM symbol batch ({}) exceeds maximum allowed ({MAX_BATCH_SYMBOL_QUERIES})",
                                queries.len()
                            )
                            .into());
                        }
                        let located = locate_symbols(&proj_db, &queries)?;
                        if located.is_empty() {
                            return Err(format!(
                                "No symbol matched {:?} in workspace '{}'",
                                queries,
                                ws_root.display()
                            )
                            .into());
                        }
                        let cap = if queries.len() == 1 { 4 } else { MAX_BATCH_FIM_SLICES };
                        let mut seen_keys: std::collections::HashSet<(PathBuf, String)> =
                            std::collections::HashSet::new();
                        let mut auto_resolved: Vec<(PathBuf, FimSliceRequest)> = Vec::new();
                        for m in &located {
                            if auto_resolved.len() >= cap {
                                break;
                            }
                            let rp = resolve_rel(&m.file_path);
                            check_target_access(&rp)?;
                            state.verify_target_belongs_to_workspace(&rp, &ws_root)?;
                            if seen_keys.insert((rp.clone(), m.qualified_name.clone())) {
                                auto_resolved.push((
                                    rp,
                                    FimSliceRequest {
                                        target: m.file_path.clone(),
                                        symbol: Some(m.qualified_name.clone()),
                                        line: None,
                                        pad,
                                    },
                                ));
                            }
                        }
                        resolved_explicit = auto_resolved;
                    } else {
                        if requests.len() > MAX_BATCH_FIM_SLICES {
                            return Err(format!(
                                "Requested FIM slice batch ({}) exceeds maximum allowed ({MAX_BATCH_FIM_SLICES})",
                                requests.len()
                            )
                            .into());
                        }
                        let mut manual_resolved: Vec<(PathBuf, FimSliceRequest)> =
                            Vec::with_capacity(requests.len());
                        for mut req in requests {
                            if req.line.is_none() && req.symbol.is_none() {
                                let (stripped, line_suffix) =
                                    crate::split_path_and_line_suffix(&req.target);
                                if let Some(ln) = line_suffix {
                                    if !resolve_rel(&req.target).exists() {
                                        req.target = stripped.to_owned();
                                        req.line = Some(ln);
                                    }
                                }
                            }
                            let rp = resolve_rel(&req.target);
                            check_target_access(&rp)?;
                            state.verify_target_belongs_to_workspace(&rp, &ws_root)?;
                            manual_resolved.push((rp, req));
                        }
                        state.run_locked_workspace_index(
                            &proj_db,
                            &ws_root,
                            &ws_root,
                            Some(&ws_root_str),
                            cid_arg,
                        )?;
                        resolved_explicit = manual_resolved;
                    }

                    let batch_reqs: Vec<(PathBuf, Option<String>, Option<usize>, usize)> =
                        resolved_explicit
                            .iter()
                            .map(|(rp, req)| (rp.clone(), req.symbol.clone(), req.line, req.pad))
                            .collect();
                    let bundles = extract_fim_slices_batch(&proj_db, &batch_reqs)?;
                    let mut unique_files: std::collections::HashSet<PathBuf> =
                        std::collections::HashSet::new();
                    let mut raw_file_tok_sum = 0u64;
                    for (rp, _) in &resolved_explicit {
                        if unique_files.insert(rp.clone()) {
                            let file_tok = std::fs::metadata(rp)
                                .map(|m| (m.len().saturating_add(3)) / 4)
                                .unwrap_or(0);
                            raw_file_tok_sum = raw_file_tok_sum.saturating_add(file_tok);
                        }
                    }

                    let rendered = if want_json {
                        if bundles.len() == 1 {
                            serde_json::to_string_pretty(&bundles[0])?
                        } else {
                            serde_json::to_string_pretty(&bundles)?
                        }
                    } else {
                        format_fim_batch_compact(&bundles)
                    };
                    let emitted_tok = ((rendered.len() + 3) / 4) as u64;
                    record_workspace_event(
                        &ws_root,
                        TelemetryEvent::Fim {
                            baseline_tokens: raw_file_tok_sum.max(emitted_tok),
                            emitted_tokens: emitted_tok,
                        },
                    );
                    Ok(rendered)
                }
                "grep" => {
                    check_target_access(&ws_root)?;
                    let pattern = target_opt
                        .or(sym)
                        .ok_or("Missing 'target' search pattern for action='grep'")?;
                    let sub_rp = if let Some(sub) = args
                        .get("subpath")
                        .and_then(Value::as_str)
                        .or_else(|| files_arr.first().map(String::as_str))
                    {
                        let rp = resolve_rel(sub);
                        check_target_access(&rp)?;
                        state.verify_target_belongs_to_workspace(&rp, &ws_root)?;
                        Some(rp)
                    } else {
                        None
                    };
                    let ext_list: Vec<String> = args
                        .get("extensions")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(ToOwned::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();
                    let opts = WorkspaceGrepOptions {
                        fixed_strings: args
                            .get("fixed_strings")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        ignore_case: args
                            .get("ignore_case")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        word_boundary: args
                            .get("word_boundary")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        max_matches: args
                            .get("max_matches")
                            .and_then(Value::as_u64)
                            .unwrap_or(80) as usize,
                        context_lines: args
                            .get("context")
                            .and_then(Value::as_u64)
                            .unwrap_or(0) as usize,
                        extensions: ext_list,
                        include_symbols: true,
                    };
                    let mut report = grep_workspace(
                        &ws_root,
                        sub_rp.as_deref(),
                        pattern,
                        Some(&proj_db),
                        &opts,
                    )?;
                    let prev_len = report.matches.len();
                    report.matches.retain(|m| {
                        let rp = resolve_rel(&m.file_path);
                        check_target_access(&rp).is_ok()
                            && McpServerState::verify_target_belongs_to_workspace_with_children(
                                &rp,
                                &ws_root,
                                &expected_ws_norm,
                                &nested_children_norm,
                            )
                            .is_ok()
                    });
                    if report.matches.len() != prev_len {
                        let uniq: std::collections::HashSet<&str> = report
                            .matches
                            .iter()
                            .map(|m| m.file_path.as_str())
                            .collect();
                        report.files_matched = uniq.len();
                        report.total_matches = report.matches.len();
                    }
                    let rendered = if want_json {
                        serde_json::to_string_pretty(&report)?
                    } else {
                        format_grep_report_compact(&report)
                    };
                    let emitted_tok = ((rendered.len() + 3) / 4) as u64;
                    let baseline_tok = ((report.files_matched.max(1) * 320)
                        .max(report.files_searched * 18)) as u64;
                    record_workspace_event(
                        &ws_root,
                        TelemetryEvent::Impact {
                            baseline_tokens: baseline_tok.max(emitted_tok),
                            emitted_tokens: emitted_tok,
                        },
                    );
                    Ok(rendered)
                }
                "diff" => {
                    check_target_access(&ws_root)?;
                    if !crate::security::is_safe_auto_git_dir(state.global_db.as_deref(), &ws_root) {
                        return Err(
                            "LibreDB MCP access denied: workspace is not a trusted Git directory for action='diff'"
                                .into(),
                        );
                    }
                    let mut raw_subs: Vec<String> = Vec::new();
                    if let Some(sub) = args
                        .get("subpath")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                    {
                        raw_subs.push(sub.trim().to_owned());
                    }
                    for f in &files_arr {
                        if !f.trim().is_empty() {
                            raw_subs.push(f.trim().to_owned());
                        }
                    }
                    if raw_subs.is_empty() {
                        if let Some(t) = target_opt.filter(|s| !s.trim().is_empty()) {
                            raw_subs.push(t.trim().to_owned());
                        }
                    }
                    let canon_ws = crate::security::canonicalize_with_missing_tail(&ws_root)
                        .unwrap_or_else(|| ws_root.clone());
                    let mut validated_subs: Vec<String> = Vec::new();
                    for raw_sub in &raw_subs {
                        let rp = resolve_rel(raw_sub);
                        check_target_access(&rp)?;
                        state.verify_target_belongs_to_workspace(&rp, &ws_root)?;
                        let canon_rp = crate::security::canonicalize_with_missing_tail(&rp)
                            .unwrap_or_else(|| rp.clone());
                        let rel = canon_rp
                            .strip_prefix(&canon_ws)
                            .or_else(|_| rp.strip_prefix(&ws_root))
                            .map_err(|_| {
                                format!(
                                    "LibreDB MCP access denied: diff subpath '{raw_sub}' escapes workspace"
                                )
                            })?;
                        let rel_str = rel.to_string_lossy().replace('\\', "/");
                        if !rel_str.is_empty() && !validated_subs.iter().any(|x| x == &rel_str) {
                            validated_subs.push(rel_str);
                        }
                    }
                    let max_lines = args
                        .get("max_lines")
                        .and_then(Value::as_u64)
                        .map(|n| n as usize)
                        .unwrap_or(crate::output_fold::DEFAULT_DIFF_MAX_LINES);
                    let context_lines = args
                        .get("context")
                        .and_then(Value::as_u64)
                        .map(|n| n as usize)
                        .unwrap_or(1);
                    let opts = crate::output_fold::CompactDiffOptions {
                        staged: args.get("staged").and_then(Value::as_bool).unwrap_or(false),
                        git_ref: args
                            .get("git_ref")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned),
                        subpaths: validated_subs,
                        max_lines,
                        context_lines,
                        include_symbols: true,
                    };
                    let report = crate::output_fold::compute_compact_git_diff(
                        &ws_root,
                        &opts,
                        &protected_paths,
                    )?;
                    let rendered = if want_json {
                        serde_json::to_string_pretty(&report)?
                    } else {
                        crate::output_fold::format_diff_report_compact(&report, opts.max_lines)
                    };
                    let emitted_tok = ((rendered.len() + 3) / 4) as u64;
                    let baseline_tok = ((report.raw_diff_bytes.saturating_add(3)) / 4) as u64;
                    record_workspace_event(
                        &ws_root,
                        TelemetryEvent::OutputFold {
                            baseline_tokens: baseline_tok.max(emitted_tok),
                            emitted_tokens: emitted_tok,
                        },
                    );
                    Ok(rendered)
                }
                "index" => {
                    let target = target_opt.ok_or("Missing target")?;
                    let resolved_target = resolve_rel(target);
                    check_target_access(&resolved_target)?;
                    state.verify_target_belongs_to_workspace(&resolved_target, &ws_root)?;
                    let rep = state.run_locked_workspace_index(
                        &proj_db,
                        &ws_root,
                        &resolved_target,
                        Some(&ws_root_str),
                        cid_arg,
                    )?;
                    Ok(serde_json::to_string_pretty(&rep)?)
                }
                other => Err(format!("Unsupported libredb_code action '{other}'").into()),
            }
        }
        "libredb_memorize" | "libredb_batch" => {
            let mut outputs: Vec<String> = Vec::new();

            let (ws_write_lock, ws_root_to_seal, proj_db) = {
                let (lock_opt, ws_opt, brain) =
                    state.resolve_brain_with_seal_target(cwd_hint, cid_arg, true)?;
                (lock_opt, ws_opt, Arc::clone(brain.project_db()))
            };

            let mut spec = AtomicBatchSpec::default();
            if let Some(fmap) = args.get("facts").and_then(Value::as_object) {
                for (k, v) in fmap {
                    spec.facts.push((
                        k.clone(),
                        v.as_str()
                            .map(ToOwned::to_owned)
                            .unwrap_or_else(|| v.to_string()),
                    ));
                }
            }
            if let Some(dmap) = args.get("decisions").and_then(Value::as_object) {
                for (k, v) in dmap {
                    spec.decisions.push((
                        k.clone(),
                        v.as_str()
                            .map(ToOwned::to_owned)
                            .unwrap_or_else(|| v.to_string()),
                    ));
                }
            }
            if let Some(tarr) = args.get("tasks").and_then(Value::as_array) {
                for t in tarr {
                    if let (Some(k), Some(title)) = (
                        t.get("key").and_then(Value::as_str),
                        t.get("title").and_then(Value::as_str),
                    ) {
                        let st = t.get("status").and_then(Value::as_str).unwrap_or("pending");
                        let pr = t.get("priority").and_then(Value::as_str).unwrap_or("med");
                        spec.tasks.push((
                            k.to_owned(),
                            title.to_owned(),
                            st.to_owned(),
                            pr.to_owned(),
                        ));
                    }
                }
            }
            if let Some(snap) = args.get("snapshot").and_then(Value::as_str) {
                spec.snapshot = Some(snap.to_owned());
            }
            if let Some(df) = args.get("deprecate_facts").and_then(Value::as_array) {
                for item in df {
                    if let Some(k) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        spec.deprecate_facts.push(k.to_owned());
                    }
                }
            }
            if let Some(ct) = args.get("close_tasks").and_then(Value::as_array) {
                for item in ct {
                    if let Some(k) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        spec.close_tasks.push(k.to_owned());
                    }
                }
            }
            if !spec.facts.is_empty()
                || !spec.decisions.is_empty()
                || !spec.tasks.is_empty()
                || spec.snapshot.is_some()
                || !spec.deprecate_facts.is_empty()
                || !spec.close_tasks.is_empty()
            {
                let rep = execute_atomic_batch(&proj_db, &spec)?;
                let dep_part = if rep.deprecated_count > 0 {
                    format!(", {} deprecated", rep.deprecated_count)
                } else {
                    String::new()
                };
                outputs.push(format!(
                    "Committed {} capsules ({} governance edges{dep_part})",
                    rep.nodes_committed, rep.governance_edges_wired
                ));
            }

            if let Some(la) = args.get("learn_assoc").and_then(Value::as_object) {
                if let Some(cue) = la.get("cue").and_then(Value::as_str) {
                    let ids: Vec<u64> = la
                        .get("target_ids")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().filter_map(Value::as_u64).collect())
                        .unwrap_or_default();
                    let mut cog = CognitiveEngine::open_db(Arc::clone(&proj_db))?;
                    let cnt = cog.reinforce_association(cue, &ids)?;
                    cog.save_index_snapshot()?;
                    outputs.push(format!("Reinforced {cnt} Hebbian synapses for '{cue}'"));
                }
            }

            if let Some(lr) = args.get("learn_reflex").and_then(Value::as_object) {
                let parse_arr = |k: &str| -> Vec<String> {
                    lr.get(k)
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(ToOwned::to_owned)
                                .collect()
                        })
                        .unwrap_or_default()
                };
                if let (Some(id), Some(outcome)) = (
                    lr.get("id").and_then(Value::as_str),
                    lr.get("outcome").and_then(Value::as_str),
                ) {
                    let success = match outcome.trim().to_ascii_lowercase().as_str() {
                        "pass" | "success" | "ok" | "true" => true,
                        "fail" | "failure" | "err" | "false" => false,
                        other => {
                            return Err(format!(
                                "Unsupported learn_reflex.outcome '{other}' (expected pass/fail)"
                            )
                            .into())
                        }
                    };
                    let new_util = ReflexEngine::record_reflex_outcome(&proj_db, id, success)?;
                    outputs.push(format!(
                        "Recorded {} outcome for reflex '{id}' (utility={new_util:.2})",
                        if success { "pass" } else { "fail" }
                    ));
                } else if let (Some(id), Some(dir)) = (
                    lr.get("id").and_then(Value::as_str),
                    lr.get("directive").and_then(Value::as_str),
                ) {
                    let rule = ReflexRule {
                        id: id.to_owned(),
                        stack_any: parse_arr("stack"),
                        action_any: parse_arr("action"),
                        env_or_error_any: parse_arr("env"),
                        context_tags: parse_arr("context_tags"),
                        supersedes: parse_arr("supersedes"),
                        base_utility: lr
                            .get("base_utility")
                            .and_then(Value::as_f64)
                            .map(|u| u.clamp(0.10, 0.99)),
                        directive: dir.to_owned(),
                        code_anchors: parse_arr("anchors"),
                        ..Default::default()
                    };
                    let nid = ReflexEngine::learn_reflex(&proj_db, &rule)?;
                    outputs.push(format!("Learned reflex '{id}' (#{nid})"));
                }
            }

            if let Some(le) = args.get("learn_error").and_then(Value::as_object) {
                if let (Some(err_txt), Some(fix_dir)) = (
                    le.get("error_text").and_then(Value::as_str),
                    le.get("fix_directive").and_then(Value::as_str),
                ) {
                    let parse_le_arr = |k: &str| -> Vec<String> {
                        le.get(k)
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .map(ToOwned::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default()
                    };
                    let action_hint = le.get("action_hint").and_then(Value::as_str);
                    let syms = parse_le_arr("symbols");
                    let sup = parse_le_arr("supersedes");
                    match libredb_cognitive::learn_explicit_error_resolution(
                        &proj_db,
                        err_txt,
                        fix_dir,
                        action_hint,
                        &syms,
                        &sup,
                    )? {
                        Some(entry) => {
                            outputs.push(format!(
                                "Learned error recovery pitfall '{}' (conf={:.2})",
                                entry.id, entry.confidence
                            ));
                        }
                        None => {
                            outputs.push("Filtered banal syntax slip at Stage 1 gate".to_owned());
                        }
                    }
                }
            }

            let _ = proj_db.maybe_auto_compact();
            let seal_res =
                state.seal_project_db_if_authorized(ws_root_to_seal.as_deref(), &proj_db);
            drop(ws_write_lock);
            seal_res?;
            if let (Some(cid), Some(ref ws)) = (cid_arg, &ws_root_to_seal) {
                state.record_verified_cid_workspace(cid, ws);
            }
            let brain = state.resolve_brain_mut(cwd_hint, cid_arg, false)?;
            brain.refresh_if_needed()?;
            if outputs.is_empty() {
                Ok("No mutations requested.".to_owned())
            } else {
                Ok(outputs.join(" | "))
            }
        }
        // Backwards-compatible legacy aliases:
        "libredb_skeleton" => {
            let fp = args
                .get("file_path")
                .and_then(Value::as_str)
                .ok_or("Missing file_path")?;
            let flt = args.get("filter").and_then(Value::as_str);
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            let raw_cwd_arg = args.get("cwd").and_then(Value::as_str);
            let (ws_root, containment_root) =
                state.resolve_authorized_code_workspace(raw_cwd_arg, Some(fp), false)?;
            let resolved_fp = if Path::new(fp).is_relative() {
                containment_root.join(fp)
            } else {
                PathBuf::from(fp)
            };
            let ws_root_str = ws_root.to_string_lossy().into_owned();
            let proj_db = {
                let brain = state.resolve_brain_mut(Some(&ws_root_str), cid_arg, false)?;
                Arc::clone(brain.project_db())
            };
            if state.is_quarantined_db(&proj_db) {
                return Err(format!(
                    "LibreDB MCP access denied: workspace '{}' is quarantined; run 'libredb trust' in a terminal first.",
                    ws_root.display()
                )
                .into());
            }
            let protected = state.custom_protected_paths(Some(&proj_db));
            let unrestricted_personal =
                crate::security::is_unrestricted_personal_access(state.global_db.as_deref());
            if let Some(err) = crate::security::check_mcp_read_path_policy_with_options(
                &resolved_fp,
                &protected,
                unrestricted_personal,
            )
            {
                return Err(err.into());
            }
            if let Some(err) =
                crate::security::check_mcp_workspace_containment(&resolved_fp, &containment_root)
            {
                return Err(err.into());
            }
            if let Some(err) =
                crate::security::check_mcp_workspace_containment(&resolved_fp, &ws_root)
            {
                return Err(err.into());
            }
            state.verify_target_belongs_to_workspace(&resolved_fp, &ws_root)?;
            execute_skeleton_with_zero_repeat(
                state,
                &proj_db,
                &ws_root,
                &[resolved_fp],
                flt,
                force,
                cid_arg,
            )
        }
        "libredb_impact" => {
            let sym = args
                .get("symbol")
                .and_then(Value::as_str)
                .ok_or("Missing symbol")?;
            let raw_cwd_arg = args.get("cwd").and_then(Value::as_str);
            let (ws_root, _) = state.resolve_authorized_code_workspace(raw_cwd_arg, None, true)?;
            let ws_root_str = ws_root.to_string_lossy().into_owned();
            let proj_db = {
                let brain = state.resolve_brain_mut(Some(&ws_root_str), cid_arg, false)?;
                Arc::clone(brain.project_db())
            };
            if state.is_quarantined_db(&proj_db) {
                return Err(format!(
                    "LibreDB MCP access denied: workspace '{}' is quarantined; run 'libredb trust' in a terminal first.",
                    ws_root.display()
                )
                .into());
            }
            let reports = query_symbol_impact(&proj_db, sym)?;
            Ok(serde_json::to_string_pretty(&reports)?)
        }
        "libredb_fim" => {
            let fp = args
                .get("file_path")
                .and_then(Value::as_str)
                .ok_or("Missing file_path")?;
            let sym = args.get("symbol").and_then(Value::as_str);
            let line = args.get("line").and_then(Value::as_u64).map(|n| n as usize);
            let pad = args.get("pad").and_then(Value::as_u64).unwrap_or(12) as usize;
            let raw_cwd_arg = args.get("cwd").and_then(Value::as_str);
            let (ws_root, containment_root) =
                state.resolve_authorized_code_workspace(raw_cwd_arg, Some(fp), false)?;
            let resolved_fp = if Path::new(fp).is_relative() {
                containment_root.join(fp)
            } else {
                PathBuf::from(fp)
            };
            let ws_root_str = ws_root.to_string_lossy().into_owned();
            let proj_db = {
                let brain = state.resolve_brain_mut(Some(&ws_root_str), cid_arg, false)?;
                Arc::clone(brain.project_db())
            };
            if state.is_quarantined_db(&proj_db) {
                return Err(format!(
                    "LibreDB MCP access denied: workspace '{}' is quarantined; run 'libredb trust' in a terminal first.",
                    ws_root.display()
                )
                .into());
            }
            let protected = state.custom_protected_paths(Some(&proj_db));
            let unrestricted_personal =
                crate::security::is_unrestricted_personal_access(state.global_db.as_deref());
            if let Some(err) = crate::security::check_mcp_read_path_policy_with_options(
                &resolved_fp,
                &protected,
                unrestricted_personal,
            )
            {
                return Err(err.into());
            }
            if let Some(err) =
                crate::security::check_mcp_workspace_containment(&resolved_fp, &containment_root)
            {
                return Err(err.into());
            }
            if let Some(err) =
                crate::security::check_mcp_workspace_containment(&resolved_fp, &ws_root)
            {
                return Err(err.into());
            }
            state.verify_target_belongs_to_workspace(&resolved_fp, &ws_root)?;
            let bundle = extract_fim_slice(&proj_db, &resolved_fp, sym, line, pad)?;
            Ok(bundle.format_compact())
        }
        "libredb_handoff" => {
            let hid = args
                .get("handoff_id")
                .and_then(Value::as_str)
                .ok_or("Missing handoff_id")?;
            let tkey = args
                .get("task_key")
                .and_then(Value::as_str)
                .ok_or("Missing task_key")?;
            let role = args
                .get("role")
                .and_then(Value::as_str)
                .ok_or("Missing role")?;
            let notes = args.get("instructions").and_then(Value::as_str).unwrap_or("");
            let (ws_write_lock, ws_root_to_seal, proj_db) = {
                let (lock_opt, ws_opt, brain) =
                    state.resolve_brain_with_seal_target(cwd_hint, cid_arg, true)?;
                (lock_opt, ws_opt, Arc::clone(brain.project_db()))
            };
            let (_, block) = create_subagent_handoff(&proj_db, hid, tkey, role, notes)?;
            let _ = proj_db.maybe_auto_compact();
            let seal_res =
                state.seal_project_db_if_authorized(ws_root_to_seal.as_deref(), &proj_db);
            drop(ws_write_lock);
            seal_res?;
            if let (Some(cid), Some(ref ws)) = (cid_arg, &ws_root_to_seal) {
                state.record_verified_cid_workspace(cid, ws);
            }
            let brain = state.resolve_brain_mut(cwd_hint, cid_arg, false)?;
            brain.refresh_if_needed()?;
            Ok(block)
        }
        other => Err(format!("Unknown tool '{other}'").into()),
    }
}
