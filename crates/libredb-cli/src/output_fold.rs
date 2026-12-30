//! Pure-Rust symbol-annotated compact Git diff (`libredb diff` / MCP `action="diff"`)
//! and deterministic build/test CLI output folding (`libredb fold`, `libredb run`).

use libredb_cognitive::skeleton::read_bounded_source_file;
use libredb_cognitive::{
    check_command_guardrails_with_options, is_sensitive_staged_file, FileSkeleton,
};
use serde::Serialize;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};

pub const DEFAULT_DIFF_MAX_LINES: usize = 160;
pub const MAX_DIFF_MAX_LINES: usize = 2000;
pub const DEFAULT_FOLD_MAX_LINES: usize = 80;
pub const MAX_FOLD_MAX_LINES: usize = 1000;
pub const MAX_RAW_CAPTURE_BYTES: usize = 16 * 1024 * 1024;
const MAX_SYMBOL_ANNOTATION_FILE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct CompactDiffOptions {
    pub staged: bool,
    pub git_ref: Option<String>,
    pub subpaths: Vec<String>,
    pub max_lines: usize,
    pub context_lines: usize,
    pub include_symbols: bool,
}

impl Default for CompactDiffOptions {
    fn default() -> Self {
        Self {
            staged: false,
            git_ref: None,
            subpaths: Vec::new(),
            max_lines: DEFAULT_DIFF_MAX_LINES,
            context_lines: 1,
            include_symbols: true,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffHunkSummary {
    pub old_start: u32,
    pub old_count: u32,
    pub new_start: u32,
    pub new_count: u32,
    pub added: usize,
    pub removed: usize,
    pub symbol: Option<String>,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffFileSummary {
    pub path: String,
    pub status: String,
    pub added: usize,
    pub removed: usize,
    pub redacted: bool,
    pub binary: bool,
    pub lockfile_omitted: bool,
    pub symbols_touched: Vec<String>,
    pub hunks: Vec<DiffHunkSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CompactDiffReport {
    pub scope: String,
    pub files_changed: usize,
    pub total_added: usize,
    pub total_removed: usize,
    pub raw_diff_bytes: usize,
    pub truncated: bool,
    pub omitted_lines: usize,
    pub files: Vec<DiffFileSummary>,
}

/// Validates a Git revision or range argument against option injection (`-` prefix),
/// path traversal (`../`, `/..`), shell metacharacters, and control bytes.
pub fn validate_git_diff_ref(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Git ref cannot be empty".to_owned());
    }
    if trimmed.len() > 128 {
        return Err("Git ref exceeds maximum length of 128 characters".to_owned());
    }
    if trimmed.starts_with('-') {
        return Err(format!(
            "Refusing Git ref '{trimmed}': leading '-' could be interpreted as a Git option"
        ));
    }
    if trimmed.contains("../") || trimmed.contains("/..") || trimmed.contains('\\') {
        return Err(format!(
            "Refusing Git ref '{trimmed}': path traversal segments are not allowed"
        ));
    }
    for b in trimmed.bytes() {
        let ok = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'/' | b'.' | b'_' | b'-' | b'~' | b'^' | b'@' | b'{' | b'}'
            );
        if !ok {
            return Err(format!(
                "Refusing Git ref '{trimmed}': contains disallowed character '{}'",
                b as char
            ));
        }
    }
    Ok(trimmed.to_owned())
}

fn is_lockfile_path(rel_path: &str) -> bool {
    let base = rel_path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(rel_path)
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "cargo.lock"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "poetry.lock"
            | "uv.lock"
            | "composer.lock"
            | "gemfile.lock"
            | "pipfile.lock"
            | "flake.lock"
    )
}

fn is_redacted_diff_path(ws_root: &Path, rel_path: &str, protected_paths: &[String]) -> bool {
    if is_sensitive_staged_file(rel_path, &[]).is_some() {
        return true;
    }
    let low = rel_path.to_ascii_lowercase();
    let base = low.rsplit(['/', '\\']).next().unwrap_or(low.as_str());
    if base == ".env"
        || base.starts_with(".env.")
        || base.ends_with(".env")
        || base.ends_with(".ldb")
        || base.ends_with(".pem")
        || base.ends_with(".key")
    {
        return true;
    }
    let abs = ws_root.join(rel_path);
    crate::security::check_mcp_read_path_policy(&abs, protected_paths).is_some()
}

fn read_bounded_pipe<R: Read>(mut reader: R, cap: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let mut limited = (&mut reader).take((cap + 1) as u64);
    let _ = limited.read_to_end(&mut buf);
    let truncated = if buf.len() > cap {
        buf.truncate(cap);
        // Drain remaining output so the child never receives SIGPIPE / ERROR_BROKEN_PIPE
        // while keeping heap usage strictly bounded at `cap`.
        let _ = std::io::copy(&mut reader, &mut std::io::sink());
        true
    } else {
        false
    };
    (buf, truncated)
}

fn parse_hunk_range(part: &str) -> Option<(u32, u32)> {
    let body = part.trim_start_matches(['-', '+']);
    if let Some((start_s, count_s)) = body.split_once(',') {
        Some((start_s.parse().ok()?, count_s.parse().ok()?))
    } else {
        Some((body.parse().ok()?, 1))
    }
}

fn parse_hunk_header(line: &str) -> Option<(u32, u32, u32, u32)> {
    let rest = line.strip_prefix("@@ ")?;
    let (coords, _) = rest.split_once(" @@")?;
    let mut parts = coords.split_whitespace();
    let old_part = parts.next()?;
    let new_part = parts.next()?;
    let (old_start, old_count) = parse_hunk_range(old_part)?;
    let (new_start, new_count) = parse_hunk_range(new_part)?;
    Some((old_start, old_count, new_start, new_count))
}

fn parse_diff_git_header_path(line: &str) -> Option<String> {
    let rest = line.strip_prefix("diff --git ")?;
    if let Some((_, b_side)) = rest.rsplit_once(" b/") {
        return Some(b_side.trim().trim_matches('"').to_owned());
    }
    rest.split_whitespace()
        .last()
        .map(|s| s.trim_start_matches("b/").trim_matches('"').to_owned())
}

enum DiffTargetSource {
    WorkingTree,
    GitIndex,
    GitRev(String),
}

fn resolve_diff_target_source(staged: bool, validated_ref: Option<&str>) -> DiffTargetSource {
    if let Some(r) = validated_ref {
        if let Some((_, rhs)) = r.split_once("...") {
            let rev = if rhs.is_empty() { "HEAD" } else { rhs };
            return DiffTargetSource::GitRev(rev.to_owned());
        }
        if let Some((_, rhs)) = r.split_once("..") {
            let rev = if rhs.is_empty() { "HEAD" } else { rhs };
            return DiffTargetSource::GitRev(rev.to_owned());
        }
        if staged {
            return DiffTargetSource::GitIndex;
        }
        return DiffTargetSource::WorkingTree;
    }
    if staged {
        DiffTargetSource::GitIndex
    } else {
        DiffTargetSource::WorkingTree
    }
}

fn read_diff_target_bytes(
    ws_root: &Path,
    rel_path: &str,
    src: &DiffTargetSource,
) -> Option<Vec<u8>> {
    let norm_rel = rel_path.replace('\\', "/");
    if norm_rel.is_empty() || norm_rel.starts_with('-') {
        return None;
    }
    match src {
        DiffTargetSource::WorkingTree => {
            let abs = ws_root.join(rel_path);
            let meta = std::fs::symlink_metadata(&abs).ok()?;
            if meta.file_type().is_symlink()
                || !meta.is_file()
                || meta.len() > MAX_SYMBOL_ANNOTATION_FILE_BYTES
            {
                return None;
            }
            read_bounded_source_file(&abs).ok()
        }
        DiffTargetSource::GitIndex | DiffTargetSource::GitRev(_) => {
            let spec = match src {
                DiffTargetSource::GitIndex => format!(":{norm_rel}"),
                DiffTargetSource::GitRev(rev) => format!("{rev}:{norm_rel}"),
                DiffTargetSource::WorkingTree => unreachable!(),
            };
            let mut child = Command::new("git")
                .arg("-C")
                .arg(ws_root)
                .args(["-c", "core.fsmonitor=false", "show", &spec])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .ok()?;
            let stdout_pipe = child.stdout.take()?;
            let stderr_pipe = child.stderr.take()?;
            let out_handle = std::thread::spawn(move || {
                read_bounded_pipe(stdout_pipe, MAX_SYMBOL_ANNOTATION_FILE_BYTES as usize)
            });
            let err_handle =
                std::thread::spawn(move || read_bounded_pipe(stderr_pipe, 16 * 1024));
            let status = child.wait().ok()?;
            let (bytes, truncated) = out_handle.join().ok()?;
            let _ = err_handle.join();
            if status.success() && !truncated && !bytes.is_empty() {
                Some(bytes)
            } else {
                None
            }
        }
    }
}

fn hunk_changed_new_line_range(hunk: &DiffHunkSummary) -> (usize, usize) {
    let mut cur_new = hunk.new_start.max(1) as usize;
    let mut min_changed: Option<usize> = None;
    let mut max_changed: Option<usize> = None;
    for dl in &hunk.lines {
        if dl.starts_with(' ') {
            cur_new = cur_new.saturating_add(1);
        } else if dl.starts_with('+') {
            min_changed = Some(min_changed.map_or(cur_new, |m| m.min(cur_new)));
            max_changed = Some(max_changed.map_or(cur_new, |m| m.max(cur_new)));
            cur_new = cur_new.saturating_add(1);
        } else if dl.starts_with('-') {
            min_changed = Some(min_changed.map_or(cur_new, |m| m.min(cur_new)));
            max_changed = Some(max_changed.map_or(cur_new, |m| m.max(cur_new)));
        }
    }
    if let (Some(a), Some(b)) = (min_changed, max_changed) {
        (a, b)
    } else {
        let start = hunk.new_start.max(1) as usize;
        let end = start.saturating_add(hunk.new_count.saturating_sub(1) as usize);
        (start, end)
    }
}

fn push_touched_symbol_bounded(touched: &mut Vec<String>, extra_count: &mut usize, name: &str) {
    const MAX_FILE_TOUCHED_SYMS: usize = 6;
    if touched.iter().any(|s| s == name) {
        return;
    }
    if touched.len() < MAX_FILE_TOUCHED_SYMS {
        touched.push(name.to_owned());
    } else {
        *extra_count += 1;
    }
}

fn annotate_file_hunks_with_symbols(
    ws_root: &Path,
    file: &mut DiffFileSummary,
    target_src: &DiffTargetSource,
) {
    if file.redacted
        || file.binary
        || file.lockfile_omitted
        || file.status == "D"
        || file.hunks.is_empty()
    {
        return;
    }
    let Some(bytes) = read_diff_target_bytes(ws_root, &file.path, target_src) else {
        return;
    };
    let skel = FileSkeleton::extract_from_bytes(&file.path, &bytes);
    if skel.symbols.is_empty() {
        return;
    }

    let mut extra_touched = 0usize;
    if file.status == "A" {
        let mut unique_names: Vec<String> = Vec::new();
        for sym in &skel.symbols {
            if !unique_names.iter().any(|s| s == &sym.name) {
                unique_names.push(sym.name.clone());
            }
        }
        let total_syms = skel.symbols.len();
        let total_lines = skel.total_lines;
        let single_hunk = file.hunks.len() == 1;
        for hunk in &mut file.hunks {
            if single_hunk || (hunk.new_count as usize) >= total_lines.saturating_sub(2).max(1) {
                hunk.symbol = Some(format!("[new file: {total_syms} symbols]"));
            }
        }
        for name in &unique_names {
            push_touched_symbol_bounded(&mut file.symbols_touched, &mut extra_touched, name);
        }
        if extra_touched > 0 {
            file.symbols_touched.push(format!("+{extra_touched} more"));
        }
        return;
    }

    for hunk in &mut file.hunks {
        let (changed_start, changed_end) = hunk_changed_new_line_range(hunk);

        // Pass 1: strictly enclosing symbol covering every changed line in the hunk
        let mut enclosing_best: Option<(usize, &libredb_cognitive::SymbolContract)> = None;
        for sym in &skel.symbols {
            if sym.start_line <= changed_start && sym.end_line >= changed_end {
                let span = sym.end_line.saturating_sub(sym.start_line);
                if enclosing_best.is_none_or(|(best_span, _)| span < best_span) {
                    enclosing_best = Some((span, sym));
                }
            }
        }
        if let Some((_, sym)) = enclosing_best {
            hunk.symbol = Some(format!(
                "[{} {} L{}-L{}]",
                sym.kind, sym.name, sym.start_line, sym.end_line
            ));
            push_touched_symbol_bounded(&mut file.symbols_touched, &mut extra_touched, &sym.name);
            continue;
        }

        // Pass 2: hunk spans multiple symbols or extends past one symbol boundary
        let mut overlapping: Vec<&libredb_cognitive::SymbolContract> = Vec::new();
        let mut seen_names: Vec<String> = Vec::new();
        for sym in &skel.symbols {
            if sym.start_line <= changed_end && sym.end_line >= changed_start {
                if !seen_names.iter().any(|s| s == &sym.name) {
                    seen_names.push(sym.name.clone());
                    overlapping.push(sym);
                }
            }
        }
        if overlapping.len() == 1 {
            let sym = overlapping[0];
            hunk.symbol = Some(format!(
                "[{} {} L{}-L{}]",
                sym.kind, sym.name, sym.start_line, sym.end_line
            ));
            push_touched_symbol_bounded(&mut file.symbols_touched, &mut extra_touched, &sym.name);
        } else if overlapping.len() >= 2 {
            let n = overlapping.len();
            let preview = if n <= 3 {
                seen_names.join(", ")
            } else {
                format!("{}, +{} more", seen_names[..3].join(", "), n - 3)
            };
            hunk.symbol = Some(format!("[{n} syms: {preview}]"));
            for name in &seen_names {
                push_touched_symbol_bounded(&mut file.symbols_touched, &mut extra_touched, name);
            }
        }
    }

    if extra_touched > 0 {
        file.symbols_touched.push(format!("+{extra_touched} more"));
    }
}

pub fn compute_compact_git_diff(
    ws_root: &Path,
    opts: &CompactDiffOptions,
    protected_paths: &[String],
) -> Result<CompactDiffReport, String> {
    let validated_ref = match opts.git_ref.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_git_diff_ref(raw)?),
        _ => None,
    };

    for sub in &opts.subpaths {
        let trimmed = sub.trim();
        if trimmed.is_empty() {
            return Err("Diff subpath cannot be empty".to_owned());
        }
        if trimmed.starts_with('-') {
            return Err(format!(
                "Refusing diff subpath '{trimmed}': leading '-' is not allowed"
            ));
        }
    }

    let ctx_flag = format!("-U{}", opts.context_lines.min(5));
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(ws_root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "diff.external=",
            "-c",
            "core.pager=cat",
            "-c",
            "diff.mnemonicPrefix=false",
            "-c",
            "core.quotepath=false",
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
        ])
        .arg(&ctx_flag);

    if opts.staged {
        cmd.arg("--cached");
    }
    if let Some(ref r) = validated_ref {
        cmd.arg(r);
    }
    if !opts.subpaths.is_empty() {
        cmd.arg("--");
        for sub in &opts.subpaths {
            cmd.arg(sub.trim());
        }
    }

    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to invoke git diff: {e}"))?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "Failed to capture git diff stdout".to_owned())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "Failed to capture git diff stderr".to_owned())?;

    let out_handle = std::thread::spawn(move || read_bounded_pipe(stdout_pipe, MAX_RAW_CAPTURE_BYTES));
    let err_handle = std::thread::spawn(move || read_bounded_pipe(stderr_pipe, 64 * 1024));

    let status = child
        .wait()
        .map_err(|e| format!("Failed waiting for git diff: {e}"))?;
    let (stdout_bytes, out_truncated) = out_handle.join().unwrap_or_default();
    let (stderr_bytes, _) = err_handle.join().unwrap_or_default();

    if !status.success() {
        let err_txt = String::from_utf8_lossy(&stderr_bytes);
        let first_lines: Vec<&str> = err_txt.lines().take(4).collect();
        return Err(format!(
            "git diff exited with status {}: {}",
            status.code().unwrap_or(1),
            first_lines.join(" | ")
        ));
    }

    let scope = match (opts.staged, validated_ref.as_deref()) {
        (true, Some(r)) => format!("staged:{r}"),
        (true, None) => "staged".to_owned(),
        (false, Some(r)) => format!("ref:{r}"),
        (false, None) => "working-tree".to_owned(),
    };

    let raw_diff_bytes = stdout_bytes.len();
    let raw_str = String::from_utf8_lossy(&stdout_bytes);
    let mut files: Vec<DiffFileSummary> = Vec::new();
    let mut cur_file: Option<DiffFileSummary> = None;
    let mut cur_hunk: Option<DiffHunkSummary> = None;
    let mut in_hunk_body = false;

    let flush_file = |cur_f: &mut Option<DiffFileSummary>,
                      cur_h: &mut Option<DiffHunkSummary>,
                      out_files: &mut Vec<DiffFileSummary>| {
        if let Some(mut f) = cur_f.take() {
            if let Some(h) = cur_h.take() {
                if !f.redacted && !f.binary && !f.lockfile_omitted {
                    f.hunks.push(h);
                }
            }
            out_files.push(f);
        }
    };

    for raw_line in raw_str.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.starts_with("diff --git ") {
            flush_file(&mut cur_file, &mut cur_hunk, &mut files);
            in_hunk_body = false;
            let rel_path = parse_diff_git_header_path(line).unwrap_or_else(|| "unknown".to_owned());
            let redacted = is_redacted_diff_path(ws_root, &rel_path, protected_paths);
            let lockfile = !redacted && is_lockfile_path(&rel_path);
            cur_file = Some(DiffFileSummary {
                path: rel_path,
                status: if redacted {
                    "REDACTED".to_owned()
                } else {
                    "M".to_owned()
                },
                added: 0,
                removed: 0,
                redacted,
                binary: false,
                lockfile_omitted: lockfile,
                symbols_touched: Vec::new(),
                hunks: Vec::new(),
            });
            continue;
        }

        let Some(ref mut f) = cur_file else {
            continue;
        };

        if !in_hunk_body {
            if line.starts_with("new file mode ") {
                if !f.redacted {
                    f.status = "A".to_owned();
                }
                continue;
            }
            if line.starts_with("deleted file mode ") {
                if !f.redacted {
                    f.status = "D".to_owned();
                }
                continue;
            }
            if line.starts_with("rename from ") || line.starts_with("rename to ") {
                if !f.redacted {
                    f.status = "R".to_owned();
                }
                if let Some(new_p) = line.strip_prefix("rename to ") {
                    let clean = new_p.trim().trim_matches('"').to_owned();
                    f.path = clean;
                    if is_redacted_diff_path(ws_root, &f.path, protected_paths) {
                        f.redacted = true;
                        f.status = "REDACTED".to_owned();
                    }
                }
                continue;
            }
            if line.starts_with("Binary files ") || line == "GIT binary patch" {
                if !f.redacted {
                    f.binary = true;
                    f.status = "B".to_owned();
                }
                continue;
            }
            if let Some(p_after) = line.strip_prefix("+++ b/") {
                let clean = p_after.trim().trim_matches('"').to_owned();
                if !clean.is_empty() {
                    f.path = clean;
                    if is_redacted_diff_path(ws_root, &f.path, protected_paths) {
                        f.redacted = true;
                        f.status = "REDACTED".to_owned();
                        f.lockfile_omitted = false;
                    } else if is_lockfile_path(&f.path) {
                        f.lockfile_omitted = true;
                    }
                }
                continue;
            }
            if line.starts_with("--- ")
                || line.starts_with("+++ ")
                || line.starts_with("index ")
                || line.starts_with("old mode ")
                || line.starts_with("new mode ")
                || line.starts_with("similarity index ")
            {
                continue;
            }
        }

        if line.starts_with("@@ ") {
            if let Some(prev_h) = cur_hunk.take() {
                if !f.redacted && !f.binary && !f.lockfile_omitted {
                    f.hunks.push(prev_h);
                }
            }
            in_hunk_body = true;
            if let Some((os, oc, ns, nc)) = parse_hunk_header(line) {
                cur_hunk = Some(DiffHunkSummary {
                    old_start: os,
                    old_count: oc,
                    new_start: ns,
                    new_count: nc,
                    added: 0,
                    removed: 0,
                    symbol: None,
                    lines: Vec::new(),
                });
            }
            continue;
        }

        if !in_hunk_body || f.redacted || f.binary {
            continue;
        }

        if line.starts_with('+') && !line.starts_with("+++") {
            f.added += 1;
            if !f.lockfile_omitted {
                if let Some(ref mut h) = cur_hunk {
                    h.added += 1;
                    h.lines.push(line.to_owned());
                }
            }
        } else if line.starts_with('-') && !line.starts_with("---") {
            f.removed += 1;
            if !f.lockfile_omitted {
                if let Some(ref mut h) = cur_hunk {
                    h.removed += 1;
                    h.lines.push(line.to_owned());
                }
            }
        } else if line.starts_with(' ') {
            if !f.lockfile_omitted {
                if let Some(ref mut h) = cur_hunk {
                    h.lines.push(line.to_owned());
                }
            }
        }
    }

    flush_file(&mut cur_file, &mut cur_hunk, &mut files);

    if opts.include_symbols {
        let target_src = resolve_diff_target_source(opts.staged, validated_ref.as_deref());
        for f in &mut files {
            annotate_file_hunks_with_symbols(ws_root, f, &target_src);
        }
    }

    let total_added: usize = files.iter().map(|f| f.added).sum();
    let total_removed: usize = files.iter().map(|f| f.removed).sum();
    let files_changed = files.len();

    let cap = if opts.max_lines == 0 {
        DEFAULT_DIFF_MAX_LINES
    } else {
        opts.max_lines.clamp(20, MAX_DIFF_MAX_LINES)
    };
    let mut total_body_lines = 0usize;
    for f in &files {
        total_body_lines += 1;
        for h in &f.hunks {
            total_body_lines += 1 + h.lines.len();
        }
    }
    let truncated = total_body_lines > cap || out_truncated;
    let omitted_lines = total_body_lines.saturating_sub(cap);

    Ok(CompactDiffReport {
        scope,
        files_changed,
        total_added,
        total_removed,
        raw_diff_bytes,
        truncated,
        omitted_lines,
        files,
    })
}

pub fn format_diff_report_compact(rep: &CompactDiffReport, max_lines: usize) -> String {
    let cap = if max_lines == 0 {
        DEFAULT_DIFF_MAX_LINES
    } else {
        max_lines.clamp(20, MAX_DIFF_MAX_LINES)
    };
    if rep.files.is_empty() {
        return format!("=== DIFF: {} (clean, 0 files changed) ===\n", rep.scope);
    }

    let mut body_lines: Vec<String> = Vec::new();
    let mut omitted_files = 0usize;
    let mut omitted_lines = 0usize;

    for f in &rep.files {
        if body_lines.len() >= cap {
            omitted_files += 1;
            omitted_lines += f
                .hunks
                .iter()
                .map(|h| 1 + h.lines.len())
                .sum::<usize>();
            continue;
        }
        let header = if f.redacted {
            format!("[REDACTED] {} [REDACTED sensitive file]", f.path)
        } else if f.binary {
            format!("[B] {} [binary]", f.path)
        } else if f.lockfile_omitted {
            format!(
                "[{}] {} (+{}/-{}) [lockfile body omitted]",
                f.status, f.path, f.added, f.removed
            )
        } else if !f.symbols_touched.is_empty() {
            format!(
                "[{}] {} (+{}/-{}) | syms: {}",
                f.status,
                f.path,
                f.added,
                f.removed,
                f.symbols_touched.join(", ")
            )
        } else {
            format!("[{}] {} (+{}/-{})", f.status, f.path, f.added, f.removed)
        };
        body_lines.push(header);

        for h in &f.hunks {
            if body_lines.len() >= cap {
                omitted_lines += 1 + h.lines.len();
                continue;
            }
            let sym_suffix = h
                .symbol
                .as_deref()
                .map(|s| format!(" {s}"))
                .unwrap_or_default();
            body_lines.push(format!(
                "  @@ -{},{} +{},{} @@{}",
                h.old_start, h.old_count, h.new_start, h.new_count, sym_suffix
            ));
            for dl in &h.lines {
                if body_lines.len() < cap {
                    body_lines.push(format!("  {dl}"));
                } else {
                    omitted_lines += 1;
                }
            }
        }
    }

    if omitted_files > 0 || omitted_lines > 0 {
        if body_lines.len() >= cap && !body_lines.is_empty() {
            body_lines.pop();
            omitted_lines += 1;
        }
        if omitted_files > 0 {
            body_lines.push(format!(
                "... (+{omitted_files} files, +{omitted_lines} diff lines omitted; narrow with subpath/files or raise --max-lines)"
            ));
        } else {
            body_lines.push(format!(
                "... (+{omitted_lines} more diff lines omitted; narrow with subpath/files or raise --max-lines)"
            ));
        }
    }

    let body = body_lines.join("\n");
    let raw_tok = ((rep.raw_diff_bytes.saturating_add(3)) / 4) as u64;
    let provisional_emitted_tok = (((body.len() + 96).saturating_add(3)) / 4) as u64;
    let saved_pct = if raw_tok > 0 {
        (raw_tok.saturating_sub(provisional_emitted_tok) as f64 / raw_tok as f64) * 100.0
    } else {
        0.0
    };

    format!(
        "=== DIFF: {} ({} files, +{}/-{}, ~{} -> ~{} tok, -{:.1}%) ===\n{}\n",
        rep.scope,
        rep.files_changed,
        rep.total_added,
        rep.total_removed,
        raw_tok,
        provisional_emitted_tok,
        saved_pct,
        body
    )
}

#[derive(Debug, Clone, Serialize)]
pub struct FoldedOutputReport {
    pub toolchain: String,
    pub exit_code: Option<i32>,
    pub raw_bytes: usize,
    pub raw_lines: usize,
    pub emitted_lines: usize,
    pub raw_tokens_est: u64,
    pub emitted_tokens_est: u64,
    pub collapsed_pass_lines: usize,
    pub collapsed_progress_lines: usize,
    pub error_blocks: usize,
    pub truncated: bool,
    pub lines: Vec<String>,
}

fn strip_ansi_sequences(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == 0x1B {
            if i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                // ANSI CSI sequence: ESC [ ... final byte 0x40..=0x7E
                i += 2;
                while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            } else if i + 1 < bytes.len() && bytes[i + 1] == b']' {
                // ANSI OSC sequence: ESC ] ... BEL or ESC \
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == 0x07 {
                        i += 1;
                        break;
                    }
                    if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Strips ANSI CSI/OSC escape sequences and collapses carriage-return progress overwrites.
pub fn strip_ansi_and_cr(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in raw.split('\n') {
        let no_trailing_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let effective = if no_trailing_cr.contains('\r') {
            no_trailing_cr
                .split('\r')
                .rev()
                .find(|seg| !seg.trim().is_empty())
                .unwrap_or("")
        } else {
            no_trailing_cr
        };
        let cleaned = strip_ansi_sequences(effective);
        out.push(cleaned.trim_end().to_owned());
    }
    while out.last().is_some_and(|l| l.is_empty()) {
        out.pop();
    }
    out
}

fn detect_toolchain(lines: &[String]) -> &'static str {
    let mut cargo_hits = 0usize;
    let mut dotnet_hits = 0usize;
    let mut pytest_hits = 0usize;
    let mut node_hits = 0usize;

    for line in lines.iter().take(400) {
        let t = line.trim_start();
        if t.starts_with("Compiling ")
            || t.starts_with("Checking ")
            || t.starts_with("Finished ")
            || t.starts_with("test result: ")
            || t.starts_with("Running unittests ")
            || t.starts_with("Running tests/")
            || (t.starts_with("test ") && (t.ends_with(" ... ok") || t.ends_with(" ... FAILED")))
        {
            cargo_hits += 1;
        }
        if t.starts_with("MSBuild version ")
            || t.starts_with("Build succeeded.")
            || t.starts_with("Build FAILED.")
            || t.starts_with("Passed!  - Failed:")
            || t.starts_with("Failed!  - Failed:")
            || t.contains("error CS")
        {
            dotnet_hits += 1;
        }
        if t.contains("test session starts")
            || t.contains("::test_")
            || t.contains("short test summary info")
        {
            pytest_hits += 1;
        }
        if t.starts_with("PASS ")
            || t.starts_with("FAIL ")
            || t.starts_with("Test Files ")
            || t.contains("error TS")
        {
            node_hits += 1;
        }
    }

    let max_hits = cargo_hits.max(dotnet_hits).max(pytest_hits).max(node_hits);
    if max_hits == 0 {
        "generic"
    } else if cargo_hits == max_hits {
        "cargo"
    } else if dotnet_hits == max_hits {
        "dotnet"
    } else if pytest_hits == max_hits {
        "pytest"
    } else {
        "node"
    }
}

fn is_cargo_progress_line(trimmed: &str) -> bool {
    trimmed.starts_with("Compiling ")
        || trimmed.starts_with("Checking ")
        || trimmed.starts_with("Downloading ")
        || trimmed.starts_with("Downloaded ")
        || trimmed.starts_with("Updating ")
        || trimmed.starts_with("Fresh ")
        || trimmed.starts_with("Locking ")
        || trimmed.starts_with("Adding ")
        || trimmed.starts_with("Blocking waiting for file lock")
        || trimmed.starts_with("Running unittests ")
        || trimmed.starts_with("Running tests/")
        || trimmed.starts_with("Doc-tests ")
        || (trimmed.starts_with("running ") && trimmed.ends_with(" tests"))
        || (trimmed.starts_with("running ") && trimmed.ends_with(" test"))
}

fn is_cargo_pass_line(trimmed: &str) -> bool {
    trimmed.starts_with("test ")
        && (trimmed.ends_with(" ... ok") || trimmed.ends_with(" ... ignored"))
}

fn is_high_signal_line(line: &str) -> bool {
    let low = line.to_ascii_lowercase();
    low.contains("error")
        || low.contains("failed")
        || low.contains("failure")
        || low.contains("panicked")
        || low.contains("warning:")
        || low.contains("exception")
        || low.contains("traceback")
        || low.contains("test result:")
        || low.contains("build succeeded")
        || low.contains("build failed")
        || low.contains("passed!")
        || low.contains("finished ")
        || line.trim_start().starts_with("--> ")
        || line.trim_start().starts_with("E       ")
}

pub fn fold_cli_output(raw: &str, exit_code: Option<i32>, max_lines: usize) -> FoldedOutputReport {
    let cap = if max_lines == 0 {
        DEFAULT_FOLD_MAX_LINES
    } else {
        max_lines.clamp(15, MAX_FOLD_MAX_LINES)
    };
    let raw_bytes = raw.len();
    let stripped = strip_ansi_and_cr(raw);
    let raw_lines = stripped.len();
    let toolchain = detect_toolchain(&stripped);

    let mut kept: Vec<String> = Vec::new();
    let mut collapsed_pass_lines = 0usize;
    let mut collapsed_progress_lines = 0usize;
    let mut error_blocks = 0usize;

    match toolchain {
        "cargo" => {
            let mut in_failures_section = false;
            let mut in_diagnostic = false;
            for line in &stripped {
                let t = line.trim_start();
                if t == "failures:" {
                    in_failures_section = true;
                    in_diagnostic = false;
                    error_blocks += 1;
                    kept.push(line.clone());
                    continue;
                }
                if t.starts_with("test result:") {
                    in_failures_section = false;
                    in_diagnostic = false;
                    if t.contains("FAILED") {
                        error_blocks += 1;
                    }
                    kept.push(line.clone());
                    continue;
                }
                if in_failures_section {
                    if !line.is_empty() || kept.last().is_some_and(|l| !l.is_empty()) {
                        kept.push(line.clone());
                    }
                    continue;
                }
                if is_cargo_pass_line(t) {
                    collapsed_pass_lines += 1;
                    in_diagnostic = false;
                    continue;
                }
                if is_cargo_progress_line(t) {
                    collapsed_progress_lines += 1;
                    in_diagnostic = false;
                    continue;
                }
                if t.starts_with("error[")
                    || t.starts_with("error:")
                    || t.starts_with("warning:")
                    || t.starts_with("thread '")
                    || t.contains("panicked at")
                {
                    if t.starts_with("error") || t.contains("panicked at") {
                        error_blocks += 1;
                    }
                    in_diagnostic = true;
                    kept.push(line.clone());
                    continue;
                }
                if t.starts_with("test ") && t.ends_with(" ... FAILED") {
                    error_blocks += 1;
                    kept.push(line.clone());
                    continue;
                }
                if t.starts_with("Finished ") {
                    in_diagnostic = false;
                    kept.push(line.clone());
                    continue;
                }
                if in_diagnostic {
                    if t.is_empty() {
                        in_diagnostic = false;
                    } else if t.starts_with("--> ")
                        || t.starts_with('|')
                        || t.starts_with('=')
                        || t.starts_with("note:")
                        || t.starts_with("help:")
                        || t.chars().next().is_some_and(|c| c.is_ascii_digit())
                        || t.starts_with('^')
                        || t.starts_with('-')
                    {
                        kept.push(line.clone());
                    }
                    continue;
                }
                if is_high_signal_line(line) {
                    kept.push(line.clone());
                }
            }
        }
        "dotnet" => {
            for line in &stripped {
                let t = line.trim_start();
                if t.starts_with("MSBuild version ")
                    || t.starts_with("Determining projects to restore")
                    || t.starts_with("All projects are up-to-date")
                    || t.starts_with("Restore complete")
                    || t.starts_with("Restored ")
                    || t.starts_with("Test run for ")
                    || t.starts_with("Starting test execution")
                    || t.starts_with("A total of ")
                {
                    collapsed_progress_lines += 1;
                    continue;
                }
                if t.starts_with("Passed ") && !t.starts_with("Passed!") {
                    collapsed_pass_lines += 1;
                    continue;
                }
                if t.contains("error ") || t.starts_with("Failed!") || t.starts_with("Build FAILED.")
                {
                    error_blocks += 1;
                }
                if !t.is_empty() {
                    kept.push(line.clone());
                }
            }
        }
        "pytest" => {
            let mut in_failure_block = false;
            for line in &stripped {
                let t = line.trim_start();
                if t.starts_with("platform ")
                    || t.starts_with("cachedir:")
                    || t.starts_with("rootdir:")
                    || t.starts_with("configfile:")
                    || t.starts_with("plugins:")
                    || t.starts_with("collected ")
                    || t.contains("test session starts")
                {
                    collapsed_progress_lines += 1;
                    continue;
                }
                if t.contains(" PASSED") && !t.contains("FAILED") && !t.contains("ERROR") {
                    collapsed_pass_lines += 1;
                    continue;
                }
                if t.contains("=== FAILURES ===") || t.contains("short test summary info") {
                    in_failure_block = true;
                    error_blocks += 1;
                    kept.push(line.clone());
                    continue;
                }
                if t.starts_with("FAILED ") || t.starts_with("ERROR ") {
                    error_blocks += 1;
                    kept.push(line.clone());
                    continue;
                }
                if in_failure_block || is_high_signal_line(line) || t.starts_with("===") {
                    if !t.is_empty() {
                        kept.push(line.clone());
                    }
                }
            }
        }
        "node" => {
            for line in &stripped {
                let t = line.trim_start();
                if t.starts_with("PASS ") || t.starts_with("ok ") {
                    collapsed_pass_lines += 1;
                    continue;
                }
                if t.starts_with("FAIL ") || t.contains("error TS") {
                    error_blocks += 1;
                }
                if !t.is_empty() {
                    kept.push(line.clone());
                }
            }
        }
        _ => {
            let mut prev: Option<String> = None;
            let mut repeat_count = 0usize;
            for line in &stripped {
                if line.trim().is_empty() {
                    continue;
                }
                if prev.as_deref() == Some(line.as_str()) {
                    repeat_count += 1;
                    collapsed_progress_lines += 1;
                    continue;
                }
                if let Some(p) = prev.take() {
                    if repeat_count > 0 {
                        kept.push(format!("{p} (x{})", repeat_count + 1));
                    } else {
                        kept.push(p);
                    }
                }
                if is_high_signal_line(line) && line.to_ascii_lowercase().contains("error") {
                    error_blocks += 1;
                }
                prev = Some(line.clone());
                repeat_count = 0;
            }
            if let Some(p) = prev {
                if repeat_count > 0 {
                    kept.push(format!("{p} (x{})", repeat_count + 1));
                } else {
                    kept.push(p);
                }
            }
        }
    }

    if collapsed_progress_lines > 0 || collapsed_pass_lines > 0 {
        kept.insert(
            0,
            format!(
                "[{toolchain}] collapsed {collapsed_progress_lines} progress lines, {collapsed_pass_lines} passing test lines"
            ),
        );
    }

    if kept.is_empty() && !stripped.is_empty() {
        for l in stripped.iter().rev().take(5).rev() {
            kept.push(l.clone());
        }
    }

    let mut truncated = false;
    if kept.len() > cap {
        truncated = true;
        let head_n = (cap * 2) / 3;
        let tail_n = cap.saturating_sub(head_n + 1).max(4);
        let omitted = kept.len().saturating_sub(head_n + tail_n);
        let mut bounded = Vec::with_capacity(cap);
        bounded.extend_from_slice(&kept[..head_n]);
        bounded.push(format!(
            "... ({omitted} middle lines omitted; raise --max-lines)"
        ));
        bounded.extend_from_slice(&kept[kept.len() - tail_n..]);
        kept = bounded;
    }

    let emitted_lines = kept.len();
    let body_bytes: usize = kept.iter().map(|l| l.len() + 1).sum();
    let raw_tokens_est = ((raw_bytes.saturating_add(3)) / 4) as u64;
    let emitted_tokens_est = (((body_bytes + 96).saturating_add(3)) / 4) as u64;

    FoldedOutputReport {
        toolchain: toolchain.to_owned(),
        exit_code,
        raw_bytes,
        raw_lines,
        emitted_lines,
        raw_tokens_est,
        emitted_tokens_est,
        collapsed_pass_lines,
        collapsed_progress_lines,
        error_blocks,
        truncated,
        lines: kept,
    }
}

pub fn format_folded_output_compact(rep: &FoldedOutputReport) -> String {
    let exit_lbl = rep
        .exit_code
        .map(|c| c.to_string())
        .unwrap_or_else(|| "?".to_owned());
    let saved_pct = if rep.raw_tokens_est > 0 {
        (rep.raw_tokens_est.saturating_sub(rep.emitted_tokens_est) as f64
            / rep.raw_tokens_est as f64)
            * 100.0
    } else {
        0.0
    };
    let mut out = format!(
        "=== FOLDED OUTPUT (exit={} | {} | {} -> {} lines | ~{} -> ~{} tok, -{:.1}%) ===\n",
        exit_lbl,
        rep.toolchain,
        rep.raw_lines,
        rep.emitted_lines,
        rep.raw_tokens_est,
        rep.emitted_tokens_est,
        saved_pct
    );
    if !rep.lines.is_empty() {
        out.push_str(&rep.lines.join("\n"));
        out.push('\n');
    }
    out
}

/// Executes a command directly (without a shell wrapper) after validating it against
/// `check_command_guardrails`, captures bounded stdout and stderr concurrently, and returns
/// the folded output report along with the exact child exit code.
#[cfg(test)]
pub fn run_folded_command(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    max_lines: usize,
) -> Result<(FoldedOutputReport, i32), String> {
    run_folded_command_with_options(program, args, cwd, max_lines, false)
}

pub fn run_folded_command_with_options(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    max_lines: usize,
    unrestricted_personal_access: bool,
) -> Result<(FoldedOutputReport, i32), String> {
    let prog = program.trim();
    if prog.is_empty() {
        return Err("Missing program name for 'libredb run'".to_owned());
    }
    let prog_base = prog
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(prog)
        .to_ascii_lowercase();
    if matches!(
        prog_base.as_str(),
        "wscript" | "wscript.exe" | "cscript" | "cscript.exe"
    ) || (matches!(prog_base.as_str(), "cmd" | "cmd.exe")
        && args.iter().any(|a| a.eq_ignore_ascii_case("/c")))
    {
        return Err(format!(
            "LibreDB guardrail blocked 'libredb run': shell/script wrapper '{prog}' is forbidden; invoke the target executable directly"
        ));
    }
    let mut display_parts = Vec::with_capacity(args.len() + 1);
    display_parts.push(prog.to_owned());
    display_parts.extend(args.iter().cloned());
    let cmd_display = display_parts.join(" ");

    if let Some(v) =
        check_command_guardrails_with_options(&cmd_display, unrestricted_personal_access)
    {
        return Err(format!(
            "LibreDB guardrail blocked 'libredb run': [{}] {}",
            v.rule, v.message
        ));
    }

    let mut cmd = Command::new(prog);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn '{prog}': {e}"))?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "Failed to capture child stdout".to_owned())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "Failed to capture child stderr".to_owned())?;

    let out_handle = std::thread::spawn(move || read_bounded_pipe(stdout_pipe, MAX_RAW_CAPTURE_BYTES));
    let err_handle = std::thread::spawn(move || read_bounded_pipe(stderr_pipe, MAX_RAW_CAPTURE_BYTES));

    let status = child
        .wait()
        .map_err(|e| format!("Failed waiting for '{prog}': {e}"))?;
    let exit_code = status.code().unwrap_or(1);

    let (out_bytes, out_truncated) = out_handle.join().unwrap_or_default();
    let (err_bytes, err_truncated) = err_handle.join().unwrap_or_default();

    let out_s = String::from_utf8_lossy(&out_bytes);
    let err_s = String::from_utf8_lossy(&err_bytes);
    let combined = match (out_s.is_empty(), err_s.is_empty()) {
        (true, true) => String::new(),
        (false, true) => out_s.into_owned(),
        (true, false) => err_s.into_owned(),
        (false, false) => format!("{out_s}\n{err_s}"),
    };

    let mut rep = fold_cli_output(&combined, Some(exit_code), max_lines);
    if out_truncated || err_truncated {
        rep.truncated = true;
        rep.lines.push(
            "... (raw output exceeded 16 MiB capture cap; remaining stream drained cleanly)"
                .to_owned(),
        );
        rep.emitted_lines = rep.lines.len();
    }
    Ok((rep, exit_code))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_git_diff_ref_blocks_option_injection_and_allows_ranges() {
        assert!(validate_git_diff_ref("HEAD~1").is_ok());
        assert!(validate_git_diff_ref("main..HEAD").is_ok());
        assert!(validate_git_diff_ref("v2.4.9...HEAD").is_ok());
        assert!(validate_git_diff_ref("HEAD@{1}").is_ok());
        assert!(validate_git_diff_ref("--output=/tmp/pwn").is_err());
        assert!(validate_git_diff_ref("-U9999").is_err());
        assert!(validate_git_diff_ref("main --ext-diff").is_err());
        assert!(validate_git_diff_ref("../secret").is_err());
        assert!(validate_git_diff_ref("main;whoami").is_err());
        assert!(validate_git_diff_ref("").is_err());
    }

    #[test]
    fn fold_cli_output_compresses_cargo_pass_and_preserves_failure_blocks() {
        let mut pass_log = String::new();
        for i in 0..15 {
            pass_log.push_str(&format!("\x1b[1;32m   Compiling\x1b[0m crate_{i} v0.1.0\r\n"));
        }
        pass_log.push_str("    Finished `test` profile [unoptimized + debuginfo] target(s) in 1.2s\n");
        pass_log.push_str("     Running unittests src/lib.rs (target/debug/deps/app-123)\n");
        pass_log.push_str("running 50 tests\n");
        for i in 0..50 {
            pass_log.push_str(&format!("test module::case_{i} ... ok\n"));
        }
        pass_log.push_str("test result: ok. 50 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.12s\n");

        let pass_rep = fold_cli_output(&pass_log, Some(0), 80);
        assert_eq!(pass_rep.toolchain, "cargo");
        assert_eq!(pass_rep.collapsed_pass_lines, 50);
        assert!(pass_rep.collapsed_progress_lines >= 15);
        assert!(pass_rep.emitted_lines <= 6);
        assert!(pass_rep.emitted_tokens_est < pass_rep.raw_tokens_est);
        let formatted_pass = format_folded_output_compact(&pass_rep);
        assert!(formatted_pass.contains("test result: ok. 50 passed"));
        assert!(!formatted_pass.contains("\x1b["));

        let fail_log = concat!(
            "   Compiling demo v0.1.0\n",
            "test ok_one ... ok\n",
            "test broken_case ... FAILED\n",
            "\n",
            "failures:\n",
            "\n",
            "---- broken_case stdout ----\n",
            "thread 'broken_case' panicked at src/lib.rs:42:5:\n",
            "assertion `left == right` failed\n",
            "  left: 1\n",
            " right: 2\n",
            "\n",
            "failures:\n",
            "    broken_case\n",
            "\n",
            "test result: FAILED. 1 passed; 1 failed; 0 ignored\n",
        );
        let fail_rep = fold_cli_output(fail_log, Some(101), 80);
        let formatted_fail = format_folded_output_compact(&fail_rep);
        assert!(formatted_fail.contains("broken_case ... FAILED"));
        assert!(formatted_fail.contains("panicked at src/lib.rs:42:5"));
        assert!(formatted_fail.contains("left: 1"));
        assert!(formatted_fail.contains("test result: FAILED."));
    }

    #[test]
    fn fold_cli_output_compresses_pytest_and_dotnet() {
        let pytest_log = concat!(
            "============================= test session starts ==============================\n",
            "platform win32 -- Python 3.12.0, pytest-8.0.0\n",
            "rootdir: /repo\n",
            "collected 3 items\n",
            "tests/test_a.py::test_one PASSED\n",
            "tests/test_a.py::test_two PASSED\n",
            "tests/test_a.py::test_three FAILED\n",
            "=========================== short test summary info ============================\n",
            "FAILED tests/test_a.py::test_three - AssertionError: boom\n",
            "========================= 1 failed, 2 passed in 0.30s ==========================\n",
        );
        let p_rep = fold_cli_output(pytest_log, Some(1), 80);
        assert_eq!(p_rep.toolchain, "pytest");
        assert_eq!(p_rep.collapsed_pass_lines, 2);
        let p_txt = format_folded_output_compact(&p_rep);
        assert!(p_txt.contains("FAILED tests/test_a.py::test_three"));

        let dotnet_log = concat!(
            "MSBuild version 17.10.0 for .NET\n",
            "  Determining projects to restore...\n",
            "  All projects are up-to-date for restore.\n",
            "  App -> /repo/bin/Debug/App.dll\n",
            "Build succeeded.\n",
            "    0 Warning(s)\n",
            "    0 Error(s)\n",
        );
        let d_rep = fold_cli_output(dotnet_log, Some(0), 80);
        assert_eq!(d_rep.toolchain, "dotnet");
        assert!(d_rep.collapsed_progress_lines >= 3);
        let d_txt = format_folded_output_compact(&d_rep);
        assert!(d_txt.contains("Build succeeded."));
    }

    #[test]
    fn run_folded_command_blocks_guardrail_violations_before_spawn() {
        let err = run_folded_command(
            "libredb",
            &["trust".to_owned(), "/some/untrusted/dir".to_owned()],
            None,
            80,
        )
        .unwrap_err();
        assert!(
            err.contains("LibreDB guardrail blocked"),
            "Expected guardrail block on mutating 'libredb trust', got: {err}"
        );

        let err2 = run_folded_command(
            "cmd.exe",
            &["/c".to_owned(), "echo".to_owned(), "hi".to_owned()],
            None,
            80,
        )
        .unwrap_err();
        assert!(
            err2.contains("LibreDB guardrail blocked"),
            "Expected guardrail block on 'cmd.exe /c', got: {err2}"
        );
    }

    #[test]
    fn compute_compact_git_diff_annotates_symbols_and_redacts_secrets() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let repo = std::env::temp_dir().join(format!(
            "libredb_output_fold_diff_{}_{}",
            std::process::id(),
            nanos
        ));
        let _ = std::fs::remove_dir_all(&repo);
        std::fs::create_dir_all(repo.join("src")).unwrap();

        let git = |args: &[&str]| {
            let out = Command::new("git")
                .args(args)
                .current_dir(&repo)
                .output()
                .expect("git must be available");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };

        git(&["init"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["config", "user.name", "Test"]);

        std::fs::write(
            repo.join("src/lib.rs"),
            "pub fn compute_total(a: i32, b: i32) -> i32 {\n    a + b\n}\n\npub fn helper() -> i32 {\n    1\n}\n",
        )
        .unwrap();
        std::fs::write(repo.join(".env"), "API_TOKEN=initial_placeholder\n").unwrap();
        std::fs::write(repo.join("Cargo.lock"), "version = 3\n[[package]]\nname = \"a\"\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "init"]);

        // Modify source, secret file, and lockfile
        std::fs::write(
            repo.join("src/lib.rs"),
            "pub fn compute_total(a: i32, b: i32) -> i32 {\n    a.saturating_add(b)\n}\n\npub fn helper() -> i32 {\n    1\n}\n",
        )
        .unwrap();
        std::fs::write(repo.join(".env"), "API_TOKEN=SUPER_SECRET_VALUE_999\n").unwrap();
        std::fs::write(
            repo.join("Cargo.lock"),
            "version = 3\n[[package]]\nname = \"a\"\nversion = \"2.0.0\"\n",
        )
        .unwrap();

        let rep = compute_compact_git_diff(&repo, &CompactDiffOptions::default(), &[]).unwrap();
        let compact = format_diff_report_compact(&rep, 160);

        assert_eq!(rep.files_changed, 3);
        assert!(
            compact.contains("[fn compute_total L1-L3]"),
            "Expected enclosing symbol annotation, got:\n{compact}"
        );
        assert!(
            compact.contains("syms: compute_total"),
            "Expected touched symbols summary, got:\n{compact}"
        );
        assert!(
            compact.contains("[REDACTED sensitive file]"),
            "Expected .env redaction, got:\n{compact}"
        );
        assert!(
            !compact.contains("SUPER_SECRET_VALUE_999"),
            "Secret value leaked into compact diff:\n{compact}"
        );
        assert!(
            compact.contains("[lockfile body omitted]"),
            "Expected lockfile body omission, got:\n{compact}"
        );

        // Verify staged diff
        git(&["add", "src/lib.rs"]);
        let staged_opts = CompactDiffOptions {
            staged: true,
            ..Default::default()
        };
        let staged_rep = compute_compact_git_diff(&repo, &staged_opts, &[]).unwrap();
        assert_eq!(staged_rep.scope, "staged");
        assert_eq!(staged_rep.files_changed, 1);
        assert_eq!(staged_rep.files[0].path, "src/lib.rs");

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn read_bounded_pipe_drains_oversized_stream_to_eof_without_breaking_writer() {
        let mut cursor = std::io::Cursor::new(vec![b'a'; 10_000]);
        let (buf, truncated) = read_bounded_pipe(&mut cursor, 1024);
        assert_eq!(buf.len(), 1024);
        assert!(truncated);
        assert_eq!(
            cursor.position(),
            10_000,
            "Pipe reader must drain remaining bytes to EOF after reaching cap"
        );
    }

    #[test]
    fn annotate_diff_handles_new_files_multi_symbol_hunks_context_boundaries_and_historical_refs() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let repo = std::env::temp_dir().join(format!(
            "libredb_diff_annot_v251_{}_{}",
            std::process::id(),
            nanos
        ));
        let _ = std::fs::remove_dir_all(&repo);
        std::fs::create_dir_all(repo.join("src")).unwrap();

        let git = |args: &[&str]| {
            let out = Command::new("git")
                .args(args)
                .current_dir(&repo)
                .output()
                .expect("git must be available");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["config", "user.name", "Test"]);

        // Commit 1: separated sections so hunk 1 tests -U1 context boundary and hunk 2 spans alpha+beta
        std::fs::write(
            repo.join("src/mod_a.rs"),
            concat!(
                "pub fn short_prev() -> i32 {\n    1\n}\n",
                "// sep 1\n// sep 2\n// sep 3\n// sep 4\n",
                "pub fn alpha_fn() -> i32 {\n    10\n}\n",
                "pub fn beta_fn() -> i32 {\n    20\n}\n",
            ),
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "v1"]);

        // Commit 2:
        // (a) append a brand-new longer function right after `short_prev` (-U1 context touches `}`)
        // (b) modify across `alpha_fn` + `beta_fn` in one contiguous hunk
        // (c) add a brand-new file with 3 functions of varying lengths
        std::fs::write(
            repo.join("src/mod_a.rs"),
            concat!(
                "pub fn short_prev() -> i32 {\n    1\n}\n",
                "pub fn appended_longer_fn() -> i32 {\n    let a = 1;\n    let b = 2;\n    let c = 3;\n    a + b + c\n}\n",
                "// sep 1\n// sep 2\n// sep 3\n// sep 4\n",
                "pub fn alpha_fn() -> i32 {\n    11\n}\n",
                "pub fn beta_fn() -> i32 {\n    22\n}\n",
            ),
        )
        .unwrap();
        std::fs::write(
            repo.join("src/brand_new.rs"),
            "pub fn big_one() -> i32 {\n    let x = 1;\n    let y = 2;\n    let z = 3;\n    x + y + z\n}\n\npub fn tiny() -> i32 {\n    0\n}\n\npub fn third() -> i32 {\n    9\n}\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "v2"]);

        // Commit 3: completely rewrite mod_a.rs in working tree so line numbers drift
        std::fs::write(
            repo.join("src/mod_a.rs"),
            "// header\n// shifted\n// lines\n// down\n// far\npub fn unrelated_v3() -> i32 {\n    999\n}\n",
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "v3"]);

        // Historical diff HEAD~2..HEAD~1 MUST resolve symbols against HEAD~1 (v2), not v3!
        let opts = CompactDiffOptions {
            git_ref: Some("HEAD~2..HEAD~1".to_owned()),
            ..Default::default()
        };
        let rep = compute_compact_git_diff(&repo, &opts, &[]).unwrap();
        let compact = format_diff_report_compact(&rep, 160);

        let new_file = rep
            .files
            .iter()
            .find(|f| f.path == "src/brand_new.rs")
            .expect("brand_new.rs must be present");
        assert_eq!(
            new_file.hunks[0].symbol.as_deref(),
            Some("[new file: 3 symbols]"),
            "Brand-new file must not pick shortest function as single symbol: {compact}"
        );

        let mod_a = rep
            .files
            .iter()
            .find(|f| f.path == "src/mod_a.rs")
            .expect("mod_a.rs must be present");
        assert!(
            mod_a.hunks.iter().any(|h| {
                h.symbol
                    .as_deref()
                    .is_some_and(|s| s.contains("appended_longer_fn") && !s.contains("short_prev"))
            }),
            "Appended function must not be misattributed to preceding short_prev via -U1 context:\n{compact}"
        );
        assert!(
            mod_a.hunks.iter().any(|h| {
                h.symbol
                    .as_deref()
                    .is_some_and(|s| s.contains("[2 syms: alpha_fn, beta_fn]"))
            }),
            "Multi-symbol hunk must emit multi-symbol annotation:\n{compact}"
        );
        assert!(
            !compact.contains("unrelated_v3"),
            "Historical --ref diff must not read current working-tree v3 symbols:\n{compact}"
        );

        let _ = std::fs::remove_dir_all(&repo);
    }

    #[test]
    fn format_diff_report_compact_strictly_enforces_max_lines_including_headers() {
        let mut files = Vec::new();
        for f_idx in 0..25 {
            let mut hunks = Vec::new();
            for h_idx in 0..5 {
                hunks.push(DiffHunkSummary {
                    old_start: (h_idx * 10 + 1) as u32,
                    old_count: 2,
                    new_start: (h_idx * 10 + 1) as u32,
                    new_count: 3,
                    added: 1,
                    removed: 0,
                    symbol: Some(format!("[fn sym_{f_idx}_{h_idx} L1-L5]")),
                    lines: vec![
                        " context".to_owned(),
                        format!("+let x = {h_idx};"),
                        " context2".to_owned(),
                    ],
                });
            }
            files.push(DiffFileSummary {
                path: format!("src/file_{f_idx}.rs"),
                status: "M".to_owned(),
                added: 5,
                removed: 0,
                redacted: false,
                binary: false,
                lockfile_omitted: false,
                symbols_touched: vec![format!("sym_{f_idx}_0")],
                hunks,
            });
        }
        let rep = CompactDiffReport {
            scope: "ref:v1..v2".to_owned(),
            files_changed: files.len(),
            total_added: 125,
            total_removed: 0,
            raw_diff_bytes: 50_000,
            truncated: true,
            omitted_lines: 400,
            files,
        };
        let rendered = format_diff_report_compact(&rep, 40);
        let line_count = rendered.lines().count();
        assert!(
            line_count <= 41,
            "Expected <= 41 total lines (1 summary + <= 40 body) for --max-lines 40, got {line_count}:\n{rendered}"
        );
        assert!(
            rendered.contains("files, +") && rendered.contains("diff lines omitted"),
            "Expected omitted files and lines footer:\n{rendered}"
        );
    }
}
