//! Standards-compliant OS secret vault, revision-monotonic `HMAC-SHA256` workspace trust seals
//! (`hmac-sha256:v4:r<rev>:`), ephemeral `0700` `MCP` directory management, and canonical path policies.
//!
//! Modular architecture (`v2.0.0`):
//! - `mod.rs`: Shared domain-separation constants, config loaders, workspace key canonicalization,
//!   and constant-time / encoding primitives.
//! - `ephemeral.rs`: CSPRNG `0700` ephemeral directory creation and `.owner.lock` crash reaping.
//! - `vault.rs`: Windows `DPAPI` and POSIX `ChaCha20-Poly1305` AEAD secret vault & trust anchor init.
//! - `seals.rs`: `WorkspaceTrustLockGuard`, `hmac-sha256:v4:r<rev>:` seals, rollback/loss ratchets,
//!   and `PreMutationSealGuard`.
//! - `path_policy.rs`: Symlink/NTFS-ADS/Win32-dot path policy, `MCP` containment, and `CVE-2022-24765`.

mod backup;
mod ephemeral;
mod path_policy;
mod seals;
mod vault;
#[cfg(test)]
mod tests;

pub use backup::{
    diagnose_untrusted_workspace_db, execute_backup_command, execute_migrate_command,
    execute_read_ldb_command, execute_restore_command, BackupOptions, MigrateOptions,
    ReadLdbOptions, RestoreOptions,
};
#[cfg(test)]
pub use backup::{
    has_valid_portable_backup_manifest, BackupScope,
};
pub(crate) use backup::format_read_ldb_report;
pub(crate) use ephemeral::{
    create_private_ephemeral_dir, ephemeral_workspace_ldb_filename, reap_abandoned_ephemeral_dirs,
};
pub use path_policy::{
    check_mcp_read_path_policy, check_mcp_read_path_policy_with_options,
    check_mcp_workspace_containment, check_tool_write_path_policy_with_base,
    check_tool_write_path_policy_with_options, is_forbidden_mcp_workspace_root,
    sanitize_git_ref_for_prompt, strip_verbatim_prefix,
};
pub(crate) use path_policy::canonicalize_with_missing_tail;
pub use path_policy::is_safe_auto_git_dir;

pub(crate) use seals::{
    has_config_key_fail_closed, is_mcp_external_readonly_allowed,
    is_mcp_untrusted_workspaces_allowed, is_unrestricted_personal_access,
    is_workspace_memory_trusted_with_db, is_workspace_path_authorized_synced,
};
#[cfg(test)]
pub(crate) use seals::{
    is_mcp_workspace_authorized_in_global, workspace_trust_lock_path_for_root,
};
pub use seals::{
    check_global_trust_sync, compute_cognitive_content_digest, detect_workspace_seal_rollback,
    has_prior_workspace_seal_marker, is_unsealed_replacement_of_sealed_workspace,
    is_workspace_memory_trusted, list_trusted_workspaces, revoke_workspace_trust,
    seal_workspace_memory, PreMutationSealGuard, WorkspaceTrustLockGuard,
};

pub use vault::{is_ciphertext_envelope, protect_secret};
#[cfg(any(feature = "git-automation", test))]
pub use vault::unprotect_secret;

use crate::hooks::user_home_dir;
use hmac::Hmac;
use libredb_core::{LibreDb, LibreDbError, NodeKind, OsFileBackend, WriteRequest};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
pub(super) type HmacSha256 = Hmac<Sha256>;

#[cfg(any(windows, test))]
pub(super) const DPAPI_PREFIX: &str = "dpapi:v1:";
pub(super) const VAULT_V1_PREFIX: &str = "vault:v1:";
pub(super) const VAULT_V2_PREFIX: &str = "vault:v2:";
pub(super) const PORTABLE_SECRET_PREFIX: &str = "portable_plain:";
pub(super) const VAULT_AEAD_AAD: &[u8] = b"LibreDB::CredentialVault::v2";
pub(super) const CONTENT_DIGEST_DOMAIN: &[u8] = b"LibreDB::CognitiveContent::v4\0";
pub(super) const SEAL_V4_DOMAIN_SEP: &[u8] = b"LibreDB::WorkspaceTrustSeal::v4\0";
pub(super) const SEAL_V4_REV_DOMAIN_SEP: &[u8] = b"LibreDB::WorkspaceTrustSeal::v4r\0";
pub(super) const TRUST_SECRET_KEY: &str = "sys::trust_anchor_secret";
pub(super) const TRUST_SEALS_KEY: &str = "sys::trust_seals";
pub(super) const BACKUP_MANIFEST_KEY: &str = "sys::backup_manifest";


pub fn load_config_list(
    global_db: Option<&LibreDb>,
    proj_db: Option<&LibreDb>,
    key: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    for db_opt in [global_db, proj_db] {
        if let Some(db) = db_opt {
            if let Ok(rec) = db.get_by_key(NodeKind::Config, key) {
                for item in String::from_utf8_lossy(&rec.payload).split([',', ';', '\n']) {
                    let s = item.trim();
                    if !s.is_empty() && !out.iter().any(|x: &String| x.eq_ignore_ascii_case(s)) {
                        out.push(s.to_owned());
                    }
                }
            }
        }
    }
    out
}

/// Resolves a boolean configuration toggle (`proj_db` overrides `global_db`, falling back to `default_val`).
pub fn load_bool_config(
    global_db: Option<&LibreDb>,
    proj_db: Option<&LibreDb>,
    key: &str,
    default_val: bool,
) -> bool {
    for db_opt in [proj_db, global_db] {
        if let Some(db) = db_opt {
            if let Ok(rec) = db.get_by_key(NodeKind::Config, key) {
                let low = String::from_utf8_lossy(&rec.payload).trim().to_ascii_lowercase();
                if matches!(low.as_str(), "1" | "true" | "yes" | "on") {
                    return true;
                }
                if matches!(low.as_str(), "0" | "false" | "no" | "off") {
                    return false;
                }
            }
        }
    }
    default_val
}

/// Resolves an unsigned integer configuration value (`proj_db` overrides `global_db`, falling back to `default_val`).
pub fn load_u64_config(
    global_db: Option<&LibreDb>,
    proj_db: Option<&LibreDb>,
    key: &str,
    default_val: u64,
) -> u64 {
    for db_opt in [proj_db, global_db] {
        if let Some(db) = db_opt {
            if let Ok(rec) = db.get_by_key(NodeKind::Config, key) {
                if let Ok(n) = String::from_utf8_lossy(&rec.payload).trim().parse::<u64>() {
                    return n;
                }
            }
        }
    }
    default_val
}

/// Resolves a string configuration value (`proj_db` overrides `global_db`).
#[cfg(feature = "git-automation")]
pub fn load_string_config(
    global_db: Option<&LibreDb>,
    proj_db: Option<&LibreDb>,
    key: &str,
) -> Option<String> {
    for db_opt in [proj_db, global_db] {
        if let Some(db) = db_opt {
            if let Ok(rec) = db.get_by_key(NodeKind::Config, key) {
                let val = String::from_utf8_lossy(&rec.payload).trim().to_owned();
                if !val.is_empty() {
                    return Some(val);
                }
            }
        }
    }
    None
}

/// Returns `(mtime_ns, file_len)` of `<ws_root>/.git/index` if present and bounded (`<= 16 MiB`),
/// or `None` when no readable `.git/index` exists. Used as an `O(1)` stat signature for RAM caching.
pub(crate) fn git_index_stat_sig(ws_root: &Path) -> Option<(u128, u64)> {
    let git_entry = ws_root.join(".git");
    if !git_entry.is_dir() {
        return None;
    }
    let index_path = git_entry.join("index");
    let meta = index_path.metadata().ok()?;
    if meta.len() == 0 || meta.len() > 16 * 1024 * 1024 {
        return None;
    }
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0u128, |d| d.as_nanos());
    Some((mtime_ns, meta.len()))
}

/// Checks whether `ws_root`'s `.git/index` tracks `.agents/memory.ldb` or `.agents/memory.db`
/// in `< 0.05 ms` pure Rust without spawning `git.exe`, memoized in RAM by `(mtime_ns, len)`.
pub fn is_git_index_tracking_agents_db(ws_root: &Path) -> bool {
    static CACHE: std::sync::OnceLock<
        parking_lot::Mutex<std::collections::HashMap<PathBuf, (u128, u64, bool)>>,
    > = std::sync::OnceLock::new();

    let Some((mtime_ns, len)) = git_index_stat_sig(ws_root) else {
        return false;
    };
    let index_path = ws_root.join(".git").join("index");
    let cache = CACHE.get_or_init(|| parking_lot::Mutex::new(std::collections::HashMap::new()));
    if mtime_ns != 0 {
        let guard = cache.lock();
        if let Some(&(c_mtime, c_len, c_tracks)) = guard.get(&index_path) {
            if c_mtime == mtime_ns && c_len == len {
                return c_tracks;
            }
        }
    }
    let Ok(raw) = fs::read(&index_path) else {
        return false;
    };
    let tracks =
        contains_subslice(&raw, b".agents/memory.ldb") || contains_subslice(&raw, b".agents/memory.db");
    if mtime_ns != 0 {
        let mut guard = cache.lock();
        if guard.len() >= 128 && !guard.contains_key(&index_path) {
            guard.clear();
        }
        guard.insert(index_path, (mtime_ns, len, tracks));
    }
    tracks
}

/// Normalizes a workspace path into a canonical lookup key across verbatim UNC, mapped drives, and slashes.
pub fn normalize_workspace_key(path: &Path) -> String {
    let resolved = canonicalize_with_missing_tail(path).unwrap_or_else(|| path.to_path_buf());
    let cleaned = strip_verbatim_prefix(&resolved);
    let mut s = cleaned.to_string_lossy().replace('\\', "/");
    while s.len() > 3 && s.ends_with('/') {
        s.pop();
    }
    if cfg!(windows) {
        s.to_ascii_lowercase()
    } else {
        s
    }
}

/// Returns true if `key` addresses a security-critical internal configuration namespace
/// (`sys::*`, `trust:*`, `workspace:*`, `workspace_id::*`) that must never be mutated via
/// generic `libredb config set/unset`, `libredb put`, or `libredb deprecate`.
pub fn is_reserved_security_config_key(key: &str) -> bool {
    libredb_core::is_reserved_security_config_key(key)
}

/// Returns true if `key` addresses either a reserved internal trust/system namespace or a
/// privileged host/MCP/guardrail policy switch (`mcp:*`, `gitea_allow_insecure_http`,
/// `guardrail:allow_staged_files`) that must never be mutated via low-level `libredb put`
/// or `libredb deprecate`.
pub fn is_admin_only_security_config_key(key: &str) -> bool {
    libredb_core::is_admin_only_security_config_key(key)
}


/// Computes a deterministic collision-free `Config` key (`workspace_id::<16-hex>`) from a
/// normalized workspace path so distinct repositories sharing the same folder basename never
/// overwrite or revoke one another's learned workspace records.
pub fn workspace_id_config_key(norm: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"LibreDB::WorkspaceIdKey::v1\0");
    h.update(norm.as_bytes());
    let digest = h.finalize();
    format!("workspace_id::{}", hex_encode(&digest[..8]))
}


/// Returns true if `ws_root` resides inside an Antigravity per-conversation private brain folder
/// (`~/.gemini/antigravity*/brain/<cid>`).
pub fn is_private_brain_workspace(ws_root: &Path) -> bool {
    let norm = normalize_workspace_key(ws_root);
    let home_norm = normalize_workspace_key(&user_home_dir());
    if norm.starts_with(&format!("{home_norm}/.gemini/")) && norm.contains("/brain/") {
        return true;
    }
    [
        "/.gemini/antigravity/brain/",
        "/.gemini/antigravity-ide/brain/",
        "/.gemini/antigravity-cli/brain/",
    ]
    .iter()
    .any(|pat| norm.contains(pat) || norm.ends_with(pat.trim_end_matches('/')))
}

const HOST_ROOTS_FILENAME: &str = ".host_roots.json";
const QUARANTINE_NOTIFIED_FILENAME: &str = ".quarantine_notified.json";
const HOST_SESSION_TTL_SECS: u64 = 24 * 3600;
const HOST_SESSION_REFRESH_COOLDOWN_SECS: u64 = 60;
const MAX_HOST_SESSION_ROOTS: usize = 64;
const MAX_QUARANTINE_NOTICES: usize = 128;
const MAX_SIDECAR_JSON_BYTES: u64 = 256 * 1024;

fn current_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn is_symlink_path(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink())
}

fn read_bounded_sidecar_json<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    if is_symlink_path(path) {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_SIDECAR_JSON_BYTES {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn write_private_json_atomic(path: &Path, bytes: &[u8]) {
    let Some(parent) = path.parent() else {
        return;
    };
    if !parent.is_dir() || is_symlink_path(parent) || is_symlink_path(path) {
        return;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(".state.json");
    let tmp_path = parent.join(format!("{fname}.tmp.{}.{nanos}", std::process::id()));

    let write_res = {
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true).mode(0o600);
            opts.open(&tmp_path).and_then(|mut f| {
                f.write_all(bytes)?;
                f.sync_all()?;
                fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
            })
        }
        #[cfg(not(unix))]
        {
            use std::io::Write;
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            opts.open(&tmp_path).and_then(|mut f| {
                f.write_all(bytes)?;
                f.sync_all()
            })
        }
    };
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
        return;
    }
    if fs::rename(&tmp_path, path).is_err() {
        #[cfg(windows)]
        {
            let _ = fs::remove_file(path);
            let _ = fs::rename(&tmp_path, path);
        }
        let _ = fs::remove_file(&tmp_path);
    }
}

/// Resolves the project root `<home>/.gemini/{antigravity,antigravity-ide,antigravity-cli}/scratch/<project>`
/// when `path` points to `<project>` or inside it, failing closed on `scratch` itself or any symlink
/// escaping outside `scratch/`.
pub fn extract_antigravity_scratch_project_root(path: &Path) -> Option<PathBuf> {
    let canon = canonicalize_with_missing_tail(path)?;
    let canon_norm = normalize_workspace_key(&canon);
    let home_canon = canonicalize_with_missing_tail(&user_home_dir()).unwrap_or_else(user_home_dir);
    for prod in ["antigravity", "antigravity-ide", "antigravity-cli"] {
        let scratch_dir = home_canon.join(".gemini").join(prod).join("scratch");
        let scratch_canon = canonicalize_with_missing_tail(&scratch_dir).unwrap_or(scratch_dir);
        let base_norm = normalize_workspace_key(&scratch_canon);
        let prefix = format!("{base_norm}/");
        if let Some(rel) = canon_norm.strip_prefix(&prefix) {
            let seg = rel.split('/').next().unwrap_or("");
            if seg.is_empty() || seg == "." || seg == ".." {
                return None;
            }
            let proj_root = scratch_canon.join(seg);
            if !proj_root.is_dir() {
                return None;
            }
            let proj_canon = canonicalize_with_missing_tail(&proj_root)?;
            let proj_norm = normalize_workspace_key(&proj_canon);
            if proj_norm.starts_with(&prefix) && !is_forbidden_mcp_workspace_root(&proj_canon) {
                return Some(proj_canon);
            }
            return None;
        }
    }
    None
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct HostSessionRootsFile {
    entries: Vec<HostSessionRootEntry>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]
struct HostSessionRootEntry {
    norm: String,
    path: String,
    seen_at: u64,
}

pub(crate) fn record_host_session_workspace_roots(global_dir: &Path, roots: &[PathBuf]) {
    if roots.is_empty() || !global_dir.is_dir() || is_symlink_path(global_dir) {
        return;
    }
    let state_path = global_dir.join(HOST_ROOTS_FILENAME);
    let now = current_unix_secs();
    let mut state: HostSessionRootsFile =
        read_bounded_sidecar_json(&state_path).unwrap_or_default();

    state.entries.retain(|e| {
        e.seen_at <= now.saturating_add(300)
            && now.saturating_sub(e.seen_at) <= HOST_SESSION_TTL_SECS
            && Path::new(&e.path).is_dir()
    });

    let mut changed = false;
    for raw in roots {
        let Some(canon) = canonicalize_with_missing_tail(raw) else {
            continue;
        };
        if !canon.is_dir()
            || is_forbidden_mcp_workspace_root(&canon)
            || is_private_brain_workspace(&canon)
        {
            continue;
        }
        let norm = normalize_workspace_key(&canon);
        let path_str = strip_verbatim_prefix(&canon).to_string_lossy().into_owned();
        if let Some(existing) = state.entries.iter_mut().find(|e| e.norm == norm) {
            if now.saturating_sub(existing.seen_at) >= HOST_SESSION_REFRESH_COOLDOWN_SECS
                || existing.path != path_str
            {
                existing.path = path_str;
                existing.seen_at = now;
                changed = true;
            }
        } else {
            state.entries.push(HostSessionRootEntry {
                norm,
                path: path_str,
                seen_at: now,
            });
            changed = true;
        }
    }

    if !changed {
        return;
    }
    state.entries.sort_by(|a, b| b.seen_at.cmp(&a.seen_at));
    state.entries.truncate(MAX_HOST_SESSION_ROOTS);
    if let Ok(bytes) = serde_json::to_vec(&state) {
        write_private_json_atomic(&state_path, &bytes);
        invalidate_host_roots_cache(&state_path);
    }
}

type HostRootsCacheMap =
    std::collections::HashMap<PathBuf, (u128, u64, Vec<HostSessionRootEntry>)>;

fn host_roots_cache() -> &'static parking_lot::Mutex<HostRootsCacheMap> {
    static CACHE: std::sync::OnceLock<parking_lot::Mutex<HostRootsCacheMap>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| parking_lot::Mutex::new(std::collections::HashMap::new()))
}

fn invalidate_host_roots_cache(state_path: &Path) {
    host_roots_cache().lock().remove(state_path);
}

pub(crate) fn load_active_host_session_workspace_roots(global_dir: &Path) -> Vec<PathBuf> {
    if !global_dir.is_dir() || is_symlink_path(global_dir) {
        return Vec::new();
    }
    let state_path = global_dir.join(HOST_ROOTS_FILENAME);
    if is_symlink_path(&state_path) {
        return Vec::new();
    }
    let Ok(meta) = fs::symlink_metadata(&state_path) else {
        return Vec::new();
    };
    if !meta.is_file() || meta.len() > MAX_SIDECAR_JSON_BYTES {
        return Vec::new();
    }
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0u128, |d| d.as_nanos());
    let len = meta.len();

    let entries = {
        let cached = if mtime_ns != 0 {
            host_roots_cache()
                .lock()
                .get(&state_path)
                .filter(|(cm, cl, _)| *cm == mtime_ns && *cl == len)
                .map(|(_, _, e)| e.clone())
        } else {
            None
        };
        if let Some(e) = cached {
            e
        } else {
            let Some(state) = read_bounded_sidecar_json::<HostSessionRootsFile>(&state_path) else {
                return Vec::new();
            };
            if mtime_ns != 0 {
                let mut guard = host_roots_cache().lock();
                if guard.len() >= 16 && !guard.contains_key(&state_path) {
                    guard.clear();
                }
                guard.insert(state_path, (mtime_ns, len, state.entries.clone()));
            }
            state.entries
        }
    };

    let now = current_unix_secs();
    let mut out = Vec::new();
    for entry in entries {
        if entry.seen_at > now.saturating_add(300)
            || now.saturating_sub(entry.seen_at) > HOST_SESSION_TTL_SECS
        {
            continue;
        }
        let p = PathBuf::from(&entry.path);
        if p.is_dir()
            && !is_forbidden_mcp_workspace_root(&p)
            && !is_private_brain_workspace(&p)
        {
            out.push(p);
        }
    }
    out
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct QuarantineNoticeFile {
    entries: Vec<QuarantineNoticeEntry>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]
struct QuarantineNoticeEntry {
    key: String,
    seen_at: u64,
}

pub(crate) fn claim_quarantine_notice_once(
    global_dir: &Path,
    scope_cid: &str,
    ws_norm: &str,
) -> bool {
    if !global_dir.is_dir() || is_symlink_path(global_dir) {
        return false;
    }
    let state_path = global_dir.join(QUARANTINE_NOTIFIED_FILENAME);
    let now = current_unix_secs();
    let mut state: QuarantineNoticeFile =
        read_bounded_sidecar_json(&state_path).unwrap_or_default();
    state.entries.retain(|e| {
        e.seen_at <= now.saturating_add(300)
            && now.saturating_sub(e.seen_at) <= HOST_SESSION_TTL_SECS
    });
    let key = format!("{scope_cid}::{ws_norm}");
    if state.entries.iter().any(|e| e.key == key) {
        return false;
    }
    state.entries.push(QuarantineNoticeEntry { key, seen_at: now });
    state.entries.sort_by(|a, b| b.seen_at.cmp(&a.seen_at));
    state.entries.truncate(MAX_QUARANTINE_NOTICES);
    if let Ok(bytes) = serde_json::to_vec(&state) {
        write_private_json_atomic(&state_path, &bytes);
    }
    true
}


pub(super) fn secure_zero(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            core::ptr::write_volatile(b, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

pub(super) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(super) fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

pub(super) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub(super) fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() || clean.len() % 4 != 0 {
        return None;
    }
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for chunk in clean.chunks(4) {
        let v0 = val(chunk[0])?;
        let v1 = val(chunk[1])?;
        let v2 = if chunk[2] == b'=' { 0 } else { val(chunk[2])? };
        let v3 = if chunk[3] == b'=' { 0 } else { val(chunk[3])? };
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((n >> 16) & 0xFF) as u8);
        if chunk[2] != b'=' {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if chunk[3] != b'=' {
            out.push((n & 0xFF) as u8);
        }
    }
    Some(out)
}

