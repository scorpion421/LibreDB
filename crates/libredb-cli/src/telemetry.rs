//! Built-in token-consumption and savings telemetry (`libredb savings` / `libredb report`).
//!
//! Combines three clearly separated accounting views without touching cognitive trust seals:
//! 1. Live numeric event counters recorded atomically in `~/.gemini/libredb/telemetry.ldb` via
//!    cross-process-locked `LibreDb::transact_key` (`day::<ymd>` + per-workspace `ws_day::<hash>::<ymd>`),
//! 2. Bounded single-pass streaming inspection of local `Antigravity` conversation transcripts
//!    (`~/.gemini/antigravity/brain/<cid>/.system_generated/logs/transcript.jsonl`), enforcing
//!    `MAX_TRANSCRIPT_LINE_BYTES` (`8 MiB`) *during* chunked reading plus scan count/byte budgets, and
//! 3. Genuine provider-reported billing usage (`input_tokens`, `cache_read_tokens`, `output_tokens`)
//!    recorded on `PLANNER_RESPONSE` steps when present in transcripts.

use libredb_core::crc::{count_tokens_exact, hash_key};
use libredb_core::{LibreDb, NodeKind, WriteRequest};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum lookback window (`10` years) accepted by `libredb savings --days` and MCP `savings`.
pub const MAX_SAVINGS_DAYS: u64 = 3_660;
/// Maximum single JSONL line length (`8 MiB`) buffered in RAM; longer lines are drained in-place.
pub const MAX_TRANSCRIPT_LINE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum number of conversation transcripts inspected in a single `savings` invocation.
pub const MAX_TRANSCRIPTS_SCANNED: usize = 512;
/// Maximum cumulative transcript bytes read across a single `savings` invocation (`512 MiB`).
pub const MAX_TOTAL_TRANSCRIPT_SCAN_BYTES: u64 = 512 * 1024 * 1024;

static TELEMETRY_SUPPRESSED: AtomicBool = AtomicBool::new(false);

pub fn set_telemetry_suppressed(suppressed: bool) {
    TELEMETRY_SUPPRESSED.store(suppressed, Ordering::Relaxed);
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavingsMetrics {
    pub skeleton_calls: u64,
    pub skeleton_zero_repeat_hits: u64,
    pub skeleton_baseline_tokens: u64,
    pub skeleton_emitted_tokens: u64,

    pub fim_calls: u64,
    pub fim_baseline_tokens: u64,
    pub fim_emitted_tokens: u64,

    pub impact_calls: u64,
    pub impact_baseline_tokens: u64,
    pub impact_emitted_tokens: u64,

    pub pulse_calls: u64,
    pub pulse_baseline_tokens: u64,
    pub pulse_emitted_tokens: u64,

    pub skill_slice_calls: u64,
    pub skill_baseline_tokens: u64,
    pub skill_emitted_tokens: u64,

    pub hook_hydrated_turns: u64,
    pub hook_dedup_skipped_turns: u64,
    pub hook_symbol_shifts: u64,
    #[serde(default)]
    pub hook_symbol_shift_tokens: u64,
    pub hook_baseline_tokens: u64,
    pub hook_emitted_tokens: u64,

    #[serde(default)]
    pub fold_calls: u64,
    #[serde(default)]
    pub fold_baseline_tokens: u64,
    #[serde(default)]
    pub fold_emitted_tokens: u64,
}

impl SavingsMetrics {
    pub fn add_assign(&mut self, rhs: &Self) {
        self.skeleton_calls = self.skeleton_calls.saturating_add(rhs.skeleton_calls);
        self.skeleton_zero_repeat_hits = self
            .skeleton_zero_repeat_hits
            .saturating_add(rhs.skeleton_zero_repeat_hits);
        self.skeleton_baseline_tokens = self
            .skeleton_baseline_tokens
            .saturating_add(rhs.skeleton_baseline_tokens);
        self.skeleton_emitted_tokens = self
            .skeleton_emitted_tokens
            .saturating_add(rhs.skeleton_emitted_tokens);

        self.fim_calls = self.fim_calls.saturating_add(rhs.fim_calls);
        self.fim_baseline_tokens = self.fim_baseline_tokens.saturating_add(rhs.fim_baseline_tokens);
        self.fim_emitted_tokens = self.fim_emitted_tokens.saturating_add(rhs.fim_emitted_tokens);

        self.impact_calls = self.impact_calls.saturating_add(rhs.impact_calls);
        self.impact_baseline_tokens = self
            .impact_baseline_tokens
            .saturating_add(rhs.impact_baseline_tokens);
        self.impact_emitted_tokens = self
            .impact_emitted_tokens
            .saturating_add(rhs.impact_emitted_tokens);

        self.pulse_calls = self.pulse_calls.saturating_add(rhs.pulse_calls);
        self.pulse_baseline_tokens = self
            .pulse_baseline_tokens
            .saturating_add(rhs.pulse_baseline_tokens);
        self.pulse_emitted_tokens = self
            .pulse_emitted_tokens
            .saturating_add(rhs.pulse_emitted_tokens);

        self.skill_slice_calls = self.skill_slice_calls.saturating_add(rhs.skill_slice_calls);
        self.skill_baseline_tokens = self
            .skill_baseline_tokens
            .saturating_add(rhs.skill_baseline_tokens);
        self.skill_emitted_tokens = self
            .skill_emitted_tokens
            .saturating_add(rhs.skill_emitted_tokens);

        self.hook_hydrated_turns = self.hook_hydrated_turns.saturating_add(rhs.hook_hydrated_turns);
        self.hook_dedup_skipped_turns = self
            .hook_dedup_skipped_turns
            .saturating_add(rhs.hook_dedup_skipped_turns);
        self.hook_symbol_shifts = self.hook_symbol_shifts.saturating_add(rhs.hook_symbol_shifts);
        self.hook_symbol_shift_tokens = self
            .hook_symbol_shift_tokens
            .saturating_add(rhs.hook_symbol_shift_tokens);
        self.hook_baseline_tokens = self
            .hook_baseline_tokens
            .saturating_add(rhs.hook_baseline_tokens);
        self.hook_emitted_tokens = self.hook_emitted_tokens.saturating_add(rhs.hook_emitted_tokens);

        self.fold_calls = self.fold_calls.saturating_add(rhs.fold_calls);
        self.fold_baseline_tokens = self
            .fold_baseline_tokens
            .saturating_add(rhs.fold_baseline_tokens);
        self.fold_emitted_tokens = self.fold_emitted_tokens.saturating_add(rhs.fold_emitted_tokens);
    }

    pub fn max_merge(&self, rhs: &Self) -> Self {
        Self {
            skeleton_calls: self.skeleton_calls.max(rhs.skeleton_calls),
            skeleton_zero_repeat_hits: self
                .skeleton_zero_repeat_hits
                .max(rhs.skeleton_zero_repeat_hits),
            skeleton_baseline_tokens: self
                .skeleton_baseline_tokens
                .max(rhs.skeleton_baseline_tokens),
            skeleton_emitted_tokens: self
                .skeleton_emitted_tokens
                .max(rhs.skeleton_emitted_tokens),

            fim_calls: self.fim_calls.max(rhs.fim_calls),
            fim_baseline_tokens: self.fim_baseline_tokens.max(rhs.fim_baseline_tokens),
            fim_emitted_tokens: self.fim_emitted_tokens.max(rhs.fim_emitted_tokens),

            impact_calls: self.impact_calls.max(rhs.impact_calls),
            impact_baseline_tokens: self.impact_baseline_tokens.max(rhs.impact_baseline_tokens),
            impact_emitted_tokens: self.impact_emitted_tokens.max(rhs.impact_emitted_tokens),

            pulse_calls: self.pulse_calls.max(rhs.pulse_calls),
            pulse_baseline_tokens: self.pulse_baseline_tokens.max(rhs.pulse_baseline_tokens),
            pulse_emitted_tokens: self.pulse_emitted_tokens.max(rhs.pulse_emitted_tokens),

            skill_slice_calls: self.skill_slice_calls.max(rhs.skill_slice_calls),
            skill_baseline_tokens: self.skill_baseline_tokens.max(rhs.skill_baseline_tokens),
            skill_emitted_tokens: self.skill_emitted_tokens.max(rhs.skill_emitted_tokens),

            hook_hydrated_turns: self.hook_hydrated_turns.max(rhs.hook_hydrated_turns),
            hook_dedup_skipped_turns: self
                .hook_dedup_skipped_turns
                .max(rhs.hook_dedup_skipped_turns),
            hook_symbol_shifts: self.hook_symbol_shifts.max(rhs.hook_symbol_shifts),
            hook_symbol_shift_tokens: self
                .hook_symbol_shift_tokens
                .max(rhs.hook_symbol_shift_tokens),
            hook_baseline_tokens: self.hook_baseline_tokens.max(rhs.hook_baseline_tokens),
            hook_emitted_tokens: self.hook_emitted_tokens.max(rhs.hook_emitted_tokens),

            fold_calls: self.fold_calls.max(rhs.fold_calls),
            fold_baseline_tokens: self.fold_baseline_tokens.max(rhs.fold_baseline_tokens),
            fold_emitted_tokens: self.fold_emitted_tokens.max(rhs.fold_emitted_tokens),
        }
    }

    pub fn total_baseline_tokens(&self) -> u64 {
        self.skeleton_baseline_tokens
            .saturating_add(self.fim_baseline_tokens)
            .saturating_add(self.impact_baseline_tokens)
            .saturating_add(self.pulse_baseline_tokens)
            .saturating_add(self.skill_baseline_tokens)
            .saturating_add(self.hook_baseline_tokens)
            .saturating_add(self.fold_baseline_tokens)
    }

    pub fn total_emitted_tokens(&self) -> u64 {
        self.skeleton_emitted_tokens
            .saturating_add(self.fim_emitted_tokens)
            .saturating_add(self.impact_emitted_tokens)
            .saturating_add(self.pulse_emitted_tokens)
            .saturating_add(self.skill_emitted_tokens)
            .saturating_add(self.hook_emitted_tokens)
            .saturating_add(self.fold_emitted_tokens)
    }

    pub fn net_tokens_saved(&self) -> u64 {
        self.total_baseline_tokens()
            .saturating_sub(self.total_emitted_tokens())
    }

    pub fn savings_pct(&self) -> f64 {
        let base = self.total_baseline_tokens();
        if base == 0 {
            0.0
        } else {
            (self.net_tokens_saved() as f64 / base as f64) * 100.0
        }
    }
}

/// Genuine LLM provider billing counters extracted from `PLANNER_RESPONSE` transcript steps.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderReportedUsage {
    pub planner_steps: u64,
    pub input_tokens: u64,
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub cache_creation_tokens: u64,
    #[serde(default)]
    pub uncached_input_tokens: u64,
    pub output_tokens: u64,
    #[serde(default)]
    pub model_switches: u64,
}

impl ProviderReportedUsage {
    pub fn add_assign(&mut self, rhs: &Self) {
        self.planner_steps = self.planner_steps.saturating_add(rhs.planner_steps);
        self.input_tokens = self.input_tokens.saturating_add(rhs.input_tokens);
        self.cache_read_tokens = self.cache_read_tokens.saturating_add(rhs.cache_read_tokens);
        self.cache_creation_tokens = self
            .cache_creation_tokens
            .saturating_add(rhs.cache_creation_tokens);
        self.uncached_input_tokens = self
            .uncached_input_tokens
            .saturating_add(rhs.uncached_input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(rhs.output_tokens);
        self.model_switches = self.model_switches.saturating_add(rhs.model_switches);
    }

    pub fn cache_hit_pct(&self) -> f64 {
        if self.input_tokens == 0 {
            0.0
        } else {
            ((self.cache_read_tokens.min(self.input_tokens)) as f64 / self.input_tokens as f64)
                * 100.0
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavingsReport {
    pub scope_label: String,
    pub token_estimation_method: String,
    pub conversations_analyzed: usize,
    pub transcripts_scanned: usize,
    pub scan_truncated: bool,
    pub active_days: usize,
    /// Backwards-compatible alias for `estimated_counterfactual_tokens`.
    pub without_libredb_tokens: u64,
    /// Backwards-compatible alias for `observed_libredb_tokens_approx`.
    pub with_libredb_tokens: u64,
    /// Backwards-compatible alias for `estimated_tokens_avoided`.
    pub net_tokens_saved: u64,
    pub observed_libredb_tokens_approx: u64,
    pub estimated_counterfactual_tokens: u64,
    pub estimated_tokens_avoided: u64,
    pub savings_percent: f64,
    pub compression_factor: f64,
    pub metrics: SavingsMetrics,
    pub ledger_only_metrics: SavingsMetrics,
    pub transcript_only_metrics: SavingsMetrics,
    pub provider_reported_usage: ProviderReportedUsage,
    #[serde(default)]
    pub provider_cache_hit_percent: f64,
    pub per_day: BTreeMap<String, SavingsMetrics>,
}

#[derive(Debug, Clone, Copy)]
pub enum TelemetryEvent {
    Skeleton {
        zero_repeat_hits: u64,
        baseline_tokens: u64,
        emitted_tokens: u64,
    },
    Fim {
        baseline_tokens: u64,
        emitted_tokens: u64,
    },
    Impact {
        baseline_tokens: u64,
        emitted_tokens: u64,
    },
    Pulse {
        baseline_tokens: u64,
        emitted_tokens: u64,
    },
    SkillSlice {
        baseline_tokens: u64,
        emitted_tokens: u64,
    },
    HookHydration {
        dedup_skipped: bool,
        baseline_tokens: u64,
        emitted_tokens: u64,
    },
    HookSymbolShift {
        reread_tokens_avoided: u64,
    },
    OutputFold {
        baseline_tokens: u64,
        emitted_tokens: u64,
    },
}

impl TelemetryEvent {
    fn to_metrics_delta(self) -> SavingsMetrics {
        let mut delta = SavingsMetrics::default();
        match self {
            TelemetryEvent::Skeleton {
                zero_repeat_hits,
                baseline_tokens,
                emitted_tokens,
            } => {
                delta.skeleton_calls = 1;
                delta.skeleton_zero_repeat_hits = zero_repeat_hits;
                delta.skeleton_baseline_tokens = baseline_tokens.max(emitted_tokens);
                delta.skeleton_emitted_tokens = emitted_tokens;
            }
            TelemetryEvent::Fim {
                baseline_tokens,
                emitted_tokens,
            } => {
                delta.fim_calls = 1;
                delta.fim_baseline_tokens = baseline_tokens.max(emitted_tokens);
                delta.fim_emitted_tokens = emitted_tokens;
            }
            TelemetryEvent::Impact {
                baseline_tokens,
                emitted_tokens,
            } => {
                delta.impact_calls = 1;
                delta.impact_baseline_tokens = baseline_tokens.max(emitted_tokens);
                delta.impact_emitted_tokens = emitted_tokens;
            }
            TelemetryEvent::Pulse {
                baseline_tokens,
                emitted_tokens,
            } => {
                delta.pulse_calls = 1;
                delta.pulse_baseline_tokens = baseline_tokens.max(emitted_tokens);
                delta.pulse_emitted_tokens = emitted_tokens;
            }
            TelemetryEvent::SkillSlice {
                baseline_tokens,
                emitted_tokens,
            } => {
                delta.skill_slice_calls = 1;
                delta.skill_baseline_tokens = baseline_tokens.max(emitted_tokens);
                delta.skill_emitted_tokens = emitted_tokens;
            }
            TelemetryEvent::HookHydration {
                dedup_skipped,
                baseline_tokens,
                emitted_tokens,
            } => {
                if dedup_skipped {
                    delta.hook_dedup_skipped_turns = 1;
                    delta.hook_baseline_tokens = baseline_tokens.max(emitted_tokens);
                    delta.hook_emitted_tokens = emitted_tokens;
                } else {
                    delta.hook_hydrated_turns = 1;
                    delta.hook_baseline_tokens = baseline_tokens.max(emitted_tokens);
                    delta.hook_emitted_tokens = emitted_tokens;
                }
            }
            TelemetryEvent::HookSymbolShift {
                reread_tokens_avoided,
            } => {
                // Keep index freshness shifts strictly separated from LLM prompt-token savings so
                // `TOTAL avoided LLM tokens` never includes synthetic full-file reread estimates.
                delta.hook_symbol_shifts = 1;
                delta.hook_symbol_shift_tokens = reread_tokens_avoided;
            }
            TelemetryEvent::OutputFold {
                baseline_tokens,
                emitted_tokens,
            } => {
                delta.fold_calls = 1;
                delta.fold_baseline_tokens = baseline_tokens.max(emitted_tokens);
                delta.fold_emitted_tokens = emitted_tokens;
            }
        }
        delta
    }
}

fn default_telemetry_ldb_path() -> Option<PathBuf> {
    if TELEMETRY_SUPPRESSED.load(Ordering::Relaxed)
        || env::var_os("LIBREDB_DISABLE_TELEMETRY").is_some()
    {
        return None;
    }
    if let Some(custom_p) = env::var_os("LIBREDB_TELEMETRY_PATH") {
        let pb = PathBuf::from(custom_p);
        if !pb.as_os_str().is_empty() {
            return Some(pb);
        }
    }
    let home = env::var_os("USERPROFILE").or_else(|| env::var_os("HOME"))?;
    let libre_dir = PathBuf::from(home).join(".gemini").join("libredb");
    if !libre_dir.is_dir() {
        return None;
    }
    Some(libre_dir.join("telemetry.ldb"))
}

pub fn current_utc_date_ymd() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    unix_secs_to_ymd(secs)
}

/// Howard Hinnant civil-from-days algorithm (exact Gregorian `YYYY-MM-DD` without external crates).
pub fn unix_secs_to_ymd(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

/// `O(1)` ISO-8601 `YYYY-MM-DD` range filter (zero `HashSet` allocation regardless of `days`).
#[derive(Debug, Clone)]
struct DateWindow {
    min_ymd: String,
    max_ymd: String,
}

impl DateWindow {
    fn from_options(today_only: bool, days_opt: Option<u32>) -> Option<Self> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let span = if today_only { Some(1u32) } else { days_opt }?;
        let clamped_days = (span.max(1) as u64).min(MAX_SAVINGS_DAYS) as i64;
        let min_secs = now_secs.saturating_sub((clamped_days - 1) * 86_400);
        let max_secs = if today_only {
            now_secs.saturating_add(7_200)
        } else {
            now_secs.saturating_add(86_400)
        };
        Some(Self {
            min_ymd: unix_secs_to_ymd(min_secs),
            max_ymd: unix_secs_to_ymd(max_secs),
        })
    }

    #[inline]
    fn contains_ymd(&self, ymd: &str) -> bool {
        ymd.len() == 10
            && ymd.as_bytes()[4] == b'-'
            && ymd.as_bytes()[7] == b'-'
            && ymd >= self.min_ymd.as_str()
            && ymd <= self.max_ymd.as_str()
    }
}

pub fn workspace_ledger_prefix(ws_root: &Path) -> String {
    let norm = crate::security::normalize_workspace_key(ws_root);
    let h = hash_key(173, norm.as_bytes());
    format!("ws_day::{h:016x}::")
}

/// Best-effort, non-failing numeric telemetry append into `~/.gemini/libredb/telemetry.ldb`.
#[cfg(test)]
pub fn record_event(_ev: TelemetryEvent) {}

/// Best-effort, non-failing numeric telemetry append into `~/.gemini/libredb/telemetry.ldb`.
#[cfg(not(test))]
pub fn record_event(ev: TelemetryEvent) {
    let Some(path) = default_telemetry_ldb_path() else {
        return;
    };
    record_event_at(&path, &current_utc_date_ymd(), ev);
}

#[cfg(test)]
pub fn record_workspace_event(_ws_root: &Path, _ev: TelemetryEvent) {}

#[cfg(not(test))]
pub fn record_workspace_event(ws_root: &Path, ev: TelemetryEvent) {
    let Some(path) = default_telemetry_ldb_path() else {
        return;
    };
    record_workspace_event_at(&path, &current_utc_date_ymd(), Some(ws_root), ev);
}

#[cfg(not(test))]
pub fn record_event_at(telemetry_ldb: &Path, ymd: &str, ev: TelemetryEvent) {
    record_workspace_event_at(telemetry_ldb, ymd, None, ev);
}

fn cached_telemetry_db(telemetry_ldb: &Path) -> Option<Arc<LibreDb>> {
    static CACHE: OnceLock<parking_lot::Mutex<HashMap<PathBuf, Arc<LibreDb>>>> = OnceLock::new();
    let map_mtx = CACHE.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));
    let key = telemetry_ldb.to_path_buf();
    {
        let guard = map_mtx.lock();
        if let Some(existing) = guard.get(&key) {
            if telemetry_ldb.is_file() && existing.sync_from_disk_if_changed().is_ok() {
                return Some(Arc::clone(existing));
            }
        }
    }
    let opened = Arc::new(LibreDb::open(telemetry_ldb).ok()?);
    let mut guard = map_mtx.lock();
    if guard.len() >= 8 && !guard.contains_key(&key) {
        guard.clear();
    }
    guard.insert(key, Arc::clone(&opened));
    Some(opened)
}

/// Cross-process-atomic telemetry counter increment backed by `LibreDb::transact_key`
/// (`commit_lock` + OS `IpcWriteGuard` + `sync_from_disk_if_changed`), reusing a cached
/// `Arc<LibreDb>` handle and batching `day::` + `ws_day::` writes into a single `fsync`.
pub fn record_workspace_event_at(
    telemetry_ldb: &Path,
    ymd: &str,
    ws_root: Option<&Path>,
    ev: TelemetryEvent,
) {
    let Some(db) = cached_telemetry_db(telemetry_ldb) else {
        return;
    };
    let _deferred = db.begin_deferred_sync();
    let delta = ev.to_metrics_delta();
    let day_key = format!("day::{ymd}");
    let _ = db.transact_key(NodeKind::Generic, &day_key, |existing| {
        let mut bucket = existing
            .and_then(|rec| serde_json::from_slice::<SavingsMetrics>(&rec.payload).ok())
            .unwrap_or_default();
        bucket.add_assign(&delta);
        let bytes = serde_json::to_vec(&bucket).unwrap_or_default();
        Ok(Some(
            WriteRequest::new(NodeKind::Generic, bytes)
                .with_key(day_key.clone())
                .with_importance(64),
        ))
    });

    if let Some(ws) = ws_root {
        let ws_key = format!("{}{ymd}", workspace_ledger_prefix(ws));
        let _ = db.transact_key(NodeKind::Generic, &ws_key, |existing| {
            let mut bucket = existing
                .and_then(|rec| serde_json::from_slice::<SavingsMetrics>(&rec.payload).ok())
                .unwrap_or_default();
            bucket.add_assign(&delta);
            let bytes = serde_json::to_vec(&bucket).unwrap_or_default();
            Ok(Some(
                WriteRequest::new(NodeKind::Generic, bytes)
                    .with_key(ws_key.clone())
                    .with_importance(64),
            ))
        });
    }

    if let Ok(st) = db.stats() {
        if st.superseded_nodes >= 256 {
            let _ = db.maybe_auto_compact();
        }
    }
}

pub struct SavingsQueryOptions<'a> {
    pub today_only: bool,
    pub days: Option<u32>,
    pub cid_filter: Option<&'a str>,
    pub project_filter: Option<&'a Path>,
    pub custom_brain_dir: Option<&'a Path>,
    pub custom_telemetry_ldb: Option<&'a Path>,
}

pub fn build_savings_report(opts: &SavingsQueryOptions<'_>) -> SavingsReport {
    let today_only = opts.today_only || opts.days == Some(0);
    let effective_days = opts.days.filter(|&d| d > 0);
    let date_window = DateWindow::from_options(today_only, effective_days);
    let mut ledger_by_day: BTreeMap<String, SavingsMetrics> = BTreeMap::new();

    if opts.cid_filter.is_none() {
        let tel_path_opt = opts
            .custom_telemetry_ldb
            .map(Path::to_path_buf)
            .or_else(default_telemetry_ldb_path);
        if let Some(tel_p) = tel_path_opt {
            if tel_p.is_file() {
                if let Ok(db) = LibreDb::open(&tel_p) {
                    let key_prefix = opts
                        .project_filter
                        .map(workspace_ledger_prefix)
                        .unwrap_or_else(|| "day::".to_owned());
                    for (ino, k_opt, _) in db.list_inodes(Some(NodeKind::Generic), false) {
                        let Some(k) = k_opt else { continue };
                        let Some(ymd) = k.strip_prefix(&key_prefix) else {
                            continue;
                        };
                        if let Some(ref win) = date_window {
                            if !win.contains_ymd(ymd) {
                                continue;
                            }
                        }
                        if let Ok(rec) = db.get(ino.node_id) {
                            if let Ok(m) = serde_json::from_slice::<SavingsMetrics>(&rec.payload) {
                                ledger_by_day.insert(ymd.to_owned(), m);
                            }
                        }
                    }
                }
            }
        }
    }

    let scan_out = scan_transcripts_by_day(
        opts.custom_brain_dir,
        date_window.as_ref(),
        opts.cid_filter,
        opts.project_filter,
    );

    let mut ledger_only = SavingsMetrics::default();
    for m in ledger_by_day.values() {
        ledger_only.add_assign(m);
    }
    let mut transcript_only = SavingsMetrics::default();
    for m in scan_out.by_day.values() {
        transcript_only.add_assign(m);
    }

    let mut all_days: HashSet<String> = ledger_by_day.keys().cloned().collect();
    all_days.extend(scan_out.by_day.keys().cloned());
    let mut per_day: BTreeMap<String, SavingsMetrics> = BTreeMap::new();
    let mut combined = SavingsMetrics::default();

    for day in all_days {
        let merged = match (ledger_by_day.get(&day), scan_out.by_day.get(&day)) {
            (Some(a), Some(b)) => a.max_merge(b),
            (Some(a), None) => a.clone(),
            (None, Some(b)) => b.clone(),
            (None, None) => SavingsMetrics::default(),
        };
        combined.add_assign(&merged);
        per_day.insert(day, merged);
    }

    let counterfactual_tok = combined.total_baseline_tokens();
    let observed_tok = combined.total_emitted_tokens();
    let avoided_tok = combined.net_tokens_saved();
    let pct = combined.savings_pct();
    let factor = if observed_tok > 0 && counterfactual_tok > 0 {
        counterfactual_tok as f64 / observed_tok as f64
    } else {
        1.0
    };

    let scope_label = if let Some(cid) = opts.cid_filter {
        format!("conversation:{cid}")
    } else if let Some(p) = opts.project_filter {
        if today_only {
            format!("project:{} (today {})", p.display(), current_utc_date_ymd())
        } else if let Some(d) = effective_days {
            format!("project:{} (last {d} days)", p.display())
        } else {
            format!("project:{}", p.display())
        }
    } else if today_only {
        format!("today ({})", current_utc_date_ymd())
    } else if let Some(d) = effective_days {
        format!("last {d} days")
    } else {
        "all recorded sessions".to_owned()
    };

    let provider_cache_hit_percent =
        (scan_out.provider_usage.cache_hit_pct() * 10.0).round() / 10.0;

    SavingsReport {
        scope_label,
        token_estimation_method:
            "observed_utf8_bytes_div_4_vs_modeled_counterfactual_plus_provider_usage".to_owned(),
        conversations_analyzed: scan_out.convs_matched,
        transcripts_scanned: scan_out.transcripts_scanned,
        scan_truncated: scan_out.scan_truncated,
        active_days: per_day.len(),
        without_libredb_tokens: counterfactual_tok,
        with_libredb_tokens: observed_tok,
        net_tokens_saved: avoided_tok,
        observed_libredb_tokens_approx: observed_tok,
        estimated_counterfactual_tokens: counterfactual_tok,
        estimated_tokens_avoided: avoided_tok,
        savings_percent: (pct * 10.0).round() / 10.0,
        compression_factor: (factor * 100.0).round() / 100.0,
        metrics: combined,
        ledger_only_metrics: ledger_only,
        transcript_only_metrics: transcript_only,
        provider_reported_usage: scan_out.provider_usage,
        provider_cache_hit_percent,
        per_day,
    }
}

struct TranscriptScanOutcome {
    by_day: BTreeMap<String, SavingsMetrics>,
    provider_usage: ProviderReportedUsage,
    convs_matched: usize,
    transcripts_scanned: usize,
    scan_truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedLineStatus {
    Eof,
    Line(u64),
    OversizedSkipped(u64),
}

/// Reads at most `max_bytes` of a single JSONL line using chunked `fill_buf`/`consume`.
/// If a line exceeds `max_bytes` (e.g., a newline-less multi-hundred-MiB blob), immediately
/// clears `buf` and drains the remainder of that line in-place with **zero further heap growth**.
pub fn read_bounded_jsonl_line<R: BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<BoundedLineStatus> {
    buf.clear();
    let mut total_bytes: u64 = 0;
    let mut oversized = false;

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return if total_bytes == 0 {
                Ok(BoundedLineStatus::Eof)
            } else if oversized {
                buf.clear();
                Ok(BoundedLineStatus::OversizedSkipped(total_bytes))
            } else {
                Ok(BoundedLineStatus::Line(total_bytes))
            };
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let consume_len = nl_pos + 1;
            total_bytes = total_bytes.saturating_add(consume_len as u64);
            if !oversized {
                if buf.len().saturating_add(nl_pos) <= max_bytes {
                    buf.extend_from_slice(&available[..nl_pos]);
                } else {
                    oversized = true;
                    buf.clear();
                }
            }
            reader.consume(consume_len);
            return if oversized {
                Ok(BoundedLineStatus::OversizedSkipped(total_bytes))
            } else {
                if buf.last() == Some(&b'\r') {
                    buf.pop();
                }
                Ok(BoundedLineStatus::Line(total_bytes))
            };
        } else {
            let chunk_len = available.len();
            total_bytes = total_bytes.saturating_add(chunk_len as u64);
            if !oversized {
                if buf.len().saturating_add(chunk_len) <= max_bytes {
                    buf.extend_from_slice(available);
                } else {
                    oversized = true;
                    buf.clear();
                }
            }
            reader.consume(chunk_len);
        }
    }
}

fn scan_transcripts_by_day(
    custom_brain_dir: Option<&Path>,
    date_window: Option<&DateWindow>,
    cid_filter: Option<&str>,
    project_filter: Option<&Path>,
) -> TranscriptScanOutcome {
    let mut out = TranscriptScanOutcome {
        by_day: BTreeMap::new(),
        provider_usage: ProviderReportedUsage::default(),
        convs_matched: 0,
        transcripts_scanned: 0,
        scan_truncated: false,
    };

    let brain_root = match custom_brain_dir {
        Some(p) => p.to_path_buf(),
        None => {
            let Some(home) = env::var_os("USERPROFILE").or_else(|| env::var_os("HOME")) else {
                return out;
            };
            PathBuf::from(home)
                .join(".gemini")
                .join("antigravity")
                .join("brain")
        }
    };
    if !brain_root.is_dir() {
        return out;
    }

    let proj_needles: Option<Vec<Vec<u8>>> = project_filter.map(build_workspace_needles);

    let Ok(entries) = std::fs::read_dir(&brain_root) else {
        return out;
    };

    let mut candidates: Vec<(u128, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let cid_name = entry.file_name().to_string_lossy().into_owned();
        if let Some(cf) = cid_filter {
            if !cid_name.starts_with(cf) {
                continue;
            }
        }
        let t_path = entry
            .path()
            .join(".system_generated")
            .join("logs")
            .join("transcript.jsonl");
        let Ok(meta) = std::fs::symlink_metadata(&t_path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        candidates.push((mtime_ns, t_path));
    }

    // Scan newest transcripts first so bounded budgets always prioritize recent activity.
    candidates.sort_by(|a, b| b.0.cmp(&a.0));

    let mut cumulative_bytes: u64 = 0;
    for (_, t_path) in candidates {
        if out.transcripts_scanned >= MAX_TRANSCRIPTS_SCANNED
            || cumulative_bytes >= MAX_TOTAL_TRANSCRIPT_SCAN_BYTES
        {
            out.scan_truncated = true;
            break;
        }
        out.transcripts_scanned += 1;
        let remaining_budget = MAX_TOTAL_TRANSCRIPT_SCAN_BYTES.saturating_sub(cumulative_bytes);
        let (matched, bytes_read, hit_budget_cap) = parse_single_transcript(
            &t_path,
            date_window,
            proj_needles.as_deref(),
            remaining_budget,
            &mut out.by_day,
            &mut out.provider_usage,
        );
        cumulative_bytes = cumulative_bytes.saturating_add(bytes_read);
        if hit_budget_cap {
            out.scan_truncated = true;
        }
        if matched {
            out.convs_matched += 1;
        }
    }

    out
}

fn is_rooted_any_os(raw: &str) -> bool {
    raw.starts_with('/')
        || raw.starts_with('\\')
        || (raw.len() >= 2
            && raw.as_bytes()[0].is_ascii_alphabetic()
            && raw.as_bytes()[1] == b':')
}

fn lexical_clean_slash(p: &Path) -> String {
    let raw_in = p.to_string_lossy();
    let abs = if p.is_absolute() || p.has_root() || is_rooted_any_os(&raw_in) {
        p.to_path_buf()
    } else {
        env::current_dir()
            .map(|c| c.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
    };
    let raw = abs.to_string_lossy();
    let s = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!("//{}", unc.replace('\\', "/"))
    } else if let Some(win) = raw.strip_prefix(r"\\?\") {
        win.replace('\\', "/")
    } else {
        raw.replace('\\', "/")
    };
    let (prefix, rest) = if s.starts_with("//") {
        ("//", &s[2..])
    } else if s.starts_with('/') {
        ("/", &s[1..])
    } else {
        ("", s.as_str())
    };
    let mut segs: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if segs.last().is_some_and(|last| !last.ends_with(':')) {
                segs.pop();
            }
            continue;
        }
        segs.push(seg);
    }
    let mut out = String::from(prefix);
    out.push_str(&segs.join("/"));
    out.to_ascii_lowercase()
}

/// Builds verified lowercase byte needles for `p` across both its logical path and its canonical
/// target (symlinks, Windows junctions, or symlinked workspace roots), plus Windows JSON-escaped
/// double-backslash (`d:\\...`) and `file:///d%3a/...` URI representations.
fn build_workspace_needles(p: &Path) -> Vec<Vec<u8>> {
    let mut slash_variants: Vec<String> = Vec::with_capacity(4);
    let push_unique_str = |vec: &mut Vec<String>, s: String| {
        if !s.is_empty() && s != "/" && s != "//" && !vec.contains(&s) {
            vec.push(s);
        }
    };

    push_unique_str(&mut slash_variants, lexical_clean_slash(p));

    let raw_p = p.to_string_lossy();
    let is_foreign_os_path = if cfg!(windows) {
        raw_p.starts_with('/') && !raw_p.starts_with("//")
    } else {
        raw_p.starts_with('\\')
            || (raw_p.len() >= 2
                && raw_p.as_bytes()[0].is_ascii_alphabetic()
                && raw_p.as_bytes()[1] == b':')
    };

    if !is_foreign_os_path {
        if let Ok(link_target) = std::fs::read_link(p) {
            let resolved_link = if link_target.is_absolute() {
                link_target
            } else {
                p.parent()
                    .map(|parent| parent.join(&link_target))
                    .unwrap_or(link_target)
            };
            push_unique_str(&mut slash_variants, lexical_clean_slash(&resolved_link));
        }

        let canon_opt = crate::security::canonicalize_with_missing_tail(p)
            .or_else(|| std::fs::canonicalize(p).ok());
        if let Some(ref canon) = canon_opt {
            push_unique_str(&mut slash_variants, lexical_clean_slash(canon));
        }
    }

    let mut needles: Vec<Vec<u8>> = Vec::with_capacity(slash_variants.len() * 4);
    let mut push_needle = |bytes: Vec<u8>| {
        if !bytes.is_empty() && !needles.contains(&bytes) {
            needles.push(bytes);
        }
    };

    for clean in slash_variants {
        push_needle(clean.as_bytes().to_vec());
        if clean.as_bytes().get(1) == Some(&b':') {
            push_needle(clean.replace('/', "\\").into_bytes());
            push_needle(clean.replace('/', "\\\\").into_bytes());
            push_needle(format!("{}%3a{}", &clean[..1], &clean[2..]).into_bytes());
        } else if clean.starts_with("//") {
            push_needle(clean.replace('/', "\\").into_bytes());
            push_needle(clean.replace('/', "\\\\").into_bytes());
        }
    }
    needles
}

/// Zero-allocation case-insensitive workspace path boundary check (`needle` must be bounded on
/// both start and end so `/repo/app` never matches `/repo/app2` or `/other/repo/app`).
fn line_mentions_workspace_bytes(line: &[u8], needles: &[Vec<u8>]) -> bool {
    needles
        .iter()
        .any(|needle| contains_path_boundary_ci(line, needle))
}

fn contains_path_boundary_ci(haystack: &[u8], needle_low: &[u8]) -> bool {
    if needle_low.is_empty() || haystack.len() < needle_low.len() {
        return false;
    }
    let max_start = haystack.len() - needle_low.len();
    for start in 0..=max_start {
        if haystack[start].to_ascii_lowercase() != needle_low[0] {
            continue;
        }
        if !haystack[start..start + needle_low.len()]
            .iter()
            .zip(needle_low.iter())
            .all(|(&h, &n)| h.to_ascii_lowercase() == n)
        {
            continue;
        }
        let start_ok = if start == 0 {
            true
        } else {
            let prev = haystack[start - 1];
            matches!(
                prev,
                b'"' | b'\'' | b' ' | b'\t' | b'\r' | b'\n' | b':' | b'=' | b'(' | b'[' | b'{' | b',' | b';' | b'>'
            ) || (needle_low[0] != b'/' && prev == b'/')
                || (start >= 7 && haystack[start - 7..start].eq_ignore_ascii_case(b"file://"))
                || (start >= 2 && matches!(&haystack[start - 2..start], b"\\n" | b"\\r" | b"\\t"))
        };
        if !start_ok {
            continue;
        }
        let end = start + needle_low.len();
        let end_ok = if end >= haystack.len() {
            true
        } else {
            matches!(
                haystack[end],
                b'/' | b'\\' | b'"' | b'\'' | b' ' | b'\t' | b'\r' | b'\n' | b')' | b']' | b'}' | b',' | b';' | b'>'
            )
        };
        if end_ok {
            return true;
        }
    }
    false
}

fn extract_u64_field(obj: &Value, keys: &[&str]) -> Option<u64> {
    const DETAIL_CONTAINERS: [&str; 4] = [
        "prompt_tokens_details",
        "input_tokens_details",
        "promptTokensDetails",
        "inputTokensDetails",
    ];
    const USAGE_CONTAINERS: [&str; 4] = ["usage", "token_usage", "usageMetadata", "tokenUsage"];

    for &k in keys {
        if let Some(n) = obj.get(k).and_then(Value::as_u64) {
            return Some(n);
        }
        for det in DETAIL_CONTAINERS {
            if let Some(n) = obj.get(det).and_then(|d| d.get(k)).and_then(Value::as_u64) {
                return Some(n);
            }
        }
        for sub in USAGE_CONTAINERS {
            if let Some(u) = obj.get(sub) {
                if let Some(n) = u.get(k).and_then(Value::as_u64) {
                    return Some(n);
                }
                for det in DETAIL_CONTAINERS {
                    if let Some(n) = u.get(det).and_then(|d| d.get(k)).and_then(Value::as_u64) {
                        return Some(n);
                    }
                }
            }
        }
    }
    None
}

fn normalize_kv_cache_model_family(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().any(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let mut lower = trimmed.to_ascii_lowercase();
    for suffix in ["-minimal", "-fast", "-low", "-medium", "-high", "-xhigh", "-extra"] {
        if let Some(stripped) = lower.strip_suffix(suffix) {
            if !stripped.is_empty() {
                lower.truncate(stripped.len());
                break;
            }
        }
    }
    Some(lower)
}

fn extract_shell_command_from_tool_call(tc: &Value) -> Option<String> {
    let name = tc
        .get("name")
        .or_else(|| tc.get("tool_name"))
        .and_then(Value::as_str)?;
    if !matches!(
        name,
        "run_command" | "bash" | "execute_command" | "shell" | "terminal"
    ) {
        return None;
    }
    let args_val = tc.get("args").or_else(|| tc.get("arguments"))?;
    let extract_from_map = |map: &serde_json::Map<String, Value>| -> Option<String> {
        let raw = map
            .get("CommandLine")
            .or_else(|| map.get("command"))
            .or_else(|| map.get("cmd"))
            .and_then(Value::as_str)?;
        if raw.starts_with('"') && raw.ends_with('"') {
            if let Ok(unescaped) = serde_json::from_str::<String>(raw) {
                return Some(unescaped);
            }
        }
        Some(raw.to_owned())
    };
    match args_val {
        Value::Object(map) => extract_from_map(map),
        Value::String(s) => {
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(s) {
                extract_from_map(&map)
            } else {
                Some(s.clone())
            }
        }
        _ => None,
    }
}

fn is_libredb_binary_token(tok: &str) -> bool {
    let cleaned = tok.trim_matches(|c| c == '"' || c == '\'');
    let base = cleaned.rsplit(['/', '\\']).next().unwrap_or(cleaned);
    base.eq_ignore_ascii_case("libredb") || base.eq_ignore_ascii_case("libredb.exe")
}

fn count_cli_skill_slice_invocations_in_command(cmd: &str) -> u64 {
    let mut count = 0u64;
    for line in cmd.lines() {
        for seg in line.split("&&").flat_map(|s| s.split("||")).flat_map(|s| s.split(';')) {
            for pipe_seg in seg.split('|') {
                let raw_tokens: Vec<&str> = pipe_seg.split_whitespace().collect();
                let mut idx = 0usize;
                while idx < raw_tokens.len() {
                    let t = raw_tokens[idx];
                    if t == "&" || t == "sudo" || t == "env" {
                        idx += 1;
                        continue;
                    }
                    if t.starts_with("$env:") || (t.contains('=') && !t.starts_with('-')) {
                        idx += 1;
                        continue;
                    }
                    break;
                }
                if idx + 1 >= raw_tokens.len() {
                    continue;
                }
                if !is_libredb_binary_token(raw_tokens[idx]) {
                    continue;
                }
                let sub = raw_tokens[idx + 1].trim_matches(|c| c == '"' || c == '\'');
                if sub == "slice-skill" {
                    count += 1;
                } else if sub == "get-skill" {
                    let has_slice_flag = raw_tokens[idx + 2..].iter().any(|arg| {
                        let a = arg.trim_matches(|c| c == '"' || c == '\'');
                        a == "--section"
                            || a == "--query"
                            || a.starts_with("--section=")
                            || a.starts_with("--query=")
                    });
                    if has_slice_flag {
                        count += 1;
                    }
                }
            }
        }
    }
    count
}

fn count_cli_skill_slice_invocations_in_step(val: &Value) -> u64 {
    let Some(tc_val) = val.get("tool_calls") else {
        return 0;
    };
    match tc_val {
        Value::Array(arr) => arr
            .iter()
            .filter_map(extract_shell_command_from_tool_call)
            .map(|c| count_cli_skill_slice_invocations_in_command(&c))
            .sum(),
        Value::Object(_) => extract_shell_command_from_tool_call(tc_val)
            .map(|c| count_cli_skill_slice_invocations_in_command(&c))
            .unwrap_or(0),
        Value::String(s) => {
            if let Ok(parsed) = serde_json::from_str::<Value>(s) {
                match parsed {
                    Value::Array(arr) => arr
                        .iter()
                        .filter_map(|v| extract_shell_command_from_tool_call(v))
                        .map(|c| count_cli_skill_slice_invocations_in_command(&c))
                        .sum(),
                    Value::Object(_) => extract_shell_command_from_tool_call(&parsed)
                        .map(|c| count_cli_skill_slice_invocations_in_command(&c))
                        .unwrap_or(0),
                    _ => 0,
                }
            } else {
                0
            }
        }
        _ => 0,
    }
}

fn parse_skill_section_header(rest: &str) -> Option<(&str, u64, u64)> {
    // Format: `<idx>/<total>]: <skill>::<sec> (score=..., ~<em_tok> of <full_tok> tok) ===`
    let (_, after_bracket) = rest.split_once("]: ")?;
    let (key_part, after_tilde) = after_bracket.split_once("~")?;
    let skill_name = key_part
        .split("::")
        .next()
        .unwrap_or(key_part)
        .split_whitespace()
        .next()
        .unwrap_or("");
    let (em_s, after_of) = after_tilde.split_once(" of ")?;
    let full_s = after_of.split_whitespace().next()?;
    let em_tok = em_s.trim().parse::<u64>().ok()?;
    let full_tok = full_s.trim().parse::<u64>().ok()?;
    Some((skill_name, em_tok, full_tok))
}

/// Extracts raw path/cwd strings referenced by tool calls inside a `PLANNER_RESPONSE` step
/// `(raw_normalized_path, is_explicit_cwd)` so `--project X` can match `proj_needles` directly
/// against full tool paths before bucketing non-matching calls into competing workspace roots.
fn collect_tool_call_paths(step: &Value) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let Some(tcs) = step.get("tool_calls").and_then(Value::as_array) else {
        return out;
    };
    for tc in tcs {
        let args_val = tc.get("args").or_else(|| tc.get("arguments"));
        let Some(map) = args_val.and_then(Value::as_object) else {
            continue;
        };
        let inner = map
            .get("Arguments")
            .and_then(Value::as_object)
            .unwrap_or(map);
        for k in ["cwd", "Path", "TargetFile", "file_path", "path", "target_file", "target"] {
            if let Some(s) = inner.get(k).and_then(Value::as_str) {
                let trimmed = s.trim().trim_matches(['"', '\'']);
                if trimmed.len() >= 4 {
                    out.push((trimmed.to_owned(), k == "cwd"));
                }
            }
        }
    }
    out
}

fn normalize_competing_workspace_root(raw: &str, is_explicit_cwd: bool) -> Option<String> {
    let s = raw
        .trim_start_matches("file:///")
        .trim_start_matches(r"\\?\")
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if s.len() < 4 || s.contains("/.gemini/") {
        return None;
    }
    if is_explicit_cwd {
        return Some(s);
    }
    for marker in ["/.agents/", "/crates/", "/src/", "/scripts/", "/tests/", "/app/", "/lib/"] {
        if let Some(pos) = s.find(marker) {
            let root = s[..pos].trim_end_matches('/');
            if root.len() >= 4 {
                return Some(root.to_owned());
            }
        }
    }
    if s.contains("/appdata/") || s.starts_with("/tmp/") {
        return None;
    }
    let parts: Vec<&str> = s.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() >= 3 && parts[0].ends_with(':') {
        if parts[1] == "users" && parts.len() >= 5 {
            return Some(format!(
                "{}/{}/{}/{}/{}",
                parts[0], parts[1], parts[2], parts[3], parts[4]
            ));
        }
        return Some(format!("{}/{}/{}", parts[0], parts[1], parts[2]));
    }
    if s.starts_with('/') && parts.len() >= 3 {
        if (parts[0] == "home" || parts[0] == "users") && parts.len() >= 4 {
            return Some(format!(
                "/{}/{}/{}/{}",
                parts[0], parts[1], parts[2], parts[3]
            ));
        }
        return Some(format!("/{}/{}/{}", parts[0], parts[1], parts[2]));
    }
    None
}

fn parse_single_transcript(
    t_path: &Path,
    date_window: Option<&DateWindow>,
    proj_needles: Option<&[Vec<u8>]>,
    max_file_scan_bytes: u64,
    by_day: &mut BTreeMap<String, SavingsMetrics>,
    provider_usage: &mut ProviderReportedUsage,
) -> (bool, u64, bool) {
    let Ok(file) = File::open(t_path) else {
        return (false, 0, false);
    };
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut raw_buf: Vec<u8> = Vec::with_capacity(16 * 1024);

    let mut touches_proj = proj_needles.is_none();
    let mut target_tool_hits: usize = 0;
    let mut other_ws_tool_hits: HashMap<String, usize> = HashMap::new();
    let mut local_by_day: BTreeMap<String, SavingsMetrics> = BTreeMap::new();
    let mut local_provider = ProviderReportedUsage::default();
    let mut last_model_family: Option<String> = None;
    let mut pending_skill_slices: Option<(String, u64)> = None;
    let mut matched_any_step = false;
    let mut active_hydration_tok_in_epoch: Option<(String, u64)> = None;
    let mut bytes_consumed: u64 = 0;
    let mut hit_budget = false;

    loop {
        if bytes_consumed >= max_file_scan_bytes {
            hit_budget = true;
            break;
        }
        match read_bounded_jsonl_line(&mut reader, &mut raw_buf, MAX_TRANSCRIPT_LINE_BYTES) {
            Ok(BoundedLineStatus::Eof) => break,
            Ok(BoundedLineStatus::OversizedSkipped(n)) => {
                bytes_consumed = bytes_consumed.saturating_add(n);
                continue;
            }
            Ok(BoundedLineStatus::Line(n)) => {
                bytes_consumed = bytes_consumed.saturating_add(n);
            }
            Err(_) => break,
        }

        if !touches_proj {
            if let Some(needles) = proj_needles {
                if line_mentions_workspace_bytes(&raw_buf, needles) {
                    touches_proj = true;
                }
            }
        }

        let Ok(line_str) = std::str::from_utf8(&raw_buf) else {
            continue;
        };
        let trimmed = line_str.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let created_at = val.get("created_at").and_then(Value::as_str).unwrap_or("");
        let ymd = if created_at.len() >= 10 {
            &created_at[..10]
        } else {
            continue;
        };
        let date_in_scope = date_window.map_or(true, |win| win.contains_ymd(ymd));

        let step_type = val.get("type").and_then(Value::as_str).unwrap_or("");
        let content = val.get("content").and_then(Value::as_str).unwrap_or("");

        if step_type == "PLANNER_RESPONSE" {
            if let Some(needles) = proj_needles {
                for (raw_p, is_cwd) in collect_tool_call_paths(&val) {
                    let norm_p = raw_p.replace('\\', "/");
                    if line_mentions_workspace_bytes(raw_p.as_bytes(), needles)
                        || line_mentions_workspace_bytes(norm_p.as_bytes(), needles)
                    {
                        target_tool_hits += 1;
                    } else if let Some(other_root) =
                        normalize_competing_workspace_root(&raw_p, is_cwd)
                    {
                        *other_ws_tool_hits.entry(other_root).or_insert(0) += 1;
                    }
                }
            }
            if let Some((prev_ymd, rem)) = pending_skill_slices.take() {
                if rem > 0 {
                    matched_any_step = true;
                    let bucket = local_by_day.entry(prev_ymd).or_default();
                    bucket.skill_slice_calls += rem;
                    bucket.skill_baseline_tokens += 2_200u64.saturating_mul(rem);
                    bucket.skill_emitted_tokens += 320u64.saturating_mul(rem);
                }
            }
            let raw_model = val
                .get("model")
                .or_else(|| val.get("model_name"))
                .or_else(|| val.get("modelVersion"))
                .or_else(|| val.get("usage").and_then(|u| u.get("model")))
                .and_then(Value::as_str);
            if let Some(curr_family) = raw_model.and_then(normalize_kv_cache_model_family) {
                if let Some(prev) = &last_model_family {
                    if prev != &curr_family && date_in_scope {
                        local_provider.model_switches += 1;
                    }
                }
                last_model_family = Some(curr_family);
            }
        }

        if date_in_scope && step_type == "PLANNER_RESPONSE" {
            let cli_skill_calls = count_cli_skill_slice_invocations_in_step(&val);
            if cli_skill_calls > 0 {
                pending_skill_slices = Some((ymd.to_owned(), cli_skill_calls));
            }
            let additive_in_tok = extract_u64_field(&val, &["input_tokens"]);
            let inclusive_in_tok =
                extract_u64_field(&val, &["prompt_tokens", "promptTokenCount"]);
            let additive_cache_read =
                extract_u64_field(&val, &["cache_read_tokens", "cache_read_input_tokens"]);
            let additive_cache_create = extract_u64_field(
                &val,
                &["cache_creation_tokens", "cache_creation_input_tokens"],
            );
            let inclusive_cache_read = extract_u64_field(
                &val,
                &[
                    "cached_tokens",
                    "cached_content_token_count",
                    "cachedContentTokenCount",
                ],
            );
            let out_tok = extract_u64_field(
                &val,
                &[
                    "output_tokens",
                    "completion_tokens",
                    "candidates_token_count",
                    "candidatesTokenCount",
                ],
            );
            if additive_in_tok.is_some()
                || inclusive_in_tok.is_some()
                || additive_cache_read.is_some()
                || additive_cache_create.is_some()
                || inclusive_cache_read.is_some()
                || out_tok.is_some()
            {
                let (step_total_in, step_cache_read, step_cache_create, step_uncached) =
                    if inclusive_cache_read.is_some()
                        && additive_cache_read.is_none()
                        && additive_cache_create.is_none()
                    {
                        let cr = inclusive_cache_read.unwrap_or(0);
                        let raw_in = inclusive_in_tok.or(additive_in_tok).unwrap_or(0);
                        let tot = raw_in.max(cr);
                        let unc = tot.saturating_sub(cr);
                        (tot, cr, 0, unc)
                    } else if inclusive_in_tok.is_some() && additive_in_tok.is_none() {
                        let cr = additive_cache_read.or(inclusive_cache_read).unwrap_or(0);
                        let cc = additive_cache_create.unwrap_or(0);
                        let tot = inclusive_in_tok.unwrap_or(0).max(cr.saturating_add(cc));
                        let unc = tot.saturating_sub(cr).saturating_sub(cc);
                        (tot, cr, cc, unc)
                    } else {
                        let unc = additive_in_tok.unwrap_or(0);
                        let cr = additive_cache_read.unwrap_or(0);
                        let cc = additive_cache_create.unwrap_or(0);
                        (unc.saturating_add(cr).saturating_add(cc), cr, cc, unc)
                    };
                local_provider.planner_steps += 1;
                local_provider.input_tokens =
                    local_provider.input_tokens.saturating_add(step_total_in);
                local_provider.cache_read_tokens = local_provider
                    .cache_read_tokens
                    .saturating_add(step_cache_read);
                local_provider.cache_creation_tokens = local_provider
                    .cache_creation_tokens
                    .saturating_add(step_cache_create);
                local_provider.uncached_input_tokens = local_provider
                    .uncached_input_tokens
                    .saturating_add(step_uncached);
                local_provider.output_tokens = local_provider
                    .output_tokens
                    .saturating_add(out_tok.unwrap_or(0));
            }
        }

        if content.contains("<CONTEXT_SUMMARY>") {
            active_hydration_tok_in_epoch = None;
        }

        // Track PreInvocation hydration vs subsequent Zero-Repeat epoch deduplication across USER_INPUT turns
        if content.contains("=== PROJECT MEMORY CONTEXT (LibreDB .agents/memory.ldb) ===")
            || content.contains("=== PROJECT MEMORY CONTEXT (SkillsDB")
        {
            if let Some(idx) = content.find("=== PROJECT MEMORY CONTEXT") {
                let block = &content[idx..];
                let end_idx = block.find("</SYSTEM_MESSAGE>").unwrap_or(block.len());
                let hyd_tok = (count_tokens_exact(&block.as_bytes()[..end_idx]) as u64).max(80);
                active_hydration_tok_in_epoch = Some((ymd.to_owned(), hyd_tok));
                if date_in_scope {
                    matched_any_step = true;
                    let bucket = local_by_day.entry(ymd.to_owned()).or_default();
                    bucket.hook_hydrated_turns += 1;
                    bucket.hook_emitted_tokens += hyd_tok;
                    bucket.hook_baseline_tokens += hyd_tok.max(850);
                }
            }
        } else if step_type == "USER_INPUT" {
            if let Some((_, hyd_tok)) = active_hydration_tok_in_epoch {
                if date_in_scope {
                    matched_any_step = true;
                    let bucket = local_by_day.entry(ymd.to_owned()).or_default();
                    bucket.hook_dedup_skipped_turns += 1;
                    bucket.hook_baseline_tokens += hyd_tok;
                }
            }
        }

        if !date_in_scope {
            continue;
        }

        if !content.is_empty() && step_type != "USER_INPUT" && step_type != "PLANNER_RESPONSE" {
            let mut seen_fim_in_step = false;
            let mut seen_fim_files_in_step: HashSet<String> = HashSet::new();
            let mut seen_impact_in_step = false;
            let mut seen_skill_header_in_step = false;
            let mut seen_skill_names_in_step: HashSet<String> = HashSet::new();
            let mut skill_em_in_step = 0u64;
            let mut skill_base_in_step = 0u64;
            for line in content.lines() {
                if let Some(rest) = line.strip_prefix("=== SKELETON: ") {
                    if let Some((raw_t, skel_t)) = parse_skeleton_header_tokens(rest) {
                        matched_any_step = true;
                        let bucket = local_by_day.entry(ymd.to_owned()).or_default();
                        bucket.skeleton_calls += 1;
                        bucket.skeleton_baseline_tokens += raw_t.max(skel_t);
                        bucket.skeleton_emitted_tokens += skel_t;
                    }
                } else if let Some(rest) = line
                    .strip_prefix("=== [Zero-Repeat Skeleton]: ")
                    .or_else(|| line.strip_prefix("[Zero-Repeat Skeleton]: "))
                {
                    let est_raw = parse_total_lines_marker(rest)
                        .map(|l| (l.saturating_mul(9)).max(120))
                        .unwrap_or(1_200);
                    matched_any_step = true;
                    let bucket = local_by_day.entry(ymd.to_owned()).or_default();
                    bucket.skeleton_calls += 1;
                    bucket.skeleton_zero_repeat_hits += 1;
                    bucket.skeleton_baseline_tokens += est_raw;
                    bucket.skeleton_emitted_tokens += 55;
                } else if let Some(rest) = line.strip_prefix("=== FIM SLICE: ") {
                    let file_lbl = rest.split(" :: ").next().unwrap_or(rest).trim().to_owned();
                    let total_lines = rest
                        .split(" of L")
                        .nth(1)
                        .and_then(|s| s.split(']').next())
                        .and_then(|n| n.parse::<u64>().ok())
                        .unwrap_or(250);
                    let em_tok = (count_tokens_exact(content.as_bytes()) as u64).max(40);
                    let raw_est = (total_lines.saturating_mul(9)).max(em_tok);
                    matched_any_step = true;
                    let bucket = local_by_day.entry(ymd.to_owned()).or_default();
                    if !seen_fim_in_step {
                        seen_fim_in_step = true;
                        bucket.fim_calls += 1;
                        bucket.fim_emitted_tokens += em_tok;
                    }
                    if seen_fim_files_in_step.insert(file_lbl) {
                        bucket.fim_baseline_tokens += raw_est;
                    }
                } else if let Some(rest) = line
                    .strip_prefix("=== IMPACT: ")
                    .or_else(|| line.strip_prefix("=== LOCATE: "))
                    .or_else(|| line.strip_prefix("=== GREP: "))
                {
                    let _ = rest;
                    let em_tok = (count_tokens_exact(content.as_bytes()) as u64).max(30);
                    matched_any_step = true;
                    let bucket = local_by_day.entry(ymd.to_owned()).or_default();
                    if !seen_impact_in_step {
                        seen_impact_in_step = true;
                        bucket.impact_calls += 1;
                        bucket.impact_baseline_tokens += (em_tok.saturating_mul(5)).max(2_400);
                        bucket.impact_emitted_tokens += em_tok;
                    }
                } else if let Some(rest) = line.strip_prefix("=== LIBREDB PULSE (") {
                    if let Some((em_t, total_t)) = parse_pulse_header_tokens(rest) {
                        matched_any_step = true;
                        let bucket = local_by_day.entry(ymd.to_owned()).or_default();
                        bucket.pulse_calls += 1;
                        bucket.pulse_emitted_tokens += em_t;
                        bucket.pulse_baseline_tokens += total_t.max(em_t + 350);
                    }
                } else if let Some(rest) = line
                    .strip_prefix("=== DIFF: ")
                    .or_else(|| line.strip_prefix("=== FOLDED OUTPUT ("))
                {
                    if let Some((raw_t, em_t)) = parse_tilde_arrow_tokens(rest) {
                        matched_any_step = true;
                        let bucket = local_by_day.entry(ymd.to_owned()).or_default();
                        bucket.fold_calls += 1;
                        bucket.fold_baseline_tokens += raw_t.max(em_t);
                        bucket.fold_emitted_tokens += em_t;
                    }
                } else if let Some(rest) = line.strip_prefix("=== SKILL SECTION [") {
                    if let Some((skill_name, em_t, full_t)) = parse_skill_section_header(rest) {
                        seen_skill_header_in_step = true;
                        skill_em_in_step = skill_em_in_step.saturating_add(em_t);
                        if seen_skill_names_in_step.insert(skill_name.to_owned()) {
                            skill_base_in_step = skill_base_in_step.saturating_add(full_t);
                        }
                    }
                }
            }
            if seen_skill_header_in_step {
                matched_any_step = true;
                let bucket = local_by_day.entry(ymd.to_owned()).or_default();
                bucket.skill_slice_calls += 1;
                bucket.skill_baseline_tokens += skill_base_in_step.max(skill_em_in_step);
                bucket.skill_emitted_tokens += skill_em_in_step;
                if let Some((_, ref mut rem)) = pending_skill_slices {
                    *rem = rem.saturating_sub(1);
                }
            }
        }
    }

    if let Some((prev_ymd, rem)) = pending_skill_slices.take() {
        if rem > 0 {
            matched_any_step = true;
            let bucket = local_by_day.entry(prev_ymd).or_default();
            bucket.skill_slice_calls += rem;
            bucket.skill_baseline_tokens += 2_200u64.saturating_mul(rem);
            bucket.skill_emitted_tokens += 320u64.saturating_mul(rem);
        }
    }

    if !touches_proj {
        return (false, bytes_consumed, hit_budget);
    }
    if proj_needles.is_some() && !other_ws_tool_hits.is_empty() {
        let max_other = other_ws_tool_hits.values().copied().max().unwrap_or(0);
        if max_other > 0
            && target_tool_hits < max_other
            && (target_tool_hits == 0 || max_other >= target_tool_hits.saturating_mul(2))
        {
            return (false, bytes_consumed, hit_budget);
        }
    }

    for (day, m) in local_by_day {
        by_day.entry(day).or_default().add_assign(&m);
    }
    if matched_any_step || proj_needles.is_none() || local_provider.planner_steps > 0 {
        provider_usage.add_assign(&local_provider);
    }

    (matched_any_step, bytes_consumed, hit_budget)
}

fn parse_skeleton_header_tokens(rest: &str) -> Option<(u64, u64)> {
    parse_tilde_arrow_tokens(rest)
}

fn parse_tilde_arrow_tokens(rest: &str) -> Option<(u64, u64)> {
    let (_, after_tilde) = rest.split_once(", ~").or_else(|| rest.split_once("| ~"))?;
    let (raw_s, after_arrow) = after_tilde.split_once(" -> ~")?;
    let skel_s = after_arrow.split_whitespace().next()?;
    let raw_t = raw_s.trim().parse::<u64>().ok()?;
    let skel_t = skel_s.trim().parse::<u64>().ok()?;
    Some((raw_t, skel_t))
}

fn parse_total_lines_marker(rest: &str) -> Option<u64> {
    let (_, after_l1) = rest.split_once("L1-L")?;
    let num_s: String = after_l1.chars().take_while(char::is_ascii_digit).collect();
    num_s.parse::<u64>().ok()
}

fn parse_pulse_header_tokens(rest: &str) -> Option<(u64, u64)> {
    let first_tok = rest.split_whitespace().next()?;
    let (em_s, tot_s) = first_tok.split_once('/')?;
    Some((em_s.parse().ok()?, tot_s.parse().ok()?))
}

pub fn format_savings_report(rep: &SavingsReport) -> String {
    let m = &rep.metrics;
    let mut out = String::new();
    out.push_str(&format!(
        "=== LibreDB Token Consumption & Counterfactual Savings Report [{}] ===\n",
        rep.scope_label
    ));
    out.push_str(&format!(
        "Analyzed scope: {} active day(s), {} matched conversation(s) ({} transcript(s) scanned{}) + live telemetry ledger\n",
        rep.active_days,
        rep.conversations_analyzed,
        rep.transcripts_scanned,
        if rep.scan_truncated { ", bounded cap reached" } else { "" }
    ));
    out.push_str(
        "Accounting basis: LibreDB output uses ~UTF-8 bytes/4; baseline is a modeled without-DB counterfactual.\n\n",
    );
    out.push_str(&format!(
        "{:<38} {:>8} {:>15} {:>15} {:>15} {:>8}\n",
        "Subsystem", "Calls", "Est. Baseline", "LibreDB (~B/4)", "Est. Avoided", "Ratio"
    ));
    out.push_str(&format!("{}\n", "-".repeat(104)));

    let rows = [
        (
            format!(
                "Code Skeletons ({} Zero-Repeat)",
                m.skeleton_zero_repeat_hits
            ),
            m.skeleton_calls,
            m.skeleton_baseline_tokens,
            m.skeleton_emitted_tokens,
        ),
        (
            "Surgical FIM Slices".to_owned(),
            m.fim_calls,
            m.fim_baseline_tokens,
            m.fim_emitted_tokens,
        ),
        (
            "Call-Graph Impact".to_owned(),
            m.impact_calls,
            m.impact_baseline_tokens,
            m.impact_emitted_tokens,
        ),
        (
            "Cognitive Pulse & Delta Dedup".to_owned(),
            m.pulse_calls,
            m.pulse_baseline_tokens,
            m.pulse_emitted_tokens,
        ),
        (
            "Progressive Skill Slicing".to_owned(),
            m.skill_slice_calls,
            m.skill_baseline_tokens,
            m.skill_emitted_tokens,
        ),
        (
            "Diff & Output Folding".to_owned(),
            m.fold_calls,
            m.fold_baseline_tokens,
            m.fold_emitted_tokens,
        ),
        (
            format!(
                "Hooks ({} dedup)",
                m.hook_dedup_skipped_turns
            ),
            m.hook_hydrated_turns
                .saturating_add(m.hook_dedup_skipped_turns),
            m.hook_baseline_tokens,
            m.hook_emitted_tokens,
        ),
    ];

    for (name, calls, base, em) in rows {
        let sav = base.saturating_sub(em);
        let pct = if base > 0 {
            (sav as f64 / base as f64) * 100.0
        } else {
            0.0
        };
        out.push_str(&format!(
            "{:<38} {:>8} {:>11} tok {:>11} tok {:>11} tok {:>6.1}%\n",
            name, calls, base, em, sav, pct
        ));
    }

    out.push_str(&format!("{}\n", "-".repeat(104)));
    out.push_str(&format!(
        "{:<38} {:>8} {:>11} tok {:>11} tok {:>11} tok {:>6.1}% ({:.2}x)\n",
        "TOTAL (max-merged per day)",
        "-",
        rep.estimated_counterfactual_tokens,
        rep.observed_libredb_tokens_approx,
        rep.estimated_tokens_avoided,
        rep.savings_percent,
        rep.compression_factor
    ));
    if m.hook_symbol_shifts > 0 {
        out.push_str(&format!(
            "Index freshness shifts (in-RAM, excluded from TOTAL): {} file shift(s) (~{} tok tracked live)\n",
            m.hook_symbol_shifts, m.hook_symbol_shift_tokens
        ));
    }
    out.push_str(&format!(
        "Source attribution: ledger={} avoided tok | transcripts={} avoided tok | max-merged={} avoided tok\n",
        rep.ledger_only_metrics.net_tokens_saved(),
        rep.transcript_only_metrics.net_tokens_saved(),
        rep.estimated_tokens_avoided
    ));
    let p = &rep.provider_reported_usage;
    if p.planner_steps > 0 {
        let hit_pct = p.cache_hit_pct();
        let uncached = if p.uncached_input_tokens > 0 || p.input_tokens == 0 {
            p.uncached_input_tokens
        } else {
            p.input_tokens.saturating_sub(p.cache_read_tokens)
        };
        let cache_create_suffix = if p.cache_creation_tokens > 0 {
            format!(", cache_write={} tok", p.cache_creation_tokens)
        } else {
            String::new()
        };
        let switch_suffix = if p.model_switches > 0 {
            format!(", model_switches={}", p.model_switches)
        } else {
            String::new()
        };
        out.push_str(&format!(
            "Provider-reported usage ({} planner steps): input={} tok (cache_read={} tok, uncached={} tok{}, cache_hit={:.1}%{}), output={} tok\n",
            p.planner_steps,
            p.input_tokens,
            p.cache_read_tokens,
            uncached,
            cache_create_suffix,
            hit_pct,
            switch_suffix,
            p.output_tokens
        ));
    } else {
        out.push_str("Provider-reported usage: none recorded in scanned transcripts\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn telemetry_ledger_and_transcript_merge_with_provider_usage_and_workspace_isolation() {
        let tmp = env::temp_dir().join(format!("libredb_tel_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let ws_a = tmp.join("ws_alpha");
        let ws_b = tmp.join("ws_beta");
        std::fs::create_dir_all(&ws_a).unwrap();
        std::fs::create_dir_all(&ws_b).unwrap();

        let brain_dir = tmp.join("brain");
        let cid_logs = brain_dir
            .join("cid-1234")
            .join(".system_generated")
            .join("logs");
        std::fs::create_dir_all(&cid_logs).unwrap();

        let ws_a_slash = ws_a.to_string_lossy().replace('\\', "/");
        let transcript = cid_logs.join("transcript.jsonl");
        std::fs::write(
            &transcript,
            format!(
                concat!(
                    r#"{{"created_at":"2026-11-11T10:00:00Z","type":"USER_INPUT","content":"<SYSTEM_MESSAGE>\n=== PROJECT MEMORY CONTEXT (LibreDB .agents/memory.ldb) ===\nGit Telemetry: branch 'master' @ 833e9fd\nWorkspace: {}\n</SYSTEM_MESSAGE>"}}"#, "\n",
                    r#"{{"created_at":"2026-11-11T10:01:00Z","type":"TOOL_RESPONSE","content":"=== SKELETON: src/main.rs (rust, L1-L2600, ~28931 -> ~496 tok, -98.3%) ===\nContracts:\n"}}"#, "\n",
                    r#"{{"created_at":"2026-11-11T10:02:00Z","type":"TOOL_RESPONSE","content":"=== [Zero-Repeat Skeleton]: src/main.rs (unchanged in session, hash=abc, L1-L2600, 42 contracts, saved ~28915 tok) ==="}}"#, "\n",
                    r#"{{"created_at":"2026-11-11T10:02:30Z","type":"PLANNER_RESPONSE","input_tokens":4200,"cache_read_tokens":3100,"output_tokens":380,"content":"ok"}}"#, "\n",
                    r#"{{"created_at":"2026-11-11T10:03:00Z","type":"USER_INPUT","content":"next turn deduplicated"}}"#, "\n"
                ),
                ws_a_slash
            ),
        )
        .unwrap();

        let tel_ldb = tmp.join("telemetry.ldb");
        record_workspace_event_at(
            &tel_ldb,
            "2026-11-11",
            Some(&ws_a),
            TelemetryEvent::Skeleton {
                zero_repeat_hits: 0,
                baseline_tokens: 28_931,
                emitted_tokens: 496,
            },
        );

        let rep = build_savings_report(&SavingsQueryOptions {
            today_only: false,
            days: None,
            cid_filter: None,
            project_filter: Some(&ws_a),
            custom_brain_dir: Some(&brain_dir),
            custom_telemetry_ldb: Some(&tel_ldb),
        });
        assert_eq!(rep.conversations_analyzed, 1);
        assert_eq!(rep.metrics.skeleton_calls, 2);
        assert_eq!(rep.metrics.skeleton_zero_repeat_hits, 1);
        assert_eq!(rep.metrics.hook_dedup_skipped_turns, 1);
        assert_eq!(rep.provider_reported_usage.planner_steps, 1);
        assert_eq!(rep.provider_reported_usage.input_tokens, 7_300);
        assert_eq!(rep.provider_reported_usage.cache_read_tokens, 3_100);
        assert_eq!(rep.provider_reported_usage.uncached_input_tokens, 4_200);
        assert_eq!(rep.provider_reported_usage.output_tokens, 380);
        assert!(rep.estimated_tokens_avoided > 50_000);

        // Querying isolated Workspace B must return 0 leaked metrics from Workspace A!
        let rep_b = build_savings_report(&SavingsQueryOptions {
            today_only: false,
            days: None,
            cid_filter: None,
            project_filter: Some(&ws_b),
            custom_brain_dir: Some(&brain_dir),
            custom_telemetry_ldb: Some(&tel_ldb),
        });
        assert_eq!(rep_b.conversations_analyzed, 0);
        assert_eq!(rep_b.estimated_tokens_avoided, 0);
        assert_eq!(rep_b.provider_reported_usage.planner_steps, 0);

        let formatted = format_savings_report(&rep);
        assert!(formatted.contains("Provider-reported usage (1 planner steps)"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bounded_jsonl_reader_skips_oversized_newlineless_line_without_buffer_growth() {
        let mut stream = Vec::with_capacity(10 * 1024 * 1024 + 512);
        stream.extend(std::iter::repeat(b'x').take(10 * 1024 * 1024));
        stream.push(b'\n');
        stream.extend_from_slice(br#"{"created_at":"2026-11-11T10:00:00Z","type":"USER_INPUT","content":"ok"}"#);
        stream.push(b'\n');

        let mut reader = BufReader::with_capacity(64 * 1024, Cursor::new(stream));
        let mut buf = Vec::new();
        let s1 = read_bounded_jsonl_line(&mut reader, &mut buf, MAX_TRANSCRIPT_LINE_BYTES).unwrap();
        assert!(matches!(s1, BoundedLineStatus::OversizedSkipped(n) if n > 10 * 1024 * 1024));
        assert!(buf.is_empty());
        assert!(buf.capacity() <= MAX_TRANSCRIPT_LINE_BYTES + 64 * 1024);

        let s2 = read_bounded_jsonl_line(&mut reader, &mut buf, MAX_TRANSCRIPT_LINE_BYTES).unwrap();
        assert!(matches!(s2, BoundedLineStatus::Line(_)));
        assert!(std::str::from_utf8(&buf).unwrap().contains("\"USER_INPUT\""));
    }

    #[test]
    fn workspace_needles_match_symlink_firmlink_json_backslash_and_uri_without_prefix_leak() {
        let win_needles = build_workspace_needles(Path::new(r"\\?\D:\Antigravity\LibreDB\"));
        assert!(line_mentions_workspace_bytes(
            br#"{"cwd":"D:\\Antigravity\\LibreDB"}"#,
            &win_needles
        ));
        assert!(line_mentions_workspace_bytes(
            br#"{"workspaceUris":["file:///d%3A/Antigravity/LibreDB"]}"#,
            &win_needles
        ));
        assert!(line_mentions_workspace_bytes(
            br#"{"uri":"file:///d:/Antigravity/LibreDB/src/main.rs"}"#,
            &win_needles
        ));
        assert!(!line_mentions_workspace_bytes(
            br#"{"cwd":"D:\\Antigravity\\LibreDB2"}"#,
            &win_needles
        ));

        let linux_logical =
            build_workspace_needles(Path::new("/tmp/libredb_test/ws_alpha"));
        assert!(line_mentions_workspace_bytes(
            br#"{"content":"Workspace: /tmp/libredb_test/ws_alpha\n</SYSTEM_MESSAGE>"}"#,
            &linux_logical
        ));
        assert!(line_mentions_workspace_bytes(
            br#"{"uri":"file:///tmp/libredb_test/ws_alpha/src/lib.rs"}"#,
            &linux_logical
        ));
        assert!(!line_mentions_workspace_bytes(
            br#"{"content":"Workspace: /tmp/libredb_test/ws_alpha_other"}"#,
            &linux_logical
        ));
        assert!(!line_mentions_workspace_bytes(
            br#"{"content":"Workspace: /other_prefix/tmp/libredb_test/ws_alpha"}"#,
            &linux_logical
        ));
    }

    #[test]
    fn provider_kv_cache_hit_rate_and_output_fold_telemetry_parse_all_providers() {
        let tmp = env::temp_dir().join(format!("libredb_tel_kv_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let ws = tmp.join("ws_kv");
        std::fs::create_dir_all(&ws).unwrap();

        let brain_dir = tmp.join("brain");
        let cid_logs = brain_dir
            .join("cid-kv")
            .join(".system_generated")
            .join("logs");
        std::fs::create_dir_all(&cid_logs).unwrap();

        let ws_slash = ws.to_string_lossy().replace('\\', "/");
        let transcript = cid_logs.join("transcript.jsonl");
        std::fs::write(
            &transcript,
            format!(
                concat!(
                    r#"{{"created_at":"2026-12-03T10:00:00Z","type":"USER_INPUT","content":"Workspace: {}"}}"#, "\n",
                    r#"{{"created_at":"2026-12-03T10:01:00Z","type":"PLANNER_RESPONSE","usage":{{"prompt_tokens":10000,"prompt_tokens_details":{{"cached_tokens":8000}},"completion_tokens":400}},"content":"ok"}}"#, "\n",
                    r#"{{"created_at":"2026-12-03T10:02:00Z","type":"PLANNER_RESPONSE","usage":{{"input_tokens":1000,"cache_read_input_tokens":7000,"cache_creation_input_tokens":2000,"output_tokens":300}},"content":"ok"}}"#, "\n",
                    r#"{{"created_at":"2026-12-03T10:03:00Z","type":"TOOL_RESPONSE","content":"=== DIFF: working-tree (2 files, +12/-4, ~1800 -> ~220 tok, -87.8%) ==="}}"#, "\n",
                    r#"{{"created_at":"2026-12-03T10:04:00Z","type":"TOOL_RESPONSE","content":"=== FOLDED OUTPUT (exit=0 | cargo | 210 -> 5 lines | ~2600 -> ~60 tok, -97.7%) ==="}}"#, "\n"
                ),
                ws_slash
            ),
        )
        .unwrap();

        let tel_ldb = tmp.join("telemetry.ldb");
        record_workspace_event_at(
            &tel_ldb,
            "2026-12-03",
            Some(&ws),
            TelemetryEvent::OutputFold {
                baseline_tokens: 1_800,
                emitted_tokens: 220,
            },
        );

        let rep = build_savings_report(&SavingsQueryOptions {
            today_only: false,
            days: None,
            cid_filter: None,
            project_filter: Some(&ws),
            custom_brain_dir: Some(&brain_dir),
            custom_telemetry_ldb: Some(&tel_ldb),
        });
        assert_eq!(rep.provider_reported_usage.planner_steps, 2);
        // Step 1 (OpenAI/xAI): total=10000, cache_read=8000, uncached=2000
        // Step 2 (Anthropic):  total=1000+7000+2000=10000, cache_read=7000, cache_create=2000, uncached=1000
        assert_eq!(rep.provider_reported_usage.input_tokens, 20_000);
        assert_eq!(rep.provider_reported_usage.cache_read_tokens, 15_000);
        assert_eq!(rep.provider_reported_usage.cache_creation_tokens, 2_000);
        assert_eq!(rep.provider_reported_usage.uncached_input_tokens, 3_000);
        assert_eq!(rep.provider_reported_usage.output_tokens, 700);
        assert_eq!(rep.provider_cache_hit_percent, 75.0);
        assert_eq!(rep.metrics.fold_calls, 2);
        assert_eq!(rep.metrics.fold_baseline_tokens, 4_400);
        assert_eq!(rep.metrics.fold_emitted_tokens, 280);

        let formatted = format_savings_report(&rep);
        assert!(formatted.contains("Diff & Output Folding"));
        assert!(formatted.contains("cache_hit=75.0%"));
        assert!(formatted.contains("cache_write=2000 tok"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn provider_usage_tracks_orchestrator_model_switches_ignoring_effort_tiers() {
        let tmp = env::temp_dir().join(format!(
            "libredb_tel_switches_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let ws = tmp.join("ws_sw");
        std::fs::create_dir_all(&ws).unwrap();
        let ws_slash = ws.to_string_lossy().replace('\\', "/");

        // 1. Effort changes on the same base model must count 0 switches and omit `model_switches=`
        let brain_same = tmp.join("brain_same");
        let cid_same = brain_same
            .join("cid-same")
            .join(".system_generated")
            .join("logs");
        std::fs::create_dir_all(&cid_same).unwrap();
        std::fs::write(
            cid_same.join("transcript.jsonl"),
            format!(
                concat!(
                    r#"{{"created_at":"2026-12-04T10:00:00Z","type":"USER_INPUT","content":"Workspace: {}"}}"#, "\n",
                    r#"{{"created_at":"2026-12-04T10:01:00Z","type":"PLANNER_RESPONSE","model":"gemini-4-neon-high","input_tokens":5000,"cache_read_tokens":4000,"output_tokens":200}}"#, "\n",
                    r#"{{"created_at":"2026-12-04T10:02:00Z","type":"PLANNER_RESPONSE","model":"gemini-4-neon-medium","input_tokens":5000,"cache_read_tokens":4500,"output_tokens":200}}"#, "\n"
                ),
                ws_slash
            ),
        )
        .unwrap();

        let tel_same = tmp.join("tel_same.ldb");
        let rep_same = build_savings_report(&SavingsQueryOptions {
            today_only: false,
            days: None,
            cid_filter: None,
            project_filter: Some(&ws),
            custom_brain_dir: Some(&brain_same),
            custom_telemetry_ldb: Some(&tel_same),
        });
        assert_eq!(rep_same.provider_reported_usage.model_switches, 0);
        let fmt_same = format_savings_report(&rep_same);
        assert!(
            !fmt_same.contains("model_switches="),
            "Zero switches must omit model_switches suffix: {fmt_same}"
        );

        // 2. Orchestrator planner/executor alternation (`carbon` -> `hydrogen` -> `carbon`) = 2 switches
        let brain_orch = tmp.join("brain_orch");
        let cid_orch = brain_orch
            .join("cid-orch")
            .join(".system_generated")
            .join("logs");
        std::fs::create_dir_all(&cid_orch).unwrap();
        std::fs::write(
            cid_orch.join("transcript.jsonl"),
            format!(
                concat!(
                    r#"{{"created_at":"2026-12-04T11:00:00Z","type":"USER_INPUT","content":"Workspace: {}"}}"#, "\n",
                    r#"{{"created_at":"2026-12-04T11:01:00Z","type":"PLANNER_RESPONSE","model":"gemini-4-carbon-high","input_tokens":10000,"cache_read_tokens":8000,"output_tokens":300}}"#, "\n",
                    r#"{{"created_at":"2026-12-04T11:02:00Z","type":"PLANNER_RESPONSE","model":"gemini-4-hydrogen-high","input_tokens":10000,"cache_read_tokens":0,"output_tokens":400}}"#, "\n",
                    r#"{{"created_at":"2026-12-04T11:03:00Z","type":"PLANNER_RESPONSE","model":"gemini-4-carbon-high","input_tokens":12000,"cache_read_tokens":6000,"output_tokens":200}}"#, "\n"
                ),
                ws_slash
            ),
        )
        .unwrap();

        let tel_orch = tmp.join("tel_orch.ldb");
        let rep_orch = build_savings_report(&SavingsQueryOptions {
            today_only: false,
            days: None,
            cid_filter: None,
            project_filter: Some(&ws),
            custom_brain_dir: Some(&brain_orch),
            custom_telemetry_ldb: Some(&tel_orch),
        });
        assert_eq!(rep_orch.provider_reported_usage.model_switches, 2);
        let fmt_orch = format_savings_report(&rep_orch);
        assert!(
            fmt_orch.contains("cache_hit=") && fmt_orch.contains(", model_switches=2)"),
            "Expected ', model_switches=2)' beside cache_hit in: {fmt_orch}"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn antigravity_additive_tokens_skill_slice_false_positives_and_days_zero_label() {
        let tmp = env::temp_dir().join(format!(
            "libredb_tel_v254_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let ws = tmp.join("ws_v254");
        std::fs::create_dir_all(&ws).unwrap();
        let ws_slash = ws.to_string_lossy().replace('\\', "/");

        let brain_dir = tmp.join("brain_v254");
        let cid_logs = brain_dir
            .join("cid-v254")
            .join(".system_generated")
            .join("logs");
        std::fs::create_dir_all(&cid_logs).unwrap();

        let today = current_utc_date_ymd();
        std::fs::write(
            cid_logs.join("transcript.jsonl"),
            format!(
                concat!(
                    // User pastes `=== GREP: ` and mentions `slice-skill` in USER_INPUT -> must NOT count!
                    r#"{{"created_at":"{today}T09:00:00Z","type":"USER_INPUT","content":"Workspace: {ws}\n=== GREP: foo (1 match) ===\nCheck slice-skill and get-skill --section"}}"#, "\n",
                    // Cold step (90000 uncached + 0 cached)
                    r#"{{"created_at":"{today}T09:01:00Z","type":"PLANNER_RESPONSE","model":"gemini-4-carbon-high","input_tokens":90000,"cache_read_tokens":0,"output_tokens":500,"tool_calls":[{{"name":"read_file","args":{{"Path":"telemetry.rs"}}}},{{"name":"run_command","args":{{"CommandLine":"\"libredb grep slice-skill --project .\""}}}}]}}"#, "\n",
                    // Reading Rust source code containing `trimmed.contains("slice-skill")` and `get-skill --section` -> must NOT count!
                    r#"{{"created_at":"{today}T09:01:05Z","type":"GENERIC","content":"1355: if (trimmed.contains(\"get-skill\") && trimmed.contains(\"--section\")) || trimmed.contains(\"slice-skill\")"}}"#, "\n",
                    // Warm step (4000 uncached + 90000 cached = 94000 total) invoking genuine `slice-skill` + `get-skill --section`
                    r#"{{"created_at":"{today}T09:02:00Z","type":"PLANNER_RESPONSE","model":"gemini-4-carbon-high","input_tokens":4000,"cache_read_tokens":90000,"output_tokens":300,"tool_calls":[{{"name":"run_command","args":{{"CommandLine":"\"libredb slice-skill \\\"fluent\\\" && libredb get-skill windows-app-design --section \\\"Typography\\\"\""}}}}]}}"#, "\n",
                    // Output of `slice-skill` (consumes 1 of the 2 pending calls with exact token counts; the 2nd flushes at EOF)
                    r#"{{"created_at":"{today}T09:02:05Z","type":"TOOL_RESPONSE","content":"=== SKILL SECTION [1/1]: windows-app-design::Fluent (score=4.50, ~180 of 2400 tok) ===\nBody"}}"#, "\n"
                ),
                today = today,
                ws = ws_slash
            ),
        )
        .unwrap();

        let tel_ldb = tmp.join("tel_v254.ldb");
        let rep = build_savings_report(&SavingsQueryOptions {
            today_only: false,
            days: Some(0),
            cid_filter: None,
            project_filter: Some(&ws),
            custom_brain_dir: Some(&brain_dir),
            custom_telemetry_ldb: Some(&tel_ldb),
        });

        // 1. `--days 0` formats as `(today YYYY-MM-DD)`, never `(last 0 days)`
        assert!(
            rep.scope_label.contains("(today ") && !rep.scope_label.contains("last 0 days"),
            "Unexpected scope_label for days=0: {}",
            rep.scope_label
        );
        // 2. Additive Antigravity tokens: Step 1 = 90000+0, Step 2 = 4000+90000 -> total=184000, cache_read=90000, uncached=94000
        assert_eq!(rep.provider_reported_usage.planner_steps, 2);
        assert_eq!(rep.provider_reported_usage.input_tokens, 184_000);
        assert_eq!(rep.provider_reported_usage.cache_read_tokens, 90_000);
        assert_eq!(rep.provider_reported_usage.uncached_input_tokens, 94_000);
        // 3. Zero false positives from USER_INPUT (`=== GREP:`), `read_file`, or `libredb grep slice-skill`!
        assert_eq!(rep.metrics.impact_calls, 0);
        // Exactly 2 genuine skill-slice calls (`slice-skill` @ 2400/180 + `get-skill --section` @ 2200/320)
        assert_eq!(rep.metrics.skill_slice_calls, 2);
        assert_eq!(rep.metrics.skill_baseline_tokens, 4_600);
        assert_eq!(rep.metrics.skill_emitted_tokens, 500);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn v260_honest_symbol_shift_accounting_and_dominant_project_attribution() {
        // 1. `HookSymbolShift` must never inflate `total_baseline_tokens()` or `net_tokens_saved()`,
        // while rendering honestly as `Index freshness shifts`.
        let mut metrics = SavingsMetrics::default();
        metrics.add_assign(
            &TelemetryEvent::HookSymbolShift {
                reread_tokens_avoided: 1_500,
            }
            .to_metrics_delta(),
        );
        metrics.add_assign(
            &TelemetryEvent::HookSymbolShift {
                reread_tokens_avoided: 1_500,
            }
            .to_metrics_delta(),
        );
        assert_eq!(metrics.hook_symbol_shifts, 2);
        assert_eq!(metrics.hook_symbol_shift_tokens, 3_000);
        assert_eq!(
            metrics.total_baseline_tokens(),
            0,
            "HookSymbolShift must not inflate total_baseline_tokens"
        );
        assert_eq!(
            metrics.net_tokens_saved(),
            0,
            "HookSymbolShift must not inflate net_tokens_saved"
        );
        let rep_only_shift = SavingsReport {
            scope_label: "test".to_owned(),
            token_estimation_method: "test".to_owned(),
            conversations_analyzed: 0,
            transcripts_scanned: 0,
            scan_truncated: false,
            active_days: 1,
            without_libredb_tokens: 0,
            with_libredb_tokens: 0,
            net_tokens_saved: 0,
            observed_libredb_tokens_approx: 0,
            estimated_counterfactual_tokens: 0,
            estimated_tokens_avoided: 0,
            savings_percent: 0.0,
            compression_factor: 1.0,
            metrics: metrics.clone(),
            ledger_only_metrics: metrics,
            transcript_only_metrics: SavingsMetrics::default(),
            provider_reported_usage: ProviderReportedUsage::default(),
            provider_cache_hit_percent: 0.0,
            per_day: BTreeMap::new(),
        };
        let rendered = format_savings_report(&rep_only_shift);
        assert!(
            rendered.contains("Index freshness shifts"),
            "Formatted savings report must expose index freshness shifts line: {rendered}"
        );

        // 2. `-extra` effort suffix collapses onto the base model family:
        assert_eq!(
            normalize_kv_cache_model_family("gemini-4-carbon-extra").as_deref(),
            Some("gemini-4-carbon")
        );

        // 3. Dominant workspace attribution excludes a conversation whose tool calls are overwhelmingly
        // in `ws_primary`, even when `USER_INPUT` briefly mentions `ws_other`!
        let tmp = env::temp_dir().join(format!(
            "libredb_tel_v260_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let ws_primary = tmp.join("FluentLogi");
        let ws_other = tmp.join("Windhawk_Mods");
        std::fs::create_dir_all(&ws_primary).unwrap();
        std::fs::create_dir_all(&ws_other).unwrap();
        let primary_slash = ws_primary.to_string_lossy().replace('\\', "/");
        let other_slash = ws_other.to_string_lossy().replace('\\', "/");

        let brain_dir = tmp.join("brain_dom");
        let cid_logs = brain_dir
            .join("cid-dom")
            .join(".system_generated")
            .join("logs");
        std::fs::create_dir_all(&cid_logs).unwrap();
        let today = current_utc_date_ymd();
        std::fs::write(
            cid_logs.join("transcript.jsonl"),
            format!(
                concat!(
                    r#"{{"created_at":"{today}T10:00:00Z","type":"USER_INPUT","content":"Open workspace: {other} and work in {primary}"}}"#, "\n",
                    r#"{{"created_at":"{today}T10:01:00Z","type":"PLANNER_RESPONSE","model":"gemini-4-carbon-extra","input_tokens":5000,"cache_read_tokens":20000,"output_tokens":300,"tool_calls":[{{"name":"read_file","args":{{"Path":"{primary}/src/a.rs"}}}},{{"name":"read_file","args":{{"Path":"{primary}/src/b.rs"}}}},{{"name":"edit_file","args":{{"Path":"{primary}/src/a.rs"}}}},{{"name":"edit_file","args":{{"Path":"{primary}/src/b.rs"}}}},{{"name":"read_file","args":{{"Path":"{primary}/src/c.rs"}}}}]}}"#, "\n"
                ),
                today = today,
                other = other_slash,
                primary = primary_slash
            ),
        )
        .unwrap();

        let tel_ldb = tmp.join("tel_dom.ldb");
        let rep_other = build_savings_report(&SavingsQueryOptions {
            today_only: false,
            days: None,
            cid_filter: None,
            project_filter: Some(&ws_other),
            custom_brain_dir: Some(&brain_dir),
            custom_telemetry_ldb: Some(&tel_ldb),
        });
        assert_eq!(
            rep_other.provider_reported_usage.planner_steps, 0,
            "Conversation dominated by FluentLogi tool calls must NOT pollute Windhawk_Mods report"
        );

        let rep_primary = build_savings_report(&SavingsQueryOptions {
            today_only: false,
            days: None,
            cid_filter: None,
            project_filter: Some(&ws_primary),
            custom_brain_dir: Some(&brain_dir),
            custom_telemetry_ldb: Some(&tel_ldb),
        });
        assert_eq!(
            rep_primary.provider_reported_usage.planner_steps, 1,
            "Conversation dominated by FluentLogi tool calls MUST attribute to FluentLogi"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
