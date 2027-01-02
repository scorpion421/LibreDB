# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.6.4] - 2027-01-02

### Changed
- **Zero hardcoded access restrictions on personal installs (`--profile personal`)**: Removed all remaining write-path, read-path, and access-control blocks when `security:unrestricted_personal_access = true` is active on `--profile personal` so the assistant can edit plugin configurations (such as `mcp_config.json` or `hooks.json`), `.git/config`, local user files, and run `libredb trust` freely without interruptions (honoring only explicit user-added `guardrail:protected_paths`). Enterprise `--profile neutral` installations remain strictly locked down across all control-plane, Git-hook, credential, and shell policies.

## [2.6.3] - 2026-12-31

### Changed
- **Fail-fast guardrail check ordering before builds (`AGENTS.md`, personal profile)**: Moved `libredb guardrail check --staged --strict` ahead of `build && test && verify` in the personal rules directive so style or formatting violations fail in under `50 ms` instead of surfacing after long release builds.

### Fixed
- **Diff-scoped style checks on staged source files (`libredb guardrail check --staged`, `libredb git-sync`)**: When auditing staged changes in source code files (such as `.rs`, `.ts`, or `.py`), `no-em-en-dash` and `no-emojis` now inspect only newly added or modified diff lines so untouched upstream comments in forked repositories no longer block commits, while prose files (`.md`, `.txt`, `.html`) and all security rules (hardcoded secrets, credentials, VBScript) continue full-file auditing.

## [2.6.2] - 2026-12-30

### Changed
- **Unrestricted local system access on personal installs and zero-bypass shell isolation on neutral installs (`--profile personal` vs `--profile neutral`)**: Personal installations (`libredb install --profile personal` and `deploy_plugin -Profile Personal`) now grant the assistant unrestricted read, search, and file-edit access across the user's local machine (including `.env`, certificate, and user config files) while keeping `LibreDB` control-plane protection, foreign `.agents/memory.ldb` anti-poisoning quarantine, `libredb trust` human-only authorization, ambiguous multi-edit protection, and staged secret push checks active. Enterprise `--profile neutral` installations and `libredb guardrail check` remove search-pipeline exceptions so shell commands cannot inspect `LibreDB` vault or lock state.
- **True `O(log N)` key-prefix lookups and single-pass trust memoization (`libredb-core`, `MCP` server)**: Switched the in-memory logical key directory to an ordered `BTreeMap` so prefix checks and per-kind key lookups jump directly to the matching key range instead of scanning all indexed symbols, and reused the already-computed in-memory metadata fingerprint on trust-cache misses.

### Fixed
- **Non-destructive version fact handling and advisory conflict reporting (`libredb_memorize`, `libredb consolidate`)**: Stopped automatic cross-key deprecation across version facts so updating `active_version` never wipes `latest_release_tag`, `latest_release_commit`, or multi-channel release facts (such as separate stable and beta versions). `libredb consolidate` now preserves existing `active_version` values without timestamp guessing and prints an advisory summary whenever multiple distinct version facts coexist.
- **Automatic post-release memory updates during `libredb git-sync --releases`**: Extended post-release project memory synchronization to `libredb git-sync --releases` alongside `libredb git-release`, automatically recording the latest `active_version`, release tag, and tagged commit hash in `.agents/memory.ldb` with visible warning output if sealing is skipped.
- **Strict file-hint matching and multi-line Cargo location attachment for learned pitfalls (`libredb learning`, `PreToolUse` / `PreInvocation`, `libredb consolidate`)**: Transcript error harvesting now attaches following `--> path:line:col` location lines to multi-line Rust compiler diagnostics so file hints are preserved, compiler and test diagnostics that name a specific file bind only when a subsequent edit touches that matching file (or fixes a same-language runtime panic), and `libredb consolidate` automatically prunes cross-file mismatches and one-off `E0600` operator slips.

## [2.6.1] - 2026-12-30

### Added
- **Zero-token UI hygiene notice for legacy snapshot accumulation (`PreInvocation` hook)**: Emits a one-time inline UI notice (`metadata.user_markdown` with an empty model message) on initial session start whenever an older workspace still holds more than ten unpruned snapshots, prompting a `libredb consolidate` run with zero LLM token overhead and zero prompt-cache impact.

### Fixed
- **Eliminated duplicate pre-compaction reminders after mid-epoch memory writes (`PreInvocation` hook)**: Preserves the per-epoch pre-compaction reminder state and initial epoch node baseline across mid-epoch re-hydrations (such as after `libredb_memorize`, `consolidate`, or workspace switches) so `[LibreDB Pre-Compact]` fires at most once per compaction epoch and rearms cleanly on the next `/compact`.
- **Strict version-series deduplication in startup context (`PreInvocation` hook)**: Tracks versioned fact and decision series (`bench_v*` and `v<digits>_*`) consistently across both `BM25` relevance matches and recency slots without backfilling older release entries, keeping startup hydration focused on active architectural decisions while saving ~100 tokens per epoch.
- **Consistent style-line deduplication over `MCP` `IPC` (`PreInvocation` hook)**: Detects the standard user `customizations.ldb` path across both direct CLI hooks and `mcp-serve --global` `IPC` callbacks so personal installations with `AGENTS.md` active never duplicate the 36-token style summary.
- **Broader typo-noise filtering and durable pitfall retention (`libredb learning`, `libredb consolidate`)**: Filters CLI argument mistakes, wrong working-directory errors, and unused-mutability messages at Stage 1, includes one-off `E0599`, `E0061`, and `E0308` compiler slips in ambient `fim`/`impact` suppression and `consolidate` cleanup, and evicts transient one-off typos before durable structural or recurring pitfalls when the 128-entry pitfall book reaches capacity.
- **Lock-free external read-only `grep` (`--profile personal`, `MCP` `libredb_code`)**: Executes read-only `grep` scans over external SDK and dependency folders outside the global `MCP` server mutex so large external searches never block concurrent lifecycle hooks while still stripping matches from `.env` and protected credential paths.
- **Orphaned bare-path `WorkingSet` cleanup and unprefixed task closure (`libredb consolidate`, `libredb_memorize`)**: Recognizes bare workspace-relative file edit counters written by `PreToolUse` when pruning deleted or renamed files during `libredb consolidate`, and supports closing both `task::`-prefixed and unprefixed CLI task keys via `close_tasks`.

## [2.6.0] - 2026-12-30

### Added
- **Workspace memory consolidation (`libredb consolidate [<dir_or_db.ldb>]`)**: Cleans existing project memory databases in one sealed command by merging duplicate version and repository-path facts, capping rolling milestone snapshots at the five most recent entries, pruning one-off compiler-typo pitfalls while keeping recurring and structural bug patterns, removing expired operational entries, and compacting the database while preserving its `HMAC-SHA256` workspace trust seal.
- **Direct fact deprecation and task closure in `MCP` memory commits (`libredb_memorize`)**: Adds optional `deprecate_facts` and `close_tasks` lists to `libredb_memorize` so assistants can retire superseded facts and completed tasks cleanly in the same atomic commit instead of accumulating stale entries across long sessions.
- **Read-only external directory inspection on personal installs (`--profile personal`, `MCP` `libredb_code`)**: Enables `skeleton`, `fim`, and `grep` to inspect read-only external SDKs, crates, or dependency directories outside registered workspaces in memory without creating `.agents/` folders, while keeping `.env`, credentials, SSH/GPG stores, and system control-plane directories strictly blocked. Enterprise `--profile neutral` installations remain allowlist-only.
- **Multi-crate workspace topology summary (`PreInvocation` hook)**: Surfaces a compact one-line crate overview in project startup context whenever a `Cargo.toml` workspace spans four or more crates, reducing cold-start directory exploration turns.

### Changed
- **Major hot-path speedup for `MCP` queries, hooks, and file edits**: Memoizes verified workspace seals in RAM against an in-memory cognitive metadata fingerprint, caches workspace allowlists and Git index metadata, caches the telemetry database handle with deferred flush, removes redundant file reads and lock acquisitions on `PreToolUse`, and releases the `MCP` state mutex during heavy `grep`, `diff`, and `index` scans. Multi-match `grep` queries and mid-turn `PreInvocation` callbacks now execute with zero redundant trust re-verifications or disk fsyncs.
- **Cleaner, higher-signal memory hydration and code-graph output**: Stores snapshots on a rolling five-entry window, consolidates version fact aliases automatically on write and on `libredb git-release`, suppresses one-off compiler-typo pitfalls from ambient `fim` and `impact` headers while keeping explicit error-recovery recall intact, deduplicates repeated pitfalls and governing decisions across batched `fim` slices, filters closed tasks and repeated version-series facts out of `PreInvocation` hydration, and uses strict word-boundary identifier matching when linking decisions to symbols.
- **Proportional auto-compaction and bounded operational retention**: Scales automatic compaction thresholds proportionally on larger databases (`>= 2 MiB`) to prevent compaction loops on active repositories, and prunes expired operational cursors and working-set deltas during compaction without affecting sealed memory integrity.
- **Pragmatic guardrail precision on personal installs (`--profile personal`)**: Restricts prose style checks (dashes, emojis, and German compound checks) to prose files so source code edits are never falsely blocked, exempts English technical prefixes before German nouns while still catching genuine hyphen-split German compounds, parses command segments before checking for forced SemVer tags, permits read-only `rg`/`git` search pipelines and synthetic test-fixture `.pem` files under test directories, and retires legacy v1 global rules during `libredb modernize-global`.
- **Honest token-savings attribution (`libredb savings`)**: Moves background symbol-shift index updates out of headline token-savings totals into a dedicated `Index freshness shifts` line, stops inflating deduplication counts on mid-turn tool callbacks, attributes multi-workspace transcripts to the dominant project where tool work occurred, records realistic `libredb_pulse` candidate baselines, and collapses `-extra` reasoning-effort suffixes onto the base model family for KV-cache tracking.

### Fixed
- **Correct workspace anchoring for `PreInvocation` and omitted-`cwd` `MCP` calls**: Tracks the last verified workspace per conversation ID so sessions working across sibling projects hydrate and query the active project rather than falling back to the first open IDE folder.
- **Accurate `Pre-Compact` token accounting and zero-error cursor hygiene**: Records actual emitted tokens when a pre-compaction reminder fires and skips unnecessary transcript cursor writes when zero new error diagnostics were harvested.

## [2.5.5] - 2026-12-07

### Added
- **Node-ID deprecation with automatic seal preservation (`libredb deprecate <db.ldb> --id <node_id>`)**: Allows deprecating unkeyed cognitive entries (such as milestone snapshots) directly by node ID while updating the workspace `HMAC-SHA256` trust seal and blocking `Config` node mutations.

### Changed
- **Zero-touch automatic workspace authorization on personal installations (`--profile personal`, `MCP` authorization)**: Enables `mcp:allow_untrusted_workspaces = true` by default on personal single-user installations (`libredb install --profile personal`, `deploy_plugin.ps1 -Profile Personal`, `deploy_plugin.sh --profile personal`), allowing newly created or freshly cloned repositories (including nested clones and repositories carrying upstream `.agents/` rule or skill folders) to index and auto-seal their own `.agents/memory.ldb` on first `libredb_memorize` with zero manual `libredb trust` ceremony, while still quarantining any folder carrying a pre-existing foreign, unsealed, or tampered `.agents/memory.ldb`. Enterprise `--profile neutral` installations remain strict allowlist-only by default.

## [2.5.4] - 2026-12-04

### Fixed
- **Accurate additive `input_tokens` and `cache_read_tokens` accounting (`libredb savings`)**: Treats `input_tokens` paired with `cache_read_tokens` or `cache_read_input_tokens` (used by `Antigravity` and `Anthropic`) as additive uncached delta tokens (`total = input_tokens + cache_read + cache_write`) while keeping `prompt_tokens`/`promptTokenCount` with `cached_tokens`/`cachedContentTokenCount` (`OpenAI`, `xAI`, `Gemini` REST) inclusive, preventing uncached tokens on warm-cache turns from being undercounted.
- **Eliminated false-positive `Progressive Skill Slicing` and chat-quote counts (`libredb savings`, `libredb get-skill`, `libredb slice-skill`)**: Replaced raw transcript line substring checks with structured `run_command` CLI invocation and `=== SKILL SECTION [` header matching, ignored `USER_INPUT` and `PLANNER_RESPONSE` text when scanning tool output headers, and attributed CLI `get-skill` / `slice-skill` ledger events to the active workspace when invoked inside a project.
- **Consistent `--days 0` scope header (`libredb savings`)**: Normalized `--days 0` to `today` across both CLI and `MCP` paths so report titles format cleanly as `today (YYYY-MM-DD)` rather than `last 0 days`.

## [2.5.3] - 2026-12-04

### Added
- **Orchestrator model-switch visibility in KV-cache telemetry (`libredb savings`)**: Tracks cross-model switches across conversation transcripts while ignoring reasoning-effort tier changes on the same base model, displaying `model_switches` directly alongside `cache_hit%` so cold-cache handoffs between planner and executor models are immediately visible.

### Changed
- **Orchestrator-aware model catalog and post-verification memory discipline (`AGENTS.md`, `SKILL.md`)**: Updated personal rules and plugin skill guides to reflect the current `Gemini 4 Carbon`, `Gemini 4 Neon`, `Gemini 4 Hydrogen`, `Claude 5.5`, and `GPT-OSS 120B` catalog with Antigravity Orchestrator planner/executor workflows, recommending upfront code-graph inspection in planning and restricting `libredb_memorize` writes to verified post-execution results.
- **Inline quick-call examples in the `MCP` tool catalog (`libredb_code`, `libredb_memorize`)**: Added concise JSON quick-call patterns for `locate`, `fim`, and `diff` plus post-verification timing guidance directly in the `MCP` schema while keeping the `tools/list` payload compact (`<= 6,200` bytes) so faster executor models invoke `LibreDB` accurately on the first try.

### Fixed
- **Retired unprefixed legacy model-routing rule during global modernization (`libredb modernize-global`)**: Deprecates both prefixed and unprefixed legacy v1 model-routing rule entries in `~/.gemini/libredb/customizations.ldb` while preserving all custom organization and user rules.

## [2.5.2] - 2026-12-03

### Fixed
- **Enforced configured Gitea owner namespace on repository creation and sync (`libredb git-init`, `libredb git-sync`)**: When the configured `gitea_user` differs from the authenticated API token owner (for example, an admin service token creating repositories for a personal user or organization), `LibreDB` now creates repositories directly under the target organization (`/api/v1/orgs/{owner}/repos`) or target user (`/api/v1/admin/users/{owner}/repos`) and fails closed on permission errors instead of silently creating repositories under the token owner's account. `git-init` now prints the exact linked remote URL, and `git-sync` resolves each Gitea remote's owner and repository name directly from its remote URL while warning on owner mismatches.

## [2.5.1] - 2026-12-03

### Fixed
- **Accurate symbol annotations on large diffs, new files, context boundaries, and historical revisions (`libredb diff`, `MCP` `libredb_code` `action="diff"`)**: Matches symbols strictly against changed lines rather than trailing context lines, checks for strictly enclosing symbols before emitting compact multi-symbol summaries (`[N syms: ...]`), labels whole new files by symbol count (`[new file: N symbols]`) instead of picking the shortest function, and reads historical target revisions directly from Git when diffing `--ref` ranges or staged changes.
- **Strict `--max-lines` enforcement across diff file and hunk headers (`libredb diff`, `MCP` `libredb_code`)**: Counts file and hunk headers against the requested `--max-lines` ceiling and summarizes remaining files cleanly at the end (`... (+N files, +M diff lines omitted)`) so large multi-file diffs never exceed the requested line budget.
- **Zero false-positive pre-compaction hints after upgrading from `v2.4.x` (`PreInvocation` hook)**: Migrates legacy `v2.4.x` transcript cursors cleanly by anchoring epoch byte growth to the current offset on first read and skipping the pre-compact reminder on legacy session cursors until the next fresh epoch hydrates.
- **Safe stream draining past the 16 MiB capture cap (`libredb diff`, `libredb run`)**: Drains excess child output to a sink after hitting the 16 MiB memory cap instead of closing the pipe early, preventing `SIGPIPE` or broken-pipe failures in long-running builds while marking output as truncated.
- **Automatic `libredb.pyd` synchronization during self-updates (`libredb update`)**: Downloads, validates, and hot-safe installs matching Python extension release assets (`libredb.pyd` on Windows, `libredb.so` on Linux) alongside the CLI executable whenever present in the GitHub release.

## [2.5.0] - 2026-12-03

### Added
- **Symbol-annotated compact Git diffs (`libredb diff`, `MCP` `libredb_code` `action="diff"`)**: Produces compact unified diffs annotated with enclosing function, struct, or class line ranges, omits noisy lockfile bodies, strips redundant Git boilerplate headers, blocks option-injected revisions, and redacts sensitive files (such as `.env`, `.pem`, `.key`, and `.ldb` files) automatically.
- **Deterministic build and test output folding (`libredb fold`, `libredb run -- <cmd>`)**: Compresses verbose `Cargo`, `.NET`, `pytest`, `Node`/`TypeScript`, and generic command logs by stripping ANSI escapes and collapsing passing test or compiler progress lines while preserving full failure sections, diagnostics, file/line anchors, and exact child exit codes. `libredb run` validates every command against `LibreDB` guardrails before executing directly without a shell wrapper.
- **Provider KV-cache hit-rate and folding telemetry (`libredb savings`)**: Extracts nested prompt-cache counters across OpenAI, xAI, Anthropic, and Gemini transcripts (`cache_read`, `uncached`, optional `cache_write`, and `cache_hit%`), and adds a dedicated `Diff & Output Folding` row so real token savings from `diff`, `fold`, and `run` appear alongside code-graph and hook metrics.
- **One-time pre-compaction memory flush reminder (`PreInvocation` hook)**: Monitors transcript growth within the active compaction epoch and injects a single concise reminder once per epoch (configurable via `pre_compact_hint_kb`, default `384` KiB, `0` to disable) if no memory has been persisted yet, helping assistants save open decisions and task state before context compaction without disturbing prompt-cache stability on other turns.

### Changed
- **Reduced permanent prompt-prefix overhead (`MCP` `tools/list` schema, `AGENTS.md`)**: Slimmed verbose `MCP` tool schema descriptions while adding `diff` support, and condensed the personal `AGENTS.md` cross-platform UI checklist into the core anti-AI-slop rules with on-demand `libredb get-skill` references for `Windows Fluent 2`, `Android Material 3`, `Apple HIG`, and `Linux GNOME/KDE HIG`.

## [2.4.9] - 2026-12-03

### Fixed
- **Windows UAC `os error 740` fix in `libredb update`**: Renamed the self-updater staging binary from `.libredb_update_*.exe` to `.libredb_stage_*.exe` to avoid triggering Windows UAC Installer Detection heuristics, and embedded a standard `asInvoker` Windows application manifest into `libredb.exe` so existing installations running `libredb update` can upgrade directly without administrator elevation prompts.

## [2.4.8] - 2026-12-02

### Added
- **Ergonomic conversation-to-project migration (`libredb migrate --move-to <dir> [--summary <text>] [--include-artifacts]`, `MCP` `libredb_code`)**: Added `--move-to` (`move_to` in `MCP`) and `--summary` (`summary` in `MCP`) so users can transfer conversation memory, handoff summaries, and artifacts directly from a source conversation into a target project in one command. Automatically reads `ANTIGRAVITY_CONVERSATION_ID` when `--move-to` is used without `--cid`, and persists a `Snapshot` handoff capsule even when no prior chat database exists yet.

### Fixed
- **Zero Trust hardening and clean path reporting for `libredb migrate`**: Refused migrations targeting forbidden OS/control-plane roots, symlinked target paths, untrusted existing workspace databases, or explicitly revoked workspaces, while preserving strict server-side workspace authorization for `MCP` `move_to` calls and stripping raw Windows verbatim prefixes from migration output.

## [2.4.7] - 2026-12-01

### Added
- **Host-verified session workspace authorization and clean scratch project support (`PreInvocation`, `MCP` server)**: Active `Antigravity` workspace roots and new scratch project folders are now recognized automatically when starting fresh projects, enabling immediate memory persistence and `HMAC-SHA256` sealing without manual `libredb trust` prompts while keeping any existing unsealed, foreign, tampered, or Git-tracked `.agents/memory.ldb` strictly quarantined.
- **One-time workspace quarantine prompt (`PreInvocation`)**: When opening a workspace that already contains an untrusted `.agents/memory.ldb`, `LibreDB` now surfaces a single fixed prompt instructing the assistant to ask whether to inspect read-only (`libredb read`), seal locally (`libredb trust`), or permanently ignore (`libredb trust --revoke`) without ever loading untrusted bytes or notifying again after revocation.
- **Explicit database path reporting in `libredb status` / `stats`**: Displays the resolved database file path and explicitly notes when falling back to global `customizations.ldb` or an ephemeral cache because no local `.agents/memory.ldb` exists yet.
- **`WinUI 3` startup and unpackaged publishing guidance (`skills/windows-app-design/SKILL.md`)**: Documented constructor event guards against premature `SelectionChanged`/`TextChanged` exceptions (`0xC000027B`) and `.xbf`/`.pri` XAML asset copying for unpackaged (`WindowsPackageType=None`) self-contained builds.

### Fixed
- **Full guardrails and edit tracking for standalone `scratch/<project>` workspaces (`PreToolUse`)**: Narrowed scratch path exemptions strictly to per-conversation artifact folders so real projects created under `~/.gemini/antigravity/scratch/<project>` receive complete code guardrails and edit tracking.
- **Zero Trust shell enforcement and clean Windows UNC paths (`PreToolUse`, `MCP` hints)**: Blocked agents from executing mutating `libredb trust` commands or tampering with host session state files via shell commands while preserving read-only `libredb trust --list`, and stripped raw Windows `\\?\UNC\` verbatim prefixes from user-facing CLI hints.

## [2.4.6] - 2026-11-18

### Fixed
- **CLI `pulse` flag ergonomics and read-only database existence guards (`libredb pulse`, `locate`, `impact`, `fim`, `skeleton`, `grep`, `status`)**: Added `--query` (`-q`) and `--db` flag support to `libredb pulse` while rejecting unknown `-`-prefixed flags in two-argument invocations so passing CLI flags like `--query` or an unrecognized option no longer opens a file named after the flag in the working directory. Stopped all read-only CLI commands from creating empty `.ldb` files when given a nonexistent explicit `<db.ldb>` path, and rejected `-`-prefixed database filenames across database commands.

## [2.4.5] - 2026-11-18

### Changed
- **Windows and Linux native runtime, updater, and CI focus (`.github/workflows/ci.yml`, `libredb update`, `Makefile`, `deploy_plugin.sh`)**: Narrowed first-class binary builds, self-update platform validation, atomic keyfile locks, and GitHub Actions verification strictly to Windows and Linux hosts so CI no longer blocks on untested macOS runners. Cross-platform UI reference documentation (`apple-hig-design` and Rule 8 guidelines) remains intact, and community contributors can still port or compile from source on other Unix targets.

### Fixed
- **Prevented unrequested indexing of non-project and user-home directories (`locate`, `impact`, `fim`, workspace indexer)**: Stopped CLI code-graph commands from automatically crawling arbitrary directories that lack `.agents/memory.ldb` or a project root marker (eliminating multi-gigabyte ephemeral cache creation on user home folders), and added OS user-profile and package-manager cache folders (`AppData`, `.gemini`, `.cargo`, `.rustup`, `.local`, `.cache`, `.npm`, `.gradle`, `.m2`, `.nuget`) to default workspace indexer exclusions.

## [2.4.4] - 2026-11-18

### Added
- **Extension-agnostic release outbox (`releases/`, `release/`, `libredb git-sync --releases`, `libredb git-release`)**: Release automation now treats the local `.gitignore`-protected `releases/` (and `release/`) directory as an explicit upload outbox, accepting extensionless Linux and macOS binaries, `.pyd` Python bindings, checksum manifests, and packages while automatically blocking secret files, temporary artifacts, and stale version tags. When the outbox contains files, local `dist/` staging binaries are skipped so only finalized release artifacts are published.

### Changed
- **Prose-only German style guardrails and expanded command diagnostics (`libredb guardrail check`, `PreToolUse` hook)**: Restricted German prose and compound-hyphenation checks strictly to prose and documentation files (`.md`, `.txt`, `.rst`, `.adoc`) while validating compound words morphologically so English technical compounds and PowerShell cmdlets are not misflagged. Read-only diagnostics (`schtasks /query`, `git -c core.fsmonitor=false`, and codebase searches mentioning key filenames) are now permitted while mutating or key-exfiltration commands stay blocked.
- **Raised initial `skeleton` body cap and expanded multi-language error learning**: Increased the initial symbol body token cap on newly inspected source files from `128` to `1024` tokens so real function implementations remain readable on first load, and added `.dart`, `.vue`, `.svelte`, `.astro`, `.tf`, `.hcl`, `.proto`, `.gradle`, `.smali`, `.groovy`, `.clj`, `.erl`/`.hrl`, `.hs`, `.ml`/`.mli`, `.r`, `.jl`, and matching build manifests to automatic error-pitfall indexing.

### Fixed
- **Pure-semantic `Skill` and `Rule` recall and exact reflex token boundaries (`libredb_pulse`, `libredb pulse`)**: Stopped character-trigram indexing and scoring on `Skill`, `SkillSection`, and `Rule` records while bumping the index schema version cleanly so unrelated server or infrastructure queries never match technical guides on accidental 3-letter fragments. Situational reflexes now require token boundaries (preventing substrings like `"rust"` inside `"trust"`) and match negative exclusion filters only against the prompt and error context rather than ambient workspace folder names.
- **Strict layer isolation across CLI code commands, `modernize-global`, and quarantined overlays**: Uninitialized CLI code-graph commands (`locate`, `impact`, `fim`, and `pulse` outside initialized repos) now use per-workspace ephemeral caches instead of creating unsealed `.agents/memory.ldb` files or writing workspace symbols into global `customizations.ldb`, quarantined workspace overlays run strictly read-only, and global database compaction preserves existing rule importance and pinned metadata.
- **Fail-closed subagent trust verification and `Style Invariant` budget reservation (`PreInvocation` hook)**: Denied subagent hook injection cleanly whenever global database trust checks fail instead of falling back unverified, and reserved budget for the `Style Invariant` trailer before packing project decisions so critical style directives cannot be truncated off the prompt.
- **Updater asset filtering for shared libraries and Python bindings (`libredb update`)**: Excluded `.pyd`, `.dll`, `.so`, `.dylib`, `.whl`, and `.pdb` release attachments during CLI updater asset selection so publishing Python bindings alongside platform binaries never breaks self-updates.

## [2.4.3] - 2026-11-18

### Fixed
- **Strict domain specificity and graph-hop isolation for global skill recall (`libredb_pulse`, `libredb pulse`)**: Prevents unrelated global skill guides (such as Antigravity SDK, MCP, or mobile UI documentation) from matching everyday IT, server, certificate, or network questions solely via ubiquitous technical words (`https`, `server`, `config`, `json`) or parent-to-section graph activation. Global skills now require genuine non-generic domain-term overlap and matching intent for UI design or framework guides, non-workspace CLI `pulse` calls isolate the global store instead of duplicating it as project-local memory, and explicit skill or UI design queries still retrieve the right documentation on demand.

### Changed
- **Automatic cleanup of legacy external skill catalogs during global upgrades (`libredb modernize-global`, `libredb install`, `libredb update`, `deploy_plugin`)**: Deprecates legacy `SkillsDB v1` bulk-imported third-party catalog and built-in Antigravity guides in a single atomic batch and compacts `customizations.ldb`, eliminating ~2,900 redundant skill sections from the index while strictly preserving `libredb`, core administrative and credential safety skills, custom user or organization skills synced via `libredb sync-skill`, and the four platform UI design skills in `Personal` profiles.

## [2.4.2] - 2026-11-18

### Changed
- **Single canonical binary installation and automatic user `PATH` registration (`libredb install`, `libredb update`, `deploy_plugin.ps1`, `deploy_plugin.sh`)**: Consolidated local installations to a single canonical binary under `~/.gemini/libredb/bin`, automatically appending `~/.gemini/libredb/bin` to the Windows user `PATH` registry entry (`HKCU\Environment\Path`), exposing `~/.local/bin/libredb` as a symbolic link on Linux and macOS, and removing legacy duplicate binaries or batch wrappers from `~/.gemini/antigravity/bin`. This keeps only one binary hash on disk so endpoint security tools trust updates cleanly across versions.

### Fixed
- **Eliminated unintended network-drive failovers and updated `PreInvocation` prompt parsing**: Always probes the canonical local `~/.gemini/libredb/bin` executable first (with a short three-attempt tolerance for initial AV/EDR hash scans), resets previously stranded external paths back to the local binary once it passes, and restricts external staging strictly to explicit `--fallback-drive` / `-FallbackDrive` requests instead of inferring working-directory drives. Also prioritizes `"lastUserInput"` / `"last_user_input"` on `PreInvocation` `stdin` payloads so Antigravity `v2.28+` prompts resolve directly in memory without reading `transcript.jsonl` from disk.

## [2.4.1] - 2026-11-18

### Fixed
- **Linux and macOS build, POSIX installer parity, JSON output purity, and CI verification (`libredb install`, `libredb update`, `.github/workflows/ci.yml`)**: Enabled cross-platform fallback execution directory support (`--fallback-drive`) in the standalone installer so Linux and macOS builds compile cleanly under strict `-D warnings` checks, removed an unused `serde_json` dependency warning from `libredb-core`, and kept standard output in `libredb install --json` and `libredb update` strictly valid JSON by routing any workspace quarantine warnings to standard error. Aligned POSIX folder and executable permission handling (`0700` data store, `0755` bin directories, `umask 0002` compatibility), `~/.local/bin` synchronization, Homebrew `ripgrep` discovery, and GitHub Actions reflex-count checks (`4` technical reflexes) across Windows, Linux, and macOS.

## [2.4.0] - 2026-11-18

### Added
- **Standalone plugin installer and GitHub Release updater (`libredb install`, `libredb update`)**: Embedded a zero-dependency pure-Rust installer and updater directly inside `libredb` so any workstation or secondary office instance can deploy or upgrade from a single release binary without a local repository checkout, `cargo`, or forbidden JSON file edits. `libredb update` queries GitHub Releases, downloads and verifies the matching platform executable, and delegates installation to the new binary while preserving the active profile and any existing AppLocker-permitted installation path.
- **Embedded UI design skill hydration and flexible deployment script binary lookup (`deploy_plugin.ps1`, `deploy_plugin.sh`)**: Bundled the four platform design `SKILL.md` guides inside `libredb` so standalone binaries outside a repo checkout still hydrate complete `Personal` profiles, added `-BinaryPath` / `--binary` overrides plus `dist/` fallback lookup to the deployment scripts, and added a technical reflex reinforcing `libredb update` over direct edits to `mcp_config.json` or `hooks.json`.

## [2.3.1] - 2026-11-18

### Security
- **MCP portability containment and secret-exfiltration boundaries**: Disabled `--instance`, `--all`, and `--show-secrets` over `MCP` (`libredb_code`) even when running unpinned in standard plugin mode so credentials remain out of model context and global configuration requires explicit terminal invocation. Enforced server-side workspace authorization on `MCP` `backup`, `restore`, and `migrate`, and required cached project database handles to re-verify their `hmac-sha256:v4` seal whenever a disk change is reloaded.
- **Strict trust-anchor, Mark-of-the-Web, control-plane, and restore path hardening**: Project and chat fallbacks during `libredb backup` now fail closed if the global `customizations.ldb` trust anchor is absent or untrusted. Portable project exports and silent new-project auto-adoption strip global control-plane settings (`mcp:*`, `hook:*`, `guardrail:style_rules`), block Windows Internet Mark-of-the-Web (`Zone.Identifier` ZoneId `3`/`4`) downloads from silent auto-adoption, enforce `0700`/`0600` permissions on POSIX exports and rollback snapshots, and validate `restore --all` index entries against path traversal, symlinks, and forbidden OS/home directories.

### Fixed
- **Cognitive book merging, idempotent `migrate`, and atomic multi-DB chat export**: `libredb migrate` now merges symbol cue bridge and reflex utility books alongside error pitfall books without overwriting target knowledge, omits transient pending queues from backup digests, avoids duplicate writes and duplicate synapses on repeated migrations of identical capsules, and stages multi-database chat backups atomically with automatic cleanup on failure.

## [2.3.0] - 2026-11-18

### Added
- **Portable unencrypted database backups (`libredb backup`, MCP `backup`, `/libredb`)**: Exports project, global instance (`--instance`), complete multi-project (`--all`), or standalone chat (`--cid`) databases outside workspace working trees after printing a clear unencrypted storage warning and asking interactively for a destination when omitted. Stored configuration credentials are unwrapped from OS-bound keystores into portable envelopes, host-specific trust anchors and rollback ratchets are stripped, a `.gitignore` is placed in the export folder, and a tamper-evident content manifest certifies every exported database.
- **Integrity-verified restore and automatic new-project adoption (`libredb restore`, MCP `restore`)**: Restores individual projects, the global instance (`--instance`), or full multi-project archives (`--all`) in place so running MCP servers pick up changes cleanly without Windows file-lock errors, while creating `.pre_restore.bak` rollback snapshots and re-encrypting portable secrets under the local OS keystore. Dropping an exported project `memory.ldb` into a brand-new project's `.agents/memory.ldb` automatically verifies its backup manifest, re-encrypts any secrets, removes the portable manifest, and applies a fresh `hmac-sha256:v4` workspace trust seal on first project open.
- **Single-chat and moved-folder migration (`libredb migrate`, MCP `migrate`)**: Merges standalone chat memory (ephemeral sessions or legacy chat databases via `--cid`, plus optional artifact copying via `--include-artifacts`) or another trusted backup into an existing workspace while preserving causal timestamps and remapping cross-node synapses. Also re-seals locally moved or renamed workspace folders (`--from-path`) on the same host without losing local trust continuity.
- **Own-risk read-only database inspection (`libredb read`, MCP `read`)**: Opens any local backup directory or foreign `.ldb` file strictly read-only without sealing it or trusting its workspace, reports CRC32 integrity and provenance classification, and redacts sensitive credential values by default unless `--show-secrets` is requested explicitly.

### Security
- **Explicit fail-closed rejection and diagnosis for raw unbacked-up `.ldb` copies**: Workspaces populated by copying raw `.ldb` files without `libredb backup` continue to fail closed across hooks, CLI queries, MCP authorization, and `restore`/`migrate`, now surfacing actionable diagnostics pointing to `libredb backup`, `libredb migrate`, `libredb trust`, or own-risk inspection with `libredb read`.
- **Backup file and manifest leak prevention in commit guardrails**: Added `.ldb`, `.ldbbak`, `.pre_restore.bak`, `backup_index.json`, and `backup_project_info.json` patterns to staged commit guardrails and rejected destinations located inside Git working trees or `.agents` folders.

## [2.2.1] - 2026-11-17

### Fixed
- **HTML code blocks and technical token false positives in `german-deppenbindestrich` guardrails**: Stateful prose sanitization now masks multi-line HTML elements (`<code>`, `<pre>`, `<style>`, `<script>`, `<svg>`), HTML comments, and tag attributes alongside Markdown code fences and backticks before style checking. CLI switches (`/Cleanup-Image`, `--Dry-Run`), established IT terms (`Wi-Fi`, `Add-In`, `Opt-In`, `Opt-Out`, `Plug-In`, `Stand-By`), and PowerShell `Verb-Noun` cmdlets (`Stop-Service`, `Set-Service`, `Get-*`) are exempted unless paired with German compound noun roots, while real hyphenated German nouns continue to fail closed.
- **Single-word global skill filler noise and over-broad UI reflex triggers in `libredb_pulse`**: Global `Skill` and `SkillSection` results without an active workspace stack now require multi-term query overlap and a higher score threshold (or an explicit query naming the skill) while attenuating unrelated platform, cloud, and data stacks even in workspace-less sessions. Short and ambiguous reflex keywords (`window`, `<= 3`-char ASCII tokens like `ui`) now match on word boundaries and honor negative diagnostic exclusions (`exclude_any`), preventing OS and driver diagnostics (`Winlogon`, `LogonUI`, `Credential Provider`) from triggering `windows-fluent-app-design`.
- **Private conversation directory `.agents/memory.ldb` isolation**: Enforced `is_private_brain_workspace` consistently across MCP routing, lifecycle hooks (`PreInvocation`, `PreToolUse`), seal guards, and CLI workspace lookup so chats inside `.gemini/antigravity*/brain/<cid>` never create `.agents/memory.ldb` artifacts on disk and route strictly through global `customizations.ldb` and ephemeral session storage.

## [2.2.0] - 2026-11-16

### Added
- **Separated `related_tests` reporting in `impact` and `fim`**: Blast-radius lookups now split test callers and co-changed test files out from production callers before applying output caps, keeping affected integration and unit tests visible even for heavily called core functions.
- **`PreToolUse` ambiguous multi-edit duplication guard**: File edits that would expand new function or test declarations (or large brace-closing blocks) across multiple matching anchors in one file are now blocked before writing, reporting the exact colliding line numbers while still allowing benign multi-site renames.
- **Version-pinned `IPC` hook endpoints and handshake (`libredb mcp-serve`)**: Lifecycle hook `IPC` endpoints and wire messages are now bound to the exact binary version, isolating newly deployed hooks from older `mcp-serve` processes still running in memory so upgrades fall back cleanly to disk without cross-version side effects.

## [2.1.1] - 2026-11-16

### Added
- **Start and end line anchors in `libredb grep`**: The pure-Rust pattern search now supports unescaped leading `^` and trailing `$` line anchors (plus `\^` and `\$` literals) in linear time across both CLI and MCP searches.
- **Unified CLI and MCP token-savings accounting**: CLI invocations of `pulse`, `locate`, `impact`, and `grep` (as well as MCP `action="grep"` and transcript-fallback `=== GREP:` scanning) now record workspace savings metrics alongside `skeleton` and `fim`, and `libredb impact` uses the same token-minimal format across CLI and MCP.

### Fixed
- **Unified workspace-relative `skeleton` and `fim` cache labels**: Normalized Windows verbatim prefixes (`\\?\`) and aligned `fim`, CLI `skeleton`, and MCP `skeleton` cache keys with `index_workspace` so indexed workspaces always get direct cache hits without duplicate cache entries or path prefixes.
- **`ripgrep` version check broken-pipe bug and Python deliverable binary (`deploy_plugin.ps1`, `deploy_plugin.sh`, `dist/libredb.pyd`)**: Replaced `Select-Object -First 1` on `rg --version` with buffered array capture so already-installed `rg.exe` binaries verify cleanly without triggering `winget`, expanded WinGet package discovery, removed stale `libredb.dll` output in favor of `libredb_py.dll`, and updated the packaged `v2.1.1` `libredb.pyd` module.

## [2.1.0] - 2026-11-16

### Added
- **Zero-boilerplate `skeleton` and file-less `fim` code-graph ergonomics (`CLI` and `MCP`)**: `libredb skeleton` now infers the active workspace database automatically (falling back to in-memory extraction when no database exists) and accepts multiple files, `--cid` Zero-Repeat deduplication, `--cwd`, and `--json`. Both `libredb fim` and `libredb_code` (`action="fim"`) also support file-less `--symbol` / `symbols` workspace resolution as well as compact `<file>:<line>` target paths.
- **Symbol-annotated pure-Rust workspace search (`libredb grep` / `search`, `libredb_code` `action="grep"`)**: Added a `.gitignore`-aware, binary- and credential-safe pure-Rust pattern search across workspaces and subpaths without external regex crates. Matching lines in source files are automatically annotated with their enclosing structural contract (`[kind name Lstart-Lend]`).
- **`PreInvocation` code-graph readiness summary**: Hydrated project prompts now surface a single compact line showing the active indexed symbol count and quick commands when the workspace code graph is populated, without loading raw symbol payloads.
- **Atomic multi-remote sync preflight (`libredb git-sync`)**: Multi-remote synchronization now fetches and verifies fast-forward compatibility across every configured target remote (including Gitea and GitHub mirrors) before creating a local commit or pushing to any remote.
- **Automatic `ripgrep` (`rg`) `PATH` provisioning (`deploy_plugin.ps1`, `deploy_plugin.sh`)**: Both installers automatically discover or link native `rg` binaries (including AppLocker/SRP-safe staging on Windows and Homebrew bridging on macOS) and skip redundant `config.json` rewrites when the plugin is already active.

## [2.0.1] - 2026-11-16

### Security
- **Hardened local IPC coordinator (`libredb mcp-serve`)**: Restricted Windows Named Pipe creation with an owner-only protected security descriptor (`SYSTEM`, `Administrators`, and the active user) plus client-side pipe-owner verification, isolated Unix domain sockets inside verified `0700` directories with bounded worker concurrency (`<= 16`), and pinned incoming IPC hook requests to the server's configured `customizations.ldb` path.
- **POSIX installer ownership validation (`deploy_plugin.sh`)**: Added explicit directory ownership checks (`uid` matching the active user or `root`) alongside permission-bit verification before registering hook executables, and aligned rule wording with the Windows installer.
- **Vault plaintext scrubbing**: Cleared decoded UTF-8 intermediate buffers cleanly during legacy trust-anchor secret upgrades.

### Fixed
- **Multibyte UTF-8 UNC path handling and Windows lock error propagation**: Prevented byte-boundary panics when inspecting non-ASCII workspace paths on storage open, propagated non-contention `LockFileEx` OS errors immediately instead of masking them as timeouts, and guarded against stale snapshot regression during concurrent recovery or compaction.
- **Concurrent federated hydration and suppression accounting**: Matched coalesced node reads by `NodeID` rather than positional slice indexing to prevent out-of-bounds panics during concurrent compaction, counted small suppressed duplicates accurately, and removed remaining reachable `.unwrap()` calls across MCP server and benchmark verification paths.
- **`LIBREDB_GITEA_*` environment variables and installer version sync**: Added primary `LIBREDB_GITEA_*` environment variable support (with `SKILLSDB_GITEA_*` fallback), UTF-8-safe API token masking in `gitea-config`, and dynamic `VERSION` resolution inside both deployment scripts.
- **Enterprise AppLocker/SRP executable path in `mcp_config.json` (`deploy_plugin.ps1`)**: Pointed `mcp_config.json` as well as `hooks.json` to the SRP-verified executable path (including fallback workspace-drive staging when `%USERPROFILE%` execution is blocked by policy, even in `-NoHooks` mode).

## [2.0.0] - 2026-11-16

### Added
- **External data-driven design skills (`skills/`, `--skills-dir`)**: Moved the native platform UI guidelines (`windows-app-design`, `android-app-design`, `apple-hig-design`, `linux-desktop-hig-design`) out of compiled Rust source into editable `SKILL.md` files under `skills/` and added `--skills-dir` to `libredb modernize-global` so style updates apply without recompiling the binary.
- **Optional `git-automation` Cargo feature (`crates/libredb-cli/Cargo.toml`)**: Placed the Git/Gitea release automation module behind a default `git-automation` feature flag (`--no-default-features` builds a lean pure-memory and guardrail binary without HTTP/credential tooling) and moved Windows path prefix normalization into the core path-policy module.

### Changed
- **100% pure-Rust build with zero C dependencies (`Cargo.toml`, `Makefile`)**: Removed `libredb-bridge` and bundled `SQLite` (`rusqlite` / `sqlite3.c`) across the workspace and Python bindings, eliminating roughly 250,000 lines of C compilation and allowing clean builds with just `cargo` and `rustc`. Note: legacy `.db` SQLite migration remains supported on `<= v1.7.0` releases before upgrading to `v2.0.0`.
- **Contradiction-free `Apache-2.0` + `Commons Clause` license (`LICENSE`, `README.md`)**: Replaced the `AGPL-3.0` base text under the `Commons Clause v1.0` with `Apache License, Version 2.0`, removing the `AGPL-3.0` Section 7 "further restriction" clause that conflicted with the `Commons Clause`.

### Removed
- **Legacy SQLite bridge and pre-1.0 trust-seal migrations (`crates/libredb-bridge`, `libredb trust`)**: Removed `import-sqlite`, `export-sqlite`, `verify-roundtrip`, `--migrate-legacy`, `sync_central_sqlite`, legacy `tempfile` linkage in `libredb-py`, and pre-1.0 `--migrate-v2` / `--migrate-v3` workspace seal handlers so workspace verification enforces modern revision-bound `v4` seals cleanly.

### Fixed
- **Language-independent Windows ACL safety check (`deploy_plugin.ps1`)**: Translated ACL identity references to canonical Windows security identifiers (`S-1-1-0`, `S-1-2-0`, `S-1-5-11`, `S-1-5-32-545`, `S-1-5-32-546`, `-513`, `-515`) so world-writable folder checks work reliably on non-English Windows installations.
- **Repeated live-upgrade hot-swap (`deploy_plugin.ps1`)**: Replaced the static `.old` backup filename with a unique per-upgrade suffix (`<pid>.<ticks>.old`) while sweeping unlocked `.old` leftovers first, preventing failures when upgrading twice while an older `mcp-serve` process is still running.
- **Installer build guidance and `SKILL.md` command parity (`deploy_plugin.ps1`, `deploy_plugin.sh`)**: Updated the missing-binary error hint from `cargo build --release --workspace` to `cargo build --release` (respecting `default-members`) and added missing `--project`, `--verify`, `status`, `--skills-dir`, and `--suite learning` options to the installed `SKILL.md`.

## [1.7.0] - 2026-11-16

### Added
- **In-memory MCP-to-hook coordinator (`libredb mcp-serve`)**: Added a local Windows Named Pipe and `0600` Unix Domain Socket bridge backed by the live MCP server state so concurrent `PreToolUse` and `PreInvocation` hooks execute directly in RAM without reopening database files across slow network shares, falling back transparently to disk when no server is running.
- **Incremental `O(1)` database tail synchronization**: Upgraded the storage engine to read both ping-pong superblock slots in a single `8 KB` read, replay newly appended transaction frames sequentially (`<= 256 KiB` batches), and coalesce rapid hook writes during a single turn into one durable flush.
- **Task-switch shielding and served-bridge self-correction (`L14`, `L15`)**: Prevents unrelated exact symbol lookups from absorbing earlier unresolved search misses when switching tasks mid-session, automatically decays bridge links when a developer skips a suggested target to edit another file, and extends `libredb learning --verify` from 13 to 15 verification stages.

### Changed
- **Hook execution headroom (`deploy_plugin.ps1`, `deploy_plugin.sh`)**: Raised default `PreInvocation` and `PreToolUse` command hook timeouts from `5` to `15` seconds to accommodate endpoint security scanners and mapped corporate SMB shares.

### Fixed
- **Parallel hook timeouts on SMB and network drives**: Reused already-open verified workspace database handles inside fallback hooks, bounded non-blocking SMB lock waits (`250 ms`), and deferred cross-file reconciliation on network shares so concurrent file edits never stall past Antigravity's hook timeout.

## [1.6.5] - 2026-11-16

### Added
- **Cross-platform native app design standards (`windows-app-design`, `android-app-design`, `apple-hig-design`, `linux-desktop-hig-design`)**: Embedded official UI guidelines for Android (`Material 3`, edge-to-edge mobile and tablet layouts), Apple (`iOS`/`iPadOS` and `macOS` Human Interface Guidelines), and Linux desktops (`GNOME Libadwaita` and `KDE Kirigami`/`Breeze` HIG) alongside Windows `Fluent 2` in Personal setups so UI generation consistently adheres to each target system's native look, typography, and accessibility conventions (`libredb get-skill <name>`).
- **Platform-aware UI triggers and Neutral separation (`AGENTS.md`, `pulse`)**: Updated the global UI design rule, proactive trigger keywords, and workspace stack filtering so each platform's design skill surfaces when building for or asking about that platform without crowding unrelated workspaces, while remaining completely absent in Neutral corporate installations.

## [1.6.4] - 2026-11-15

### Added
- **Consistent project flags across CLI commands (`--project`, `--cwd`, `status`)**: Added `--project` and `--cwd` as interchangeable aliases across workspace, analytics, benchmark, and Git commands (`pulse`, `locate`, `impact`, `learning`, `savings`, `config`, `bench`, `git-init`, `git-sync`, `git-release`, `gitea-status`), plus a unified `libredb status` alias for `libredb stats` so workspace inspection works with predictable flags everywhere.

### Fixed
- **Balanced project vs. global context ranking and framework filtering (`pulse`)**: Normalized project search scores against global store document frequency so large global rule collections no longer push workspace decisions out of recalled context, and lowered the priority of unrelated framework skills (such as `Flutter`, `Chrome` extensions, or `Android`) when project markers identify another tech stack unless explicitly queried.
- **Stricter causal error learning and automatic cleanup (`learning`)**: Blocked CLI help/flag noise, OS file lock/access errors, and unused/dead-code compiler warnings from being recorded as learned pitfalls, prevented errors mentioning a specific identifier from binding to unrelated neighboring functions in the same file, coalesced duplicate error cues per edit onto the most specific compiler diagnostic, and automatically pruned legacy bogus or duplicate pitfalls when inspecting `libredb learning`.
- **Version-safe Git/Gitea release asset uploads (`git-release`, `git-sync`)**: Filtered build deliverables strictly by matching SemVer version so older or newer binaries in `dist/` or `releases/` are never attached to another release tag, restricted unversioned fallback binaries to the newest changelog release, and pruned stale mismatched release assets on Gitea during sync.

## [1.6.3] - 2026-11-15

### Added
- **Human-readable documentation standard (`Rule`, `Reflex`, `AGENTS.md`)**: Anchored a global rule (`human-readable-technical-writing`) and updated the release reflex so changelogs, README summaries, plugin descriptions, and Gitea release notes across all projects are written in clear IT prose for engineers rather than internal symbol lists.

### Changed
- **Plugin overview, commands, and repository documentation**: Rewrote the Antigravity plugin overview (`README.md`), manifest description, starter prompts, `/libredb` command description, repository [README.md](README.md), and `1.5.0` through `1.6.2` release notes into concise, understandable descriptions of features and user benefits.

## [1.6.2] - 2026-11-15

### Added
- **Windows Fluent 2 app design standard (`AGENTS.md`, `windows-app-design` skill)**: Anchored official Microsoft Learn UI guidelines and best practices globally, including `Segoe UI Variable` typography (`400`/`600` weights), crisp `8px`/`4px` corner radii, neutral layered colors with `1px` borders, `Mica`/`Acrylic` surfaces, contrast compliance (`>= 4.5:1`), DPI scaling, keyboard navigation, and a ban on generic neon gradients.

### Fixed
- **Accurate error-fix learning in long functions**: Switched symbol change comparison to line-based diffs over full function bodies, preventing trailing unchanged code from polluting learned fix hints when lines earlier in a function are deleted or reused.
- **Gitea release owner resolution and status output (`git-release`, `git-sync`)**: Derived the target `<owner>/<repo>` directly from the project's Git remote URL instead of assuming the logged-in username matches the repository owner, added recovery when updating existing tags (`HTTP 409`/`422`), and ensured clear release confirmation links are printed.

## [1.6.1] - 2026-11-15

### Fixed
- **Workspace root detection in Cargo multi-crate repositories**: Resolved memory paths from sub-crates back to the workspace root `.agents/memory.ldb` instead of stopping inside sub-crate `Cargo.toml` folders.
- **Cleaner compiler error harvesting**: Extracted file hints from Cargo short-format diagnostics so unrelated edits to `.md` or `.gitignore` files do not consume pending compiler errors, and filtered noisy summary lines.
- **Balanced project vs. global context budget**: Reserved at least 50% of recalled session context tokens for project-local facts and decisions so global skills never crowd out workspace context.
- **Conversational German style checks**: Added configurable style guardrails and a short style reminder at invocation start to catch ASCII-umlaut substitutes (`ae`/`oe`/`ue`) and hyphen-split German compound nouns.

## [1.6.0] - 2026-11-14

### Added
- **Richer AST fix detection (additions, deletions, and reordering)**: Upgraded code diff analysis so bug fixes that delete unsafe calls, reorder statements, or strip comments are learned accurately without false hits.
- **Refutation of failed fix attempts**: Automatically lowers confidence on fix hints that trigger the same error again and boosts verified fixes once the build succeeds.
- **Proactive pitfall warnings in `fim` and `impact`**: Attached previously learned error warnings directly when inspecting symbols or reading code slices so known mistakes are surfaced before editing.
- **Automated learning verification (`L13`)**: Extended `libredb learning --verify` with a 13th verification stage covering deletion/reordering fixes, failed-fix refutation, and inline symbol warnings.

## [1.5.1] - 2026-11-14

### Fixed
- **Automatic error capture from command transcripts**: Wired incremental log scanning into hooks so compiler and CLI failures are picked up automatically when the next verified code edit fixes them.
- **Long CLI fix directives (`learn-error`)**: Prevented prose bug-fix descriptions longer than 160 bytes or containing file paths from being mistakenly filtered out as trivial slips.
- **Linux multi-core MCP process termination**: Fixed a shutdown race in security integration tests when hard-killing background MCP child processes on Linux.

## [1.5.0] - 2026-11-13

### Added
- **Automatic error-recovery learning (`libredb learn-error`, `libredb_memorize`)**: Records recurring compiler or test errors together with the verified edit that resolved them while filtering out trivial syntax typos and keeping workspace trust seals intact.
- **Context-aware rule superseding with feedback decay**: Specialized project rules override generic ones only in matching contexts and fall back automatically when negative feedback drops their reliability score.
- **Learning verification stages (`L11`, `L12`)**: Added verification checks proving error-fix learning, syntax-noise filtering, and situational rule fallback under realistic test scenarios.

## [1.4.1] - 2026-11-13

### Added

- Added the 10-stage adversarial counterfactual learning verification suite (`L1..L10`, `LearningStageRow`, `LearningVerificationReport`, `run_learning_verification_suite`, and `LearningFixture` in `crates/libredb-cli/src/bench.rs`), runnable read-only against isolated sham/control fixtures plus live workspace snapshots via `libredb learning --verify [--cwd <dir>] [--json]` and `libredb bench --suite learning [--workspace <dir>] [--json]` (`crates/libredb-cli/src/main.rs`): verifies counterfactual A/B superiority (`L1`), 5 isolated sham interventions with zero placebo false bindings plus `specificity >= 0.20` noise gating (`L2`), holdout phrase generalization and unrelated distractor rejection (`L3`), Noisy-OR multi-observation reinforcement and rival cue revision (`L4`), 15-symbol baseline `MRR` preservation across 8 learning episodes (`L5`), multi-file `120 s` episode linking while keeping Tier-1 exact matches at `#1` (`L6`), grounded reflex `active -> drift -> falsified` lifecycle and dead bridge pruning (`L7`), `Hook` / `DiskSync` / `IndexScan` origin parity and `BridgeScorer` retrieval under 80 trigram noise distractors (`L8`), 8-thread concurrent stress integrity with `hmac-sha256:v4` workspace seal invariance (`L9`), and live workspace counterfactual A/B token savings deltas (`L10`).
- Added end-to-end subprocess CLI verification `learning_verify_and_bench_suite_prove_causal_learning_without_placebo_leaks` in `crates/libredb-cli/tests/v140_learning_e2e.rs` (bringing the automated workspace test suite to 133 tests + 12 `A1..A12` audit checks + 10 `L1..L10` causal learning checks + 10k crash simulations across Linux, macOS, and Windows).

### Fixed

- Fixed cross-episode stale miss-cue contamination in `record_search_miss_cue_with_source` (`crates/libredb-cognitive/src/learning.rs`) by retiring previously bound cues (`first_bound_edit_ns.is_some()`) as soon as a new distinct search miss opens a new episode, eliminating silent cross-episode false bindings.
- Fixed specificity attenuation on 1-to-1 learned bridges in `SymbolVocabulary::specificity` (`crates/libredb-cognitive/src/learning.rs`) by counting only excess cross-symbol bridge fanout (`bridge_fanout.saturating_sub(1)`) instead of treating a symbol's first learned bridge as extra document frequency, ensuring exact rare cue tokens retain `df = 0` (`specificity = 1.0`) while multi-target bridge hubs (`fanout >= 2`) and high-DF symbol tokens stay attenuated.

## [1.4.0] - 2026-11-13

### Added

- Added a dedicated causal learning engine module (`crates/libredb-cognitive/src/learning.rs`, re-exported from `crates/libredb-cognitive/src/lib.rs`) implementing `MissCueSource` (`locate`, `impact`, `pulse`), extended `PendingMissCue` (`source`, `first_bound_edit_ns`, `bound_files`, `bound_symbols`), `LearningCounters` (`sys::learning_counters`), `EditOrigin` (`Hook`, `DiskSync`, `IndexScan`), `EditEvidence`, `record_search_miss_cue_with_source`, `diff_symbol_bodies`, `SymbolVocabulary`, `BridgeScorer`, `compose_tiers_with_bridges`, `learn_from_verified_edit`, `learning_state_report`, and `format_learning_report`.
- Added whitespace-insensitive per-symbol body hashing (`SymbolContract::body_hash` with `SYMBOL_BODY_HASH_SEED = 0xB1` and `compute_symbol_body_hash` in `crates/libredb-cognitive/src/skeleton.rs`), replacing brittle byte-span/name diffing so in-place fixes bind accurately while untouched functions whose line numbers shifted downstream never false-bind.
- Added per-anchor signature tracking and drift detection (`ReflexRule::anchor_contracts`, `ReflexStatus`, `ReflexEngine::describe_all`, and `ReflexEngine::evaluate_with_anchor_context` in `crates/libredb-cognitive/src/reflex.rs`, surfaced in `OverlayBrain::pulse`) plus `Learned Reflexes:` hydration (up to 2 matching workspace reflexes) in `build_project_memory_hydration` (`crates/libredb-cli/src/hooks.rs`).
- Added the read-only `libredb learning [<db.ldb>] [--cwd <dir>] [--db <db.ldb>] [--top <n>] [--json]` CLI diagnostic command (`crates/libredb-cli/src/main.rs`) reporting pending cues, top cue bridges, reflex active/drift/falsified status, and cumulative learning counters.
- Added `/releases/` to `.gitignore` and automatic `RELEASE_DELIVERABLE_EXTS` binary unstaging under `dist/` and `releases/` in `git-sync` (`crates/libredb-cli/src/gitea.rs`) so release executables are attached to GitHub/Gitea releases without polluting the Git commit tree.
- Added Audit Check `A12` (`Overlay miss capture, causal binding & sealed bridge retrieval` in `crates/libredb-cli/src/bench.rs`), 15 realistic integration scenarios (`crates/libredb-cognitive/tests/v140_learning_real_world.rs`), 2 subprocess E2E scenarios (`crates/libredb-cli/tests/v140_learning_e2e.rs`), and 8 unit/regression tests across `learning.rs`, `hooks.rs`, `security/tests.rs`, and `gitea.rs` (bringing the automated suite to 132 tests + 12 `A1..A12` audit checks + 10k crash simulations across Linux, macOS, and Windows).

### Changed

- Replaced percentile/BM25 bridge scaling with an always-on calibrated `BridgeScorer` channel (`coverage * confidence * 2.0 >= 0.80`) inside `CognitiveEngine::score_candidates_in_ram` (`via_bridge: true` in `crates/libredb-cognitive/src/lib.rs`) and `compose_tiers_with_bridges` in `locate_symbols` and `query_symbol_impact` (`crates/libredb-cognitive/src/workspace.rs`), ensuring exact keyword/symbol matches never suppress high-confidence learned bridges in slots `2..K` while weak single-token hits on short identifiers are still captured as partial misses.
- Generalized `learn_from_verified_edit` across `reconcile_tentative_edits`, `sync_single_file_symbols`, and bounded `index_workspace_with_exclusions` scans (`<= 3` changed files; bumped `WORKSPACE_GRAPH_STATE_VERSION = 5` in `crates/libredb-cognitive/src/workspace.rs`) with causal time ordering (`edit_ns >= recorded_at_ns`), a `120 s` multi-file episode window (`<= 3` files, `<= 8` symbols), specificity gating, and explicit non-learning for bulk index scans and legacy skeleton hash upgrades.
- Updated `OverlayBrain::pulse` (`crates/libredb-cognitive/src/overlay.rs`) to record `MissCueSource::Pulse` cues whenever the workspace layer produces `0` symbol/capsule hits and forward live anchor signature context into global reflex evaluation.

### Fixed

- Fixed concurrent lost updates on `sys::pending_miss_cues`, `sys::symbol_cue_bridges`, and `sys::learning_counters` by executing all miss-cue and bridge updates atomically inside `LibreDb::transact_key`.
- Fixed premature `ReflexRule` invalidation on single-file signature drift by verifying anchor contract hashes against live workspace symbols instead of suppressing modified symbols outright, while keeping `hmac-sha256:v4` sealed workspace cognitive digests strictly invariant across read, index, and learning operations.

## [1.3.0] - 2026-11-12

### Added

- Added closed-loop `Search-Miss -> Verified-Edit` causal cue bridging (`PendingMissCue`, `SymbolCueBridgeEntry`, `SymbolCueBridgeBook`, `record_search_miss_cue`, `compute_modified_symbol_keys`, `bind_pending_miss_cues_to_symbols`, `match_symbol_cue_bridges`, and `prune_stale_symbol_cue_bridges` in `crates/libredb-cognitive/src/workspace.rs`, wired into `locate_symbols`, `query_symbol_impact`, `stage_tentative_file_edit`, `reconcile_tentative_edits`, `sync_single_file_symbols`, and `CognitiveEngine::pulse` in `crates/libredb-cognitive/src/lib.rs`): when `locate`, `impact`, or `pulse` returns `0` matches, a bounded `PendingMissCue` (`sys::pending_miss_cues`, max 8 cues, 30 min TTL) is staged; when a verified file edit touching `1..=6` modified symbol spans is promoted (or synchronized), pending miss cues are bound via Noisy-OR reinforcement ($\eta = 0.60$) to those exact symbol keys in `sys::symbol_cue_bridges` (`NodeKind::Generic`, preserving `hmac-sha256:v4` workspace trust seals) so future `locate`, `impact`, and `pulse` queries resolve the conceptual cue directly in `< 0.5 ms` without blind grep/read cascades, while stale symbol keys are automatically pruned when symbols are removed.
- Added information-theoretic Git co-change coupling analysis (`CoChangePartner`, `resolve_git_head_oid_fast`, and `compute_git_co_change_couplings` in `crates/libredb-cognitive/src/workspace.rs`): mines up to 128 recent commits cached by `git_head_oid` in `WorkspaceGraphState` (`0 ms` and `0` subprocess spawns on warm `index_workspace` runs), filters out mass formatting/rename commits ($> 12$ files or $< 2$ files) and documentation/meta files (`README.md`, `CHANGELOG.md`, `LICENSE`, `.gitignore`), applies Newman hyperbolic commit-size weighting $1 / (|C| - 1)$, requires directional confidence $\text{Conf}(A \to B) \ge 0.55$ and $(\text{Lift}(A, B) \ge 1.80 \lor (\text{Conf}_{AB} \ge 0.75 \land \text{Conf}_{BA} \ge 0.75 \land N_{AB} \ge 3))$, and surfaces the top 3 `co_changed_files` in `SymbolImpactReport` and `format_impact_compact` (`Co-changed files (git Lift): ...`).
- Added grounded, falsifiable code-anchored reflexes (`ReflexRule::code_anchors`, `ReflexRule::anchor_contract_hash`, and `ReflexEngine::reconcile_grounded_reflexes` in `crates/libredb-cognitive/src/reflex.rs`, exposed via `anchors` in `MCP` `libredb_memorize.learn_reflex` and `--anchor` in `CLI` `libredb learn-reflex`): reflexes anchored to workspace files (`src/foo.rs`) or symbols (`src/foo.rs::bar`) are verified against live `skeleton::*` and `NodeKind::Symbol` capsules on `ReflexEngine::load` and `index_workspace_with_exclusions`, automatically suppressing or deprecating stale reflexes when their anchored code is refactored away while leaving global unanchored reflexes (`code_anchors.is_empty()`) permanent.
- Added built-in audit check `A11` (`Closed-loop miss-bridge, git co-change, grounded reflex & fan damping` in `crates/libredb-cli/src/bench.rs`) and end-to-end integration test `v130_closed_loop_search_bridge_git_cochange_and_falsifiable_reflexes_work` (`crates/libredb-cli/tests/v111_feature_and_security_audit.rs`, bringing the automated suite to 107 tests + 11 `A1..A11` audit checks + 10k crash simulations across Linux, macOS, and Windows).

### Changed

- Upgraded spreading activation in `CognitiveEngine::score_candidates_in_ram` (`crates/libredb-cognitive/src/lib.rs`) with stateless ACT-R out-degree hub fan damping ($1.0 + 0.35 \ln(1 + d_{\text{out}}(u))$) and edge-kind specific propagation factors ($\alpha(\text{Constraint}) = 0.65$, $\alpha(\text{Causal} \mid \text{Dependency}) = 0.50$, $\alpha(\text{Semantic}) = 0.45$, $\alpha(\text{Calls} \mid \text{Temporal}) = 0.35$) plus stateless memory-kind priority multipliers ($\mu(\text{Rule}) = 1.25$, $\mu(\text{Decision}) = 1.20$, $\mu(\text{Fact}) = 1.12$, $\mu(\text{Task}) = 1.05$, $\mu(\text{Symbol}) = 1.00$, $\mu(\text{WorkingSet}) = 0.75$, $\mu(\text{COLD\_ARCHIVE}) = 0.55$), preventing high-degree hub nodes from drowning specific causal targets while requiring `0` disk writes during read paths.

## [1.2.0] - 2026-11-12

### Added

- Added ultra-compact `< 0.5 ms` symbol coordinate lookup (`SymbolLocationMatch`, `locate_symbols`, and `format_locate_compact` in `crates/libredb-cognitive/src/workspace.rs`, exposed via `MCP` `libredb_code(action="locate", target="..." | symbols=[...])` in `crates/libredb-cli/src/mcp/tools.rs` and `CLI` `libredb locate [<db.ldb>] <symbol...> [--cwd <dir>] [--json]` in `crates/libredb-cli/src/main.rs`): resolves `1..=64` symbol queries (exact Dalvik/R8 descriptors, qualified `pkg/Cls::m` paths, `Cls::m`, or short names) to 1-line `[Lstart-Lend]` contracts in a single `NodeKind::Symbol` scan without walking caller/callee/governance graph edges.
- Added multi-target batching for `impact` (`symbols: Vec<String>`, up to 64 symbols via `query_symbols_impact_batch` and `format_impact_batch_compact`) and `fim` (`slices: Vec<FimSliceRequest>` or `target` + `symbols`, up to 32 slices via `format_fim_batch_compact`) in `libredb_code` (`crates/libredb-cli/src/mcp/protocol.rs` and `crates/libredb-cli/src/mcp/tools.rs`): executes one workspace lock/index check and one aggregated telemetry write per batch while enforcing per-slice `check_target_access` and `verify_target_belongs_to_workspace` containment and deduplicating per-file `baseline_tokens` across slices from the same file.
- Added direct `BM25` + `HybridIndex` progressive-disclosure skill-section search (`SkillSectionSliceMatch` and `CognitiveEngine::slice_skill_sections` in `crates/libredb-cognitive/src/lib.rs`, exposed via `libredb slice-skill <query> [--skill <name>] [--top <k>] [--json]` and `libredb get-skill [<name>] --query <query> [--top <k>]` in `crates/libredb-cli/src/main.rs`) and zero-boilerplate `CLI` project DB resolution (`resolve_default_cli_project_db` and `split_cli_db_and_symbol_queries` in `crates/libredb-cli/src/main.rs`) so `libredb pulse "<query>"`, `libredb locate <sym...>`, and `libredb impact <sym...>` automatically discover `<cwd>/.agents/memory.ldb` without requiring an explicit `.ldb` path positional.
- Added built-in audit check `A10` (`Batched locate/impact/fim, skill BM25, subagent hint & auto-compact` in `crates/libredb-cli/src/bench.rs`) and end-to-end integration test `v120_mcp_batched_locate_impact_fim_and_zero_boilerplate_cli_work` (`crates/libredb-cli/tests/v111_feature_and_security_audit.rs`, bringing the automated suite to 106 tests + 10 `A1..A10` audit checks + 10k crash simulations across Linux, macOS, and Windows).

### Changed

- Upgraded `PreInvocation` `BM25` prompt-hint extraction (`extract_prompt_hint` and `sanitize_prompt_hint_text` in `crates/libredb-cli/src/hooks.rs`) to support delegated subagents and swarm workers: inspects top-level and nested (`toolArgs`, `arguments`, `request`, `params`, `subagent`) task fields (`prompt`, `Prompt`, `task`, `instruction`, `objective`, `brief`, `description`, `Message`, `query`), strips `<SYSTEM_MESSAGE>`, `<EPHEMERAL_MESSAGE>`, `<ADDITIONAL_METADATA>`, and `<CONTEXT_SUMMARY>` blocks before `BM25` tokenization, and falls back to subagent dispatch tool calls or initial task steps in `transcript.jsonl` when no `USER_INPUT` step is present in the tail window.
- Upgraded `LibreDb::maybe_auto_compact` (`crates/libredb-core/src/engine.rs`) to trigger non-pruning Gravity Compaction whenever uncompacted non-`COLD_ARCHIVE` superseded/tombstoned Inodes reach `>= 64` and `>= 50%` of total Inode slots (in addition to existing byte-tail thresholds), and wired automatic compaction triggers into `apply_skeleton_symbols_atomic`, `reconcile_tentative_edits`, and `index_workspace_with_exclusions` (`crates/libredb-cognitive/src/workspace.rs`) as well as `libredb_memorize` (`crates/libredb-cli/src/mcp/tools.rs`) strictly before `seal_project_db_if_authorized` so `hmac-sha256:v4` workspace trust seals remain 100% synchronized.

## [1.1.3] - 2026-11-11

### Fixed

- Fixed OS-agnostic root detection for Windows verbatim (`\\?\D:\...`), drive-letter (`D:\...`), and UNC (`\\server\share`) paths when `lexical_clean_slash` executes on POSIX hosts (`is_rooted_any_os` in `crates/libredb-cli/src/telemetry.rs`), ensuring cross-platform workspace needle normalization behaves identically across Linux, macOS, and Windows without prepending POSIX `current_dir()` to Windows-formatted transcript paths.

## [1.1.2] - 2026-11-11

### Fixed

- Fixed macOS `/var/folders/...` <-> `/private/var/folders/...` (and `/tmp` <-> `/private/tmp`) root-symlink workspace path matching as well as Windows JSON-escaped backslash (`D:\\...`) and `file:///d%3A/...` URI matching in `libredb savings` transcript attribution (`build_workspace_needles`, `lexical_clean_slash`, and `contains_path_boundary_ci` in `crates/libredb-cli/src/telemetry.rs`, plus `A6` in `crates/libredb-cli/src/bench.rs`): `scan_transcripts_by_day` previously matched only `std::fs::canonicalize(p)` (`/private/var/folders/...` on macOS), missing transcripts that recorded the logical workspace path (`/var/folders/...` or `/tmp/...`) before OS firmlink resolution, and now enforces both start and end path-segment boundaries across logical, canonical, verified macOS firmlink, JSON-escaped, and URI-encoded workspace representations (bringing the automated test suite to 105 tests + 9 `A1..A9` audit checks + 10k crash simulations across Linux, macOS, and Windows).

## [1.1.1] - 2026-11-11

### Added

- Added a built-in 9-check security and feature verification suite (`libredb bench --suite audit [--json]` via `run_feature_and_security_audit` in `crates/libredb-cli/src/bench.rs`, wired into `.github/workflows/ci.yml` on Linux, macOS, and Windows) plus an end-to-end multi-process integration suite (`crates/libredb-cli/tests/v111_feature_and_security_audit.rs`, bringing the automated suite to 104 tests + 9 live `A1..A9` audit checks + 10k crash simulations): deterministically validates `MCP` `savings` workspace authorization (`A1`), `days` & `8 MiB` streaming `JSONL` bounds (`A2`), tentative `PreToolUse` staging & single-`DeltaEnvelope` ACID promotion (`A3`), exact Dalvik/Smali package & overload call-graph precision/recall (`A4`), concurrent `telemetry.ldb` `transact_key` integrity (`A5` + 4 concurrent OS child processes), 3-tier token accounting & `PLANNER_RESPONSE` provider usage extraction (`A6`), priority-budgeted `BM25` `Decision` & `Fact` hydration (`A7`), `racy-git` same-length & backdated archive-restore `mtime` detection (`A8`), and `hmac-sha256:v4` seal preservation (`A9`).
- Added `LibreDb::commit_batch_with_tombstones` (`crates/libredb-core/src/engine.rs`), tentative single-file edit staging and disk-hash verification (`TentativeFileEdit`, `stage_tentative_file_edit`, `reconcile_tentative_edits`, and `apply_skeleton_symbols_atomic` in `crates/libredb-cognitive/src/workspace.rs`), `SymbolContract::descriptor` (`crates/libredb-cognitive/src/skeleton.rs`), chunked `read_bounded_jsonl_line` (`crates/libredb-cli/src/telemetry.rs`), and 3-tier `SavingsReport` fields (`observed_libredb_tokens_approx`, `estimated_counterfactual_tokens`, `ledger_only_metrics`, `transcript_only_metrics`, and `provider_reported_usage`).

### Changed

- Upgraded Dalvik/Smali symbol identity and call-graph resolution (`extract_smali_symbols` with `SKELETON_HASH_SEED = 111` in `crates/libredb-cognitive/src/skeleton.rs`, plus `index_workspace_with_exclusions`, `extract_call_sites`, `query_symbol_impact`, and `extract_fim_slice` in `crates/libredb-cognitive/src/workspace.rs`): preserved full canonical package paths (`com/alpha/p0`) and exact Dalvik class/method/field descriptors (`Lcom/alpha/p0;`, `Lcom/alpha/p0;->b(I)Z`, `Lcom/alpha/p0;->c:I`), disambiguated overloaded Smali methods by `@<member_sig>` (`@(I)Z` vs `@(Ljava/lang/String;)V`), resolved Dalvik calls via exact `by_dalvik_descriptor` lookup + 3-hop `collect_supertype_chain` inheritance (`0` cross-package short-name collisions and `0` overload false positives), and retained ergonomic `Lcom/alpha/p0;->b(I)Z`, `com/alpha/p0::b`, `p0::b`, and bare method queries.
- Upgraded `SavingsReport` and `FullEconomyBenchReport` (`crates/libredb-cli/src/telemetry.rs` and `crates/libredb-cli/src/bench.rs`) to separate observed `LibreDB` payload approximations (`~UTF-8 B/4`), modeled counterfactual baselines, `ledger_only` vs `transcript_only` vs `max_merge` metrics, and genuine provider-reported billing counters (`input_tokens`, `cache_read_tokens`, `output_tokens` extracted from `PLANNER_RESPONSE` steps), and refactored `build_project_memory_hydration` (`crates/libredb-cli/src/hooks.rs`) into priority-budgeted tiers so `BM25`-matched `Decision` and `Fact` capsules can never be evicted by verbose tasks, handoffs, or recency filler within the `1,800`-byte (`~450`-token) cap.

### Fixed

- Fixed premature pre-write mutation and non-atomic multi-step updates in single-file symbol synchronization (`record_working_set_edit` and `simulate_post_edit_bytes` in `crates/libredb-cli/src/hooks.rs`, plus `stage_tentative_file_edit`, `reconcile_tentative_edits`, and `apply_skeleton_symbols_atomic` in `crates/libredb-cognitive/src/workspace.rs`): `PreToolUse` now stages predicted edits under `tentative_edit::<rel_path>` without mutating live `skeleton::*` or `NodeKind::Symbol` contracts; aborted or failed IDE writes are discarded with `0` phantom graph drift when disk bytes still match `pre_edit_hash`, while verified writes promote `post_skeleton`, shifted `Symbol` contracts, restored `Calls` synapses, and stale-symbol tombstones in one single ACID `DeltaEnvelope` (`1` `commit_seq` increment).
- Eliminated concurrent multi-process lost updates on `telemetry.ldb` (`record_workspace_event_at` in `crates/libredb-cli/src/telemetry.rs`): replaced unlocked `get_by_key` + `put` updates with cross-process-locked `LibreDb::transact_key` (`commit_lock` + OS `IpcWriteGuard` + `sync_from_disk_if_changed`) across both global `day::<ymd>` and per-workspace `ws_day::<ws_hash>::<ymd>` buckets.

### Security

- Bound `MCP` `libredb_code(action="savings")` to server-side workspace authorization and quarantine checks (`dispatch_tool` in `crates/libredb-cli/src/mcp/tools.rs`): `savings` now resolves through `resolve_authorized_code_workspace` and `is_quarantined_db`, scopes both `telemetry.ldb` (`ws_day::<ws_hash>::<ymd>`) and transcript path-boundary matching strictly to the authorized `ws_root`, and denies cross-workspace `cwd` queries as well as `cwd="*"` unless explicitly enabled on an unpinned server via `mcp:allow_global_savings=true`.
- Closed two resource-exhaustion vectors in `savings` (`crates/libredb-cli/src/mcp/tools.rs`, `crates/libredb-cli/src/main.rs`, and `crates/libredb-cli/src/telemetry.rs`): enforced `MAX_SAVINGS_DAYS = 3_660` before `u32` conversion and replaced `O(days)` `HashSet` allocation with an `O(1)` ISO-8601 `DateWindow`, and replaced two-pass `BufRead::read_line` with single-pass chunked `read_bounded_jsonl_line` (`fill_buf`/`consume`, enforcing `MAX_TRANSCRIPT_LINE_BYTES = 8 MiB` *during* reading while draining newline-less blobs with `0` heap growth) bounded by `MAX_TRANSCRIPTS_SCANNED = 512` and `MAX_TOTAL_TRANSCRIPT_SCAN_BYTES = 512 MiB`.

## [1.1.0] - 2026-11-11

### Added

- Added native built-in token-consumption and savings analytics (`crates/libredb-cli/src/telemetry.rs`, wired into `libredb savings` / `libredb report` in `crates/libredb-cli/src/main.rs` and `libredb_code(action="savings")` in `crates/libredb-cli/src/mcp/tools.rs`): combines zero-seal-impact daily numeric counters in `~/.gemini/libredb/telemetry.ldb` with bounded read-only `Antigravity` conversation transcript inspection (`transcript.jsonl`) via per-day `max_merge` deduplication, supporting `--today`, `--days <n>`, `--cid <id>`, `--project <dir>`, and `--json`.
- Added a native built-in reproducible token-economy and security benchmark suite (`crates/libredb-cli/src/bench.rs`, wired into `libredb bench --suite kernel|full [--workspace <dir>] [--filter <p1,p2>] [--ext <e1,e2>] [--max-files <n>] [--json]` in `crates/libredb-cli/src/main.rs`): stages either any real workspace corpus (such as 250 R8-obfuscated `.smali` files) or a built-in polyglot + Dalvik + Rust DI corpus inside an isolated temporary sandbox and executes `C1..C6` (`Zero-Repeat Skeleton`, surgical `FIM` slice, compact `impact` blast radius, `PreToolUse` live in-RAM symbol shifting, `PreInvocation` `BM25` hydration, and `Pulse` + skill section slicing) plus `hmac-sha256:v4` seal verification without external Python scripts.
- Added `< 5 us` local structural syntax-topology fingerprinting (`infer_topology_from_content` and `extract_end_block_symbols` in `crates/libredb-cognitive/src/skeleton.rs`, plus `.zig`, `.nim`, `.gd`, `.lua`, `.ex`/`.exs`, `.jl`, `.v`/`.sv`, `.star`, `.mojo` support), `FileSkeleton::extract_from_bytes` preserving exact `CRLF`/`LF` byte hashing (`SKELETON_HASH_SEED = 110`), single-file in-RAM symbol shifting (`sync_single_file_symbols` in `crates/libredb-cognitive/src/workspace.rs` and `simulate_post_edit_bytes` in `crates/libredb-cli/src/hooks.rs`), compact `format_impact_compact` rendering (`crates/libredb-cognitive/src/workspace.rs`), and 6 new unit tests (`infers_extensionless_and_end_block_topologies_locally_without_hardcoding`, `smali_dalvik_call_graph_and_r8_short_methods`, `workspace_index_racy_git_fast_path_and_immediate_mutation_detection`, `telemetry_ledger_and_transcript_merge_without_double_counting`, `pre_tool_use_shifts_symbol_spans_in_ram_while_preserving_v4_hmac_seal`, and `pre_invocation_bm25_recalls_early_fact_within_450_token_cap`, bringing the automated suite to 98 tests + 10k crash simulations across Linux, macOS, and Windows).

### Changed

- Upgraded `extract_call_sites`, `index_workspace_with_exclusions`, and `query_symbol_impact` (`crates/libredb-cognitive/src/workspace.rs` and `crates/libredb-cli/src/mcp/authz.rs`): added Dalvik/Smali descriptor call and field extraction (`L<pkg/Cls>;-><member>(` / `:`), `1..2`-char R8 obfuscated method resolution (`p1::l`, `p0::b`), two-hop supertype/interface virtual call resolution (`Sub;->m(` -> `Base::m`), comment-aware call scanning (`//`, `/*...*/`, `#`, `--`), a Git-style `racy-git` clean/un-smudge stat+hash fast path (`sys::workspace_graph_state` `v2` + `fast_path_hit`) skipping redundant disk reads and `HybridIndex` snapshot `fsync`s when zero files changed, 3-tier structural `impact` matching, and compact `-70%`-token `impact` output by default (`format="json"` for raw JSON), boosting 250-Smali call edges from `3,328` to `19,778` and cutting end-to-end 250-Smali benchmark context consumption from `41,252` (`v1.0.0`) to `25,074` tokens.
- Upgraded `PreInvocation` hydration (`build_project_memory_hydration` and `extract_prompt_hint` in `crates/libredb-cli/src/hooks.rs`) to enforce a hard `1,800`-byte (`~450`-token) cap and `BM25`-assisted recall of relevant `Fact` and `Decision` capsules strictly from `hmac-sha256:v4`-sealed cognitive node kinds (`Task`, `Handoff`, `Fact`, `Decision`, `Snapshot`, `CompactionCheckpoint` - never unsealed `WorkingSet` or `Symbol`), tightened `-Profile Personal` `AGENTS.md` in `scripts/deploy_plugin.{ps1,sh}`, and deprecated legacy duplicate global rule capsules in `modernize_global_db`.

### Fixed

- Fixed post-edit symbol line-span drift across consecutive single-file edits (`PreToolUse` `record_working_set_edit` + `simulate_post_edit_bytes` in `crates/libredb-cli/src/hooks.rs` and `sync_single_file_symbols` in `crates/libredb-cognitive/src/workspace.rs`): pending `write_file`, `edit_file`, `replace_file_content`, and `multi_replace_file_content` operations now shift `skeleton::<rel>` and `NodeKind::Symbol` `[Lstart-Lend]` contracts in RAM (`< 2 ms`) while preserving native `CRLF`/`LF` line endings, outgoing `Calls` synapses, and `hmac-sha256:v4` workspace trust seals without mutating workspace source files on disk.

## [1.0.0] - 2026-11-11

### Added

- Added structured zero-dependency CLI flag and positional validation (`CliSpec` and `ParsedCli` in `crates/libredb-cli/src/cli_args.rs`), modular `MCP` and security subsystem layouts (`crates/libredb-cli/src/mcp/` and `crates/libredb-cli/src/security/`), `LibreDb::open_with_backend_and_path` (`crates/libredb-core/src/engine.rs`), bounded in-RAM `Zero-Repeat` session fallback (`McpServerState.ram_session_fallback`, max `64` sessions, in `crates/libredb-cli/src/mcp/mod.rs` and `crates/libredb-cli/src/mcp/tools.rs`), and 5 new regression tests (`mcp_skeleton_handles_simulated_session_write_failures_and_propagates_corrupt_session_loads`, `alphanumeric_technical_tokens_and_snapshot_v5_upgrade_preserve_version_and_id_precision`, `cli_spec_rejects_trailing_missing_values_and_unknown_flags`, `cli_spec_handles_aliases_multi_values_optional_bools_and_double_dash`, and `cli_subcommands_reject_unknown_flags_missing_values_and_malformed_batch_specs`, bringing the automated suite to 92 tests + 10k crash simulations across Linux, macOS, and Windows).

### Changed

- Modularized `libredb-cli` (`crates/libredb-cli/src/`) out of single-file monoliths into clean, focused submodules with explicit `pub(super)` / `pub(crate)` visibility boundaries: split `mcp.rs` into `mcp/{mod.rs, protocol.rs, authz.rs, tools.rs, tests.rs}`, split `security.rs` into `security/{mod.rs, ephemeral.rs, vault.rs, seals.rs, path_policy.rs, tests.rs}`, and extracted unified command-line parsing into `cli_args.rs`.
- Upgraded `HybridIndex` tokenization to `INDEX_FORMAT_VERSION = 5` (`segment_universal_tokens` and `push_if_meaningful` in `crates/libredb-index/src/lib.rs`): contiguous alphanumeric technical identifiers (`v3`, `v4`, `r12`, `k8s`, `e2e`, `lz4`, `sha256`, `oauth2`, `SealV4`) are now preserved intact as high-`IDF` whole tokens alongside `>= 3`-char alphabetic/numeric sub-runs instead of splitting letter-digit transitions and dropping `< 3`-char version/revision stems, with automatic persistent `sys::index_snapshot` rebuild on open.
- Replaced ad-hoc `while i + 1 < args.len()` and positional slice checks across all 40 `CLI` subcommands in `crates/libredb-cli/src/main.rs` (`run_with_args`) with `CliSpec`, rejecting trailing missing option values (`--budget`, `--filter`, `--global`), unknown flags (`--prun`, `--bogus`), unexpected extra positionals, and malformed `batch` `--fact` / `--decision` / `--task` entries deterministically while supporting `--` end-of-options and hyphen-prefixed literal query/payload slots.

### Fixed

- Resolved the `Zero-Repeat` session persistence and load-error handling finding from the fourteenth external review (`execute_skeleton_with_zero_repeat` in `crates/libredb-cli/src/mcp/tools.rs`, `SessionState::load_or_init` in `crates/libredb-cognitive/src/session.rs`, and `sync_transcript_epoch` in `crates/libredb-cognitive/src/transcript.rs`): eliminated `SessionState::load_or_init(...).ok()`, `sync_transcript_epoch(...).unwrap_or(1)`, and `let _ = sess.save(&proj_db);`, wired `SessionState` deduplication into the legacy `libredb_skeleton` alias as well as `libredb_code(action="skeleton")`, propagated corrupt `session_delta::<cid>` JSON and storage read errors fail-closed (`Err`), and degraded transient/simulated disk write failures (`LibreDbError::Io` / `SimulatedPowerLoss`) to bounded in-RAM session continuity (`ram_session_fallback`, automatically flushed and cleared once disk writes recover) with an explicit `[WARN: Zero-Repeat persistence degraded to in-RAM session mode; disk save failed: ...]` notice.

## [0.10.5] - 2026-11-11

### Added

- Added `index_workspace_with_exclusions` (`crates/libredb-cognitive/src/workspace.rs`, re-exported from `crates/libredb-cognitive/src/lib.rs`), nested workspace target boundary verifiers (`collect_nested_child_workspaces` and `verify_target_belongs_to_workspace` in `crates/libredb-cli/src/mcp.rs`), `.initializing` liveness staging in `create_private_ephemeral_dir` / `reap_abandoned_ephemeral_dirs` (`crates/libredb-cli/src/security.rs`), and an 8-scenario end-to-end OS-subprocess security and reliability integration suite (`crates/libredb-cli/tests/military_grade_mcp_security.rs`, bringing the automated suite to 87 tests + 10k crash simulations across Linux, macOS, and Windows).

### Changed

- Preserved cognitive session continuity and token efficiency across dynamic `MCP` root updates (`process_mcp_stream`, `client_roots_refresh_pending`, and `replace_client_workspace_roots` in `crates/libredb-cli/src/mcp.rs`): `notifications/roots/list_changed` (and `notifications/initialized` root discovery) now immediately suspends client-root authorization (`client_roots_refresh_pending = true`, failing closed during the pending `roots/list` round-trip) without wiping `OverlayBrain` caches or deleting ephemeral `.ldb` files prematurely; when the verified `roots/list` reply arrives, `replace_client_workspace_roots` diffs `[A, B] -> [A, C]` and evicts/deletes only removed workspace `B` while preserving `A`'s `SessionState` and `[Zero-Repeat Skeleton]` history intact (and revokes all client roots on a JSON-RPC `error` reply).

### Security

- Closed cross-workspace indexing and file-read boundary crossings from parent to nested subproject workspaces (`verify_target_belongs_to_workspace`, `collect_nested_child_workspaces`, `authorize_mcp_workspace_path`, and `run_locked_workspace_index` in `crates/libredb-cli/src/mcp.rs`, plus `collect_source_files` in `crates/libredb-cognitive/src/workspace.rs`): calling `libredb_code` (`index`, `skeleton` including multi-file `files`, or `fim`), `libredb_skeleton`, or `libredb_fim` with `cwd` pointing to a parent workspace (`Projects/Main`) and `target` pointing inside a nested workspace (`Projects/Main/Subproject`, a clean registered child root, or an unsealed nested `.agents` directory, including via symlinks/junctions) now fails closed with an explicit `workspace boundary violation` error instead of indexing or reading child files under the parent's `.agents/memory.ldb`; `authorize_mcp_workspace_path` rejects silent fallback to a parent root when `cwd` sits inside an unauthorized nested `.agents` workspace; and recursive parent scans (`index_workspace_with_exclusions` and `CLI` `index-workspace`) automatically skip nested child workspaces.
- Eliminated the startup `TOCTOU` window between `.owner.lock` creation and `try_lock_write_region` during concurrent `MCP` process spawning (`create_private_ephemeral_dir` and `reap_abandoned_ephemeral_dirs` in `crates/libredb-cli/src/security.rs`), hardened `extract_pre_tool_name_and_args` and `evaluate_pre_tool_payload` (`crates/libredb-cli/src/hooks.rs`) to enforce `PreToolUse` write-path policies on snake_case `"tool_name"` envelopes and file deletion/rename tools, hardened `PreMutationSealGuard::verify_before_write` to fail closed whenever an already-sealed `<ws>/.agents/memory.ldb` is targeted without `customizations.ldb` (`global_db == None`), and added uniform `--global <customizations.ldb>` support across all `CLI` project read/write/index/bridge/compact subcommands (`extract_cli_global_flag` in `crates/libredb-cli/src/main.rs`), verified under real OS `SIGKILL` / `TerminateProcess` subprocess kills and concurrent multi-process `MCP + CLI` mutations in `crates/libredb-cli/tests/military_grade_mcp_security.rs`.

## [0.10.4] - 2026-11-11

### Added

- Added non-blocking OS file-lock probes (`OsFileBackend::try_lock_write_region` and `OsFileBackend::unlock_exclusive` in `crates/libredb-core/src/io.rs`), crash-resilient `MCP` ephemeral directory liveness reaping (`reap_abandoned_ephemeral_dirs` and `.owner.lock` acquisition in `create_private_ephemeral_dir` in `crates/libredb-cli/src/security.rs`), stream-level `MCP` `2024-11-05` dynamic root refresh (`process_mcp_stream`, `replace_client_workspace_roots`, and `issue_roots_list_request` in `crates/libredb-cli/src/mcp.rs`), and 3 dedicated security and isolation regression tests (`mcp_nested_workspaces_always_select_most_specific_cognitive_brain_regardless_of_order`, `mcp_stream_refreshes_client_roots_on_list_changed_and_revokes_closed_workspaces`, and `mcp_reaps_orphaned_ephemeral_dbs_from_crashed_processes_without_touching_live_sessions` in `crates/libredb-cli/src/mcp.rs`, bringing the automated suite to 79 tests + 10k crash simulations).

### Changed

- Upgraded `process_mcp_stream` and `McpServerState` (`crates/libredb-cli/src/mcp.rs`) to support live workspace root changes during long-running `MCP` sessions: handling `notifications/initialized` (querying `roots/list` when `capabilities.roots` is advertised without inline `workspaceFolders`), `notifications/roots/list_changed` (immediately revoking stale client roots fail-closed, evicting removed `OverlayBrain` caches and ephemeral `.ldb` files, and issuing a fresh `roots/list` JSON-RPC request), and client `roots/list` responses.
- Updated `McpServerState::new_with_workspace_root` and `create_private_ephemeral_dir` (`crates/libredb-cli/src/mcp.rs` and `crates/libredb-cli/src/security.rs`) so each running `MCP` server holds a kernel-enforced exclusive lock on `<ephemeral_dir>/.owner.lock` for its lifetime, allowing new `MCP` processes to reap orphaned `libredb_mcp_eph_*` directories left behind by `SIGKILL` / `TerminateProcess` crashes without ever disturbing active sessions.

### Security

- Fixed nested workspace brain selection in `authorize_mcp_workspace_path`, `resolve_explicit_hint_ldb_path`, and `run_locked_workspace_index` (`crates/libredb-cli/src/mcp.rs`): replaced registration-order `.iter().find(...)` matching and premature `find_owning_repo_or_agents_ancestor` upward walks with a strict deepest-prefix total order (`.max_by_key(|p| normalize_workspace_key(p).len())`) across `--workspace-root` (while preserving hard outer containment), `MCP` client roots (`initialize` / `roots/list`), and `customizations.ldb` trusted ancestors, guaranteeing that nested workspaces (`Projects/Main` + `Projects/Main/Subproject`) deterministically isolate reads, code-graph indexing, and `libredb_memorize` writes to the most specific authorized workspace regardless of root registration order.

## [0.10.3] - 2026-11-11

### Added

- Added `is_admin_only_security_config_key` (`crates/libredb-core/src/lib.rs` and `crates/libredb-cli/src/security.rs`), CSPRNG `0700` ephemeral `MCP` brain directory helpers (`create_private_ephemeral_dir` and `ephemeral_workspace_ldb_filename` in `crates/libredb-cli/src/security.rs`, cleaned up via `impl Drop for McpServerState`), and 2 dedicated security regression tests (`mcp_sqlite_import_never_activates_security_switches_or_authorizes_untrusted_workspaces` and `mcp_without_global_db_rejects_unregistered_cwd_and_keeps_pinned_or_init_roots_consistent` in `crates/libredb-cli/src/mcp.rs`, plus extended `sqlite_import_strips_reserved_trust_and_sys_keys_while_preserving_lossless_mirror` in `crates/libredb-bridge/src/lib.rs`, bringing the automated suite to 76 tests + 10k crash simulations).

### Changed

- Updated `McpServerState::new_with_workspace_root` (`crates/libredb-cli/src/mcp.rs`) to open `--global` through `open_global_ldb_checked` (failing closed on corrupted/truncated `customizations.ldb` and keeping `global_db = None` without creating an empty `customizations.ldb` when absent), routed read/code `MCP` operations on clean memoryless workspaces through private `0700` ephemeral `.ldb` brains so read-only calls never materialize unsealed `<ws>/.agents/memory.ldb` files on disk, and restricted `mcp:*` and `gitea_allow_insecure_http` in `libredb config set/unset` (`crates/libredb-cli/src/main.rs`) strictly to global `customizations.ldb`.

### Security

- Closed `SQLite` import of privileged `MCP`, `Gitea`, and guardrail policy switches (`populate_cognitive_graph` in `crates/libredb-bridge/src/lib.rs` and `is_admin_only_security_config_key` in `crates/libredb-core/src/lib.rs`): imported `runtime_config` rows matching `mcp:*` (`mcp:allow_untrusted_workspaces`, `mcp:allow_central_sqlite_sync`, case-insensitive), `gitea_allow_insecure_http`, or `guardrail:allow_staged_files` are now stripped alongside `sys::*`, `trust:*`, `workspace:*`, and `workspace_id::*` before materializing active `NodeKind::Config` capsules (and blocked in low-level `libredb put`/`deprecate`), while preserving raw cells inside `sqlite_mirror::{scope}` for 100% lossless `SQLite` round-trip reconstruction.
- Removed the unconfigured standalone `MCP` `cwd` fallback and eliminated Call-1 vs Call-2 workspace drift (`authorize_mcp_workspace_path` and `resolve_brain_with_seal_target` in `crates/libredb-cli/src/mcp.rs`): `libredb-mcp` now requires server-side workspace registration (`--workspace-root` / `LIBREDB_MCP_WORKSPACE_ROOT`, `MCP` `initialize` `workspaceFolders`/`rootUri`, or `customizations.ldb` trust) even when `customizations.ldb` does not exist, checks `is_workspace_memory_trusted(self.global_db.as_deref(), ...)` unconditionally across `--workspace-root` and `initialize` roots so pre-existing unverified `.agents/memory.*` files are rejected on Call 1, rejects `libredb_memorize` when `global_db` is `None`, and keeps clean authorized workspaces 100% deterministic across repeated calls without creating unsealed `.agents/memory.ldb` files.

## [0.10.2] - 2026-11-11

### Added

- Added `--workspace-root <dir>` (and `LIBREDB_MCP_WORKSPACE_ROOT` environment support) to `libredb mcp-serve` (`crates/libredb-cli/src/main.rs` and `crates/libredb-cli/src/mcp.rs`) plus automatic `MCP` `"initialize"` `rootUri` / `rootPath` / `workspaceFolders` registration so single-tenant sessions can pin `libredb-mcp` to one canonical workspace while multi-workspace IDE sessions enforce strict server-side workspace authorization.
- Added shared `is_reserved_security_config_key` and `is_reserved_sys_key` helpers in `crates/libredb-core/src/lib.rs`, `is_forbidden_mcp_workspace_root` and `is_mcp_workspace_authorized_in_global` in `crates/libredb-cli/src/security.rs`, and 4 dedicated security regression tests (`sqlite_import_strips_reserved_trust_and_sys_keys_while_preserving_lossless_mirror`, `mcp_sync_central_sqlite_is_blocked_by_default_and_never_overwrites_trust_keys`, `mcp_code_indexing_propagates_lock_failures_and_uses_canonical_workspace_lock_for_subdirs`, and `mcp_enforces_server_side_workspace_authorization_non_optional_containment_and_pinned_roots`, bringing the automated suite to 74 tests + 10k crash simulations).

### Changed

- Upgraded `check_mcp_workspace_containment` (`crates/libredb-cli/src/security.rs`) to require a mandatory non-optional `ws_root: &Path` (failing closed on filesystem roots, `$HOME`, `%TEMP%`/`/tmp`, and sensitive system/profile directories), removed caller-supplied `transcript_path` from `libredb_pulse` (`crates/libredb-cli/src/mcp.rs`), and routed `libredb export-sqlite`, `get`, `get-key`, `trace`, and `recall` through `open_cli_verified_project_db` (`crates/libredb-cli/src/main.rs`).

### Security

- Closed the `SQLite` reserved-key import bypass (`populate_cognitive_graph`, `import_sqlite_readonly`, and `export_sqlite_database` in `crates/libredb-bridge/src/lib.rs`, plus `libredb_memorize` in `crates/libredb-cli/src/mcp.rs`): `runtime_config` rows matching `sys::*`, `trust:*`, `workspace:*`, or `workspace_id::*` (and `sys::*` keys in rule/decision/fact tables) are now strictly stripped before materializing active `NodeKind::Config` capsules while keeping raw `SQLite` table payloads intact inside `sqlite_mirror::{scope}` (`NodeKind::Generic`) for 100% lossless round-trip parity, bridge `scope` is strictly validated (`"central"` or `"project"`), and `MCP` `libredb_memorize(sync_central_sqlite=true)` now fails closed by default unless `mcp:allow_central_sqlite_sync=true` is explicitly configured by the operator.
- Enforced fail-closed workspace trust locking and canonical workspace-root lock resolution across all `MCP` code-graph indexing paths (`run_locked_workspace_index` and `resolve_canonical_workspace_lock_root` in `crates/libredb-cli/src/mcp.rs`): `libredb_code` `"impact"`, `"fim"`, and `"index"` now propagate `WorkspaceTrustLockGuard::acquire` errors via `?` instead of discarding `.ok()` and indexing unlocked, and subdirectory targets (such as `crates/sub`) acquire the owning `<ws_root>` lock of `<ws_root>/.agents/memory.ldb` so indexing never runs under a mismatched subdirectory lock key concurrently with workspace mutations.
- Hardened `MCP` workspace containment and server-side workspace authorization (`authorize_mcp_workspace_path`, `resolve_authorized_code_workspace`, and `resolve_brain_with_seal_target` in `crates/libredb-cli/src/mcp.rs`): omitting `cwd` or supplying a non-existent `cwd` can no longer bypass containment (non-existent `cwd` fails closed, and omitted `cwd` derives and binds a single canonical workspace root across all target files), every `MCP` workspace root must be authorized by server-side state (`--workspace-root`, `MCP` `initialize` workspace folders, or `trust:allowed::<ws>` in `customizations.ldb`), and unapproved directories can no longer be self-initialized or self-sealed via `libredb_memorize`.

## [0.10.1] - 2026-11-11

### Fixed

- Permitted first-time bootstrap creation of a non-existent `customizations.ldb` in `libredb init` via `PreMutationSealGuard::verify_before_write_allow_fresh_global_import` (`crates/libredb-cli/src/main.rs`), fixing fresh neutral and personal plugin installations (`scripts/deploy_plugin.sh` and `scripts/deploy_plugin.ps1`) on hosts without a pre-existing `~/.gemini/libredb/customizations.ldb` while continuing to block any low-level CLI mutation once `customizations.ldb` exists on disk.
- Gated `DPAPI_PREFIX` with `#[cfg(any(windows, test))]` in `crates/libredb-cli/src/security.rs` and enabled `RUSTFLAGS: "-D warnings"` across `linux`, `macos`, and `windows` in `.github/workflows/ci.yml` so POSIX release builds compile with zero warnings, backed by unit test `cli_init_allows_fresh_global_db_bootstrap_and_blocks_existing_global_db`.

## [0.10.0] - 2026-11-11

### Added

- Added collision-free SHA-256 workspace discovery keys (`workspace_id::<16-hex>` via `workspace_id_config_key` in `crates/libredb-cli/src/security.rs`) alongside exact-payload legacy `workspace:<basename>` compatibility in `list_trusted_workspaces` and `revoke_workspace_trust` so distinct repositories sharing a directory basename never overwrite or revoke each other's metadata.
- Added `check_mcp_workspace_containment` (`crates/libredb-cli/src/security.rs` and `crates/libredb-cli/src/mcp.rs`), `open_cli_verified_project_db` (`crates/libredb-cli/src/main.rs`), `is_reserved_security_config_key` (`crates/libredb-cli/src/security.rs`), `validate_safe_git_identifier` and `ensure_no_http_header_chars` (`crates/libredb-cli/src/gitea.rs`), and the `no-git-exec-hijack-or-vault-tamper` guardrail rule (`crates/libredb-cognitive/src/guardrail.rs`).
- Added 11 proactive security regression tests across `libredb-core`, `libredb-bridge`, `libredb-cognitive`, and `libredb-cli` covering crafted binary superblock/extent OOM and superblock-overlap attacks, dangling/live symlink import/export rejection, Git execution hijacks and symlink-loop traversal, bounded MCP JSON-RPC framing and workspace containment, `PreToolUse` fail-closed `customizations.ldb` handling and missing-path write blocking, `.git/HEAD` `..` ref traversal, case-insensitive `.AGENTS/MEMORY.LDB` and `customizations.ldb` mutation guards, NTFS Alternate Data Streams (`:stream` / `::$DATA`) and Win32 trailing-dot/space normalization, `CVE-2022-24765` `safe.directory` username-substring spoofing, CRLF HTTP header injection, and CLI read-command trust gating.

### Changed

- Hardened `.github/workflows/ci.yml` with explicit least-privilege `permissions: contents: read` and `actions/checkout@v5` across `linux`, `macos`, and `windows`, and hardened `scripts/deploy_plugin.sh` with `chmod 600` on `customizations.ldb` plus symlink-checked atomic `tempfile.mkstemp` + `os.replace` updates for `config.json`.
- Updated `crates/libredb-py` (`pyo3 = "0.24"`) to release the Python GIL (`py.allow_threads`) across heavy `pulse`, `memorize`, `index_workspace`, and `compact` calls and replaced predictable `/tmp/libredb_py_rt_<pid>` directories in `verify_sqlite_roundtrip` (`crates/libredb-py/src/lib.rs`) and `libredb verify-roundtrip` (`crates/libredb-cli/src/main.rs`) with CSPRNG/nanosecond `0700` non-symlink directories.

### Fixed

- Expanded `extract_pre_tool_name_and_args` (`crates/libredb-cli/src/hooks.rs`) to unwrap `toolArgs`, `tool_args`, and `input` envelopes alongside `toolInput`, `parameters`, `arguments`, and `args` so tool invocations carrying `toolArgs` cannot bypass `PreToolUse` command or file-write guardrails.
- Removed the redundant pre-compaction `seal_guard.reseal_after_write` call in `libredb compact` and moved `CognitiveEngine::save_index_snapshot` ahead of `reseal_after_write` in `libredb import-sqlite` (`crates/libredb-cli/src/main.rs`).
- Added a single `sync_from_disk_if_changed` retry on `ChecksumMismatch | Io` in `LibreDb::trace_lineage` and `LibreDb::recall_within_budget` (`crates/libredb-core/src/engine.rs`) to match `LibreDb::get` and `LibreDb::get_many_coalesced` when an external process compacts the file concurrently.

### Security

- Hardened binary `LIBREDB1` kernel decoding and extent bounds (`crates/libredb-core/src/format.rs`, `crates/libredb-core/src/engine.rs`, and `crates/libredb-core/src/io.rs`): enforced `>= DATA_REGION_START` (`8192`), `<= MAX_EXTENT_PAYLOAD_BYTES` (`256 MiB`), `<= file_len`, and checked `u32::try_from` frame-size arithmetic across `Superblock::decode`, `Inode::decode`, `recover_existing`, `compact_with_options`, `read_inode_payload`, `read_coalesced_extents`, and `read_overflow_synapses`, while setting `0600` permissions atomically at file creation in `OsFileBackend::open` on Unix.
- Hardened SQLite bridge and source-code readers against symlink and OOM attacks (`crates/libredb-bridge/src/lib.rs`, `crates/libredb-cognitive/src/skeleton.rs`, `crates/libredb-cognitive/src/workspace.rs`, and `crates/libredb-cognitive/src/guardrail.rs`): rejected live and dangling symlinks via `fs::symlink_metadata`, capped SQLite imports at `128 MiB` and skeleton source reads at `16 MiB`, published auto-migrated `.ldb` files via unique staging + `fs::hard_link` / non-overwriting rename, eliminated the second disk read in `extract_fim_slice`, and skipped symlinked directories across workspace and guardrail scanners.
- Closed trust-boundary, control-plane, and path-normalization gaps across CLI, MCP, and lifecycle hooks (`crates/libredb-cli/src/security.rs`, `crates/libredb-cli/src/hooks.rs`, `crates/libredb-cli/src/mcp.rs`, and `crates/libredb-cli/src/main.rs`): blocked reserved `trust:*` and `sys::*` keys in `config set`/`unset` and `put`/`deprecate`, blocked low-level CLI and MCP writes targeting `customizations.ldb`, enforced case-insensitive `.agents`/`memory.ldb` matching in `PreMutationSealGuard` and `McpServerState`, stripped NTFS Alternate Data Streams (`:stream`) and Win32 trailing dots/spaces in path policies, blocked `.gitmodules`, `.git/info/attributes`, `.seal_locks`, `.vault.key*`, and raw file-tool writes to `.agents/memory.*`, bounded MCP JSON-RPC lines and hook stdin to `16 MiB` and cached `OverlayBrain` entries to `16`, enforced workspace containment in `libredb_code`, gated CLI read commands (`pulse`, `skeleton`, `impact`, `fim`) on workspace trust, and made `PreToolUse` fail closed when `customizations.ldb` is corrupted or when write tools omit a target path.
- Hardened Git/Gitea automation and `CVE-2022-24765` `safe.directory` checks (`crates/libredb-cli/src/security.rs` and `crates/libredb-cli/src/gitea.rs`): removed spoofable `USERNAME`/`USER` substring matching and unapproved memoryless directory fallback in `is_safe_auto_git_dir` (requiring effective-UID ownership on Unix and either `$HOME` containment or explicit `trust:allowed::<ws>`), prevented `record_learned_workspace` from granting `trust:allowed::<ws>` when an unsealed `.agents/memory.*` exists, enforced `git-check-ref-format` identifier validation and `--` separators across `git` and `gh` invocations, validated HTTP headers against CRLF/NUL injection, bounded HTTP responses to `32 MiB` and release assets to `256 MiB` non-symlink files, enforced subpath matching and `16 KiB` stdin caps in `gitea-credential-helper`, and created `EphemeralCurlConfig` with atomic `0600` mode on Unix.

## [0.9.9] - 2026-11-11

### Added

- Added atomic cross-process and intra-process conditional mutation primitives `LibreDb::transact_key` and `LibreDb::put_if_absent` (plus `LibreDb::path`) in `crates/libredb-core/src/engine.rs`, executing compare-and-swap and insert-if-absent operations inside `commit_lock` + OS `IpcWriteGuard` after `sync_from_disk_if_changed`.

### Fixed

- Configured `FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: "true"` in `.github/workflows/ci.yml` to run GitHub Actions steps directly on Node.js 24 without runner deprecation warnings across `linux`, `macos`, and `windows`.

### Security

- Closed concurrent multi-process two-phase workspace sealing and mutation races (`WorkspaceTrustLockGuard`, `PreMutationSealGuard`, `seal_workspace_memory`, and `advance_global_seal_revision_monotonic` in `crates/libredb-cli/src/security.rs`, plus `McpServerState` in `crates/libredb-cli/src/mcp.rs` and `crates/libredb-cli/src/gitea.rs`): workspace verification, capsule mutations, Phase 1 (`sys::trust_seals` CAS via `proj_db.transact_key` with post-commit digest verification), and Phase 2 (`trust:seal_rev::<ws>` strictly monotonic `max(cur_rev, target_rev)` ratchet via `global_db.transact_key`) are now serialized across OS processes (`OsFileBackend::lock_write_region` on `.seal_locks/ws_<hash>.lock`) and intra-process threads (reentrant `Mutex + Condvar`), ensuring concurrent writers can never regress `trust:seal_rev::<ws>` to a smaller revision or expose transient unsealed mutations to concurrent readers.
- Eliminated the concurrent first-initialization race in `ensure_trust_anchor_secret` (`crates/libredb-cli/src/security.rs`): first-time `sys::trust_anchor_secret` creation now uses `LibreDb::put_if_absent` (and `vault:v1` -> `vault:v2` upgrades use generation-checked `LibreDb::transact_key`), guaranteeing a single atomic winner (`generation == 1`) so all concurrent processes and threads adopt the identical 32-byte trust anchor secret without overwriting early workspace seals.

## [0.9.8] - 2026-11-11

### Added

- Added `--accept-rollback` to `libredb trust` (`detect_workspace_seal_rollback`, `SEAL_V4_REV_DOMAIN_SEP`, and `compute_workspace_seal_v4_rev` in `crates/libredb-cli/src/security.rs` and `crates/libredb-cli/src/main.rs`) to explicitly separate intentional backup restoration of an older non-empty `.agents/memory.ldb` snapshot from unauthorized historical snapshot replay.
- Added a dedicated `macos` (`macos-latest`) job to `.github/workflows/ci.yml` alongside `linux` and `windows`, exercising `renamex_np(..., RENAME_EXCL)` on APFS, full release tests, neutral plugin installation, kernel benchmarks, hook latency gates, and strict guardrail checks on every push and release tag.

### Fixed

- Removed the `file_len < DATA_REGION_START` early-return bypass inside `LibreDb::sync_from_disk_if_changed` (`crates/libredb-core/src/engine.rs`) so external truncation of an already-open `.ldb` file below `8192` bytes fails closed with `LibreDbError::NoValidSuperblock` instead of silently retaining stale in-memory state.
- Propagated `Result` errors from `check_global_trust_sync`, `open_global_ldb_checked`, and `list_trusted_workspaces` across `crates/libredb-cli/src/security.rs`, `crates/libredb-cli/src/hooks.rs`, `crates/libredb-cli/src/mcp.rs` (evicting cached `OverlayBrain` instances when `customizations.ldb` fails disk sync), and all CLI write/trust/config/guardrail entrypoints in `crates/libredb-cli/src/main.rs`.

### Security

- Closed historical non-empty snapshot rollback attacks on sealed workspaces (`seal_workspace_memory`, `is_workspace_memory_trusted`, `detect_workspace_seal_rollback`, and `PreMutationSealGuard` in `crates/libredb-cli/src/security.rs`, plus `libredb trust` in `crates/libredb-cli/src/main.rs`): workspace seals now authenticate a monotonically advancing per-workspace revision counter inside `HMAC-SHA256` (`hmac-sha256:v4:r<rev>:<64-hex>` under `LibreDB::WorkspaceTrustSeal::v4r\0`) paired with a crash-consistent two-phase commit to `trust:seal_rev::<ws>` in `customizations.ldb` (Phase 1 writes `.agents/memory.ldb` first so mid-commit crashes `proj_rev == global_rev + 1` stay valid without false quarantine, while Phase 2 advances `global_rev` so replaying any older captured non-empty `v4` snapshot `proj_rev < global_rev` fails closed across hooks, `MCP`, `CLI` writes, `libredb trust --if-clean`, and plain `libredb trust` until restored or explicitly accepted with `libredb trust --accept-rollback "<dir>"`).
- Enforced strict fail-closed error handling on `customizations.ldb` disk synchronization and cold-open corruption (`check_global_trust_sync`, `has_config_key_fail_closed`, `ensure_trust_anchor_secret`, `is_workspace_memory_trusted`, `is_workspace_path_authorized`, `PreMutationSealGuard`, and `open_global_ldb_checked` in `crates/libredb-cli/src/security.rs`, `crates/libredb-cli/src/hooks.rs`, and `crates/libredb-cli/src/mcp.rs`): replacing discarded `let _ = gdb.sync_from_disk_if_changed()` calls and silent `Option<Arc<LibreDb>>` fallbacks guarantees that superblock corruption, truncation, or unreadable config records in `customizations.ldb` never fall back to stale in-RAM trust caches, never skip `PreMutationSealGuard`, and never overwrite `sys::trust_anchor_secret`.

## [0.9.7] - 2026-11-11

### Added

- Added `--reinit-lost` to `libredb trust` (`has_prior_workspace_seal_marker` and `is_unsealed_replacement_of_sealed_workspace` in `crates/libredb-cli/src/security.rs` and `crates/libredb-cli/src/main.rs`) to explicitly separate first-time workspace initialization from recovery after deletion or replacement of a previously sealed `.agents/memory.ldb`.

### Fixed

- Gated `seal_workspace_memory` inside `cmd_gitea_init` (`crates/libredb-cli/src/gitea.rs`) on `is_workspace_memory_trusted` and propagated `Result` errors in both `cmd_gitea_init` and `cmd_gitea_sync` instead of discarding them.
- Synchronized external `customizations.ldb` commits in `is_workspace_memory_trusted`, `seal_workspace_memory`, `has_valid_legacy_v3_content_seal`, and cross-version migration helpers via `LibreDb::sync_from_disk_if_changed`, and expanded `modernize_global_db` (`crates/libredb-cli/src/main.rs`) to audit and report previously sealed workspace directories even when `.agents/memory.ldb` has been deleted from disk.

### Security

- Closed the missing/empty replacement bypass on previously sealed workspaces (`is_workspace_memory_trusted`, `seal_workspace_memory`, and `PreMutationSealGuard` in `crates/libredb-cli/src/security.rs`, plus `libredb trust` in `crates/libredb-cli/src/main.rs`): once a workspace records a seal marker (`trust:sealed::<ws>`, `trust:v4_upgraded::<ws>`, or `trust:v3_upgraded::<ws>`, plus `trust:nonempty_sealed::<ws>` once `>= 1` cognitive capsules have been sealed), deleting `.agents/memory.ldb`, replacing it with an empty unsealed `.agents/memory.ldb`, or rolling a populated database back to an older `0`-capsule `v4`-sealed snapshot fails closed across hooks, `MCP`, `CLI` writes, `libredb trust --if-clean`, and plain `libredb trust`, requiring backup restoration or explicit `libredb trust --reinit-lost "<dir>"`.
- Tightened `migrate_workspace_seal_v3_to_v4` (`libredb trust --migrate-v3`) in `crates/libredb-cli/src/security.rs` so that any legacy `v0.9.3` database containing `>= 1` active cognitive capsules requires explicit `--confirm-metadata` (`confirm_unauthenticated_metadata == true`) and surfaces the `created_ns..updated_ns` timestamp span alongside metadata/synapse counts, closing silent adoption of symmetrically patched `created_ns == updated_ns` timestamps on single-capsule `v0.9.3` databases while retaining automatic migration for `0`-capsule `v0.9.3` databases and unconditional rejection of asymmetric `Inode` timestamp or `token_count` tampering.
- Replaced overwriting `fs::rename` in `load_or_create_posix_vault_key_inner_with_hook` (`atomic_rename_noreplace` in `crates/libredb-cli/src/security.rs`) with kernel-atomic non-overwriting rename syscalls (`renameat2(..., RENAME_NOREPLACE)` on Linux, `renamex_np(..., RENAME_EXCL)` on macOS, `MoveFileExW(..., 0)` without `MOVEFILE_REPLACE_EXISTING` on Windows) and fail-closed error handling if unsupported, guaranteeing that even an uncooperative external process creating `.vault.key` without `.vault.key.lock` can never have its keyfile overwritten.

## [0.9.6] - 2026-11-10

### Added

- Added `LibreDb::sync_edges_scoped` (`managed_target_kinds: Option<&[NodeKind]>`) in `crates/libredb-core/src/engine.rs` and explicit `--migrate-v3` / `--confirm-metadata` workspace seal migration (`migrate_workspace_seal_v3_to_v4`, `has_valid_legacy_v3_content_seal`, and `compute_legacy_cognitive_content_digest_v3` in `crates/libredb-cli/src/security.rs` and `crates/libredb-cli/src/main.rs`).

### Fixed

- Scoped `Decision`/`Task` outgoing `EdgeKind::Governs` reconciliation in `index_workspace` (`crates/libredb-cognitive/src/workspace.rs`) via `db.sync_edges_scoped(&active_gov_ids, &[EdgeKind::Governs], Some(&[NodeKind::Symbol]), &gov_out_edges)` so reindexing workspace source files strictly reconciles `Decision/Task -> Symbol` links while preserving learned cognitive `Decision/Task --[Governs]--> Decision/Task/Rule/Fact` synapses and keeping the `v4` workspace trust seal valid without re-sealing.

### Security

- Added verified cross-version `v0.9.3 -> v0.9.6` workspace seal migration (`libredb trust --migrate-v3 [<dir>] [--confirm-metadata]`) and upgraded current workspace seals to `hmac-sha256:v4:<hex>` with a monotonic `trust:v4_upgraded::<ws>` anti-downgrade ratchet (retaining seamless read compatibility for `v0.9.4`/`v0.9.5` `CognitiveContent::v4` seals): unmigrated `v0.9.3` (`CognitiveContent::v3`) databases remain fail-closed at runtime, are accurately identified by `has_valid_legacy_v3_content_seal` in `modernize-global` and `PreMutationSealGuard`, and must pass constant-time legacy `v3` `HMAC-SHA256` verification, hard `Inode` binary structural checks (`token_count`, `generation`, `updated_ns == created_ns` on unlinked capsules), and an explicit `--confirm-metadata` audit whenever `v0.9.3`-unauthenticated metadata or synapses (`SynonymCluster` / `AgentTemplate` / `TaskVerification`, cognitive synapses, `PINNED` non-rules, custom `importance`, or multi-`Fact`/`Decision` ordering) are present.
- Eliminated the non-atomic `OpenOptions::create_new(true)` in-place write fallback in `load_or_create_posix_vault_key_at` (`load_or_create_posix_vault_key_inner` and `PosixVaultInitLock` in `crates/libredb-cli/src/security.rs`): slow-path `.vault.key` initialization now serializes contenders across both threads (`Mutex`) and processes (`.vault.key.lock` via `OsFileBackend`), writes and `sync_all()`-flushes all `32` bytes to a `0600` sibling `.vault.key.init.<pid>.<nonce>` staging file, and publishes it exclusively via `fs::hard_link` or synchronized same-directory `fs::rename` after re-verifying `NotFound` inside the lock, guaranteeing that `.vault.key` is never observable with `< 32` bytes and never left truncated on write/sync failure.

## [0.9.5] - 2026-11-10

### Fixed

- Made initial POSIX `.vault.key` generation in `load_or_create_posix_vault_key_at` (`crates/libredb-cli/src/security.rs`) concurrency-safe and zero-partial-read atomic: new `32`-byte `0600` keys are flushed (`sync_all`) to a unique sibling `.vault.key.init.<pid>.<nonce>` file and linked atomically via `fs::hard_link` (with `create_new(true)` fallback on non-hardlink filesystems), resolving `ErrorKind::AlreadyExists` (`os error 17`) races when parallel threads or processes initialize `~/.gemini/libredb/.vault.key` simultaneously while strictly preserving non-destructive failure on corrupt or symlinked keyfiles.
- Silenced a conditional `#[cfg(not(windows))]` `unused_mut` compiler warning on `ver_opt` in `cmd_gitea_status` (`crates/libredb-cli/src/gitea.rs`) so Linux release and test builds compile with zero warnings.

## [0.9.4] - 2026-11-10

### Fixed

- Normalized `McpServerState::brains` cache keys via `canonical_brain_cache_key` (`crates/libredb-cli/src/mcp.rs` and `canonicalize_with_missing_tail` in `crates/libredb-cli/src/security.rs`) so relative paths (`.agents/memory.ldb`), `..` segments, symlinks, and Windows casing variants always resolve to and evict the exact same cached `OverlayBrain` instance on seal failure or tamper quarantine.
- Separated `Decision`/`Task` outgoing `EdgeKind::Governs` synchronization from `Symbol` `Calls`/`DependsOn`/`CausedBy` synchronization in `index_workspace` (`crates/libredb-cognitive/src/workspace.rs`) so reindexing source files preserves causal `Decision -> Decision` cognitive synapses untouched.

### Security

- Enforced strict fail-closed post-migration sealing in `evaluate_pre_invocation_payload` (`crates/libredb-cli/src/hooks.rs`), `McpServerState::resolve_brain_with_seal_target` (`crates/libredb-cli/src/mcp.rs`), and `record_working_set_edit` (`crates/libredb-cli/src/hooks.rs`), plus monotonic `trust:v3_upgraded::<ws>` `.ldb`-deletion downgrade rejection in `is_workspace_memory_trusted` (`crates/libredb-cli/src/security.rs`): if `seal_workspace_memory` fails after migrating a legacy `.agents/memory.db`, `PreInvocation` emits only the quarantine diagnostic and injects zero project capsules or headers, while `MCP` refuses to cache or serve the unsealed database.
- Expanded `compute_cognitive_content_digest` (`CONTENT_DIGEST_DOMAIN = v4` in `crates/libredb-cli/src/security.rs`, with `PreMutationSealGuard` added to `learn-assoc` and `link` in `crates/libredb-cli/src/main.rs`) across all `13` persistent cognitive capsule kinds to cryptographically authenticate context-selecting metadata (`node_id`, `importance`, `PINNED` flag, `token_count`, `created_ns`, `updated_ns`, `generation`, and active cognitive graph synapses) alongside `kind`, `key`, and `payload`, catching identical-payload `Fact` re-writes and raw binary `.ldb` `updated_ns`/synapse tampering while keeping `WorkingSet`, `Symbol`, `index-workspace`, and `compact` (`--prune`) zero-friction.

## [0.9.3] - 2026-11-10

### Fixed

- Propagated explicit `Result<(), String>` errors from `PreMutationSealGuard::reseal_after_write` (`crates/libredb-cli/src/security.rs`) and `McpServerState::seal_project_db_if_authorized` (`crates/libredb-cli/src/mcp.rs`) across all project-mutating `CLI` commands (`crates/libredb-cli/src/main.rs`) and `MCP` write tools (`libredb_memorize`, `libredb_handoff`, evicting any stale RAM `OverlayBrain` on failure), and surfaced post-migration `seal_workspace_memory` errors explicitly in `run_pre_invocation_hook` (`crates/libredb-cli/src/hooks.rs`), ensuring a failed `hmac-sha256:v3:` seal refresh after a successful write is reported immediately to the caller rather than silently ignored.

## [0.9.2] - 2026-11-10

### Added

- Added `--migrate-v2` and `--if-clean` flags to `libredb trust` (`migrate_workspace_seal_v2_to_v3` in `crates/libredb-cli/src/security.rs` and `crates/libredb-cli/src/main.rs`): `--migrate-v2` explicitly verifies a legacy `v0.9.0` `hmac-sha256:v2:` workspace HMAC against this host's `sys::trust_anchor_secret` (while rejecting downgrade attempts if a `slot:<id>=hmac-sha256:v3:` entry already exists and failed verification) before issuing a content-bound `hmac-sha256:v3:` seal, and `--if-clean` allows plugin installers (`scripts/deploy_plugin.ps1` and `scripts/deploy_plugin.sh`) to seal fresh or already-valid workspaces without ever auto-trusting a modified `.agents/memory.ldb`.

### Fixed

- Narrowed neutral-profile rule cleanup in `modernize_global_db` (`crates/libredb-cli/src/main.rs`) from the prefix wildcard `k.starts_with("rule:global::")` to the exact personal rule key `"rule:global::candid-architectural-pushback"` (plus the `7` exact personal reflex IDs), ensuring custom organization-defined global rules under the `rule:global::*` namespace survive `--profile neutral` upgrades and `Personal -> Neutral` switches untouched.

### Security

- Eliminated post-hoc workspace re-sealing ("trust laundering") across global upgrades, CLI mutations, lifecycle hooks, and `MCP` caching: `modernize_global_db` (`crates/libredb-cli/src/main.rs`) now audits registered workspaces strictly read-only via `is_workspace_memory_trusted` (quarantining and warning on modified or unverified `.agents/memory.ldb` files instead of calling `seal_workspace_memory`), all project-mutating CLI commands (`config set/unset --project`, `batch`, `handoff`, `learn-reflex`, `import-sqlite`, `put`, `deprecate`, `compact`) enforce a pre-mutation `PreMutationSealGuard::verify_before_write` check before touching disk, `run_pre_invocation_hook` (`crates/libredb-cli/src/hooks.rs`) seals strictly when `did_migrate == true`, and `McpServerState::resolve_brain_with_seal_target` (`crates/libredb-cli/src/mcp.rs`) evicts cached RAM `OverlayBrain` instances immediately on seal mismatch.

## [0.9.1] - 2026-11-10

### Added

- Added `--profile neutral|personal` and `--migrate-legacy` flags to `libredb modernize-global` (`crates/libredb-cli/src/main.rs`), `-MigrateLegacy` to `scripts/deploy_plugin.ps1`, `--migrate-legacy` to `scripts/deploy_plugin.sh`, and `install-migrate-legacy` to `Makefile`, decoupling legacy `~/.gemini/database/customizations.db` `SQLite` imports from default enterprise-neutral installations unless explicitly requested.
- Embedded the complete verbatim GNU Affero General Public License v3.0 (`AGPL-3.0`) text beneath the `Commons Clause` License Condition v1.0 header in `LICENSE`, and added hard CI assertions in `.github/workflows/ci.yml` verifying `Active Rules (0)` and `Active Situational Reflexes (3)` on neutral installs alongside upper-bound hook latency gates (`< 5.0 ms` median on Linux, `< 25.0 ms` median on Windows).

### Changed

- Made `modernize_global_db` in `crates/libredb-cli/src/main.rs` 100% developer-neutral by default (`--profile neutral`): neutral installations never seed `rule:global::candid-architectural-pushback` or personal formatting/German/admin/release reflexes, actively remove personal `rule:global::*` capsules, personal `AGENTS.md`, and personal `libredb config` toggles when downgrading an existing `Personal` installation to `Neutral` (while preserving custom corporate rules), and seed only `3` strictly technical engine-safety reflexes (`windows-hooks-cmd-quoting`, `gitea-collision-and-github-guard`, `git-non-acl-safe-dir`).
- Removed silent central `customizations.db` fallback auto-migration from `open_global_ldb_if_exists` and custom `--global <path>` overrides in `crates/libredb-cli/src/hooks.rs` so lifecycle hooks and `MCP` sessions never implicitly import legacy personal `SQLite` data into neutral environments.

### Security

- Added safe read-only `vault:v1:` -> `vault:v2:` POSIX credential migration (`legacy_v1_open_for_migration` and `is_ciphertext_envelope` in `crates/libredb-cli/src/security.rs`) so existing `v0.8.7`/`v0.8.8` `vault:v1:` tokens are decrypted and upgraded to RFC 8439 `ChaCha20-Poly1305` `vault:v2:` without ever treating unknown or cross-platform ciphertexts as plaintext or double-encrypting them, and hardened `load_or_create_posix_vault_key_at` (`create_new(true)`) and `ensure_trust_anchor_secret` so pre-existing `.vault.key` files and trust secrets are never overwritten on decode errors.
- Upgraded `check_mcp_read_path_policy` and `check_tool_write_path_policy_with_base` (`canonicalize_with_missing_tail` and `lexical_normalize_lower` in `crates/libredb-cli/src/security.rs`, wired across `hooks.rs` and `mcp.rs`) to canonicalize symlinks, Windows directory junctions, and `..` segments before policy evaluation, and hardened `collect_source_files` (`crates/libredb-cognitive/src/workspace.rs`) to skip file/directory symlinks and sensitive key/dotenv files (`.env`, `.env.*`, `.pem`, `.p12`, `.pfx`, `.jks`, `.kdbx`, `.vault.key`) during `index-workspace`.
- Upgraded workspace trust anchors from path-only `hmac-sha256:v2:` to content-authenticated `hmac-sha256:v3:` (`compute_cognitive_content_digest` and `compute_workspace_seal_v3` in `crates/libredb-cli/src/security.rs`, refreshed automatically after authorized `MCP` and `CLI` cognitive writes), binding the `HMAC-SHA256` seal to a deterministic `SHA-256` digest over all active cognitive capsules (`Rule`, `Skill`, `Decision`, `Fact`, `Task`, `Handoff`, `Snapshot`, `CompactionCheckpoint`, and `Config`) so offline tampering of `.agents/memory.ldb` invalidates trust immediately while keeping `WorkingSet` and `Symbol` cache updates zero-friction.

## [0.9.0] - 2026-11-10

### Added

- Added polyglot Dependency Injection (`DI`) and interface/trait inheritance resolution (`SymbolContract.supertypes`, `SKELETON_HASH_SEED = 109`, `extract_brace_supertypes`, `extract_python_supertypes`, `EdgeKind::DependsOn`, and `SymbolImpactReport.implementors`) across Java/Quarkus (`implements`/`extends` + `@Inject` interface calls), Angular/TypeScript (`implements` + constructor `DI`), C#/.NET (`:` base/interface lists + C# 12 primary constructors), Python (`Protocol`/`ABC` base classes), Kotlin, C++, Swift, and Rust (`impl Trait for Type`), propagating interface callers (`OrderResource::submitOrder -> OrderApprovalPort::approveOrder -> OrderApprovalService::approveOrder`) into concrete implementation `impact` and `fim` blast-radius slices.
- Added enterprise-neutral installation profiles (`-Profile Neutral|Personal` and `-NoHooks` in `scripts/deploy_plugin.ps1`; `--profile neutral|personal`, `--personal-rules`, and `--no-hooks` in `scripts/deploy_plugin.sh`; `install-personal`, `install-mcp-only`, and `bench` targets in `Makefile`), ensuring default installations never create or inject personal `rules/AGENTS.md` workflow directives onto corporate or evaluation workstations.
- Added automated storage kernel benchmarks (`libredb bench`) and `25`-iteration wall-clock `hook-pre-invocation` / `hook-pre-tool` latency measurements plus neutral-install `AGENTS.md` absence assertions to `.github/workflows/ci.yml` on both `ubuntu-latest` and `windows-latest`.

### Changed

- Made opinionated `PreToolUse` and `git-sync` workflow preferences opt-in via `libredb config` (`hook:subagent_flash_routing`, `hook:exploratory_firewall`, and `guardrail:style_rules` defaulting to `false` on neutral enterprise installs while enabled in `-Profile Personal`), keeping all security, path-protection, and secret-prevention guardrails active unconditionally.
- Updated `ensure_local_git_initialized` and `cmd_gitea_sync` (`git_has_configured_identity` in `crates/libredb-cli/src/gitea.rs`) to preserve the developer's configured Git `user.name` and `user.email` by default unless `git:author_name` / `git:author_email` overrides are explicitly set in `libredb config`.
- Aligned `Cargo.toml` and all six workspace crate manifests (`crates/*/Cargo.toml`) with `LICENSE` (`AGPL-3.0 + Commons Clause`) by replacing `license = "AGPL-3.0-only"` with `license-file = "LICENSE"` (`license-file.workspace = true`) and `repository = "https://github.com/scorpion421/LibreDB"`.

### Security

- Replaced all custom POSIX vault and workspace trust-seal primitives in `crates/libredb-cli/src/security.rs` (removing `xor_keystream` and `FNV-1a`/`SplitMix64` MACs) with standards-compliant RFC 8439 `ChaCha20-Poly1305` `AEAD` (`vault:v2:<nonce-hex>:<ciphertext+poly1305-tag-hex>`, cryptographically authenticating the `96-bit` `nonce`, domain-separated `AAD`, and ciphertext with a `128-bit` `Poly1305` tag alongside Windows `DPAPI`) and RFC 2104 `HMAC-SHA256` (`hmac-sha256:v2:<64-hex>`) for `sys::trust_seals`, hardened POSIX `.vault.key` against symlinks and loose permissions (`0600`), and added `1`-bit nonce, ciphertext, and tag tamper rejection unit tests.

## [0.8.8] - 2026-11-10

### Added

- Added first-class POSIX / Linux / macOS zero-dependency source build and plugin deployment workflow: root `Makefile` (`build`, `build-native`, `test`, `install`, `python`, `guardrail`, `uninstall`, `clean`, `help`), POSIX installer `scripts/deploy_plugin.sh` (atomic `mv -f` hot-swap binary updates, `test_safe_binary_dir` world-writable permission checks, `/bin/sh -c` hook verification, `~/.local/bin` + `~/.gemini` installation, and `modernize-global` + `trust` sealing), `.gitattributes` enforcing `LF` line endings on POSIX scripts and Makefiles, and cross-platform `.github/workflows/ci.yml` (`ubuntu-latest` + `windows-latest`).
- Added pure-Rust Linux network filesystem detection (`is_linux_network_mount` via `/proc/mounts` for `nfs`, `nfs4`, `cifs`, `smb3`, `smbfs`, `fuse.sshfs`, `9p`, `lustre`, `ceph`, and `glusterfs`) and bounded non-blocking `unix_lock::lock_with_timeout` (`file.try_lock()` with `1,500 ms` network / `3,000 ms` local exponential backoff) in `crates/libredb-core/src/io.rs`.
- Added native `Makefile` / `GNUmakefile` / `*.mk` target rule extraction (`extract_makefile_symbols`, `SKELETON_HASH_SEED = 108`) in `crates/libredb-cognitive/src/skeleton.rs` and `crates/libredb-cognitive/src/workspace.rs`.

### Changed

- Configured `default-members` in root `Cargo.toml` to decouple the optional `libredb-py` `cdylib` extension from default `cargo build --release` and `cargo test --release` invocations so Linux, macOS, and Windows hosts compile the full `libredb` CLI and `MCP` server with zero Python interpreter or header requirements (`make python` builds `libredb-py` explicitly).
- Updated `cmd_gitea_status` and `query_service_state` in `crates/libredb-cli/src/gitea.rs` for cross-platform operation (`systemctl is-active` / `--user` probing on Unix, Windows `sc.exe` restricted strictly to `#[cfg(windows)]` loopback services), and extended `is_protected_profile_dir` in `crates/libredb-cli/src/hooks.rs` to guard Unix system hierarchies (`/etc`, `/usr`, `/proc`, `/sys`, `/dev`, `/run`, `/var/tmp`).

## [0.8.7] - 2026-11-10

### Added

- Added zero-dependency OS credential vault (`protect_secret`, `unprotect_secret`, and `is_protected_secret` in `crates/libredb-cli/src/security.rs`) backed by Windows `DPAPI` (`CryptProtectData` / `CryptUnprotectData` + `SystemFunction036` CSPRNG + volatile memory scrubbing) and POSIX `0600` keyfiles, plus `--token-stdin` and `--allow-insecure-http` flags on `libredb gitea-config` with transparent plaintext-to-vault migration in `GiteaConfig::load` and `modernize-global`.
- Added autonomous cryptographic workspace trust anchors (`is_workspace_memory_trusted`, `seal_workspace_memory`, `revoke_workspace_trust`, and `is_git_index_tracking_agents_db` in `crates/libredb-cli/src/security.rs`) exposed via `libredb trust [<dir>] [--revoke] [--list]`, quarantining unsealed or Git-tracked `.agents/memory.*` databases from automatic `PreInvocation` `<SYSTEM_MESSAGE>` hydration and untrusted C `SQLite` deserialization.
- Added universal dynamic configuration (`libredb config <get|set|unset|list> [<key>] [<value>] [--project <dir>]` in `crates/libredb-cli/src/main.rs` and `WorkspaceScanConfig::from_db_and_root` in `crates/libredb-cognitive/src/workspace.rs`) supporting root `.gitignore` directory discovery and runtime overrides (`index:ignore_dirs`, `index:extra_extensions`, `index:max_file_bytes`, `guardrail:secret_prefixes`, `guardrail:protected_paths`, `guardrail:allow_staged_files`, and `gitea_allow_insecure_http`).

### Changed

- Replaced the hardcoded 75-word call-graph stopword list in `crates/libredb-cognitive/src/workspace.rs` with a 100% language-agnostic 3-tier syntactic (`Type::method` vs `.method(` vs bare `func(`) and unsupervised corpus Document-Frequency (`IDF`) call-site classifier (`extract_call_sites`), keeping zero hardcoded language or identifier dictionaries across the codebase.
- Upgraded `scripts/deploy_plugin.ps1` (`Test-SafeBinaryAcl`) to stage non-`%USERPROFILE%` drive hook binaries outside `target\` (`<DriveRoot>\.gemini\libredb\bin\libredb.exe`) only after verifying directory write ACLs exclude broad multi-user principals (`Everyone`, `Users`, `Authenticated Users`, `Domain Users`), preventing both `cargo clean` hook breakage and shared-drive binary hijacking.

### Fixed

- Fixed domain-prefix boundary matching in `GiteaConfig::is_gitea_remote_url` and dynamic loopback port matching (`extract_url_port`) in `crates/libredb-cli/src/gitea.rs` so subdomain prefix lookalikes (`git.corp.example.attacker.example`) never match `git.corp.example` and custom loopback Gitea ports work without hardcoded `:3000` assumptions.
- Fixed `find_matching_brace_end` in `crates/libredb-cognitive/src/skeleton.rs` (`SKELETON_HASH_SEED = 107`) to enforce strict per-character loop progress on `'\...` sequences longer than 10 characters and honor PowerShell/Shell/SQL quote-escaping and `#` / `<# ... #>` comment rules so PowerShell regexes (`'\\(...)'`) and trailing-backslash Windows paths (`"$env:USERPROFILE\bin\"`) never stall or misbalance function braces.

### Security

- Hardened `crates/libredb-cli/src/gitea.rs` against credential exfiltration and Git repository traps: verified `stdin` `protocol` + `host` in `cmd_gitea_credential_helper`, removed `curl --location` redirect auth forwarding, enforced `--proto =https` and zero-disk `-K -` `stdin` piping on `GET`/`DELETE` requests (`FILE_ATTRIBUTE_TEMPORARY` when `stdin` carries a body), blocked non-loopback cleartext `http://` token transmission by default, enforced `.git/info/exclude` (`/.agents/`, `*.tmp.ldb`, `*.credential.xml`) and `is_sensitive_staged_file` checks + `-c core.fsmonitor=false`, and gated `ensure_git_safe_dir` via `is_safe_auto_git_dir` (`CVE-2022-24765`).
- Enforced control-plane and credential path policies (`check_tool_write_path_policy` and `check_mcp_read_path_policy` in `crates/libredb-cli/src/security.rs`) across `PreToolUse` (`hooks.json`, `mcp_config.json`, `.git/hooks/*`, `.git/config`, `.ssh/*`, `credentials/*`) and `libredb-mcp` (`skeleton`, `fim`, `index`, blocking `.env` and credential stores), sanitized `.git/HEAD` branch names in `collect_git_telemetry_line`, and added `-EncodedCommand` obfuscation + 14-family secret-prefix + URL Basic-Auth leak detection in `crates/libredb-cognitive/src/guardrail.rs`.
- Added malformed-file OOM allocation bounds checks in `decode_metadata_frame` (`crates/libredb-core/src/format.rs`) and `read_inode_payload` / `read_coalesced_extents` / `read_overflow_synapses` (`MAX_EXTENT_PAYLOAD_BYTES` + EOF bounds in `crates/libredb-core/src/engine.rs`), plus `PRAGMA trusted_schema = OFF; PRAGMA cell_size_check = ON;` and `validate_safe_ddl_sql` in `crates/libredb-bridge/src/lib.rs`.

## [0.8.6] - 2026-11-10

### Added

- Added container-aware symbol qualification (`SymbolContract.container` and `SymbolContract::qualified_name()` in `crates/libredb-cognitive/src/skeleton.rs`, `SKELETON_HASH_SEED = 106`) across Rust (`impl Type` and `impl Trait for Type`), C++, Java, Kotlin, C#, Python, Go, and Smali, populating Stage A (`by_qualified_name`) and resolving `Self::method` and `self.method(` calls in `crates/libredb-cognitive/src/workspace.rs`.
- Added `LibreDb::sync_edges_for_kinds` in `crates/libredb-core/src/engine.rs` and incremental stale-symbol tombstoning in `crates/libredb-cognitive/src/workspace.rs` so deleted or renamed symbols and removed `Calls` / `Governs` / `CausedBy` synapses are cleanly reconciled on incremental re-indexing.
- Added multi-product `brain` directory discovery (`resolve_brain_conv_dir` across `antigravity`, `antigravity-ide`, and `antigravity-cli`) in `crates/libredb-cli/src/hooks.rs` and `crates/libredb-cli/src/mcp.rs`, space-safe `cmd.exe /c` path quoting in `scripts/deploy_plugin.ps1`, and `Gemini 4 Carbon` to the global model catalog in `AGENTS.md`.

### Changed

- Upgraded `HybridIndex` to `INDEX_FORMAT_VERSION = 4` (`purge_nodes_from_postings` in `crates/libredb-index/src/lib.rs`), purging dead `word_postings` and `ngram_postings` entries whenever Inodes are superseded or updated so `sys::index_snapshot` never accumulates historical posting bloat.
- Upgraded `PreInvocation` context injection in `crates/libredb-cli/src/hooks.rs` from deprecated `ephemeralMessage` to Antigravity 2.0 `{"systemMessage": {"systemMessage": ...}}`, and removed both `WaitMsBeforeAsync` argument rewrites and destructive pre-edit `CRLF`/UTF-8 BOM stripping from `PreToolUse`.

### Fixed

- Fixed `find_matching_brace_end` in `crates/libredb-cognitive/src/skeleton.rs` to track parentheses, `[T; N]` array-type brackets, Rust lifetimes (`'a`), raw strings (`r#"..."#`), character literals, and comments so Rust functions returning fixed-size arrays (`-> [u8; N]`) are never truncated at the array semicolon, and attached file paths to `std::fs::read` errors in `FileSkeleton` and `extract_fim_slice`.
- Fixed `PreToolUse` `CHANGELOG.md` snippet validation (`check_text_guardrails_with_mode` in `crates/libredb-cognitive/src/guardrail.rs`) so partial `edit_file` replacements on `CHANGELOG.md` do not falsely require line-1 `# Changelog` unless writing the full file.
- Fixed a first-touch initialization race in `LibreDb::open_with_backend` (protecting fresh file bootstrap under `IpcWriteGuard` and re-checking `backend.len()`), and hardened `LibreDb::get` and `LibreDb::get_many_coalesced` in `crates/libredb-core/src/engine.rs` to retry via `sync_from_disk_if_changed` on `UnexpectedEof` (`LibreDbError::Io`) without panicking if a cold node was pruned concurrently.
- Fixed `parse_http_response` in `crates/libredb-cli/src/gitea.rs` to skip interim `HTTP/1.1 100 Continue` header frames before decoding status codes and bodies.

### Security

- Eliminated plaintext token exposure on child process command lines (Windows Event 4688 / Sysmon Event ID 1) in `crates/libredb-cli/src/gitea.rs`: `configure_git_command_for_remote` now passes Gitea Basic Auth headers (plus `http.sslBackend=schannel` on Windows for `https://` Gitea remotes) exclusively via `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*` environment variables, and `https_request_via_system_curl` passes `Authorization` headers via a zero-on-drop RAII `-K` config file (`EphemeralCurlConfig`) instead of `-H` CLI arguments.

## [0.8.5] - 2026-11-10

### Added

- Added transparent `https://` Gitea API support (`https_request_via_system_curl` in `crates/libredb-cli/src/gitea.rs`) delegating TLS requests to OS-native `curl` (`C:\Windows\System32\curl.exe` backed by Windows Schannel and the Active Directory GPO Enterprise Root CA store) while keeping zero-dependency `TcpStream` HTTP/1.1 for local `http://` endpoints.
- Added two-stage `EdgeKind::Calls` resolution in `crates/libredb-cognitive/src/workspace.rs` (`extract_qualified_calls` for exact `Type::method` / `Type.method` calls plus `is_trivial_call_stopword` and cross-file ambiguity filtering for bare identifiers), eliminating `~80%` of false-positive call edges caused by generic method names (`new`, `open`, `get`, `write`, `from`, `default`).

### Changed

- Upgraded `win_lock::lock_high_byte` in `crates/libredb-core/src/io.rs` from indefinite kernel blocking to `LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY` with bounded exponential backoff (`1,500 ms` on SMB network shares, `3,000 ms` on local disk), ensuring lifecycle hooks fail open (`TimedOut`) instead of stalling if an SMB OpLock/lease on a mapped network drive (`Q:\`) transiently hangs.

## [0.8.4] - 2026-11-10

### Changed

- Added `$ReleaseExe` (`<workspace>\target\release\libredb.exe`) as the third fallback candidate in `$HookExeCandidates` in `scripts/deploy_plugin.ps1` so `< 2 ms` `PreInvocation` and `PreToolUse` hooks remain active via the project drive (`Q:\...`) even when Enterprise Active Directory `SRP` / `AppLocker` policies block `cmd.exe /c` execution inside `%USERPROFILE%`.
- Updated `run_pre_tool_hook` (`extract_pre_tool_name_and_args` in `crates/libredb-cli/src/hooks.rs`) to unwrap the Antigravity 2.0 nested `{"toolCall": {"name": "...", "args": {...}}}` wrapper alongside flat hook payloads.

## [0.8.3] - 2026-11-10

### Added

- Added automatic `Unblock-File` (`Zone.Identifier` removal) and a live `cmd.exe /c` execution probe in `scripts/deploy_plugin.ps1` before writing `hooks.json`, automatically setting `"enabled": false` when Enterprise Active Directory `AppLocker` or `SRP` policies block `cmd.exe /c` hook execution so `PreToolUse` never aborts tool calls.
- Added `no-hardcoded-hosts-or-domains` (`detect_hardcoded_internal_unc`) in `crates/libredb-cognitive/src/guardrail.rs` to block internal `.local` Active Directory UNC FQDNs in source and test files.

### Changed

- Updated `scripts/deploy_plugin.ps1` to deploy the native `libredb.exe` PE binary directly into `~/.gemini/antigravity/bin/libredb.exe` (and remove any legacy `libredb.cmd` batch wrapper), avoiding Enterprise Active Directory `AppLocker` / `SRP` batch-script blocks in user profile directories and eliminating `cmd.exe` subprocess startup overhead.
- Upgraded `detect_network_path` in `crates/libredb-core/src/io.rs` to detect mapped SMB network drives (`Q:\...` resolving to `\\?\UNC\...`) for SMB-safe `sync_all()` durability without misclassifying local `\\?\C:\...` verbatim paths.

### Fixed

- Fixed `strip_verbatim_prefix` in `crates/libredb-cli/src/gitea.rs` to check `\\?\UNC\` (case-insensitively) and rewrite it to `\\<server>\<share>\...` before falling back to `\\?\`, resolving `os error 267` when `std::fs::canonicalize` resolves a mapped SMB network drive (`Q:\...`) to `\\?\UNC\<server>\<share>\...`.

## [0.8.2] - 2026-11-10

### Changed

- Routed all project-scoped CLI subcommands (`index-workspace`, `skeleton`, `impact`, `fim`, `batch`, `handoff`, `learn-assoc`, `learn-reflex`, and `compact`) in `crates/libredb-cli/src/main.rs` through `open_project_ldb_silent` (`open_or_auto_migrate`), and upgraded `open_or_auto_migrate` in `crates/libredb-bridge/src/lib.rs` to automatically import a sibling `.db` file even if an empty (`total_inodes == 0`) `.ldb` file was previously initialized.
- Added a `60`-second per-file coalescing window and `maybe_auto_compact` call in `record_working_set_edit` (`crates/libredb-cli/src/hooks.rs`) so consecutive `PreToolUse` `edit_file` operations on the same file do not append redundant `WorkingSet` delta commits.

### Fixed

- Tightened `is_protected_profile_dir` and `run_pre_invocation_hook` in `crates/libredb-cli/src/hooks.rs` to block all subdirectories inside `$TEMP` (`low.starts_with(&format!("{temp_trim}\\"))` and `\appdata\local\temp\`) from registering `workspace:<name>` entries in global `customizations.ldb`.

## [0.8.1] - 2026-11-10

### Added

- Added `LibreDb::maybe_auto_compact` in `crates/libredb-core/src/engine.rs` (invoked automatically after `SessionState::save` and `execute_atomic_batch`) so uncompacted delta tails exceeding `1 MiB` (or `512 KiB` with `>= 32` superseded Inodes) self-compact in the background without manual CLI intervention.
- Added `is_compaction_checkpoint_line` in `crates/libredb-cognitive/src/transcript.rs` to parse candidate `transcript.jsonl` JSON lines and verify `"type" == "CHECKPOINT"` (or a `USER_INPUT` summary step) rather than matching raw substrings inside model thinking or `read_file` tool outputs.

### Changed

- Upgraded `compact_with_options(true)` (`libredb compact <db.ldb> --prune`) in `crates/libredb-core/src/engine.rs` and `populate_cognitive_graph` in `crates/libredb-bridge/src/lib.rs` to normalize symbol file paths (`\` -> `/`), use canonical 2-part symbol keys (`{file_path}::{qualified_name}`), and filter out unreferenced R8/ProGuard obfuscated or legacy 3-part line-numbered `NodeKind::Symbol` bloat on `> 500`-symbol tables while keeping `sqlite_mirror::*` 100% lossless prior to `--prune`.
- Upgraded `HybridIndex` (`INDEX_FORMAT_VERSION = 3`) in `crates/libredb-index/src/lib.rs` to retain 100% of `word_postings` across full document bodies while capping body character `3-gram` extraction to the first `16` unique tokens (`len >= 4`, max `12` 3-grams/token), shrinking `sys::index_snapshot` in `customizations.ldb` by over `60%`.
- Decoupled `run_pre_invocation_hook` (`crates/libredb-cli/src/hooks.rs`) from global `customizations.ldb` on routine turns by storing the per-conversation `PreInvocation` deduplication cursor (`sys::pre_inv_dedup::{cid}`) inside `.agents/memory.ldb`, replacing the two `git.exe` subprocesses in `collect_git_telemetry_line` with a pure-Rust `.git/HEAD` and `.git/refs` reader (`< 0.1 ms`), supporting `transcriptPath` in hook payloads, and filtering `| done |`, `| completed |`, `| closed |`, and `| cancelled |` tasks from the `Active Task Board`.

### Fixed

- Fixed `OverlayBrain::pulse` (`crates/libredb-cognitive/src/overlay.rs`) to unconditionally synchronize `last_project_seq` after `SessionState::save` (including when `maybe_auto_compact` advances `commit_seq` by `2`).

## [0.8.0] - 2026-11-10

### Added

- Added native assembly/disassembly (`.asm`, `.s`, `.inc`, `.dis` supporting MASM/NASM/GAS/IDA/Ghidra `PROC .. ENDP`, sections, and non-local labels) and Markdown (`.md`, `.markdown`, `.mdx` ATX `#`..`####` sections ignoring fenced code blocks) contract extractors in `crates/libredb-cognitive/src/skeleton.rs`.
- Added single-transaction multi-file batch skeleton extraction (`FileSkeleton::index_or_get_cached_batch` in `crates/libredb-cognitive/src/skeleton.rs`, `Brain.skeleton_batch` in `crates/libredb-py/src/lib.rs`, and `files: [...]` + session-aware `Zero-Repeat Skeleton` deduplication in `libredb_code` in `crates/libredb-cli/src/mcp.rs`), replacing per-file `fsync` commits with a single `commit_batch`.
- Added `LibreDb::compact_with_options(prune_all_cold: bool)` and `LibreDb::deprecate_nodes` in `crates/libredb-core/src/engine.rs`, exposed via `libredb compact <db.ldb> [--prune]` and `Brain.compact(prune=False)`.

### Changed

- Upgraded `compute_gravity_plan` (`crates/libredb-core/src/gravity.rs`) and `compact_with_options` (`crates/libredb-core/src/engine.rs`) to garbage-collect all superseded system, cache, symbol, and telemetry extents (`sys::index_snapshot`, `session::*`, `skeleton::*`, `Symbol`, `QuotaEvent`, `TranscriptCursor`) and `2+` generation obsolete nodes while retaining `1-hop` `EdgeKind::Supersedes` history for active knowledge capsules (`Rule`, `Skill`, `Decision`, `Fact`, `Task`), and stripping dangling synapses to pruned nodes.
- Added `is_indexable_cognitive_node` and `INDEX_FORMAT_VERSION = 2` in `crates/libredb-index/src/lib.rs` plus `LibreDb::match_active_keys_by_kind` in `crates/libredb-core/src/engine.rs` so non-prose nodes (`Symbol`, `QuotaEvent`, `TranscriptCursor`, `WorkingSet`, `Generic`) no longer bloat the `BM25` + `3-gram` `sys::index_snapshot`.
- Updated `modernize_global_db` (`crates/libredb-cli/src/main.rs`) to purge legacy SQLite `QuotaEvent`, `TranscriptCursor`, and `sqlite_mirror::central` bloat nodes and run `compact_with_options(true)`.

## [0.7.2] - 2026-11-10

### Changed

- Replaced full-table `list_inodes(None, false)` cloning inside `CognitiveEngine::score_candidates_in_ram` (`crates/libredb-cognitive/src/lib.rs`) with `O(1)` `LibreDb::get_inode_meta` (`crates/libredb-core/src/engine.rs`) hash lookups over the `<= 24` lexical seeds and their 2-hop neighbors, and replaced full disk snapshot reloads in `CognitiveEngine::refresh_indices` with in-RAM `HybridIndex::reconcile_in_ram` (`crates/libredb-index/src/lib.rs`) - cutting warm multi-turn `pulse` latency on `54,780`-node databases (`Nova-Launcher`) by `10x` (from `157 ms/turn` down to `5-16 ms/turn`).
- Excluded internal cache and mirror prefixes (`skeleton::`, `session::`, `sqlite_row:`) in `is_internal_system_key` (`crates/libredb-index/src/lib.rs`) and tracked `SessionState::save` sequence increments in `OverlayBrain::pulse` (`crates/libredb-cognitive/src/overlay.rs`) so `FileSkeleton` caching and session state updates never trigger redundant index reconciliations.

## [0.7.1] - 2026-11-10

### Fixed

- Added automatic cross-process `sync_from_disk_if_changed` snapshot reload inside `OverlayBrain::open` (`crates/libredb-cognitive/src/overlay.rs`) and transparent extent-read retry in `LibreDb::get` and `LibreDb::get_many_coalesced` (`crates/libredb-core/src/engine.rs`) when another OS process (such as `libredb modernize-global`) executes `compact_with_gravity()` while `libredb-mcp` holds an older in-memory `SnapshotState`.

## [0.7.0] - 2026-11-10

### Added

- Provider-aware, multi-remote Git and release engine in `crates/libredb-cli/src/gitea.rs` (`libredb git-sync` / `git-release` / `git-init` aliases alongside `gitea-*` with `--remote <name>`, `--all-remotes`, and `--github` flags):
  - Never hijacks or overwrites an existing non-Gitea `origin` remote (`https://github.com/...`, GitLab, or enterprise Git); links local Gitea as a dedicated `gitea` remote when `origin` already points elsewhere.
  - Pre-commit and pre-release SemVer 2.0.0 tag-SHA immutability verification (`resolve_git_tag_commit` vs. `HEAD`), blocking unversioned code modifications onto an already tagged release unless `--allow-unversioned` is explicitly confirmed.
  - Automatic GitHub release and deliverable asset synchronization via `gh release` when pushing to a GitHub remote (`--github` or `--all-remotes`).
- Full 12+ language polyglot contract skeleton parser in `crates/libredb-cognitive/src/skeleton.rs` and centralized `has_project_root_marker` in `crates/libredb-cognitive/src/workspace.rs`:
  - Added dedicated extractors for Android Smali bytecode (`.class`, `.field`, `.method .. .end method`), SQL DDL (`CREATE TABLE/VIEW/FUNCTION/PROCEDURE/TRIGGER/INDEX`), PowerShell (`function`, `filter`, `class`, `enum`), POSIX shell functions, Go receiver methods, and typed C/C++/C#/Java/Kotlin/Dart/Swift class methods.
  - Unified project root detection across `hooks.rs`, `mcp.rs`, and `workspace.rs` covering Android (`apktool.yml`, `AndroidManifest.xml`, `build.gradle(.kts)`), C/C++ (`CMakeLists.txt`, `Makefile`), and .NET (`*.sln`, `*.csproj`).
- Added Keep a Changelog 1.1.0 format and duplicate-version validation (`changelog-duplicate-version`, `keep-a-changelog-format`) and hardcoded secret/private-key leak detection (`no-hardcoded-secrets`) in `crates/libredb-cognitive/src/guardrail.rs`.
- Added live `transcript.jsonl` workspace path inference (`infer_workspace_from_transcript`), `PreToolUse` `invoke_subagent(TypeName="research") -> Model="flash"` quota enforcement, and automatic `CRLF -> LF` / UTF-8 BOM normalization before file edits in `crates/libredb-cli/src/hooks.rs`.
- Codified the permanent candid architectural pushback rule (`rule:global::candid-architectural-pushback` and `reflex::candid-architectural-pushback`) across `AGENTS.md` and `customizations.ldb`.

### Fixed

- Removed the early `if invocation_num > 1 { return }` guard in `run_pre_invocation_hook` (`crates/libredb-cli/src/hooks.rs`) that prevented `sync_transcript_epoch` from detecting mid-session `<CONTEXT_SUMMARY>` (`CHECKPOINT`) compactions when `invocationNum > 1`; per-epoch deduplication is handled exclusively by `dedup_token` (`<workspace>@ep=<epoch>`).

### Security

- Fixed a credential-routing flaw in `crates/libredb-cli/src/gitea.rs` (`GiteaConfig::git_auth_args_for_remote`): transient `Authorization: Basic` Gitea headers are now attached strictly when the target remote URL matches the configured local Gitea host, preventing local Gitea tokens from ever being sent to GitHub or external Git servers.

## [0.6.2] - 2026-11-10

### Fixed

- Updated `scripts/deploy_plugin.ps1` to hot-swap `libredb.exe` via `Install-BinaryHotSafe` (`Move-Item` to `.old`) without terminating the active `libredb-mcp` stdio process, and to run `libredb modernize-global` directly in-place on `customizations.ldb` using `LibreDB`'s IPC writer lock so live MCP sessions never disconnect during upgrades.

## [0.6.1] - 2026-11-10

### Fixed

- Fixed YAML frontmatter parsing in `sync_skill_markdown` (`crates/libredb-cli/src/main.rs`) to support folded and block multi-line `description:` scalars (`>-`, `>`, `|`, `|-`) so `skill:global::libredb` indexes its full summary text instead of the raw scalar marker.
- Updated `PulseResponse::format_compact` in `crates/libredb-cognitive/src/lib.rs` to automatically prefix fired reflex directives with `[REFLEX <id>]: ` when not already prefixed.

## [0.6.0] - 2026-11-10

### Added

- Added CLI rule, skill, and reflex inspection and synchronization subcommands (`libredb list-rules`, `libredb list-skills`, `libredb list-reflexes`, `libredb sync-skill <SKILL.md>`, and `libredb modernize-global`) in `crates/libredb-cli/src/main.rs`.
- Added `libredb modernize-global` to cleanly deprecate legacy `customizations-db` skill capsules in `~/.gemini/libredb/customizations.ldb`, update active `NodeKind::Rule` directives from `skillsdb` to `libredb` (while preserving all `sqlite_row:*` 1:1 audit backups untouched), sync `SKILL.md` (`skill:libredb`), and seed `9` core procedural reflexes (`rust-guardrail-staged`, `windows-hooks-cmd-quoting`, `gitea-collision-and-github-guard`, `semver-changelog-discipline`, `anti-salami-code-slicing`, `windows-soc-admin-audit`, `formatting-and-language-boundary`, `rust-gitea-dist`, and `git-non-acl-safe-dir`).
- Added automatic incremental workspace code-graph refresh before `libredb_code` (`action="impact"` and `action="fim"`) and `libredb gitea-sync` so newly edited files and symbols are immediately reflected in blast-radius callers and governance edges without manual `index-workspace` invocations.

### Changed

- Made `LibreDb::link_batch` in `crates/libredb-core/src/engine.rs` zero-I/O idempotent when all target synapses on a node already exist with identical weights, eliminating redundant delta-envelope commits and `fsync` calls on unchanged graph edges.
- Optimized `index_workspace` in `crates/libredb-cognitive/src/workspace.rs` to skip full source-file identifier re-scanning when `files_reindexed == 0` and call edges are already wired, reducing warm incremental workspace checks to `< 2 ms` with `0` disk writes.
- Updated `scripts/deploy_plugin.ps1` to preserve live additions in `~/.gemini/libredb/customizations.ldb` across redeployments instead of re-importing from frozen `customizations.db` when `customizations.ldb` already exists.

## [0.5.3] - 2026-11-10

### Fixed

- Resolved relative `target` file paths against `cwd` inside `libredb_code` (`skeleton`, `fim`, `index`) in `crates/libredb-cli/src/mcp.rs` so relative workspace paths work identically to absolute paths.
- Added `--version` / `-V` CLI flag support and `--db <path>` flag parsing to `libredb stats` in `crates/libredb-cli/src/main.rs`.
- Added automatic termination of stale `libredb` MCP daemon processes during `scripts/deploy_plugin.ps1` upgrades so newly deployed binaries and open `.ldb` handles refresh immediately.

## [0.5.2] - 2026-11-10

### Fixed

- Fixed PowerShell string quote escaping in `scripts/deploy_plugin.ps1` when seeding the `windows-hooks-cmd-quoting` reflex capsule so automated binary and plugin deployment runs cleanly end-to-end.

## [0.5.1] - 2026-11-10

### Fixed

- Added zero-sidecar inter-process writer synchronization (`LockFileEx` high-offset byte lock on Windows / advisory `flock` on Unix) and automatic superblock reload (`LibreDb::sync_from_disk_if_changed`) across `commit_batch`, `link_batch`, `deprecate_key`, `compact_with_gravity`, and `OverlayBrain::refresh_if_needed`, ensuring concurrent OS processes (`libredb-mcp` daemon + `PreInvocation`/`PreToolUse` hooks + `CLI`) never clobber interleaved commits while keeping `0 .. file_len` `MVCC` reads `100%` lock-free.
- Replaced in-place `Remove-Item` deletion of live `.ldb` files in `scripts/deploy_plugin.ps1` with atomic staging + rename swaps, preventing Windows `NTFS` `DELETE_PENDING` (`os error 5`) errors when upgrading while background handles are open.

## [0.5.0] - 2026-11-10

### Added

- Silent, crash-safe background `SQLite -> LibreDB` auto-porter (`open_or_auto_migrate` in `libredb-bridge`) wired across `MCP` (`libredb-mcp`), lifecycle hooks, `CLI`, and `PyO3`: whenever an existing workspace (`<root>/.agents/memory.db`), chat (`<brain>/<cid>/.agents/memory.db`), or central store (`customizations.db`) is touched for the first time, `LibreDB` imports `100%` of its contents read-only into `.ldb` in the background (`0` bytes altered in `.db`), while brand-new chats and projects operate purely on `.ldb`.
- Complete `19`-table zero-amnesia cognitive hydration in `populate_cognitive_graph`:
  - Preserves `100%` verbatim `SKILL.md` bodies (`skill_full::<name>` + `libredb get-skill`), `runtime_config` (`NodeKind::Config`), `transcript_cursors`, and `quota_ledger` alongside active/historical `rules` and `skill_sections`.
  - Hydrates all `11` project memory tables including `session_snapshots` (chronological `Supersedes` milestone lineage), `fact_history` + `deprecated_at` / `superseded_by` temporal chains, `task_verifications` (`Verifies` synapses), `task_handoffs.context_variables`, `compaction_archive`, `active_working_set` (`Touches` synapses), automatic `Decision -> Governs -> Symbol` synapses, and unlimited `dependency_edges`.
- Pure-Rust binary-safe guardrail engine (`libredb-cognitive::guardrail` / `libredb guardrail check`) enforcing formatting invariants (`no-em-en-dash`, `no-emojis`, `no-vbscript`), SemVer tag immutability, zero-polling, and SOC-compliant remote execution rules in `< 0.5 ms` per file without scanning build binaries.
- Native compiled Rust Antigravity lifecycle hooks (`libredb hook-pre-invocation` and `libredb hook-pre-tool` in `< 2 ms`), replacing `400 ms` Python hook cold-starts while preserving epoch deduplication, `WaitMsBeforeAsync` auto-upgrades, Subagent Firewall checks, and `WorkingSet` tracking.
- Dependency-free native Rust Gitea workflow suite (`gitea-status`, `gitea-config`, `gitea-init`, `gitea-sync`, `gitea-release`, `gitea-credential-helper`) over `std::net::TcpStream` HTTP/1.1 with `[GITEA REPOSITORY COLLISION]` protection, transient Basic auth headers, Keep a Changelog 1.1.0 release syncing, and `multipart/form-data` binary asset uploads.
- Complete standalone Antigravity replacement bundle in `scripts/deploy_plugin.ps1` (`plugin.json`, `mcp_config.json`, `hooks.json`, `rules/AGENTS.md`, `skills/libredb/SKILL.md`, and `PATH` shim) allowing `customizations-db` to be cleanly toggled off for pure single-engine operation.

### Fixed

- Eliminated `O(N^2)` posting-list duplicate scans during bulk `HybridIndex` ingestion in `libredb-index`, accelerating initial index builds on `55,000+`-symbol repositories (`Android`, `Nova-Launcher`) by over an order of magnitude so first-touch hook auto-migration stays well inside the `5 s` hook budget.

## [0.4.0] - 2026-11-09

### Added

- Multi-workspace dynamic `MCP` stdio server (`McpServerState` in `libredb-cli::mcp`) resolving `<workspace>/.agents/memory.ldb` automatically from `cwd` / `target` and caching hot `OverlayBrain` instances per workspace in RAM.
- Consolidated 3-tool `MCP` surface (`libredb_pulse`, `libredb_code`, `libredb_memorize`) reducing per-turn system-prompt tool-schema token overhead by `78%` while retaining legacy tool-name dispatch compatibility.
- Automatic Antigravity `transcript.jsonl` path resolution from `cid` inside `libredb_pulse` for hands-free `/compact` epoch synchronization.
- Automated local deployment script (`scripts/deploy_plugin.ps1`) installing standalone `libredb.exe`, `libredb.pyd`, pre-indexed `customizations.ldb`, and the toggleable Antigravity plugin (`~/.gemini/config/plugins/libredb/`) without modifying `AntiGraviton`.

### Changed

- Refactored `OverlayBrain::pulse` and `CognitiveEngine::score_candidates_in_ram` to perform `BM25`, synapse spreading activation, and `SessionState` (`Zero-Repeat Delta`) deduplication `100%` in RAM before touching disk extents - reducing Turn 2+ deduplicated payload disk reads from `14` down to `0` (`sub-millisecond` warm latency).

## [0.3.0] - 2026-11-09

### Added

- Persistent single-extent inverted index snapshots (`sys::index_snapshot`) with incremental `Inode` generation delta reconciliation in `libredb-index`, cutting cold CLI `pulse` startup by an order of magnitude without re-tokenizing unchanged capsules.
- `OverlayBrain` in `libredb-cognitive::overlay` uniting a read-only global base layer (`customizations.ldb`) and a writable project layer (`memory.ldb`) in a single federated `pulse` with isolated `Zero-Repeat Delta` session namespaces.
- Binary-safe workspace graph engine (`libredb-cognitive::workspace`):
  - `index_workspace` (`libredb index-workspace`) skipping build directories (`target/`, `dist/`, `.venv/`) and `NUL`-byte binaries while extracting `64-bit` hash-cached `FileSkeleton`s.
  - Automatic cross-graph causal synapse wiring (`Caller --[Calls]--> Callee` and `Decision/Task --[Governs]--> Symbol`).
  - `query_symbol_impact` (`libredb impact`) and `extract_fim_slice` (`libredb fim`) combining surgical `[Lstart-Lend]` code slices with blast-radius callers and governing architectural decisions.
- Incremental binary tail `/compact` detector (`sync_transcript_epoch`), atomic multi-entity commits (`execute_atomic_batch` / `libredb batch`), and zero-bloat subagent delegation bundles (`create_subagent_handoff` / `libredb handoff`).
- Native `JSON-RPC 2.0` Model Context Protocol stdio server (`libredb mcp-serve`) keeping `OverlayBrain` hot in RAM for sub-millisecond tool calls with zero process startup overhead.
- Native `PyO3` (`abi3-py312` forward-compatible) Python extension crate (`libredb-py`, `import libredb`) exposing `libredb.Brain` directly in-process to Python `3.12 - 3.14+`.

## [0.2.0] - 2026-11-09

### Added

- `libredb-index`: Language-agnostic information-theoretic search engine combining `BM25` token scoring, unsupervised morphological `BM25` over Unicode character `n-grams` (with zero hardcoded stopword lists, stemmers, or language dictionaries), and persistent Hebbian co-activation concept learning (`reinforce_association` / `libredb learn-assoc`).
- `libredb-cognitive`:
  - `SessionState` (`Zero-Repeat Delta` filter per `(conversation_id, epoch)`) suppressing duplicate context deliveries across multi-turn sessions while automatically re-hydrating mutated generations or post-compaction epochs.
  - Purely data-driven `ReflexEngine` (`learn-reflex`) firing concise situational pitfall guardrails based on detected workspace markers, actions, and error substrings before execution.
  - `FileSkeleton` (`libredb skeleton`) extracting `64-bit` content-hash-cached module boundaries, `[Lstart-Lend]` spans, signatures, and docstrings (`85-98%` token compression over full file reads).
  - Unified one-shot `CognitiveEngine::pulse` (`libredb pulse`) integrating reflexes, hybrid search, 2-hop `Inode` spreading activation, session delta deduplication, and coalesced extent reads within a strict token budget.
- `libredb-bridge`: Lossless 1:1 bidirectional `SQLite <-> LibreDB` migrator and cryptographic bijection verifier (`import-sqlite`, `export-sqlite`, `verify-roundtrip`) supporting all 19 `SkillsDB` relational tables and all 5 `FTS5` virtual tables with zero source modifications.
- Lock-free `list_inodes`, `get_many_coalesced`, and `active_key_for` snapshot helpers in `libredb-core`.

## [0.1.0] - 2026-11-09

### Added

- Initial `libredb-core` storage kernel implementing the single-file `LIBREDB1` (`*.ldb`) binary format with ping-pong `CRC32C`-verified superblocks (`Slot A` and `Slot B`) for sidecar-free crash recovery on local `NVMe` and `SMB` network shares.
- Fixed `128-byte` cache-line-aligned `Inode` records supporting `O(1)` lookup by immutable `NodeId`, inline small payloads (`<= 43 bytes`), `LZ4`-compressed contiguous extents, exact token counts, temporal `Supersedes` chains, and `4` inline typed cognitive synapses (with overflow synapse extents for high-degree hubs).
- Sharded concurrent preparation lanes (`16` independent worker lanes) paired with lock-free `MVCC` snapshot readers using offset-explicit random `pread` / `seek_read` I/O without global read locks.
- Deterministic gravity compaction pass (`compact_with_gravity`) inspired by `ext4` block groups, co-locating strongly linked `Inode` families into contiguous `64 KB` locality zones while demoting superseded historical versions to a cold archive region.
- `libredb-cli` command-line utility (`init`, `put`, `get`, `link`, `neighbors`, `trace`, `compact`, `inspect`, `verify`, `bench`) for inspecting, testing, and benchmarking `.ldb` files.
- Comprehensive verification suite covering binary encoding invariants, `16`-thread concurrent read/write storms, and deterministic mid-write power-loss fault injection (`10,000` simulated crash points).
