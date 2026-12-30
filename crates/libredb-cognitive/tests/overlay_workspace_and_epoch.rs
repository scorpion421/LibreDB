//! Verification suite for `LibreDB v0.3.0`:
//! - Dual-layer `OverlayBrain` (`customizations.ldb` + `memory.ldb`) with cross-layer `Zero-Repeat Delta`,
//! - Binary-safe `index_workspace` + automatic `Calls` & `Decision -> Governs -> Symbol` wiring,
//! - `query_symbol_impact` blast-radius & `extract_fim_slice` surgical edit windows,
//! - Incremental `sync_transcript_epoch` `/compact` detection + `execute_atomic_batch` + `handoff`.

use libredb_cognitive::{
    create_subagent_handoff, execute_atomic_batch, extract_fim_slice, index_workspace,
    query_symbol_impact, sync_transcript_epoch, AtomicBatchSpec, CognitiveEngine, OverlayBrain,
    PulseRequest,
};
use libredb_core::{LibreDb, NodeKind, WriteRequest};
use std::sync::Arc;
use tempfile::tempdir;

#[test]
fn overlay_brain_merges_global_and_project_memory_without_id_collisions() {
    let dir = tempdir().unwrap();
    let global_db = Arc::new(LibreDb::open(dir.path().join("global.ldb")).unwrap());
    let project_db = Arc::new(LibreDb::open(dir.path().join("project.ldb")).unwrap());

    // Both DBs independently allocate `NodeId = 1`! OverlayBrain must isolate their session namespaces.
    let g_id = global_db
        .put(
            WriteRequest::new(
                NodeKind::Rule,
                "Global formatting rule: strictly use standard ASCII hyphens in Gitea release notes. "
                    .repeat(3)
                    .into_bytes(),
            )
            .with_key("global-gitea-fmt")
            .with_importance(220),
        )
        .unwrap();
    assert_eq!(g_id, 1);
    CognitiveEngine::open_db(Arc::clone(&global_db))
        .unwrap()
        .save_index_snapshot()
        .unwrap();

    let p_id = project_db
        .put(
            WriteRequest::new(
                NodeKind::Decision,
                "Project Gitea release target: attach Windows x64 binary into dist/ folder. "
                    .repeat(3)
                    .into_bytes(),
            )
            .with_key("proj-gitea-dist")
            .with_importance(230),
        )
        .unwrap();
    assert_eq!(p_id, 1);
    CognitiveEngine::open_db(Arc::clone(&project_db))
        .unwrap()
        .save_index_snapshot()
        .unwrap();

    let brain = OverlayBrain::open(Some(global_db), project_db).unwrap();

    let mut req = PulseRequest::new("Gitea release binary notes", 800);
    req.conversation_id = Some("overlay-conv-1".to_owned());
    req.epoch = 1;

    // Turn 1: Delivers BOTH `proj::proj-gitea-dist` and `global::global-gitea-fmt` despite both having `node_id == 1`!
    let r1 = brain.pulse(&req).unwrap();
    assert_eq!(r1.capsules.len(), 2);
    assert!(r1
        .capsules
        .iter()
        .any(|c| c.key.as_deref() == Some("proj::proj-gitea-dist")));
    assert!(r1
        .capsules
        .iter()
        .any(|c| c.key.as_deref() == Some("global::global-gitea-fmt")));

    // Turn 2: Both global#1 and proj#1 are suppressed via Zero-Repeat Delta in RAM (`0` I/O reads)!
    let r2 = brain.pulse(&req).unwrap();
    assert!(r2.capsules.is_empty());
    assert_eq!(r2.already_in_context_stubs.len(), 2);
    assert_eq!(r2.coalesced_io_reads, 0, "expected 0 payload disk reads on deduplicated Turn 2");
    assert!(r2.tokens_saved_by_delta > 20);
}

#[test]
fn workspace_indexer_skips_binaries_wires_calls_and_connects_governing_decisions_to_fim() {
    let dir = tempdir().unwrap();
    let src_dir = dir.path().join("src");
    let target_dir = dir.path().join("target");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&target_dir).unwrap();

    // Write a fake binary `.rlib` and an arbitrary file containing NUL bytes to prove binary immunity!
    std::fs::write(target_dir.join("fake.rlib"), b"\x00\xFF\xFEbinary_noise").unwrap();
    std::fs::write(src_dir.join("embedded_blob.rs"), b"fn bad()\x00\x01\x02").unwrap();

    std::fs::write(
        src_dir.join("storage.rs"),
        r#"/// Persists durable block frames with hardware checksums.
pub fn write_durable_frame(buf: &[u8]) -> bool {
    !buf.is_empty()
}
"#,
    )
    .unwrap();

    std::fs::write(
        src_dir.join("service.rs"),
        r#"/// Commits incoming batch records into storage.
pub fn commit_records(payload: &[u8]) -> bool {
    write_durable_frame(payload)
}
"#,
    )
    .unwrap();

    let db = LibreDb::open(dir.path().join("ws.ldb")).unwrap();

    // Record an architectural Decision mentioning `write_durable_frame` BEFORE indexing:
    let batch_spec = AtomicBatchSpec {
        facts: vec![("alignment".to_owned(), "4096".to_owned())],
        decisions: vec![(
            "Frame Durability".to_owned(),
            "Every write_durable_frame call must verify CRC32 before updating superblocks.".to_owned(),
        )],
        tasks: vec![(
            "t1".to_owned(),
            "Audit write_durable_frame error handling".to_owned(),
            "in_progress".to_owned(),
            "high".to_owned(),
        )],
        snapshot: Some("Initial storage service layout.".to_owned()),
        ..Default::default()
    };
    execute_atomic_batch(&db, &batch_spec).unwrap();

    // Index workspace: skips `target/` and NUL-byte `embedded_blob.rs`, indexes 2 Rust files!
    let rep1 = index_workspace(&db, dir.path(), false).unwrap();
    assert_eq!(rep1.files_reindexed, 2);
    assert!(rep1.binary_files_skipped >= 1);
    assert!(rep1.call_synapses_wired >= 1);
    assert!(rep1.governance_synapses_wired >= 2);

    // Second incremental run touches 0 files (`files_unchanged_cached == 2`)!
    let rep2 = index_workspace(&db, dir.path(), false).unwrap();
    assert_eq!(rep2.files_unchanged_cached, 2);
    assert_eq!(rep2.files_reindexed, 0);

    // Query blast-radius impact on `write_durable_frame`: must report `commit_records` as caller
    // AND `"Frame Durability"` Decision as governing invariant!
    let impacts = query_symbol_impact(&db, "write_durable_frame").unwrap();
    assert_eq!(impacts.len(), 1);
    assert!(impacts[0]
        .callers
        .iter()
        .any(|c| c.contains("commit_records")));
    assert!(impacts[0]
        .governing_decisions
        .iter()
        .any(|g| g.contains("Frame Durability")));

    // Surgical FIM slice around `write_durable_frame` embeds both callers and governing decisions!
    let fim = extract_fim_slice(
        &db,
        &src_dir.join("storage.rs"),
        Some("write_durable_frame"),
        None,
        2,
    )
    .unwrap();
    let rendered = fim.format_compact();
    assert!(rendered.contains("Frame Durability"));
    assert!(rendered.contains("commit_records"));
    assert!(rendered.contains("pub fn write_durable_frame"));

    // Verify deterministic subagent handoff generation:
    let (_, handoff_md) =
        create_subagent_handoff(&db, "ho_01", "t1", "Security Auditor", "Verify torn writes")
            .unwrap();
    assert!(handoff_md.contains("Security Auditor"));
    assert!(handoff_md.contains("alignment = 4096"));
    assert!(handoff_md.contains("Frame Durability"));
}

#[test]
fn workspace_indexer_qualifies_impl_methods_resolves_stopword_calls_and_reconciles_deleted_edges() {
    let dir = tempdir().unwrap();
    let src_dir = dir.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();

    std::fs::write(
        src_dir.join("kernel.rs"),
        r#"pub struct KernelStore;

impl KernelStore {
    pub fn open(path: &str) -> Self {
        let _ = path;
        Self
    }

    pub fn encode(&self) -> [u8; 32] {
        [0u8; 32]
    }
}

pub struct HeaderBlock;

impl HeaderBlock {
    pub fn encode(&self) -> [u8; 64] {
        [0u8; 64]
    }
}
"#,
    )
    .unwrap();

    std::fs::write(
        src_dir.join("client.rs"),
        r#"pub fn bootstrap_store() -> [u8; 32] {
    let ks = KernelStore::open("demo.ldb");
    ks.encode()
}

pub fn legacy_helper() -> u32 {
    7
}
"#,
    )
    .unwrap();

    let db = LibreDb::open(dir.path().join("qual.ldb")).unwrap();
    index_workspace(&db, dir.path(), false).unwrap();

    // 1. Both `KernelStore::encode` and `HeaderBlock::encode` coexist without overwriting each other!
    let enc_impacts = query_symbol_impact(&db, "::encode").unwrap();
    assert_eq!(enc_impacts.len(), 2);

    // 2. `KernelStore::open` resolves `bootstrap_store` via Stage A despite `open` being a stopword!
    let open_impacts = query_symbol_impact(&db, "KernelStore::open").unwrap();
    assert_eq!(open_impacts.len(), 1);
    assert_eq!(open_impacts[0].callers.len(), 1);
    assert!(open_impacts[0].callers[0].contains("bootstrap_store"));

    // 3. Remove `KernelStore::open` call from `bootstrap_store` and delete `legacy_helper`:
    // incremental re-index must tombstone `legacy_helper` AND remove the stale `Calls` synapse!
    std::fs::write(
        src_dir.join("client.rs"),
        r#"pub fn bootstrap_store() -> [u8; 32] {
    [1u8; 32]
}
"#,
    )
    .unwrap();

    index_workspace(&db, dir.path(), false).unwrap();
    assert!(
        query_symbol_impact(&db, "legacy_helper").unwrap().is_empty(),
        "deleted symbol must be tombstoned on incremental re-index"
    );
    let open_after = query_symbol_impact(&db, "KernelStore::open").unwrap();
    assert_eq!(open_after.len(), 1);
    assert!(
        open_after[0].callers.is_empty(),
        "removed call edge must be pruned by sync_edges_for_kinds"
    );
}

#[test]
fn transcript_tail_detector_automatically_advances_epoch_on_compaction() {
    let dir = tempdir().unwrap();
    let db = Arc::new(LibreDb::open(dir.path().join("epoch.ldb")).unwrap());
    let transcript = dir.path().join("transcript.jsonl");

    db.put(
        WriteRequest::new(
            NodeKind::Fact,
            b"critical_invariant = never lose context on compact".to_vec(),
        )
        .with_key("critical_invariant"),
    )
    .unwrap();
    CognitiveEngine::open_db(Arc::clone(&db))
        .unwrap()
        .save_index_snapshot()
        .unwrap();

    std::fs::write(
        &transcript,
        "{\"step_index\":1,\"type\":\"USER_INPUT\",\"content\":\"hello\"}\n",
    )
    .unwrap();

    let ep1 = sync_transcript_epoch(&db, "cid-live", &transcript).unwrap();
    assert_eq!(ep1, 1);

    let brain = OverlayBrain::open(None, Arc::clone(&db)).unwrap();
    let mut req = PulseRequest::new("critical invariant", 500);
    req.conversation_id = Some("cid-live".to_owned());
    req.epoch = ep1;

    // Turn 1 delivers full fact; Turn 2 suppresses it (epoch == 1).
    assert_eq!(brain.pulse(&req).unwrap().capsules.len(), 1);
    assert_eq!(brain.pulse(&req).unwrap().capsules.len(), 0);

    // Append a simulated `PLANNER_RESPONSE` mentioning "CHECKPOINT" and the summary tag in thinking/tool output:
    // this MUST NOT trigger a false `/compact` epoch increment!
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&transcript)
        .unwrap();
    let tag = concat!("<CONTEXT", "_SUMMARY>");
    writeln!(
        f,
        "{{\"step_index\":20,\"type\":\"PLANNER_RESPONSE\",\"thinking\":\"Checking \\\"CHECKPOINT\\\" and {tag} in transcript.rs\",\"content\":\"ok\"}}"
    )
    .unwrap();
    drop(f);

    let ep_still_1 = sync_transcript_epoch(&db, "cid-live", &transcript).unwrap();
    assert_eq!(
        ep_still_1, 1,
        "mentions of CHECKPOINT or summary tag inside PLANNER_RESPONSE must not bump epoch"
    );

    // Append a genuine `/compact` CHECKPOINT line to `transcript.jsonl`!
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&transcript)
        .unwrap();
    writeln!(
        f,
        "{{\"step_index\":40,\"type\":\"CHECKPOINT\",\"content\":\"{tag}compacted\"}}"
    )
    .unwrap();
    drop(f);

    // `sync_transcript_epoch` reads ONLY the newly appended bytes, sees CHECKPOINT, and bumps epoch -> 2!
    let ep2 = sync_transcript_epoch(&db, "cid-live", &transcript).unwrap();
    assert_eq!(ep2, 2);

    req.epoch = ep2;
    // Post-compaction `pulse` automatically re-hydrates `critical_invariant`!
    assert_eq!(brain.pulse(&req).unwrap().capsules.len(), 1);
}

#[test]
fn v260_memory_hygiene_ambient_pitfalls_and_guardrail_precision() {
    use libredb_cognitive::{
        check_command_guardrails, check_german_prose_style, consolidate_workspace_memory,
        extract_fim_slices_batch, format_fim_batch_compact, is_ambient_typo_pitfall,
        ErrorPitfallBook, LearnedPitfallEntry, ERROR_PITFALL_BOOK_KEY,
    };
    use libredb_core::EdgeKind;

    let dir = tempdir().unwrap();
    let src_dir = dir.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    let sample_rs = src_dir.join("engine.rs");
    std::fs::write(
        &sample_rs,
        concat!(
            "pub fn read() -> usize {\n    1\n}\n\n",
            "pub fn open() -> usize {\n    2\n}\n\n",
            "pub fn seal_engine_state() -> usize {\n    let x = read();\n    x + open()\n}\n\n",
            "pub fn verify_engine_state() -> usize {\n    seal_engine_state()\n}\n"
        ),
    )
    .unwrap();

    let db = Arc::new(LibreDb::open(dir.path().join("v260_cog.ldb")).unwrap());
    let _ = index_workspace(&db, dir.path(), true).unwrap();

    // 1. Atomic batch: singleton `active_version` consolidation, rolling 5-snapshot window,
    // explicit `deprecate_facts`/`close_tasks`, and word-boundary `Governs` matching!
    let _ = execute_atomic_batch(
        &db,
        &AtomicBatchSpec {
            facts: vec![
                ("current_version".to_owned(), "2.5.4".to_owned()),
                ("project_version".to_owned(), "2.5.5".to_owned()),
                ("obsolete_flag".to_owned(), "old".to_owned()),
            ],
            decisions: vec![(
                "seal_invariants".to_owned(),
                "Always read configuration before calling seal_engine_state to keep open handles safe."
                    .to_owned(),
            )],
            tasks: vec![(
                "t_done".to_owned(),
                "Close me later".to_owned(),
                "in_progress".to_owned(),
                "high".to_owned(),
            )],
            snapshot: Some("Snapshot 1".to_owned()),
            ..Default::default()
        },
    )
    .unwrap();

    for i in 2..=7 {
        let _ = execute_atomic_batch(
            &db,
            &AtomicBatchSpec {
                snapshot: Some(format!("Snapshot {i}")),
                ..Default::default()
            },
        )
        .unwrap();
    }

    let rep2 = execute_atomic_batch(
        &db,
        &AtomicBatchSpec {
            facts: vec![("active_version".to_owned(), "2.6.0".to_owned())],
            deprecate_facts: vec!["obsolete_flag".to_owned()],
            close_tasks: vec!["t_done".to_owned()],
            ..Default::default()
        },
    )
    .unwrap();
    assert!(rep2.deprecated_count >= 2);
    assert!(db.get_by_key(NodeKind::Fact, "active_version").is_ok());
    assert!(
        db.get_by_key(NodeKind::Fact, "current_version").is_err(),
        "Singleton active_version must supersede current_version alias"
    );
    assert!(
        db.get_by_key(NodeKind::Fact, "project_version").is_err(),
        "Singleton active_version must supersede project_version alias"
    );
    assert!(db.get_by_key(NodeKind::Fact, "obsolete_flag").is_err());
    assert!(db.get_by_key(NodeKind::Task, "t_done").is_err());

    let active_snaps = db.list_inodes(Some(NodeKind::Snapshot), false);
    assert!(
        active_snaps.len() <= 5,
        "Rolling snapshot window must cap active snapshots at <= 5, got {}",
        active_snaps.len()
    );
    assert!(db.get_by_key(NodeKind::Snapshot, "latest_snapshot").is_ok());

    // Word-boundary + generic stopword `Governs` matching: `seal_engine_state` MUST be governed,
    // while generic 4-char stopwords `read` and `open` MUST NOT be falsely governed!
    let dec = db.get_by_key(NodeKind::Decision, "seal_invariants").unwrap();
    let governed_ids: Vec<u64> = dec
        .synapses
        .iter()
        .filter(|s| s.kind == EdgeKind::Governs)
        .map(|s| s.target_id)
        .collect();
    let seal_sym = db
        .list_inodes(Some(NodeKind::Symbol), false)
        .into_iter()
        .find(|(_, k, _)| k.as_deref().unwrap_or("").contains("seal_engine_state"))
        .map(|(ino, _, _)| ino.node_id)
        .unwrap();
    let read_sym = db
        .list_inodes(Some(NodeKind::Symbol), false)
        .into_iter()
        .find(|(_, k, _)| k.as_deref().unwrap_or("").ends_with("::read"))
        .map(|(ino, _, _)| ino.node_id)
        .unwrap();
    assert!(
        governed_ids.contains(&seal_sym),
        "Decision mentioning seal_engine_state must govern it"
    );
    assert!(
        !governed_ids.contains(&read_sym),
        "Decision prose word 'read' must not falsely govern symbol ::read"
    );

    // 2. Ambient typo pitfall suppression vs structural pitfall preservation + batch FIM dedup!
    let typo_entry = LearnedPitfallEntry {
        id: "e0425_typo".to_owned(),
        error_code: Some("e0425".to_owned()),
        trigger_tokens: vec!["e0425".to_owned(), "foo_bar".to_owned()],
        action_tokens: vec!["cargo".to_owned()],
        affected_symbols: vec!["src/engine.rs::seal_engine_state".to_owned()],
        resolution_tokens: vec!["foo_bar".to_owned()],
        directive: "Avoid repeat error (error[E0425]: cannot find value foo_bar in this scope): verified fix touched [seal_engine_state]."
            .to_owned(),
        confidence: 0.90,
        occurrences: 1,
        last_learned_ns: 100,
        supersedes: Vec::new(),
    };
    let structural_entry = LearnedPitfallEntry {
        id: "e0382_borrow".to_owned(),
        error_code: Some("e0382".to_owned()),
        trigger_tokens: vec!["e0382".to_owned(), "seal_engine_state".to_owned()],
        action_tokens: vec!["cargo".to_owned()],
        affected_symbols: vec![
            "src/engine.rs::seal_engine_state".to_owned(),
            "src/engine.rs::verify_engine_state".to_owned(),
        ],
        resolution_tokens: vec!["clone".to_owned()],
        directive: "Clone snapshot Arc before dropping lock in seal_engine_state".to_owned(),
        confidence: 0.92,
        occurrences: 1,
        last_learned_ns: 100,
        supersedes: Vec::new(),
    };
    assert!(is_ambient_typo_pitfall(&typo_entry));
    assert!(!is_ambient_typo_pitfall(&structural_entry));

    let mut book = ErrorPitfallBook::default();
    book.pitfalls.insert(typo_entry.id.clone(), typo_entry);
    book.pitfalls
        .insert(structural_entry.id.clone(), structural_entry);
    db.put(
        WriteRequest::new(NodeKind::Generic, serde_json::to_vec(&book).unwrap())
            .with_key(ERROR_PITFALL_BOOK_KEY),
    )
    .unwrap();

    let slices = extract_fim_slices_batch(
        &db,
        &[
            (
                sample_rs.clone(),
                Some("seal_engine_state".to_owned()),
                None,
                2,
            ),
            (
                sample_rs.clone(),
                Some("verify_engine_state".to_owned()),
                None,
                2,
            ),
        ],
    )
    .unwrap();
    let rendered = format_fim_batch_compact(&slices);
    assert!(
        !rendered.contains("cannot find value foo_bar"),
        "One-off E0425 typo pitfall must be suppressed in ambient FIM output: {rendered}"
    );
    assert_eq!(
        rendered
            .matches("Clone snapshot Arc before dropping lock")
            .count(),
        1,
        "Structural pitfall shared across batch FIM slices must be deduplicated once: {rendered}"
    );

    // 3. `consolidate_workspace_memory` prunes the one-off typo pitfall while keeping structural!
    let crep = consolidate_workspace_memory(&db, Some(dir.path())).unwrap();
    assert_eq!(crep.typo_pitfalls_pruned, 1);
    let rec_after = db.get_by_key(NodeKind::Generic, ERROR_PITFALL_BOOK_KEY).unwrap();
    let book_after: ErrorPitfallBook = serde_json::from_slice(&rec_after.payload).unwrap();
    assert!(!book_after.pitfalls.contains_key("e0425_typo"));
    assert!(book_after.pitfalls.contains_key("e0382_borrow"));

    // 4. Guardrail precision: quoted commit message + read-only rg pipeline + English IT prefixes!
    assert!(
        check_command_guardrails(r#"git commit -m "never run git tag -f v1.0.0""#).is_none(),
        "Quoted commit message mentioning git tag -f must not false-positive"
    );
    assert!(
        check_command_guardrails("git tag -f v1.0.0").is_some(),
        "Actual forced SemVer tag command must still be blocked"
    );
    assert!(
        check_command_guardrails(r#"rg ".seal_locks" crates/ | head -n 5"#).is_none(),
        "Read-only rg pipeline searching for .seal_locks string must be allowed"
    );
    assert!(
        check_command_guardrails("cat ~/.gemini/libredb/.vault.key").is_some(),
        "Direct read of .vault.key must still be blocked"
    );
    assert!(
        check_german_prose_style(
            "Wir pr\u{00fc}fen die Rust-Datei, den Token-Kontext und den Batch-Aufruf.",
            "notes.md"
        )
        .is_empty(),
        "ASCII English IT prefixes before German nouns must not trigger Deppenbindestrich"
    );
    assert!(
        !check_german_prose_style(
            "Der Praxis-Test f\u{00fc}r die Token-\u{00d6}konomie.",
            "notes.md"
        )
        .is_empty(),
        "Genuine German Deppenbindestriche must still be caught"
    );
}

#[test]
fn v261_bare_workingset_prune_e0599_eviction_and_cli_noise_filter() {
    use libredb_cognitive::{
        consolidate_workspace_memory, is_ambient_typo_pitfall, is_banal_syntax_error,
        learn_explicit_error_resolution, ErrorPitfallBook, LearnedPitfallEntry,
        ERROR_PITFALL_BOOK_KEY,
    };

    let dir = tempdir().unwrap();
    let src_dir = dir.path().join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(src_dir.join("alive.rs"), "pub fn alive() {}\n").unwrap();

    let db = LibreDb::open(dir.path().join("v261.ldb")).unwrap();

    // 1. Stage 1 banality filter rejects CLI usage, wrong-cwd Cargo.toml, and unused_mut prose noise:
    assert!(is_banal_syntax_error(
        "Error: Unexpected argument 'crates/foo.rs' for 'grep'."
    ));
    assert!(is_banal_syntax_error(
        "error: could not find `Cargo.toml` in `C:\\Program Files\\PowerShell\\7` or any parent directory"
    ));
    assert!(is_banal_syntax_error(
        "error: variable does not need to be mutable"
    ));
    assert!(is_banal_syntax_error(
        "Error: I/O error: Das System kann den angegebenen Pfad nicht finden. (os error 3)"
    ));

    // 2. E0599 `no method named` is classified as an ambient typo pitfall (when occurrences == 1
    // and auto-harvested), and ring-buffer overflow evicts ambient typos BEFORE durable pitfalls:
    let e0599_typo = LearnedPitfallEntry {
        id: "e0599_typo".to_owned(),
        error_code: Some("e0599".to_owned()),
        trigger_tokens: vec!["e0599".to_owned(), "format_compact".to_owned()],
        action_tokens: vec!["cargo".to_owned()],
        affected_symbols: vec!["src/alive.rs::alive".to_owned()],
        resolution_tokens: vec!["render_compact".to_owned()],
        directive:
            "Avoid repeat error (error[E0599]: no method named `format_compact` found for struct `FileSkeleton`): apply verified fix."
                .to_owned(),
        confidence: 0.80,
        occurrences: 1,
        last_learned_ns: 999_999,
        supersedes: Vec::new(),
    };
    assert!(is_ambient_typo_pitfall(&e0599_typo));

    let mut book = ErrorPitfallBook::default();
    for i in 0..127 {
        book.pitfalls.insert(
            format!("e0382_durable_{i:03}"),
            LearnedPitfallEntry {
                id: format!("e0382_durable_{i:03}"),
                error_code: Some("e0382".to_owned()),
                trigger_tokens: vec!["e0382".to_owned()],
                action_tokens: vec!["cargo".to_owned()],
                affected_symbols: vec!["src/alive.rs::alive".to_owned()],
                resolution_tokens: vec!["clone".to_owned()],
                directive: format!("Durable borrow fix #{i}"),
                confidence: 0.78,
                occurrences: 1,
                last_learned_ns: 100 + i as u128,
                supersedes: Vec::new(),
            },
        );
    }
    // Insert 1 newer higher-confidence (0.80, ts=999_999) ambient E0599 typo -> total 128 entries:
    book.pitfalls.insert(e0599_typo.id.clone(), e0599_typo);
    db.put(
        WriteRequest::new(NodeKind::Generic, serde_json::to_vec(&book).unwrap())
            .with_key(ERROR_PITFALL_BOOK_KEY),
    )
    .unwrap();

    // Teaching 129th durable pitfall MUST evict `e0599_typo` first (despite higher conf & newer ts)!
    let _ = learn_explicit_error_resolution(
        &db,
        "error[E0597]: `snap` does not live long enough in alive_guard",
        "Drop lock guard before returning borrowed slice from alive_guard",
        Some("cargo"),
        &["src/alive.rs::alive".to_owned()],
        &[],
    )
    .unwrap();
    let rec_after_evict = db
        .get_by_key(NodeKind::Generic, ERROR_PITFALL_BOOK_KEY)
        .unwrap();
    let book_after_evict: ErrorPitfallBook =
        serde_json::from_slice(&rec_after_evict.payload).unwrap();
    assert_eq!(book_after_evict.pitfalls.len(), 128);
    assert!(
        !book_after_evict.pitfalls.contains_key("e0599_typo"),
        "One-off ambient E0599 typo must be evicted before durable structural pitfalls"
    );
    assert!(book_after_evict.pitfalls.contains_key("e0382_durable_000"));

    // 3. Bare relative path `WorkingSet` entries (`[WorkingSet edits=N] src/deleted_old.rs`) are
    // pruned by `consolidate_workspace_memory` while live files and non-prefixed tasks close cleanly:
    db.put(
        WriteRequest::new(
            NodeKind::WorkingSet,
            b"[WorkingSet edits=4] src/deleted_old.rs".to_vec(),
        )
        .with_key("src/deleted_old.rs"),
    )
    .unwrap();
    db.put(
        WriteRequest::new(
            NodeKind::WorkingSet,
            b"[WorkingSet edits=2] src/alive.rs".to_vec(),
        )
        .with_key("src/alive.rs"),
    )
    .unwrap();
    db.put(
        WriteRequest::new(NodeKind::Task, b"[raw_t1] | in_progress | high".to_vec())
            .with_key("raw_t1"),
    )
    .unwrap();

    let batch_rep = execute_atomic_batch(
        &db,
        &AtomicBatchSpec {
            close_tasks: vec!["raw_t1".to_owned()],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(batch_rep.deprecated_count, 1);
    assert!(db.get_by_key(NodeKind::Task, "raw_t1").is_err());

    let crep = consolidate_workspace_memory(&db, Some(dir.path())).unwrap();
    assert_eq!(
        crep.orphaned_working_set_pruned, 1,
        "Bare deleted file path in WorkingSet must be pruned"
    );
    assert!(db
        .get_by_key(NodeKind::WorkingSet, "src/deleted_old.rs")
        .is_err());
    assert!(db.get_by_key(NodeKind::WorkingSet, "src/alive.rs").is_ok());
}
