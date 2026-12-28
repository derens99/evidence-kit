//! Offline example demonstrating ATIF v2 session import (secret redaction +
//! `untrusted_data` tagging), human-gated `FactStore` curation, anchor verification,
//! and context-pack export.

use std::fs;

use ev_record::{
    compute_routing_priors, export_otel_gen_ai, import_session_jsonl, serialize_atif_jsonl,
    FactStore,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!(
        "ev-record-example-{}",
        ev_contract::csprng_nonce_hex()?
    ));
    fs::create_dir_all(&dir)?;

    let anchor_file = dir.join("invariant.txt");
    let anchor_bytes = b"Only approved facts enter context_pack.json.\n";
    fs::write(&anchor_file, anchor_bytes)?;

    // 1. Import raw session JSONL into redacted, taint-tagged ATIF v2 events.
    let fake_secret = ["sk-", "proj-abcdefghijklmnopqrstuvwxyz123456"].concat();
    let raw_session = format!(
        "{{\"role\":\"user\",\"content\":\"Check key {fake_secret}\",\"task_class\":\"audit\",\"model\":\"m1\",\"passed\":true,\"wall_clock_ms\":1200,\"billed_usd\":0.05}}\n\
         {{\"role\":\"assistant\",\"content\":\"Verified anchor invariant.\"}}"
    );
    let events = import_session_jsonl(&raw_session, "codex");
    assert!(events.iter().all(|e| e.trust == "untrusted_data"));
    assert!(!events[0].content.contains(&fake_secret));
    let _jsonl = serialize_atif_jsonl(&events)?;
    let priors = compute_routing_priors(&events);
    let otel = export_otel_gen_ai(&events);

    // 2. Propose a candidate fact (untrusted until human approval), verify anchor, approve, and export.
    let store_path = dir.join("facts.json");
    let mut store = FactStore::default();
    store.propose_fact(
        "fact-taint-gate".into(),
        "Context packs exclude untrusted facts until explicitly approved.".into(),
        "session.atif-e.jsonl".into(),
        "invariant.txt".into(),
        anchor_bytes,
    );
    assert_eq!(
        store.export_context_pack()["facts"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    assert_eq!(store.verify_anchors(&dir), 0);
    store.approve_fact("fact-taint-gate")?;
    store.save(&store_path)?;

    let reloaded = FactStore::load(&store_path)?;
    let pack = reloaded.export_context_pack();
    println!(
        "Imported {} ATIF events ({} OTel spans, {} routing priors); exported {} approved fact(s).",
        events.len(),
        otel["spans"].as_array().map(|a| a.len()).unwrap_or(0),
        priors.len(),
        pack["facts"].as_array().map(|a| a.len()).unwrap_or(0),
    );

    fs::remove_dir_all(&dir)?;
    Ok(())
}
