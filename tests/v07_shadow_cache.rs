use loki::cache::ActionInputs;
use loki::cache::CacheMode;
use loki::cache::CacheStatus;
use loki::cache::ShadowCache;
use loki::cache::action_key;
use std::collections::BTreeMap;
use tempfile::TempDir;

fn base_inputs() -> ActionInputs {
    let mut deps = BTreeMap::new();
    deps.insert("src/helper.py".into(), b"def helper(): return 1\n".to_vec());
    ActionInputs {
        analyzer: "ruff".into(),
        tool_version: "ruff 0.9.1".into(),
        command: vec!["ruff".into(), "check".into(), "--output-format=json".into()],
        policy_bytes: b"line-length = 100\n".to_vec(),
        source_path: "src/app.py".into(),
        source_bytes: b"from helper import helper\nx = helper()\n".to_vec(),
        transitive_inputs: deps,
    }
}

#[test]
fn invalidates_on_every_input_dimension() {
    let base = base_inputs();
    let k_base = action_key(&base);

    let mut changed_src = base.clone();
    changed_src.source_bytes = b"from helper import helper\nx = helper() + 1\n".to_vec();
    assert_ne!(
        k_base,
        action_key(&changed_src),
        "source change must invalidate"
    );

    let mut changed_dep = base.clone();
    changed_dep
        .transitive_inputs
        .insert("src/helper.py".into(), b"def helper(): return 2\n".to_vec());
    assert_ne!(
        k_base,
        action_key(&changed_dep),
        "imported helper change must invalidate"
    );

    let mut changed_policy = base.clone();
    changed_policy.policy_bytes = b"line-length = 88\n".to_vec();
    assert_ne!(
        k_base,
        action_key(&changed_policy),
        "policy change must invalidate"
    );

    let mut changed_ver = base.clone();
    changed_ver.tool_version = "ruff 0.9.2".into();
    assert_ne!(
        k_base,
        action_key(&changed_ver),
        "tool version change must invalidate"
    );

    let mut changed_cmd = base.clone();
    changed_cmd.command.push("--select=E,F".into());
    assert_ne!(
        k_base,
        action_key(&changed_cmd),
        "command change must invalidate"
    );
}

#[test]
fn shadow_hits_and_error_skip() {
    let tmp = TempDir::new().expect("tempdir");
    let inputs = base_inputs();
    let mut cache = ShadowCache::new(CacheMode::Shadow);

    // Timeout / unavailable analyzer error must never be cached.
    let err: Result<_, &str> = cache.run_checked(&inputs, || Err("timeout"));
    assert!(err.is_err());

    // First clean run is a Miss and populates the cache.
    let mut calls = 0usize;
    let r1 = cache
        .run_checked(&inputs, || -> Result<Vec<String>, &str> {
            calls += 1;
            Ok(Vec::new())
        })
        .expect("run 1");
    assert_eq!(r1.status, CacheStatus::Miss);
    assert_eq!(calls, 1);

    // Second identical run in Shadow mode still executes fresh and records ShadowAgree.
    let r2 = cache
        .run_checked(&inputs, || -> Result<Vec<String>, &str> {
            calls += 1;
            Ok(Vec::new())
        })
        .expect("run 2");
    assert_eq!(r2.status, CacheStatus::ShadowAgree);
    assert_eq!(calls, 2);
    assert_eq!(cache.stats.shadow_agreements, 1);
    assert_eq!(cache.stats.stale_passes, 0);

    // Persist and reload in Active mode -> skips fresh run on exact key match.
    cache.save(tmp.path()).expect("save cache");
    let mut active = ShadowCache::load(tmp.path(), CacheMode::Active);
    let r3 = active
        .run_checked(&inputs, || -> Result<Vec<String>, &str> {
            calls += 1;
            Ok(vec!["should not run".into()])
        })
        .expect("active hit");
    assert_eq!(r3.status, CacheStatus::ActiveHit);
    assert_eq!(calls, 2);
}
