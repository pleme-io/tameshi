use std::process::Command;

use chrono::TimeZone;
use tameshi::clock::FixedClock;
use tameshi::hash::Blake3Hash;
use tameshi::heartbeat::{HeartbeatChain, HeartbeatEvent, VerificationOutcome, VerifierIdentity};

fn verifier() -> VerifierIdentity {
    VerifierIdentity::new("engenho", "node-0", "0.0.0")
}

fn resolved_packages(features: &[&str]) -> Vec<String> {
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let mut args = vec![
        "tree",
        "--locked",
        "--manifest-path",
        manifest,
        "--edges",
        "normal",
        "--prefix",
        "none",
        "--format",
        "{p}",
    ];
    args.extend_from_slice(features);
    let output = Command::new(env!("CARGO"))
        .args(&args)
        .output()
        .expect("cargo tree runs");
    assert!(
        output.status.success(),
        "cargo tree {features:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("utf-8 tree")
        .lines()
        .filter_map(|line| line.split_whitespace().next().map(str::to_owned))
        .collect()
}

#[test]
fn a_chain_links_verifies_and_refuses_a_tampered_entry() {
    let chain = HeartbeatChain::new();
    let clock = FixedClock::new(chrono::Utc.with_ymd_and_hms(2026, 12, 2, 0, 0, 0).unwrap());
    let first = chain.append_with_clock(
        verifier(),
        HeartbeatEvent::GateVerification,
        VerificationOutcome::Allowed,
        "ns/Deployment/app",
        Blake3Hash::digest(b"signature"),
        &clock,
    );
    let second = chain.append_with_clock(
        verifier(),
        HeartbeatEvent::AdmissionDecision,
        VerificationOutcome::Denied,
        "ns/Deployment/app",
        Blake3Hash::digest(b"signature"),
        &clock,
    );
    assert_eq!(first.previous_hash, Blake3Hash::from([0u8; 32]));
    assert_eq!(second.previous_hash, first.entry_hash);
    assert_eq!(chain.head_hash(), second.entry_hash);
    assert!(chain.verify_integrity());

    let replay = HeartbeatChain::new();
    replay.append_with_clock(
        verifier(),
        HeartbeatEvent::GateVerification,
        VerificationOutcome::Denied,
        "ns/Deployment/app",
        Blake3Hash::digest(b"signature"),
        &clock,
    );
    assert_ne!(replay.head_hash(), first.entry_hash);
}

#[test]
fn the_heartbeat_feature_alone_resolves_no_frost_and_full_does() {
    let lean = resolved_packages(&["--no-default-features", "--features", "heartbeat"]);
    assert!(lean.iter().any(|name| name == "object_store"));
    for forbidden in ["frost-ed25519", "frost-core", "ed25519-dalek", "curve25519-dalek"] {
        assert!(
            !lean.iter().any(|name| name == forbidden),
            "the heartbeat feature resolves {forbidden}"
        );
    }
    let full = resolved_packages(&[]);
    assert!(full.iter().any(|name| name == "frost-ed25519"));
}
