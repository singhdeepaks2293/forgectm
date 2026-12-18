//! M3 tests: compliance rule types x vendor fixtures, UNKNOWN matrix
//! (masked/stale/uncollected/unsupported), remediation safety
//! (no secret lines, unverified = not executable, round-trip guard).

use forgectm::compliance;
use forgectm::normalize::{self, Family};
use serde_json::json;

fn ctx() -> compliance::EvalContext {
    compliance::EvalContext {
        supported: true,
        has_backup: true,
        backup_age_secs: 60,
        staleness_ttl_secs: 86400,
        backup_id: Some(1),
        backup_hash: Some("abc123".into()),
        collected_at: Some(1_700_000_000),
    }
}

fn eval(rule: serde_json::Value, config: &str, vendor: &str, os: &str) -> serde_json::Value {
    let norm = normalize::normalize(config, vendor, os);
    compliance::evaluate(&rule, Some(&norm), &ctx())
}

const EOS: &str = "hostname leaf-01\n!\nusername admin secret sha512 $6$saltsalt$TopSecretHashValue\nsnmp-server community S3cretCommunity ro\nbanner motd ^Authorized only^\n!\ninterface Management1\n   ip address 10.20.4.21/24\n!\nline vty 0 4\n   transport input ssh\n!\nntp server 10.20.0.10\n";
const IOSXE: &str =
    "hostname core-01\n!\nline vty 0 4\n transport input telnet ssh\n!\nntp server 10.20.0.99\n";
const JUNOS: &str = "set system host-name edge-01\nset system services ssh\nset system ntp server 10.20.0.10\nset interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\n";

#[test]
fn rule_types_eos() {
    let r = eval(
        json!({"rule_type":"required","pattern":"transport input ssh"}),
        EOS,
        "Arista",
        "EOS",
    );
    assert_eq!(r["state"], "PASS");
    let r = eval(
        json!({"rule_type":"required","pattern":"logging host 10.0.0.5"}),
        EOS,
        "Arista",
        "EOS",
    );
    assert_eq!(r["state"], "FAIL");
    assert_eq!(r["evidence"]["missing_pattern"], "logging host 10.0.0.5");
    let r = eval(
        json!({"rule_type":"forbidden","pattern":"transport input *telnet*"}),
        EOS,
        "Arista",
        "EOS",
    );
    assert_eq!(r["state"], "PASS");
    let r = eval(
        json!({"rule_type":"section_required","section":"line vty","pattern":"transport input ssh"}),
        EOS,
        "Arista",
        "EOS",
    );
    assert_eq!(r["state"], "PASS");
    let r = eval(
        json!({"rule_type":"section_forbidden","section":"interface Management1","pattern":"shutdown"}),
        EOS,
        "Arista",
        "EOS",
    );
    assert_eq!(r["state"], "PASS");
    let r = eval(
        json!({"rule_type":"section_required","section":"router bgp","pattern":"neighbor"}),
        EOS,
        "Arista",
        "EOS",
    );
    assert_eq!(r["state"], "FAIL", "missing section is FAIL with evidence");
    let r = eval(
        json!({"rule_type":"value_equals","value_key":"ntp server","expected_value":"10.20.0.10"}),
        EOS,
        "Arista",
        "EOS",
    );
    assert_eq!(r["state"], "PASS");
    let r = eval(
        json!({"rule_type":"value_equals","value_key":"ntp server","expected_value":"10.20.0.11"}),
        EOS,
        "Arista",
        "EOS",
    );
    assert_eq!(r["state"], "FAIL");
    assert_eq!(r["evidence"]["observed_values"][0], "10.20.0.10");
}

#[test]
fn rule_types_iosxe_and_junos() {
    let r = eval(
        json!({"rule_type":"forbidden","pattern":"transport input *telnet*"}),
        IOSXE,
        "Cisco",
        "IOS-XE",
    );
    assert_eq!(r["state"], "FAIL", "telnet present must FAIL");
    let r = eval(
        json!({"rule_type":"value_equals","value_key":"ntp server","expected_value":"10.20.0.10"}),
        IOSXE,
        "Cisco",
        "IOS-XE",
    );
    assert_eq!(r["state"], "FAIL");
    let r = eval(
        json!({"rule_type":"required","pattern":"set system services ssh"}),
        JUNOS,
        "Juniper",
        "Junos",
    );
    assert_eq!(r["state"], "PASS");
    let r = eval(
        json!({"rule_type":"forbidden","pattern":"set system services telnet"}),
        JUNOS,
        "Juniper",
        "Junos",
    );
    assert_eq!(r["state"], "PASS");
    let r = eval(
        json!({"rule_type":"value_equals","value_key":"set system ntp server","expected_value":"10.20.0.10"}),
        JUNOS,
        "Juniper",
        "Junos",
    );
    assert_eq!(r["state"], "PASS");
    let r = eval(
        json!({"rule_type":"section_required","section":"system","pattern":"set system services ssh"}),
        JUNOS,
        "Juniper",
        "Junos",
    );
    assert_eq!(r["state"], "PASS");
}

#[test]
fn unknown_matrix() {
    let rule = json!({"rule_type":"required","pattern":"ntp server"});
    let norm = normalize::normalize(EOS, "Arista", "EOS");
    // unsupported vendor
    let mut c = ctx();
    c.supported = false;
    assert_eq!(
        compliance::evaluate(&rule, Some(&norm), &c)["state"],
        "UNSUPPORTED"
    );
    // uncollected
    let mut c = ctx();
    c.has_backup = false;
    assert_eq!(compliance::evaluate(&rule, None, &c)["state"], "UNKNOWN");
    // stale
    let mut c = ctx();
    c.backup_age_secs = 90000;
    assert_eq!(
        compliance::evaluate(&rule, Some(&norm), &c)["state"],
        "STALE"
    );
    // empty config
    let empty = normalize::normalize("", "Arista", "EOS");
    assert_eq!(
        compliance::evaluate(&rule, Some(&empty), &ctx())["state"],
        "UNKNOWN"
    );
    // masked value rule: community value cannot be verified
    let r = eval(
        json!({"rule_type":"value_equals","value_key":"snmp-server community","expected_value":"S3cretCommunity"}),
        EOS,
        "Arista",
        "EOS",
    );
    assert_eq!(
        r["state"], "UNKNOWN",
        "masked value must never PASS/FAIL on value"
    );
    assert!(
        !serde_json::to_string(&r)
            .unwrap()
            .contains("S3cretCommunity")
            || r["evidence"]["matched_lines"][0]["line"]
                .as_str()
                .unwrap()
                .contains("<redacted>"),
        "evidence must be redacted"
    );
    // presence-only exception: existence observable
    let r = eval(
        json!({"rule_type":"required","pattern":"snmp-server community","presence_only":true}),
        EOS,
        "Arista",
        "EOS",
    );
    assert_eq!(r["state"], "PASS");
    // banner presence-only; banner value rule UNKNOWN
    let r = eval(
        json!({"rule_type":"required","pattern":"banner *","presence_only":true}),
        EOS,
        "Arista",
        "EOS",
    );
    assert_eq!(r["state"], "PASS");
    let r = eval(
        json!({"rule_type":"required","pattern":"banner motd"}),
        EOS,
        "Arista",
        "EOS",
    );
    assert_eq!(
        r["state"], "UNKNOWN",
        "masked banner content rule is UNKNOWN"
    );
}

#[test]
fn rule_validation_loud() {
    assert!(!compliance::validate_rule(&json!({"name":"x","rule_type":"bogus"})).is_empty());
    assert!(!compliance::validate_rule(
        &json!({"name":"x","rule_type":"section_required","pattern":"y"})
    )
    .is_empty());
    assert!(!compliance::validate_rule(
        &json!({"name":"x","rule_type":"value_equals","value_key":"ntp server"})
    )
    .is_empty());
    assert!(
        !compliance::validate_rule(&json!({
            "name":"x","rule_type":"required","pattern":"snmp-server community MySecretValue ro"
        }))
        .is_empty(),
        "plaintext secret in rule must be refused"
    );
    assert!(compliance::validate_rule(&json!({
        "name":"x","severity":"high","rule_type":"required","pattern":"ntp server"
    }))
    .is_empty());
    for rule in compliance::starter_rules() {
        assert!(
            compliance::validate_rule(&rule).is_empty(),
            "starter rule must validate: {}",
            rule["name"]
        );
    }
}

#[test]
fn selector_applies() {
    let dev = json!({"name":"leaf-01","site":"Pune","country":"IN","role":"leaf",
                     "vendor":"Arista","os_family":"EOS","tags":["prod","dc1"]});
    assert!(compliance::selector_applies(
        &json!({}),
        &dev,
        Some(Family::Eos)
    ));
    assert!(compliance::selector_applies(
        &json!({"site":"Pune","tags":["prod"]}),
        &dev,
        Some(Family::Eos)
    ));
    assert!(!compliance::selector_applies(
        &json!({"site":"London"}),
        &dev,
        Some(Family::Eos)
    ));
    assert!(compliance::selector_applies(
        &json!({"family":"arista-eos"}),
        &dev,
        Some(Family::Eos)
    ));
    assert!(!compliance::selector_applies(
        &json!({"family":"juniper-junos"}),
        &dev,
        Some(Family::Eos)
    ));
}

#[test]
fn remediation_safety() {
    // value mismatch -> safe replace line, advisory not executable
    let rule = json!({"id":1,"name":"ntp","rule_type":"value_equals",
                      "value_key":"ntp server","expected_value":"10.20.0.10","section":""});
    let res = eval(rule.clone(), IOSXE, "Cisco", "IOS-XE");
    let items = compliance::remediation_for_result(&rule, &res, Some(Family::IosXe));
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["line"], "ntp server 10.20.0.10");
    assert_eq!(items[0]["executable"], false);
    // forbidden telnet -> safe removal
    let rule = json!({"id":2,"name":"no-telnet","rule_type":"forbidden",
                      "pattern":"transport input *telnet*","section":""});
    let res = eval(rule.clone(), IOSXE, "Cisco", "IOS-XE");
    let items = compliance::remediation_for_result(&rule, &res, Some(Family::IosXe));
    assert!(items.iter().any(|i| i["action"] == "remove"
        && i["line"]
            .as_str()
            .unwrap()
            .starts_with("no transport input")));
    // secret-bearing required pattern -> guidance only, no line emitted
    let rule = json!({"id":3,"name":"snmp","rule_type":"required",
                      "pattern":"snmp-server community SomeValue ro","section":""});
    let res = json!({"state":"FAIL","evidence":{"matched_lines":[]}});
    let items = compliance::remediation_for_result(&rule, &res, Some(Family::Eos));
    assert!(
        items.iter().all(|i| i["line"].is_null()),
        "no secret line may be emitted: {items:?}"
    );
    assert!(
        !serde_json::to_string(&items).unwrap().contains("SomeValue")
            || items[0]["guidance"].as_str().unwrap().contains("manually")
    );
    // glob pattern missing -> guidance, not a literal glob line
    let rule =
        json!({"id":4,"name":"x","rule_type":"required","pattern":"logging host *","section":""});
    let items = compliance::remediation_for_result(&rule, &res, Some(Family::Eos));
    assert!(items.iter().all(|i| i["line"].is_null()));
    // PASS/UNKNOWN produce no remediation
    for st in ["PASS", "UNKNOWN", "STALE", "UNSUPPORTED"] {
        let res = json!({"state": st, "evidence": {"matched_lines": []}});
        assert!(compliance::remediation_for_result(&rule, &res, Some(Family::Eos)).is_empty());
    }
    // round-trip guard
    assert!(compliance::round_trip_safe("ntp server 10.0.0.1"));
    assert!(!compliance::round_trip_safe("snmp-server community abc ro"));
    assert!(!compliance::round_trip_safe(
        "username admin secret <redacted>"
    ));
    assert!(!compliance::round_trip_safe("banner motd ^hi^"));
    assert!(!compliance::round_trip_safe("interface Ethernet1"));
}

#[test]
fn remediation_from_drift() {
    let diff = json!({"sections":[
        {"section":"global","added":["ntp server 10.20.0.99","snmp-server community <redacted> ro"],
         "removed":["ntp server 10.20.0.10","hostname leaf-01"],"non_diffable":[]}
    ]});
    let items = compliance::remediation_for_drift(&diff, Some(Family::Eos));
    let text = serde_json::to_string(&items).unwrap();
    assert!(text.contains("ntp server 10.20.0.10"));
    assert!(text.contains("no ntp server 10.20.0.99"));
    assert!(
        !text.contains("community"),
        "masked/secret drift lines never emitted"
    );
    assert!(items.iter().all(|i| i["executable"] == false));
}
