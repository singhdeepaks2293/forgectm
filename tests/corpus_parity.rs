//! Compatibility corpus (plan v2 section 7, M1 sign-off gate).
//! Behavioral parity with intent-to-config contracts: loud failure,
//! secrets-by-reference, capability labels, redacted/non-diffable diff.
//! Positive / negative / unsupported / malformed / secret-ref cases.

use forgectm::{capability, render};
use serde_json::json;

#[test]
fn corpus_positive_render_with_layers_and_ipaddr() {
    let vars = json!({"device": {"name": "leaf-01", "mgmt_ip": "10.20.4.21/24"},
                      "ntp_server": "10.20.0.10"});
    let out = render::render_template(
        "hostname {{ device.name }}\n ip {{ device.mgmt_ip | ip_address }} {{ device.mgmt_ip | ip_netmask }}\nntp server {{ ntp_server }}",
        &vars).unwrap();
    assert!(out.text.contains("hostname leaf-01"));
    assert!(out.text.contains("ip 10.20.4.21 255.255.255.0"));
}

#[test]
fn corpus_ipaddr_family() {
    let vars = json!({"net": "10.20.4.0/24"});
    let out = render::render_template(
        "{{ net | ip_network }} {{ net | ip_prefixlen }} {{ net | ip_host(1) }} {{ net | ip_broadcast }} {{ net | ipaddr }}",
        &vars).unwrap();
    assert_eq!(
        out.text,
        "10.20.4.0/24 24 10.20.4.1 10.20.4.255 10.20.4.0/24"
    );
}

#[test]
fn corpus_bad_ip_fails_loudly() {
    assert!(render::render_template("{{ x | ip_address }}", &json!({"x": "not-an-ip"})).is_err());
    assert!(render::render_template("{{ x | ip_host }}", &json!({"x": "10.0.0.0/24"})).is_err());
}

#[test]
fn corpus_missing_variable_fails_loudly() {
    let err = render::render_template("ntp server {{ ntp_server }}", &json!({})).unwrap_err();
    assert_eq!(err[0]["code"], "render_failed");
    let v = render::validate_template("ntp server {{ ntp_server }}", &json!({}));
    assert_eq!(v["missing_variables"], json!(["ntp_server"]));
    assert_eq!(v["valid"], false);
    assert_eq!(v["syntax_valid"], true); // syntax ok != valid
}

#[test]
fn corpus_unsupported_filter_fails_loudly() {
    let err = render::render_template(
        "{{ x | ansible_netcommon_ipaddr }}",
        &json!({"x": "1.2.3.4"}),
    )
    .unwrap_err();
    assert_eq!(err[0]["code"], "unsupported_filter");
}

#[test]
fn corpus_unsupported_extends_fails_loudly() {
    let err = render::render_template("{% extends \"base.j2\" %}hi", &json!({})).unwrap_err();
    assert_eq!(err[0]["code"], "unsupported_syntax");
}

#[test]
fn corpus_malformed_template_fails_loudly() {
    assert!(render::render_template("{% if x %}unclosed", &json!({"x": true})).is_err());
    let v = render::validate_template("{% if x %}unclosed", &json!({"x": true}));
    assert_eq!(v["syntax_valid"], false);
}

#[test]
fn corpus_secret_function_redacted_and_recorded() {
    let out = render::render_template(
        "snmp-server community {{ secret(\"vault://network/snmp/ro\", version=3) }} ro",
        &json!({}),
    )
    .unwrap();
    assert!(out.text.contains("<redacted:vault://network/snmp/ro@v3>"));
    assert_eq!(out.secret_refs.len(), 1);
    assert_eq!(
        out.secret_refs[0]["resolution_status"],
        "reference_only_unresolved_m1"
    );
}

#[test]
fn corpus_unversioned_secret_ref_fails_loudly() {
    assert!(render::render_template("{{ secret(\"vault://x\") }}", &json!({})).is_err());
    let (issues, _) = render::scan_variables(&json!({"k": {"$secret_ref": "vault://x"}}));
    assert_eq!(issues[0]["code"], "unversioned_secret_ref");
}

#[test]
fn corpus_malformed_secret_ref_fails_loudly() {
    assert!(render::render_template("{{ secret(\"not a ref\", version=1) }}", &json!({})).is_err());
    let (issues, _) =
        render::scan_variables(&json!({"k": {"$secret_ref": "no-scheme", "version": 1}}));
    assert_eq!(issues[0]["code"], "invalid_secret_ref");
}

#[test]
fn corpus_secret_ref_object_in_variables() {
    let vars = json!({"community": {"$secret_ref": "vault://network/snmp/ro", "version": 2}});
    let out = render::render_template("community {{ community }}", &vars).unwrap();
    assert!(out.text.contains("<redacted:vault://network/snmp/ro@v2>"));
    assert_eq!(out.secret_refs.len(), 1);
    // stored snapshot is redacted too
    let snap = render::redact_variables(&vars).to_string();
    assert!(snap.contains("<redacted:") && !snap.contains("$secret_ref"));
}

#[test]
fn corpus_plaintext_secret_in_variables_rejected() {
    let (issues, _) = render::scan_variables(&json!({"password": "hunter2hunter2"}));
    assert_eq!(issues[0]["code"], "plaintext_secret");
    assert!(
        render::render_template("x {{ password }}", &json!({"password": "hunter2hunter2"}))
            .is_err()
    );
    let (issues2, _) = render::scan_variables(&json!({"k": "$9$abc123"}));
    assert_eq!(issues2[0]["code"], "plaintext_secret");
}

#[test]
fn corpus_capability_labels_preserved_no_promotion() {
    let m = capability::matrix();
    assert_eq!(m["plugins"].as_object().unwrap().len(), 3);
    let mut states = std::collections::BTreeMap::new();
    for (_, p) in m["plugins"].as_object().unwrap() {
        assert_eq!(p["features"].as_array().unwrap().len(), 21);
        for f in p["features"].as_array().unwrap() {
            *states
                .entry(f["state"].as_str().unwrap().to_string())
                .or_insert(0) += 1;
            // migration must not promote: nothing device_verified
            assert_ne!(f["state"], "device_verified");
        }
    }
    assert_eq!(states["generated"], 30);
    assert_eq!(states["partial"], 19);
    assert_eq!(states["unsupported"], 14);
}

#[test]
fn corpus_capability_unsupported_is_loud() {
    // CoPP unsupported on EOS in source matrix
    let v = capability::check(Some("arista-eos"), "copp");
    assert_eq!(v["state"], "unsupported");
    assert_eq!(v["loud_failure"], true);
    // absent feature = unsupported
    let v2 = capability::check(Some("arista-eos"), "no.such.feature");
    assert_eq!(v2["loud_failure"], true);
    // unknown vendor = UNKNOWN, loud, never supported
    let v3 = capability::check(capability::plugin_for("Acme", "AcmeOS"), "interfaces");
    assert_eq!(v3["state"], "unknown");
    assert_eq!(v3["loud_failure"], true);
}

#[test]
fn corpus_capability_partial_and_generated_distinct() {
    let partial = capability::check(Some("arista-eos"), "system.aaa");
    assert_eq!(partial["state"], "partial");
    assert_eq!(partial["loud_failure"], false);
    let gen = capability::check(Some("arista-eos"), "interfaces");
    assert_eq!(gen["state"], "generated");
    assert_eq!(gen["label"], "generated-not-device-verified");
    let all = capability::check_features("Arista", "EOS", &["interfaces".into(), "copp".into()]);
    assert_eq!(all["capability_validated"], false);
}

#[test]
fn corpus_diff_redacts_and_marks_non_diffable() {
    let baseline = "hostname leaf-01\nsnmp-server community S3cretValue ro\nntp server 10.0.0.99\nusername netops secret 9 $9$hashvalue";
    let intended = "hostname leaf-01\nsnmp-server community <redacted:vault://network/snmp/ro@v3> ro\nntp server 10.20.0.10\nusername netops secret 9 $9$otherhash";
    let d = render::diff_configs(baseline, intended);
    let text = d.to_string();
    assert!(!text.contains("S3cretValue") && !text.contains("hashvalue"));
    assert_eq!(d["added"], 1); // ntp only
    assert_eq!(d["removed"], 1);
    assert!(d["non_diffable_lines"].as_u64().unwrap() >= 2);
}

#[test]
fn corpus_deep_merge_layer_order() {
    let global = json!({"ntp": "10.0.0.1", "dns": {"a": "1", "b": "2"}});
    let site = json!({"ntp": "10.20.0.10", "dns": {"b": "3"}});
    let merged = render::deep_merge(global, site);
    assert_eq!(merged["ntp"], "10.20.0.10");
    assert_eq!(merged["dns"], json!({"a": "1", "b": "3"}));
}

#[test]
fn corpus_loops_conditionals_default_filter() {
    let vars = json!({"vlans": [10, 20], "banner": null});
    let out = render::render_template(
        "{% for v in vlans %}vlan {{ v }}\n{% endfor %}banner {{ banner | default('authorized only', true) }}",
        &vars).unwrap();
    assert!(out.text.contains("vlan 10") && out.text.contains("vlan 20"));
    assert!(out.text.contains("authorized only"));
}
