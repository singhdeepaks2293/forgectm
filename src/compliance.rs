//! Compliance rules + advisory remediation (M3, plan v2 P0 #3/#6).
//!
//! Evaluation runs over the M2 normalized config. States are
//! PASS / FAIL / UNKNOWN / STALE / UNSUPPORTED (WAIVED is an overlay
//! applied from an active waiver, never stored as PASS). UNKNOWN is
//! the answer for: no collection, incomplete/empty config, masked
//! value regions, and anything the fixture-tested parser cannot
//! honestly judge. Parsers remain `simulated_fixture_tested`: line,
//! section and value rules below are the fixture-verified scope;
//! nothing here is device-verified.
//!
//! Remediation is ADVISORY ONLY in M3: plans are generated, hashed,
//! diffed and exported — there is no execution path. Lines are only
//! emitted where the parser can safely round-trip them, secret or
//! masked lines are never emitted, and because no vendor parser is
//! device-verified yet every plan is labelled not-executable.

use crate::normalize::{Family, Normalized};
use crate::render;
use serde_json::{json, Value};

pub const SEVERITIES: [&str; 4] = ["critical", "high", "medium", "low"];
pub const RULE_TYPES: [&str; 5] = [
    "required",
    "forbidden",
    "section_required",
    "section_forbidden",
    "value_equals",
];

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").trim().to_string()
}

/// Glob match (`*` wildcard), case-insensitive. A pattern without `*`
/// is a substring match; with `*` it must match the whole (trimmed)
/// line, which is how operators write `transport input *telnet*`.
pub fn pattern_matches(pattern: &str, line: &str) -> bool {
    let pat = pattern.trim().to_lowercase();
    let text = line.trim().to_lowercase();
    if pat.is_empty() {
        return false;
    }
    if !pat.contains('*') {
        return text.contains(&pat);
    }
    // classic wildcard DP
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (n, m) = (p.len(), t.len());
    let mut dp = vec![vec![false; m + 1]; n + 1];
    dp[0][0] = true;
    for i in 1..=n {
        if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=n {
        for j in 1..=m {
            dp[i][j] = if p[i - 1] == '*' {
                dp[i - 1][j] || dp[i][j - 1]
            } else {
                dp[i - 1][j - 1] && p[i - 1] == t[j - 1]
            };
        }
    }
    dp[n][m]
}

/// Validate a rule definition. Returns structured issues (loud failure).
pub fn validate_rule(body: &Value) -> Vec<Value> {
    let mut issues = vec![];
    let mut issue = |field: &str, message: &str| {
        issues.push(json!({"field": field, "message": message}));
    };
    if s(body, "name").is_empty() {
        issue("name", "rule name required");
    }
    let severity = s(body, "severity");
    if !severity.is_empty() && !SEVERITIES.contains(&severity.as_str()) {
        issue("severity", "severity must be critical|high|medium|low");
    }
    let rule_type = s(body, "rule_type");
    if !RULE_TYPES.contains(&rule_type.as_str()) {
        issue(
            "rule_type",
            "rule_type must be required|forbidden|section_required|section_forbidden|value_equals",
        );
        return issues;
    }
    let pattern = s(body, "pattern");
    match rule_type.as_str() {
        "value_equals" => {
            if s(body, "value_key").is_empty() {
                issue(
                    "value_key",
                    "value_equals requires value_key (e.g. \"ntp server\")",
                );
            }
            if s(body, "expected_value").is_empty() {
                issue("expected_value", "value_equals requires expected_value");
            }
        }
        _ => {
            if pattern.is_empty() {
                issue("pattern", "pattern required (substring, or glob with *)");
            }
        }
    }
    if rule_type.starts_with("section_") && s(body, "section").is_empty() {
        issue("section", "section_* rules require a section pattern");
    }
    // A rule must never embed a plaintext secret value: it would be
    // stored, returned by the API and exported. Reference presence
    // only (presence_only) for secret-bearing lines.
    for field in ["pattern", "expected_value", "value_key"] {
        let v = s(body, field);
        if !v.is_empty()
            && render::is_non_diffable_line(&v)
            && !v.contains("<redacted")
            && v.split_whitespace().count() > 2
            && !body["presence_only"].as_bool().unwrap_or(false)
        {
            issue(
                field,
                "looks like a plaintext secret value; rules store patterns only — use presence_only for secret-bearing lines",
            );
        }
    }
    if let Some(sel) = body.get("selector") {
        if !sel.is_object() {
            issue("selector", "selector must be an object");
        }
    }
    issues
}

/// Does a rule selector apply to this device? Empty selector = all.
/// Keys: vendor, os_family, family (arista-eos|cisco-ios-xe|juniper-junos),
/// site, country, role, device (name), tags (all must be present).
pub fn selector_applies(selector: &Value, device: &Value, family: Option<Family>) -> bool {
    for key in ["site", "country", "role", "vendor", "os_family"] {
        if let Some(want) = selector[key].as_str() {
            if !want.is_empty()
                && !device[key]
                    .as_str()
                    .unwrap_or("")
                    .eq_ignore_ascii_case(want)
            {
                return false;
            }
        }
    }
    if let Some(want) = selector["family"].as_str() {
        if !want.is_empty() && family.map(|f| f.label()) != Some(want) {
            return false;
        }
    }
    if let Some(name) = selector["device"].as_str() {
        if !name.is_empty() && device["name"].as_str().unwrap_or("") != name {
            return false;
        }
    }
    if let Some(tags) = selector["tags"].as_array() {
        let have: Vec<String> = device["tags"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .iter()
            .filter_map(|t| t.as_str().map(|x| x.to_string()))
            .collect();
        for t in tags {
            if let Some(t) = t.as_str() {
                if !have.iter().any(|h| h.eq_ignore_ascii_case(t)) {
                    return false;
                }
            }
        }
    }
    true
}

pub struct EvalContext {
    pub supported: bool,
    pub has_backup: bool,
    pub backup_age_secs: i64,
    pub staleness_ttl_secs: i64,
    pub backup_id: Option<i64>,
    pub backup_hash: Option<String>,
    pub collected_at: Option<i64>,
}

/// Evaluate one rule against one device's normalized config.
/// Returns {state, reason, evidence{...}} — evidence lines are the
/// redacted normalized forms only.
pub fn evaluate(rule: &Value, norm: Option<&Normalized>, ctx: &EvalContext) -> Value {
    let evidence = |matched: Vec<Value>, extra: Value| {
        let mut e = json!({
            "matched_lines": matched,
            "masked_regions": norm.map(|n| n.masked_regions).unwrap_or(0),
            "backup_id": ctx.backup_id,
            "backup_hash": ctx.backup_hash,
            "collected_at": ctx.collected_at,
            "parser_label": if ctx.supported { crate::normalize::PARSER_LABEL } else { "unsupported" },
        });
        if let (Some(obj), Some(x)) = (e.as_object_mut(), extra.as_object()) {
            for (k, v) in x {
                obj.insert(k.clone(), v.clone());
            }
        }
        e
    };
    let result = |state: &str, reason: String, ev: Value| json!({"state": state, "reason": reason, "evidence": ev});
    if !ctx.supported {
        return result(
            "UNSUPPORTED",
            "vendor/OS has no allowlisted collection command or parser; no compliance verdict claimed".into(),
            evidence(vec![], json!({})),
        );
    }
    if !ctx.has_backup {
        return result(
            "UNKNOWN",
            "not collected (collection is default-off; enable per device) — UNKNOWN, never compliant".into(),
            evidence(vec![], json!({})),
        );
    }
    if ctx.backup_age_secs > ctx.staleness_ttl_secs {
        return result(
            "STALE",
            format!(
                "last successful collection is {}s old, beyond staleness TTL {}s",
                ctx.backup_age_secs, ctx.staleness_ttl_secs
            ),
            evidence(vec![], json!({})),
        );
    }
    let Some(norm) = norm else {
        return result(
            "UNKNOWN",
            "collected config could not be read/normalized; no verdict claimed".into(),
            evidence(vec![], json!({})),
        );
    };
    if norm.lines.is_empty() {
        return result(
            "UNKNOWN",
            "collected config is empty/incomplete; no verdict claimed".into(),
            evidence(vec![], json!({})),
        );
    }

    let rule_type = s(rule, "rule_type");
    let pattern = s(rule, "pattern");
    let section_pat = s(rule, "section");
    let presence_only = rule["presence_only"].as_bool().unwrap_or(false);

    let in_section =
        |section: &str| section_pat.is_empty() || pattern_matches(&section_pat, section);
    let matched: Vec<&crate::normalize::NormLine> = match rule_type.as_str() {
        "value_equals" => {
            let key = s(rule, "value_key").to_lowercase();
            norm.lines
                .iter()
                .filter(|l| {
                    let t = l.text.trim().to_lowercase();
                    t == key
                        || t.starts_with(&format!("{key} "))
                        || t.starts_with(&format!("{key}="))
                })
                .collect()
        }
        _ => norm
            .lines
            .iter()
            .filter(|l| {
                (!rule_type.starts_with("section_") || in_section(&l.section))
                    && pattern_matches(&pattern, &l.text)
            })
            .collect(),
    };
    let matched_json: Vec<Value> = matched
        .iter()
        .take(20)
        .map(|l| json!({"section": l.section, "line": l.text.trim(), "masked": l.masked}))
        .collect();
    let any_masked = matched.iter().any(|l| l.masked);
    let section_exists =
        section_pat.is_empty() || norm.lines.iter().any(|l| in_section(&l.section));

    // Masked-region value judgement is UNKNOWN: masking both sides
    // would make them trivially "equal". Presence-only rules are the
    // explicit exception — existence is observable, value is not.
    if any_masked && !presence_only {
        return result(
            "UNKNOWN",
            "matching line(s) are masked (secret/volatile); value cannot be verified — UNKNOWN, never PASS".into(),
            evidence(matched_json, json!({"masked_match": true})),
        );
    }

    match rule_type.as_str() {
        "required" | "section_required" => {
            if !matched.is_empty() {
                result(
                    "PASS",
                    format!("required pattern present ({} match(es))", matched.len()),
                    evidence(matched_json, json!({})),
                )
            } else if rule_type == "section_required" && !section_exists {
                result(
                    "FAIL",
                    format!("section '{section_pat}' not present, so required pattern cannot be present"),
                    evidence(vec![], json!({"missing_pattern": pattern, "missing_section": section_pat})),
                )
            } else {
                result(
                    "FAIL",
                    "required pattern not found in collected config".into(),
                    evidence(
                        vec![],
                        json!({"missing_pattern": pattern, "section": section_pat}),
                    ),
                )
            }
        }
        "forbidden" | "section_forbidden" => {
            if matched.is_empty() {
                result(
                    "PASS",
                    "forbidden pattern absent".into(),
                    evidence(vec![], json!({})),
                )
            } else {
                result(
                    "FAIL",
                    format!("forbidden pattern present ({} match(es))", matched.len()),
                    evidence(matched_json, json!({})),
                )
            }
        }
        "value_equals" => {
            let key = s(rule, "value_key");
            let expected = s(rule, "expected_value");
            if matched.is_empty() {
                return result(
                    "FAIL",
                    format!("'{key}' not present; expected '{key} {expected}'"),
                    evidence(
                        vec![],
                        json!({"missing_pattern": format!("{key} {expected}")}),
                    ),
                );
            }
            let values: Vec<String> = matched
                .iter()
                .map(|l| {
                    l.text
                        .trim()
                        .get(key.len()..)
                        .unwrap_or("")
                        .trim()
                        .trim_start_matches('=')
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_string()
                })
                .collect();
            if values.iter().any(|v| v.eq_ignore_ascii_case(&expected)) {
                result(
                    "PASS",
                    format!("'{key}' = '{expected}' present"),
                    evidence(matched_json, json!({"observed_values": values})),
                )
            } else {
                result(
                    "FAIL",
                    format!("'{key}' is '{}', expected '{expected}'", values.join(", ")),
                    evidence(
                        matched_json,
                        json!({"observed_values": values, "expected_value": expected}),
                    ),
                )
            }
        }
        _ => result(
            "UNKNOWN",
            format!("unknown rule_type '{rule_type}'; no verdict claimed"),
            evidence(vec![], json!({})),
        ),
    }
}

/// Round-trip safety guard for advisory remediation lines. Only
/// concrete, non-secret, known command forms may be emitted as
/// lines; everything else becomes guidance text. Even emitted lines
/// are advisory (no parser is device-verified yet).
pub fn round_trip_safe(line: &str) -> bool {
    let t = line.trim().to_lowercase();
    if t.is_empty()
        || t.contains('*')
        || t.contains("<redacted")
        || t.contains("<masked")
        || render::is_non_diffable_line(&t)
    {
        return false;
    }
    const SAFE_PREFIXES: [&str; 16] = [
        "ntp server ",
        "no ntp server ",
        "set system ntp server ",
        "delete system ntp server ",
        "hostname ",
        "set system host-name ",
        "transport input ",
        "no transport input ",
        "set system services ssh",
        "delete system services telnet",
        "logging host ",
        "no logging host ",
        "set system syslog host ",
        "ip domain-name ",
        "domain-name ",
        "service timestamps ",
    ];
    SAFE_PREFIXES.iter().any(|p| t.starts_with(p))
}

fn negation_for(line: &str, family: Option<Family>) -> Option<String> {
    let t = line.trim();
    let low = t.to_lowercase();
    match family {
        Some(Family::Junos) => {
            if let Some(rest) = low.strip_prefix("set ") {
                let candidate = format!("delete {rest}");
                if round_trip_safe(&candidate) {
                    return Some(candidate);
                }
            }
            None
        }
        Some(_) => {
            let candidate = format!("no {t}");
            if round_trip_safe(&candidate) {
                Some(candidate)
            } else {
                None
            }
        }
        None => None,
    }
}

/// Build advisory remediation items from one FAIL result (+ its rule).
/// Returns items: {action: add|remove|replace|guidance, section,
/// line (null for guidance), guidance, rule_id, executable:false}.
pub fn remediation_for_result(rule: &Value, result: &Value, family: Option<Family>) -> Vec<Value> {
    let mut items = vec![];
    if result["state"].as_str() != Some("FAIL") {
        return items;
    }
    let rule_type = s(rule, "rule_type");
    let section = s(rule, "section");
    let guidance = |items: &mut Vec<Value>, text: String| {
        items.push(json!({
            "action": "guidance", "section": section, "line": Value::Null,
            "guidance": text, "rule_id": rule["id"], "rule_name": rule["name"],
            "executable": false,
        }));
    };
    match rule_type.as_str() {
        "required" | "section_required" => {
            let pattern = s(rule, "pattern");
            if round_trip_safe(&pattern) {
                items.push(json!({
                    "action": "add", "section": section, "line": pattern,
                    "guidance": "add the required line (advisory; review in context before any M4 push)",
                    "rule_id": rule["id"], "rule_name": rule["name"], "executable": false,
                }));
            } else {
                guidance(
                    &mut items,
                    format!(
                        "required pattern '{pattern}' is missing; no round-trip-safe line can be generated automatically — add it manually per vendor docs"
                    ),
                );
            }
        }
        "forbidden" | "section_forbidden" => {
            let matched = result["evidence"]["matched_lines"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            if matched.is_empty() {
                guidance(&mut items, "forbidden pattern reported present without evidence lines; investigate manually".into());
            }
            for m in matched {
                let line = m["line"].as_str().unwrap_or("");
                match negation_for(line, family) {
                    Some(neg) => items.push(json!({
                        "action": "remove",
                        "section": m["section"].as_str().unwrap_or(""),
                        "line": neg,
                        "guidance": format!("remove forbidden line '{line}' (advisory)"),
                        "rule_id": rule["id"], "rule_name": rule["name"], "executable": false,
                    })),
                    None => guidance(
                        &mut items,
                        format!(
                            "forbidden line '{line}' present; no round-trip-safe removal line — remove manually per vendor docs"
                        ),
                    ),
                }
            }
        }
        "value_equals" => {
            let candidate = format!("{} {}", s(rule, "value_key"), s(rule, "expected_value"));
            if round_trip_safe(&candidate) {
                items.push(json!({
                    "action": "replace", "section": section, "line": candidate,
                    "guidance": "set the expected value; remove superseded value lines manually if the vendor keeps both (advisory)",
                    "rule_id": rule["id"], "rule_name": rule["name"], "executable": false,
                }));
            } else {
                guidance(
                    &mut items,
                    format!("set '{candidate}' manually; not round-trip-safe to generate"),
                );
            }
        }
        _ => guidance(&mut items, "investigate manually; unknown rule type".into()),
    }
    items
}

/// Advisory items from a drift diff (intended vs actual).
/// removed = intended line missing on device -> add;
/// added = device line not in intended -> remove (safe forms only).
pub fn remediation_for_drift(diff: &Value, family: Option<Family>) -> Vec<Value> {
    let mut items = vec![];
    for sec in diff["sections"].as_array().cloned().unwrap_or_default() {
        let section = sec["section"].as_str().unwrap_or("");
        for line in sec["removed"].as_array().cloned().unwrap_or_default() {
            let line = line.as_str().unwrap_or("").trim();
            if round_trip_safe(line) {
                items.push(json!({
                    "action": "add", "section": section, "line": line,
                    "guidance": "intended line missing on device (drift, advisory)",
                    "rule_id": Value::Null, "rule_name": "drift", "executable": false,
                }));
            }
        }
        for line in sec["added"].as_array().cloned().unwrap_or_default() {
            let line = line.as_str().unwrap_or("").trim();
            if let Some(neg) = negation_for(line, family) {
                items.push(json!({
                    "action": "remove", "section": section, "line": neg,
                    "guidance": format!("device line not in intended: '{line}' (drift, advisory)"),
                    "rule_id": Value::Null, "rule_name": "drift", "executable": false,
                }));
            }
        }
    }
    items
}

/// Starter rule pack: examples, editable/disableable, seeded once.
/// Values are examples (site NTP etc.) — operators must adapt them.
pub fn starter_rules() -> Vec<Value> {
    vec![
        json!({"name":"example-ntp-server-eos-ios","description":"EXAMPLE: NTP server equals site standard (edit the value for your site)",
            "severity":"high","rule_type":"value_equals","value_key":"ntp server","expected_value":"10.20.0.10",
            "pattern":"","section":"","presence_only":false,
            "selector":{"os_family":"EOS"},"enabled":true}),
        json!({"name":"example-ntp-server-junos","description":"EXAMPLE: NTP server equals site standard (edit the value)",
            "severity":"high","rule_type":"value_equals","value_key":"set system ntp server","expected_value":"10.20.0.10",
            "pattern":"","section":"","presence_only":false,
            "selector":{"family":"juniper-junos"},"enabled":true}),
        json!({"name":"example-no-telnet-eos-ios","description":"EXAMPLE: telnet transport must not be enabled on VTY lines",
            "severity":"critical","rule_type":"forbidden","pattern":"transport input *telnet*",
            "section":"","presence_only":false,"selector":{},"enabled":true}),
        json!({"name":"example-no-telnet-junos","description":"EXAMPLE: Junos telnet service must not be enabled",
            "severity":"critical","rule_type":"forbidden","pattern":"set system services telnet",
            "section":"","presence_only":false,"selector":{"family":"juniper-junos"},"enabled":true}),
        json!({"name":"example-ssh-only-eos-ios","description":"EXAMPLE: VTY lines must allow SSH (pair with no-telnet rule)",
            "severity":"high","rule_type":"required","pattern":"transport input *ssh*",
            "section":"","presence_only":false,"selector":{},"enabled":true}),
        json!({"name":"example-ssh-junos","description":"EXAMPLE: Junos SSH service enabled",
            "severity":"high","rule_type":"required","pattern":"set system services ssh",
            "section":"","presence_only":false,"selector":{"family":"juniper-junos"},"enabled":true}),
        json!({"name":"example-banner-present","description":"EXAMPLE: login/MOTD banner present (presence only; banner text is masked, never value-compared)",
            "severity":"low","rule_type":"required","pattern":"banner *",
            "section":"","presence_only":true,"selector":{},"enabled":true}),
        json!({"name":"example-snmp-community-present","description":"EXAMPLE: SNMP community configured (presence only — value is secret/masked; manage the value via vault reference in templates, never in a rule)",
            "severity":"medium","rule_type":"required","pattern":"snmp-server community",
            "section":"","presence_only":true,"selector":{},"enabled":true}),
    ]
}
