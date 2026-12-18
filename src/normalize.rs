//! Normalization + drift (plan v2 P0 #6, P1 masked-region rule).
//! Pipeline: raw -> secret/volatile masking -> vendor section-aware
//! normalization -> intended-vs-actual diff. Masked regions are counted;
//! a verdict that depends on masked content is UNKNOWN, never PASS.
//! Parsers are fixture-tested only in M2 (no device access in build env):
//! label is "simulated_fixture_tested", never device-verified.

use crate::render;
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Family {
    Eos,
    IosXe,
    Junos,
}

impl Family {
    pub fn label(&self) -> &'static str {
        match self {
            Family::Eos => "arista-eos",
            Family::IosXe => "cisco-ios-xe",
            Family::Junos => "juniper-junos",
        }
    }
    /// The ONE allowlisted read-only command per family. No user-supplied
    /// command exists anywhere in the API: config-changing commands are
    /// impossible by construction.
    pub fn collect_command(&self) -> &'static str {
        match self {
            Family::Eos => "show running-config",
            Family::IosXe => "show running-config",
            Family::Junos => "show configuration | display set",
        }
    }
}

pub fn family_for(vendor: &str, os_family: &str) -> Option<Family> {
    let v = vendor.to_lowercase();
    let os = os_family.to_lowercase();
    if os.contains("nx-os") || os.contains("nxos") || os.contains("ios-xr") || os.contains("ios xr")
    {
        return None; // explicitly unsupported, never guessed
    }
    if os.contains("eos") || v.contains("arista") {
        Some(Family::Eos)
    } else if os.contains("junos") || v.contains("juniper") {
        Some(Family::Junos)
    } else if os.contains("ios") || v.contains("cisco") {
        Some(Family::IosXe)
    } else {
        None
    }
}

pub const PARSER_LABEL: &str = "simulated_fixture_tested";

#[derive(Debug, Clone)]
pub struct NormLine {
    pub section: String,
    pub text: String,
    pub masked: bool,
}

#[derive(Debug, Clone)]
pub struct Normalized {
    pub supported: bool,
    pub family: Option<Family>,
    pub lines: Vec<NormLine>,
    pub masked_regions: usize,
    pub dropped_volatile: usize,
}

impl Normalized {
    pub fn text(&self) -> String {
        self.lines
            .iter()
            .map(|l| l.text.clone())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

fn is_volatile(line: &str) -> bool {
    let l = line.trim().to_lowercase();
    l.starts_with("! last configuration change")
        || l.starts_with("!time:")
        || l.starts_with("current configuration :")
        || l.starts_with("building configuration")
        || l.starts_with("## last commit")
        || l.starts_with("## last changed")
        || l.starts_with("ntp clock-period")
        || l.contains("uptime is")
        || l == "show running-config"
        || l == "show configuration | display set"
        || l.starts_with("! command: show")
}

fn mask_uuids(line: &str) -> (String, bool) {
    // 8-4-4-4-12 hex generated ids
    let bytes = line.as_bytes();
    let mut out = String::new();
    let mut masked = false;
    let mut i = 0;
    while i < line.len() {
        if i + 36 <= line.len() {
            let cand = &line[i..i + 36];
            let parts: Vec<&str> = cand.split('-').collect();
            if parts.len() == 5
                && [8, 4, 4, 4, 12]
                    .iter()
                    .zip(&parts)
                    .all(|(n, p)| p.len() == *n && p.chars().all(|c| c.is_ascii_hexdigit()))
            {
                out.push_str("<masked-uuid>");
                masked = true;
                i += 36;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    (out, masked)
}

fn strip_acl_sequence(section: &str, line: &str) -> String {
    // ACL resequencing is volatile; entry ORDER still matters and is kept.
    if section.to_lowercase().contains("access-list") {
        let t = line.trim_start();
        let indent = &line[..line.len() - t.len()];
        let mut parts = t.splitn(2, char::is_whitespace);
        if let (Some(num), Some(rest)) = (parts.next(), parts.next()) {
            if !num.is_empty()
                && num.chars().all(|c| c.is_ascii_digit())
                && ["permit", "deny", "remark"]
                    .iter()
                    .any(|k| rest.trim_start().to_lowercase().starts_with(k))
            {
                return format!("{indent}{}", rest.trim_start());
            }
        }
    }
    line.to_string()
}

pub fn normalize(text: &str, vendor: &str, os_family: &str) -> Normalized {
    let family = family_for(vendor, os_family);
    let Some(fam) = family else {
        // Unsupported: redacted text only, no verdict possible.
        let redacted = render::redact_config(text);
        let lines = redacted
            .lines()
            .map(|l| NormLine {
                section: "global".into(),
                text: l.to_string(),
                masked: render::is_non_diffable_line(l),
            })
            .collect::<Vec<_>>();
        let masked = lines.iter().filter(|l| l.masked).count();
        return Normalized {
            supported: false,
            family: None,
            lines,
            masked_regions: masked,
            dropped_volatile: 0,
        };
    };

    let raw: Vec<&str> = text.lines().collect();
    let mut lines: Vec<NormLine> = vec![];
    let mut masked_regions = 0usize;
    let mut dropped = 0usize;
    let mut section = "global".to_string();
    let mut i = 0;
    while i < raw.len() {
        let raw_line = raw[i].replace('\t', "   ");
        let trimmed = raw_line.trim_end().to_string();
        let t = trimmed.trim();
        i += 1;
        if t.is_empty() || t == "!" {
            continue;
        }
        if is_volatile(&trimmed) {
            dropped += 1;
            continue;
        }
        // Certificate / key blocks: mask whole block as one region.
        let low = t.to_lowercase();
        if low.contains("-----begin")
            || (low.starts_with("certificate") && low.contains("self-signed"))
        {
            masked_regions += 1;
            lines.push(NormLine {
                section: section.clone(),
                text: "certificate <masked>".into(),
                masked: true,
            });
            while i < raw.len() {
                let l = raw[i].trim().to_lowercase();
                i += 1;
                if l.contains("-----end") || l == "quit" || l.is_empty() {
                    break;
                }
            }
            continue;
        }
        // Banner blocks: content is masked (may contain site text that
        // churns); presence is noted, content never compared.
        if low.starts_with("banner ") {
            masked_regions += 1;
            let delim = t.chars().last().filter(|c| !c.is_alphanumeric());
            lines.push(NormLine {
                section: "global".into(),
                text: format!(
                    "{} <masked>",
                    t.split_whitespace().take(2).collect::<Vec<_>>().join(" ")
                ),
                masked: true,
            });
            // skip until delimiter line / EOF marker if banner spans lines
            if let Some(d) = delim {
                if t.matches(d).count() < 2 {
                    while i < raw.len() {
                        let l = raw[i];
                        i += 1;
                        if l.contains(d) {
                            break;
                        }
                    }
                }
            } else if low.contains("banner login") || low.contains("banner motd") {
                while i < raw.len() && raw[i].trim() != "EOF" {
                    i += 1;
                }
                if i < raw.len() {
                    i += 1; // EOF line
                }
            }
            continue;
        }

        // Section tracking.
        match fam {
            Family::Junos => {
                let toks: Vec<&str> = t.split_whitespace().collect();
                if toks.first() == Some(&"set") && toks.len() > 2 {
                    section = if toks.len() > 3
                        && (toks[2].contains('/') || toks[2].chars().any(|c| c.is_ascii_digit()))
                    {
                        format!("{} {}", toks[1], toks[2])
                    } else {
                        toks[1].to_string()
                    };
                }
            }
            _ => {
                if !trimmed.starts_with(' ') {
                    // Section names are evidence: redact like lines, a
                    // top-level secret line must never leak via section.
                    section = render::redact_config_line(t);
                }
            }
        }

        let mut line = strip_acl_sequence(&section, &trimmed);
        let (uuid_masked, had_uuid) = mask_uuids(&line);
        line = uuid_masked;
        let redacted = render::redact_config_line(&line);
        let masked = had_uuid || redacted != line || render::is_non_diffable_line(&line);
        if masked {
            masked_regions += 1;
        }
        lines.push(NormLine {
            section: section.clone(),
            text: redacted,
            masked,
        });
    }
    Normalized {
        supported: true,
        family: Some(fam),
        lines,
        masked_regions,
        dropped_volatile: dropped,
    }
}

/// Section-aware diff over normalized lines. Masked lines that differ are
/// reported as non-diffable, never as added/removed.
pub fn diff_normalized(intended: &Normalized, actual: &Normalized) -> Value {
    let a = &intended.lines;
    let b = &actual.lines;
    let (n, m) = (a.len(), b.len());
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for x in (0..n).rev() {
        for y in (0..m).rev() {
            dp[x][y] = if a[x].text == b[y].text {
                dp[x + 1][y + 1] + 1
            } else {
                dp[x + 1][y].max(dp[x][y + 1])
            };
        }
    }
    let (mut x, mut y) = (0, 0);
    let (mut added, mut removed, mut nondiff) = (0usize, 0usize, 0usize);
    let mut sections: Vec<Value> = vec![];
    let push_change = |sections: &mut Vec<Value>, section: &str, kind: &str, text: &str| {
        if let Some(s) = sections.iter_mut().find(|s| s["section"] == section) {
            s[kind].as_array_mut().unwrap().push(json!(text));
        } else {
            let mut s = json!({"section": section, "added": [], "removed": [], "non_diffable": []});
            s[kind].as_array_mut().unwrap().push(json!(text));
            sections.push(s);
        }
    };
    while x < n && y < m {
        if a[x].text == b[y].text {
            x += 1;
            y += 1;
        } else if dp[x + 1][y] >= dp[x][y + 1] {
            if a[x].masked {
                nondiff += 1;
                push_change(&mut sections, &a[x].section, "non_diffable", &a[x].text);
            } else {
                removed += 1;
                push_change(&mut sections, &a[x].section, "removed", &a[x].text);
            }
            x += 1;
        } else {
            if b[y].masked {
                nondiff += 1;
                push_change(&mut sections, &b[y].section, "non_diffable", &b[y].text);
            } else {
                added += 1;
                push_change(&mut sections, &b[y].section, "added", &b[y].text);
            }
            y += 1;
        }
    }
    while x < n {
        if a[x].masked {
            nondiff += 1;
            push_change(&mut sections, &a[x].section, "non_diffable", &a[x].text);
        } else {
            removed += 1;
            push_change(&mut sections, &a[x].section, "removed", &a[x].text);
        }
        x += 1;
    }
    while y < m {
        if b[y].masked {
            nondiff += 1;
            push_change(&mut sections, &b[y].section, "non_diffable", &b[y].text);
        } else {
            added += 1;
            push_change(&mut sections, &b[y].section, "added", &b[y].text);
        }
        y += 1;
    }
    json!({
        "added": added, "removed": removed, "non_diffable_lines": nondiff,
        "sections": sections,
        "note": "added = present on device, not in intended; removed = in intended, missing on device; masked lines never value-compared"
    })
}

/// Pure drift-state decision (unit-tested). PASS only when a fresh backup
/// matches intended with zero masked regions involved.
#[allow(clippy::too_many_arguments)]
pub fn drift_state(
    supported: bool,
    has_backup: bool,
    backup_age_secs: i64,
    staleness_ttl_secs: i64,
    has_intended: bool,
    added: usize,
    removed: usize,
    masked_regions: usize,
) -> (&'static str, String) {
    if !supported {
        return (
            "UNSUPPORTED",
            "vendor/OS has no allowlisted collection command or parser; no verdict claimed".into(),
        );
    }
    if !has_backup {
        return (
            "UNKNOWN",
            "not collected (collection is default-off; enable per device)".into(),
        );
    }
    if backup_age_secs > staleness_ttl_secs {
        return (
            "STALE",
            format!(
                "last successful collection is {backup_age_secs}s old, beyond staleness TTL {staleness_ttl_secs}s"
            ),
        );
    }
    if !has_intended {
        return (
            "UNKNOWN",
            "no intended render for this device (render a template first)".into(),
        );
    }
    if added > 0 || removed > 0 {
        return (
            "DRIFT",
            format!("{added} line(s) on device not in intended, {removed} intended line(s) missing on device"),
        );
    }
    if masked_regions > 0 {
        return (
            "UNKNOWN",
            format!(
                "no unmasked drift, but {masked_regions} masked region(s) (secrets/banners/certs) cannot be value-compared; masked verdict is UNKNOWN, never PASS"
            ),
        );
    }
    (
        "PASS",
        "device config matches intended (normalized, no masked regions)".into(),
    )
}
