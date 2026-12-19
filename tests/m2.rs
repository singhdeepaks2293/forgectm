//! M2 tests: crypto, normalization/masking fixtures, drift states,
//! credential references, and fake-SSH integration (local russh server
//! fixture — no real device; parsers/transport are fixture-tested only).

use forgectm::collect::{
    resolve_credential, run_fake_device, ssh_collect, Credential, FakeDeviceOptions, SshTarget,
};
use forgectm::crypto::BackupKey;
use forgectm::normalize::{diff_normalized, drift_state, family_for, normalize, Family};
use std::time::Duration;

// ---------- crypto ----------

#[test]
fn aes_gcm_round_trip_and_wrong_key() {
    let key = BackupKey::from_hex(&"ab".repeat(32)).unwrap();
    let (nonce, ct) = key.encrypt(b"hostname leaf-01\nsecret stuff", b"hash-aad");
    assert!(!ct.windows(6).any(|w| w == b"secret"));
    let pt = key.decrypt(&nonce, &ct, b"hash-aad").unwrap();
    assert_eq!(pt, b"hostname leaf-01\nsecret stuff");
    let wrong = BackupKey::from_hex(&"cd".repeat(32)).unwrap();
    assert!(wrong.decrypt(&nonce, &ct, b"hash-aad").is_err());
    // AAD binding: same key, different content hash must fail
    assert!(key.decrypt(&nonce, &ct, b"other-hash").is_err());
    // per-object nonce: same plaintext encrypts differently
    let (n2, ct2) = key.encrypt(b"hostname leaf-01\nsecret stuff", b"hash-aad");
    assert_ne!(nonce, n2);
    assert_ne!(ct, ct2);
}

#[test]
fn passphrase_derivation_and_key_check() {
    let salt = [7u8; 16];
    let k1 = BackupKey::derive_passphrase("correct horse battery", &salt).unwrap();
    let k2 = BackupKey::derive_passphrase("correct horse battery", &salt).unwrap();
    let wrong = BackupKey::derive_passphrase("wrong horse battery!", &salt).unwrap();
    let (nonce, ct) = k1.make_key_check();
    assert!(k2.verify_key_check(&nonce, &ct));
    assert!(!wrong.verify_key_check(&nonce, &ct));
    assert!(BackupKey::derive_passphrase("short", &salt).is_err());
    assert!(BackupKey::from_hex("xyz").is_err());
    assert!(BackupKey::from_hex(&"ab".repeat(16)).is_err());
}

// ---------- normalization fixtures ----------

const EOS: &str = "\
! Command: show running-config
! device: leaf-01 (cEOSLab, EOS-4.32.0F)
!
hostname leaf-01
!
username admin secret sha512 $6$rounds=5000$saltsalt$hashhashhash
snmp-server community S3cretCommunity ro
!
interface Management1
   ip address 10.20.4.21/24
!
interface Ethernet1
   description spine-01
   switchport mode trunk
!
ip access-list ACL-IN
   10 permit ip any any
   20 deny tcp any any eq 23
!
ntp server 10.20.0.10
banner login
Authorized access only
EOF
";

#[test]
fn eos_normalization_masks_secrets_banner_and_acl_seq() {
    let n = normalize(EOS, "Arista", "EOS");
    assert!(n.supported);
    let text = n.text();
    assert!(
        !text.contains("S3cretCommunity"),
        "community masked: {text}"
    );
    assert!(!text.contains("hashhashhash"), "password hash masked");
    assert!(!text.contains("Authorized access only"), "banner masked");
    assert!(text.contains("permit ip any any"));
    assert!(!text.contains("10 permit"), "ACL sequence stripped");
    assert!(n.masked_regions >= 3, "masked={}", n.masked_regions);
    assert!(n.dropped_volatile >= 1);
    // section tracking
    assert!(n
        .lines
        .iter()
        .any(|l| l.section == "interface Ethernet1" && l.text.contains("description")));
}

const IOSXE: &str = "\
Building configuration...
Current configuration : 4321 bytes
!
! Last configuration change at 10:11:12 IST Fri Dec 18 2026
version 17.9
hostname core-02
enable secret 9 $9$abcdEFGH1234
username netops privilege 15 secret 9 $9$xyzXYZ9876
!
interface GigabitEthernet0/0
 ip address 10.20.0.2 255.255.255.0
 no shutdown
!
ip access-list extended MGMT
 10 permit tcp any any eq 22
 20 deny ip any any
ntp clock-period 17180000
ntp server 10.20.0.10
";

#[test]
fn iosxe_normalization_masks_and_drops_volatile() {
    let n = normalize(IOSXE, "Cisco", "IOS-XE");
    assert!(n.supported);
    let text = n.text();
    assert!(!text.contains("$9$"), "hashes masked: {text}");
    assert!(!text.contains("Building configuration"));
    assert!(!text.contains("Last configuration change"));
    assert!(!text.contains("clock-period"));
    assert!(text.contains("permit tcp any any eq 22"));
    assert!(!text.contains("10 permit"));
    assert!(n.masked_regions >= 2);
}

const JUNOS: &str = "\
## Last commit: 2026-12-18 10:00:00 IST by admin
set system host-name edge-01
set system root-authentication encrypted-password \"$6$salt$hashvalue\"
set interfaces ge-0/0/0 unit 0 family inet address 10.20.0.1/24
set protocols bgp group PEERS neighbor 10.20.0.2
set snmp community S3cretJunos authorization read-only
";

#[test]
fn junos_set_normalization() {
    let n = normalize(JUNOS, "Juniper", "Junos");
    assert!(n.supported);
    let text = n.text();
    assert!(!text.contains("hashvalue"));
    assert!(!text.contains("Last commit"));
    assert!(n.lines.iter().any(|l| l.section == "interfaces ge-0/0/0"));
    assert!(n.masked_regions >= 1);
}

#[test]
fn unsupported_vendor_never_supported() {
    assert_eq!(family_for("Cisco", "NX-OS"), None);
    assert_eq!(family_for("Cisco", "IOS-XR"), None);
    assert_eq!(family_for("Acme", "WhateverOS"), None);
    assert_eq!(family_for("Arista", "EOS"), Some(Family::Eos));
    let n = normalize("hostname x\npassword hunter2", "Acme", "WhateverOS");
    assert!(!n.supported);
}

#[test]
fn diff_masked_lines_never_counted_as_drift() {
    let intended = normalize(
        "hostname leaf-01\nsnmp-server community <redacted:vault://x@v1> ro\nntp server 10.0.0.10",
        "Arista",
        "EOS",
    );
    let actual = normalize(
        "hostname leaf-01\nsnmp-server community RealSecret ro\nntp server 10.0.0.10",
        "Arista",
        "EOS",
    );
    let d = diff_normalized(&intended, &actual);
    assert_eq!(d["added"], 0);
    assert_eq!(d["removed"], 0);
    assert!(d["non_diffable_lines"].as_u64().unwrap() >= 1);
    // real drift is counted, with section attribution
    let drifted = normalize(
        "hostname leaf-01\ninterface Ethernet1\n   description WRONG\nntp server 10.0.0.99",
        "Arista",
        "EOS",
    );
    let intended2 = normalize(
        "hostname leaf-01\ninterface Ethernet1\n   description spine-01\nntp server 10.0.0.10",
        "Arista",
        "EOS",
    );
    let d2 = diff_normalized(&intended2, &drifted);
    assert!(d2["added"].as_u64().unwrap() >= 2);
    assert!(d2["removed"].as_u64().unwrap() >= 2);
    assert!(d2["sections"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["section"] == "interface Ethernet1"));
}

#[test]
fn drift_state_matrix() {
    // unsupported / not collected / stale / no intended
    assert_eq!(
        drift_state(false, true, 0, 100, true, 0, 0, 0).0,
        "UNSUPPORTED"
    );
    assert_eq!(drift_state(true, false, 0, 100, true, 0, 0, 0).0, "UNKNOWN");
    assert_eq!(drift_state(true, true, 200, 100, true, 0, 0, 0).0, "STALE");
    assert_eq!(drift_state(true, true, 0, 100, false, 0, 0, 0).0, "UNKNOWN");
    // drift beats masked
    assert_eq!(drift_state(true, true, 0, 100, true, 1, 0, 3).0, "DRIFT");
    // masked-only difference is UNKNOWN, never PASS
    assert_eq!(drift_state(true, true, 0, 100, true, 0, 0, 2).0, "UNKNOWN");
    // clean match passes
    assert_eq!(drift_state(true, true, 0, 100, true, 0, 0, 0).0, "PASS");
}

// ---------- credential references ----------

#[test]
fn credential_refs() {
    std::env::set_var("FCTM_TEST_PW", "example-lab-password");
    let (user, cred) = resolve_credential("env:FCTM_TEST_PW", "readonly").unwrap();
    assert_eq!(user, "readonly");
    assert!(matches!(cred, Credential::Password(p) if p == "example-lab-password"));
    // vault ref: recognized, loud failure in M2 (no live vault)
    let e = resolve_credential("vault://network/leaf-01", "readonly").unwrap_err();
    assert_eq!(e.kind, "credential_unresolvable");
    // plaintext is not a reference
    assert!(resolve_credential("hunter2", "readonly").is_err());
    assert!(resolve_credential("", "readonly").is_err());
    assert!(resolve_credential("env:FCTM_TEST_MISSING_XYZ", "readonly").is_err());
    // file JSON
    let dir = std::env::temp_dir().join("fctm-cred-test.json");
    std::fs::write(&dir, r#"{"username":"fileuser","password":"filepass"}"#).unwrap();
    let (user, _) = resolve_credential(&format!("file:{}", dir.display()), "").unwrap();
    assert_eq!(user, "fileuser");
}

// ---------- fake SSH integration ----------

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn start_fake(mode: &str, delay: u64) -> u16 {
    let port = free_port();
    let opts = FakeDeviceOptions {
        port,
        username: "readonly".into(),
        password: "example-lab-password".into(),
        config: EOS.to_string(),
        config_file: None,
        mode: mode.into(),
        delay_secs: delay,
    };
    tokio::spawn(async move {
        let _ = run_fake_device(opts).await;
    });
    // wait until listening
    for _ in 0..50 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    port
}

fn target(port: u16, policy: &str, fp: Option<String>, timeout: u64) -> SshTarget {
    SshTarget {
        host: "127.0.0.1".into(),
        port,
        username: "readonly".into(),
        credential: Credential::Password("example-lab-password".into()),
        host_key_policy: policy.into(),
        expected_fingerprint: fp,
        timeout: Duration::from_secs(timeout),
    }
}

#[tokio::test]
async fn fake_ssh_collect_ok_tofu_then_pinned() {
    let port = start_fake("ok", 0).await;
    let out = ssh_collect(&target(port, "tofu", None, 10), "show running-config")
        .await
        .unwrap();
    assert!(out.config.contains("hostname leaf-01"));
    assert!(out.host_key_newly_pinned);
    assert!(out.fingerprint.starts_with("SHA256:"));
    // second collect with pinned fingerprint works
    let out2 = ssh_collect(
        &target(port, "pinned", Some(out.fingerprint.clone()), 10),
        "show running-config",
    )
    .await
    .unwrap();
    assert!(!out2.host_key_newly_pinned);
    // wrong pinned fingerprint = loud mismatch before auth
    let e = ssh_collect(
        &target(
            port,
            "pinned",
            Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
            10,
        ),
        "show running-config",
    )
    .await
    .unwrap_err();
    assert_eq!(e.kind, "host_key_mismatch");
    // pinned policy without fingerprint refuses to connect blind
    let e = ssh_collect(&target(port, "pinned", None, 10), "show running-config")
        .await
        .unwrap_err();
    assert_eq!(e.kind, "host_key_unpinned");
}

#[tokio::test]
async fn fake_ssh_auth_failure_and_timeout() {
    let port = start_fake("auth-fail", 0).await;
    let e = ssh_collect(&target(port, "tofu", None, 10), "show running-config")
        .await
        .unwrap_err();
    assert_eq!(e.kind, "auth_failed");

    let port = start_fake("slow", 5).await;
    let e = ssh_collect(&target(port, "tofu", None, 1), "show running-config")
        .await
        .unwrap_err();
    assert_eq!(e.kind, "timeout");
}

#[tokio::test]
async fn fake_device_refuses_config_changing_command() {
    // The product code path only ever passes the allowlisted &'static str;
    // this test proves the fixture (like a read-only account) refuses
    // anything else, and the client surfaces it as command_failed.
    let port = start_fake("ok", 0).await;
    let e = ssh_collect(&target(port, "tofu", None, 10), "configure terminal")
        .await
        .unwrap_err();
    assert_eq!(e.kind, "command_failed");
}
