//! Read-only SSH collection (plan v2 P0 #1) + fake-device test fixture.
//! Transport: pure-Rust russh client (ring backend). The command sent is
//! ALWAYS the single allowlisted show/display command for the vendor
//! family (normalize::Family::collect_command) — there is no API, GUI
//! field, or parameter anywhere that carries a user-supplied command, so
//! config-changing commands are impossible by construction.
//!
//! Credentials are references, never stored values:
//!   env:NAME        password from environment variable NAME
//!   file:/path      password text, or JSON {"username":..,"password":..}
//!   keyfile:/path   SSH private key file (passphrase via env
//!                   FORGECTM_SSH_KEY_PASSPHRASE if the key needs one)
//!   vault://...     recognized but NOT resolvable in M2 (no live vault);
//!                   collection fails loudly instead of guessing
//! Username comes from the device record (ssh_username) unless the
//! credential file provides one. Resolved secrets live only in memory
//! for the attempt; never in DB, logs, audit, or error messages.
//!
//! Host keys: policy "pinned" requires a pre-registered SHA256
//! fingerprint; policy "tofu" accepts the first-seen key once, stores
//! its fingerprint on the device, and audits the pin. A mismatch under
//! either policy is a loud failure before authentication. There is no
//! accept-all mode.

use russh::client;
use russh::keys::{load_secret_key, PrivateKeyWithHashAlg};
use russh::{ChannelMsg, Disconnect};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const MAX_CONFIG_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct CollectError {
    pub kind: &'static str,
    pub message: String,
}

impl CollectError {
    fn new(kind: &'static str, message: impl Into<String>) -> Self {
        CollectError {
            kind,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum Credential {
    Password(String),
    KeyFile(String),
}

pub fn resolve_credential(
    credential_ref: &str,
    device_username: &str,
) -> Result<(String, Credential), CollectError> {
    let r = credential_ref.trim();
    if r.is_empty() {
        return Err(CollectError::new(
            "credential_missing",
            "no credential_ref configured for this device (env:NAME, file:/path, or keyfile:/path)",
        ));
    }
    if let Some(name) = r.strip_prefix("env:") {
        if device_username.is_empty() {
            return Err(CollectError::new(
                "credential_missing",
                "ssh_username is required with env: credential refs",
            ));
        }
        match std::env::var(name) {
            Ok(pw) if !pw.is_empty() => Ok((device_username.into(), Credential::Password(pw))),
            _ => Err(CollectError::new(
                "credential_missing",
                format!("environment variable {name} is not set or empty on the ForgeCTM host"),
            )),
        }
    } else if let Some(path) = r.strip_prefix("file:") {
        let content = std::fs::read_to_string(path).map_err(|e| {
            CollectError::new(
                "credential_missing",
                format!("cannot read credential file {path}: {e}"),
            )
        })?;
        let trimmed = content.trim();
        if trimmed.starts_with('{') {
            let v: serde_json::Value = serde_json::from_str(trimmed).map_err(|_| {
                CollectError::new("credential_missing", "credential file JSON is malformed")
            })?;
            let user = v["username"]
                .as_str()
                .unwrap_or(device_username)
                .to_string();
            let pw = v["password"].as_str().unwrap_or("").to_string();
            if user.is_empty() || pw.is_empty() {
                return Err(CollectError::new(
                    "credential_missing",
                    "credential file JSON needs username and password",
                ));
            }
            Ok((user, Credential::Password(pw)))
        } else {
            if device_username.is_empty() || trimmed.is_empty() {
                return Err(CollectError::new(
                    "credential_missing",
                    "ssh_username and a non-empty credential file are required",
                ));
            }
            Ok((
                device_username.into(),
                Credential::Password(trimmed.to_string()),
            ))
        }
    } else if let Some(path) = r.strip_prefix("keyfile:") {
        if device_username.is_empty() {
            return Err(CollectError::new(
                "credential_missing",
                "ssh_username is required with keyfile: credential refs",
            ));
        }
        if !std::path::Path::new(path).exists() {
            return Err(CollectError::new(
                "credential_missing",
                format!("key file {path} does not exist on the ForgeCTM host"),
            ));
        }
        Ok((device_username.into(), Credential::KeyFile(path.into())))
    } else if r.contains("://") {
        Err(CollectError::new(
            "credential_unresolvable",
            format!(
                "credential reference {r} cannot be resolved in M2 (no live vault yet); \
                 use env:NAME, file:/path, or keyfile:/path for lab collection"
            ),
        ))
    } else {
        Err(CollectError::new(
            "credential_missing",
            "credential_ref must start with env:, file:, keyfile:, or be a vault:// reference; \
             plaintext passwords are never accepted or stored",
        ))
    }
}

pub struct SshTarget {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub credential: Credential,
    pub host_key_policy: String, // "tofu" | "pinned"
    pub expected_fingerprint: Option<String>,
    pub timeout: Duration,
}

pub struct CollectOutcome {
    pub config: String,
    pub fingerprint: String,
    pub host_key_newly_pinned: bool,
}

// Config content must never end up in a log line via Debug.
impl std::fmt::Debug for CollectOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CollectOutcome")
            .field("config_bytes", &self.config.len())
            .field("fingerprint", &self.fingerprint)
            .field("host_key_newly_pinned", &self.host_key_newly_pinned)
            .finish()
    }
}

struct ClientHandler {
    policy: String,
    expected: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
    rejected: Arc<Mutex<Option<String>>>,
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::ssh_key::PublicKey,
    ) -> Result<bool, Self::Error> {
        let fp = server_public_key
            .fingerprint(russh::keys::ssh_key::HashAlg::Sha256)
            .to_string();
        *self.seen.lock().unwrap() = Some(fp.clone());
        let ok = match self.policy.as_str() {
            "pinned" => self.expected.as_deref() == Some(fp.as_str()),
            // tofu: first-seen (no pin yet) or exact match with stored pin
            _ => self.expected.is_none() || self.expected.as_deref() == Some(fp.as_str()),
        };
        if !ok {
            *self.rejected.lock().unwrap() = Some(fp);
        }
        Ok(ok)
    }
}

pub async fn ssh_collect(
    target: &SshTarget,
    command: &'static str,
) -> Result<CollectOutcome, CollectError> {
    if target.host_key_policy == "pinned" && target.expected_fingerprint.is_none() {
        return Err(CollectError::new(
            "host_key_unpinned",
            "host_key_policy=pinned but no fingerprint registered; register the device \
             host key fingerprint first (refusing to connect blind)",
        ));
    }
    let seen = Arc::new(Mutex::new(None));
    let rejected = Arc::new(Mutex::new(None));
    let handler = ClientHandler {
        policy: target.host_key_policy.clone(),
        expected: target.expected_fingerprint.clone(),
        seen: seen.clone(),
        rejected: rejected.clone(),
    };
    let config = Arc::new(client::Config {
        inactivity_timeout: Some(target.timeout),
        ..Default::default()
    });
    let work = async {
        let mut session = client::connect(config, (target.host.as_str(), target.port), handler)
            .await
            .map_err(|e| {
                if let Some(fp) = rejected.lock().unwrap().clone() {
                    CollectError::new(
                        "host_key_mismatch",
                        format!(
                            "host key fingerprint mismatch: device presented {fp}, \
                                 expected {}; refusing before authentication",
                            target
                                .expected_fingerprint
                                .clone()
                                .unwrap_or_else(|| "<none pinned>".into())
                        ),
                    )
                } else {
                    CollectError::new(
                        "connect_failed",
                        format!("SSH connect to {}:{} failed: {e}", target.host, target.port),
                    )
                }
            })?;
        let authed = match &target.credential {
            Credential::Password(pw) => session
                .authenticate_password(&target.username, pw.clone())
                .await
                .map(|r| r.success())
                .unwrap_or(false),
            Credential::KeyFile(path) => {
                let passphrase = std::env::var("FORGECTM_SSH_KEY_PASSPHRASE").ok();
                let key = load_secret_key(path, passphrase.as_deref()).map_err(|e| {
                    CollectError::new(
                        "credential_missing",
                        format!("cannot load key file {path}: {e}"),
                    )
                })?;
                let hash_alg = session
                    .best_supported_rsa_hash()
                    .await
                    .ok()
                    .flatten()
                    .flatten();
                session
                    .authenticate_publickey(
                        &target.username,
                        PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
                    )
                    .await
                    .map(|r| r.success())
                    .unwrap_or(false)
            }
        };
        if !authed {
            let _ = session
                .disconnect(Disconnect::ByApplication, "", "English")
                .await;
            return Err(CollectError::new(
                "auth_failed",
                format!(
                    "SSH authentication failed for user {} (read-only account expected)",
                    target.username
                ),
            ));
        }
        let mut channel = session.channel_open_session().await.map_err(|e| {
            CollectError::new("command_failed", format!("cannot open SSH channel: {e}"))
        })?;
        channel.exec(true, command).await.map_err(|e| {
            CollectError::new(
                "command_failed",
                format!("cannot exec allowlisted command: {e}"),
            )
        })?;
        let mut out: Vec<u8> = vec![];
        let mut err_text = String::new();
        let mut exit: Option<u32> = None;
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    out.extend_from_slice(&data);
                    if out.len() > MAX_CONFIG_BYTES {
                        return Err(CollectError::new(
                            "output_too_large",
                            format!("config output exceeded {MAX_CONFIG_BYTES} bytes; refusing"),
                        ));
                    }
                }
                ChannelMsg::ExtendedData { data, .. } => {
                    if err_text.len() < 512 {
                        err_text.push_str(&String::from_utf8_lossy(&data));
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => exit = Some(exit_status),
                _ => {}
            }
        }
        let _ = session
            .disconnect(Disconnect::ByApplication, "", "English")
            .await;
        if let Some(code) = exit {
            if code != 0 {
                return Err(CollectError::new(
                    "command_failed",
                    format!(
                        "allowlisted command exited {code}: {}",
                        err_text.trim().chars().take(200).collect::<String>()
                    ),
                ));
            }
        }
        let config = String::from_utf8_lossy(&out).to_string();
        if config.trim().is_empty() {
            return Err(CollectError::new(
                "empty_output",
                "device returned empty config; treating as collection failure, \
                 previous backup untouched (failure never becomes empty config)",
            ));
        }
        Ok(config)
    };
    let config = tokio::time::timeout(target.timeout, work)
        .await
        .map_err(|_| {
            CollectError::new(
                "timeout",
                format!(
                    "collection timed out after {}s (connect/auth/exec deadline)",
                    target.timeout.as_secs()
                ),
            )
        })??;
    let fingerprint = seen.lock().unwrap().clone().unwrap_or_default();
    Ok(CollectOutcome {
        config,
        host_key_newly_pinned: target.expected_fingerprint.is_none()
            && target.host_key_policy != "pinned",
        fingerprint,
    })
}

// ---------- fake-device test fixture (loopback only) ----------
// `forgectm fake-device` is NOT part of serve; it exists so collection can
// be tested end to end without a real device. It answers only the three
// allowlisted show/display commands and refuses everything else, which
// also proves the client cannot be made to send config-changing commands.

pub struct FakeDeviceOptions {
    pub port: u16,
    pub username: String,
    pub password: String,
    pub config: String,
    /// If set, re-read per exec so executor fixtures can simulate
    /// config change between collections (M4 post-check).
    pub config_file: Option<String>,
    pub mode: String, // ok | auth-fail | slow
    pub delay_secs: u64,
}

#[derive(Clone)]
struct FakeServer {
    opts: Arc<FakeDeviceOptions>,
}

impl russh::server::Server for FakeServer {
    type Handler = Self;
    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
        self.clone()
    }
}

impl russh::server::Handler for FakeServer {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<russh::server::Auth, Self::Error> {
        if self.opts.mode != "auth-fail"
            && user == self.opts.username
            && password == self.opts.password
        {
            Ok(russh::server::Auth::Accept)
        } else {
            Ok(russh::server::Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: russh::Channel<russh::server::Msg>,
        _session: &mut russh::server::Session,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn exec_request(
        &mut self,
        channel: russh::ChannelId,
        data: &[u8],
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).to_string();
        eprintln!("[fake-device] exec requested: {command}");
        let allowlisted =
            ["show running-config", "show configuration | display set"].contains(&command.as_str());
        if !allowlisted {
            session.channel_failure(channel)?;
            session.data(
                channel,
                russh::CryptoVec::from("command not allowlisted in fake device\n"),
            )?;
            session.exit_status_request(channel, 1)?;
            session.eof(channel)?;
            session.close(channel)?;
            return Ok(());
        }
        session.channel_success(channel)?;
        if self.opts.mode == "slow" {
            tokio::time::sleep(Duration::from_secs(self.opts.delay_secs)).await;
        }
        let config_text = match &self.opts.config_file {
            Some(f) => std::fs::read_to_string(f).unwrap_or_else(|_| self.opts.config.clone()),
            None => self.opts.config.clone(),
        };
        session.data(channel, russh::CryptoVec::from(config_text))?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }
}

pub async fn run_fake_device(opts: FakeDeviceOptions) -> Result<(), String> {
    use rand::rngs::OsRng;
    let host_key = russh::keys::PrivateKey::random(&mut OsRng, russh::keys::Algorithm::Ed25519)
        .map_err(|e| format!("host key generation failed: {e}"))?;
    let fingerprint = host_key
        .public_key()
        .fingerprint(russh::keys::ssh_key::HashAlg::Sha256)
        .to_string();
    let config = Arc::new(russh::server::Config {
        inactivity_timeout: Some(Duration::from_secs(120)),
        auth_rejection_time: Duration::from_millis(100),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![host_key],
        ..Default::default()
    });
    // Loopback only, enforced: the fixture must never be reachable as a
    // pretend production device.
    let socket = tokio::net::TcpListener::bind(("127.0.0.1", opts.port))
        .await
        .map_err(|e| format!("fake-device bind failed: {e}"))?;
    println!(
        "fake-device listening on 127.0.0.1:{} mode={} host_key_fingerprint={}",
        opts.port, opts.mode, fingerprint
    );
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let mut server = FakeServer {
        opts: Arc::new(opts),
    };
    use russh::server::Server as _;
    server
        .run_on_socket(config, &socket)
        .await
        .map_err(|e| format!("fake-device server failed: {e}"))
}
