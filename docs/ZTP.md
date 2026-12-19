# ForgeCTM Day-0 ZTP (M5)

Status: **simulated_fixture_tested** — fake-device flow tested end to
end (`scripts/e2e_m5.py`), no real device or DHCP server tested yet.
Lab packet-capture verification is owed before any device-support
claim. DHCP orchestration is out of scope; mTLS/call-home later.

## Trust model — read this first

- **Serial/MAC is enrollment-by-claim, not cryptographic identity.**
  Anyone on the provisioning network can claim a serial. That is why
  the first claim always waits for **owner confirmation**, why
  non-allowlisted claims raise an alert, and why the token is
  single-use, short-TTL and serial-bound.
- **The provisioning network is the trust boundary** (or HTTPS).
  Plain HTTP bootstrap is **not secure**: token and config cross the
  wire in clear and can be intercepted/replayed within the token
  window. ForgeCTM refuses HTTP device routes unless you either
  configure the HTTPS listener or explicitly acknowledge an isolated
  provisioning network (`ztp_http_ack_isolated_network`). It never
  calls HTTP secure.
- **Bootstrap-only credentials.** The day-0 config carries secret
  *references* only (redacted placeholders), never long-lived
  secrets. After enrollment the device is in
  `rotation_state=pending_rotation`: rotate bootstrap credentials
  immediately (suggested: an M4 push plan via RunForge). Rotation is
  not automatic.
- **Collection stays OFF** after enrollment until an operator
  explicitly enables it per device.
- Tokens/receipts are stored **hashed only** (serial-bound SHA-256,
  constant-time compare), shown once, replay = loud refusal + alert.

## Flow

```
operator pre-registers serial (allowlist)          [expected]
device POST /ztp/v1/claim {serial, mac}      ->    [claimed_pending_confirm]
operator Confirm (assign template/device)    ->    [confirmed]
  bootstrap config rendered + hash-pinned
device POST /ztp/v1/claim/status {receipt}   ->    [token_issued]  token shown once
device GET  /ztp/v1/config (Bearer token,
            X-ForgeCTM-Serial)               ->    [config_delivered] token burned
device POST /ztp/v1/callback {status:enrolled}
            (callback token from header)     ->    [enrolled] rotation pending
```

Re-delivery after delivery/enrollment requires operator re-confirm
(re-render) + a new token. Reject/revoke/expire are explicit states;
every claim attempt is audited, security-relevant ones alert.

## Enable it

Endpoint is **default-OFF**. Enable in GUI Settings & Auth, or:

```bash
FORGECTM_ZTP_ENABLED=1 ./forgectm serve
```

Preferred transport — HTTPS bootstrap listener (device routes only,
separate port, operator cert/key):

```bash
FORGECTM_ZTP_ENABLED=1 \
FORGECTM_ZTP_TLS_CERT=/path/cert.pem \
FORGECTM_ZTP_TLS_KEY=/path/key.pem \
FORGECTM_ZTP_TLS_PORT=8643 \
./forgectm serve
# device base URL: https://<host>:8643/ztp/v1/...
```

Lab-only alternative — plain HTTP on an isolated provisioning VLAN,
explicitly acknowledged (Settings checkbox or
`FORGECTM_ZTP_HTTP_ACK=1`). The GUI keeps a loud warning banner.

Settings: `ztp_token_ttl_secs` (default 900), `ztp_claim_ttl_secs`
(86400), `ztp_callback_ttl_secs` (3600),
`ztp_rate_limit_per_ip_per_min` (30),
`ztp_rate_limit_global_per_min` (120). Rate limit = 429 + alert.

## DHCP guidance (out of scope, pointers only)

ForgeCTM does not run DHCP. Point your DHCP server's vendor options
at the bootstrap base URL; exact option numbers/mechanics differ per
vendor and firmware — verify against your vendor docs in the lab:

- Generic: option 66/67-style boot server/file, or vendor-specific
  options (e.g. Arista EOS ZTP, Cisco IOS-XE PnP/ZTP, Juniper ZTP
  each have their own option + script expectations).
- The device-side script/agent must: read its serial/MAC, POST the
  claim, poll claim/status with the receipt, fetch config with the
  token, apply it, then POST the enrolled callback. ForgeCTM ships
  the server side only; no vendor agent is included or verified.

## Lab replication steps (simple)

1. `./forgectm serve` and sign in as admin.
2. Templates: create a bootstrap template (secret refs only).
3. Day-0 ZTP: pre-register the lab device serial + template.
4. Settings: enable ZTP; configure HTTPS cert/key (preferred) or
   acknowledge the isolated lab VLAN for HTTP.
5. From the lab device/script, claim with its serial; watch the
   pending claim + attempts in the GUI; Confirm.
6. Poll claim/status, fetch config, apply, callback enrolled.
7. Rotate bootstrap credentials (M4 push plan), then explicitly
   enable collection on the device if wanted.
8. Capture packets during the lab run and record symptom/evidence/
   verification before claiming any vendor works.
