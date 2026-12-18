# ForgeCTM template subset (M1)

Templates are Jinja2-compatible, rendered by minijinja in Rust.
Unsupported constructs fail loudly (422 with structured issues) —
never a silent misrender.

## Supported
- Variables `{{ device.name }}`, attribute/index access, literals
- `{% if/elif/else %}`, `{% for %}` (incl. `loop.index`), `{% set %}`
- Filters: the documented minijinja built-ins (`default`, `join`,
  `upper`, `lower`, `replace`, `sort`, `length`, `int`, `float`,
  `trim`, `split`, `select`, `map`, … — full list in
  `SUPPORTED_FILTERS` in `src/render.rs`)
- Native ipaddr family (IPv4 in M1):
  `ip_address`, `ip_netmask`, `ip_network`, `ip_prefixlen`,
  `ip_broadcast`, `ip_host(n)`, `ipaddr` (validate + pass through;
  Ansible-style `ipaddr(query)` is unsupported and fails loudly)
- `secret("vault://path", version=N)` — renders a redacted
  placeholder `<redacted:vault://path@vN>`; see secrets below
- Strict undefined: a missing variable fails the render loudly

## Not supported (loud failure)
- `{% extends %}`, `{% include %}`, `{% import %}`, `{% from %}`
  (single-file templates in M1)
- Any filter outside the documented list (e.g. Ansible/netutils
  filters) — add a native equivalent instead of approximating
- IPv6 in the ipaddr family (M1; fails loudly on parse)

## Variables and layers
Merged global → site → role → device `vars` → device layer;
`extra_vars` in a render request overrides for preview.
`device` (name/site/country/role/tags/vendor/os_family/mgmt_ip)
is always available and cannot be shadowed by a layer.

Selectors match devices by site / country / role / vendor /
os_family / device name / tags (all given keys must match).

## Secrets (contract migrated from intent-to-config)
- Only typed references: `secret("vault://path", version=N)` in a
  template, or `{"$secret_ref": "vault://path", "version": N}` as a
  variable value. Version is mandatory (reproducibility).
- Plaintext secret keys (`password`, `community`, `token`, …) or
  materialized values (`$9$…`, private keys) in variables or the
  template body are rejected actively.
- Stored intended config is the redacted render + refs/versions.
  Resolved secrets never enter DB, logs, diffs, exports, or audit.
- M1 has **no real vault**: well-formed refs render as redacted
  placeholders with `resolution_status:
  reference_only_unresolved_m1`. Malformed/unversioned refs fail
  the render loudly. Real resolution arrives with the encrypted
  execution artifact in M4 (plan v2 §2/§4).

## Validation
`POST /api/templates/{id}/validate` reports distinctly:
`syntax_valid`, `missing_variables`, `secret_refs` (+status),
`capability` (migrated matrix check), `capability_validated`.
Syntactically valid ≠ capability-validated.
