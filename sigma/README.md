# Sigma + MITRE ATT&CK Mapping Pack

Sigma YAML exports of ThreatLens's four existing authentication
detection rules, each mapped to MITRE ATT&CK. These are exports of the
rules ThreatLens already runs — not a new detection engine, and they do
not change ThreatLens behavior.

## Mapping

| ThreatLens rule | Sigma file | ATT&CK technique | Tactic | Fit |
|---|---|---|---|---|
| Brute force (`brute_force`) | `brute_force.yml` | [T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) | Credential Access | Partial — the detector counts failures per source IP regardless of how many usernames were targeted, so spraying patterns can also trip it |
| Password spraying (`password_spraying`) | `password_spraying.yml` | [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/) | Credential Access | Partial — one source failing against many usernames is consistent with spraying, but the detector does not observe password reuse |
| Credential stuffing (`credential_stuffing`) | `credential_stuffing.yml` | [T1110.004 Credential Stuffing](https://attack.mitre.org/techniques/T1110/004/) | Credential Access | Partial — distributed source IPs per username suggests stuffing but cannot confirm reuse of breached credentials; legitimate travel/VPN use can match |
| Success after failures (`success_after_failures`) | `success_after_failures.yml` | [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) | Credential Access | Contextual — mapped to the precursor brute-force activity only. A success after failures does not prove compromise, so this is deliberately **not** claimed as Valid Accounts (T1078) |

## Thresholds mirror the code defaults

Correlation thresholds and timespans reflect the detector defaults in
`app/config.py` / `app/detection/`:

- Brute force: `event_count` ≥ 5 failures grouped by `src_ip`, `5m`
- Password spraying: `value_count` of distinct `user` ≥ 5 grouped by
  `src_ip`, `10m`
- Credential stuffing: `value_count` of distinct `src_ip` ≥ 5 grouped by
  `user`, `10m` (counts successes and failures, like the detector)
- Success after failures: `temporal_ordered` failures-then-success
  grouped by `src_ip`, `10m`. Sigma temporal correlation cannot express
  ThreatLens's exact "≥ 3 failures first" requirement, so this export
  approximates it with one failure followed by one success and may fire on fewer failures.
  Password-only selections can miss detector alerts involving other authentication
  methods, including public key authentication.

ThreatLens escalates brute force, password spraying, and credential stuffing
alerts from medium to high at twice their respective thresholds; those Sigma
exports use `level: medium`. Success after failures is always high in
ThreatLens and its export uses `level: high`. If you tune ThreatLens thresholds via environment
settings, update these files to match — the tests in
`tests/test_sigma_pack.py` fail when the exports drift from the code
defaults.

## Field-mapping assumptions

Rules assume Linux `sshd` auth logs normalized with at least:

- `message` — raw log line containing `Failed password` /
  `Accepted password`
- `src_ip` — source IP address
- `user` — targeted username

The three `ssh_*_event.yml` files provide reusable event selections. The four
correlation files reference these selections by UUID; load the entire pack
when converting them. Rename these fields (or add a Sigma pipeline) to match
your SIEM's schema before use.

## Validating the pack

Install optional development tooling with `pip install pysigma`, then run
`pytest tests/test_sigma_pack.py`. pySigma is not a ThreatLens runtime
dependency. Backend packages are installed separately; validate conversion
with your target backend as well. In a pySigma 2.5.0 validation run, Splunk
and SQLite backends converted all four correlations, while Elasticsearch
Lucene, EQL, and ES|QL backends supported subsets.

## Limitations

- Sigma correlation support (`event_count`, `value_count`,
  `temporal_ordered`) varies by backend/converter; validate against
  your target before relying on these.
- Rules are `status: experimental` and select password authentication log
  lines only. ThreatLens also parses SSH-format entries for other methods,
  including `publickey`, and its detectors operate on the parsed results.
  The export can therefore miss alerts involving those events; its `sshd`
  logsource also limits coverage to that service.
