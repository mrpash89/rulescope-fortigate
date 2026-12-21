# RuleScope

FortiGate security audit, best-practice baseline, rule base cleanup and change control. Read-only, fully on-prem, pure Python 3.9+, zero dependencies.

One firewall or a whole fleet, from the live REST API or from a config backup a client emails you.

**Live demo: [rulescope.mrpash.com](https://rulescope.mrpash.com)** has a fleet dashboard, audit reports, a change report and a remediation script, built from synthetic configs and rebuilt every night from this repository.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/report-overview-dark.png">
  <img alt="Audit report overview: security score, high-severity findings, internet exposure, firmware, best-practice baseline, quick wins and cleanup potential" src="docs/images/report-overview.png">
</picture>

## What it finds

| Area | Checks |
|---|---|
| Internet exposure | Every service reachable from the internet: VIP port-forwards, static NAT, routed inbound rules, admin GUI/SSH on WAN, SSL-VPN portal, IKE listeners. Risky services (RDP, SMB, databases, WinRM, VNC, SNMP, ICS protocols ...) exposed, all-ports exposure, inbound rules without IPS. Severity depends on who can reach it: anyone, some countries, or specific addresses. Local-in deny policies and trusted hosts are taken into account. |
| Rule base | Shadowed deny rules, dead accept rules, redundant rules (provable full coverage, earliest covering rule named), any-to-any, unrestricted outbound, service ALL, zero-hit and stale rules, expired one-time schedules, disabled and undocumented rules, no ISDB deny for Tor/scanner/malicious sources above published services, zones with intrazone allow |
| Device hardening | Telnet/HTTP management, trusted hosts on admins and API users, admins without MFA, API users with super_admin, many super_admins, default `admin` account, lockout threshold and duration, password policy, admin GUI TLS versions, strong-crypto, static-key ciphers, idle timeout, default admin ports, login banner, hostname on the login page, USB auto-install, private data encryption, NTP, SNMP v1/v2c and SNMPv3 without auth-priv, LDAP without TLS, HA monitoring and management interface |
| Firmware | FortiOS lifecycle (end of engineering support, end of support) and the CVEs that affect this exact version, flagged when CISA lists them as exploited in the wild (NIST NVD lookup with local cache) |
| Logging & inspection | Accept rules without logging, event logging off, no central logging (FortiAnalyzer, cloud or syslog), unencrypted log transport, internet-bound rules without security profiles or missing IPS / antivirus / DNS filter / application control, IPS without botnet blocking, DNS filter without C&C blocking, FortiGuard update schedule off, expired subscriptions (API) |
| VPN | Weak IPsec proposals and DH groups, IKEv1 aggressive mode with PSK, phase 2 without PFS, SSL-VPN allowing TLS < 1.2, SSL-VPN on the factory certificate, SSL-VPN tunnel mode still in use (removed in FortiOS 7.6.3) |
| Objects | Unreferenced addresses, groups, services, VIPs |

**Best-practice baseline.** 37 FortiGate practices from Fortinet's hardening guide and administrator best practices, the CIS FortiGate benchmark and the Canadian Cyber Centre advisory AL25-005, each marked Pass, Partial, Fail, Manual check, Not applicable or Not assessed, with the evidence from this configuration. "Not assessed" means the data was not available (for example a token without permission); it never counts as a pass.

Every finding maps to CIS FortiGate 7.0.x v1.4.0, ISO 27001:2022, PCI DSS 4.0 and NIST SP 800-53 r5 controls (indicative, for auditors), and carries an effort tag: quick fix, change window or project.

Outputs: client-ready HTML report (key tiles, executive summary, priority actions, quick wins, best-practice baseline, exposure map, firmware and advisories, compliance appendix), FortiOS remediation script, CSV for Excel (findings and baseline), JSON, change reports with who-changed-what, and a fleet dashboard. Every page has light and dark modes and five color palettes (Harbor, Forest, Ocean, Graphite, High contrast) that readers can switch; printing always uses the light variant.

## Screenshots

All screenshots come from the demo site in [`examples/demo-site`](examples/demo-site) (three made-up firewalls; addresses are documentation ranges). The same three firewalls are live at [rulescope.mrpash.com/demo](https://rulescope.mrpash.com/demo/), built by [`website/`](website/).

| | |
|---|---|
| **Internet exposure**: every service reachable from the internet, with who can reach it and what protects it<br><img alt="Internet exposure table" src="docs/images/report-exposure.png"> | **Best-practice baseline**: 37 practices with the evidence from this configuration<br><img alt="Best-practice baseline with pass and fail status" src="docs/images/report-practices.png"> |
| **Fleet dashboard**: score, firmware status and risky changes for every device<br><img alt="Fleet dashboard" src="docs/images/fleet-dashboard.png"> | **Change report**: what changed since the last snapshot, with alerts for risky changes<br><img alt="Configuration change report with alerts" src="docs/images/change-report.png"> |

## Install

You need Python 3.9 or later. RuleScope uses only the standard library, so there is nothing else to install.

**Run it without installing** (to try it out, or to use it from a folder):

```bash
git clone https://github.com/mrpash89/rulescope-fortigate.git
cd rulescope-fortigate
python3 -m rulescope --version
```

**Install it as a command** (then `rulescope ...` works from any folder):

```bash
pipx install git+https://github.com/mrpash89/rulescope-fortigate.git
pipx ensurepath                   # once, if pipx says its folder is not on your PATH; then open a new terminal
rulescope --version
```

`pipx` keeps RuleScope in its own environment. On Debian and Ubuntu, install it with `sudo apt install pipx`. Plain `pip install` into the system Python is refused there by design.

The examples below use `rulescope ...`. Without installing, type `python3 -m rulescope ...` in the cloned folder instead.

## 1. Read-only API user on the FortiGate

Replace `192.0.2.50` with the IP of the machine that runs rulescope.

```
config system accprofile
    edit "rulescope-ro"
        set secfabgrp read
        set ftviewgrp read
        set authgrp read
        set sysgrp read
        set netgrp read
        set loggrp read
        set fwgrp read
        set vpngrp read
        set utmgrp read
        set wifi read
    next
end
config system api-user
    edit "rulescope"
        set accprofile "rulescope-ro"
        set vdom "root"
        config trusthost
            edit 1
                set ipv4-trusthost 192.0.2.50 255.255.255.255
            next
        end
    next
end
execute api-user generate-key rulescope
```

Skip any profile line your FortiOS version rejects. `sysgrp read` covers admins, password policy, SNMP, HA and licenses; `loggrp read` covers log settings and lets rulescope show who made each change; `utmgrp read` covers IPS and DNS filter profiles. Whatever the token cannot read is reported as "Not assessed", never as a pass. Save the key:

```bash
install -m 600 /dev/null ~/.rulescope-token && nano ~/.rulescope-token
```

## 2. Audit one firewall

Live (hit counters, change log). The FortiGate's admin certificate is usually self-signed, so pin it: rulescope then talks only to the device with exactly that certificate and never sends the token anywhere else.

```bash
rulescope cert --host 192.0.2.1                 # prints the SHA-256 fingerprint; run it from a network path you trust
rulescope audit --host 192.0.2.1 --token-file ~/.rulescope-token --pin-sha256 <fingerprint> \
  --client "Home lab" --auditor "Your Name" \
  --html report.html --cli fix.txt --csv findings.csv --save-snapshot snapshots
```

With a certificate from your own CA use `--ca-file ca.pem` instead of the pin. `--insecure` skips verification and exposes the API token to anyone on the path.

Offline, from a config backup (no device access):

```bash
rulescope audit --config FGT_backup.conf --client "Client Ltd" --html report.html --cli fix.txt
```

Useful options:

| Option | Effect |
|---|---|
| `--usage FILE --usage-since DATE` | Hit counts from a SIEM, FortiAnalyzer or the FortiGate's own JSON (section 3) |
| `--baseline OLD.json` | Adds "Progress since ..." (score change, resolved and new findings). Takes a snapshot or a findings JSON. |
| `--redact [--redact-map map.json]` | Pseudonymizes names (including custom VDOMs and Internet Services), published IPs, hostname and serial, and removes imported usage filenames from reports. Findings are identical. With `--baseline`, use a snapshot rather than findings JSON so both reports share one mapping. Keep the reverse map private. |
| `--wan port1,port2` / `--not-wan port10` | Set the internet-facing interfaces yourself, or remove wrongly detected ones (zone names work too). Fleet inventory keys: `wan =`, `not_wan =` |
| `--advisories online` | Look up known CVEs for this FortiOS version in the NIST NVD (section 4) |
| `--palette forest` | Default palette of the report: `harbor`, `forest`, `ocean`, `graphite`, `contrast`. Readers can still switch it, and light/dark. |
| `--practices-csv baseline.csv` | The best-practice baseline as a spreadsheet with owner and target-date columns |
| `--exceptions FILE` | Apply a local, time-limited [audit exception](#time-limited-audit-exceptions) file to this run. |
| `--fail-on high` | Exit code 2 when any open finding meets or exceeds the selected severity. |
| `--host 192.0.2.1:8443`, `--vdom DMZ` | Non-default admin port, other VDOM |
| `--pin-sha256 FP` / `--ca-file ca.pem` | Certificate check: pin the self-signed certificate, or verify against your CA. `--insecure` turns checks off and is for a lab only, because anyone on the path could capture the token. |

`--redact` cannot be combined with `--save-snapshot`: saved snapshots retain the original data needed for later analysis. Use `collect` separately to save a private snapshot. Client and auditor labels are supplied explicitly and are kept as entered.

### Time-limited audit exceptions

Use `--exceptions` with `audit`, `analyze` or `fleet` to record accepted risks without losing the original evidence. The file is optional. An audit without it treats every finding as open.

Try the [synthetic example](examples/audit-exceptions.json) with the sample firewall. The example includes one policy decision and one expired interface decision.

```bash
rulescope audit --config tests/sample.conf --exceptions examples/audit-exceptions.json \
  --html review.html --json review.json --csv review.csv --cli review.txt
rulescope analyze snapshot.json --exceptions approvals.json --fail-on high
rulescope fleet --inventory fleet.ini --exceptions approvals.json --out site
```

**Create a decision from a private audit.** Copy the device, VDOM and exact check ID from the findings JSON. For a policy copy its `uuid` into `policy_uuid`. For an object copy `object_type` and `object` into `object.type` and `object.name`. Use exactly one target per decision.

```json
{
  "version": 1,
  "exceptions": [
    {
      "device": {"serial": "LAB-001"},
      "vdom": "root",
      "check": "EXPOSED_RISKY",
      "policy_uuid": "11111111-0000-0000-0000-000000000032",
      "owner": "Network operations",
      "reason": "Migration approved under CHG-1042",
      "expires": "2030-02-28"
    },
    {
      "device": {"hostname": "FGT-LAB"},
      "vdom": "root",
      "check": "UNUSED_OBJECT",
      "object": {"type": "firewall address", "name": "Spare host"},
      "owner": "Branch engineering",
      "reason": "Reserved for the planned branch cutover",
      "expires": "2030-03-15"
    }
  ]
}
```

- **Device and VDOM.** Use the serial when present. A backup without a serial uses its hostname. Make sure those hostnames are unique across the fleet. A hostname decision cannot apply to a serial-bearing snapshot. Names, VDOMs, types and check IDs match exactly.
- **Policy identity.** A policy number can be reused. A decision follows a unique, nonzero UUID across renumbering. Missing or duplicate UUIDs leave findings open. UUID matching ignores letter case. A different check on the same target stays open.
- **Expiry.** The first inactive day is `expires`, starting at 00:00 UTC. For example, `2030-02-28` is active through February 27 UTC. Every audit uses the current UTC date, including reanalysis of an older snapshot. Existing reports are static. Run the audit again to see expired decisions reopen.
- **Validation.** Owner, reason and expiry are mandatory. Unknown fields or checks, wildcards, duplicate decisions, invalid dates and numeric policy IDs stop the run before collection. Replace an existing decision to renew it. Keep the approval history in version control with restricted access.

| Output | Effect of an active decision |
|---|---|
| Score, grade, confidence, severity totals, practices and baseline | All findings remain. Accepting a risk never marks it resolved. |
| Console, HTML, JSON and findings CSV | Show active and expired decisions with owner, reason and expiry. JSON includes `exceptions.open_by_severity` and unmatched decisions counted within the device and VDOM. |
| Priority actions, quick wins, cleanup and generated scripts | Exclude active findings. An identical command suggested by another check is withheld as well. Inspect the original evidence before acting. |
| Audit CI gate | `--fail-on` checks open findings, including expired ones. Pre-change `impact` uses its own gates and never consumes audit exceptions. |
| Fleet | Each device report applies only its scoped decisions. The dashboard summarizes counts. Raw snapshots contain no approval data. |

Keep the file and reports private. Anyone able to edit the file can affect the audit gate. Use a trusted copy in CI. `--redact` matches the original identifiers and replaces the owner and reason with `redacted`. Dates and decision status stay visible.

### Review a change before deployment

Use `rulescope impact` with two local files in **approved, proposed** order. Each file can be a FortiOS backup or a RuleScope snapshot. Findings JSON cannot substitute for a snapshot. No credentials, device access or advisory lookup are needed.

```bash
rulescope impact approved.json proposed.conf --vdom root \
  --html impact.html --json impact.json --fail-on-new high
```

- Review the affected policy IDs, new and changed internet-facing services, source and service scope, change alerts and field changes. Shared address and service groups can affect several policies without changing any policy text.
- A change from a country restriction to all sources can raise an existing risk from medium to high. The report calls this an escalation. A change between opaque source objects is labeled “changed” when the direction cannot be established.
- Check coverage losses and unverified rows. For example, an unread policy table cannot prove that a service was removed. An offline backup usually lacks a live snapshot's usage data.
- Select the same VDOM for both inputs. Different known serials or VDOMs stop the comparison. A proposed backup inherits manual WAN overrides from the approved snapshot. Use `--wan` and `--not-wan` to set them on both inputs.

| Exit | Behavior |
|---|---|
| 0 | Review completed and no requested gate fired. Both gates are opt-in. |
| 1 | Input or file error. |
| 2 | `--fail-on-new high` found a new or escalated high finding. Also accepts `medium`, `low` or `info` and includes higher severities. Argument errors also use exit 2. |
| 3 | `--fail-on-coverage-loss` detected evidence lost since approval. The severity gate takes precedence. |

Reports are written before either gate returns. Existing findings with unchanged severity, usage and subscription observations, and findings without comparable evidence do not trip the severity gate. Compare equivalent data sources when enabling the coverage gate.

Impact estimates use the proposed collection date for both audits. Exposure rows describe modeled policy and listener configurations. Routing, order, runtime state and unsupported match criteria can change actual reachability. Review the field changes before deployment and protect the reports like configuration backups.

## 3. Usage data that survives reboots

FortiGate hit counters reset on every reboot. Use a longer export from the same firewall and VDOM when available. Starting with 0.4.3, only an explicit count of zero can produce a zero-hit finding. A policy omitted from an export has unknown usage, even with full session logging. For zero-hit review, export the complete policy inventory with a count for each policy. A terms aggregation alone usually lists only policies with hits.

RuleScope rejects failed requests, malformed counts, timeouts, failed shards and aggregations reporting omitted documents or count errors. Repeat the export with complete results. The start date describes the observation window and cannot fill missing rows. BP20 requires evidence of recent use for each enabled policy before it can pass.

**CSV** (FortiAnalyzer report, SIEM export, Excel): a policy-id column and a hit-count column; last-seen optional. Header names are matched loosely (`policyid`, `Policy ID`, `hits`, `count`, `last_seen` ...), and `,` `;` and tab delimiters all work.

**FortiGate JSON** (good for remote audits; the client runs one command):

```bash
curl -sk -H "Authorization: Bearer $TOKEN" "https://FGT/api/v2/monitor/firewall/policy?vdom=root" > hits.json
```

**OpenSearch / Elasticsearch aggregation** (Wazuh indexer, Graylog, Elastic): run a terms aggregation on the policy-id field and pass the response file as is. Field and index names depend on your decoder or pipeline. Use the index that holds raw FortiGate traffic logs (for Wazuh, the archives index when log-all is enabled).

```bash
curl -sk -u USER:PASS "https://INDEXER:9200/INDEX-PATTERN/_search" -H 'Content-Type: application/json' -d '{
  "size": 0,
  "query": {"bool": {"filter": [{"exists": {"field": "data.policyid"}},
                                {"range": {"timestamp": {"gte": "now-90d"}}}]}},
  "aggs": {"by_policy": {"terms": {"field": "data.policyid", "size": 10000},
           "aggs": {"last_seen": {"max": {"field": "timestamp"}}}}}}' > hits.json

rulescope audit --config FGT_backup.conf --usage hits.json --usage-since 2026-08-06 --html report.html
```

## 4. Firmware lifecycle and known vulnerabilities

The report always shows where the FortiOS branch is in Fortinet's lifecycle: GA, end of engineering support (no more committed fixes) and end of support (no more security patches at all). The dates ship with rulescope and were checked on 2026-11-05, including Fortinet's one-year extension of 7.4 and 7.6. If Fortinet changes them, pass `--lifecycle-file dates.json` (`{"7.4": ["2023-05-11", "2027-05-11", "2028-11-11"]}`).

Known vulnerabilities come from the NIST National Vulnerability Database, queried with the exact version (`cpe:2.3:o:fortinet:fortios:7.4.3`), so only CVEs whose affected range includes the build are listed. CVEs on CISA's Known Exploited Vulnerabilities list are flagged and rated high.

| `--advisories` | Behavior |
|---|---|
| `cache` (default) | Uses results already in `~/.cache/rulescope/nvd` (or `--cache-dir`). No network access. |
| `online` | Refreshes results older than a day from services.nvd.nist.gov (outbound HTTPS, honors `HTTPS_PROXY`), falls back to the cache if NVD is unreachable. |
| `off` | No lookup; the baseline marks the practice as not fully assessed. |

Without a key NVD allows 5 requests per 30 seconds, and rulescope paces itself. A free API key (`--nvd-api-key-file` or `NVD_API_KEY`) raises that tenfold. For air-gapped sites, run `rulescope firmware 7.4.3 7.2.10 --advisories online` on a connected machine and copy the cache folder across. The same command prints the lifecycle and CVEs of any version, which is handy before an upgrade.

A CVE in the list may already be mitigated by a workaround; each one links to its FortiGuard advisory. NVD can lag a few days behind Fortinet's own PSIRT publications.

## 5. Fleet mode

```bash
rulescope fleet --inventory fleet.ini --out site --snapshots snapshots --auditor "Security team"
```

See `examples/fleet.ini.example`. Each section is a device (live `host` or offline `config`). `vdom = root, DMZ` gives one report per VDOM. Devices are collected in parallel (`--workers`), and one failing device does not stop the run.

Output: `site/index.html` (scores, trends, best-practice results, firmware lifecycle and exploited CVEs per device, exposure, cleanup potential, risky-change alerts, most common findings across the fleet, FortiOS versions with their end-of-support dates) plus per device `report.html`, `changes.html`, `findings.csv`, `practices.csv`, `findings.json` and `fix.txt`. Add `--advisories online` to keep vulnerability data fresh (one NVD request per distinct FortiOS version per day). Each report's "Progress since" section compares against a snapshot about `--baseline-days` old (default 30). Snapshots are pruned automatically: the newest 48 are kept, then one per day.

Hourly with systemd:

```bash
sudo useradd --system --home /var/lib/rulescope --create-home rulescope
sudo install -d -m 700 -o rulescope /etc/rulescope
sudo install -m 600 -o rulescope ~/.rulescope-token /etc/rulescope/token
sudo install -m 600 -o rulescope fleet.ini /etc/rulescope/fleet.ini
sudo cp deploy/rulescope-fleet.service deploy/rulescope-fleet.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now rulescope-fleet.timer
```

Serve `/var/lib/rulescope/site` to administrators only (`deploy/nginx-rulescope.conf` restricts by IP and requires basic auth). The pages describe exactly how each firewall is weak.

### Risky-change alerts

Every run compares each device with its previous snapshot. These changes raise alerts:
- Management access added on an internet-facing interface
- New admin or API account
- Trusted hosts removed from an account
- Account profile changed
- New or changed inbound rule from the internet
- Logging disabled on a rule, or event logging disabled
- Two-factor authentication removed from an admin
- strong-crypto disabled, static-key ciphers enabled, admin TLS weakened, admin idle timeout raised above 15 minutes
- Password policy, NTP, scheduled FortiGuard updates or private data encryption disabled; USB auto-install enabled
- SSL-VPN settings changed
- A local-in deny policy removed, or a local-in policy changed
- A deny rule for traffic from the internet removed or disabled, or a rule from the internet moved in the sequence
- An address, service or VIP object (or group) changed that an inbound rule uses

The diff also lists changes to zones, VIP groups and local-in policies. Moving a local-in rule triggers an alert. Tables unavailable in either snapshot are listed separately and excluded from change detection.

Send alerts anywhere with a webhook (JSON with a `text` field, which Slack, Mattermost and workflow-style webhooks accept) and/or `--syslog host:514` (RFC 5424, so the SIEM can alert too). Webhook URLs are secrets, so keep them out of the command line: `--webhook-file /etc/rulescope/webhook` (mode 600) or the `RULESCOPE_WEBHOOK` environment variable. Single device: `rulescope collect ... --diff --webhook-file /etc/rulescope/webhook`.

Alerts are not lost when delivery fails: undelivered alerts are kept on disk and sent again with the next run, the dashboard lists the failure, and the command exits with code 4. The dashboard shows the alerts of the last 7 days.

With API access, each change shows who made it (user, GUI/CLI/API and source IP, time), taken from the FortiGate's system event log. Values of password, PSK and key attributes are masked before anything is stored.

## Reading the results

**Audit confidence** summarizes the evidence available to RuleScope. A high-confidence audit can still have a failing security grade. The indicator leaves the score unchanged.

| Level | What to check |
|---|---|
| Limited | A required input is unavailable, no WAN was identified, an unsupported feature limits coverage, or every enabled policy skipped match checks. Check the listed gaps before relying on the grade. |
| Partial | Some usage, last-use dates, match criteria, automated practice evidence or current firmware advisories are missing. This is common for offline backups. |
| High | No tracked gaps were detected. Manual and inapplicable practices are excluded from the automated total. |

The CLI, HTML and JSON report how many enabled policies have hit counts, which policies skipped match checks, unavailable tables and settings, and the evidence behind the level. The fleet dashboard links each device to its confidence section.

With `--baseline`, check `comparison.score_comparable` before interpreting the grade change. A value of `false` means the evidence or scope changed. A value of `null` means the baseline lacks coverage metadata. Reanalyze the older snapshot when available. Fleet trends flag changes in evidence since the previous run.

Empty files, unrecognized backups and unclosed config sections stop the audit before scoring or saving a snapshot. A recognized partial backup can still be audited. Check the coverage notes before comparing scores.

- **VDOM scope.** Management checks use interfaces assigned to the selected VDOM. In multi-VDOM mode, interfaces with unknown ownership are excluded and coverage is marked incomplete.
- **Cleanup evidence.** API reference counts are tracked by object type and name. Missing counts and ambiguous legacy API counts cannot justify deletion. A directly observed reference takes precedence over a zero count.
- **Upgrading from 0.4.2.** Schema 4 remains readable. Reimport old usage exports to verify zero counts. Older snapshots cannot distinguish inferred zeros from explicit ones. Usage comparisons require evidence for the same policy in both runs. Older findings JSON lacks this information.

- **Score.** Each area starts at 100. Absolute findings cost severity weight × (1 + log2 n), capped at 4× the weight. Hygiene findings cost weight × (1 + 9 × share of rules or objects affected), so 5 unused rules out of 2,000 is a minor issue while 5 out of 10 is not. The overall score is the weighted mean of areas: internet exposure 25%, rule base 20%, device hardening 25%, logging & inspection 15%, VPN 10%, objects 5%. Any high-severity finding (an exploited CVE, an unsupported FortiOS branch, RDP open to the world ...) caps the overall score at 69 (D).
- **Best-practice baseline vs. score.** The score weighs findings by risk; the baseline answers "which recommended practices does this firewall follow". A device can score well and still miss practices with no direct risk weight, such as login banners.
- **Quick wins** are findings fixed by one setting whose command does not change allowed traffic or management access. The report gives them as a separate, ready-to-paste script.
- **Comparisons are fair across versions.** "Progress since" only compares checks that both runs evaluated, so new checks in a newer rulescope, or data an older token could not read, never show up as "new" findings.
- **Internet-facing interfaces** = WAN role ∪ SD-WAN members ∪ default-route egress interfaces ∪ DHCP/PPPoE clients ∪ VIP external interfaces. IPsec tunnels and interfaces whose role is explicitly `lan` or `dmz` are never picked by these guesses, so a default route to an upstream internal network is not misread as the internet. The console and the report list each interface with the reason it was chosen; correct it with `--wan` / `--not-wan`.
- **Coverage findings** are reported only when provable. FQDN, geography, wildcard, ISDB and VIP objects are treated conservatively. The index that makes this fast is verified against brute force in the tests: 10,000 rules take under a second.
- **Remediation script.** Rules are disabled (not deleted) with a dated comment. Anything that changes allowed traffic, VPN peers or management reachability is commented out, including the removal of Telnet or HTTP from an interface. A zero-hit rule gets a live disable command only when the counters are known to cover at least `--stale-days`; after a recent reboot, or when the period is unknown, the command is commented out.
- **Not assessed, never a pass.** When an input could not be read (a token without permission, or a partial backup without `config system global`), the practices that depend on it are "Not assessed". This covers interface, SSL-VPN, IPsec and local-in settings and API users. NTP is "Not assessed" when a backup does not set `ntpsync` explicitly, because its default differs between FortiOS versions.
- **Compliance references** help an auditor find the right control. They are not a certification.

## Remote audit kit (for the audit service)

Ask the client for:
1. An unencrypted config backup (System > Configuration > Backup, encryption off). It still contains encrypted secrets, so use a secure transfer.
2. The hit counts: the `curl` above, or a FortiAnalyzer/SIEM export covering at least 90 days.

Then run:

```bash
rulescope audit --config backup.conf --usage hits.json --client "Client Ltd" --auditor "Your Name" \
  --html report.html --cli fix.txt --csv findings.csv --save-snapshot audits
```

For the follow-up audit, add `--baseline` with the first snapshot: the report then shows the progress the client paid for.

## Security of the tool

The API token is read-only and restricted to one source IP by trusted hosts. Snapshots never contain the raw config, password hashes, PSKs or keys, and are written with mode 600. Reports and dashboards are sensitive: they list weaknesses.

## Security of rulescope itself

Configs you audit may come from anyone, so rulescope treats every name, comment and value in them as hostile:

- **Remediation scripts.** Control characters and line breaks are removed from all config text when it is read, every risky line is commented out line by line, and a final check blocks any script line that is not one of the statements rulescope generates (`config`, `edit`, `set`, `unset`, `append`, `next`, `end`, `move`, `delete`). Blocked lines are marked at the top of the script. Still read every line before you paste it.
- **CSV files** prefix cells that start with `=`, `+`, `-` or `@` so spreadsheets never run them as formulas.
- **Reports and terminal output** escape or strip markup and terminal control codes; report links must be `https://`.
- **Files.** Snapshots are written readable only by the owner; reports and fleet pages never for other users (group-readable, for a web server). Device names never escape the output folder.
- **The API token** is sent only after the certificate check passes (pin or CA). Use a read-only profile and trusted hosts as in section 1.
- **Redirects are never followed**, so the API token, the NVD key and alert texts only go to the host you configured.

Found a security problem? Report it privately, not in a public issue: see [SECURITY.md](SECURITY.md).

## Limits (v0.6.0)

- IPv4 coverage math; IPv6 addresses in unified policies are compared by name.
- Firewall policies, local-in policies, VPN and system settings; proxy and DoS policies are not analyzed yet. Security policies (NGFW policy-based mode), IPv6 policies of FortiOS before 6.4 and IPv6 virtual IPs are not analyzed either: when a device has any, the report says so in its notes instead of showing a clean rule base.
- Rules that use negated addresses, services or internet services are left out of shadow and redundancy detection.
- A static route to a named address or internet service is not treated as a default route.
- A source counts as "anyone" when it is `all`, negated, or covers a /8 or more of public address space (this includes groups built as "everything except ...").
- A local-in deny cannot prove a block if an earlier enabled accept may match. The deny only counts as protection when it is always active, has no negated field, applies to every source and its destination is `all` or contains the interface address.
- Security profiles are checked for presence and botnet blocking, not for full quality (an IPS sensor in monitor mode still counts as IPS).
- Partial overlaps (rule B only partly covered by A) are not reported, only full coverage.
- Redundancy, shadow and broad-match checks exclude policies with unsupported ZTNA tags, IPv6 Internet Service or vendor-MAC matching, or address/service negation. Snapshots use schema 4 and retain only the unsupported criterion names. Coverage in schema 1–3 snapshots is unknown because those criteria were discarded; import the original backup or collect again to assess it. Other analysis continues, and excluded policies do not contribute coverage-based cleanup recommendations. Comparisons omit these findings unless both runs fully assessed matching; older findings JSON without completeness information is also excluded.
- Config backups omit default values. rulescope fills in FortiOS defaults where they are known for the version; where a default differs between versions and is not known (for example admin TLS versions before 7.0), the setting is marked not assessed instead of guessed.
- The REST API paths are validated against a mock; check your first live run's notes for endpoints your FortiOS version names differently.

## Tests

```bash
python3 -m unittest discover -s tests -v
python3 tests/bench.py 10000          # performance on a synthetic 10k-rule base
RULESCOPE_FUZZ_ROUNDS=5000 python3 -m unittest tests.test_fuzz     # longer run of the randomized tests
```

`tests/test_fuzz.py` feeds randomly built hostile configs through the parser and every output, and checks that no text from a config can become a script statement, a spreadsheet formula, a terminal control code, an HTML tag or a path outside the output folder. It is deterministic: a failure prints the seed and round that reproduce it.

Changes per release are in [CHANGELOG.md](CHANGELOG.md); how to contribute is in [CONTRIBUTING.md](CONTRIBUTING.md).

### Continuous integration and release preparation

GitHub Actions runs the full suite on Linux with Python 3.9–3.15 and on macOS with
Python 3.15 for every pull request and push to `main`. The `ci` check requires all
of those tests, the synthetic 10,000-policy benchmark, distribution builds and
installed-package smoke tests to pass. Benchmark timings are recorded without a
wall-clock performance threshold. Configure `ci` as a required check in the
repository's branch rules after the workflow is merged.

Windows runs the full suite as an informational job. Windows has no POSIX permission
bits, so the file-mode checks are skipped there: reports and snapshots get the
permissions of the folder they are written to. On Windows, keep the output folder
readable only by your account. Python 3.16 prerelease tests are also informational
and run on the weekly schedule and manual dispatch. These jobs do not block `ci`.
Update the stable matrix and prerelease version as Python releases advance.

Packaging builds an sdist and then a wheel from it. The wheel is installed without
dependencies into temporary environments outside the checkout on Python 3.9 and 3.15.
`tests/package_smoke.py` checks the installed CLI, snapshot collection, reports,
redacted baseline comparison, diff and failure exit codes using `tests/sample.conf`.
Only the distributions and their SHA-256 checksums are uploaded, with seven-day retention.

To prepare a release, create a `vVERSION` tag matching the package version,
then manually run **CI** for that tag with **draft-release** enabled. After `ci`
passes, the workflow creates a draft GitHub Release containing the exact tested
distributions and checksums. A maintainer reviews and publishes the draft in GitHub.
The workflow does not publish to PyPI. Ordinary CI jobs have read-only repository
permissions; only the explicitly requested draft-release job receives release write access.

## License

Copyright 2026 Pavel Simanovski

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for the full text.

rulescope is provided "as is", without warranty of any kind. It reads configurations and never changes them; review every remediation script before applying it to a firewall.
