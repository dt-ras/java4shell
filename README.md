# Java4Shell exposure dashboard (Dynatrace Managed, classic dashboard)

Finds every Java process OneAgent monitors, classifies it against the fix releases for **Java4Shell (CVE-2026-114938)**, and creates a **classic dashboard** showing where the vulnerable runtimes are: hosts, Kubernetes namespaces/workloads and individual processes, with links into Dynatrace. A CSV with every Java process is written on every run.

Works on Dynatrace Managed and on SaaS (via the classic API).

## The vulnerability

Memory corruption in the JVM's hardware-accelerated Base64 decoder, fixed by Oracle and the OpenJDK Vulnerability Group on 2026-11-17. CVSS 3.1 8.1 (High) by Oracle, CVSS 4.0 9.2 (Critical) by Calif. An unauthenticated attacker can corrupt JVM memory wherever attacker-controlled Base64 is decoded (HTTP Basic auth, JWT, SAML, cookies). The flaw is in the JDK itself, so dependency scanners do not see it.

Exposure needs all three conditions:

1. An affected Java version.
2. An x86-64 CPU with AVX-512 VBMI (Intel Ice Lake and later, AMD Zen 4 and later). ARM64 does not use the vulnerable code path.
3. Attacker-controlled data reaching the Base64 decoder (true for most internet-facing Java apps).

| Release line | Affected | Fixed in (Oracle / OpenJDK) |
|---|---|---|
| Java 17 | 17.0.6 and later, before the fix | 17.0.21.1 |
| Java 21 | before the fix | 21.0.13.1 |
| Java 25 | before the fix | 25.0.5.1 |
| Java 27 | before the fix | 27.0.1.1 |
| Java 8 Enterprise Performance Pack (Oracle only) | 8u511b33-perf | 8u513-perf |
| Java 8 and 11 (standard builds) | not affected | n/a |
| Java 18-20, 22-24, 26 | end of life, no fix: treat as potentially affected | migrate to 21 or 25 |

Other vendors use their own build numbers (for example Amazon Corretto 17.0.21.1.2, 21.0.13.1.2, 25.0.5.1.2, 27.0.1.1.4). Check the vendor advisory.

**Interim mitigation** (JVM restart needed), only if you cannot update:

- `-XX:-UseBASE64Intrinsics`: disables the hardware-accelerated Base64 path. Targeted, recommended by Calif and AWS.
- `-XX:UseAVX=2`: disables AVX-512 entirely. **x86-64 only**: OpenJDK on ARM does not recognize it and fails to start.

Test either flag on your exact vendor build first. Updating Java is the only complete remediation.

Sources:

- [Dynatrace: Java4Shell (CVE-2026-114938), affected runtimes and fixes](https://www.dynatrace.com/news/blog/java4shell-cve-2026-114938-which-java-runtimes-are-affected-and-how-to-fix-them/)
- [OpenJDK advisory 2026-11-17](https://openjdk.org/groups/vulnerability/advisories/2026-11-17)
- [Oracle Critical Security Patch Update, November 2026](https://www.oracle.com/security-alerts/cspunov2026.html)

The script does not test the CVE directly. It flags any process whose Java version is below the fixed release.

---

## 1. Requirements

| Item | Requirement |
|---|---|
| Python | **3.7 or newer**. One of: `python3`, `python`, or on Windows `py -3` |
| Dependencies | **None.** Standard library only: no `pip install`, no virtualenv |
| OS | Windows, Linux, macOS (same single file) |
| Network | The machine running the script must reach the Dynatrace URL over HTTPS. It can run on a laptop, not on a monitored host |
| Dynatrace | OneAgent monitoring the Java hosts. Kubernetes namespace/workload names require Kubernetes monitoring |

Check Python with `python3 --version` (Windows: `py -3 --version`).

## 2. API token and scopes

Create the token in the Dynatrace UI: **Settings > Integration > Dynatrace API > Generate token**.

| Scope (UI name) | Scope ID | Needed for |
|---|---|---|
| Read entities | `entities.read` | Reading processes, hosts, namespaces, workloads (**always required**) |
| Read configuration | `ReadConfig` | Finding an existing dashboard (`--update`, create check) |
| Write configuration | `WriteConfig` | Creating, updating or validating the dashboard |

Minimum for read-only use (`--no-dashboard`, `--dry-run`): **`entities.read` only**.

The script never modifies monitored entities, settings or tags. It only writes one dashboard. Prefer the hidden prompt or an environment variable over `--token` (command lines end up in shell history), and delete the token when finished.

## 3. Environment URL

| Deployment | `--url` value |
|---|---|
| Managed | `https://<managed-host>/e/<environment-id>` |
| Managed via an Environment ActiveGate | `https://<activegate-host>:9999/e/<environment-id>` |
| SaaS | `https://<tenant-id>.live.dynatrace.com` |

## 4. Run it

Open a terminal in the script's folder. On Windows use `py -3` instead of `python3`.

**Interactive** (prompts for URL and a hidden token), CSV only, nothing written to Dynatrace:

```
python3 java4shell_dashboard.py --no-dashboard
```

**Create the dashboard:**

```
python3 java4shell_dashboard.py --url https://managed.example.com/e/<environment-id> --token dt0c01.XXXX
```

**With environment variables** (Linux / macOS):

```
export DT_URL='https://managed.example.com/e/<environment-id>'
export DT_API_TOKEN='dt0c01.XXXX'   # DT_TOKEN also works
python3 java4shell_dashboard.py
```

Windows PowerShell:

```
$env:DT_URL = 'https://managed.example.com/e/<environment-id>'
$env:DT_API_TOKEN = 'dt0c01.XXXX'
py -3 java4shell_dashboard.py
```

**Refresh an existing dashboard** (same name, owner and sharing are kept). Can be scheduled with cron, systemd or Task Scheduler:

```
python3 java4shell_dashboard.py --url https://managed.example.com/e/<environment-id> --update
```

Without `--update`, an existing dashboard with the same name is never overwritten.

**If the token cannot create dashboards**, write the JSON and import it by hand (**Dashboards (classic) > Import dashboard**). Only `entities.read` is needed:

```
python3 java4shell_dashboard.py --dry-run java4shell.json
```

**Check the dashboard before creating it** (needs `WriteConfig`, creates nothing):

```
python3 java4shell_dashboard.py --validate
```

The terminal output is a table of Java versions with their status, per-status totals, the number of exposed hosts, and the mitigation flags.

### Options

| Option | Purpose |
|---|---|
| `--url`, `--base-url` | Dynatrace URL (env `DT_URL`) |
| `--token` | API token (env `DT_API_TOKEN` or `DT_TOKEN`, or hidden prompt) |
| `--from now-7d` | Timeframe for processes (default `now-24h`; alias `--timeframe`). A process counts if it existed in that timeframe |
| `--running-only` | Only count processes seen in the last 15 minutes (`--running-minutes N` to change) |
| `--csv file.csv` | CSV output (default `java4shell_exposure.csv`, alias `--out`). Written on every run |
| `--no-dashboard` | Only write the CSV and print the summary |
| `--dry-run out.json` | Do not touch Dynatrace dashboards; write the dashboard JSON to a file |
| `--validate` | Ask Dynatrace to validate the dashboard and print any failing constraint |
| `--update` | Update the existing dashboard with this name in place |
| `--name "My name"` | Dashboard name (default `Java4Shell - CVE-2026-114938 exposure`; also the key for `--update`) |
| `--owner user@company.com` | Dashboard owner (default: the owner of the API token; env `DT_DASHBOARD_OWNER`) |
| `--editable-by-all` | Let every user edit the dashboard (needs `WriteConfig`; automatic if the token owner cannot be determined) |
| `--shared` | Share the dashboard with all users (view access) |
| `--layout native` / `markdown` | `native` (default): live tiles. `markdown`: static snapshot |
| `--no-process-tables` | Native layout: leave out the per-process tables |
| `--with-expressions` | Native layout: also write generated `metricExpressions` (about 2x larger; Dynatrace rebuilds them anyway) |
| `--max-rows N` | Markdown layout: entries per list (default 20). The CSV always has everything |
| `--insecure` | Skip TLS verification (self-signed Managed certificate) |
| `--ca-bundle ca.pem` | Trust your own CA certificate instead of using `--insecure` |

## 5. How status is decided

From the version OneAgent detects on each process:

| Status | Meaning |
|---|---|
| `VULNERABLE` | Java 17 from 17.0.6, 21, 25 or 27 below the fixed release |
| `VULNERABLE_EOL` | End-of-life line (18, 19, 20, 22, 23, 24, 26): no official fix, migrate. Shown as `EOL-AFFECTED` in the CSV |
| `PATCHED` | At or above the fixed release, or a line newer than 27 |
| `NOT_AFFECTED` | Standard Java 8, Java 11, Java 17 before 17.0.6 |
| `UNKNOWN` | Version unreadable, a line not covered by the advisory (9, 10, 12-16), or Oracle 8u511 (affected only if it is the Enterprise Performance Pack, which OneAgent cannot tell apart) |

Version tuples are compared as `(feature, interim, update, patch, build)`, so `17.0.21.0.3` is vulnerable, `17.0.21.1` is fixed, and Corretto's `17.0.21.1.2` counts as fixed. The fixed versions are the `JAVA_FIXED` table at the top of the script; edit it if advisories change.

### Caveats

- **Version-only check.** Distro vendors (Red Hat, Ubuntu, SUSE, Debian) and JDK vendors may ship a fix under a different version string. Verify with `rpm -q` / `dpkg -l` and the vendor advisory before closing a finding. At the time of writing some vendors had not yet released fixes for every line (for example Eclipse Temurin 17), so a process on a vendor's latest build can still be exposed.
- **CPU flags are not visible.** The check cannot see AVX-512 VBMI. The CSV and markdown layout report the host CPU architecture (`cpu_arch`) when Dynatrace knows it. An exposed process on an ARM64 host is lower risk.
- **Not restarted.** A JVM upgraded on disk but not restarted still shows the old version. That is correct: it is still exposed.

## 6. Dashboard contents

### Native layout (default): live tiles

Every tile is a metric query (`builtin:pgi.availability.state`) filtered by the Java version OneAgent detected on each process (`softwareTechnologies.version`), so numbers and tables follow the dashboard timeframe. The **Host group / Host** filters at the top narrow the view.

- **Intro text:** how to read the tiles, plus the AVX-512 and distro caveats.
- **Summary:** five count tiles: total (blue), vulnerable (red), end-of-life (orange), patched (green, yellow while nothing is patched), not affected / other (grey).
- **Trends:** all Java processes vs patched over time, next to a mitigation tile.
- **Activity:** packets received on the top 10 hosts running vulnerable or end-of-life Java, to spot traffic spikes or scanning.
- **Remediation:** one row per process (process link, host) for vulnerable and end-of-life processes. Leave out with `--no-process-tables`.
- **Reference:** every Java process, any version.
- **Terms and CVE:** the vulnerability summary and colour guide.

The entity selector matches exact version strings (at most 50 per condition), so the script enumerates the Java versions it knows for each bucket, plus every version it found in the scan. An unknown version is counted in the "total" and "not affected / other" tiles only. Re-run the script after new releases, or when unfamiliar versions appear, to refresh the lists.

### Markdown layout (`--layout markdown`): static snapshot

Vulnerability and mitigation tiles, a verdict and KPI tiles, a version breakdown, a prioritised remediation list with the version to upgrade to, and a process sample. Static: re-run to refresh. Markdown tiles hold at most 1000 characters.

## 7. CSV output

Every run writes a CSV (default `java4shell_exposure.csv`), one row per process, sorted vulnerable first:

| Column | Content |
|---|---|
| `technology` | Always `JAVA` |
| `version` | Version OneAgent detected (empty if unreadable) |
| `status` | `VULNERABLE`, `EOL-AFFECTED`, `UNKNOWN`, `PATCHED` or `NOT_AFFECTED` |
| `process` | Process name |
| `host` | Host the process runs on |
| `listen_ports` | Listening ports |
| `pgi_id`, `pg_id`, `host_id` | Dynatrace entity IDs of the process instance, process group and host |
| `edition` | JVM vendor/edition reported by OneAgent |
| `os` | Host operating system |
| `cpu_arch` | Host CPU architecture, if Dynatrace reports it |
| `fix` | What to upgrade to |
| `note` | Reason for `UNKNOWN` / `EOL` / `NOT_AFFECTED` |
| `cve` | `CVE-2026-114938` for exposed and unknown rows |

## 8. Who can edit the dashboard

By default the dashboard is owned by whoever runs the script: it looks up the owner of the API token and sets it as the dashboard owner. The owner and environment admins can always edit.

- `--owner user@company.com` makes a different user the owner.
- If the token owner cannot be determined, the dashboard is shared so that every user can view and edit it.
- `--editable-by-all` does the same on demand. Setting share permissions needs `WriteConfig`, so it does not work with `--dry-run`: use **Share** on the imported dashboard instead.

## 9. Troubleshooting

| Message | Cause / fix |
|---|---|
| `HTTP 401` | Token invalid, expired or copied incorrectly |
| `HTTP 403 ... missing a required scope` | Add the scope named in the error (see section 2) |
| `HTTP 404` | Wrong URL. Managed needs `https://<host>/e/<environment-id>` |
| `Cannot reach ...` / certificate error | Network or proxy problem, or self-signed certificate: use `--ca-bundle` or `--insecure` |
| `0 Java processes` | No Java monitored in the timeframe: widen with `--from now-7d`; check OneAgent is deployed |
| Everything shows as Compute | Kubernetes monitoring is not enabled, so processes have no namespace relationship |
| `cpu_arch` column empty | Dynatrace does not report the architecture for those hosts |
| Dashboard rejected on import or create | Run `--validate` to see the failing constraint; try `--no-process-tables` or `--layout markdown` |
| Many processes in "not affected / other" | Versions the script does not list. Check the CSV `version` and `status` columns; re-run after updating `JAVA_FIXED` if needed |

## 10. Limits

- The native layout needs the viewing user to have access to process metrics. It adds no data to the environment (no custom metrics).
- Version lists are enumerated (entity selector limit); re-run the script after new releases or when new versions appear.
- The dashboard height is checked against the size Dynatrace has been seen to accept on import (about 4,750 units). The script warns if it is exceeded.
- Kubernetes vs Compute is decided by whether the process belongs to a Kubernetes namespace.
