#!/usr/bin/env python3
"""
Java4Shell (CVE-2026-114938) exposure finder for Dynatrace Managed (also works on SaaS).

Pure Python 3.7+ standard library: runs unchanged on Windows, Linux and macOS.

What it does
  1. Reads every process (PROCESS_GROUP_INSTANCE) that OneAgent reports as running Java
     through the Environment API v2 (/api/v2/entities).
  2. Classifies each one from the JVM version OneAgent detected:
        VULNERABLE      affected release without the fix
        VULNERABLE_EOL  end-of-life line (18-20, 22-24, 26): no official fix, migrate
        PATCHED         fixed release or newer
        NOT_AFFECTED    Java 8, 11, 17 before 17.0.6 (standard builds)
        UNKNOWN         version unreadable, or needs a manual check (see notes)
  3. Writes a CSV with every Java process and, optionally, creates / updates a classic
     dashboard (Config API v1) with the exposed hosts / workloads / processes.

The flaw (Oracle/OpenJDK advisory of 2026-11-17): memory corruption in the hardware-accelerated
Base64 decoder. Reachable only on x86-64 CPUs with AVX-512 VBMI (Intel Ice Lake+, AMD Zen 4+);
ARM64 does not use the code path. The script reports the host CPU architecture when Dynatrace
knows it, but status is version-based: it cannot see CPU flags.

Fixed versions (Oracle / OpenJDK)
  Java 17  17.0.21.1   (affected from 17.0.6)
  Java 21  21.0.13.1
  Java 25  25.0.5.1
  Java 27  27.0.1.1
  Java 8 Enterprise Performance Pack (Oracle only): 8u513-perf (8u511b33-perf affected)
  Other vendors use their own build numbers (Corretto 17.0.21.1.2, 21.0.13.1.2, 25.0.5.1.2,
  27.0.1.1.4 ...): check the vendor advisory. Edit JAVA_FIXED below if advisories change.
  Sources:
    https://www.dynatrace.com/news/blog/java4shell-cve-2026-114938-which-java-runtimes-are-affected-and-how-to-fix-them/
    https://openjdk.org/groups/vulnerability/advisories/2026-11-17
    https://www.oracle.com/security-alerts/cspunov2026.html

Interim mitigation (JVM restart needed): -XX:-UseBASE64Intrinsics (preferred) or -XX:UseAVX=2
(x86-64 only: it stops OpenJDK on ARM from starting). Updating Java is the only full fix.

Caveats
  - Version-only check. Distro vendors may ship a fix under a different version string, so
    verify with rpm -q / dpkg -l before closing a finding.
  - A process upgraded on disk but not restarted still shows the old version: still exposed.
  - Dependency scanners do not see this: the flaw is in the JDK itself.

Authentication: API token (Authorization: Api-Token ...) with scopes
  entities.read              (Read entities, always required)
  ReadConfig + WriteConfig   (only to create/update/validate the dashboard)
Token: --token, env DT_API_TOKEN (or DT_TOKEN), or the hidden prompt.
URL: Managed https://<host>/e/<env-id>; via Environment ActiveGate https://<ag>:9999/e/<env-id>;
SaaS https://<id>.live.dynatrace.com
"""
import argparse
import csv
import getpass
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict

CVE = "CVE-2026-114938"
DASHBOARD_NAME = "Java4Shell - CVE-2026-114938 exposure"

# Version tuples are (feature, interim, update, patch, build). 1.8.0_511 is (8, 0, 511, 0, 0).
JAVA_FIXED = {17: (17, 0, 21, 1, 0), 21: (21, 0, 13, 1, 0), 25: (25, 0, 5, 1, 0), 27: (27, 0, 1, 1, 0)}
JAVA17_FIRST_AFFECTED = (17, 0, 6, 0, 0)
JAVA8_EPP_FIXED = 513  # Oracle Java 8 Enterprise Performance Pack 8u513-perf
NOT_AFFECTED_LINES = {8, 11}  # standard builds
EOL_LINES = {18, 19, 20, 22, 23, 24, 26}  # post-17 lines with no fix: "treat as potentially affected"

VULN, EOL, PATCHED, NOT_AFFECTED, UNKNOWN = "VULNERABLE", "VULNERABLE_EOL", "PATCHED", "NOT_AFFECTED", "UNKNOWN"
ICON = {VULN: "\U0001F534", EOL: "\U0001F7E0", PATCHED: "\U0001F7E2", NOT_AFFECTED: "\U0001F7E2", UNKNOWN: "⚪"}
EXPOSED = (VULN, EOL)
REL_TYPES = ("HOST", "PROCESS_GROUP", "CLOUD_APPLICATION", "CLOUD_APPLICATION_NAMESPACE", "KUBERNETES_CLUSTER")
MITIGATION = "-XX:-UseBASE64Intrinsics (or -XX:UseAVX=2 on x86-64 only), then restart the JVM"


# --------------------------------------------------------------------------- #
# Version classification
# --------------------------------------------------------------------------- #
def parse_java_version(raw):
    """OneAgent Java versions: 11.0.5, 25.0.4.1, 21.0.13.0.3 or legacy 1.8.0_111. Returns a 5-tuple or None."""
    s = (raw or "").strip()
    m = re.match(r"1\.(\d+)\.0(?:_(\d+))?", s)
    if m:
        return int(m.group(1)), 0, int(m.group(2) or 0), 0, 0
    m = re.match(r"(\d+)((?:\.\d+){0,4})", s)
    if not m:
        return None
    parts = [int(m.group(1))] + [int(x) for x in m.group(2).split(".")[1:]]
    return tuple(parts + [0] * (5 - len(parts)))


def version_str(v):
    if v[0] == 8:
        return "8u%d" % v[2]
    parts = list(v)
    while len(parts) > 3 and parts[-1] == 0:
        parts.pop()
    return ".".join(map(str, parts))


def classify(raw, edition=""):
    """Returns (status, note)."""
    v = parse_java_version(raw)
    if v is None:
        return UNKNOWN, "version not readable"
    f = v[0]
    if f == 8:
        if re.search(r"oracle", edition or "", re.I) and v[2] == 511:
            return UNKNOWN, "Oracle 8u511: affected only if this is the Enterprise Performance Pack (8u511b33-perf)"
        return NOT_AFFECTED, "standard Java 8 is not affected"
    if f == 11:
        return NOT_AFFECTED, "standard Java 11 is not affected"
    if f in JAVA_FIXED:
        if f == 17 and v < JAVA17_FIRST_AFFECTED:
            return NOT_AFFECTED, "17 before 17.0.6 does not contain the affected code"
        return (PATCHED, "") if v >= JAVA_FIXED[f] else (VULN, "")
    if f > max(JAVA_FIXED):
        return PATCHED, "newer than the newest known line"
    if f in EOL_LINES:
        return EOL, "end-of-life line, no official fix"
    return UNKNOWN, "line not covered by the advisory (9, 10, 12-16): check the vendor"


def fix_for(raw, status):
    v = parse_java_version(raw)
    if status in (PATCHED, NOT_AFFECTED):
        return "ok"
    if status == UNKNOWN or v is None:
        return "check manually"
    if v[0] in JAVA_FIXED:
        return version_str(JAVA_FIXED[v[0]]) + " or vendor equivalent"
    return "migrate to Java 21 or 25 (LTS)"


# --------------------------------------------------------------------------- #
# Dynatrace API client
# --------------------------------------------------------------------------- #
class DT:
    def __init__(self, base, token, verify=True, ca_bundle=None, timeout=60):
        self.base = base.rstrip("/")
        self.token = token
        self.timeout = timeout
        if not verify:
            self.ctx = ssl._create_unverified_context()
        else:
            self.ctx = ssl.create_default_context(cafile=ca_bundle) if ca_bundle else None

    def call(self, method, path, params=None, body=None):
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Authorization": "Api-Token " + self.token, "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json; charset=utf-8"
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        for attempt in range(4):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx) as r:
                    raw = r.read()
                    return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as e:
                detail = e.read().decode("utf-8", "replace")[:4000]
                if e.code in (429, 502, 503) and attempt < 3:
                    time.sleep(2 ** attempt * 2)
                    continue
                hint = {401: " (token invalid/expired)",
                        403: " (token is missing a required scope)",
                        404: " (check the URL; Managed needs https://<host>/e/<env-id>)"}.get(e.code, "")
                raise SystemExit("HTTP %s on %s %s%s\n%s" % (e.code, method, path, hint, detail))
            except urllib.error.URLError as e:
                raise SystemExit("Cannot reach %s: %s\n(self-signed Managed cert? try --insecure "
                                 "or --ca-bundle file.pem)" % (self.base, e.reason))

    def token_owner(self):
        try:
            return self.call("POST", "/api/v2/apiTokens/lookup", body={"token": self.token}).get("owner") or None
        except SystemExit:
            return None

    def share_with_all_as_editors(self, dashboard_id):
        try:
            self.call("PUT", "/api/config/v1/dashboards/%s/shareSettings" % dashboard_id,
                      body={"id": dashboard_id, "enabled": True, "permissions": [{"type": "ALL", "permission": "EDIT"}]})
            return True
        except SystemExit as e:
            print("Warning: could not share the dashboard with all users as editors: %s" % str(e).splitlines()[0])
            return False

    def entities(self, selector, fields, frm, page_size=500):
        params = {"entitySelector": selector, "fields": fields, "pageSize": page_size, "from": frm}
        out = []
        while True:
            r = self.call("GET", "/api/v2/entities", params)
            out.extend(r.get("entities", []))
            nxt = r.get("nextPageKey")
            if not nxt:
                return out
            params = {"nextPageKey": nxt}


def normalize_base(url):
    url = url.strip().rstrip("/")
    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url
    return url


# --------------------------------------------------------------------------- #
# Data collection
# --------------------------------------------------------------------------- #
def collect(dt, frm, running_minutes):
    print("Reading Java processes (%s) ..." % frm)
    pgis = dt.entities('type("PROCESS_GROUP_INSTANCE"),softwareTechnologies("JAVA")',
                       "+properties,+fromRelationships,+toRelationships", frm)

    found = []  # (entity, version, edition)
    for e in pgis:
        hits = [t for t in (e.get("properties") or {}).get("softwareTechnologies") or []
                if str(t.get("type", "")).upper() == "JAVA"]
        if hits:
            found.append((e, next((t.get("version") for t in hits if t.get("version")), ""),
                          next((t.get("edition") for t in hits if t.get("edition")), "")))
    print("  %d Java processes" % len(found))

    # Kubernetes context hangs off the container group instance
    cgi_ids = sorted({r["id"] for e, _, _ in found for rels in (e.get("fromRelationships") or {}).values()
                      for r in rels if r.get("type") == "CONTAINER_GROUP_INSTANCE"})
    cgi_rels = {}
    for i in range(0, len(cgi_ids), 50):
        sel = 'type("CONTAINER_GROUP_INSTANCE"),entityId(%s)' % ",".join('"%s"' % c for c in cgi_ids[i:i + 50])
        for c in dt.entities(sel, "+fromRelationships", "now-30d"):
            cgi_rels[c["entityId"]] = c.get("fromRelationships") or {}

    def related(e):
        groups = [e.get("fromRelationships") or {}, e.get("toRelationships") or {}]
        for rels in (e.get("fromRelationships") or {}).values():
            groups += [cgi_rels[r["id"]] for r in rels if r.get("id") in cgi_rels]
        rel = defaultdict(list)
        for group in groups:
            for rels in group.values():
                for r in rels:
                    if r.get("type") in REL_TYPES and r["id"] not in rel[r["type"]]:
                        rel[r["type"]].append(r["id"])
        return rel

    wanted = defaultdict(set)
    for e, _, _ in found:
        for t, ids in related(e).items():
            wanted[t].update(ids)
    names, host_os, host_arch = {}, {}, {}
    for etype, idset in wanted.items():  # one type per query, mixed types are rejected
        ids = sorted(idset)
        for i in range(0, len(ids), 50):
            sel = 'type("%s"),entityId(%s)' % (etype, ",".join('"%s"' % c for c in ids[i:i + 50]))
            for ent in dt.entities(sel, "+properties" if etype == "HOST" else "", "now-30d"):
                names[ent["entityId"]] = ent.get("displayName") or ent["entityId"]
                if etype == "HOST":
                    p = ent.get("properties") or {}
                    host_os[ent["entityId"]] = p.get("osType") or ""
                    host_arch[ent["entityId"]] = p.get("osArchitecture") or ""

    now_ms = time.time() * 1000
    rows = []
    for e, ver, edition in found:
        rel = related(e)

        def first(t):
            return names.get(rel[t][0], rel[t][0]) if rel.get(t) else ""

        ns, cluster, workload = first("CLOUD_APPLICATION_NAMESPACE"), first("KUBERNETES_CLUSTER"), first("CLOUD_APPLICATION")
        host_id = rel["HOST"][0] if rel.get("HOST") else ""
        pg_id = rel["PROCESS_GROUP"][0] if rel.get("PROCESS_GROUP") else ""
        props = e.get("properties") or {}
        last = e.get("lastSeenTms") or 0
        running = (now_ms - last) <= running_minutes * 60000 if last else True
        status, note = classify(ver, edition)
        rows.append({
            "id": e["entityId"], "name": e.get("displayName", ""), "edition": edition,
            "status": status, "note": note, "version": ver or "n/a",
            "scope": "Kubernetes" if ns else "Compute",
            "environment": ns if ns else first("HOST"),
            "cluster": cluster, "workload": workload or first("PROCESS_GROUP") or e.get("displayName", ""),
            "host": first("HOST"), "host_id": host_id, "pg_id": pg_id,
            "os": host_os.get(host_id, ""), "arch": host_arch.get(host_id, ""),
            "ports": ",".join(str(x) for x in props.get("listenPorts") or []),
            "state": "running" if running else "ended",
        })
    return rows


# --------------------------------------------------------------------------- #
# Classic dashboard (markdown tiles)
# --------------------------------------------------------------------------- #
def esc(s):
    return str(s).replace("|", "/").replace("\n", " ").replace("\r", " ")


def bar(n, total, width=12):
    filled = 0 if not total else max(1 if n else 0, round(width * n / total))
    return "█" * filled + "░" * (width - filled)


def short_name(name, n=42):
    m = re.search(r"\(([^)]+)\)", name or "")
    return (m.group(1) if m else name or "")[:n]


def est_height(lines, col_width):
    chars = max(30, int((col_width - 60) / 7.0))
    n = sum(-(-max(1, len(re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", l))) // chars) for l in lines)
    return max(76, 38 * -(-(40 + 21 * n) // 38))


def build_dashboard_markdown(base, rows, args):
    LIMIT, W = 1000, 1520  # markdown tiles hold at most 1000 chars
    if args.running_only:
        rows = [r for r in rows if r["state"] == "running"]
    bad = [r for r in rows if r["status"] in EXPOSED]
    eol = [r for r in bad if r["status"] == EOL]
    unknown = [r for r in rows if r["status"] == UNKNOWN]
    arm = [r for r in bad if "ARM" in r["arch"].upper()]
    running = [r for r in rows if r["state"] == "running"]
    ok_running = [r for r in running if r["status"] in (PATCHED, NOT_AFFECTED)]
    compliance = 100.0 * len(ok_running) / len(running) if running else 100.0
    stamp = time.strftime("%Y-%m-%d %H:%M %Z")

    def link(kind, eid, label):
        return "[%s](%s/#%s;id=%s)" % (esc(label), base, kind, eid) if eid else esc(label)

    targets = {}
    for r in bad:
        key = (r["scope"], r["cluster"], r["environment"], r["workload"] if r["scope"] == "Kubernetes" else r["host"])
        t = targets.setdefault(key, {"rows": [], "pg": r["pg_id"], "host": r["host_id"]})
        t["rows"].append(r)
    envs = {(r["scope"], r["environment"]) for r in bad}

    tiles = []

    def md(name, text, top, left, width, height):
        tiles.append({"name": name, "tileType": "MARKDOWN", "configured": True,
                      "bounds": {"top": top, "left": left, "width": width, "height": height}, "tileFilter": {},
                      "markdown": text if len(text) <= LIMIT else text[:LIMIT - 4] + " ..."})

    def header(text, top):
        tiles.append({"name": text, "tileType": "HEADER", "configured": True,
                      "bounds": {"top": top, "left": 0, "width": W, "height": 38}, "tileFilter": {}})
        return top + 38

    def cards(name, lines, top, cols=2, empty="_Nothing to show._"):
        chunks, cur = [], []
        for l in lines:
            if cur and len("\n".join(cur + [l])) > LIMIT - 40:
                chunks.append(cur)
                cur = []
            cur.append(l)
        if cur:
            chunks.append(cur)
        if not chunks:
            chunks = [[empty]]
        width = W // cols
        for i in range(0, len(chunks), cols):
            row = chunks[i:i + cols]
            h = max(est_height(c, width) for c in row)
            for j, c in enumerate(row):
                n = i + j
                md(name if len(chunks) == 1 else "%s (%d/%d)" % (name, n + 1, len(chunks)),
                   "\n".join(c), top, j * width, width, h)
            top += h
        return top

    # ---- the vulnerability
    top = header("JAVA4SHELL   |   %s   |   snapshot %s" % (CVE, stamp), 0)
    md("About the vulnerability",
       "**Memory corruption in the JVM's hardware-accelerated Base64 decoder** (CVSS 3.1 8.1 High by Oracle, "
       "CVSS 4.0 9.2 Critical by Calif). Unauthenticated, reachable through any code that decodes attacker-controlled "
       "Base64 (HTTP Basic auth, JWT, SAML, cookies). Needs **x86-64 with AVX-512 VBMI**; ARM64 is not affected. "
       "Fixed in **17.0.21.1, 21.0.13.1, 25.0.5.1, 27.0.1.1** (Oracle/OpenJDK builds; other vendors differ). "
       "Java 8 and 11 are not affected.", top, 0, W // 2, 190)
    md("Mitigation if you cannot update now",
       "Restart the JVM with `-XX:-UseBASE64Intrinsics` (targeted, recommended) or `-XX:UseAVX=2` "
       "(**x86-64 only**: OpenJDK on ARM fails to start with it). Test the flag on your exact vendor build first. "
       "**Updating Java is the only full fix.**\n\nVendor status moves fast: check your vendor's advisory "
       "(Corretto, Temurin, Zulu, Liberica, SapMachine, Microsoft, Red Hat).", top, W // 2, W // 2, 190)
    top += 190

    # ---- summary
    top = header("EXECUTIVE SUMMARY", top)
    if not rows:
        verdict = "# ⚪ No Java processes found\nNothing detected in timeframe `%s`." % args.frm
    elif not bad:
        verdict = "# \U0001F7E2 No exposed Java processes\nAll %d processes are patched or not affected." % len(rows)
    else:
        verdict = ("# \U0001F534 %d of %d Java processes exposed\n**%.1f%%** need action\n\n"
                   "**%d** workloads / hosts to fix across **%d** environments" %
                   (len(bad), len(rows), 100.0 * len(bad) / len(rows), len(targets), len(envs)))
        if eol:
            verdict += "\n\n⚠ **%d are end-of-life**: no patch exists, migrate." % len(eol)
        if arm:
            verdict += "\n\nℹ %d exposed process(es) run on ARM64 hosts, where the vulnerable path is not used." % len(arm)
    md("Verdict", verdict, top, 0, 760, 266)

    by_ver = Counter((r["version"], r["status"]) for r in rows)
    mx = max(by_ver.values(), default=0)
    vl = ["* %s **%s**  `%s`  %d" % (ICON[st], v, bar(n, mx), n) for (v, st), n in
          sorted(by_ver.items(), key=lambda x: (-x[1], x[0]))[:8]]
    if len(by_ver) > 8:
        vl.append("_+%d more versions (see CSV)_" % (len(by_ver) - 8))
    md("Top Java versions in use", "\n".join(vl) or "_none_", top + 266, 0, 760, 190)

    def kpi(label, value, col, row, icon=""):
        md(label, "# %s%s\n%s" % (icon + " " if icon else "", value, label), top + row * 114, 760 + col * 380, 380, 114)

    red = "\U0001F534" if bad else "\U0001F7E2"
    kpi("vulnerable (fix available)", len(bad) - len(eol), 0, 0, red)
    kpi("end-of-life, no fix", len(eol), 1, 0, "\U0001F7E0" if eol else "\U0001F7E2")
    kpi("workloads / hosts to fix", len(targets), 0, 1, red)
    kpi("compliance (ok / running)", "%.1f%%" % compliance, 1, 1, red if compliance < 100 else "\U0001F7E2")
    kpi("Kubernetes exposed", sum(1 for r in bad if r["scope"] == "Kubernetes"), 0, 2, red)
    kpi("Compute exposed", sum(1 for r in bad if r["scope"] == "Compute"), 1, 2, red)
    kpi("unknown / manual check", len(unknown), 0, 3, "⚪")
    kpi("on ARM64 hosts (lower risk)", len(arm), 1, 3, "ℹ")
    top += 456

    # ---- remediation
    top = header("REMEDIATION PLAN   |   what to upgrade, and where", top)

    def target_line(key, t):
        scope, cluster, env, loc = key
        rs = t["rows"]
        icon = ICON[VULN] if any(r["status"] == VULN for r in rs) else ICON[EOL]
        vers = ", ".join(sorted({r["version"] for r in rs}))
        fixes = " / ".join(sorted({fix_for(r["version"], r["status"]) for r in rs}))
        if scope == "Kubernetes":
            name = link("processgroupdetails", t["pg"], loc[:40])
            where = "%s%s" % (esc(env[:30]), " · " + esc(cluster[:20]) if cluster else "")
        else:
            name = link("hostdetails", t["host"], loc[:45])
            where = "host"
        return "* %s **%s** · %s · Java %s → **%s** · %d proc" % (icon, name, where, esc(vers[:30]), esc(fixes[:48]), len(rs))

    ordered = sorted(targets.items(), key=lambda x: (min(r["status"] != VULN for r in x[1]["rows"]), -len(x[1]["rows"])))
    lines = [target_line(k, v) for k, v in ordered[:args.max_rows]]
    if len(ordered) > args.max_rows:
        lines.append("_+%d more targets (see CSV)_" % (len(ordered) - args.max_rows))
    top = cards("%d workloads / hosts to fix" % len(targets), lines, top, empty="No exposed workloads or hosts.")

    top = header("PROCESS DETAIL   |   vulnerable processes (open in Dynatrace)", top)
    plines = ["* %s **Java %s** · %s · %s · %s%s" % (
        ICON[r["status"]], r["version"], esc(r["environment"][:28]), link("processdetails", r["id"], short_name(r["name"])),
        r["state"], " · " + esc(r["arch"]) if r["arch"] else "")
        for r in sorted(bad, key=lambda r: (r["status"], r["environment"], r["name"]))[:args.max_rows]]
    if len(bad) > args.max_rows:
        plines.append("_Showing %d of %d processes. Full list: CSV._" % (args.max_rows, len(bad)))
    top = cards("Vulnerable processes", plines, top)

    if unknown:
        ul = ["* ⚪ Java %s · %s · %s · _%s_" % (esc(r["version"]), esc(r["environment"][:28]),
                                                link("processdetails", r["id"], short_name(r["name"])), esc(r["note"][:50]))
              for r in unknown[:args.max_rows]]
        top = cards("Manual check needed", ul, top)

    top = header("ABOUT THIS DASHBOARD", top)
    md("Method and caveats",
       "Status comes from the JVM version OneAgent detected (version-only). Vendors number builds differently "
       "(Oracle/OpenJDK 17.0.21.1, Corretto 17.0.21.1.2): confirm with the vendor advisory and, for distro packages, "
       "`rpm -q` / `dpkg -l`. CPU flags (AVX-512 VBMI) are not visible to this check. A JVM upgraded but not restarted "
       "still shows the old version. Timeframe `%s`%s. Re-run the script to refresh." %
       (args.frm, ", running only" if args.running_only else ""), top, 0, W, 190)

    return {"dashboardMetadata": {"name": args.name, "shared": args.shared, "owner": args.owner,
                                  "dashboardFilter": {"timeframe": "-2h"}, "hasConsistentColors": False},
            "tiles": tiles}


# --------------------------------------------------------------------------- #
# Native layout: live Data explorer tiles (single values, trend graph, process tables)
# --------------------------------------------------------------------------- #
PGI_DIM = "dt.entity.process_group_instance"
VALUE_NAME = "Processes"                     # series name on single values / tables; threshold rules refer to it
SERIES_NAMES = ["All processes", "Patched"]  # trend graph legend
MAX_VERSIONS_PER_PREDICATE = 50              # entity selector limit for softwareTechnologies.version
MAX_IMPORT_HEIGHT = 4750                     # Dynatrace rejected imports 5,244 units tall; 4,750 imported fine


def _chunks(items, n):
    for i in range(0, len(items), n):
        yield items[i:i + n]


def _dedupe(items):
    seen, out = set(), []
    for i in items:
        if i not in seen:
            seen.add(i)
            out.append(i)
    return out


def version_buckets(rows):
    """Exact Java version strings per bucket (the entity selector matches exact versions, so each bucket is
    enumerated), plus every version the scan actually found. OneAgent strings look like 21.0.13.0.3, 17.0.21.1.2."""
    pre = ["", ".0", ".1", ".2", ".0.1", ".0.2", ".0.3", ".0.4"]
    zero = ["", ".0", ".0.1", ".0.2", ".0.3", ".0.4"]            # fixed update, patch 0: still affected
    fixed = [".1", ".1.1", ".1.2", ".1.3", ".1.4", ".2", ".2.1", ".2.2"]
    later = pre + [".1.1", ".1.2", ".2.1"]
    b = {"vulnerable": [], "patched": [], "eol": []}
    for line, fx in JAVA_FIXED.items():
        fu = fx[2]
        for u in range(JAVA17_FIRST_AFFECTED[2] if line == 17 else 0, fu):
            b["vulnerable"] += ["%d.0.%d%s" % (line, u, t) for t in pre]
        b["vulnerable"] += ["%d.0.%d%s" % (line, fu, t) for t in zero]
        b["patched"] += ["%d.0.%d%s" % (line, fu, t) for t in fixed]
        for u in range(fu + 1, fu + 4):
            b["patched"] += ["%d.0.%d%s" % (line, u, t) for t in later]
    b["patched"] += ["%d.0.%d%s" % (line, u, t) for line in (28, 29) for u in range(4) for t in ("", ".0", ".1", ".1.1")]
    for line in sorted(EOL_LINES):
        b["eol"] += ["%d" % line, "%d.0" % line]
        b["eol"] += ["%d.0.%d%s" % (line, u, t) for u in range(9) for t in ("", ".1", ".2")]
    name = {VULN: "vulnerable", PATCHED: "patched", EOL: "eol"}
    for r in rows:  # every version present today lands in the right bucket
        if r["status"] in name and parse_java_version(r["version"]):
            b[name[r["status"]]].append(r["version"])
    b = {k: _dedupe(v) for k, v in b.items()}
    bad = set(b["vulnerable"]) | set(b["eol"])
    b["patched"] = [x for x in b["patched"] if x not in bad]
    return b


def _in(entity_selector):
    return 'in("%s",entitySelector("%s"))' % (PGI_DIM, entity_selector)


def _versions_in(versions):
    return [_in('type(process_group_instance),softwareTechnologies.version(%s)'
                % ",".join('~"JAVA:%s~"' % v for v in chunk))
            for chunk in _chunks(versions, MAX_VERSIONS_PER_PREDICATE)]


def _hosts_running(versions):
    return [('in("dt.entity.host",entitySelector("type(host),toRelationships.isProcessOf('
             'type(process_group_instance),softwareTechnologies.version(%s))"))')
            % ",".join('~"JAVA:%s~"' % v for v in chunk) for chunk in _chunks(versions, MAX_VERSIONS_PER_PREDICATE)]


def _or(parts):
    return parts[0] if len(parts) == 1 else "or(%s)" % ",".join(parts)


def _metric(filter_expr, kind):
    base = "builtin:pgi.availability.state:filter(%s)" % filter_expr
    if kind == "count":
        return base + ":splitBy():count"
    # Do not split by dt.host_group.id: series without a host group would silently drop out of the table.
    return base + ':last:splitBy("%s","dt.entity.host"):sort(value(auto,descending))' % PGI_DIM


def build_dashboard_native(base, rows, args):
    W = 1520
    tiles = []

    def add(kind, name, top, left, width, height, **extra):
        d = {"name": name, "tileType": kind, "configured": True,
             "bounds": {"top": top, "left": left, "width": width, "height": height}, "tileFilter": {}}
        d.update(extra)
        tiles.append(d)

    def md(name, text, top, left, width, height):
        add("MARKDOWN", name, top, left, width, height, markdown=text)

    def header(text, top):
        add("HEADER", text, top, 0, W, 38, isAutoRefreshDisabled=False)
        return top + 38

    # Threshold colors. Rules are stored from the highest value down: a tile gets the color of the first rule whose
    # value is <= the count; the last rule (no value) is the fallback.
    BLUE, GREEN, YELLOW, RED, ORANGE, GREY, FALLBACK = "#1496ff", "#2ab06f", "#f5d30f", "#c4233b", "#fd8232", "#6f7a8b", "#dc172a"

    def alert(color):  # any process at all (>= 1) is bad, none (0) is good
        return [(1, color), (0, GREEN), (None, FALLBACK)]

    def solid(color):
        return [(0, color)]

    patched_rule = [(1, GREEN), (0, YELLOW), (None, FALLBACK)]  # nothing patched yet shows yellow

    def visual(kind, colors, thresholds=None, aliases=None):
        v = {"type": kind, "global": {},
             "rules": [dict(matcher="%s:" % "AB"[i], properties=dict(
                 color=c, **({"seriesType": "LINE"} if kind == "GRAPH_CHART" else {}),
                 **({} if aliases == [] else {"alias": (aliases or SERIES_NAMES)[i] if kind == "GRAPH_CHART" else VALUE_NAME})),
                 seriesOverrides=[]) for i, c in enumerate(colors)],
             "axes": {"xAxis": {"visible": True}, "yAxes": []}, "heatmapSettings": {"yAxis": "VALUE"},
             "thresholds": [], "tableSettings": {"isThresholdBackgroundAppliedToCell": False, "hiddenColumns": []},
             "graphChartSettings": {"connectNulls": False},
             "honeycombSettings": {"showHive": True, "showLegend": True, "showLabels": False}}
        if thresholds:  # color the whole single-value tile, not just the sparkline
            v["thresholds"] = [{"axisTarget": "LEFT", "columnId": VALUE_NAME, "queryId": "A", "visible": True,
                                "rules": [{"value": val, "color": c} if val is not None else {"color": c}
                                          for val, c in thresholds]}]
            v["singleValueSettings"] = {"showTrend": False, "showSparkLine": False, "linkTileColorToThreshold": True}
        return v

    def explorer(name, selectors, kind, colors, top, left, width, height, thresholds=None, aliases=None):
        qs = [{"id": "AB"[i], "spaceAggregation": "AUTO", "timeAggregation": "DEFAULT", "metricSelector": sel,
               "rate": "NONE", "enabled": True, "histogram": False} for i, sel in enumerate(selectors)]
        if kind == "TABLE":
            exprs = ["resolution=null&(%s):names:fold(auto)" % selectors[0]]
        elif len(selectors) > 1 or kind == "GRAPH_CHART":
            exprs = ["resolution=null&" + ",".join("(%s):limit(100):names" % x for x in selectors)]
        else:
            exprs = ["resolution=Inf&(%s):limit(100):names" % selectors[0], "resolution=null&(%s)" % selectors[0]]
        add("DATA_EXPLORER", name, top, left, width, height, isAutoRefreshDisabled=False, customName=name,
            queries=qs, visualConfig=visual(kind, colors, thresholds, aliases), queriesSettings={"resolution": ""},
            **({} if args.slim else {"metricExpressions": exprs}))

    b = version_buckets(rows)
    allp = _in("type(process_group_instance),softwareTechnologies(JAVA)")
    vuln, pat, eol = _versions_in(b["vulnerable"]), _versions_in(b["patched"]), _versions_in(b["eol"])
    f = {"all": allp, "vuln": _or(vuln), "patched": _or(pat), "eol": _or(eol),
         # Java 8, 11, 17 before 17.0.6, unreadable versions and anything the lists do not know
         "other": "and(%s,not(%s))" % (allp, _or(vuln + pat + eol))}

    # ---- header + intro
    top = header("Java4Shell (%s) exposure  |  live from OneAgent process technology data" % CVE, 0)
    intro = ("Tiles are metric queries filtered by the Java version OneAgent detected on each process "
             "(`softwareTechnologies.version`). **Vulnerable** = an affected release below the fix (17.0.21.1, 21.0.13.1, "
             "25.0.5.1, 27.0.1.1 for Oracle/OpenJDK builds). **Exposure also needs x86-64 with AVX-512 VBMI**: ARM64 hosts do "
             "not use the vulnerable code path, and CPU flags are not visible here. Vendors number builds differently: "
             "confirm with `rpm -q` / `dpkg -l` and the vendor advisory before closing a finding. A JVM upgraded on disk but "
             "not restarted still shows the old version, which is correct: it is still exposed.")
    ih = est_height([intro], W)
    md("About this dashboard", intro, top, 0, W, ih)
    top += ih

    # ---- summary KPIs
    top = header("SUMMARY  |  Java processes: total, vulnerable, end-of-life, patched", top)
    cells = [("Java: total processes", f["all"], "BLUE", solid(BLUE)),
             ("Java: vulnerable, patch available", f["vuln"], "RED", alert(RED)),
             ("Java: end-of-life / unsupported (18-20, 22-24, 26)", f["eol"], "RED", alert("#ef651f")),
             ("Java: patched", f["patched"], "GREEN", patched_rule),
             ("Java: not affected / other (8, 11, 17 < 17.0.6, unknown)", f["other"], "BLUE", solid(GREY))]
    cw = W // len(cells)  # 304: a multiple of 38
    for i, (name, flt, color, thr) in enumerate(cells):
        explorer(name, [_metric(flt, "count")], "SINGLE_VALUE", [color], top, i * cw, cw, 114, thr)
    top += 114

    # ---- trend + mitigation
    top = header("TRENDS  |  all Java processes vs patched over time", top)
    explorer("All Java vs patched over time", [_metric(f["all"], "count"), _metric(f["patched"], "count")],
             "GRAPH_CHART", ["BLUE", "GREEN"], top, 0, 1026, 190)
    md("Mitigation if you cannot update now",
       "Restart the JVM with `-XX:-UseBASE64Intrinsics` (targeted, recommended) or `-XX:UseAVX=2` (**x86-64 only**: "
       "OpenJDK on ARM fails to start). Test on your exact vendor build first.\n\n**Updating Java is the only full fix.**",
       top, 1026, W - 1026, 190)
    top += 190

    # ---- activity on exposed hosts
    seen_exposed = _dedupe([r["version"] for r in rows if r["status"] in EXPOSED and parse_java_version(r["version"])])
    host_parts = _hosts_running(seen_exposed) if seen_exposed else []
    if host_parts:
        top = header("ACTIVITY  |  traffic on hosts that run a vulnerable or end-of-life Java", top)
        packets = ('builtin:host.net.nic.packets.rx:filter(%s):splitBy("dt.entity.host"):sum'
                   ':sort(value(sum,descending)):limit(10)' % _or(host_parts))
        explorer("Packets received: top 10 hosts running vulnerable Java", [packets], "GRAPH_CHART", ["BLUE"],
                 top, 0, W, 266, aliases=[])
        top += 266

    # ---- process tables
    if args.process_tables:
        top = header("REMEDIATION  |  one row per process, click through to the process page", top)
        explorer("Java vulnerable, patch available: upgrade to 17.0.21.1 / 21.0.13.1 / 25.0.5.1 / 27.0.1.1",
                 [_metric(f["vuln"], "table")], "TABLE", ["DEFAULT"], top, 0, W // 2, 342)
        explorer("Java EOL lines (18-20, 22-24, 26): no fix, migrate to 21 or 25",
                 [_metric(f["eol"], "table")], "TABLE", ["DEFAULT"], top, W // 2, W // 2, 342)
        top += 342
        top = header("REFERENCE  |  every Java process OneAgent identified, any version", top)
        explorer("All Java processes (reference)", [_metric(f["all"], "table")], "TABLE", ["DEFAULT"], top, 0, W, 342)
        top += 342

    # ---- terms and CVE
    top = header("TERMS AND CVE EVALUATED", top)
    terms = ("**%s Java4Shell** (Oracle/OpenJDK advisory 2026-11-17, CVSS 3.1 8.1 High by Oracle, CVSS 4.0 9.2 Critical by "
             "Calif): memory corruption in the JVM's hardware-accelerated Base64 decoder, reachable by unauthenticated "
             "attackers wherever Base64 input is decoded (HTTP Basic auth, JWT, SAML, cookies). Affects Java 17 from 17.0.6, "
             "21, 25, 27 and Oracle's Java 8 Enterprise Performance Pack; standard Java 8 and 11 are not affected. "
             "**Total** = every Java process OneAgent identified in the timeframe. **End-of-life** = a line with no fix: "
             "migrate. **Not affected / other** = Java 8, 11, 17 before 17.0.6, or a version the lists do not know "
             "(re-run the script to refresh the lists). **Colors:** \U0001F535 total · \U0001F7E2 patched, or none left "
             "· \U0001F7E1 nothing patched yet · \U0001F534 vulnerable · \U0001F7E0 end-of-life. "
             "Sources: dynatrace.com Java4Shell blog, openjdk.org advisory 2026-11-17, oracle.com cspunov2026." % CVE)
    th = est_height([terms], W)
    md("Terms used on this dashboard", terms, top, 0, W, th)
    top += th

    return {"dashboardMetadata": {"name": args.name, "shared": args.shared, "owner": args.owner,
                                  "dashboardFilter": {"timeframe": "-2h"}, "tags": ["security", "java4shell"],
                                  "dynamicFilters": {"filters": ["CUSTOM_DIMENSION:dt.host_group.id",
                                                                 "CUSTOM_DIMENSION:Host"], "genericTagFilters": []},
                                  "hasConsistentColors": False},
            "tiles": tiles}


def build_dashboard(base, rows, args):
    dash = (build_dashboard_markdown if args.layout == "markdown" else build_dashboard_native)(base, rows, args)
    for t in dash["tiles"]:  # Dynatrace requires every dimension to be a positive multiple of 38
        for k, v in t["bounds"].items():
            assert v % 38 == 0 and (v > 0 or k in ("top", "left")), "tile %r bound %s=%s" % (t["name"], k, v)
    height = max(t["bounds"]["top"] + t["bounds"]["height"] for t in dash["tiles"])
    if height > MAX_IMPORT_HEIGHT:
        print("Warning: the dashboard is %d units tall; imports may be rejected above ~%d." % (height, MAX_IMPORT_HEIGHT))
    return dash


# --------------------------------------------------------------------------- #
# CSV
# --------------------------------------------------------------------------- #
CSV_COLS = ["technology", "version", "status", "process", "host", "listen_ports", "pgi_id", "pg_id", "host_id",
            "edition", "os", "cpu_arch", "fix", "note", "cve"]
CSV_STATUS = {EOL: "EOL-AFFECTED"}
ORDER = {VULN: 0, EOL: 1, UNKNOWN: 2, PATCHED: 3, NOT_AFFECTED: 4}


def write_csv(path, rows):
    out = [{"technology": "JAVA", "version": "" if r["version"] == "n/a" else r["version"],
            "status": CSV_STATUS.get(r["status"], r["status"]), "process": r["name"], "host": r["host"],
            "listen_ports": r["ports"], "pgi_id": r["id"], "pg_id": r["pg_id"], "host_id": r["host_id"],
            "edition": r["edition"], "os": r["os"], "cpu_arch": r["arch"],
            "fix": fix_for(r["version"], r["status"]), "note": r["note"],
            "cve": CVE if r["status"] in (VULN, EOL, UNKNOWN) else ""} for r in rows]
    out.sort(key=lambda r: (ORDER.get(next((k for k, v in CSV_STATUS.items() if v == r["status"]), r["status"]), 9),
                            r["version"], r["host"]))
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_COLS)
        w.writeheader()
        w.writerows(out)


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def main():
    p = argparse.ArgumentParser(
        prog="java4shell_dashboard.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Find the Java processes OneAgent monitors that are exposed to Java4Shell (%s), write a CSV and "
                    "optionally create a classic Dynatrace dashboard." % CVE,
        epilog="""examples:
  Interactive (prompts for URL and hidden token), CSV only, nothing written to Dynatrace:
    python3 java4shell_dashboard.py --no-dashboard

  Managed, create the dashboard:
    python3 java4shell_dashboard.py --url https://managed.example.com/e/<environment-id> --token dt0c01.XXXX

  Refresh the dashboard created earlier:
    python3 java4shell_dashboard.py --url https://managed.example.com/e/<environment-id> --update

  Write the dashboard JSON for a manual import (only entities.read needed):
    python3 java4shell_dashboard.py --dry-run java4shell.json

Scopes: entities.read (always); ReadConfig + WriteConfig to create/update/validate the dashboard.""")
    p.add_argument("--url", "--base-url", default=os.environ.get("DT_URL"),
                   help="Managed: https://<host>/e/<env-id>  ActiveGate: https://<ag>:9999/e/<id>  "
                        "SaaS: https://<id>.live.dynatrace.com   (env DT_URL)")
    p.add_argument("--token", default=os.environ.get("DT_API_TOKEN") or os.environ.get("DT_TOKEN"),
                   help="API token (env DT_API_TOKEN or DT_TOKEN, or hidden prompt)")
    p.add_argument("--from", "--timeframe", dest="frm", default="now-24h", help="entity timeframe, default now-24h")
    p.add_argument("--running-only", action="store_true", help="only processes seen in the last --running-minutes")
    p.add_argument("--running-minutes", type=int, default=15, help="with --running-only (default 15)")
    p.add_argument("--csv", "--out", metavar="FILE", default="java4shell_exposure.csv",
                   help="CSV with every Java process (default java4shell_exposure.csv)")
    p.add_argument("--no-dashboard", action="store_true", help="only write the CSV and print the summary")
    p.add_argument("--dry-run", metavar="FILE", help="do not touch dashboards; write dashboard JSON to FILE")
    p.add_argument("--validate", action="store_true", help="ask Dynatrace to validate the dashboard (needs WriteConfig)")
    p.add_argument("--update", action="store_true",
                   help="update the existing dashboard with this name in place; without it an existing one is never overwritten")
    p.add_argument("--name", default=DASHBOARD_NAME, help="dashboard name (also the key used by --update)")
    p.add_argument("--owner", default=os.environ.get("DT_DASHBOARD_OWNER"),
                   help="dashboard owner (default: owner of the API token)")
    p.add_argument("--editable-by-all", action="store_true", help="let every user edit the dashboard (needs WriteConfig)")
    p.add_argument("--shared", action="store_true", help="share the dashboard with all users")
    p.add_argument("--layout", choices=("native", "markdown"), default="native",
                   help="native = live Data explorer tiles (default, updates with the dashboard timeframe); "
                        "markdown = static snapshot tiles")
    p.add_argument("--no-process-tables", action="store_true", help="native layout: leave out the per-process tables")
    p.add_argument("--with-expressions", action="store_true",
                   help="native layout: also write generated metricExpressions (larger file; Dynatrace rebuilds them anyway)")
    p.add_argument("--max-rows", type=int, default=20, help="markdown layout: max entries per list (CSV has everything)")
    p.add_argument("--insecure", action="store_true", help="skip TLS verification (self-signed Managed certificate)")
    p.add_argument("--ca-bundle", help="PEM file with your Managed CA certificate")
    args = p.parse_args()
    args.slim = not args.with_expressions
    args.process_tables = not args.no_process_tables

    if not args.url:
        args.url = input("Dynatrace URL (Managed: https://host/e/<env-id>): ").strip()
    if not args.token:
        args.token = getpass.getpass("API token (input hidden): ").strip()
    if not args.url or not args.token:
        sys.exit("URL and token are required.")
    base = normalize_base(args.url)
    dt = DT(base, args.token, verify=not args.insecure, ca_bundle=args.ca_bundle)

    args.edit_all = args.editable_by_all
    args.owner_given = bool(args.owner)
    if not args.owner:
        args.owner = dt.token_owner() if not (args.no_dashboard or args.dry_run) else None
        if args.owner:
            if not args.update:
                print("Dashboard owner (editable by): %s" % args.owner)
        elif not (args.no_dashboard or args.dry_run):
            args.edit_all = True
            args.owner = "java4shell-script"
            print("Could not determine the token owner: the dashboard will be editable by all users.")
        else:
            args.owner = "java4shell-script"
    args.shared = args.shared or args.edit_all

    rows = collect(dt, args.frm, args.running_minutes)
    write_csv(args.csv, rows)
    print("CSV written: " + args.csv)

    print()
    print("%-18s %-16s %9s" % ("JAVA VERSION", "STATUS", "PROCESSES"))
    for (v, st), n in sorted(Counter((r["version"], r["status"]) for r in rows).items(),
                             key=lambda kv: (ORDER.get(kv[0][1], 9), -kv[1], kv[0]))[:30]:
        print("%-18s %-16s %9d" % (v, st, n))
    c = Counter(r["status"] for r in rows)
    print("\nJava processes: %d | %s" % (len(rows), " | ".join("%s %d" % kv for kv in sorted(c.items()))))
    print("Exposed hosts: %d" % len({r["host_id"] or r["host"] for r in rows if r["status"] in EXPOSED}))
    print("Mitigation until patched: %s" % MITIGATION)
    print("Reminder: version-only check. Vendor build numbers differ; confirm with the vendor advisory / rpm -q / dpkg -l.")

    if args.no_dashboard:
        return
    dash = build_dashboard(base, rows, args)
    for t in dash["tiles"]:  # Dynatrace requires every dimension to be a positive multiple of 38
        for k, v in t["bounds"].items():
            assert v % 38 == 0 and (v > 0 or k in ("top", "left")), "tile %r bound %s=%s" % (t["name"], k, v)

    if args.validate:
        try:
            dt.call("POST", "/api/config/v1/dashboards/validator", body=dash)
            print("Dynatrace accepts this dashboard (%d tiles)." % len(dash["tiles"]))
        except SystemExit as e:
            print("Dynatrace rejects this dashboard:\n%s" % e)
            sys.exit(1)
        return

    if args.dry_run:
        with open(args.dry_run, "w", encoding="utf-8") as f:
            json.dump(dash, f, indent=2)
        print("Dry run - dashboard JSON written: " + args.dry_run +
              "\nImport it in Dynatrace: Dashboards (classic) > Import dashboard.")
        return

    existing = [d for d in dt.call("GET", "/api/config/v1/dashboards").get("dashboards", []) if d.get("name") == args.name]
    if args.update:
        if not existing:
            sys.exit("--update: no dashboard named %r exists. Run without --update to create it." % args.name)
        if len(existing) > 1:
            sys.exit("--update: %d dashboards are named %r. Pass a unique --name." % (len(existing), args.name))
        did = existing[0]["id"]
        meta = dt.call("GET", "/api/config/v1/dashboards/" + did).get("dashboardMetadata", {})
        if not args.owner_given and meta.get("owner"):
            dash["dashboardMetadata"]["owner"] = meta["owner"]
        if not (args.shared or args.edit_all):
            dash["dashboardMetadata"]["shared"] = bool(meta.get("shared", False))
        dash["id"] = did
        dt.call("PUT", "/api/config/v1/dashboards/" + did, body=dash)
        print("Dashboard updated in place: %r" % args.name)
    else:
        if existing:
            sys.exit("A dashboard named %r already exists (id %s). Use --update, or --name for a second one."
                     % (args.name, existing[0]["id"]))
        did = dt.call("POST", "/api/config/v1/dashboards", body=dash)["id"]
        print("Dashboard created.")
    if args.edit_all and dt.share_with_all_as_editors(did):
        print("Shared with all users as editors.")
    print("Open: %s/#dashboard;id=%s" % (base, did))


if __name__ == "__main__":
    main()
