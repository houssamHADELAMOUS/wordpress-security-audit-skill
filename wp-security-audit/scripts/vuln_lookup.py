#!/usr/bin/env python3
"""Match installed WordPress core / plugins / themes against vulnerability data.

Sources (used when available, in this order):
  1. wordpress.org (no key): core stable-check (insecure/outdated), plugin and
     theme info API (latest version, last update, CLOSED plugins and why).
  2. Wordfence Intelligence v3 scanner feed: set WORDFENCE_API_KEY (free key
     from a wordfence.com account -> Integrations), or pass --wordfence-feed
     <file.json> if you downloaded the feed yourself. ~100+ MB, cached 24h.
  3. WPScan API: set WPSCAN_API_TOKEN (free tier: 25 calls/day).

Without 2 or 3, the script still reports outdated/closed/abandoned components
and prints research links; finish the job with a web search per component
("<plugin slug> <version> vulnerability"), see SKILL.md step 4.

Input: any findings JSON with an "inventory" (local_scan.py, remote_scan.py),
or --component plugin:slug:version (repeatable).

  python vuln_lookup.py --inventory audit/findings/local.json --out audit/findings/vulns.json
  python vuln_lookup.py --component plugin:ai-engine:2.9.0 --component core:wordpress:6.4.2
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import Findings, fetch_json, vcmp  # noqa: E402

# v1/v2 were retired in March 2026 (HTTP 410). v3 needs a free API key:
# wordfence.com account -> Integrations -> Wordfence Intelligence API key.
WF_FEED = "https://www.wordfence.com/api/intelligence/v3/vulnerabilities/scanner"


def load_components(args):
    comps = []
    seen = set()
    for path in args.inventory:
        with open(path, "r", encoding="utf-8-sig") as fh:
            inv = json.load(fh).get("inventory", {})
        v = inv.get("wp_version")
        if v and "guess" not in str(v):
            comps.append({"type": "core", "slug": "wordpress", "version": v})
        for p in inv.get("plugins", []):
            if p.get("is_plugin") is False and not p.get("single_file"):
                continue
            comps.append({"type": "plugin", "slug": p["slug"], "version": p.get("version"), "name": p.get("name")})
        for t in inv.get("themes", []):
            comps.append({"type": "theme", "slug": t["slug"], "version": t.get("version"), "name": t.get("name")})
    for c in args.component:
        parts = c.split(":")
        if len(parts) == 3:
            comps.append({"type": parts[0], "slug": parts[1], "version": parts[2]})
    out = []
    for c in comps:
        key = (c["type"], c["slug"])
        if key in seen:
            continue
        seen.add(key)
        out.append(c)
    return out


# --------------------------------------------------------------------------- #

def in_range(ver, rng):
    """Wordfence affected_versions range object."""
    lo, hi = rng.get("from_version", "*"), rng.get("to_version", "*")
    if lo not in ("*", "", None):
        c = vcmp(ver, lo)
        if c < 0 or (c == 0 and not rng.get("from_inclusive", True)):
            return False
    if hi not in ("*", "", None):
        c = vcmp(ver, hi)
        if c > 0 or (c == 0 and not rng.get("to_inclusive", True)):
            return False
    return True


def load_wordfence(args, f):
    if args.wordfence_feed:
        with open(args.wordfence_feed, "r", encoding="utf-8-sig") as fh:
            return json.load(fh)
    key = os.environ.get("WORDFENCE_API_KEY")
    if not key:
        f.note("Wordfence feed skipped: set WORDFENCE_API_KEY (free key from wordfence.com -> Integrations) to match versions against it.")
        return None
    data, err = fetch_json(WF_FEED, timeout=300, headers={"Authorization": "Bearer " + key},
                           cache_name="wordfence-scanner-v3.json", max_age_hours=24)
    if err:
        f.note("Wordfence feed not loaded ({}). {}".format(err, "Rate limited, retry later." if "429" in err else "Check the API key."))
        return None
    return data


def wordfence_matches(feed, comp):
    if not feed or not comp.get("version"):
        return []
    hits = []
    items = feed.values() if isinstance(feed, dict) else feed
    for vuln in items:
        for sw in vuln.get("software", []):
            if sw.get("type") != comp["type"] or sw.get("slug") != comp["slug"]:
                continue
            ranges = sw.get("affected_versions", {})
            ranges = ranges.values() if isinstance(ranges, dict) else ranges
            if any(in_range(comp["version"], r) for r in ranges):
                cvss = vuln.get("cvss") or {}
                hits.append({
                    "title": vuln.get("title"), "cve": vuln.get("cve"), "cvss": cvss.get("score"), "rating": cvss.get("rating"),
                    "patched": sw.get("patched_versions") or [], "remediation": sw.get("remediation"),
                    "ref": (vuln.get("references") or [None])[0], "source": "wordfence",
                })
    return hits


def wpscan_matches(comp, token, f):
    if not token or not comp.get("version"):
        return []
    if comp["type"] == "core":
        url = "https://wpscan.com/api/v3/wordpresses/" + comp["version"].replace(".", "")
    else:
        url = "https://wpscan.com/api/v3/{}s/{}".format(comp["type"], urllib.parse.quote(comp["slug"]))
    data, err = fetch_json(url, headers={"Authorization": "Token token=" + token},
                           cache_name="wpscan-{}-{}.json".format(comp["type"], comp["slug"]), max_age_hours=24)
    if err:
        if "429" in err:
            f.note("WPScan daily quota reached.")
        return []
    entry = next(iter(data.values()), {}) if isinstance(data, dict) else {}
    hits = []
    for v in (entry or {}).get("vulnerabilities", []) or []:
        fixed = v.get("fixed_in")
        intro = v.get("introduced_in")
        if fixed and vcmp(comp["version"], fixed) >= 0:
            continue
        if intro and vcmp(comp["version"], intro) < 0:
            continue
        cvss = v.get("cvss") or {}
        cves = (v.get("references") or {}).get("cve") or []
        hits.append({"title": v.get("title"), "cve": ("CVE-" + cves[0]) if cves else None, "cvss": cvss.get("score"),
                     "rating": cvss.get("severity"), "patched": [fixed] if fixed else [], "ref": "https://wpscan.com/vulnerability/" + str(v.get("id")),
                     "source": "wpscan"})
    return hits


def sev_from(hits):
    best = 0.0
    for h in hits:
        try:
            best = max(best, float(h.get("cvss") or 0))
        except (TypeError, ValueError):
            pass
        r = (h.get("rating") or "").lower()
        best = max(best, {"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 3.0}.get(r, 0))
    if best >= 9:
        return "critical"
    if best >= 7:
        return "high"
    if best >= 4:
        return "medium"
    return "low" if hits else "info"


# --------------------------------------------------------------------------- #

def wporg_info(comp):
    if comp["type"] == "plugin":
        url = ("https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]={}"
               "&request[fields][sections]=0&request[fields][versions]=0&request[fields][reviews]=0").format(urllib.parse.quote(comp["slug"]))
    elif comp["type"] == "theme":
        url = ("https://api.wordpress.org/themes/info/1.2/?action=theme_information&request[slug]={}"
               "&request[fields][sections]=0").format(urllib.parse.quote(comp["slug"]))
    else:
        return None, "n/a"
    return fetch_json(url, cache_name="wporg-{}-{}.json".format(comp["type"], comp["slug"]), max_age_hours=12, error_json=True)


def main():
    ap = argparse.ArgumentParser(description="Look up known vulnerabilities for an inventory.")
    ap.add_argument("--inventory", action="append", default=[], help="Findings JSON with an inventory (repeatable)")
    ap.add_argument("--component", action="append", default=[], help="type:slug:version, e.g. plugin:elementor:3.20.0")
    ap.add_argument("--wordfence-feed", help="Local copy of the Wordfence scanner feed JSON")
    ap.add_argument("--no-wporg", action="store_true")
    ap.add_argument("--abandoned-years", type=float, default=2.0)
    ap.add_argument("--out")
    args = ap.parse_args()

    comps = load_components(args)
    if not comps:
        raise SystemExit("No components. Pass --inventory <findings.json> or --component type:slug:version.")
    f = Findings("vuln_lookup", ", ".join(args.inventory) or "manual components")
    feed = load_wordfence(args, f)
    token = os.environ.get("WPSCAN_API_TOKEN")
    if not feed and not token:
        f.note("No vulnerability database connected: only wordpress.org status was checked. Research each component online "
               "(Wordfence/Patchstack/WPScan links are in the inventory) before calling the site clean.")
    f.inventory["sources"] = [s for s, on in (("wordpress.org", not args.no_wporg), ("wordfence", bool(feed)), ("wpscan", bool(token))) if on]
    report = []

    for c in comps:
        row = dict(c)
        row["links"] = {
            "wordfence": "https://www.wordfence.com/threat-intel/vulnerabilities/search?search={}".format(urllib.parse.quote(c["slug"])),
            "patchstack": "https://patchstack.com/database?search={}".format(urllib.parse.quote(c["slug"])),
            "wpscan": "https://wpscan.com/{}/{}".format("wordpress" if c["type"] == "core" else c["type"], c["slug"]),
        }
        label = "{} {} {}".format(c["type"], c["slug"], c.get("version") or "(version unknown)")
        # ---- core ----
        if c["type"] == "core" and not args.no_wporg:
            data, err = fetch_json("https://api.wordpress.org/core/stable-check/1.0/", cache_name="core-stable-check.json", max_age_hours=12)
            st = (data or {}).get(c["version"])
            row["wporg_status"] = st
            if st == "insecure":
                f.add("vuln-core-insecure", "13", "critical", "WordPress {} has known security vulnerabilities (wordpress.org: insecure)".format(c["version"]),
                      "api.wordpress.org/core/stable-check", "Update core now.")
            elif st == "outdated":
                f.add("vuln-core-outdated", "13", "medium", "WordPress {} is outdated".format(c["version"]), "stable-check: outdated", "Update core.")
        # ---- wordpress.org status ----
        if c["type"] in ("plugin", "theme") and not args.no_wporg:
            info, err = wporg_info(c)
            if info and isinstance(info, dict) and info.get("error"):
                if "closed" in str(info.get("error")).lower() or info.get("closed"):
                    reason = info.get("reason_text") or info.get("reason") or info.get("description") or ""
                    sev = "critical" if re.search(r"(?i)security", str(reason)) else "high"
                    f.add("vuln-closed-" + c["slug"], "13", sev, "{} '{}' was CLOSED on wordpress.org{}".format(c["type"].title(), c["slug"],
                          " for a security issue" if sev == "critical" else ""),
                          "reason: {} | closed: {}".format(reason or "not given", info.get("closed_date", "?")),
                          "Closed components get no fixes. Replace it with a maintained alternative and delete it.")
                    row["wporg"] = "closed"
                else:
                    row["wporg"] = "not-found"  # premium / custom / renamed
            elif info and isinstance(info, dict) and info.get("version"):
                row["wporg"] = "listed"
                row["latest"] = info.get("version")
                row["last_updated"] = info.get("last_updated")
                if c.get("version") and vcmp(c["version"], info["version"]) < 0:
                    f.add("outdated-{}-{}".format(c["type"], c["slug"]), "13", "low", "{} {} {} is behind latest {}".format(c["type"].title(), c["slug"], c["version"], info["version"]),
                          "installed {} / latest {}".format(c["version"], info["version"]), "Update (after a backup), and enable auto-updates for it if it is low-risk.")
                lu = str(info.get("last_updated") or "")
                m = re.match(r"(\d{4}-\d{2}-\d{2})", lu)
                if m:
                    age = (dt.datetime.now() - dt.datetime.strptime(m.group(1), "%Y-%m-%d")).days / 365.25
                    row["years_since_update"] = round(age, 1)
                    if age >= args.abandoned_years:
                        f.add("abandoned-" + c["slug"], "13", "medium", "{} '{}' not updated for {:.1f} years (likely abandoned)".format(c["type"].title(), c["slug"], age),
                              "last_updated {}".format(lu), "Abandoned code does not get security fixes. Replace if it handles input/uploads/users.")
            time.sleep(0.1)
        # ---- vuln databases ----
        hits = wordfence_matches(feed, c) + wpscan_matches(c, token, f)
        dedup, seen = [], set()
        for h in hits:
            k = (h.get("cve") or h.get("title") or "").lower()
            if k in seen:
                continue
            seen.add(k)
            dedup.append(h)
        row["vulnerabilities"] = dedup
        if dedup:
            sev = sev_from(dedup)
            patched = sorted({p for h in dedup for p in (h.get("patched") or []) if p}, key=lambda v: [int(x) if x.isdigit() else 0 for x in re.split(r"\D", v)])
            ev = "\n".join("- {} [{} {}] {} {}".format(h.get("title"), h.get("rating") or "", h.get("cvss") or "", h.get("cve") or "", h.get("ref") or "")
                           for h in dedup[:12])
            f.add("vuln-{}-{}".format(c["type"], c["slug"]), "13", sev,
                  "{} known vulnerabilit{} in {}".format(len(dedup), "y" if len(dedup) == 1 else "ies", label), ev,
                  "Update to {} or later; if no fix exists, deactivate and delete it.".format(patched[-1] if patched else "the latest patched version"))
        elif c.get("version") and (feed or token):
            f.ok("13", "No known vulnerabilities for " + label)
        if not c.get("version"):
            f.add("version-unknown-" + c["slug"], "13", "review", "Version unknown for {} {}: cannot match vulnerabilities".format(c["type"], c["slug"]), "",
                  "Read it in wp-admin or the plugin header, then re-run with --component.")
        report.append(row)

    f.inventory["components"] = report
    f.write(args.out)
    f.print_summary()
    if args.out:
        print("\nJSON written to {}".format(args.out))


if __name__ == "__main__":
    main()
