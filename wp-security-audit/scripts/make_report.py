#!/usr/bin/env python3
"""Merge findings JSON files from all tools into one Markdown report.

  python make_report.py audit/findings/*.json --site https://example.com --out audit/report.md

The report is a DRAFT: the assistant must still triage findings (confirm,
downgrade, or mark false positives with --triage) and write the executive
summary in plain language. Triage file format (JSON):
  {"<finding id>": {"status": "confirmed|false_positive|accepted_risk|fixed", "note": "why"}}
"""

from __future__ import annotations

import argparse
import datetime as dt
import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import SEVERITIES, SEV_RANK  # noqa: E402

CHECKS = [
    ("1", "User enumeration / admin identity leak"), ("2", "Public backups"), ("3", "Admin username"),
    ("4", "Checkout / form spam, fake orders"), ("5", "Info leaks through public files"), ("6", "Security headers"),
    ("7", "XML-RPC"), ("8", "File editor"), ("9", "PHP execution in uploads"), ("10", "Exposed REST / AI / MCP endpoints"),
    ("11", "Malware, backdoors, nulled code"), ("12", "Unused / duplicate plugins and themes"), ("13", "Known vulnerabilities / updates"),
    ("14", "Login and account hardening"), ("15", "Hosting and credentials hygiene"),
    ("X1", "Custom code review (SQLi, XSS, CSRF, authz, LFI, ...)"), ("X3", "HTTPS / TLS / cookies"), ("X4", "CORS"),
    ("X5", "Host-header injection"), ("X8", "PHP version"), ("X9", "Database hygiene"), ("X10", "Secrets in code"),
    ("X12", "Resource abuse (wp-cron, load-scripts)"),
]
SEV_ICON = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO", "review": "REVIEW"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--site", default="")
    ap.add_argument("--out", required=True)
    ap.add_argument("--triage", help="JSON with per-finding status overrides")
    ap.add_argument("--include-info", action="store_true")
    args = ap.parse_args()

    paths = []
    for p in args.files:
        paths.extend(glob.glob(p) or [p])
    docs = []
    for p in paths:
        try:
            with open(p, "r", encoding="utf-8-sig") as fh:
                docs.append(json.load(fh))
        except Exception as e:
            print("skip {}: {}".format(p, e), file=sys.stderr)
    triage = {}
    if args.triage and os.path.exists(args.triage):
        with open(args.triage, "r", encoding="utf-8-sig") as fh:
            triage = json.load(fh)

    findings, passed, notes = {}, [], []
    tested_checks = set()
    for d in docs:
        for f in d.get("findings", []):
            fid = f["id"]
            t = triage.get(fid) or triage.get(f.get("rule", "")) or {}
            f = dict(f)
            if t:
                f["triage"] = t.get("status")
                f["triage_note"] = t.get("note", "")
                if t.get("severity"):
                    f["severity"] = t["severity"]
            if fid in findings:
                # keep the most severe copy, merge evidence
                old = findings[fid]
                if SEV_RANK[f["severity"]] < SEV_RANK[old["severity"]]:
                    findings[fid] = f
                continue
            findings[fid] = f
            tested_checks.add(f["check"])
        for pz in d.get("passed", []):
            passed.append(pz)
            tested_checks.add(pz["check"])
        for n in d.get("notes", []):
            notes.append("[{}] {}".format(d.get("tool"), n))

    items = [f for f in findings.values() if f.get("triage") not in ("false_positive",)]
    fps = [f for f in findings.values() if f.get("triage") == "false_positive"]
    items.sort(key=lambda f: (SEV_RANK[f["severity"]], f["check"], f["id"]))
    counts = {s: sum(1 for f in items if f["severity"] == s) for s in SEVERITIES}

    out = []
    w = out.append
    w("# WordPress Security Audit: {}".format(args.site or ", ".join(d.get("target", "") for d in docs[:1])))
    w("")
    w("_Generated {} from: {}_".format(dt.datetime.now().strftime("%Y-%m-%d %H:%M"), ", ".join(sorted({d.get('tool', '?') for d in docs}))))
    w("")
    w("## Executive summary")
    w("")
    w("<!-- ASSISTANT: replace this block with 3-6 plain-language sentences: overall risk, whether there are signs of compromise, "
      "the top 3 actions, and what was NOT tested. -->")
    w("")
    w("| Severity | Count |")
    w("|---|---|")
    for s in SEVERITIES:
        if counts[s] or s in ("critical", "high", "medium"):
            w("| {} | {} |".format(SEV_ICON[s], counts[s]))
    w("")
    w("## Coverage")
    w("")
    w("| # | Check | Result |")
    w("|---|---|---|")
    for cid, name in CHECKS:
        fs = [f for f in items if f["check"] == cid and f["severity"] not in ("info",)]
        if fs:
            worst = min(fs, key=lambda f: SEV_RANK[f["severity"]])["severity"]
            res = "{} finding(s), worst {}".format(len(fs), SEV_ICON[worst])
        elif cid in tested_checks:
            res = "OK"
        else:
            res = "not tested"
        w("| {} | {} | {} |".format(cid, name, res))
    w("")
    w("## Findings")
    w("")
    n = 0
    for s in SEVERITIES:
        group = [f for f in items if f["severity"] == s]
        if not group or (s == "info" and not args.include_info):
            continue
        w("### {} ({})".format(SEV_ICON[s], len(group)))
        w("")
        for f in group:
            n += 1
            tri = " _[{}]_".format(f["triage"]) if f.get("triage") else ""
            conf = "" if f.get("confidence", "high") == "high" else " _(confidence: {})_".format(f["confidence"])
            w("**{}. {}**{}{}  ".format(n, f["title"], tri, conf))
            w("Check #{} | source: {} | id: `{}`".format(f["check"], f.get("tool", "?"), f["id"]))
            w("")
            if f.get("evidence"):
                w("```")
                w(f["evidence"])
                w("```")
            if f.get("fix"):
                w("Fix: " + f["fix"])
            if f.get("triage_note"):
                w("")
                w("Triage note: " + f["triage_note"])
            w("")
    if fps:
        w("## Dismissed as false positives ({})".format(len(fps)))
        w("")
        for f in fps:
            w("- {} (`{}`): {}".format(f["title"], f["id"], f.get("triage_note", "")))
        w("")
    if passed:
        w("## Passed checks")
        w("")
        seen = set()
        for pz in passed:
            k = (pz["check"], pz["title"])
            if k in seen:
                continue
            seen.add(k)
            w("- #{} {}{}".format(pz["check"], pz["title"], " ({})".format(pz["evidence"]) if pz.get("evidence") else ""))
        w("")
    if notes:
        w("## Scanner notes")
        w("")
        for x in notes:
            w("- " + x)
        w("")
    w("## Next steps")
    w("")
    w("<!-- ASSISTANT: numbered fix plan, ordered by severity x effort; mark which items the hardening kit covers; "
      "end with: rotate FTP/hosting/DB passwords used during this audit, re-run remote_scan after fixes. -->")
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")
    print("Report written to {} ({} findings, {} dismissed)".format(args.out, len(items), len(fps)))


if __name__ == "__main__":
    main()
