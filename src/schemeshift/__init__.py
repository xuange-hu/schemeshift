"""schemeshift - non-HTTP URL scheme allowlist bypass detector.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("SC001", 'credentialed scheme not denied', "critical", 's3/gs/file scheme is resolvable but absent from the deny list'),
    Rule("SC002", 'wildcard scheme allow', "high", 'scheme allowlist contains a wildcard that matches every scheme'),
    Rule("SC003", 'metadata host reachable', "high", 'a link-local metadata host is not blocked'),
    Rule("SC004", 'scheme allow/deny conflict', "medium", 'same scheme appears in both allow and deny lists'),
)
RULE_BY_ID = {r.id: r for r in RULES}


CRED_SCHEMES = {"s3", "gs", "gcs", "file"}
META_HOSTS = {"169.254.169.254", "metadata.google.internal", "100.100.100.200"}


def audit_text(text: str, source: str = "policy.txt") -> Report:
    allow, deny, resolvable, hosts = set(), set(), set(), []
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        verb, value = parts[0].lower(), parts[1].lower()
        if verb == "allow":
            allow.add(value)
        elif verb == "deny":
            deny.add(value)
        elif verb == "resolvable":
            resolvable.add(value)
        elif verb == "host":
            hosts.append((value, line.strip()))
    findings = []
    gap = (resolvable - deny) & CRED_SCHEMES
    for scheme in sorted(gap):
        findings.append(make(RULE_BY_ID, source, 1, "SC001", f"resolvable={scheme} deny={','.join(sorted(deny)) or '-'}"))
    for idx, line in enumerate(text.splitlines(), 1):
        if line.strip().lower().startswith("allow *"):
            findings.append(make(RULE_BY_ID, source, idx, "SC002", line.strip()))
    for addr, raw in hosts:
        if addr in META_HOSTS and "deny" not in raw.lower():
            idx = next((i for i, l in enumerate(text.splitlines(), 1) if addr in l), 0)
            findings.append(make(RULE_BY_ID, source, idx, "SC003", raw))
    for scheme in sorted(allow & deny):
        findings.append(make(RULE_BY_ID, source, 1, "SC004", f"scheme={scheme} in allow and deny"))
    return build_report(findings, scanned=len(text.splitlines()))


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
