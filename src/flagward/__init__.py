"""flagward - feature flag lifecycle and safety auditor.

Zero dependency. Reads a JSON flag inventory and scans source files for flag
references, then reports orphan flags, undefined flags, stale flags and
security controls gated behind partial rollouts. Every finding carries the
config or source line and the raw evidence line.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import date, datetime

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
REF_RE = re.compile(
    r"(?:is_enabled|flag|feature|variant|flags\.get)\s*\(\s*[\"']([A-Za-z0-9_.\-]+)[\"']"
    r"|\bflags?\.([A-Za-z0-9_]+)",
    re.I,
)
SOURCE_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".java", ".rb", ".rs", ".cs"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", "dist", "build"}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    why: str


RULES: tuple[Rule, ...] = (
    Rule("FW001", "orphan flag", "medium", "flag is defined but never referenced in source"),
    Rule("FW002", "undefined flag", "high", "source references a flag absent from the inventory"),
    Rule("FW003", "stale flag", "medium", "flag has no expiry and is older than the age limit"),
    Rule("FW004", "security flag partial rollout", "critical", "security-relevant control is gated below 100% rollout"),
    Rule("FW005", "invalid rollout", "high", "rollout must be an integer between 0 and 100"),
    Rule("FW006", "missing owner", "low", "no owner recorded; nobody is accountable for cleanup"),
    Rule("FW007", "divergent environment values", "medium", "same flag enabled differently across environments"),
)
RULE_BY_ID = {r.id: r for r in RULES}


@dataclass(frozen=True)
class Finding:
    source: str
    line: int
    rule: str
    title: str
    severity: str
    why: str
    evidence: str

    def as_dict(self) -> dict:
        return {
            "source": self.source, "line": self.line, "rule": self.rule,
            "title": self.title, "severity": self.severity, "why": self.why,
            "evidence": self.evidence,
        }


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    flags: int = 0
    references: int = 0
    files_scanned: int = 0

    def sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEV_ORDER[f.severity], f.source, f.line, f.rule))

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def as_dict(self) -> dict:
        return {
            "findings": [f.as_dict() for f in self.sorted()],
            "finding_count": len(self.findings),
            "counts": self.counts(),
            "flags": self.flags,
            "references": self.references,
            "files_scanned": self.files_scanned,
            "notes": self.notes,
            "errors": self.errors,
        }


def _parse_day(value: object) -> date | None:
    if not isinstance(value, str):
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def _line_of(text: str, needle: str) -> int:
    for idx, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return idx
    return 0


def _iter_source_files(root: str):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in sorted(filenames):
            if os.path.splitext(name)[1].lower() in SOURCE_EXT:
                yield os.path.join(dirpath, name)


def audit(config_path: str, src_root: str, max_age_days: int = 180) -> Report:
    report = Report()
    try:
        with open(config_path, encoding="utf-8") as fh:
            raw = fh.read()
        cfg = json.loads(raw)
    except (OSError, ValueError) as exc:
        report.errors.append(f"{config_path}: {exc}")
        return report

    entries = cfg.get("flags") if isinstance(cfg, dict) else None
    if not isinstance(entries, list):
        report.errors.append(f"{config_path}: expected a JSON object with a 'flags' list")
        return report
    if not os.path.exists(src_root):
        report.errors.append(f"{src_root}: source path does not exist")
        return report

    def add(rule_id: str, source: str, line: int, evidence: str) -> None:
        rule = RULE_BY_ID[rule_id]
        report.findings.append(Finding(source, line, rule.id, rule.title,
                                       rule.severity, rule.why, evidence[:200]))

    seen: set[str] = set()
    by_flag: dict[str, dict[str, bool]] = {}
    today = date.today()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "")
        if not name:
            continue
        report.flags += 1
        seen.add(name)
        cfg_line = _line_of(raw, f'"{name}"')
        cfg_source = os.path.basename(config_path)
        evidence = raw.splitlines()[cfg_line - 1].strip() if cfg_line else f"flag={name}"
        rollout = entry.get("rollout", 100)
        if isinstance(rollout, bool) or not isinstance(rollout, int) or not 0 <= rollout <= 100:
            add("FW005", cfg_source, cfg_line, f"flag={name} rollout={rollout!r}")
        if not entry.get("owner"):
            add("FW006", cfg_source, cfg_line, f"flag={name} owner missing")
        created = _parse_day(entry.get("created"))
        if created and not entry.get("expires") and (today - created).days > max_age_days:
            add("FW003", cfg_source, cfg_line,
                f"flag={name} age={(today - created).days}d limit={max_age_days}d")
        if entry.get("security") and isinstance(rollout, int) and rollout < 100:
            add("FW004", cfg_source, cfg_line,
                f"flag={name} security=true rollout={rollout}%")
        env = str(entry.get("env") or "default")
        by_flag.setdefault(name, {})[env] = bool(entry.get("enabled"))

    for name, values in by_flag.items():
        if len(set(values.values())) > 1:
            add("FW007", os.path.basename(config_path), 0,
                f"flag={name} env_values={values}")

    referenced: set[str] = set()
    for path in _iter_source_files(src_root):
        report.files_scanned += 1
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = list(enumerate(fh, 1))
        except OSError as exc:
            report.errors.append(f"{path}: {exc}")
            continue
        rel = os.path.relpath(path, src_root).replace("\\", "/")
        for lineno, text in lines:
            for match in REF_RE.finditer(text):
                name = match.group(1) or match.group(2)
                if not name:
                    continue
                report.references += 1
                referenced.add(name)
                if name not in seen:
                    add("FW002", rel, lineno, text.strip())

    for name in sorted(seen - referenced):
        add("FW001", os.path.basename(config_path), 0, f"flag={name} never referenced")

    if not report.findings:
        report.notes.append("no lifecycle or gating defect found; absence of findings is not proof of safety")
    report.notes.append("source matching is syntactic; dynamic flag names require runtime telemetry")
    if report.errors:
        report.notes.append(f"{len(report.errors)} file error(s); see errors")
    return report


def render_text(report: Report) -> str:
    lines = [
        "flagward report",
        f"  flags       : {report.flags}",
        f"  references  : {report.references}",
        f"  files       : {report.files_scanned}",
        f"  findings    : {len(report.findings)}",
    ]
    for f in report.sorted():
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.source}:{f.line} {f.title}")
        lines.append(f"             evidence: {f.evidence}")
    for n in report.notes:
        lines.append(f"  note: {n}")
    for e in report.errors:
        lines.append(f"  error: {e}")
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.as_dict(), indent=2, ensure_ascii=False)


def passes(report: Report, fail_on: str | None) -> bool:
    if not fail_on or fail_on == "none":
        return True
    order = {s: i for i, s in enumerate(SEVERITIES)}
    limit = order.get(fail_on, len(SEVERITIES))
    return all(order[f.severity] > limit for f in report.findings)
