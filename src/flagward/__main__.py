"""flagward command line interface."""
from __future__ import annotations

import argparse

from . import audit, passes, render_json, render_text


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="flagward", description="Feature flag lifecycle and safety auditor")
    p.add_argument("--config", required=True, help="JSON flag inventory")
    p.add_argument("--src", required=True, help="source tree to scan for flag references")
    p.add_argument("--max-age-days", type=int, default=180, help="stale-flag age limit")
    p.add_argument("--format", choices=("text", "json"), default="text")
    p.add_argument("--fail-on", choices=("none", "critical", "high", "medium", "low", "info"), default="high")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = audit(args.config, args.src, args.max_age_days)
    print(render_json(report) if args.format == "json" else render_text(report))
    if report.errors:
        return 2
    return 0 if passes(report, args.fail_on) else 1


if __name__ == "__main__":
    raise SystemExit(main())
