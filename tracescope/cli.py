"""Command line entry point."""
import argparse
import sys
from pathlib import Path
from .core import investigate, save_html, save_json


def main(argv=None):
    parser = argparse.ArgumentParser(prog="tracescope", description="Offline Chromium forensic triage")
    sub = parser.add_subparsers(dest="command", required=True)
    analyze = sub.add_parser("analyze", help="Analyze an offline Chromium History database")
    analyze.add_argument("--history", type=Path, required=True)
    analyze.add_argument("--output", type=Path, default=Path("report.html"))
    analyze.add_argument("--json", type=Path, default=Path("report.json"))
    analyze.add_argument("--tz-offset-minutes", type=int, default=0, help="Local timezone offset from UTC in minutes (e.g. 330)")
    analyze.add_argument("--work-start", type=int, default=8)
    analyze.add_argument("--work-end", type=int, default=18)
    args = parser.parse_args(argv)
    if args.command == "analyze":
        if not (-1439 <= args.tz_offset_minutes <= 1439 and 0 <= args.work_start < args.work_end <= 24):
            parser.error("Invalid timezone offset or working hours")
        try:
            result = investigate(args.history, args.tz_offset_minutes, args.work_start, args.work_end)
            save_html(result, args.output)
            save_json(result, args.json)
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"TraceScope error: {exc}", file=sys.stderr)
            return 1
        print(f"Analyzed {len(result['events'])} events; {len(result['findings'])} findings")
        print(f"HTML: {args.output}\nJSON: {args.json}")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
