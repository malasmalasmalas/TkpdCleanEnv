#!/usr/bin/env python3
"""
Analyzer for TkpdCleanEnv v1.3 NDJSON traces (tkpd_trace.jsonl).
Run directly on SSH or locally to inspect non-Frida Java <-> Native execution traces.

Usage:
  python3 analyze_trace.py tkpd_trace.jsonl
  python3 analyze_trace.py tkpd_trace.jsonl --event sec_factor_ttnet --limit 40
  python3 analyze_trace.py tkpd_trace.jsonl --layer native
"""
import argparse
import collections
import datetime
import json
import pathlib
import sys


def fmt_ts(ms: int) -> str:
    try:
        dt = datetime.datetime.fromtimestamp(ms / 1000.0)
        return dt.strftime("%H:%M:%S.%f")[:-3]
    except Exception:
        return str(ms)


def main() -> int:
    ap = argparse.ArgumentParser(description="Analyze TkpdCleanEnv NDJSON trace logs")
    ap.add_argument("trace_file", help="Path to tkpd_trace.jsonl")
    ap.add_argument("--layer", choices=["java", "native"], help="Filter by layer")
    ap.add_argument("--event", help="Substring filter on event name (ev)")
    ap.add_argument("--grep", help="Case-insensitive substring filter on in/out payload")
    ap.add_argument("--limit", type=int, default=60, help="Max timeline entries to print (default: 60)")
    args = ap.parse_args()

    p = pathlib.Path(args.trace_file)
    if not p.exists():
        print(f"[-] File not found: {p}", file=sys.stderr)
        return 1

    counts = collections.Counter()
    got_modules = []
    sec_factors = []
    clean_hits = collections.Counter()
    filtered = []
    bad_lines = 0

    with p.open("r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            raw = raw.strip()
            if not raw:
                continue
            try:
                rec = json.loads(raw)
            except json.JSONDecodeError:
                bad_lines += 1
                continue

            layer = rec.get("layer", "?")
            ev = rec.get("ev", "?")
            iv = rec.get("in", "")
            ov = rec.get("out", "")
            counts[(layer, ev)] += 1

            if ev == "got_patch":
                got_modules.append((iv, ov))
            elif ev in ("sec_factor_ms", "sec_factor_ttnet", "frame_sign_ms", "frame_sign_dmt"):
                sec_factors.append(rec)
            elif ev in ("clean_hit", "prop_get_spoof", "prop_find_spoof", "open_hide", "fopen_hide", "stat_hide", "access_hide", "ioctl_vpn_hide", "popen_neutralize"):
                clean_hits[(ev, iv)] += 1

            if args.layer and layer != args.layer:
                continue
            if args.event and args.event.lower() not in ev.lower():
                continue
            if args.grep:
                g = args.grep.lower()
                if g not in iv.lower() and g not in ov.lower() and g not in ev.lower():
                    continue
            filtered.append(rec)

    print(f"=== TkpdCleanEnv Trace Summary: {p.name} ===")
    print(f"Total events: {sum(counts.values())} | Parse errors: {bad_lines}\n")

    print("--- Event Counts ---")
    for (layer, ev), cnt in counts.most_common():
        print(f"  [{layer:6s}] {ev:24s} : {cnt}")

    if got_modules:
        print("\n--- Native GOT Patched Modules ---")
        for mod, info in got_modules:
            print(f"  {mod} ({info})")

    if clean_hits:
        print("\n--- Top Intercepted Detection Probes ---")
        for (ev, target), cnt in clean_hits.most_common(25):
            print(f"  {cnt:4d}x [{ev}] {target}")

    print(f"\n--- Timeline ({min(len(filtered), args.limit)} / {len(filtered)} matching events) ---")
    for rec in filtered[: args.limit]:
        ts = fmt_ts(rec.get("ts", 0))
        layer = rec.get("layer", "?")
        ev = rec.get("ev", "?")
        iv = rec.get("in", "")
        ov = rec.get("out", "")
        line = f"  {ts} [{layer:6s}:{ev}] {iv}"
        if ov:
            line += f" => {ov}"
        print(line)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
