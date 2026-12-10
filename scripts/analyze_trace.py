#!/usr/bin/env python3
"""
Analyzer for TkpdCleanEnv v1.7 NDJSON traces (tkpd_trace.jsonl & tkpd_http.jsonl).
Run directly on SSH or locally to inspect non-Frida Java/Native and in-process HTTP captures.

Usage:
  python3 analyze_trace.py tkpd_trace.jsonl
  python3 analyze_trace.py tkpd_http.jsonl
  python3 analyze_trace.py tkpd_http.jsonl --grep gql.tokopedia.com --limit 30
  python3 analyze_trace.py tkpd_http.jsonl --decode-bin --full
"""
import argparse
import base64
import collections
import datetime
import gzip
import json
import pathlib
import re
import sys


B64_TAG_RE = re.compile(r"^(?:(gzip|zlib|ttenc|zstd):)*b64\[(\d+)\]:([A-Za-z0-9+/=]+)$")


def decode_protobuf_preview(raw: bytes, max_fields: int = 24) -> str:
    """Lightweight wire-format protobuf inspector (no .proto schema needed)."""
    i = 0
    n = len(raw)
    out = []
    while i < n and len(out) < max_fields:
        # Read varint tag
        tag = 0
        shift = 0
        while i < n:
            b = raw[i]; i += 1
            tag |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
            if shift > 63:
                return ""
        field_no = tag >> 3
        wire = tag & 0x7
        if field_no <= 0 or field_no > 100000:
            return ""
        if wire == 0:  # varint
            val = 0
            shift = 0
            while i < n:
                b = raw[i]; i += 1
                val |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
                if shift > 63:
                    return ""
            out.append(f"f{field_no}={val}")
        elif wire == 1:  # 64-bit
            if i + 8 > n:
                return ""
            val = int.from_bytes(raw[i : i + 8], "little")
            i += 8
            out.append(f"f{field_no}=0x{val:x}")
        elif wire == 2:  # length-delimited
            ln = 0
            shift = 0
            while i < n:
                b = raw[i]; i += 1
                ln |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
                if shift > 35:
                    return ""
            if ln < 0 or i + ln > n:
                return ""
            chunk = raw[i : i + ln]
            i += ln
            try:
                txt = chunk.decode("utf-8")
                if txt and all((32 <= ord(c) <= 126) or c in "\t\n\r" or ord(c) >= 160 for c in txt):
                    out.append(f"f{field_no}={txt!r}")
                else:
                    sub = decode_protobuf_preview(chunk, max_fields=8) if len(chunk) >= 2 else ""
                    out.append(f"f{field_no}={{{sub}}}" if sub else f"f{field_no}=<{len(chunk)}B>")
            except UnicodeDecodeError:
                sub = decode_protobuf_preview(chunk, max_fields=8) if len(chunk) >= 2 else ""
                out.append(f"f{field_no}={{{sub}}}" if sub else f"f{field_no}=<{len(chunk)}B>")
        elif wire == 5:  # 32-bit
            if i + 4 > n:
                return ""
            val = int.from_bytes(raw[i : i + 4], "little")
            i += 4
            out.append(f"f{field_no}=0x{val:x}")
        else:
            return ""
    if i != n and len(out) < max_fields:
        return ""
    return ", ".join(out)


def decode_body_if_requested(val: str) -> str:
    if not val:
        return val
    m = B64_TAG_RE.match(val)
    raw = None
    prefix = ""
    if m:
        prefix = val[: val.index("b64[")]
        try:
            raw = base64.b64decode(m.group(3), validate=True)
        except Exception:
            return val
    elif len(val) >= 12 and len(val) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/]+=*", val):
        try:
            raw = base64.b64decode(val, validate=True)
            prefix = "raw_b64:"
        except Exception:
            return val
    else:
        return val

    if raw is None:
        return val
    if len(raw) >= 10 and raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.decompress(raw)
            prefix += "gunzip:"
        except Exception:
            pass
    try:
        txt = raw.decode("utf-8")
        if all((32 <= ord(c) <= 126) or c in "\t\n\r" or ord(c) >= 160 for c in txt):
            return f"[{prefix}utf8:{len(raw)}B] {txt}"
    except UnicodeDecodeError:
        pass
    if len(raw) >= 6 and raw[:2] == b"tc" and raw[2] < 0x20:
        return f"[{prefix}ttEncrypt:{len(raw)}B - plaintext ada di tkpd_trace.jsonl ev=tt_encrypt] {val}"
    pb = decode_protobuf_preview(raw)
    if pb:
        return f"[{prefix}protobuf:{len(raw)}B] {{{pb}}}"
    return val


def fmt_ts(ms: int) -> str:
    try:
        dt = datetime.datetime.fromtimestamp(ms / 1000.0)
        return dt.strftime("%H:%M:%S.%f")[:-3]
    except Exception:
        return str(ms)


def main() -> int:
    ap = argparse.ArgumentParser(description="Analyze TkpdCleanEnv NDJSON trace or HTTP logs")
    ap.add_argument("trace_file", help="Path to tkpd_trace.jsonl or tkpd_http.jsonl")
    ap.add_argument("--layer", choices=["java", "native"], help="Filter trace events by layer")
    ap.add_argument("--event", help="Substring filter on event name (ev) or HTTP src")
    ap.add_argument("--grep", help="Case-insensitive substring filter across URL/payload/headers")
    ap.add_argument("--limit", type=int, default=60, help="Max entries to display (default: 60; 0 = unlimited)")
    ap.add_argument("--full", action="store_true", help="Print full untruncated headers and bodies")
    ap.add_argument("--decode-bin", action="store_true", help="Attempt gzip/UTF-8/protobuf wire decoding on b64[...] payloads")
    args = ap.parse_args()

    p = pathlib.Path(args.trace_file)
    if not p.exists():
        print(f"[-] File not found: {p}", file=sys.stderr)
        return 1

    counts = collections.Counter()
    http_hosts = collections.Counter()
    got_modules = []
    clean_hits = collections.Counter()
    filtered = []
    bad_lines = 0
    is_http_log = False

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

            if "url" in rec and "status" in rec:
                is_http_log = True
                src = rec.get("src", "http")
                method = rec.get("method", "?")
                url = rec.get("url", "")
                status = rec.get("status", 0)
                counts[("http", f"{src}:{status}")] += 1
                host = url.split("://", 1)[-1].split("/", 1)[0]
                http_hosts[host] += 1
                if args.event and args.event.lower() not in src.lower():
                    continue
                if args.grep:
                    g = args.grep.lower()
                    blob = " ".join(str(rec.get(k, "")) for k in ("url", "req_h", "req_b", "resp_h", "resp_b")).lower()
                    if g not in blob:
                        continue
                filtered.append(rec)
                continue

            layer = rec.get("layer", "?")
            ev = rec.get("ev", "?")
            iv = rec.get("in", "")
            ov = rec.get("out", "")
            counts[(layer, ev)] += 1

            if ev == "got_patch":
                got_modules.append((iv, ov))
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

    print(f"=== TkpdCleanEnv Summary: {p.name} ===")
    print(f"Total records: {sum(counts.values())} | Parse errors: {bad_lines}\n")

    print("--- Counts ---")
    for (layer, ev), cnt in counts.most_common():
        print(f"  [{layer:6s}] {ev:26s} : {cnt}")

    if http_hosts:
        print("\n--- Top HTTP Hosts ---")
        for host, cnt in http_hosts.most_common(20):
            print(f"  {cnt:4d}x {host}")

    if got_modules:
        print("\n--- Native GOT Patched Modules ---")
        for mod, info in got_modules:
            print(f"  {mod} ({info})")

    if clean_hits:
        print("\n--- Top Intercepted Detection Probes ---")
        for (ev, target), cnt in clean_hits.most_common(25):
            print(f"  {cnt:4d}x [{ev}] {target}")

    shown = filtered if args.limit <= 0 else filtered[: args.limit]
    print(f"\n--- Timeline ({len(shown)} / {len(filtered)} matching entries) ---")
    for rec in shown:
        ts = fmt_ts(rec.get("ts", 0))
        if "url" in rec and "status" in rec:
            print(f"  {ts} [{rec.get('src')}] {rec.get('method')} {rec.get('status')} {rec.get('url')}")
            if args.full and rec.get("req_h"):
                print(f"      REQ_HDRS : {rec['req_h']}")
            if rec.get("req_b"):
                rb = decode_body_if_requested(rec["req_b"]) if args.decode_bin else rec["req_b"]
                print(f"      REQ_BODY : {rb if args.full else rb[:300]}")
            if args.full and rec.get("resp_h"):
                print(f"      RESP_HDRS: {rec['resp_h']}")
            if rec.get("resp_b"):
                rs = decode_body_if_requested(rec["resp_b"]) if args.decode_bin else rec["resp_b"]
                print(f"      RESP_BODY: {rs if args.full else rs[:300]}")
        else:
            line = f"  {ts} [{rec.get('layer','?'):6s}:{rec.get('ev','?')}] {rec.get('in','')}"
            if rec.get("out"):
                line += f" => {rec['out']}"
            print(line)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
