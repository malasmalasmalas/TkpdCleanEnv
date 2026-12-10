#!/usr/bin/env bash
# Helper to prep /data/local/tmp, pull, clear, or disable TkpdCleanEnv v1.5 auto-on logs.
# Logs written automatically (first writable path):
#   1. /data/local/tmp/tkpd_trace.jsonl & tkpd_http.jsonl
#   2. /sdcard/Android/data/com.tokopedia.tkpd/files/tkpd_trace.jsonl & tkpd_http.jsonl
#   3. /data/user/0/com.tokopedia.tkpd/cache/tkpd_trace.jsonl & tkpd_http.jsonl
#
# Usage:
#   ./toggle_trace.sh pull [output_dir]
#   ./toggle_trace.sh prep-tmp
#   ./toggle_trace.sh disable
#   ./toggle_trace.sh enable
#   ./toggle_trace.sh clear

set -euo pipefail

PKG="com.tokopedia.tkpd"
TMP_DIR="/data/local/tmp"
EXT_DIR="/sdcard/Android/data/${PKG}/files"
ADB_BIN="${ADB:-adb}"

cmd="${1:-status}"

case "$cmd" in
  prep-tmp)
    "$ADB_BIN" shell "touch '${TMP_DIR}/tkpd_trace.jsonl' '${TMP_DIR}/tkpd_http.jsonl' && chmod 0666 '${TMP_DIR}/tkpd_trace.jsonl' '${TMP_DIR}/tkpd_http.jsonl'"
    "$ADB_BIN" shell "am force-stop '${PKG}'"
    echo "[+] Prepared /data/local/tmp/tkpd_trace.jsonl and tkpd_http.jsonl (0666)."
    ;;
  pull)
    outdir="${2:-.}"
    mkdir -p "$outdir"
    for f in tkpd_trace.jsonl tkpd_http.jsonl; do
      if "$ADB_BIN" shell "[ -s '${TMP_DIR}/${f}' ]" 2>/dev/null; then
        "$ADB_BIN" pull "${TMP_DIR}/${f}" "${outdir}/${f}"
      elif "$ADB_BIN" shell "[ -s '${EXT_DIR}/${f}' ]" 2>/dev/null; then
        "$ADB_BIN" pull "${EXT_DIR}/${f}" "${outdir}/${f}"
      else
        echo "[i] ${f} not found in ${TMP_DIR} or ${EXT_DIR} (check: adb logcat -d -s TkpdTrace | head -n 5)"
      fi
    done
    ;;
  disable)
    "$ADB_BIN" shell "mkdir -p '${EXT_DIR}' && touch '${EXT_DIR}/tkpd_trace.disable'"
    "$ADB_BIN" shell "am force-stop '${PKG}'"
    echo "[+] Trace & HTTP sniff DISABLED."
    ;;
  enable)
    "$ADB_BIN" shell "rm -f '${TMP_DIR}/tkpd_trace.disable' '${EXT_DIR}/tkpd_trace.disable'"
    "$ADB_BIN" shell "am force-stop '${PKG}'"
    echo "[+] Trace & HTTP sniff ENABLED (auto-on)."
    ;;
  clear)
    "$ADB_BIN" shell "rm -f '${TMP_DIR}/tkpd_trace.jsonl'* '${TMP_DIR}/tkpd_http.jsonl'* '${EXT_DIR}/tkpd_trace.jsonl'* '${EXT_DIR}/tkpd_http.jsonl'*"
    echo "[+] Remote trace and HTTP logs cleared."
    ;;
  status|*)
    "$ADB_BIN" shell "ls -la '${TMP_DIR}/tkpd_'* '${EXT_DIR}/tkpd_'* 2>/dev/null || true"
    ;;
esac
