#!/usr/bin/env bash
# Toggle and pull TkpdCleanEnv v1.3 non-Frida Java + Native trace over ADB (no su required).
# Usage:
#   ./toggle_trace.sh enable [verbose]
#   ./toggle_trace.sh disable
#   ./toggle_trace.sh pull [output_file]
#   ./toggle_trace.sh clear

set -euo pipefail

PKG="com.tokopedia.tkpd"
REMOTE_DIR="/sdcard/Android/data/${PKG}/files"
FLAG_FILE="${REMOTE_DIR}/tkpd_trace.enable"
TRACE_FILE="${REMOTE_DIR}/tkpd_trace.jsonl"
ADB_BIN="${ADB:-adb}"

cmd="${1:-status}"

case "$cmd" in
  enable)
    "$ADB_BIN" shell "mkdir -p '${REMOTE_DIR}'"
    if [ "${2:-}" = "verbose" ]; then
      "$ADB_BIN" shell "printf 'verbose\n' > '${FLAG_FILE}'"
      echo "[+] Trace ENABLED (verbose mode, includes 0x01000001 string decrypts)"
    else
      "$ADB_BIN" shell "rm -f '${FLAG_FILE}' && touch '${FLAG_FILE}'"
      echo "[+] Trace ENABLED (standard mode)"
    fi
    "$ADB_BIN" shell "am force-stop '${PKG}'"
    echo "[i] ${PKG} force-stopped. Reopen app to start recording to ${TRACE_FILE}"
    ;;
  disable)
    "$ADB_BIN" shell "rm -f '${FLAG_FILE}'"
    "$ADB_BIN" shell "am force-stop '${PKG}'"
    echo "[+] Trace DISABLED (clean stealth mode restored) and ${PKG} force-stopped."
    ;;
  pull)
    out="${2:-tkpd_trace.jsonl}"
    "$ADB_BIN" pull "${TRACE_FILE}" "${out}"
    echo "[+] Pulled to ${out}"
    ;;
  clear)
    "$ADB_BIN" shell "rm -f '${TRACE_FILE}' '${TRACE_FILE}.1'"
    echo "[+] Remote trace logs cleared."
    ;;
  status|*)
    "$ADB_BIN" shell "ls -la '${FLAG_FILE}' '${TRACE_FILE}' 2>/dev/null || echo 'Trace inactive (no flag file)'"
    ;;
esac
