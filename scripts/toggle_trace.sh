#!/usr/bin/env bash
# Helper to inspect, pull, or disable TkpdCleanEnv v1.4 auto-on trace logs.
# Trace is ON by default and writes to the first writable path:
#   1. /data/local/tmp/tkpd_trace.jsonl (pre-create with `./toggle_trace.sh prep-tmp` to force /data/local/tmp on enforcing SELinux)
#   2. /sdcard/Android/data/com.tokopedia.tkpd/files/tkpd_trace.jsonl
#   3. /data/user/0/com.tokopedia.tkpd/cache/tkpd_trace.jsonl
#
# Usage:
#   ./toggle_trace.sh pull [output_file]
#   ./toggle_trace.sh prep-tmp       # pre-create 0666 /data/local/tmp/tkpd_trace.jsonl
#   ./toggle_trace.sh disable        # mute tracing (pure stealth mode)
#   ./toggle_trace.sh enable         # remove disable flag (re-enable auto-on)
#   ./toggle_trace.sh clear

set -euo pipefail

PKG="com.tokopedia.tkpd"
TMP_FILE="/data/local/tmp/tkpd_trace.jsonl"
EXT_DIR="/sdcard/Android/data/${PKG}/files"
EXT_FILE="${EXT_DIR}/tkpd_trace.jsonl"
ADB_BIN="${ADB:-adb}"

cmd="${1:-status}"

case "$cmd" in
  prep-tmp)
    "$ADB_BIN" shell "touch '${TMP_FILE}' && chmod 0666 '${TMP_FILE}'"
    "$ADB_BIN" shell "am force-stop '${PKG}'"
    echo "[+] Prepared ${TMP_FILE} (0666). Reopen ${PKG} to record directly into /data/local/tmp."
    ;;
  pull)
    out="${2:-tkpd_trace.jsonl}"
    if "$ADB_BIN" shell "[ -s '${TMP_FILE}' ]" 2>/dev/null; then
      "$ADB_BIN" pull "${TMP_FILE}" "${out}"
      echo "[+] Pulled ${TMP_FILE} -> ${out}"
    elif "$ADB_BIN" shell "[ -s '${EXT_FILE}' ]" 2>/dev/null; then
      "$ADB_BIN" pull "${EXT_FILE}" "${out}"
      echo "[+] Pulled ${EXT_FILE} -> ${out}"
    else
      echo "[-] No non-empty trace found in ${TMP_FILE} or ${EXT_FILE}."
      echo "    Check live path with: adb logcat -d -s TkpdTrace | head -n 5"
      exit 1
    fi
    ;;
  disable)
    "$ADB_BIN" shell "mkdir -p '${EXT_DIR}' && touch '${EXT_DIR}/tkpd_trace.disable'"
    "$ADB_BIN" shell "am force-stop '${PKG}'"
    echo "[+] Trace DISABLED (created tkpd_trace.disable) and ${PKG} force-stopped."
    ;;
  enable)
    "$ADB_BIN" shell "rm -f /data/local/tmp/tkpd_trace.disable '${EXT_DIR}/tkpd_trace.disable'"
    "$ADB_BIN" shell "am force-stop '${PKG}'"
    echo "[+] Trace ENABLED (auto-on active) and ${PKG} force-stopped."
    ;;
  clear)
    "$ADB_BIN" shell "rm -f '${TMP_FILE}' '${TMP_FILE}.1' '${EXT_FILE}' '${EXT_FILE}.1'"
    echo "[+] Remote trace logs cleared."
    ;;
  status|*)
    "$ADB_BIN" shell "ls -la '${TMP_FILE}' '${EXT_FILE}' '${EXT_DIR}/tkpd_trace.disable' 2>/dev/null || true"
    ;;
esac
