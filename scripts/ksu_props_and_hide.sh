#!/system/bin/sh
# KernelSU Next + SUSFS companion script for TkpdCleanEnv (com.tokopedia.tkpd v45.0.3)
#
# Default mode only spoofs static read-only `ro.*` properties using `resetprop -n`
# so USB debugging (`adbd`) and QtScrcpy stay connected across reconnects/reboots.
# Pass `--include-usb` ONLY if you explicitly want global in-memory spoofing of
# `init.svc.adbd` and `sys.usb.*` (note: TkpdCleanEnv already spoofs these per-process).

INCLUDE_USB=0
for arg in "$@"; do
    case "$arg" in
        --include-usb) INCLUDE_USB=1 ;;
    esac
done

# 1. Static read-only boot/build properties via `resetprop -n` (in-memory, no init trigger)
if command -v resetprop >/dev/null 2>&1; then
    resetprop -n ro.debuggable 0
    resetprop -n ro.secure 1
    resetprop -n ro.adb.secure 1
    resetprop -n ro.boot.flash.locked 1
    resetprop -n ro.boot.verifiedbootstate green
    resetprop -n ro.boot.vbmeta.device_state locked
    resetprop -n ro.boot.warranty_bit 0
    resetprop -n ro.vendor.boot.warranty_bit 0
    resetprop -n ro.is_ever_orange 0
    resetprop -n ro.build.tags release-keys
    resetprop -n ro.build.type user
    resetprop -n net.gprs.http-proxy ""

    if [ "$INCLUDE_USB" -eq 1 ]; then
        resetprop -n init.svc.adbd stopped
        resetprop -n sys.usb.state mtp
        resetprop -n sys.usb.config mtp
        echo "[+] resetprop -n applied (ro.* + runtime USB props; persist.sys.usb.config untouched)"
    else
        echo "[+] resetprop -n applied (ro.* safe mode; ADB/QtScrcpy preserved)"
    fi
else
    echo "[-] resetprop not found"
fi

# 2. Optional SUSFS kernel-level path hiding (requires SUSFS-patched kernel)
SUSFS_BIN=""
for cand in /data/adb/ksu/bin/ksu_susfs /data/adb/modules/susfs4ksu/ksu_susfs /sbin/ksu_susfs; do
    if [ -x "$cand" ]; then
        SUSFS_BIN="$cand"
        break
    fi
done

if [ -n "$SUSFS_BIN" ]; then
    for p in \
        /data/adb \
        /data/local/tmp/cacerts_bak \
        /data/local/tmp/fs_srv \
        /system/app/Superuser.apk \
        /dev/socket/ksud; do
        "$SUSFS_BIN" add_sus_path "$p" 2>/dev/null || true
    done
    echo "[+] SUSFS paths registered via $SUSFS_BIN"
else
    echo "[i] ksu_susfs binary not detected in default paths; configure SUSFS paths in KSU Manager if needed"
fi
