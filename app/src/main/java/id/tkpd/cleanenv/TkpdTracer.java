package id.tkpd.cleanenv;

import android.os.Process;
import android.util.Log;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

/**
 * Opt-in non-Frida Java <-> Native tracer for com.tokopedia.tkpd v45.0.3 (arm64-v8a / armeabi-v7a).
 * Dormant by default (zero hooks on ms.bd.o / cs.bd.o / crypto classes) until trigger file exists:
 *   - /sdcard/Android/data/com.tokopedia.tkpd/files/tkpd_trace.enable
 *   - /data/user/0/com.tokopedia.tkpd/files/tkpd_trace.enable
 * Writes compact NDJSON to sibling tkpd_trace.jsonl (rotates at 25 MB) and mirrors to logcat tag TkpdTrace.
 */
final class TkpdTracer {
    private static final String LOG_TAG = "TkpdTrace";
    private static final long MAX_LOG_BYTES = 25L * 1024L * 1024L;
    private static final int MAX_VAL_CHARS = 384;
    private static final int CMD_STR_DECRYPT = 16777217; // 0x01000001 XOR string decryptor

    private static final String[] TRIGGER_DIRS = new String[]{
            "/sdcard/Android/data/com.tokopedia.tkpd/files",
            "/data/user/0/com.tokopedia.tkpd/files"
    };

    private static volatile boolean sEnabled;
    private static volatile boolean sVerbose;
    private static volatile String sLogPath;
    private static final Object WRITE_LOCK = new Object();
    private static final ThreadLocal<Boolean> IN_TRACE = new ThreadLocal<>();

    private TkpdTracer() {
    }

    static boolean init() {
        for (String dirPath : TRIGGER_DIRS) {
            try {
                File trigger = new File(dirPath, "tkpd_trace.enable");
                if (trigger.exists()) {
                    sLogPath = new File(dirPath, "tkpd_trace.jsonl").getAbsolutePath();
                    sVerbose = trigger.length() > 0 && readShortText(trigger).contains("verbose");
                    sEnabled = true;
                    emit("java", "trace_init", "pid=" + Process.myPid() + " verbose=" + sVerbose + " log=" + sLogPath, null);
                    return true;
                }
            } catch (Throwable ignored) {
            }
        }
        sEnabled = false;
        sLogPath = null;
        return false;
    }

    static boolean isEnabled() {
        return sEnabled;
    }

    static String getLogPath() {
        return sLogPath;
    }

    private static String readShortText(File f) {
        try {
            byte[] buf = new byte[(int) Math.min(f.length(), 128L)];
            try (java.io.FileInputStream fis = new java.io.FileInputStream(f)) {
                int n = fis.read(buf);
                if (n > 0) {
                    return new String(buf, 0, n, StandardCharsets.UTF_8);
                }
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    static void emit(String layer, String event, String detail, String result) {
        if (!sEnabled || sLogPath == null) {
            return;
        }
        if (Boolean.TRUE.equals(IN_TRACE.get())) {
            return;
        }
        IN_TRACE.set(Boolean.TRUE);
        try {
            StringBuilder sb = new StringBuilder(256);
            sb.append("{\"ts\":").append(System.currentTimeMillis());
            sb.append(",\"pid\":").append(Process.myPid());
            sb.append(",\"tid\":").append(Process.myTid());
            sb.append(",\"layer\":\"").append(esc(layer)).append("\"");
            sb.append(",\"ev\":\"").append(esc(event)).append("\"");
            if (detail != null) {
                sb.append(",\"in\":\"").append(esc(truncate(detail, MAX_VAL_CHARS))).append("\"");
            }
            if (result != null) {
                sb.append(",\"out\":\"").append(esc(truncate(result, MAX_VAL_CHARS))).append("\"");
            }
            sb.append("}\n");
            String line = sb.toString();

            synchronized (WRITE_LOCK) {
                File out = new File(sLogPath);
                if (out.exists() && out.length() >= MAX_LOG_BYTES) {
                    File backup = new File(sLogPath + ".1");
                    if (backup.exists()) {
                        //noinspection ResultOfMethodCallIgnored
                        backup.delete();
                    }
                    //noinspection ResultOfMethodCallIgnored
                    out.renameTo(backup);
                }
                try (FileOutputStream fos = new FileOutputStream(out, true)) {
                    fos.write(line.getBytes(StandardCharsets.UTF_8));
                }
            }
            Log.i(LOG_TAG, "[" + layer + ":" + event + "] "
                    + (detail != null ? truncate(detail, 180) : "")
                    + (result != null ? " -> " + truncate(result, 180) : ""));
        } catch (Throwable ignored) {
        } finally {
            IN_TRACE.set(Boolean.FALSE);
        }
    }

    static void installJavaHooks(ClassLoader cl) {
        if (!sEnabled || cl == null) {
            return;
        }
        hookMetaSecDispatcher(cl);
        hookOecSecDispatcher(cl);
        hookSecurityFactorAndFrameSign(cl);
        hookCryptoAndJniBridges(cl);
        hookPipoProbe(cl);
        hookStackTraceSanitizers(cl);
    }

    private static void hookMetaSecDispatcher(ClassLoader cl) {
        try {
            Class<?> cls = XposedHelpers.findClassIfExists("ms.bd.o.k", cl);
            if (cls == null) return;
            XposedBridge.hookAllMethods(cls, "a", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    if (param.args.length < 5 || !(param.args[0] instanceof Integer)) return;
                    int cmd = (Integer) param.args[0];
                    if (cmd == CMD_STR_DECRYPT && !sVerbose) return;
                    String in = "cmd=0x" + Integer.toHexString(cmd)
                            + " i2=" + param.args[1]
                            + " j=" + param.args[2]
                            + " s=" + summarize(param.args[3])
                            + " o=" + summarize(param.args[4]);
                    emit("java", "metasec_k", in, summarize(param.getResult()));
                }
            });
            emit("java", "hook_ok", "ms.bd.o.k.a", null);
        } catch (Throwable ignored) {
        }
    }

    private static void hookOecSecDispatcher(ClassLoader cl) {
        try {
            Class<?> cls = XposedHelpers.findClassIfExists("com.tts.mobsec.matrix.CSProxy", cl);
            if (cls == null) return;
            XposedBridge.hookAllMethods(cls, "a", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    if (param.args.length < 5 || !(param.args[0] instanceof Integer)) return;
                    int cmd = (Integer) param.args[0];
                    if (cmd == CMD_STR_DECRYPT && !sVerbose) return;
                    String in = "cmd=0x" + Integer.toHexString(cmd)
                            + " i2=" + param.args[1]
                            + " j=" + param.args[2]
                            + " s=" + summarize(param.args[3])
                            + " o=" + summarize(param.args[4]);
                    emit("java", "oecsec_cs", in, summarize(param.getResult()));
                }
            });
            emit("java", "hook_ok", "com.tts.mobsec.matrix.CSProxy.a", null);
        } catch (Throwable ignored) {
        }
    }

    private static void hookSecurityFactorAndFrameSign(ClassLoader cl) {
        String[] secFactorClasses = new String[]{
                "ms.bd.o.n2$a",
                "com.bytedance.ttnet.cronet.AbsCronetDependAdapter"
        };
        for (String name : secFactorClasses) {
            try {
                Class<?> cls = XposedHelpers.findClassIfExists(name, cl);
                if (cls == null) continue;
                final String tag = name.endsWith("n2$a") ? "sec_factor_ms" : "sec_factor_ttnet";
                XposedBridge.hookAllMethods(cls, "onCallToAddSecurityFactor", new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        String url = param.args.length >= 1 ? String.valueOf(param.args[0]) : "";
                        emit("java", tag, "url=" + url, summarize(param.getResult()));
                    }
                });
                emit("java", "hook_ok", name + ".onCallToAddSecurityFactor", null);
            } catch (Throwable ignored) {
            }
        }

        String[] frameSignClasses = new String[]{
                "ms.bd.o.g2",
                "com.ss.android.ugc.aweme.sec.DmtSec"
        };
        for (String name : frameSignClasses) {
            try {
                Class<?> cls = XposedHelpers.findClassIfExists(name, cl);
                if (cls == null) continue;
                final String tag = name.endsWith("g2") ? "frame_sign_ms" : "frame_sign_dmt";
                XposedBridge.hookAllMethods(cls, "frameSign", new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        String in = "data=" + (param.args.length >= 1 ? summarize(param.args[0]) : "")
                                + " type=" + (param.args.length >= 2 ? param.args[1] : "");
                        emit("java", tag, in, summarize(param.getResult()));
                    }
                });
                emit("java", "hook_ok", name + ".frameSign", null);
            } catch (Throwable ignored) {
            }
        }
    }

    private static void hookCryptoAndJniBridges(ClassLoader cl) {
        try {
            Class<?> cls = XposedHelpers.findClassIfExists("com.bytedance.frameworks.encryptor.EncryptorUtil", cl);
            if (cls != null) {
                XposedBridge.hookAllMethods(cls, "ttEncrypt", new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        String in = "buf=" + (param.args.length >= 1 ? summarize(param.args[0]) : "")
                                + " len=" + (param.args.length >= 2 ? param.args[1] : "");
                        emit("java", "tt_encrypt", in, summarize(param.getResult()));
                    }
                });
                emit("java", "hook_ok", "EncryptorUtil.ttEncrypt", null);
            }
        } catch (Throwable ignored) {
        }

        try {
            Class<?> cls = XposedHelpers.findClassIfExists("com.bytedance.bdinstall.util.JNIUtils", cl);
            if (cls != null) {
                XposedBridge.hookAllMethods(cls, "getInInfos", new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        String in = "json=" + (param.args.length >= 1 ? summarize(param.args[0]) : "")
                                + " ts=" + (param.args.length >= 2 ? param.args[1] : "")
                                + " tag=" + (param.args.length >= 3 ? param.args[2] : "");
                        emit("java", "bdinstall_ininfos", in, String.valueOf(param.getResult()));
                    }
                });
                emit("java", "hook_ok", "JNIUtils.getInInfos", null);
            }
        } catch (Throwable ignored) {
        }

        try {
            Class<?> cls = XposedHelpers.findClassIfExists("com.bytedance.security.Sword.Sword", cl);
            if (cls != null) {
                String[] methods = new String[]{
                        "clientPacked", "clientPackedBase64", "clientUnpacked", "clientUnpackedBase64",
                        "WBCKPacked", "WBCKUnpacked"
                };
                for (final String m : methods) {
                    XposedBridge.hookAllMethods(cls, m, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            String in = m + "(" + (param.args.length >= 1 ? summarize(param.args[0]) : "") + ")";
                            emit("java", "sword", in, summarize(param.getResult()));
                        }
                    });
                }
                emit("java", "hook_ok", "Sword.*", null);
            }
        } catch (Throwable ignored) {
        }

        try {
            Class<?> cls = XposedHelpers.findClassIfExists("com.bytedance.pipo.piposecuritysdk.Signature", cl);
            if (cls != null) {
                String[] methods = new String[]{
                        "nativeGenerateKeyPairAndCSR", "nativeGenerateSignature", "nativeVerifySignature"
                };
                for (final String m : methods) {
                    XposedBridge.hookAllMethods(cls, m, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            String in = m + " a0=" + (param.args.length >= 1 ? summarize(param.args[0]) : "")
                                    + " a1=" + (param.args.length >= 2 ? summarize(param.args[1]) : "");
                            emit("java", "pipo_sig", in, String.valueOf(param.getResult()));
                        }
                    });
                }
                emit("java", "hook_ok", "piposecuritysdk.Signature.*", null);
            }
        } catch (Throwable ignored) {
        }
    }

    private static void hookPipoProbe(ClassLoader cl) {
        try {
            Class<?> cls = XposedHelpers.findClassIfExists("com.ss.android.ugc.aweme.pipo.probe.ProbeService", cl);
            if (cls != null) {
                XposedBridge.hookAllMethods(cls, "a", new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        emit("java", "pipo_probe_a",
                                param.args.length >= 1 ? summarize(param.args[0]) : "",
                                summarize(param.getResult()));
                    }
                });
                XposedBridge.hookAllMethods(cls, "LIZ", new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        emit("java", "pipo_probe_LIZ",
                                param.args.length >= 1 ? summarize(param.args[0]) : "",
                                null);
                    }
                });
                emit("java", "hook_ok", "ProbeService", null);
            }
        } catch (Throwable ignored) {
        }
    }

    // Strip tracer/Vector hook frames from MetaSec o1 / OECSec a1 stacktrace string telemetry while trace mode is active.
    private static void hookStackTraceSanitizers(ClassLoader cl) {
        XC_MethodHook cleanTrace = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                Object res = param.getResult();
                if (!(res instanceof String)) return;
                String s = (String) res;
                if (s.contains("Vector_") || s.contains("HookBridge") || s.contains("TkpdClean") || s.contains("TkpdTracer") || s.contains("LSPHooker")) {
                    String[] parts = s.replace("[", "").replace("]", "").split(",\\s*");
                    StringBuilder kept = new StringBuilder("[");
                    boolean first = true;
                    for (String p : parts) {
                        if (p.contains("Vector_") || p.contains("HookBridge") || p.contains("TkpdClean") || p.contains("TkpdTracer") || p.contains("LSPHooker") || p.contains("dRipvtHvzKl")) {
                            continue;
                        }
                        if (!first) kept.append(", ");
                        kept.append(p);
                        first = false;
                    }
                    kept.append("]");
                    param.setResult(kept.toString());
                }
            }
        };
        try {
            Class<?> o1 = XposedHelpers.findClassIfExists("ms.bd.o.o1", cl);
            if (o1 != null) XposedBridge.hookAllMethods(o1, "LIZIZ", cleanTrace);
        } catch (Throwable ignored) {
        }
        try {
            Class<?> a1 = XposedHelpers.findClassIfExists("cs.bd.o.a1", cl);
            if (a1 != null) XposedBridge.hookAllMethods(a1, "LIZ", cleanTrace);
        } catch (Throwable ignored) {
        }
    }

    static String summarize(Object o) {
        if (o == null) return "null";
        if (o instanceof String) return truncate((String) o, 240);
        if (o instanceof byte[]) {
            byte[] b = (byte[]) o;
            int n = Math.min(b.length, 24);
            StringBuilder hx = new StringBuilder("bytes[").append(b.length).append("]:");
            for (int i = 0; i < n; i++) {
                hx.append(String.format("%02x", b[i] & 0xff));
            }
            if (b.length > n) hx.append("...");
            return hx.toString();
        }
        if (o instanceof String[]) {
            String[] arr = (String[]) o;
            return "String[" + arr.length + "]" + truncate(Arrays.toString(arr), 240);
        }
        if (o instanceof Map) {
            Map<?, ?> m = (Map<?, ?>) o;
            StringBuilder sb = new StringBuilder("{");
            int count = 0;
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (count++ > 12) {
                    sb.append("...");
                    break;
                }
                if (count > 1) sb.append(",");
                sb.append(e.getKey()).append("=").append(truncate(String.valueOf(e.getValue()), 64));
            }
            sb.append("}");
            return sb.toString();
        }
        return truncate(String.valueOf(o), 240);
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        if (s.length() <= max) return s;
        return s.substring(0, max) + "...";
    }

    private static String esc(String s) {
        if (s == null) return "";
        StringBuilder out = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\': out.append("\\\\"); break;
                case '"': out.append("\\\""); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
            }
        }
        return out.toString();
    }
}
