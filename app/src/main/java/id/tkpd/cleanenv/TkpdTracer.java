package id.tkpd.cleanenv;

import android.os.Process;
import android.util.Log;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

/**
 * Auto-on non-Frida Java <-> Native tracer for com.tokopedia.tkpd v45.0.3 (arm64-v8a / armeabi-v7a).
 * Enabled automatically without setup; tries writable output paths in order:
 *   1. /data/local/tmp/tkpd_trace.jsonl (works directly if pre-created 0666 or SELinux permissive)
 *   2. /sdcard/Android/data/com.tokopedia.tkpd/files/tkpd_trace.jsonl (adb pull without root)
 *   3. /data/user/0/com.tokopedia.tkpd/cache/tkpd_trace.jsonl (always writable from cold-start)
 * To disable tracing cleanly, create `tkpd_trace.disable` in any of those 3 directories.
 */
final class TkpdTracer {
    private static final String LOG_TAG = "TkpdTrace";
    private static final String HTTP_LOG_TAG = "TkpdHttp";
    private static final long MAX_LOG_BYTES = 25L * 1024L * 1024L;
    private static final int MAX_VAL_CHARS = 384;
    private static final int MAX_HTTP_BODY_CHARS = 4096;
    private static final int CMD_STR_DECRYPT = 16777217; // 0x01000001 XOR string decryptor

    private static final String[] TRACE_DIRS = new String[]{
            "/data/local/tmp",
            "/sdcard/Android/data/com.tokopedia.tkpd/files",
            "/data/user/0/com.tokopedia.tkpd/cache"
    };

    private static volatile boolean sEnabled;
    private static volatile boolean sVerbose;
    private static volatile String sLogPath;
    private static volatile String sHttpLogPath;
    private static final Object WRITE_LOCK = new Object();
    private static final Object HTTP_WRITE_LOCK = new Object();
    private static final ThreadLocal<Boolean> IN_TRACE = new ThreadLocal<>();

    private TkpdTracer() {
    }

    static boolean init() {
        // Explicit opt-out if user creates tkpd_trace.disable in any trace dir
        for (String dirPath : TRACE_DIRS) {
            try {
                if (new File(dirPath, "tkpd_trace.disable").exists()) {
                    sEnabled = false;
                    sLogPath = null;
                    return false;
                }
                if (new File(dirPath, "tkpd_trace.verbose").exists()) {
                    sVerbose = true;
                }
            } catch (Throwable ignored) {
            }
        }

        // Auto-select first writable output path (/data/local/tmp first, then external files, then app cache)
        for (String dirPath : TRACE_DIRS) {
            try {
                File dir = new File(dirPath);
                if (!dir.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    dir.mkdirs();
                }
                File out = new File(dir, "tkpd_trace.jsonl");
                try (FileOutputStream fos = new FileOutputStream(out, true)) {
                    fos.flush();
                }
                sLogPath = out.getAbsolutePath();
                try {
                    File httpOut = new File(dir, "tkpd_http.jsonl");
                    try (FileOutputStream fos = new FileOutputStream(httpOut, true)) {
                        fos.flush();
                    }
                    sHttpLogPath = httpOut.getAbsolutePath();
                } catch (Throwable ignored) {
                    sHttpLogPath = sLogPath;
                }
                sEnabled = true;
                emit("java", "trace_init", "pid=" + Process.myPid() + " verbose=" + sVerbose + " log=" + sLogPath + " http=" + sHttpLogPath, null);
                return true;
            } catch (Throwable ignored) {
            }
        }

        // Even if filesystem paths are temporarily unavailable, still allow logcat TkpdTrace
        sLogPath = null;
        sEnabled = true;
        Log.i(LOG_TAG, "[java:trace_init] pid=" + Process.myPid() + " log=logcat-only");
        return true;
    }

    static boolean isEnabled() {
        return sEnabled;
    }

    static String getLogPath() {
        return sLogPath;
    }

    static void emit(String layer, String event, String detail, String result) {
        if (!sEnabled) {
            return;
        }
        if (Boolean.TRUE.equals(IN_TRACE.get())) {
            return;
        }
        IN_TRACE.set(Boolean.TRUE);
        try {
            if (sLogPath != null) {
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
        hookHttpTraffic(cl);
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
        // Hook AbsCronetDependAdapter instead of ms.bd.o.n2$a directly so MetaSec's periodic
        // `new Throwable()` inside n2$a never sees Vector hook frames at stackTrace[1..3].
        try {
            Class<?> cls = XposedHelpers.findClassIfExists("com.bytedance.ttnet.cronet.AbsCronetDependAdapter", cl);
            if (cls != null) {
                XposedBridge.hookAllMethods(cls, "onCallToAddSecurityFactor", new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        String url = param.args.length >= 1 ? String.valueOf(param.args[0]) : "";
                        emit("java", "sec_factor_ttnet", "url=" + url, summarize(param.getResult()));
                    }
                });
                emit("java", "hook_ok", "AbsCronetDependAdapter.onCallToAddSecurityFactor", null);
            }
        } catch (Throwable ignored) {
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

    private static boolean isStaticMediaUrl(String url) {
        if (url == null) return true;
        String low = url.toLowerCase(Locale.ROOT);
        int q = low.indexOf('?');
        String path = (q >= 0) ? low.substring(0, q) : low;
        return path.endsWith(".png") || path.endsWith(".jpg") || path.endsWith(".jpeg")
                || path.endsWith(".webp") || path.endsWith(".gif") || path.endsWith(".svg")
                || path.endsWith(".mp4") || path.endsWith(".m4a") || path.endsWith(".mp3")
                || path.endsWith(".ttf") || path.endsWith(".otf") || path.endsWith(".woff")
                || path.endsWith(".woff2") || path.endsWith(".ico") || path.endsWith(".zip");
    }

    private static String bytesToSafeText(byte[] data, int off, int len) {
        if (data == null || len <= 0 || off < 0 || off >= data.length) return "";
        int actual = Math.min(len, data.length - off);
        int sample = Math.min(actual, 256);
        int printable = 0;
        for (int i = 0; i < sample; i++) {
            int b = data[off + i] & 0xff;
            if ((b >= 0x20 && b <= 0x7e) || b == '\n' || b == '\r' || b == '\t' || b >= 0x80) {
                printable++;
            }
        }
        if (sample > 0 && printable * 10 >= sample * 8) {
            int take = Math.min(actual, MAX_HTTP_BODY_CHARS);
            String text = new String(data, off, take, StandardCharsets.UTF_8);
            return actual > take ? text + "...(" + actual + "B)" : text;
        }
        int hxLen = Math.min(actual, 64);
        StringBuilder hx = new StringBuilder("bin[").append(actual).append("]:");
        for (int i = 0; i < hxLen; i++) {
            hx.append(String.format("%02x", data[off + i] & 0xff));
        }
        if (actual > hxLen) hx.append("...");
        return hx.toString();
    }

    private static String extractOkHttpReqBody(Object reqBody) {
        if (reqBody == null) return "";
        try {
            // Verified in Tokopedia v45.0.3 (classes15.dex): X.Uwa holds LIZJ=byte[], LIZLLL=offset, LIZIZ=length
            Object raw = XposedHelpers.getObjectField(reqBody, "LIZJ");
            if (raw instanceof byte[]) {
                int len = XposedHelpers.getIntField(reqBody, "LIZIZ");
                int off = XposedHelpers.getIntField(reqBody, "LIZLLL");
                return bytesToSafeText((byte[]) raw, off, len);
            }
        } catch (Throwable ignored) {
        }
        try {
            Object lenObj = XposedHelpers.callMethod(reqBody, "LIZ");
            return "<body len=" + lenObj + ">";
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static String extractRetrofitHeaders(Object headersObj) {
        if (!(headersObj instanceof List)) return "";
        List<?> list = (List<?>) headersObj;
        StringBuilder sb = new StringBuilder();
        int count = 0;
        for (Object item : list) {
            if (item == null) continue;
            if (count++ > 30) {
                sb.append("...");
                break;
            }
            if (sb.length() > 0) sb.append(" | ");
            try {
                Object k = XposedHelpers.getObjectField(item, "LIZ");
                Object v = XposedHelpers.getObjectField(item, "LIZIZ");
                if (k != null) {
                    sb.append(k).append(": ").append(truncate(String.valueOf(v), 256));
                    continue;
                }
            } catch (Throwable ignored) {
            }
            sb.append(truncate(String.valueOf(item), 256));
        }
        return sb.toString();
    }

    private static void emitHttp(String src, String method, String url, int status,
                                 String reqHeaders, String reqBody,
                                 String respHeaders, String respBody) {
        if (!sEnabled || isStaticMediaUrl(url)) return;
        if (Boolean.TRUE.equals(IN_TRACE.get())) return;
        IN_TRACE.set(Boolean.TRUE);
        try {
            if (sHttpLogPath != null) {
                StringBuilder sb = new StringBuilder(512);
                sb.append("{\"ts\":").append(System.currentTimeMillis());
                sb.append(",\"pid\":").append(Process.myPid());
                sb.append(",\"src\":\"").append(esc(src)).append("\"");
                sb.append(",\"method\":\"").append(esc(method)).append("\"");
                sb.append(",\"url\":\"").append(esc(truncate(url, 1024))).append("\"");
                sb.append(",\"status\":").append(status);
                if (reqHeaders != null && !reqHeaders.isEmpty()) {
                    sb.append(",\"req_h\":\"").append(esc(truncate(reqHeaders, 2048))).append("\"");
                }
                if (reqBody != null && !reqBody.isEmpty()) {
                    sb.append(",\"req_b\":\"").append(esc(truncate(reqBody, MAX_HTTP_BODY_CHARS))).append("\"");
                }
                if (respHeaders != null && !respHeaders.isEmpty()) {
                    sb.append(",\"resp_h\":\"").append(esc(truncate(respHeaders, 2048))).append("\"");
                }
                if (respBody != null && !respBody.isEmpty()) {
                    sb.append(",\"resp_b\":\"").append(esc(truncate(respBody, MAX_HTTP_BODY_CHARS))).append("\"");
                }
                sb.append("}\n");
                String line = sb.toString();

                synchronized (HTTP_WRITE_LOCK) {
                    File out = new File(sHttpLogPath);
                    if (out.exists() && out.length() >= MAX_LOG_BYTES) {
                        File backup = new File(sHttpLogPath + ".1");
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
            }
            Log.i(HTTP_LOG_TAG, "[" + src + "] " + method + " " + status + " " + truncate(url, 220)
                    + (reqBody != null && !reqBody.isEmpty() ? " req=" + truncate(reqBody, 160) : "")
                    + (respBody != null && !respBody.isEmpty() ? " resp=" + truncate(respBody, 220) : ""));
        } catch (Throwable ignored) {
        } finally {
            IN_TRACE.set(Boolean.FALSE);
        }
    }

    /**
     * In-process plaintext HTTP sniffer (works without Reqable, VPN, HTTP proxy, or CA cert):
     * 1) ByteDance Retrofit2/TTNet Cronet (CallServerInterceptor.parseResponse)
     * 2) Tokopedia OkHttp3 (OkHttp3SecurityFactorInterceptor & AkamaiBotInterceptor)
     */
    private static void hookHttpTraffic(ClassLoader cl) {
        // 1. Retrofit2 / TTNet Cronet pipeline (oec16, pay.tokopediax.com, mssdk, gql via TTNet)
        try {
            Class<?> csi = XposedHelpers.findClassIfExists("com.bytedance.retrofit2.CallServerInterceptor", cl);
            final Class<?> typedByteArrCls = XposedHelpers.findClassIfExists("com.bytedance.retrofit2.mime.TypedByteArray", cl);
            if (csi != null) {
                XposedBridge.hookAllMethods(csi, "parseResponse", new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        try {
                            Object rawResp = (param.args.length >= 1) ? param.args[0] : null;
                            Object ssResp = param.getResult();
                            Object req = null;
                            try {
                                req = XposedHelpers.getObjectField(param.thisObject, "mOriginalRequest");
                            } catch (Throwable ignored) {
                            }
                            String method = "";
                            String url = "";
                            String reqHeaders = "";
                            String reqBody = "";
                            if (req != null) {
                                method = String.valueOf(XposedHelpers.callMethod(req, "getMethod"));
                                url = String.valueOf(XposedHelpers.callMethod(req, "getUrl"));
                                reqHeaders = extractRetrofitHeaders(XposedHelpers.callMethod(req, "getHeaders"));
                                Object typedOut = XposedHelpers.callMethod(req, "getBody");
                                if (typedOut != null) {
                                    if (typedByteArrCls != null && typedByteArrCls.isInstance(typedOut)) {
                                        byte[] b = (byte[]) XposedHelpers.callMethod(typedOut, "getBytes");
                                        reqBody = bytesToSafeText(b, 0, b != null ? b.length : 0);
                                    } else {
                                        Object lenObj = XposedHelpers.callMethod(typedOut, "length");
                                        long len = (lenObj instanceof Number) ? ((Number) lenObj).longValue() : -1L;
                                        if (len > 0 && len <= 32768L) {
                                            ByteArrayOutputStream baos = new ByteArrayOutputStream((int) len);
                                            XposedHelpers.callMethod(typedOut, "writeTo", baos);
                                            byte[] b = baos.toByteArray();
                                            reqBody = bytesToSafeText(b, 0, b.length);
                                        }
                                    }
                                }
                                if (reqBody.isEmpty()) {
                                    reqBody = extractOkHttpReqBody(XposedHelpers.callMethod(req, "getRequestBody"));
                                }
                            }
                            int status = 0;
                            String respHeaders = "";
                            String respBody = "";
                            if (rawResp != null) {
                                Object rawUrl = XposedHelpers.getObjectField(rawResp, "LIZ");
                                if ((url == null || url.isEmpty() || "null".equals(url)) && rawUrl != null) {
                                    url = String.valueOf(rawUrl);
                                }
                                status = XposedHelpers.getIntField(rawResp, "LIZIZ");
                                respHeaders = extractRetrofitHeaders(XposedHelpers.getObjectField(rawResp, "LIZLLL"));
                                Object rawBody = XposedHelpers.getObjectField(rawResp, "LJ");
                                if (rawBody != null && typedByteArrCls != null && typedByteArrCls.isInstance(rawBody)) {
                                    byte[] b = (byte[]) XposedHelpers.callMethod(rawBody, "getBytes");
                                    respBody = bytesToSafeText(b, 0, b != null ? b.length : 0);
                                }
                            }
                            if (respBody.isEmpty() && ssResp != null) {
                                Object parsed = XposedHelpers.getObjectField(ssResp, "LIZIZ");
                                if (parsed != null) {
                                    respBody = truncate(String.valueOf(parsed), MAX_HTTP_BODY_CHARS);
                                } else {
                                    Object errBody = XposedHelpers.getObjectField(ssResp, "LIZJ");
                                    if (errBody != null && typedByteArrCls != null && typedByteArrCls.isInstance(errBody)) {
                                        byte[] b = (byte[]) XposedHelpers.callMethod(errBody, "getBytes");
                                        respBody = bytesToSafeText(b, 0, b != null ? b.length : 0);
                                    }
                                }
                            }
                            emitHttp("retrofit2", method, url, status, reqHeaders, reqBody, respHeaders, respBody);
                        } catch (Throwable ignored) {
                        }
                    }
                });
                emit("java", "hook_ok", "CallServerInterceptor.parseResponse", null);
            }
        } catch (Throwable ignored) {
        }

        // 2. OkHttp3 pipeline (gql.tokopedia.com & Akamai-protected endpoints)
        String[][] ok3Targets = new String[][]{
                {"com.bytedance.frameworks.baselib.network.http.ok3.impl.OkHttp3SecurityFactorInterceptor", "ok3_sec"},
                {"com.tokopedia.akamai_bot_lib.interceptor.AkamaiBotInterceptor", "ok3_akamai"}
        };
        for (final String[] entry : ok3Targets) {
            try {
                Class<?> cls = XposedHelpers.findClassIfExists(entry[0], cl);
                if (cls == null) continue;
                final String srcTag = entry[1];
                XposedBridge.hookAllMethods(cls, "intercept", new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        try {
                            Object resp = param.getResult();
                            if (resp == null) return;
                            Object req = XposedHelpers.getObjectField(resp, "LL");
                            if (req == null && param.args.length >= 1 && param.args[0] != null) {
                                req = XposedHelpers.callMethod(param.args[0], "request");
                            }
                            if (req == null) return;
                            String url = String.valueOf(XposedHelpers.callMethod(req, "url"));
                            if (isStaticMediaUrl(url)) return;
                            String method = String.valueOf(XposedHelpers.callMethod(req, "method"));
                            Object reqHdrObj = XposedHelpers.callMethod(req, "headers");
                            String reqHeaders = reqHdrObj != null ? reqHdrObj.toString().replace('\n', ' ') : "";
                            String reqBody = extractOkHttpReqBody(XposedHelpers.callMethod(req, "body"));

                            int status = XposedHelpers.getIntField(resp, "LLFII");
                            Object respHdrObj = XposedHelpers.getObjectField(resp, "LLIFFJFJJ");
                            String respHeaders = respHdrObj != null ? respHdrObj.toString().replace('\n', ' ') : "";

                            String respBody = "";
                            Object bodyObj = XposedHelpers.getObjectField(resp, "LLII");
                            if (bodyObj != null) {
                                Object ctObj = XposedHelpers.callMethod(bodyObj, "contentType");
                                String ct = ctObj != null ? ctObj.toString().toLowerCase(Locale.ROOT) : "";
                                boolean isBinary = ct.contains("image/") || ct.contains("video/") || ct.contains("audio/") || ct.contains("octet-stream");
                                if (!isBinary) {
                                    // Verified in classes15.dex: X.V4L.LJ(long) == Response.peekBody(long) (non-destructive)
                                    Method peekMethod = resp.getClass().getDeclaredMethod("LJ", long.class);
                                    peekMethod.setAccessible(true);
                                    Object peeked = peekMethod.invoke(resp, 65536L);
                                    if (peeked != null) {
                                        byte[] b = (byte[]) XposedHelpers.callMethod(peeked, "bytes");
                                        respBody = bytesToSafeText(b, 0, b != null ? b.length : 0);
                                    }
                                }
                            }
                            emitHttp(srcTag, method, url, status, reqHeaders, reqBody, respHeaders, respBody);
                        } catch (Throwable ignored) {
                        }
                    }
                });
                emit("java", "hook_ok", entry[0] + ".intercept", null);
            } catch (Throwable ignored) {
            }
        }
    }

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
