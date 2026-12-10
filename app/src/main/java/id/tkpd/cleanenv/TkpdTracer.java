package id.tkpd.cleanenv;

import android.os.Process;
import android.util.Base64;
import android.util.Log;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.SequenceInputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.GZIPInputStream;
import java.util.zip.InflaterInputStream;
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
    private static final long MAX_LOG_BYTES = 250L * 1024L * 1024L;
    private static final long MAX_PEEK_BYTES = 16L * 1024L * 1024L;
    private static final int MAX_STREAM_BUFFER_BYTES = 2 * 1024 * 1024;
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
                    sb.append(",\"in\":\"").append(esc(detail)).append("\"");
                }
                if (result != null) {
                    sb.append(",\"out\":\"").append(esc(result)).append("\"");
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
                    + (detail != null ? singleLine(truncate(detail, 180)) : "")
                    + (result != null ? " -> " + singleLine(truncate(result, 180)) : ""));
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
                        String bufStr;
                        if (param.args.length >= 2 && param.args[0] instanceof byte[] && param.args[1] instanceof Integer) {
                            byte[] raw = (byte[]) param.args[0];
                            int reqLen = (Integer) param.args[1];
                            bufStr = bytesToSafeText(raw, 0, reqLen);
                        } else {
                            bufStr = param.args.length >= 1 ? summarize(param.args[0]) : "";
                        }
                        String in = "buf=" + bufStr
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
                || path.endsWith(".woff2") || path.endsWith(".ico") || path.endsWith(".zip")
                || path.endsWith("_zstd") || path.endsWith(".zstd") || path.endsWith(".zst")
                || path.endsWith(".so") || path.endsWith(".apk");
    }

    private static boolean isBinaryMime(String mime) {
        if (mime == null || mime.isEmpty()) return false;
        String low = mime.toLowerCase(Locale.ROOT);
        return low.contains("image/") || low.contains("video/") || low.contains("audio/")
                || low.contains("font/") || low.contains("application/zip")
                || low.contains("application/zstd") || low.contains("application/x-zstd");
    }

    private static byte[] tryGunzip(byte[] data, int off, int len) {
        if (len < 10 || (data[off] & 0xff) != 0x1f || (data[off + 1] & 0xff) != 0x8b) {
            return null;
        }
        try (GZIPInputStream gis = new GZIPInputStream(new ByteArrayInputStream(data, off, len))) {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(Math.min(len * 4, 65536));
            byte[] tmp = new byte[8192];
            int total = 0;
            int n;
            while ((n = gis.read(tmp)) != -1) {
                if (total + n > MAX_PEEK_BYTES) {
                    int allowed = (int) (MAX_PEEK_BYTES - total);
                    if (allowed > 0) baos.write(tmp, 0, allowed);
                    break;
                }
                baos.write(tmp, 0, n);
                total += n;
            }
            return baos.size() > 0 ? baos.toByteArray() : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static byte[] tryInflateZlib(byte[] data, int off, int len) {
        if (len < 6) return null;
        int b0 = data[off] & 0xff;
        int b1 = data[off + 1] & 0xff;
        if (b0 != 0x78 || (b1 != 0x01 && b1 != 0x5e && b1 != 0x9c && b1 != 0xda)) {
            return null;
        }
        if ((((b0 << 8) | b1) % 31) != 0) return null;
        try (InflaterInputStream iis = new InflaterInputStream(new ByteArrayInputStream(data, off, len))) {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(Math.min(len * 4, 65536));
            byte[] tmp = new byte[8192];
            int total = 0;
            int n;
            while ((n = iis.read(tmp)) != -1) {
                if (total + n > MAX_PEEK_BYTES) {
                    int allowed = (int) (MAX_PEEK_BYTES - total);
                    if (allowed > 0) baos.write(tmp, 0, allowed);
                    break;
                }
                baos.write(tmp, 0, n);
                total += n;
            }
            return baos.size() > 0 ? baos.toByteArray() : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String decodeStrictUtf8(byte[] data, int off, int len) {
        try {
            CharsetDecoder dec = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT);
            CharBuffer cb = dec.decode(ByteBuffer.wrap(data, off, len));
            int n = cb.length();
            for (int i = 0; i < n; i++) {
                char c = cb.charAt(i);
                if ((c < 0x20 && c != '\n' && c != '\r' && c != '\t')
                        || c == 0x7f
                        || (c >= 0x80 && c <= 0x9f)
                        || c == '\ufffd') {
                    return null;
                }
            }
            return cb.toString();
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static String detectBinaryTag(byte[] data, int off, int len) {
        if (len >= 6 && data[off] == 't' && data[off + 1] == 'c' && (data[off + 2] & 0xff) < 0x20) {
            return "ttenc:";
        }
        if (len >= 4
                && (data[off] & 0xff) == 0x28
                && (data[off + 1] & 0xff) == 0xb5
                && (data[off + 2] & 0xff) == 0x2f
                && (data[off + 3] & 0xff) == 0xfd) {
            return "zstd:";
        }
        return "";
    }

    static String bytesToSafeText(byte[] data, int off, int len) {
        if (data == null || len <= 0 || off < 0 || off >= data.length) return "";
        int actual = Math.min(len, data.length - off);

        String wrapTag = "";
        byte[] work = data;
        int workOff = off;
        int workLen = actual;

        byte[] inflated = tryGunzip(data, off, actual);
        if (inflated != null) {
            work = inflated;
            workOff = 0;
            workLen = inflated.length;
            wrapTag = "gzip:";
        } else {
            inflated = tryInflateZlib(data, off, actual);
            if (inflated != null) {
                work = inflated;
                workOff = 0;
                workLen = inflated.length;
                wrapTag = "zlib:";
            }
        }

        String utf8 = decodeStrictUtf8(work, workOff, workLen);
        if (utf8 != null) {
            return utf8;
        }

        String binTag = detectBinaryTag(work, workOff, workLen);
        return wrapTag + binTag + "b64[" + workLen + "]:"
                + Base64.encodeToString(work, workOff, workLen, Base64.NO_WRAP);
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
        for (Object item : list) {
            if (item == null) continue;
            if (sb.length() > 0) sb.append(" | ");
            try {
                Object k = XposedHelpers.getObjectField(item, "LIZ");
                Object v = XposedHelpers.getObjectField(item, "LIZIZ");
                if (k != null) {
                    sb.append(k).append(": ").append(String.valueOf(v));
                    continue;
                }
            } catch (Throwable ignored) {
            }
            sb.append(String.valueOf(item));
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
                StringBuilder sb = new StringBuilder(1024);
                sb.append("{\"ts\":").append(System.currentTimeMillis());
                sb.append(",\"pid\":").append(Process.myPid());
                sb.append(",\"src\":\"").append(esc(src)).append("\"");
                sb.append(",\"method\":\"").append(esc(method)).append("\"");
                sb.append(",\"url\":\"").append(esc(url)).append("\"");
                sb.append(",\"status\":").append(status);
                if (reqHeaders != null && !reqHeaders.isEmpty()) {
                    sb.append(",\"req_h\":\"").append(esc(reqHeaders)).append("\"");
                }
                if (reqBody != null && !reqBody.isEmpty()) {
                    sb.append(",\"req_b\":\"").append(esc(reqBody)).append("\"");
                }
                if (respHeaders != null && !respHeaders.isEmpty()) {
                    sb.append(",\"resp_h\":\"").append(esc(respHeaders)).append("\"");
                }
                if (respBody != null && !respBody.isEmpty()) {
                    sb.append(",\"resp_b\":\"").append(esc(respBody)).append("\"");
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
            Log.i(HTTP_LOG_TAG, "[" + src + "] " + method + " " + status + " " + singleLine(truncate(url, 220))
                    + (reqBody != null && !reqBody.isEmpty() ? " req=" + singleLine(truncate(reqBody, 160)) : "")
                    + (respBody != null && !respBody.isEmpty() ? " resp=" + singleLine(truncate(respBody, 220)) : ""));
        } catch (Throwable ignored) {
        } finally {
            IN_TRACE.set(Boolean.FALSE);
        }
    }

    private static byte[] readTypedByteArrayBytes(Object tba) {
        if (tba == null) return null;
        try {
            Object compType = XposedHelpers.callMethod(tba, "bodyCompressType");
            if (compType instanceof String && !((String) compType).isEmpty()) {
                byte[] orig = (byte[]) XposedHelpers.callMethod(tba, "getOriginBody");
                if (orig != null && orig.length > 0) {
                    return orig;
                }
            }
        } catch (Throwable ignored) {
        }
        try {
            return (byte[]) XposedHelpers.callMethod(tba, "getBytes");
        } catch (Throwable ignored) {
            return null;
        }
    }

    /**
     * In-process plaintext HTTP sniffer (works without Reqable, VPN, HTTP proxy, or CA cert):
     * 1) ByteDance Retrofit2/TTNet Cronet (CallServerInterceptor.parseResponse)
     * 2) Tokopedia OkHttp3 (OkHttp3SecurityFactorInterceptor & AkamaiBotInterceptor)
     */
    private static void hookHttpTraffic(final ClassLoader cl) {
        // 1. Retrofit2 / TTNet Cronet pipeline (oec16, pay.tokopediax.com, mssdk, gql via TTNet)
        try {
            Class<?> csi = XposedHelpers.findClassIfExists("com.bytedance.retrofit2.CallServerInterceptor", cl);
            final Class<?> typedByteArrCls = XposedHelpers.findClassIfExists("com.bytedance.retrofit2.mime.TypedByteArray", cl);
            final Class<?> typedInputCls = XposedHelpers.findClassIfExists("com.bytedance.retrofit2.mime.TypedInput", cl);
            Constructor<?> tbaCtorTmp = null;
            if (typedByteArrCls != null) {
                try {
                    tbaCtorTmp = typedByteArrCls.getConstructor(String.class, byte[].class, String[].class);
                    tbaCtorTmp.setAccessible(true);
                } catch (Throwable ignored) {
                }
            }
            final Constructor<?> tbaCtor = tbaCtorTmp;
            if (csi != null) {
                XposedBridge.hookAllMethods(csi, "parseResponse", new XC_MethodHook() {
                    @Override
                    protected void beforeHookedMethod(MethodHookParam param) {
                        if (!sEnabled || tbaCtor == null || param.args.length < 1 || param.args[0] == null) {
                            return;
                        }
                        try {
                            Object rawResp = param.args[0];
                            int status = XposedHelpers.getIntField(rawResp, "LIZIZ");
                            if (status == 204 || status == 304) return;

                            String url = "";
                            Object rawUrl = XposedHelpers.getObjectField(rawResp, "LIZ");
                            if (rawUrl != null) url = String.valueOf(rawUrl);
                            if (url.isEmpty() || "null".equals(url)) {
                                try {
                                    Object req = XposedHelpers.getObjectField(param.thisObject, "mOriginalRequest");
                                    if (req != null) url = String.valueOf(XposedHelpers.callMethod(req, "getUrl"));
                                } catch (Throwable ignored) {
                                }
                            }
                            if (isStaticMediaUrl(url)) return;

                            Field bodyField = rawResp.getClass().getDeclaredField("LJ");
                            bodyField.setAccessible(true);
                            Object rawBody = bodyField.get(rawResp);
                            if (rawBody == null) return;
                            if (typedByteArrCls != null && typedByteArrCls.isInstance(rawBody)) return;

                            String mime = "";
                            try {
                                Object m = XposedHelpers.callMethod(rawBody, "mimeType");
                                if (m != null) mime = String.valueOf(m);
                            } catch (Throwable ignored) {
                            }
                            if (isBinaryMime(mime)) return;

                            long origLen = -1L;
                            try {
                                Object l = XposedHelpers.callMethod(rawBody, "length");
                                if (l instanceof Number) origLen = ((Number) l).longValue();
                            } catch (Throwable ignored) {
                            }
                            if (origLen > MAX_STREAM_BUFFER_BYTES) return;

                            Object inObj = XposedHelpers.callMethod(rawBody, "in");
                            if (!(inObj instanceof InputStream)) return;
                            final InputStream origIn = (InputStream) inObj;

                            ByteArrayOutputStream baos = new ByteArrayOutputStream(
                                    origLen > 0 ? (int) Math.min(origLen, 65536L) : 4096);
                            byte[] buf = new byte[8192];
                            int total = 0;
                            boolean hitCap = false;
                            int n;
                            while ((n = origIn.read(buf)) != -1) {
                                baos.write(buf, 0, n);
                                total += n;
                                if (total > MAX_STREAM_BUFFER_BYTES) {
                                    hitCap = true;
                                    break;
                                }
                            }
                            final byte[] captured = baos.toByteArray();
                            final String safeMime = (mime != null && !mime.isEmpty()) ? mime : "application/octet-stream";

                            if (!hitCap) {
                                try {
                                    origIn.close();
                                } catch (Throwable ignored) {
                                }
                                Object replayable = tbaCtor.newInstance(safeMime, captured, new String[0]);
                                bodyField.set(rawResp, replayable);
                                param.setObjectExtra("tkpd_resp_bytes", captured);
                            } else if (typedInputCls != null) {
                                final long fLen = origLen;
                                final AtomicBoolean used = new AtomicBoolean(false);
                                Object proxy = Proxy.newProxyInstance(cl, new Class<?>[]{typedInputCls}, new InvocationHandler() {
                                    @Override
                                    public Object invoke(Object p, Method m, Object[] args) {
                                        String mn = m.getName();
                                        if ("in".equals(mn)) {
                                            if (used.compareAndSet(false, true)) {
                                                return new SequenceInputStream(new ByteArrayInputStream(captured), origIn);
                                            }
                                            return new ByteArrayInputStream(new byte[0]);
                                        }
                                        if ("mimeType".equals(mn)) return safeMime;
                                        if ("length".equals(mn)) return fLen;
                                        if ("toString".equals(mn)) return "ReplayTypedInput[mime=" + safeMime + "]";
                                        return null;
                                    }
                                });
                                bodyField.set(rawResp, proxy);
                                param.setObjectExtra("tkpd_resp_stream_cap", captured.length);
                            }
                        } catch (Throwable ignored) {
                        }
                    }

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
                                        byte[] b = readTypedByteArrayBytes(typedOut);
                                        reqBody = bytesToSafeText(b, 0, b != null ? b.length : 0);
                                    } else {
                                        Object lenObj = XposedHelpers.callMethod(typedOut, "length");
                                        long len = (lenObj instanceof Number) ? ((Number) lenObj).longValue() : -1L;
                                        if (len > 0 && len <= MAX_PEEK_BYTES) {
                                            ByteArrayOutputStream baos = new ByteArrayOutputStream((int) Math.min(len, 65536L));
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
                            Object capturedObj = param.getObjectExtra("tkpd_resp_bytes");
                            if (capturedObj instanceof byte[]) {
                                byte[] b = (byte[]) capturedObj;
                                respBody = bytesToSafeText(b, 0, b.length);
                            } else if (param.getObjectExtra("tkpd_resp_stream_cap") != null) {
                                respBody = "<stream >" + MAX_STREAM_BUFFER_BYTES + "B skipped>";
                            }
                            if (rawResp != null) {
                                Object rawUrl = XposedHelpers.getObjectField(rawResp, "LIZ");
                                if ((url == null || url.isEmpty() || "null".equals(url)) && rawUrl != null) {
                                    url = String.valueOf(rawUrl);
                                }
                                status = XposedHelpers.getIntField(rawResp, "LIZIZ");
                                respHeaders = extractRetrofitHeaders(XposedHelpers.getObjectField(rawResp, "LIZLLL"));
                                if (respBody.isEmpty()) {
                                    Object rawBody = XposedHelpers.getObjectField(rawResp, "LJ");
                                    if (rawBody != null && typedByteArrCls != null && typedByteArrCls.isInstance(rawBody)) {
                                        byte[] b = (byte[]) XposedHelpers.callMethod(rawBody, "getBytes");
                                        respBody = bytesToSafeText(b, 0, b != null ? b.length : 0);
                                    }
                                }
                            }
                            if (respBody.isEmpty() && ssResp != null) {
                                Object parsed = XposedHelpers.getObjectField(ssResp, "LIZIZ");
                                if (parsed != null) {
                                    if (typedByteArrCls != null && typedByteArrCls.isInstance(parsed)) {
                                        byte[] b = (byte[]) XposedHelpers.callMethod(parsed, "getBytes");
                                        respBody = bytesToSafeText(b, 0, b != null ? b.length : 0);
                                    } else if (typedInputCls != null && typedInputCls.isInstance(parsed)) {
                                        Object m = XposedHelpers.callMethod(parsed, "mimeType");
                                        Object l = XposedHelpers.callMethod(parsed, "length");
                                        respBody = "<TypedInput mime=" + m + " len=" + l + ">";
                                    } else {
                                        respBody = String.valueOf(parsed);
                                    }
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
                                if (!isBinaryMime(ct)) {
                                    // Verified in classes15.dex: X.V4L.LJ(long) == Response.peekBody(long) (non-destructive)
                                    Method peekMethod = resp.getClass().getDeclaredMethod("LJ", long.class);
                                    peekMethod.setAccessible(true);
                                    Object peeked = peekMethod.invoke(resp, MAX_PEEK_BYTES);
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
        if (o instanceof String) return (String) o;
        if (o instanceof byte[]) {
            byte[] b = (byte[]) o;
            return bytesToSafeText(b, 0, b.length);
        }
        if (o instanceof String[]) {
            String[] arr = (String[]) o;
            return "String[" + arr.length + "]" + Arrays.toString(arr);
        }
        if (o instanceof Map) {
            Map<?, ?> m = (Map<?, ?>) o;
            StringBuilder sb = new StringBuilder("{");
            boolean first = true;
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (!first) sb.append(", ");
                sb.append(e.getKey()).append("=").append(String.valueOf(e.getValue()));
                first = false;
            }
            sb.append("}");
            return sb.toString();
        }
        return String.valueOf(o);
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        if (s.length() <= max) return s;
        return s.substring(0, max) + "...";
    }

    private static String singleLine(String s) {
        if (s == null || s.isEmpty()) return "";
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\r' || c == '\n' || c == '\t') {
                sb.append(' ');
            } else if (c < 0x20 || c == 0x7f) {
                sb.append('?');
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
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
