package id.tkpd.cleanenv;

import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Process;
import java.io.File;
import java.lang.reflect.Method;
import java.net.URL;
import java.security.CodeSource;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.IXposedHookZygoteInit;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * Vector / LSPosed Java + Native PLT/GOT hook module for com.tokopedia.tkpd v45.0.3.
 * Covers Java checks (LX/Ygi; PIPO Probe, X/U8X Akamai CYFMonitor, X/U7K root, X/M7F)
 * and loads libcleanenv.so for GOT-only native protection without SUSFS or libc text patches.
 */
public final class TkpdCleanHook implements IXposedHookZygoteInit, IXposedHookLoadPackage {
    private static final String TARGET_PKG = "com.tokopedia.tkpd";
    private static volatile String sModuleApkPath;
    private static volatile boolean sNativeReady;

    private static final String[] NATIVE_TARGET_LIBS = new String[]{
            "metasec_ov",
            "oecsec_ov",
            "pipo-security-sdk",
            "bcabridgelibrary",
            "encryptor",
            "bd-install",
            "bdsword",
            "ttcrypto"
    };

    private static native void nativeInitHooks();
    private static native void nativeRefreshHooks();
    private static native void nativeSetTraceConfig(boolean enabled, String logPath);

    private static final Set<String> HIDDEN_SETTING_KEYS = Collections.unmodifiableSet(new HashSet<>(
            Arrays.asList("adb_enabled", "development_settings_enabled", "adb_wifi_enabled")
    ));

    private static final Set<String> HIDDEN_PROXY_SETTINGS = Collections.unmodifiableSet(new HashSet<>(
            Arrays.asList(
                    "http_proxy",
                    "global_http_proxy_host",
                    "global_http_proxy_port",
                    "global_http_proxy_exclusion_list",
                    "global_proxy_pac_url",
                    "wifi_http_proxy_host",
                    "wifi_http_proxy_port"
            )
    ));

    private static final Set<String> HIDDEN_SYS_PROPS = Collections.unmodifiableSet(new HashSet<>(
            Arrays.asList(
                    "http.proxyHost",
                    "http.proxyPort",
                    "https.proxyHost",
                    "https.proxyPort",
                    "socksProxyHost",
                    "socksProxyPort",
                    "proxyHost",
                    "proxyPort",
                    "http.proxySet",
                    "https.proxySet",
                    "http.nonProxyHosts",
                    "https.nonProxyHosts"
            )
    ));

    private static final Set<String> HIDDEN_PACKAGES = Collections.unmodifiableSet(new HashSet<>(
            Arrays.asList(
                    "com.topjohnwu.magisk",
                    "io.github.vvb2060.magisk",
                    "io.github.huskydg.magisk",
                    "me.weishu.kernelsu",
                    "com.rifsxd.ksunext",
                    "io.github.a13e300.ksuwebui",
                    "me.bmax.apatch",
                    "de.robv.android.xposed.installer",
                    "io.va.exposed",
                    "org.lsposed.manager",
                    "io.github.lsposed.manager",
                    "org.matrix.lsposed",
                    "org.jingmatrix.lsposed",
                    "com.android.vector",
                    "org.lsposed.vector",
                    "me.weishu.exp",
                    "com.tsng.hidemyapplist",
                    "com.reqable.android",
                    "com.reqable.android.pro",
                    "app.greyshirts.sslcapture",
                    "com.guoshi.httpcanary",
                    "com.guoshi.httpcanary.premium",
                    "com.xk72.charles",
                    "tech.httptoolkit.android.v1",
                    "com.egorovandreyrm.pcapremote",
                    "id.tkpd.cleanenv"
            )
    ));

    private static final Set<String> HIDDEN_SU_PATHS = Collections.unmodifiableSet(new HashSet<>(
            Arrays.asList(
                    "/system/app/Superuser.apk",
                    "/sbin/su",
                    "/system/bin/su",
                    "/system/xbin/su",
                    "/data/local/xbin/su",
                    "/data/local/bin/su",
                    "/system/sd/xbin/su",
                    "/system/bin/failsafe/su",
                    "/data/local/su",
                    "/su/bin/su",
                    "/system/bin/.ext/su",
                    "/system/usr/we-need-root/su"
            )
    ));

    private static final Map<String, String> SPOOF_PROPS;
    static {
        Map<String, String> m = new HashMap<>();
        m.put("init.svc.adbd", "stopped");
        m.put("sys.usb.state", "mtp");
        m.put("sys.usb.config", "mtp");
        m.put("persist.sys.usb.config", "mtp");
        m.put("ro.debuggable", "0");
        m.put("ro.secure", "1");
        m.put("ro.adb.secure", "1");
        m.put("ro.boot.flash.locked", "1");
        m.put("ro.boot.verifiedbootstate", "green");
        m.put("ro.boot.vbmeta.device_state", "locked");
        m.put("ro.boot.warranty_bit", "0");
        m.put("ro.vendor.boot.warranty_bit", "0");
        m.put("ro.is_ever_orange", "0");
        m.put("net.gprs.http-proxy", "");
        m.put("ro.build.tags", "release-keys");
        m.put("ro.build.type", "user");
        SPOOF_PROPS = Collections.unmodifiableMap(m);
    }

    private static boolean isVpnIfaceName(String name) {
        if (name == null) {
            return false;
        }
        String low = name.toLowerCase(Locale.ROOT);
        return low.startsWith("tun") || low.startsWith("tap") || low.startsWith("ppp") || low.startsWith("wg") || low.startsWith("ipsec");
    }

    /**
     * Returns true when a proxy/VPN query originates from Tokopedia's real HTTP/TLS transport stack
     * (Chromium Cronet, TTNet, OkHttp, WebView, Java URLConnection) so traffic continues routing
     * into Reqable VPN/Proxy, while security/anti-fraud detectors still receive clean spoofed values.
     */
    private static boolean isNetworkTransportCaller() {
        StackTraceElement[] stack = Thread.currentThread().getStackTrace();
        int limit = Math.min(stack.length, 28);
        boolean seenTransport = false;
        for (int i = 2; i < limit; i++) {
            String cls = stack[i].getClassName();
            if (cls == null) continue;
            if (cls.startsWith("id.tkpd.cleanenv.")
                    || cls.startsWith("de.robv.android.xposed.")
                    || cls.startsWith("Vector_")
                    || cls.startsWith("java.lang.reflect.")
                    || cls.equals("java.lang.Thread")
                    || cls.equals("java.lang.System")
                    || cls.equals("java.net.NetworkInterface")
                    || cls.startsWith("android.net.ConnectivityManager")
                    || cls.startsWith("android.net.LinkProperties")
                    || cls.startsWith("android.net.NetworkCapabilities")
                    || cls.startsWith("android.net.NetworkInfo")
                    || cls.startsWith("android.provider.Settings")) {
                continue;
            }
            // Security/telemetry SDK callers always receive spoofed clean values.
            if (cls.startsWith("ms.bd.o.")
                    || cls.startsWith("cs.bd.o.")
                    || cls.startsWith("com.tts.mobsec.")
                    || cls.startsWith("com.ss.android.ugc.aweme.pipo.probe.")
                    || cls.startsWith("com.bytedance.pipo.")) {
                return false;
            }
            if (cls.startsWith("com.ttnet.org.chromium.")
                    || cls.startsWith("org.chromium.")
                    || cls.startsWith("com.bytedance.ttnet.")
                    || cls.startsWith("com.bytedance.frameworks.baselib.network.")
                    || cls.startsWith("okhttp3.")
                    || cls.startsWith("com.android.okhttp.")
                    || cls.startsWith("com.squareup.okhttp.")
                    || cls.startsWith("java.net.")
                    || cls.startsWith("javax.net.")
                    || cls.startsWith("sun.net.")
                    || cls.startsWith("libcore.net.")
                    || cls.startsWith("android.webkit.")
                    || cls.startsWith("com.android.org.conscrypt.")) {
                seenTransport = true;
            }
        }
        return seenTransport;
    }

    private static boolean isHiddenPackage(String pkg) {
        if (pkg == null) {
            return false;
        }
        if (HIDDEN_PACKAGES.contains(pkg)) {
            return true;
        }
        String low = pkg.toLowerCase(Locale.ROOT);
        return low.contains("reqable") || low.contains("ksunext") || low.contains("kernelsu") || low.contains("lsposed") || low.contains("cleanenv");
    }

    @Override
    public void initZygote(IXposedHookZygoteInit.StartupParam startupParam) {
        if (startupParam != null && startupParam.modulePath != null) {
            sModuleApkPath = startupParam.modulePath;
        }
    }

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (lpparam == null || !TARGET_PKG.equals(lpparam.packageName)) {
            return;
        }
        TkpdTracer.init();
        initNativeLayer();
        hookLibraryLoads();
        hookSettings("android.provider.Settings$Global", lpparam.classLoader);
        hookSettings("android.provider.Settings$Secure", lpparam.classLoader);
        hookSettings("android.provider.Settings$System", lpparam.classLoader);
        hookSystemProperties(lpparam.classLoader);
        hookBuildTags(lpparam.classLoader);
        hookDebug(lpparam.classLoader);
        hookJavaSystemProxy();
        hookUsbStateIntent();
        hookPackageManager(lpparam.classLoader);
        hookNetworkProxyAndVpn(lpparam.classLoader);
        hookRootShellAndFiles();
        if (TkpdTracer.isEnabled()) {
            TkpdTracer.installJavaHooks(lpparam.classLoader);
        }
    }

    private static String resolveModuleApkPath() {
        if (sModuleApkPath != null && !sModuleApkPath.isEmpty()) {
            return sModuleApkPath;
        }
        try {
            CodeSource cs = TkpdCleanHook.class.getProtectionDomain().getCodeSource();
            if (cs != null) {
                URL loc = cs.getLocation();
                if (loc != null) {
                    return loc.getPath();
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static void initNativeLayer() {
        if (sNativeReady) {
            try {
                nativeRefreshHooks();
            } catch (Throwable ignored) {
            }
            return;
        }
        String apkPath = resolveModuleApkPath();
        if (apkPath == null || apkPath.isEmpty()) {
            return;
        }
        boolean is64 = Process.is64Bit();
        String abi = is64 ? "arm64-v8a" : "armeabi-v7a";
        String archDir = is64 ? "arm64" : "arm";
        File parent = new File(apkPath).getParentFile();
        String[] candidates = new String[]{
                apkPath + "!/lib/" + abi + "/libcleanenv.so",
                parent != null ? new File(parent, "lib/" + archDir + "/libcleanenv.so").getAbsolutePath() : ""
        };
        for (String soPath : candidates) {
            if (soPath == null || soPath.isEmpty()) {
                continue;
            }
            try {
                System.load(soPath);
                sNativeReady = true;
                if (TkpdTracer.isEnabled()) {
                    nativeSetTraceConfig(true, TkpdTracer.getLogPath());
                }
                nativeInitHooks();
                return;
            } catch (Throwable ignored) {
            }
        }
    }

    private static boolean isTargetNativeLibArg(Object[] args) {
        if (args == null) {
            return false;
        }
        for (Object arg : args) {
            if (arg instanceof String) {
                String low = ((String) arg).toLowerCase(Locale.ROOT);
                for (String key : NATIVE_TARGET_LIBS) {
                    if (low.contains(key)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static void hookLibraryLoads() {
        // NEVER hook @CallerSensitive System.load / System.loadLibrary / Runtime.load / Runtime.loadLibrary:
        // wrapping them changes Reflection.getCallerClass() to the hook bridge (boot ClassLoader),
        // causing JNI_OnLoad FindClass() in app libraries such as libkeva.so to return null and abort ART.
        try {
            XC_MethodHook refreshAfterLoad = new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    if (sNativeReady && isTargetNativeLibArg(param.args)) {
                        try {
                            nativeRefreshHooks();
                        } catch (Throwable ignored) {
                        }
                    }
                }
            };
            XposedBridge.hookAllMethods(Runtime.class, "loadLibrary0", refreshAfterLoad);
            XposedBridge.hookAllMethods(Runtime.class, "load0", refreshAfterLoad);
        } catch (Throwable ignored) {
        }
    }

    private static void hookSettings(String clsName, ClassLoader cl) {
        try {
            Class<?> cls = XposedHelpers.findClass(clsName, cl);
            XC_MethodHook intHook = new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.args.length >= 2 && param.args[1] instanceof String) {
                        String key = (String) param.args[1];
                        if (HIDDEN_SETTING_KEYS.contains(key)) {
                            if (TkpdTracer.isEnabled()) {
                                TkpdTracer.emit("java", "clean_hit", clsName + ":" + key, "0");
                            }
                            param.setResult(0);
                        }
                    }
                }
            };
            XC_MethodHook strHook = new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.args.length >= 2 && param.args[1] instanceof String) {
                        String key = (String) param.args[1];
                        if (HIDDEN_SETTING_KEYS.contains(key)) {
                            if (TkpdTracer.isEnabled()) {
                                TkpdTracer.emit("java", "clean_hit", clsName + ":" + key, "\"0\"");
                            }
                            param.setResult("0");
                        } else if (HIDDEN_PROXY_SETTINGS.contains(key)) {
                            if (isNetworkTransportCaller()) {
                                return;
                            }
                            if (TkpdTracer.isEnabled()) {
                                TkpdTracer.emit("java", "clean_hit", clsName + ":" + key, "null");
                            }
                            param.setResult(null);
                        }
                    }
                }
            };
            XposedBridge.hookAllMethods(cls, "getInt", intHook);
            XposedBridge.hookAllMethods(cls, "getIntForUser", intHook);
            XposedBridge.hookAllMethods(cls, "getString", strHook);
            XposedBridge.hookAllMethods(cls, "getStringForUser", strHook);
        } catch (Throwable ignored) {
        }
    }

    private static void hookSystemProperties(ClassLoader cl) {
        try {
            Class<?> sysProps = XposedHelpers.findClass("android.os.SystemProperties", cl);
            XposedBridge.hookAllMethods(sysProps, "get", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.args.length >= 1 && param.args[0] instanceof String) {
                        String spoof = SPOOF_PROPS.get(param.args[0]);
                        if (spoof != null) {
                            param.setResult(spoof);
                        }
                    }
                }
            });
            XposedBridge.hookAllMethods(sysProps, "getInt", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.args.length >= 1 && param.args[0] instanceof String) {
                        String spoof = SPOOF_PROPS.get(param.args[0]);
                        if (spoof != null) {
                            try {
                                param.setResult(Integer.parseInt(spoof));
                            } catch (NumberFormatException ignored) {
                            }
                        }
                    }
                }
            });
            XposedBridge.hookAllMethods(sysProps, "getBoolean", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.args.length >= 1 && param.args[0] instanceof String) {
                        String spoof = SPOOF_PROPS.get(param.args[0]);
                        if ("0".equals(spoof)) {
                            param.setResult(false);
                        } else if ("1".equals(spoof)) {
                            param.setResult(true);
                        }
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private static void hookBuildTags(ClassLoader cl) {
        try {
            Class<?> buildCls = XposedHelpers.findClass("android.os.Build", cl);
            Object tags = XposedHelpers.getStaticObjectField(buildCls, "TAGS");
            if ("test-keys".equals(tags)) {
                XposedHelpers.setStaticObjectField(buildCls, "TAGS", "release-keys");
            }
        } catch (Throwable ignored) {
        }
    }

    private static void hookDebug(ClassLoader cl) {
        try {
            Class<?> dbg = XposedHelpers.findClass("android.os.Debug", cl);
            XC_MethodHook retFalse = new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    param.setResult(false);
                }
            };
            XposedBridge.hookAllMethods(dbg, "isDebuggerConnected", retFalse);
            XposedBridge.hookAllMethods(dbg, "waitingForDebugger", retFalse);
        } catch (Throwable ignored) {
        }
    }

    private static void hookJavaSystemProxy() {
        try {
            XposedBridge.hookAllMethods(System.class, "getProperty", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.args.length >= 1 && param.args[0] instanceof String) {
                        String key = (String) param.args[0];
                        if (HIDDEN_SYS_PROPS.contains(key)) {
                            if (isNetworkTransportCaller()) {
                                return;
                            }
                            if (TkpdTracer.isEnabled()) {
                                TkpdTracer.emit("java", "clean_hit", "System.getProperty:" + key, "null");
                            }
                            param.setResult(param.args.length >= 2 ? param.args[1] : null);
                        }
                    }
                }
            });
            XposedBridge.hookAllMethods(System.class, "getProperties", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    if (isNetworkTransportCaller()) {
                        return;
                    }
                    Object res = param.getResult();
                    if (res instanceof Properties) {
                        Properties props = (Properties) res;
                        boolean dirty = false;
                        for (String key : HIDDEN_SYS_PROPS) {
                            if (props.containsKey(key)) {
                                dirty = true;
                                break;
                            }
                        }
                        if (dirty) {
                            Properties copy = new Properties();
                            copy.putAll(props);
                            for (String key : HIDDEN_SYS_PROPS) {
                                copy.remove(key);
                            }
                            param.setResult(copy);
                        }
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private static void hookUsbStateIntent() {
        try {
            XposedHelpers.findAndHookMethod(
                    Intent.class,
                    "getBooleanExtra",
                    String.class,
                    boolean.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            if ("connected".equals(param.args[0]) && param.thisObject instanceof Intent) {
                                String act = ((Intent) param.thisObject).getAction();
                                if ("android.hardware.usb.action.USB_STATE".equals(act)) {
                                    param.setResult(false);
                                }
                            }
                        }
                    }
            );
        } catch (Throwable ignored) {
        }
    }

    private static void hookPackageManager(ClassLoader cl) {
        try {
            Class<?> appPm = XposedHelpers.findClass("android.app.ApplicationPackageManager", cl);
            XC_MethodHook hidePkgHook = new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.args.length >= 1 && param.args[0] instanceof String) {
                        String pkg = (String) param.args[0];
                        if (isHiddenPackage(pkg)) {
                            if (TkpdTracer.isEnabled()) {
                                TkpdTracer.emit("java", "clean_hit", "pm:" + pkg, "NameNotFound");
                            }
                            param.setThrowable(new PackageManager.NameNotFoundException(pkg));
                        }
                    }
                }
            };
            XposedBridge.hookAllMethods(appPm, "getPackageInfo", hidePkgHook);
            XposedBridge.hookAllMethods(appPm, "getApplicationInfo", hidePkgHook);

            XC_MethodHook filterInstalledHook = new XC_MethodHook() {
                @Override
                @SuppressWarnings("unchecked")
                protected void afterHookedMethod(MethodHookParam param) {
                    Object res = param.getResult();
                    if (!(res instanceof List)) {
                        return;
                    }
                    List<?> raw = (List<?>) res;
                    List<Object> filtered = null;
                    for (int i = 0; i < raw.size(); i++) {
                        Object item = raw.get(i);
                        String pkgName = null;
                        if (item instanceof PackageInfo) {
                            pkgName = ((PackageInfo) item).packageName;
                        } else if (item instanceof ApplicationInfo) {
                            pkgName = ((ApplicationInfo) item).packageName;
                        }
                        if (pkgName != null && isHiddenPackage(pkgName)) {
                            if (filtered == null) {
                                filtered = new ArrayList<>(raw.subList(0, i));
                            }
                            continue;
                        }
                        if (filtered != null) {
                            filtered.add(item);
                        }
                    }
                    if (filtered != null) {
                        param.setResult(filtered);
                    }
                }
            };
            XposedBridge.hookAllMethods(appPm, "getInstalledPackages", filterInstalledHook);
            XposedBridge.hookAllMethods(appPm, "getInstalledPackagesAsUser", filterInstalledHook);
            XposedBridge.hookAllMethods(appPm, "getInstalledApplications", filterInstalledHook);
            XposedBridge.hookAllMethods(appPm, "getInstalledApplicationsAsUser", filterInstalledHook);
        } catch (Throwable ignored) {
        }
    }

    private static void hookNetworkProxyAndVpn(ClassLoader cl) {
        try {
            Class<?> connMgr = XposedHelpers.findClass("android.net.ConnectivityManager", cl);
            XposedBridge.hookAllMethods(connMgr, "getDefaultProxy", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (isNetworkTransportCaller()) {
                        return;
                    }
                    param.setResult(null);
                }
            });
            XposedBridge.hookAllMethods(connMgr, "getNetworkInfo", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.args.length >= 1 && param.args[0] instanceof Integer && ((Integer) param.args[0]) == 17) {
                        if (isNetworkTransportCaller()) {
                            return;
                        }
                        param.setResult(null);
                    }
                }
            });
        } catch (Throwable ignored) {
        }

        try {
            Class<?> linkProps = XposedHelpers.findClass("android.net.LinkProperties", cl);
            XposedBridge.hookAllMethods(linkProps, "getHttpProxy", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (isNetworkTransportCaller()) {
                        return;
                    }
                    param.setResult(null);
                }
            });
        } catch (Throwable ignored) {
        }

        try {
            Class<?> netInfoCls = XposedHelpers.findClass("android.net.NetworkInfo", cl);
            XposedBridge.hookAllMethods(netInfoCls, "getType", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    Object res = param.getResult();
                    if (res instanceof Integer && ((Integer) res) == 17 && !isNetworkTransportCaller()) {
                        param.setResult(0);
                    }
                }
            });
            XposedBridge.hookAllMethods(netInfoCls, "getTypeName", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    Object res = param.getResult();
                    if (res instanceof String && "VPN".equalsIgnoreCase((String) res) && !isNetworkTransportCaller()) {
                        param.setResult("MOBILE");
                    }
                }
            });
        } catch (Throwable ignored) {
        }

        try {
            Class<?> netCap = XposedHelpers.findClass("android.net.NetworkCapabilities", cl);
            XposedBridge.hookAllMethods(netCap, "hasTransport", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.args.length >= 1 && param.args[0] instanceof Integer && ((Integer) param.args[0]) == 4) {
                        if (isNetworkTransportCaller()) {
                            return;
                        }
                        param.setResult(false);
                    }
                }
            });
            XposedBridge.hookAllMethods(netCap, "hasCapability", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.args.length >= 1 && param.args[0] instanceof Integer && ((Integer) param.args[0]) == 15) {
                        if (isNetworkTransportCaller()) {
                            return;
                        }
                        param.setResult(true);
                    }
                }
            });
            XposedBridge.hookAllMethods(netCap, "getTransportTypes", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    Object res = param.getResult();
                    if (res instanceof int[]) {
                        int[] arr = (int[]) res;
                        boolean hasVpn = false;
                        for (int t : arr) {
                            if (t == 4) {
                                hasVpn = true;
                                break;
                            }
                        }
                        if (hasVpn && !isNetworkTransportCaller()) {
                            int count = 0;
                            for (int t : arr) {
                                if (t != 4) count++;
                            }
                            if (count == 0) {
                                param.setResult(new int[]{0});
                            } else {
                                int[] clean = new int[count];
                                int idx = 0;
                                for (int t : arr) {
                                    if (t != 4) clean[idx++] = t;
                                }
                                param.setResult(clean);
                            }
                        }
                    }
                }
            });
        } catch (Throwable ignored) {
        }

        // Do NOT hook ProxySelector.getDefault().select() to NO_PROXY: real HTTP clients (OkHttp/URLConnection)
        // rely on ProxySelector to route traffic through Reqable, while PIPO Probe / MetaSec do not use it.

        try {
            Class<?> netIf = XposedHelpers.findClass("java.net.NetworkInterface", cl);
            final Method getNameMethod = netIf.getDeclaredMethod("getName");
            XC_MethodHook renameIfHook = new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    Object res = param.getResult();
                    if (res instanceof String && isVpnIfaceName((String) res) && !isNetworkTransportCaller()) {
                        if (TkpdTracer.isEnabled()) {
                            TkpdTracer.emit("java", "clean_hit", "NetworkInterface:" + res, "rmnet_data0");
                        }
                        param.setResult("rmnet_data0");
                    }
                }
            };
            XposedBridge.hookAllMethods(netIf, "getName", renameIfHook);
            XposedBridge.hookAllMethods(netIf, "getDisplayName", renameIfHook);
            XposedBridge.hookAllMethods(netIf, "isVirtual", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.thisObject != null) {
                        try {
                            Object orig = XposedBridge.invokeOriginalMethod(
                                    getNameMethod,
                                    param.thisObject,
                                    new Object[0]
                            );
                            if (orig instanceof String && isVpnIfaceName((String) orig) && !isNetworkTransportCaller()) {
                                param.setResult(false);
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                }
            });
            XposedBridge.hookAllMethods(netIf, "getByName", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.args.length >= 1 && param.args[0] instanceof String && isVpnIfaceName((String) param.args[0])) {
                        if (isNetworkTransportCaller()) {
                            return;
                        }
                        param.setResult(null);
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }

    private static void hookRootShellAndFiles() {
        try {
            XposedBridge.hookAllMethods(Runtime.class, "exec", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.args.length < 1 || param.args[0] == null) {
                        return;
                    }
                    if (param.args[0] instanceof String) {
                        String cmd = (String) param.args[0];
                        if (cmd.contains("which su")) {
                            param.args[0] = "true";
                        }
                    } else if (param.args[0] instanceof String[]) {
                        String[] arr = (String[]) param.args[0];
                        for (int i = 0; i < arr.length; i++) {
                            if (arr[i] != null && (arr[i].contains("which su") || (i > 0 && "su".equals(arr[i]) && arr[i - 1] != null && arr[i - 1].endsWith("which")))) {
                                param.args[0] = new String[]{"true"};
                                return;
                            }
                        }
                    }
                }
            });
        } catch (Throwable ignored) {
        }

        try {
            XposedHelpers.findAndHookMethod(File.class, "exists", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (param.thisObject instanceof File) {
                        String p = ((File) param.thisObject).getPath();
                        if (p == null) {
                            return;
                        }
                        if (HIDDEN_SU_PATHS.contains(p)
                                || p.startsWith("/data/adb")
                                || p.contains("cacerts_bak")
                                || p.contains("fs_srv")
                                || p.contains("tkpd_trace")
                                || p.contains("reqable")
                                || p.contains("ksunext")
                                || p.contains("kernelsu")
                                || p.contains("lsposed")) {
                            param.setResult(false);
                        }
                    }
                }
            });
        } catch (Throwable ignored) {
        }
    }
}
