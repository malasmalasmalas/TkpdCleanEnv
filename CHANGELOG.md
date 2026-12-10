# Changelog

Semua perubahan penting pada modul **TkpdCleanEnv** (`id.tkpd.cleanenv`) dicatat di berkas ini.

## [1.7] - 2026-12-10

### Diperbaiki
- **Payload biner/terkompresi yang terbaca sebagai simbol acak (`???` / karakter rusak) di `TkpdHttp` & `tkpd_http.jsonl`:**
  - Memperbaiki bug pada `TkpdTracer.bytesToSafeText()` yang sebelumnya menghitung semua byte `>= 0x80` sebagai karakter printable (sehingga ~88% data biner acak lolos ambang 80% dan di-decode sebagai UTF-8 rusak, sekaligus menyelipkan byte kontrol `\r`/`\n`/`\b` yang merusak baris logcat).
  - Mengganti validasi teks menjadi **strict UTF-8** (`CharsetDecoder` dengan `CodingErrorAction.REPORT`) serta penolakan karakter kontrol non-whitespace (`< 0x20` selain `\t\r\n`, `0x7F`, `0x80..0x9F`, `U+FFFD`).
  - Menambahkan auto-dekompresi **GZIP** (`1f 8b`) dan **ZLIB/Deflate** (`78 01/5e/9c/da`) untuk body request/response sehingga payload JSON terkompresi (seperti `app_log`) langsung terbaca plaintext, sementara request `TypedByteArray` terkompresi TTNet (`gzip`/`br`/`zstd`) memanggil `AbsTypedOutput.getOriginBody()` lebih dulu.
  - Payload yang memang biner/terenkripsi (`ttEncrypt` `tc...`, `zstd`, MetaSec `/ri/report`, protobuf `bytesync`) kini diformat bersih dengan tag tipe (`ttenc:b64[len]:...`, `zstd:b64[len]:...`, `gzip:b64[len]:...`, atau `b64[len]:...`) serta baris `Log.i` disanitasi menjadi satu baris bersih (`singleLine`).
- **Response `X.VLX@<hash>` pada endpoint streaming Retrofit2 (`Call<TypedInput>`):**
  - Menambahkan `beforeHookedMethod` pada `CallServerInterceptor.parseResponse(X.M0j, X.VMi)` untuk mem-buffer `rawResp.LJ` (`X.VLX` yang mengimplementasikan `TypedInput`, terverifikasi di `classes15.dex`) hingga 2 MB ke `TypedByteArray` yang replayable (`in()` membuat `ByteArrayInputStream` baru tiap dipanggil), sehingga response JSON dari endpoint seperti `impression/write`, `bytebench`, dan `ri/report` kini terekam utuh tanpa mengganggu aplikasi.
  - Untuk stream chunked di atas 2 MB, stream asli dibungkus lossless dengan `SequenceInputStream` lewat dynamic `Proxy` `TypedInput`; URL aset biner `_zstd`/`.zstd`/`.zst`/`.so`/`.apk` ditambahkan ke filter `isStaticMediaUrl()`.

### Ditambahkan
- Opsi `--decode-bin` pada `scripts/analyze_trace.py` untuk mengurai otomatis payload `b64[...]` / `gzip:b64[...]` / Base64 mentah ke UTF-8, deteksi `ttEncrypt`, atau preview wire-format protobuf tanpa file `.proto`.
- Menaikkan versi aplikasi menjadi `versionCode = 8`, `versionName = "1.7"`.

---

## [1.6] - 2026-12-10

### Diubah
- **Rekaman JSONL tanpa batas pemotongan (untruncated):**
  - Menghapus seluruh batas pemotongan karakter pada `url`, `req_h`, `req_b`, `resp_h`, `resp_b` (`tkpd_http.jsonl`) serta `in`/`out` Java & Native (`tkpd_trace.jsonl`) di `TkpdTracer.java` dan `tkpd_cleanenv.cpp`.
  - Menghapus batas jumlah entri pada `extractRetrofitHeaders` dan `summarize(Map)`/`String[]`.
  - Mengubah penyimpanan payload biner/terenkripsi (`byte[]` / body non-teks) dari preview hex 24/64 byte menjadi Base64 penuh (`b64[len]:...`) agar lossless.
  - Menaikkan batas `peekBody` / `TypedOutput` ke 16 MB dan batas rotasi berkas log dari 25 MB menjadi 250 MB.
  - Menambahkan opsi `--full` dan `--limit 0` (unlimited) pada `scripts/analyze_trace.py`.
  - Menaikkan versi aplikasi menjadi `versionCode = 7`, `versionName = "1.6"`.

---

## [1.5] - 2026-12-10

### Ditambahkan
- **Sniffer HTTP Plaintext In-Process tanpa Reqable (`tkpd_http.jsonl` & `logcat -s TkpdHttp`):**
  - Merekam method, endpoint URL penuh, request headers, request body, HTTP status code, response headers, dan response body plaintext langsung dari dalam proses `com.tokopedia.tkpd` tanpa perlu Reqable, VPN, HTTP proxy, ataupun CA cert.
  - Mencakup kedua pipeline jaringan terverifikasi pada `Tokopedia_45.0.3.apk`:
    1. **Retrofit2 / TTNet Cronet:** `com.bytedance.retrofit2.CallServerInterceptor.parseResponse` (`mOriginalRequest`, `X.M0j`, `TypedByteArray`, `X.V35`).
    2. **OkHttp3 / Akamai:** `OkHttp3SecurityFactorInterceptor.intercept` dan `AkamaiBotInterceptor.intercept` (`okhttp3.Request`, `X.Uwa`, `X.V4L`, non-destructive `X.V4L.LJ(65536L)` = `Response.peekBody`).
  - Memperbarui `scripts/analyze_trace.py` dan `scripts/toggle_trace.sh` untuk mendukung parsing dan pull `tkpd_http.jsonl` bersama `tkpd_trace.jsonl`.

### Diperbaiki
- **Kompatibilitas Reqable pada OkHttp3 ter-obfuscate R8 (`X.*`):**
  - Menghapus seluruh hook pada `ConnectivityManager`, `LinkProperties`, `NetworkInfo`, `NetworkCapabilities`, `Settings.*` kunci proxy, dan `net.gprs.http-proxy` yang sebelumnya memutus routing Reqable karena kelas OkHttp3 di Tokopedia di-obfuscate R8 ke `X.*`.
  - Memperketat hook `System.getProperty`/`getProperties` proxy menjadi *detector-only* (`isSecurityDetectorCaller()`), sehingga hanya memalsukan bagi detektor keamanan terverifikasi (`PIPO Probe`, `MetaSec`, `OECSec`, `Akamai`) tanpa pernah menyentuh transport jaringan.
  - Tetap mempertahankan `NetworkInterface.getName()` (`tun*` -> `rmnet_data0`) dan hook native `ioctl`/`getifaddrs`/`/proc/net/*` pada 8 library keamanan (non-Cronet) sehingga `is_vpn=false` tetap terjaga.

### Diubah
- Menaikkan versi aplikasi menjadi `versionCode = 6`, `versionName = "1.5"`.

---

## [1.4] - 2026-12-10

### Diubah
- **Tracer Java + Native langsung aktif otomatis (zero setup):**
  - Menghapus kewajiban membuat file `tkpd_trace.enable`. Tracer langsung berjalan otomatis saat modul aktif dan memilih lokasi output pertama yang bisa ditulis: `/data/local/tmp/tkpd_trace.jsonl` -> `/sdcard/Android/data/com.tokopedia.tkpd/files/tkpd_trace.jsonl` -> `/data/user/0/com.tokopedia.tkpd/cache/tkpd_trace.jsonl` (plus cermin live di `logcat -s TkpdTrace`).
  - Mematikan trace kini cukup membuat file `tkpd_trace.disable` (opt-out) di salah satu direktori tersebut atau menjalankan `scripts/toggle_trace.sh disable`.
  - Menghapus hook langsung pada `ms.bd.o.n2$a.onCallToAddSecurityFactor` (sudah dicakup penuh oleh `AbsCronetDependAdapter.onCallToAddSecurityFactor` + `ms.bd.o.k.a`) sehingga `Throwable` internal MetaSec tidak terkena frame hook Vector saat mode auto-on.
  - Menambahkan `tkpd_trace` ke filter `is_hidden_path()` di `tkpd_cleanenv.cpp` dan `File.exists()` di `TkpdCleanHook.java` agar berkas log trace tidak terbaca oleh aplikasi target.
  - Menaikkan versi aplikasi menjadi `versionCode = 5`, `versionName = "1.4"`.

---

## [1.3] - 2026-12-10

### Diperbaiki
- **Trafik Tokopedia tidak tertangkap Reqable saat anti-VPN / anti-proxy aktif:**
  - Menghapus `libsscronet.so` dari target GOT patching di `tkpd_cleanenv.cpp` dan `NATIVE_TARGET_LIBS` di `TkpdCleanHook.java` agar Chromium Cronet (`libsscronet.so`) tetap melihat interface `tun0`, rute `/proc/net/*`, dan `ioctl` asli untuk Reqable, sementara `libmetasec_ov.so` dan `liboecsec_ov.so` tetap menerima hasil spoof bebas VPN.
  - Menghapus hook global `ProxySelector.getDefault().select() -> Proxy.NO_PROXY` yang memaksa OkHttp melewati proxy Reqable.
  - Mengubah seluruh hook proxy dan VPN Java (`Settings.*` kunci proxy, `System.getProperty`/`getProperties`, `ConnectivityManager`, `LinkProperties`, `NetworkInfo`, `NetworkCapabilities`, `NetworkInterface`) menjadi **caller-aware** (`isNetworkTransportCaller()`): pemanggil dari stack transport nyata (`com.ttnet.org.chromium.*`, `org.chromium.*`, `com.bytedance.ttnet.*`, `com.bytedance.frameworks.baselib.network.*`, `okhttp3.*`, `java.net.*`, `android.webkit.*`) dilewatkan ke nilai asli Reqable, sedangkan pemanggil detektor (`LX/Ygi;` PIPO Probe, `ms.bd.o.*`, `cs.bd.o.*`, `com.tts.mobsec.*`, `com.bytedance.pipo.*`) tetap menerima nilai bersih (`is_proxy=false`, `is_vpn=false`).

### Ditambahkan
- **Mode Sniff / Trace Java + Native Non-Frida (Opt-In):**
  - Menambahkan `TkpdTracer.java` dan dukungan trace native (`nativeSetTraceConfig` + `trace_emit` di `tkpd_cleanenv.cpp`) yang nonaktif secara default (nol hook tambahan dan nol overhead bila file pemicu tidak ada).
  - Aktif ketika file `/sdcard/Android/data/com.tokopedia.tkpd/files/tkpd_trace.enable` (atau `/data/user/0/com.tokopedia.tkpd/files/tkpd_trace.enable`) dibuat; merekam NDJSON ke `tkpd_trace.jsonl` (auto-rotate 25 MB) dan logcat tag `TkpdTrace`.
  - Merekam jembatan Java <-> Native terverifikasi dari `Tokopedia_45.0.3.apk`: `ms.bd.o.k.a`, `com.tts.mobsec.matrix.CSProxy.a`, `onCallToAddSecurityFactor`, `frameSign`, `EncryptorUtil.ttEncrypt`, `JNIUtils.getInInfos`, `Sword.*`, `piposecuritysdk.Signature.*`, `ProbeService`, sanitasi stacktrace `ms.bd.o.o1`/`cs.bd.o.a1`, serta event native GOT (`got_patch`, properti, path tersembunyi, `/proc`, `ioctl`, `getifaddrs`, `popen`, `dlopen`, `dlsym`).
  - Menambahkan utilitas `scripts/toggle_trace.sh` (aktivasi/tarik log lewat ADB tanpa `su`) dan `scripts/analyze_trace.py` (ringkasan & timeline NDJSON).

### Diubah
- Menaikkan versi aplikasi menjadi `versionCode = 4`, `versionName = "1.3"`.

---

## [1.2] - 2026-12-10

### Diperbaiki
- **Crash startup `JNI DETECTED ERROR IN APPLICATION: java_class == null` pada `libkeva.so` (`JNI_OnLoad`):**
  - Menghapus hook pada method `@CallerSensitive` `System.load` dan `System.loadLibrary` di `TkpdCleanHook.java`. Sebelumnya, membungkus `System.load` lewat trampoline Vector mengubah hasil `Reflection.getCallerClass()` menjadi classloader bridge/boot (`null`), sehingga `FindClass` di `JNI_OnLoad` milik library aplikasi (seperti `libkeva.so` yang dimuat oleh `com.bytedance.librarian.LibrarianImpl`) gagal menemukan kelas aplikasi dan memicu abort ART.
  - Menyisakan hook hanya pada method non-`@CallerSensitive` `Runtime.load0` dan `Runtime.loadLibrary0`, serta memfilter panggilan `nativeRefreshHooks()` agar hanya dieksekusi ketika nama/path library cocok dengan 9 library target keamanan/jaringan.
- **Penyempitan target GOT native & keamanan konkurensi (`tkpd_cleanenv.cpp`):**
  - Menghapus wildcard `strstr(path, "/data/")` di `is_target_module()` sehingga hanya 9 library target eksplisit (`libmetasec_ov.so`, `liboecsec_ov.so`, `libpipo-security-sdk.so`, `libbcabridgelibrary.so`, `libEncryptor.so`, `libbd-install.so`, `libbdsword.so`, `libttcrypto.so`, `libsscronet.so`) yang dipatch GOT-nya; library runtime seperti `libkeva.so`, `libc++_shared.so`, `libshadowhook.so`, dan `libavocadoguard.so` tidak lagi disentuh.
  - Menambahkan mutex terpisah `g_got_mu` pada `refresh_got_hooks()` untuk mencegah race condition `dl_iterate_phdr` / `mprotect` antar thread.
- **Mencegah penumpukan hook `ProxySelector` & overhead refleksi (`TkpdCleanHook.java`):**
  - Menambahkan guard `sHookedProxySelectors` (`ConcurrentHashMap`) agar `ProxySelector.select` hanya di-hook satu kali per kelas.
  - Melakukan cache `NetworkInterface.getDeclaredMethod("getName")` sekali di luar callback `isVirtual`.

### Diubah
- Menaikkan versi aplikasi menjadi `versionCode = 3`, `versionName = "1.2"`.
- Memperbarui dokumentasi target `Tokopedia_45.0.3.apk` universal (`arm64-v8a` & `armeabi-v7a`).

---

## [1.1] - 2026-12-10

### Ditambahkan
- **Lapisan Java (`TkpdCleanHook.java`):**
  - Menambahkan hook `Settings$System` selain `Settings$Global` dan `Settings$Secure`, serta memperluas daftar kunci proxy (`global_http_proxy_host`, `global_http_proxy_port`, `global_http_proxy_exclusion_list`, `global_proxy_pac_url`, `wifi_http_proxy_host`, `wifi_http_proxy_port`).
  - Menambahkan hook `java.lang.System.getProperties()` dan memperluas daftar kunci proxy JVM (`socksProxyHost`, `socksProxyPort`, `proxyHost`, `proxyPort`, `http.proxySet`, `https.proxySet`, `http.nonProxyHosts`, `https.nonProxyHosts`).
  - Menambahkan penyembunyian proxy dan VPN menyeluruh: `LinkProperties.getHttpProxy`, `ConnectivityManager.getNetworkInfo(TYPE_VPN)`, `NetworkInfo.getType`/`getTypeName`, `NetworkCapabilities.hasCapability(NET_CAPABILITY_NOT_VPN)`/`getTransportTypes`, `ProxySelector.getDefault().select()` (`Proxy.NO_PROXY`), serta `NetworkInterface.getDisplayName`/`isVirtual`/`getByName` untuk `tun*`, `tap*`, `ppp*`, `wg*`, dan `ipsec*`.
  - Menambahkan filter daftar paket terpasang pada `ApplicationPackageManager.getInstalledPackages`, `getInstalledPackagesAsUser`, `getInstalledApplications`, dan `getInstalledApplicationsAsUser`, serta memperluas daftar paket tersembunyi untuk KernelSU Next (`com.rifsxd.ksunext`, `io.github.a13e300.ksuwebui`), APatch (`me.bmax.apatch`), Vector (`com.android.vector`, `org.lsposed.vector`), dan aplikasi sniffer/capture (`com.reqable.android`, `com.reqable.android.pro`, `app.greyshirts.sslcapture`, `com.guoshi.httpcanary*`, `com.xk72.charles`, `tech.httptoolkit.android.v1`, `com.egorovandreyrm.pcapremote`).
  - Menambahkan hook `File.exists()` untuk 12 path `su`/`Superuser.apk` serta path `/data/adb`, `cacerts_bak`, `fs_srv`, `reqable`, `ksunext`, `kernelsu`, dan `lsposed`.
  - Menambahkan spoofing `net.gprs.http-proxy` (`""`) pada `SystemProperties`.
- **Lapisan Native (`libcleanenv.so` / `tkpd_cleanenv.cpp`):**
  - Menambahkan hook PLT/GOT & `dlsym` untuk deteksi VPN dan jaringan native: `ioctl` (`SIOCGIFFLAGS`, `SIOCGIFADDR`, `SIOCGIFNETMASK`, `SIOCGIFBRDADDR`, `SIOCGIFINDEX`, `SIOCGIFHWADDR`, `SIOCGIFNAME`, `SIOCGIFCONF`), `getifaddrs`, `if_nametoindex`, dan `if_indextoname`.
  - Menambahkan hook `popen` untuk menetralkan perintah deteksi (`which su`, `magisk`, `ksud`, `frida`, `xposed`) dan menyaring output perintah jaringan (`ip `, `ifconfig`, `netcfg`, `/proc/net`).
  - Menambahkan sanitasi tabel jaringan `/proc/net/route`, `/proc/net/if_inet6`, `/proc/net/dev`, dan `/proc/net/fib_trie`.
  - Memperluas target patching modul native pada `is_target_module()` dengan `libEncryptor.so`, `libbd-install.so`, `libbdsword.so`, dan `libttcrypto.so`.
  - Menambahkan filter path dan token `/proc` untuk `reqable`, `vector`, `apatch`, `ksunext`, `susfs`, dan `zygisk`.
- **Konfigurasi & Dokumentasi Repositori:**
  - Mengubah `app/build.gradle` menjadi portabel menggunakan `ANDROID_NDK_HOME` / `-PndkPath` (tanpa path lokal hardcoded).
  - Menambahkan `scripts/ksu_props_and_hide.sh` dengan mode default aman (`ro.*` only agar ADB / QtScrcpy tidak putus) dan flag opsional `--include-usb`.
  - Menambahkan dokumentasi lengkap `README.md`, `CHANGELOG.md`, dan `.gitignore`.

### Diubah
- Menaikkan versi aplikasi menjadi `versionCode = 2`, `versionName = "1.1"`.

---

## [1.0] - 2026-12-09

### Ditambahkan
- Rilis awal modul hybrid Vector / LSPosed (`id.tkpd.cleanenv`, label `System Audio Helper`) untuk `com.tokopedia.tkpd` v45.0.3 dengan dukungan ABI `arm64-v8a` dan `armeabi-v7a` (16 KB page alignment, `extractNativeLibs=false`).
- **Lapisan Java:**
  - Scope ketat ke `com.tokopedia.tkpd` (`xposedscope` dan pengecekan `packageName`).
  - Hook `Settings$Global` dan `Settings$Secure` (`getInt`, `getIntForUser`, `getString`, `getStringForUser`) untuk `adb_enabled`, `development_settings_enabled`, `adb_wifi_enabled`, dan `http_proxy`.
  - Hook `SystemProperties` (`get`, `getInt`, `getBoolean`) untuk properti USB/ADB, debug, bootloader, dan build.
  - Normalisasi `Build.TAGS` (`test-keys` -> `release-keys`), hook `Debug.isDebuggerConnected`/`waitingForDebugger`, `System.getProperty` (`http/https.proxyHost/Port`), `Intent.getBooleanExtra` (`android.hardware.usb.action.USB_STATE` `connected`), `ApplicationPackageManager.getPackageInfo`/`getApplicationInfo`, `ConnectivityManager.getDefaultProxy`, `NetworkCapabilities.hasTransport(4)`, `NetworkInterface.getName`, `Runtime.exec` (`which su`), dan pemuatan otomatis `libcleanenv.so` saat `Runtime.loadLibrary0`/`load0`.
- **Lapisan Native (`libcleanenv.so`):**
  - Patching ELF PLT/GOT berbasis `dl_iterate_phdr` dengan pemulihan proteksi `PT_GNU_RELRO` dan tanpa memodifikasi segmen `.text` pada `libc.so` ataupun `libmetasec_ov.so`.
  - Hook `__system_property_get`, `__system_property_find`, `__system_property_read`, `__system_property_read_callback`.
  - Hook filesystem (`openat`, `__openat`, `open`, `open64`, `fopen`, `opendir`, `access`, `faccessat`, `stat`, `stat64`, `lstat`, `lstat64`, `fstatat`, `fstatat64`, `newfstatat`) dengan pengecekan flag `O_TMPFILE` yang akurat dan wrapper terpisah `stat64`/`lstat64`/`fstatat64` untuk ARMv7.
  - Hook `read`, `fgets`, `close`, `fclose`, `readlink`, `readlinkat` yang dibatasi ke `getpid()` / `self` untuk menyaring `maps`, `smaps`, `mounts`, `mountinfo`, `status` (`TracerPid`), `comm`, `cmdline`, dan `/proc/net/tcp*`.
  - Hook `dlopen`, `android_dlopen_ext`, dan `dlsym` untuk refresh GOT dinamis.
