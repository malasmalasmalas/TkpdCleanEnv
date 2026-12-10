# Changelog

Semua perubahan penting pada modul **TkpdCleanEnv** (`id.tkpd.cleanenv`) dicatat di berkas ini.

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
