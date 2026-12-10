# TkpdCleanEnv

Modul **Vector / LSPosed** hybrid (**Java Xposed Hook + Native ELF PLT/GOT & `dlsym` Hook**) untuk menyembunyikan sinyal Developer Options, USB Debugging (`adbd`), koneksi kabel USB, HTTP Proxy, VPN, Root, dan Hooking Framework secara per-proses khusus pada aplikasi target **Tokopedia Android (`com.tokopedia.tkpd`)**.

Modul ini dirancang agar perangkat tetap bisa dikontrol lewat **ADB / QtScrcpy** dan tetap bisa memakai lingkungan analisis jaringan tanpa harus mematikan USB Debugging secara global, sekaligus menjaga integritas segmen `.text` milik `libc.so` dan `libmetasec_ov.so`.

---

## Ringkasan Modul

| Properti | Nilai |
|---|---|
| Nama Modul / Label Aplikasi | `System Audio Helper` |
| Application ID | `id.tkpd.cleanenv` |
| Versi Saat Ini | `1.6` (`versionCode = 7`) |
| Entry Point Xposed | `id.tkpd.cleanenv.TkpdCleanHook` (`assets/xposed_init`) |
| Native Library | `libcleanenv.so` (`arm64-v8a`, `armeabi-v7a`, page alignment 16 KB, uncompressed di APK) |
| Target Scope Default | `com.tokopedia.tkpd` (`res/values/arrays.xml`) |
| Minimum Android SDK | Android 8.0 (`minSdk = 26`), `compileSdk = 35`, `targetSdk = 35` |
| Xposed API | `de.robv.android.xposed:api:82` (kompatibel dengan Vector / JingMatrix LSPosed & LSPosed modern) |

---

## Target Aplikasi & Peta Titik Deteksi

Target utama yang dianalisis secara statis dan menjadi acuan implementasi modul ini adalah:

- **Package Name:** `com.tokopedia.tkpd`
- **Versi Acuan Analisis:** `v45.0.3` (`versionCode = 450003`, `manifest_version_code = 320450003`)

Daftar komponen dan titik deteksi yang diverifikasi dari hasil analisis DEX (`classes11.dex`, `classes15.dex`, `classes17.dex` pada split APK / `classes23.dex` pada universal APK `arm64-v8a`, `classes25.dex`) serta tabel simbol ELF native (`arm64-v8a` & `armeabi-v7a`):

| Komponen / Library | Sumber Bukti | Sinyal / API yang Dibaca | Penanganan di TkpdCleanEnv |
|---|---|---|---|
| **PIPO Probe (`LX/Ygi;` / `PipoProbeSdkConfigSettings`)** | `classes17.dex` (dikirim ke `POST pay.tokopediax.com/security/v1/psd/sample_info`) | `is_developer_mode` (`Settings.Global` `development_settings_enabled`), `is_debugger` (`adb_enabled`), `is_usb_linking` (broadcast `android.hardware.usb.action.USB_STATE` ekstra `connected`), `is_bootloader` (`ro.boot.flash.locked`, `ro.boot.verifiedbootstate`), `is_root` (`X/U7K.LJIJJLI()`), `is_hook` (`PackageManager`: `io.va.exposed`, `com.topjohnwu.magisk`, `de.robv.android.xposed.installer`), `is_proxy` (`http.proxyHost`/`http.proxyPort`), `is_vpn` (`NetworkInterface` `tun0`/`tun1`) | Dihook penuh di lapisan Java (`TkpdCleanHook.java`) dan didukung lapisan native (`libcleanenv.so`). |
| **Akamai BMP (`X/U8X.java` / `CYFMonitor`)** | `classes15.dex` | `Settings.Global.getInt(contentResolver, "adb_enabled", 0)` yang masuk ke payload `X-acf-sensor-data` | Dihook pada `Settings$Global.getInt` dan `getIntForUser` agar mengembalikan `0`. |
| **Root Helper (`X/U7K.java`)** | `classes15.dex` | `Build.TAGS` (`test-keys`), `/system/app/Superuser.apk`, `Runtime.getRuntime().exec` (`which su`, `busybox which su`), pembacaan `/proc/<pid>/status` dan `/proc/<pid>/limits` | `Build.TAGS` dinormalisasi ke `release-keys`, `File.exists` dan `Runtime.exec` dicegat di Java, serta `/proc/<pid>/status` disanitasi di native. |
| **Legacy Device Fingerprint (`X/M7F.java` / `FingerPrintNew`)** | `classes11.dex` | `Build.TAGS` (`test-keys`), pengecekan 10+ path biner `su` dan `Superuser.apk` | Ditutup melalui normalisasi `Build.TAGS`, `File.exists`, serta `open`/`stat`/`access` di native. |
| **MetaSec (`libmetasec_ov.so` & `ms.bd.o.*`)** | Simbol ELF `libmetasec_ov.so`, `ms/bd/o/h2.java`, `n2.java`, `o1.java`, `p1.java`, `d0.java` | Checksum `.text` saat `JNI_OnLoad`; anti-debug `fork()` + `prctl` + `ptrace(PTRACE_TRACEME)` + scan `/proc/<pid>/task`; impor `__system_property_find`, `__system_property_read`, `open`/`fopen`/`stat`/`access`/`readlink`/`opendir`/`readdir`, `dlopen`/`dlsym`; inspeksi stack trace setiap 30 panggilan `onCallToAddSecurityFactor` (`ms.bd.o.n2`, `o1`, `p1`) | Tidak menyentuh byte `.text` `libmetasec_ov.so` ataupun `libc.so`; tidak meng-hook kelas `ms.bd.o.*` agar frame hook tidak masuk ke stack trace; mencegat impor via PLT/GOT & `dlsym` dan membatasi filter `/proc` ke `getpid()` agar proses child `fork()` tidak terganggu. |
| **OECSec (`liboecsec_ov.so` & `cs.bd.o.*`)** | Simbol ELF `liboecsec_ov.so`, `cs/bd/o/a1.java`, `b1.java`, `r.java` | Impor `__system_property_find`, `__system_property_read`, `open`/`fopen`/`stat`/`access`/`readlink`/`opendir`/`readdir`, `fork`/`prctl`/`kill`; inspeksi stack trace di `cs.bd.o.a1`/`b1` | Dicegat via PLT/GOT & `dlsym` tanpa menyentuh `cs.bd.o.*`. |
| **Library Native Lain dalam Scope GOT** | `is_target_module()` pada `tkpd_cleanenv.cpp` | `libEncryptor.so`, `libbd-install.so`, `libbdsword.so`, `libttcrypto.so`, `libpipo-security-sdk.so`, `libbcabridgelibrary.so` | Hanya 8 library keamanan/kripto eksplisit yang dipatch GOT-nya; engine jaringan `libsscronet.so` (Chromium Cronet) dan library runtime (`libkeva.so`, `libc++_shared.so`, `libshadowhook.so`, `libavocadoguard.so`) tidak disentuh agar tangkapan Reqable berjalan normal. |

---

## Metode & Arsitektur Teknis

Modul bekerja dalam dua lapisan di dalam proses `com.tokopedia.tkpd`, ditambah satu skrip opsional untuk KernelSU Next / SUSFS.

### 1. Lapisan Java (Vector / LSPosed Hook)

Diimplementasikan di [`app/src/main/java/id/tkpd/cleanenv/TkpdCleanHook.java`](app/src/main/java/id/tkpd/cleanenv/TkpdCleanHook.java). Modul menggunakan `IXposedHookZygoteInit` untuk mencatat path APK modul (`sModuleApkPath`), lalu pada `IXposedHookLoadPackage.handleLoadPackage` langsung memfilter ketat agar hanya aktif bila `lpparam.packageName.equals("com.tokopedia.tkpd")`.

Mekanisme yang dipasang di lapisan Java:

1. **Pemuatan & Penyegaran Native Otomatis**
   - Memuat `libcleanenv.so` langsung dari APK (`<module.apk>!/lib/<abi>/libcleanenv.so` atau fallback `lib/<arch>/libcleanenv.so`) karena `android:extractNativeLibs="false"` dan `useLegacyPackaging = false`.
   - Memanggil `nativeInitHooks()` saat inisialisasi, serta meng-hook hanya method non-`@CallerSensitive` `Runtime.loadLibrary0` dan `Runtime.load0` untuk memicu `nativeRefreshHooks()` **khusus saat library target keamanan/jaringan dimuat**. Method `@CallerSensitive` (`System.load`, `System.loadLibrary`) sengaja tidak di-hook agar `Reflection.getCallerClass()` tetap mempertahankan `PathClassLoader` aplikasi saat `JNI_OnLoad` (mencegah crash `FindClass` pada `libkeva.so`).
2. **Developer Options & ADB (`Settings$Global`, `Settings$Secure`, `Settings$System`)**
   - Meng-hook `getInt`, `getIntForUser`, `getString`, dan `getStringForUser`.
   - Kunci `adb_enabled`, `development_settings_enabled`, `adb_wifi_enabled` dikembalikan `0` (int) atau `"0"` (String). Kunci `http_proxy` sengaja **tidak** di-hook agar engine jaringan Tokopedia (Cronet & R8-obfuscated OkHttp `X.*`) tetap meneruskan trafik ke Reqable.
3. **SystemProperties & Build Tags**
   - Meng-hook `android.os.SystemProperties` (`get`, `getInt`, `getBoolean`) untuk 16 properti:
     - USB / ADB: `init.svc.adbd=stopped`, `sys.usb.state=mtp`, `sys.usb.config=mtp`, `persist.sys.usb.config=mtp`
     - Debug / Security: `ro.debuggable=0`, `ro.secure=1`, `ro.adb.secure=1`
     - Bootloader / Verified Boot: `ro.boot.flash.locked=1`, `ro.boot.verifiedbootstate=green`, `ro.boot.vbmeta.device_state=locked`, `ro.boot.warranty_bit=0`, `ro.vendor.boot.warranty_bit=0`, `ro.is_ever_orange=0`
     - Build / Proxy: `ro.build.tags=release-keys`, `ro.build.type=user`, `net.gprs.http-proxy=""`
   - Mengubah field statis `android.os.Build.TAGS` dari `"test-keys"` menjadi `"release-keys"`.
4. **Debugger & Status Kabel USB**
   - Meng-hook `android.os.Debug.isDebuggerConnected()` dan `waitingForDebugger()` agar selalu `false`.
   - Meng-hook `android.content.Intent.getBooleanExtra(String, boolean)` khusus untuk sticky broadcast `android.hardware.usb.action.USB_STATE` dengan kunci `"connected"` agar mengembalikan `false`.
5. **JVM Proxy Properties & Kompatibilitas Reqable (Detector-Only)**
   - Meng-hook `java.lang.System.getProperty` dan `getProperties` untuk 12 kunci proxy (`http.proxyHost`, `http.proxyPort`, dst.) **hanya bila stack pemanggil berasal dari detektor keamanan terverifikasi** (`isSecurityDetectorCaller()`: `ms.bd.o.*`, `cs.bd.o.*`, `com.tts.mobsec.*`, `com.ss.android.ugc.aweme.pipo.probe.*`, `com.bytedance.pipo.*`, `com.cyberfend.*`, `com.tokopedia.akamai_bot_lib.*`, `X.Ygi`, `X.U8X`, `X.U7K`, `X.M7F`).
   - `ConnectivityManager`, `LinkProperties`, `NetworkInfo`, `NetworkCapabilities`, `ProxySelector`, dan `Settings.*(http_proxy)` **tidak di-hook** karena OkHttp3 di Tokopedia di-obfuscate R8 ke `X.*` dan bergantung pada API tersebut untuk merutekan trafik ke Reqable.
6. **Penyembunyian VPN Tanpa Memutus Reqable**
   - `NetworkInterface.getName()` / `getDisplayName()` mengubah interface `tun*`, `tap*`, `ppp*`, `wg*`, `ipsec*` menjadi `"rmnet_data0"` (untuk `LX/Ygi;` PIPO Probe `is_vpn`), `isVirtual()` -> `false`, dan `getByName()` -> `null` khusus untuk detektor, sementara routing kernel `tun0` Reqable tetap berjalan penuh.
7. **PackageManager Filtering**
   - Meng-hook `ApplicationPackageManager.getPackageInfo` dan `getApplicationInfo` untuk melempar `PackageManager.NameNotFoundException`.
   - Meng-hook `getInstalledPackages`, `getInstalledPackagesAsUser`, `getInstalledApplications`, dan `getInstalledApplicationsAsUser` untuk menghapus entri paket berikut dari daftar hasil:
     - Root / Su Manager: Magisk (`com.topjohnwu.magisk`, `io.github.vvb2060.magisk`, `io.github.huskydg.magisk`), KernelSU / KSU Next (`me.weishu.kernelsu`, `com.rifsxd.ksunext`, `io.github.a13e300.ksuwebui`), APatch (`me.bmax.apatch`).
     - Hooking / HMA: Xposed, VirtualXposed, LSPosed, Vector (`de.robv.android.xposed.installer`, `io.va.exposed`, `org.lsposed.manager`, `io.github.lsposed.manager`, `org.matrix.lsposed`, `org.jingmatrix.lsposed`, `com.android.vector`, `org.lsposed.vector`, `me.weishu.exp`, `com.tsng.hidemyapplist`), dan modul sendiri (`id.tkpd.cleanenv`).
     - Sniffer / Capture: Reqable (`com.reqable.android`, `com.reqable.android.pro`), SSL Capture, HttpCanary, Charles, HTTP Toolkit, PCAP Remote.
8. **Root Shell & File Existence**
   - Meng-hook `Runtime.exec` untuk mengganti perintah yang mengandung `which su` menjadi `"true"`.
   - Meng-hook `File.exists()` agar mengembalikan `false` untuk 12 path biner `su` / `Superuser.apk` serta path yang mengandung `/data/adb`, `cacerts_bak`, `fs_srv`, `reqable`, `ksunext`, `kernelsu`, `lsposed`.

---

### 2. Lapisan Native (ELF PLT/GOT & `dlsym` Hook)

Diimplementasikan di [`app/src/main/cpp/tkpd_cleanenv.cpp`](app/src/main/cpp/tkpd_cleanenv.cpp) dan dikompilasi menjadi `libcleanenv.so` dengan `-O2 -fvisibility=hidden -fno-exceptions -fno-rtti -Wl,-z,max-page-size=16384`.

#### Cara Kerja Patching PLT/GOT

Alih-alih memasang inline hook yang menimpa instruksi fungsi pada segmen `.text` (yang langsung memicu gagal checksum `JNI_OnLoad` di `libmetasec_ov.so` atau deteksi CRC pada `libc.so`), `libcleanenv.so` menggunakan teknik **ELF GOT/PLT relocation patching**:

1. Memanggil `dl_iterate_phdr` untuk mengiterasi seluruh shared object yang termuat di ruang alamat proses.
2. Menyaring target lewat `is_target_module()`: melewati modul sendiri (`cleanenv`), seluruh library sistem (`/system/`, `/apex/`, `/vendor/`, `/product/`, `/system_ext/`, `/odm/`), engine jaringan (`libsscronet.so`), serta library runtime (`libkeva.so`, `libc++_shared.so`, `libshadowhook.so`, `libavocadoguard.so`), dan **hanya** memproses 8 library keamanan/kripto target eksplisit (`libmetasec_ov.so`, `liboecsec_ov.so`, `libEncryptor.so`, `libbd-install.so`, `libbdsword.so`, `libttcrypto.so`, `libpipo-security-sdk.so`, `libbcabridgelibrary.so`) dengan proteksi mutex `g_got_mu`.
3. Membaca program header `PT_DYNAMIC` dan `PT_GNU_RELRO`, lalu menelusuri tabel relokasi `DT_JMPREL`, `DT_REL`, dan `DT_RELA` untuk tipe `R_AARCH64_JUMP_SLOT` / `R_AARCH64_GLOB_DAT` / `R_AARCH64_ABS64` (ARM64) serta `R_ARM_JUMP_SLOT` / `R_ARM_GLOB_DAT` / `R_ARM_ABS32` (ARMv7).
4. Untuk setiap simbol yang cocok, membuka sementara proteksi halaman GOT menjadi `PROT_READ | PROT_WRITE` via `mprotect`, mengganti pointer slot ke wrapper di `libcleanenv.so`, memanggil `__builtin___clear_cache`, lalu mengembalikan halaman di rentang `PT_GNU_RELRO` menjadi `PROT_READ`.
5. Wrapper di dalam `libcleanenv.so` memanggil fungsi `libc` asli secara langsung (karena GOT milik `libcleanenv.so` sendiri tidak dipatch), dan mencegat `dlopen`, `android_dlopen_ext`, serta `dlsym` untuk menangani simbol yang di-resolve secara dinamis saat runtime.

#### Daftar 33 Simbol Native yang Dicegat

| Kategori | Simbol yang Dicegat | Perilaku |
|---|---|---|
| **System Properties (4)** | `__system_property_get`, `__system_property_find`, `__system_property_read`, `__system_property_read_callback` | Memalsukan 16 properti boot/USB/debug/proxy yang sama dengan lapisan Java, termasuk pelacakan pointer `prop_info*` untuk pasangan `find` -> `read` dan trampoline callback. |
| **Filesystem & Path Hiding (15)** | `openat`, `__openat`, `open`, `open64`, `fopen`, `opendir`, `access`, `faccessat`, `stat`, `stat64`, `lstat`, `lstat64`, `fstatat`, `fstatat64`, `newfstatat` | Mengembalikan `-1` (`errno = ENOENT`) untuk 13 path `su`/`Superuser.apk`/`/dev/socket/ksud` serta substring `/data/adb`, `cacerts_bak`, `fs_srv`, `frida*`, `cleanenv`, `liblspd`, `lsplant`, `kernelsu`, `ksunext`, `apatch`, `reqable`. Menangani argumen `mode_t` secara akurat untuk `O_CREAT` dan `O_TMPFILE`, serta memisahkan `stat64`/`lstat64`/`fstatat64` untuk keamanan ABI 32-bit. |
| **Sanitasi `/proc` Scoped `getpid()` (6)** | `read`, `fgets`, `close`, `fclose`, `readlink`, `readlinkat` | Melacak FD dan `FILE*` khusus untuk `/proc/self/*`, `/proc/<getpid()>/*`, `/proc/mounts`, `/proc/net/tcp*`, `/proc/net/route`, `/proc/net/if_inet6`, `/proc/net/dev`, dan `/proc/net/fib_trie`. Menulis ulang `TracerPid` ke `0`, port `:69A2` ke `:0000`, nama interface VPN (`tun0`/`tun1`/`ppp0`/`wg0`), dan token sensitif di `maps`/`mounts`/`comm`/`cmdline`/`fd` menggunakan penggantian *shrink-in-place* (`len(replacement) <= len(needle)`) agar aman dari buffer overflow. |
| **Jaringan VPN & Shell Native (5)** | `ioctl`, `getifaddrs`, `if_nametoindex`, `if_indextoname`, `popen` | Menyembunyikan atau mengganti nama interface `tun*`/`tap*`/`ppp*`/`wg*` pada query `SIOCGIF*`, `SIOCGIFCONF`, `getifaddrs`, dan `if_nametoindex`/`if_indextoname`; menetralkan `popen` untuk perintah `which su`/`magisk`/`ksud`/`frida`/`xposed` dan menyaring output `ip`/`ifconfig`/`netcfg`/`/proc/net`. |
| **Dynamic Linker (3)** | `dlopen`, `android_dlopen_ext`, `dlsym` | Memicu `refresh_got_hooks()` setelah pemuatan `.so` baru dan mengembalikan fungsi wrapper saat aplikasi me-resolve simbol sensitif lewat `dlsym`. |

---

### 3. Mode Sniff / Trace Java + Native Non-Frida (Auto-On)

Diimplementasikan di [`TkpdTracer.java`](app/src/main/java/id/tkpd/cleanenv/TkpdTracer.java) dan [`tkpd_cleanenv.cpp`](app/src/main/cpp/tkpd_cleanenv.cpp). Mulai `v1.4`, mode trace **langsung aktif otomatis tanpa perlu membuat file pemicu**.

- **Lokasi output otomatis (dipilih urutan pertama yang bisa ditulis oleh proses aplikasi):**
  1. `/data/local/tmp/tkpd_trace.jsonl` & `tkpd_http.jsonl` (langsung terpakai bila sudah pre-created `chmod 0666` atau SELinux permissive)
  2. `/sdcard/Android/data/com.tokopedia.tkpd/files/tkpd_trace.jsonl` & `tkpd_http.jsonl` (bisa langsung ditarik via `adb pull` tanpa root)
  3. `/data/user/0/com.tokopedia.tkpd/cache/tkpd_trace.jsonl` & `tkpd_http.jsonl` (selalu bisa ditulis sejak cold-start paling awal)
- **Live monitor & rotasi:** otomatis rotate pada 250 MB (`.jsonl.1`), dicerminkan live ke `logcat -s TkpdTrace` (Java/Native) dan `logcat -s TkpdHttp` (HTTP plaintext), dan nama file `tkpd_trace` / `tkpd_http` disembunyikan dari cek file aplikasi target.
- **Sniffer HTTP In-Process Tanpa Reqable (`tkpd_http.jsonl` / `logcat -s TkpdHttp`):**
  - Merekam langsung method, endpoint URL penuh, seluruh request headers, seluruh request body, HTTP status code, seluruh response headers, dan seluruh response body **tanpa pemotongan panjang karakter** (payload teks disimpan utuh, payload biner/terenkripsi disimpan lossless sebagai `b64[len]:...`, batas `peekBody` 16 MB untuk mencegah OOM pada unduhan video, aset media statis `.png`/`.jpg`/`.webp`/`.mp4` dilewati) tanpa memerlukan Reqable, VPN, proxy, ataupun CA cert.
  - Menangkap kedua pipeline jaringan Tokopedia `v45.0.3`: **Retrofit2 / TTNet Cronet** (`CallServerInterceptor.parseResponse`) dan **OkHttp3 / Akamai** (`OkHttp3SecurityFactorInterceptor.intercept` & `AkamaiBotInterceptor.intercept`, memanfaatkan non-destructive `Response.peekBody` pada `X.V4L.LJ(long)` dan `X.Uwa` byte array).
- **Mematikan trace (opsional):** buat file kosong `tkpd_trace.disable` di salah satu direktori di atas (atau jalankan `./scripts/toggle_trace.sh disable`).
- **Target yang direkam di lapisan Java (terverifikasi dari `Tokopedia_45.0.3.apk`):**
  - `ms.bd.o.k.a` (MetaSec native dispatcher; opcode dekripsi string `0x01000001` dilewati kecuali file `tkpd_trace.verbose` dibuat)
  - `com.tts.mobsec.matrix.CSProxy.a` (OECSec native dispatcher)
  - `AbsCronetDependAdapter.onCallToAddSecurityFactor` (menghindari hook langsung `ms.bd.o.n2$a` agar `Throwable` stacktrace internal MetaSec tetap bersih)
  - `ms.bd.o.g2.frameSign` & `DmtSec.frameSign`
  - `EncryptorUtil.ttEncrypt`, `JNIUtils.getInInfos`, `Sword.*`, `piposecuritysdk.Signature.*`, `ProbeService`
  - Sanitasi otomatis stack trace `ms.bd.o.o1.LIZIZ` & `cs.bd.o.a1.LIZ`
- **Target yang direkam di lapisan Native (`libcleanenv.so`):**
  - `got_patch` (modul & jumlah slot GOT yang dipatch), `prop_get`/`prop_find` (termasuk spoof), `open_hide`/`fopen_hide`/`stat_hide`/`access_hide`, `proc_open`/`proc_fopen`, `ioctl_vpn_hide`, `getifaddrs_vpn_rename`, `popen`, `dlopen`, dan `dlsym`.
- **Analisis log di PC atau SSH:** tarik file dengan `./scripts/toggle_trace.sh pull tkpd_trace.jsonl` lalu analisis dengan `python3 scripts/analyze_trace.py tkpd_trace.jsonl`.

### 4. Skrip Pendamping KernelSU Next + SUSFS (Opsional)

Tersedia di [`scripts/ksu_props_and_hide.sh`](scripts/ksu_props_and_hide.sh).

- **Mode default (aman untuk ADB & QtScrcpy):** hanya menjalankan `resetprop -n` untuk properti statis `ro.*` (`ro.debuggable`, `ro.secure`, `ro.adb.secure`, `ro.boot.flash.locked`, `ro.boot.verifiedbootstate`, `ro.boot.vbmeta.device_state`, `ro.boot.warranty_bit`, `ro.vendor.boot.warranty_bit`, `ro.is_ever_orange`, `ro.build.tags`, `ro.build.type`, `net.gprs.http-proxy`) tanpa menyentuh `persist.sys.usb.config` atau `sys.usb.*`.
- **Flag `--include-usb` (opsional):** menambahkan `resetprop -n` in-memory untuk `init.svc.adbd`, `sys.usb.state`, dan `sys.usb.config` tanpa mengubah `persist.sys.usb.config`. Umumnya tidak diperlukan karena `TkpdCleanEnv` sudah memalsukan properti tersebut secara per-proses.
- **Integrasi SUSFS:** mendeteksi biner `ksu_susfs` secara otomatis dan mendaftarkan path sensitif (`/data/adb`, `/data/local/tmp/cacerts_bak`, `/data/local/tmp/fs_srv`, `/system/app/Superuser.apk`, `/dev/socket/ksud`) via `add_sus_path` jika kernel sudah di-patch SUSFS.

---

## Cara Pemasangan

1. Unduh file `TkpdCleanEnv-v1.6.apk` dari halaman **GitHub Releases** dan verifikasi checksum SHA-256 terhadap `SHA256SUMS.txt`.
2. Instal APK ke perangkat Android (`adb install -r TkpdCleanEnv-v1.6.apk` atau pasang langsung dari perangkat).
3. Buka **Vector / LSPosed Manager** -> menu **Modules** -> aktifkan **System Audio Helper** (`id.tkpd.cleanenv`).
4. Pastikan scope modul **hanya mencentang `com.tokopedia.tkpd`**.
5. *(Direkomendasikan pada KernelSU Next + SUSFS)*:
   - Aktifkan `umount` untuk `com.tokopedia.tkpd` di KernelSU Manager.
   - Jalankan [`scripts/ksu_props_and_hide.sh`](scripts/ksu_props_and_hide.sh) sebagai root bila ingin menyelaraskan properti statis `ro.*` dan `sus_path`.
6. Lakukan **Force Stop** pada `com.tokopedia.tkpd`, lalu buka kembali aplikasi.

---

## Cara Build dari Source

Keystore signing (`.jks`) dan file `local.properties` sengaja dikecualikan lewat `.gitignore`. Untuk build ulang dari source:

### Prasyarat
- JDK 17 atau JDK 21
- Android SDK (`platforms;android-35`, `build-tools;35.0.0`, `cmake;3.22.1`)
- Android NDK r27 (`27.3.13750724` atau tentukan sendiri lewat `-PndkPath` / `ANDROID_NDK_HOME` dan `-PndkVersion`)
- Gradle 8.7

### Langkah Build

```bash
# 1. Atur lokasi SDK & NDK (contoh)
export ANDROID_HOME=/path/to/android-sdk
export ANDROID_NDK_HOME=/path/to/android-ndk-r27d

# 2. Build APK release unsigned
gradle assembleRelease --no-daemon

# 3. Align & sign APK dengan keystore milik sendiri
zipalign -f -p 4 \
  app/build/outputs/apk/release/app-release-unsigned.apk \
  TkpdCleanEnv-v1.6-aligned.apk

apksigner sign \
  --ks /path/to/your-release.jks \
  --ks-key-alias your-alias \
  --out TkpdCleanEnv-v1.6.apk \
  TkpdCleanEnv-v1.6-aligned.apk

# 4. Verifikasi signature v2/v3
apksigner verify --verbose TkpdCleanEnv-v1.6.apk
```

---

## Batasan Teknis & Status Verifikasi

- **Raw syscall (`svc #0`):** Hook PLT/GOT di userspace hanya mencegat pemanggilan melalui tabel impor `libc`/`libdl` dan `dlsym`. Jika library native membaca `/proc/self/maps` atau `/proc/self/mounts` menggunakan instruksi `svc #0` langsung, penyembunyian harus didukung oleh kernel **SUSFS** dan `umount` KernelSU.
- **Permukaan deteksi ART & GOT:** Setiap method Java yang di-hook oleh Vector/LSPlant mengalami perubahan `ArtMethod`, dan slot GOT yang dipatch menunjuk ke alamat `libcleanenv.so`. Jika perangkat sudah memakai kernel SUSFS penuh dan hanya membutuhkan proteksi Java minimal, konfigurasi dapat disederhanakan sesuai hasil uji di perangkat masing-masing.
- **Cakupan modul:** Modul ini tidak menonaktifkan SSL pinning dan tidak memodifikasi protokol/signing request aplikasi.
- **Status verifikasi build:** Source `v1.6` terkompilasi penuh untuk `arm64-v8a` dan `armeabi-v7a`, serta APK rilis `TkpdCleanEnv-v1.6.apk` terverifikasi `apksigner` (APK Signature Scheme v2 & v3). Pengujian runtime penuh pada alur checkout live bergantung pada konfigurasi ROM, versi KernelSU/SUSFS, dan versi aplikasi di perangkat pengguna.

---

## Struktur Repositori

```text
.
├── app/
│   ├── build.gradle
│   └── src/main/
│       ├── AndroidManifest.xml
│       ├── assets/xposed_init
│       ├── cpp/
│       │   ├── CMakeLists.txt
│       │   └── tkpd_cleanenv.cpp
│       ├── java/id/tkpd/cleanenv/
│       │   ├── TkpdCleanHook.java
│       │   └── TkpdTracer.java
│       └── res/values/arrays.xml
├── scripts/
│   ├── analyze_trace.py
│   ├── ksu_props_and_hide.sh
│   └── toggle_trace.sh
├── build.gradle
├── settings.gradle
├── gradle.properties
├── CHANGELOG.md
└── README.md
```

Lihat riwayat perubahan lengkap di [CHANGELOG.md](CHANGELOG.md).
