# Rencana Pengujian Keamanan — OWASP Top 10:2025

Dokumen ini adalah **test plan** untuk dua instance Ruang Harmoni pada localhost. Daftar kategori mengikuti OWASP Top 10:2025 final. Temuan aktual baru boleh ditulis setelah request-response, source code, konfigurasi, dependency report, atau log diperiksa.

## Ketentuan pengujian

- Target Non-Patched: `http://127.0.0.1:8001`
- Target Patched: `http://127.0.0.1:8002`
- Gunakan akun demo dan data dummy.
- Jangan menjalankan target di `0.0.0.0`, jangan expose port ke LAN/internet, dan jangan gunakan data pribadi.
- Simpan request/response Burp Suite, alert ZAP, screenshot, output CLI, dan versi aplikasi pada folder `security/evidence/` (folder tidak disertakan karena bukti harus berasal dari pengujian aktual).
- Uji tiap versi dengan dataset dan skenario yang sebanding. Catat juga false positive dan batasan alat.

Akun demo:

| Role | Email | Password |
|---|---|---|
| Admin | `admin@ruangharmoni.local` | `Admin123!Lab` |
| Member A | `member@ruangharmoni.local` | `Member123!Lab` |

Buat Member B kedua melalui registrasi untuk pengujian ownership/IDOR.

---

## Ringkasan cakupan

| OWASP | Area aplikasi / proses | Skenario Non-Patched | Kontrol / retest Patched |
|---|---|---|---|
| A01 Broken Access Control | Dashboard Admin, detail pengajuan Member | Member mencoba membuka pengajuan milik Member lain; coba akses `/admin` sebagai Member | Server memeriksa role dan ownership; request lintas pemilik harus ditolak |
| A02 Security Misconfiguration | Debug, cookie, HTTP response headers, host | Bandingkan `/lab/config`, cookie, debug error dan headers | Debug nonaktif, host dibatasi, SameSite lebih ketat, security headers diterapkan |
| A03 Software Supply Chain Failures | Dependency manifest, instalasi, lockfile, SBOM | Dependency baseline tanpa versi terpatok; tidak ada bukti lock/hash/SBOM sebelum proses hardening | Buat lockfile versi + hashes, audit dependency, hasilkan SBOM, tinjau build inputs |
| A04 Cryptographic Failures | Penyimpanan password, session secret | Password demo di database memakai SHA-256 tanpa salt/KDF; secret default lab | Argon2id, secret acak panjang, session cookie flags; verifikasi hash DB |
| A05 Injection | Pencarian artikel dan konten artikel | SQL Injection pada parameter pencarian; stored HTML/JavaScript pada konten | Parameterized ORM query dan sanitasi HTML allowlist / escaping |
| A06 Insecure Design | Pendaftaran agenda dan aturan kuota | Pendaftaran melewati deadline/kapasitas (gunakan event dummy berkapasitas kecil) | Cek deadline, kuota, pendaftaran ganda, dan transaksi di server |
| A07 Authentication Failures | Login dan session | Tidak ada rate limit percobaan login | Batas 5 kegagalan per IP dalam jendela 5 menit; session diperbarui setelah login |
| A08 Software or Data Integrity Failures | Registrasi akun dan status/role | Tambahkan parameter `role=admin` pada request registrasi | Role diabaikan dari input publik; role Member ditetapkan server-side |
| A09 Security Logging and Alerting Failures | Audit log dan log aplikasi | Audit log aplikasi dinonaktifkan | Catat aktivitas penting; login gagal/rate-limit menghasilkan security alert pada log aplikasi dan audit log |
| A10 Mishandling of Exceptional Conditions | Endpoint simulasi error dan validasi form | Debug traceback terekspos pada `/lab/trigger-error` | Error generik tanpa detail internal; stack trace hanya pada log server; validasi input |

---

## Detail test case

### A01:2025 — Broken Access Control

**Tujuan:** memastikan pengguna hanya dapat mengakses fungsi dan objek yang memang menjadi haknya.

1. Buat dua akun Member: Member A dan Member B.
2. Login sebagai Member B, kirim satu kontribusi. Catat ID pengajuan dari URL/listing.
3. Logout, login sebagai Member A.
4. Buka `GET /member/submissions/{ID_MILIK_MEMBER_B}`.
5. Coba akses `GET /admin` sebagai Member.

**Ekspektasi:** Non-Patched dapat memperlihatkan IDOR pada detail pengajuan. Patched harus menolak akses lintas pemilik (403) dan akses Member ke Admin (403). Simpan status code dan response body.

### A02:2025 — Security Misconfiguration

**Tujuan:** menilai konfigurasi debug, cookie, trusted host, dan response headers.

1. Buka `/lab/config` pada kedua versi (pada Patched perlu login Admin).
2. Periksa cookie `rh_session` dari browser DevTools atau Burp Suite: `HttpOnly`, `SameSite`, `Secure` (Secure tetap false pada HTTP localhost agar cookie dapat digunakan; untuk HTTPS deployment harus true).
3. Periksa response headers pada homepage: `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, dan `Permissions-Policy`.
4. Buka `/lab/trigger-error` dan bandingkan perilaku exception.

**Ekspektasi:** Non-Patched debug aktif dan tidak memasang header hardening. Patched debug nonaktif, mengirim security headers, dan menampilkan pesan error aman. Catat bahwa konfigurasi Secure cookie false adalah penyesuaian untuk HTTP localhost, bukan rekomendasi produksi.

### A03:2025 — Software Supply Chain Failures

**Tujuan:** menilai reproducibility, integritas dependency, dan transparansi komponen perangkat lunak.

1. Periksa `requirements-vulnerable.in`: paket tidak dipatok ke versi tertentu.
2. Pada environment Non-Patched, simpan `pip freeze` dan jalankan `pip-audit` jika tool tersedia. Jangan menyatakan dependency rentan jika tidak ada advisory yang terverifikasi.
3. Pada baseline Patched, install `pip-tools`, `pip-audit`, dan `cyclonedx-bom`.
4. Jalankan:

```powershell
pip-compile --generate-hashes requirements-patched.in -o requirements-patched.lock
pip-audit -r requirements-patched.lock
cyclonedx-py requirements requirements-patched.lock -o security\ruang-harmoni.sbom.json
```

5. Simpan lockfile, output audit, dan SBOM. Jika ada advisory, perbarui batas versi, buat lockfile ulang, instalasi ulang, dan audit kembali.

**Ekspektasi:** Patched memiliki dependency graph yang terkunci dengan hash, audit yang dapat diulang, dan SBOM. A03 adalah penilaian supply chain/build process; bukan semua kelemahannya dapat dibuktikan melalui request HTTP.

### A04:2025 — Cryptographic Failures

**Tujuan:** menilai penyimpanan password dan pengelolaan secret.

1. Periksa `password_hash` akun demo pada masing-masing database menggunakan pgAdmin/SQL client.
2. Bandingkan format hash. Non-Patched memakai SHA-256 biasa (64 karakter hex); Patched memakai Argon2id (prefix hash Argon2).
3. Periksa file konfigurasi: secret mode Non-Patched bersifat demo statis; mode Patched menggunakan secret acak panjang.
4. Jangan mengekspor atau mempublikasikan password/secret ke laporan.

**Ekspektasi:** Patched menyimpan password dengan Argon2id dan menggunakan secret yang tidak default. Rotasi secret dilakukan bila file konfigurasi dibagikan keluar tim.

### A05:2025 — Injection

**Tujuan:** memeriksa apakah input pengguna diperlakukan sebagai data, bukan instruksi SQL atau markup aktif.

**SQL Injection pada pencarian artikel:**

```text
GET /articles?q=%27%20OR%201%3D1--%20
```

1. Jalankan pada Non-Patched dan amati apakah hasil pencarian menjadi tidak sesuai filter.
2. Ulangi pada Patched. ORM menggunakan parameterized query.
3. Jangan gunakan payload destructive seperti `DROP`, `DELETE`, atau perubahan database.

**Stored HTML/XSS pada konten:**

1. Login Admin dan buat Draft/Published article dengan konten uji aman seperti `<script>alert('RH-XSS')</script><p>uji</p>`.
2. Lihat detail artikel di masing-masing versi.
3. Hapus artikel uji setelah selesai.

**Ekspektasi:** versi rentan dapat merender markup tidak tepercaya; Patched hanya mengizinkan tag HTML terbatas dan menolak script. Jangan menguji payload yang mengirim data ke host eksternal.

### A06:2025 — Insecure Design

**Tujuan:** menilai business logic pada pendaftaran event.

1. Login Admin dan buat event pengujian dengan status Published, kapasitas 1, dan deadline di masa lampau atau kapasitas segera penuh.
2. Login Member dan coba daftar setelah deadline / setelah kuota penuh.
3. Coba mengirim pendaftaran berulang (jika belum terdaftar) dan periksa data di tabel registrations.
4. Ulangi skenario pada Patched dengan database terpisah.

**Ekspektasi:** Non-Patched tidak melakukan pemeriksaan deadline/kapasitas secara memadai. Patched menolak pendaftaran di luar aturan dan menolak duplikasi. Untuk pengujian concurrency yang sesungguhnya, lakukan uji beban terkontrol dan pastikan transaksi/locking memadai; jangan menyimpulkan race condition hanya dari satu request.

### A07:2025 — Authentication Failures

**Tujuan:** menilai proteksi login dan session.

1. Pada Non-Patched, kirim beberapa login gagal dengan akun dummy.
2. Pada Patched, ulangi 5 kali dalam 5 menit dari IP loopback yang sama.
3. Periksa apakah percobaan berikutnya mendapat HTTP 429.
4. Login berhasil dan periksa bahwa session baru dibuat setelah autentikasi.
5. Logout dan pastikan route Member/Admin tidak lagi dapat dibuka.

**Ekspektasi:** Patched membatasi percobaan login dan membersihkan session saat logout. Rate limiter contoh ini in-memory dan hanya untuk lab single-process; sistem produksi multi-instance perlu rate limiter terpusat.

### A08:2025 — Software or Data Integrity Failures

**Tujuan:** memastikan data yang menentukan privilege tidak dipercaya dari client.

1. Pada Non-Patched, kirim POST `/register` dengan field tambahan `role=admin` (selain name, email, password, csrf_token). Gunakan email dummy baru.
2. Periksa role akun yang terbentuk pada database.
3. Ulangi pada Patched.

Contoh untuk menguji melalui Burp Suite: tangkap request registrasi normal, tambahkan parameter `role=admin`, lalu forward.

**Ekspektasi:** Non-Patched menerima role dari parameter. Patched selalu menetapkan `member` di server dan mengabaikan parameter role dari client. Hapus akun uji setelah selesai.

### A09:2025 — Security Logging and Alerting Failures

**Tujuan:** memastikan event keamanan penting dapat ditelusuri dan memicu sinyal yang dapat ditindaklanjuti.

1. Lakukan login gagal, login berhasil, pembuatan artikel, moderasi pengajuan, dan pendaftaran kegiatan.
2. Pada Patched, login sebagai Admin dan buka `/admin/audit-logs`.
3. Periksa juga console server untuk pesan `[SECURITY ALERT]` dari event login gagal/rate-limit.
4. Pada Non-Patched, audit log sengaja tidak ditulis.
5. Pastikan log tidak menyimpan password, session cookie, CSRF token, atau secret.

**Ekspektasi:** Patched memiliki audit log dan alert melalui application logger/console untuk event keamanan penting. Untuk produksi, alert perlu dihubungkan ke monitoring/notification service dan diuji pengiriman, eskalasi, serta retensinya.

### A10:2025 — Mishandling of Exceptional Conditions

**Tujuan:** memastikan kesalahan dan kondisi abnormal tidak membocorkan detail internal atau menyebabkan aplikasi gagal secara tidak aman.

1. Buka `GET /lab/trigger-error` pada dua versi.
2. Bandingkan halaman/status code dan periksa apakah stack trace/internal path terlihat pada response Non-Patched.
3. Ulangi dengan Patched dan periksa server log.
4. Kirim nilai form tidak valid seperti capacity 0 atau end time sebelum start time.

**Ekspektasi:** Patched memberi respons error generik, detail teknis tetap berada pada server log, dan validasi mencegah data tidak valid disimpan.

---

## Format pencatatan hasil

Gunakan satu baris per test case:

| ID | Versi | Endpoint/komponen | Langkah uji | Hasil aktual | Status | Bukti | Mitigasi | Hasil retest |
|---|---|---|---|---|---|---|---|---|
| A01-T01 | Non-Patched | `/member/submissions/{id}` | Member A akses ID Member B | Isi setelah uji | Vulnerable / Not found | File bukti | Ownership check | Isi setelah uji |

Status rekomendasi: `Vulnerable`, `Not Vulnerable in Tested Scenario`, `Not Applicable`, `Needs Manual Review`, atau `Inconclusive`. Jangan menggunakan status “aman 100%”.

## Sumber rujukan

- OWASP Top 10:2025 — https://top10.owasp.org/2025/
- OWASP Top 10:2025 Introduction — https://top10.owasp.org/2025/0x00_2025-Introduction/
- OWASP Developer Guide — https://devguide.owasp.org/en/02-foundations/05-top-ten/
