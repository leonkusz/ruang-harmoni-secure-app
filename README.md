# RUANG HARMONI — Web Application & OWASP Top 10:2025 Lab

Aplikasi web pembelajaran yang mendukung ASTA CITA Prioritas 8 melalui edukasi, agenda kegiatan, dan kontribusi masyarakat. Proyek menyediakan dua instance dengan fitur yang sama:

- **Non-Patched / Vulnerable** — versi lab dengan kelemahan yang disengaja dan dibatasi untuk localhost.
- **Patched / Hardened** — versi dengan kontrol mitigasi untuk dibandingkan melalui retesting.

> **Peringatan keselamatan:** Non-Patched sengaja mengandung kelemahan aplikasi. Jalankan hanya di komputer sendiri, pada `127.0.0.1`. Jangan mengubah binding menjadi `0.0.0.0`, jangan melakukan port forwarding, dan jangan deploy versi Non-Patched ke jaringan publik. Gunakan data dummy saja.

## 1. Fitur aplikasi

1. **Pusat Edukasi** — pengunjung membaca artikel Lingkungan, Budaya, dan Toleransi.
2. **Agenda & Pendaftaran** — Member melihat detail kegiatan dan mendaftar; Admin membuat agenda dan mengelola pendaftaran.
3. **Pengajuan Kontribusi** — Member mengirim usulan kegiatan; Admin memoderasi dan menyetujui/menolak pengajuan. Kontribusi yang disetujui tampil pada halaman publik Cerita Masyarakat (`/contributions`).

Aktor aplikasi:

- **Guest:** tidak login; dapat melihat konten publik dan registrasi.
- **Member:** akun terdaftar; dapat mendaftar kegiatan, mengelola profil, dan mengirim kontribusi.
- **Admin:** mengelola artikel, agenda, pendaftaran, moderasi kontribusi, dan audit log.

Hanya `member` dan `admin` disimpan sebagai role database. Guest adalah status pengguna yang belum login.

## 2. Arsitektur dan teknologi

- Python + FastAPI
- HTML, CSS, JavaScript + Jinja2 (server-side rendering)
- SQLAlchemy ORM
- PostgreSQL
- Session-based authentication
- Role-Based Access Control (RBAC)
- OWASP ZAP, Burp Suite, pip-audit, dan pengujian manual

Kedua mode menggunakan satu codebase dengan pemisahan konfigurasi/implementasi kontrol keamanan berdasarkan `APP_MODE`, berjalan pada port dan database berbeda. Ini memudahkan perbandingan karena fungsionalitas dan skema data dibuat sama.

## 3. Persyaratan lokal

- Windows 10/11
- Python 3.11 atau 3.12 (disarankan)
- Docker Desktop (opsional tetapi paling mudah untuk PostgreSQL), atau PostgreSQL lokal
- Browser modern

## 4. Instalasi pada Windows PowerShell

Ekstrak ZIP, buka PowerShell di folder `ruang_harmoni`, kemudian jalankan:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Jika PowerShell memblokir aktivasi virtual environment, gunakan sesi PowerShell saat ini:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

Atau jalankan Python dari `.venv\Scripts\python.exe` tanpa aktivasi.

### Membuat File Konfigurasi Environment

Buat file konfigurasi lokal berdasarkan template yang tersedia:

```powershell
Copy-Item .env.vulnerable.example .env.vulnerable
Copy-Item .env.patched.example .env.patched
```

Secara default, kedua template menggunakan SQLite dengan database yang terpisah untuk masing-masing mode:

- Non-Patched: `ruang_harmoni_vuln.db`
- Patched: `ruang_harmoni_patched.db`

Pada konfigurasi Patched, nilai `SECRET_KEY=REPLACE_ME` dapat dibiarkan karena aplikasi akan membuat secret key acak ketika dijalankan dalam mode Patched.

File `.env.patched` dan `.env.vulnerable` merupakan konfigurasi lokal dan tidak disertakan dalam repository GitHub. Gunakan file `.env.patched.example` dan `.env.vulnerable.example` sebagai referensi konfigurasi.

## 5. Konfigurasi Database

### Opsi A — SQLite (Default dan Direkomendasikan untuk Percobaan Lokal)

Project secara default menggunakan SQLite sehingga pengguna dapat menjalankan aplikasi tanpa memasang server database tambahan.

Konfigurasi database sudah tersedia pada template environment:

```text
# Non-Patched
DATABASE_URL=sqlite:///./ruang_harmoni_vuln.db

# Patched
DATABASE_URL=sqlite:///./ruang_harmoni_patched.db
```

Database digunakan secara terpisah agar data pada kedua lingkungan tidak tercampur. Aplikasi akan membuat tabel dan data demo sesuai mekanisme inisialisasi yang tersedia ketika pertama kali dijalankan.

### Opsi B — PostgreSQL (Alternatif)

Apabila ingin menggunakan PostgreSQL, pastikan PostgreSQL lokal atau Docker Desktop sudah tersedia.

Untuk menggunakan Docker, jalankan dari root proyek:

```powershell
docker compose up -d postgres
docker compose ps
```

Container menyediakan database `ruang_harmoni_vuln` dan `ruang_harmoni_patched` saat volume pertama kali diinisialisasi.

Selanjutnya, ubah nilai `DATABASE_URL` pada masing-masing file `.env` lokal sesuai kredensial PostgreSQL yang dikonfigurasi:

```text
# Non-Patched
DATABASE_URL=postgresql+psycopg://USER:PASSWORD@127.0.0.1:5432/ruang_harmoni_vuln

# Patched
DATABASE_URL=postgresql+psycopg://USER:PASSWORD@127.0.0.1:5432/ruang_harmoni_patched
```

Gunakan username dan password sesuai konfigurasi PostgreSQL lokal. Jangan menggunakan kredensial pengujian untuk lingkungan produksi.

**Catatan:** skrip inisialisasi database Docker hanya dijalankan ketika volume PostgreSQL pertama kali dibuat. Apabila database belum tersedia pada volume yang sudah ada, lakukan pemeriksaan terlebih dahulu sebelum mereset volume karena perintah `docker compose down -v` akan menghapus data volume.

## 6. Menjalankan dua versi

### Terminal 1 — Non-Patched

```powershell
.\.venv\Scripts\Activate.ps1
python scripts\run_app.py vulnerable
```

Buka: http://127.0.0.1:8001

### Terminal 2 — Patched

```powershell
.\.venv\Scripts\Activate.ps1
python scripts\run_app.py patched
```

Buka: http://127.0.0.1:8002

Atau jalankan kedua terminal sekaligus:

```powershell
.\scripts\run-both.ps1
```

Jalankan perintah di terminal terpisah. Hentikan tiap instance dengan `CTRL+C`.

## 7. Akun demo

| Role | Email | Password |
|---|---|---|
| Admin | `admin@ruangharmoni.local` | `Admin123!Lab` |
| Member | `member@ruangharmoni.local` | `Member123!Lab` |

Registrasi publik selalu dimaksudkan untuk membuat Member pada versi Patched. Mode Non-Patched menerima nilai role dari parameter request sebagai demonstrasi A08; gunakan hanya pada localhost. Akun dan password ini adalah data dummy.

## 8. Alur demonstrasi fitur

1. Buka homepage sebagai Guest; cek artikel dan agenda.
2. Login sebagai Member; buka Dashboard, daftar kegiatan, dan kirim pengajuan kontribusi.
3. Logout; login sebagai Admin; buat artikel/agenda, kelola pendaftaran, lalu moderasi pengajuan.
4. Ulangi pada kedua versi dengan dataset dan skenario serupa.

## 9. Uji fungsional otomatis

Test suite menggunakan database SQLite sementara dan menargetkan versi Patched:

```powershell
.\.venv\Scripts\Activate.ps1
pytest -q
```

## 10. OWASP Top 10:2025

Daftar resmi yang digunakan oleh proyek adalah:

1. A01:2025 — Broken Access Control
2. A02:2025 — Security Misconfiguration
3. A03:2025 — Software Supply Chain Failures
4. A04:2025 — Cryptographic Failures
5. A05:2025 — Injection
6. A06:2025 — Insecure Design
7. A07:2025 — Authentication Failures
8. A08:2025 — Software or Data Integrity Failures
9. A09:2025 — Security Logging and Alerting Failures
10. A10:2025 — Mishandling of Exceptional Conditions

Lihat `security/OWASP_TOP10_2025_TEST_PLAN_ID.md` untuk tujuan pengujian, lokasi fitur, prosedur uji lokal, bukti yang perlu disimpan, serta hasil yang diharapkan pada kedua mode.

**Penting:** tidak semua kategori harus menghasilkan vulnerability yang dapat dieksploitasi di endpoint. A03 terutama melibatkan proses dependency/build/artefak; A09 juga memerlukan penilaian apakah log memicu alert/tindakan. Catat hasil aktual berdasarkan bukti. Jangan mengarang temuan atau menyatakan semua kategori lulus hanya karena aplikasi bisa dibuka.

## 11. Supply-chain checks (A03)

Non-Patched menggunakan input dependency yang tidak dipatok (`requirements-vulnerable.in`) untuk menunjukkan build yang tidak reproducible. Untuk mode Patched, buat lockfile dengan versi dan hash:

```powershell
pip install pip-tools pip-audit cyclonedx-bom
pip-compile --generate-hashes requirements-patched.in -o requirements-patched.lock
pip-audit -r requirements-patched.lock
cyclonedx-py requirements requirements-patched.lock -o security\ruang-harmoni.sbom.json
```

Jika `pip-audit` menemukan advisory, evaluasi paket terdampak, pilih versi perbaikan yang kompatibel, generate ulang lockfile, instalasi ulang, dan audit kembali. Simpan laporan command output sebagai bukti A03. Jangan menyimpulkan dependency aman hanya dari file requirements.

## 12. Reset database demo

Reset menghapus seluruh data pada database mode yang dipilih lalu membuat data demo ulang. Gunakan hanya jika memang ingin menghapus data lokal:

```powershell
python scripts\reset_demo_db.py vulnerable
python scripts\reset_demo_db.py patched
```

Tambahkan `--yes` untuk melewati prompt konfirmasi. Pastikan database yang terhubung benar.

## 13. Batasan dan catatan akademik

- Versi Non-Patched sengaja dibuat rentan untuk praktikum, bukan untuk produksi.
- Versi Patched adalah baseline mitigasi pembelajaran, bukan jaminan bebas seluruh risiko.
- Penilaian OWASP memerlukan kombinasi DAST, SAST/code review, dependency analysis, konfigurasi, pengujian business logic, dan review log/alert.
- Dokumentasikan versi aplikasi, tanggal pengujian, akun/role, request-response, bukti, severity, mitigasi, serta hasil retest.
- Jalankan hanya di localhost dan gunakan data dummy.
