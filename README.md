# OpenROS Desk

**OpenROS Desk** adalah aplikasi desktop **Pure Rust GUI** (`egui` / `eframe`) untuk mengelola router **[OpenROS-Rust](https://github.com/dionipe/OpenROS-Rust)** secara native tanpa WebView, tanpa bergantung pada WinBox, dan tetap ringan lintas platform (**Linux**, **Windows**, **macOS**).

> Proyek pendamping resmi untuk **[dionipe/OpenROS-Rust](https://github.com/dionipe/OpenROS-Rust)** · Dokumentasi: **[dionipe.github.io/OpenROS-Rust](https://dionipe.github.io/OpenROS-Rust)**

## Fitur MVP (`v0.1.0`)
- **Zero WebView / Pure Rust (`unsafe_code = "forbid"`)**: menggunakan `eframe`/`egui` (`glow`) dengan palet brand OpenROS-Rust (`#15100E`, `#1F1917`, `#F27A35`, `#F6EDE6`).
- **Saved Routers (Tanpa Plaintext Password)**: menyimpan daftar router, grup, host, port, skema, dan username di direktori konfigurasi OS (`~/.config/openros-desk/`, `%APPDATA%\openros-desk\`, dll.) — **tidak pernah menyimpan password plaintext di disk**.
- **LAN Neighbor Discovery (MNDP UDP 5678)**: listener UDP native untuk menemukan router OpenROS-Rust / MikroTik di jaringan lokal lengkap dengan MAC, IP, Identity, Version, Board, Software ID, dan Uptime.
- **HTTPS/REST Client + TLS Fingerprint Pinning (TOFU)**:
  - Menggunakan `rustls` murni dengan verifikasi fingerprint **SHA-256** sertifikat server.
  - Menampilkan konfirmasi saat koneksi pertama (*Trust On First Use*) dan peringatan keras bila fingerprint berubah.
- **Workspace Manajemen Router**:
  - **Dashboard / Resources**: Identity, versi, kernel, arsitektur, uptime, CPU, RAM/MemAvailable, Safe Mode, dan ringkasan interface.
  - **License (MIT)**: menampilkan `software-id` (`OROS-XXXX-XXXX`), lisensi MIT, dan atribusi upstream dari `/rest/system/license`.
  - **Interfaces**: daftar interface live lengkap dengan MTU, MAC, status `running`/`disabled`, serta counter TX/RX.
  - **IP Addresses**: lihat, tambah, dan hapus IP address (`/rest/ip/address`).
  - **Firewall Filter**: lihat ruleset filter (`/rest/ip/firewall/filter`).
  - **Log**: live viewer dengan filter teks/topik (`/rest/log`).
  - **Terminal**: eksekusi perintah CLI router langsung lewat `POST /rest/exec`.
  - **Security (SBOM/CVE/KEV)**: ringkasan audit dependensi langsung dari `/rest/system/security/cve-kev`.

## Build & Jalankan

### Linux (Debian/Ubuntu)
```bash
sudo apt-get install -y pkg-config libxkbcommon-dev libwayland-dev \
  libxcb1-dev libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev \
  libgl1-mesa-dev libfontconfig1-dev
cargo run --release
```

### Windows & macOS
```bash
cargo run --release
```

## Pengujian
```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Roadmap
- Multi-tab / multi-window untuk mengelola banyak router sekaligus.
- Grafik trafik interface, RAM/conntrack, & diagnostik SFP/SFP+/SFP28 DDM real-time (`egui_plot`).
- Bulk upgrade `.orospkg` & manajemen backup terpusat.
- Koneksi Layer-2 (RoMON `0x88BF` / MAC session) untuk router tanpa IP.
- Paket rilis otomatis binary Linux, Windows (`.exe`), dan macOS via GitHub Actions.

## Lisensi & Hubungan Proyek
- Lisensi: **[MIT License](LICENSE)**
- Sistem operasi router: **[dionipe/OpenROS-Rust](https://github.com/dionipe/OpenROS-Rust)**
- *OpenROS Desk adalah proyek independen dan tidak berafiliasi dengan MikroTik. WinBox dan RouterOS adalah merek milik MikroTik.*
