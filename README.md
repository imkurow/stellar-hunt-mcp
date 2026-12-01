# stellar-hunt

> **Unofficial project.** Not affiliated with, endorsed by or supported by Stellar Cyber. "Stellar Cyber" is a trademark of its owner. This tool only uses the public API with each user's own credentials.

MCP server untuk **Stellar Cyber** supaya Claude Code bisa membantu analyst SOC L1/L2/L3: triage case, investigasi entity, pencarian log, threat hunting, cek kesehatan sensor/connector, dan laporan shift handover.

- **Per user.** Setiap analyst memakai **scoped API key miliknya sendiri**. Akses yang didapat sama persis dengan role dan tenant akun Stellar-nya, dan semua aktivitas tercatat atas namanya di Stellar *User Activity Log*.
- **Read-only secara default.** Mode `update` dilindungi killswitch (lihat di bawah). Versi 0.1 belum berisi tool write.
- **PII dimasking** sebelum data dikirim ke Claude. Contoh: `budi@cust.com` menjadi `EMAIL_3f9a2c1d8e7b6a50`. Claude tetap bisa korelasi dan pivot memakai token itu.
- **Aman untuk production.** Setiap query dibatasi waktu (default 24 jam, maksimal 90 hari), dibatasi jumlah hasil, diberi timeout, dan script ditolak.

Diuji pada Stellar Cyber 7.0.xs (SaaS).

## Instalasi

Prasyarat: [uv](https://docs.astral.sh/uv/), Claude Code, dan akun Stellar **lokal** (user SSO tidak bisa memakai API).

```bash
git clone https://github.com/imkurow/stellar-hunt-mcp.git ~/mcp/stellar-hunt-mcp
cd ~/mcp/stellar-hunt-mcp
uv sync
```

### 1. Buat scoped API key
Di UI Stellar: **Profile → API Keys → Create API Key**. Buat key khusus untuk MCP supaya bisa di-revoke tanpa mengganggu key lain.

### 2. Buat profil (satu file per pelanggan)
```bash
mkdir -p ~/.config/stellar-hunt
cp .env.example ~/.config/stellar-hunt/acme.env
chmod 600 ~/.config/stellar-hunt/acme.env
$EDITOR ~/.config/stellar-hunt/acme.env   # isi STELLAR_HOST, STELLAR_API_KEY, STELLAR_USERNAME
```
Server menolak jalan kalau file profil bisa dibaca user lain. `STELLAR_PII_SALT` dibuat otomatis saat pertama kali jalan.

Lokasi file mengikuti XDG: profil di `$XDG_CONFIG_HOME/stellar-hunt/` (default `~/.config/stellar-hunt/`, bisa diganti dengan `--config-dir`), state (`pii.db`, audit) di `$XDG_STATE_HOME/stellar-hunt/<profil>/` (default `~/.local/state/...`, folder chmod 700).

| Variabel | Default | Arti |
|---|---|---|
| `STELLAR_MAX_DAYS` | 90 (1-365) | Rentang waktu terpanjang satu query |
| `STELLAR_DEFAULT_HOURS` | 24 | Window kalau tool dipanggil tanpa `start` |
| `STELLAR_DEFAULT_SIZE` | 50 | Jumlah dokumen per call kalau `size` tidak diisi |
| `STELLAR_MAX_SIZE` | 1000 (1-10000) | Batas keras dokumen per call |
| `STELLAR_RATE_PER_SEC` | 5 (0.1-50) | Request API per detik dari server ini |

Nilai di luar rentang membuat server berhenti saat startup dengan pesan jelas.

### 3. Cek koneksi
```bash
uv run stellar-hunt --profile acme --check
```
Perintah ini menampilkan endpoint yang diizinkan untuk key-mu, tool yang aktif, dan alasan tool yang tidak tersedia.

### 4. Daftarkan ke Claude Code
```bash
claude mcp add -s user stellar_acme -- uv run --directory ~/mcp/stellar-hunt-mcp stellar-hunt --profile acme
```
Untuk pelanggan lain, ulangi langkah 2 dan 4 dengan nama profil berbeda (`stellar_custB`, dan seterusnya). Setiap pelanggan berjalan di proses dan kredensial terpisah, jadi datanya tidak bisa tercampur.

## Tool (52, read-only)

| Toolset | Tool |
|---|---|
| meta | `health_check`, `get_mode`, `list_tenants`, `get_tenant`, `list_tenant_groups`, `list_indices`, `describe_fields`, `field_values` |
| triage | `list_cases`, `get_case`, `get_case_observables`, `my_queue`, `sla_at_risk`, `case_stats` |
| alerts | `list_alerts`, `get_alert`, `get_alert_raw_log`, `alert_context`, `alert_stats`, `noisy_rules` |
| entity | `investigate_ip`, `investigate_host`, `investigate_user`, `investigate_domain`, `investigate_hash`, `entity_timeline`, `first_last_seen` |
| logs | `search_logs`, `search_traffic`, `search_dns`, `search_http`, `search_auth`, `search_process`, `search_file`, `search_email`, `search_cloud_audit` |
| hunt | `lucene_query`, `raw_query`, `aggregate`, `stack_count`, `rare_values`, `ioc_sweep`, `list_saved_queries` |
| ops | `list_sensors`, `sensor_status`, `list_connectors`, `connector_health`, `silent_sources`, `ingestion_volume` |
| report | `shift_handover` |
| team | `list_users`, `analyst_activity` |

Saat startup, server mengetes endpoint Stellar dengan key-mu. Toolset yang kena 401/403/404 tidak didaftarkan, dan `health_check` menjelaskan alasannya. Kalau Stellar sedang timeout atau error 5xx saat startup, tool tetap didaftarkan dengan status `unverified`, jadi gangguan sesaat tidak menyembunyikan tool. Untuk membatasi toolset, isi `STELLAR_TOOLSETS=meta,triage,alerts` di profil.

Batas per tool call: maksimal 30 request API (termasuk retry; `analyst_activity` 160 karena harus paging log), search yang timeout tidak diulang (supaya tidak menumpuk beban di cluster), `ioc_sweep` maksimal 1000 IOC. Agregasi di `raw_query` dibatasi: tipe dan parameter dari allowlist, maksimal 3 level, maksimal 10.000 bucket per cabang.

Contoh prompt:
- "Tampilkan case critical/high yang masih open dan belum di-assign"
- "Triage case 42: ringkas alert, pivot semua IP dan user, beri verdict"
- "Investigasi IP_8c1f0e2a4b3d9f71 7 hari terakhir"
- "Sweep IOC ini 30 hari: 203.0.113.7, hxxps://evil[.]example[.]com/x, 198.51.100.0/24, d41d8cd98f00b204e9800998ecf8427e"
- "Cari proses yang jarang muncul di aella-wineventlog-* seminggu terakhir"
- "Buat laporan shift handover 12 jam terakhir"
- "Siapa saja yang mengubah status alert/case 30 hari terakhir, berapa banyak per orang?"
- "Review akses: admin tanpa MFA dan akun yang tidak login 30 hari"

### Aktivitas analis (`analyst_activity`)

Stellar mencatat aksi analis di dua tempat, dan tool ini menggabungkan keduanya per user:

| Aksi | Sumber | Catatan |
|---|---|---|
| Ubah status alert (Ignored, Closed, In Progress, ...) | `GET /connect/api/v1/user_activities`, Module `Event Action` | Dihitung per alert (`selected`), jadi bulk action 38 alert = 38. Juga memuat login, export, API call. |
| Ubah status case, assign, resolution, comment | `GET /connect/api/v1/cases/{id}/activities` | Dibaca untuk case yang sudah keluar dari `New` dan diubah di window (default 40 case terbaru, maks 100). |

Batasan:
- Log aktivitas mengikuti retensi Stellar (di POC sekitar 60 hari). Kalau window lebih tua, tool memberi catatan.
- Stellar butuh 10-20 detik per halaman log, jadi window 60 hari bisa makan waktu sekitar 1 menit.
- Case yang hanya di-assign atau dikomentari tapi statusnya tetap `New` tidak terhitung.
- User yang sudah dihapus tetap muncul dengan `in_user_list: false`.

Toolset `team` membaca daftar user platform. Kalau tidak dibutuhkan, keluarkan `team` dari `STELLAR_TOOLSETS`.

## Killswitch (mode readonly / update)

Mode efektif ditentukan dari tiga sumber. **Sumber yang paling ketat yang berlaku**:

1. `STELLAR_MODE` di profil (default `readonly`).
2. File `~/.config/stellar-hunt/MODE`, dibaca ulang setiap kali tool write dipanggil:
   ```bash
   echo readonly > ~/.config/stellar-hunt/MODE   # matikan write sekarang juga, tanpa restart
   ```
3. `STELLAR_KILLSWITCH_URL` (opsional): URL milik tim yang isinya `readonly` atau `update`. Dicek setiap 60 detik. Kalau URL tidak bisa dijangkau, mode jadi `readonly` (fail-closed). Lead SOC bisa memakai ini untuk mematikan write semua analyst sekaligus.

Di mode `readonly`, tool write tidak didaftarkan sama sekali. Tool `get_mode` menampilkan mode efektif dan sumbernya.

## PII masking

| `STELLAR_PII` | Perilaku |
|---|---|
| `strict` (default, wajib untuk production) | Field identitas (user, host, IP privat, email, MAC) dimasking, ditambah pemindaian teks bebas: email, IP privat, MAC, NIK, nomor kartu (Luhn), nomor HP, `DOMAIN\user`, `user=...` |
| `standard` | Sama, tanpa nomor HP dan pola user/host di teks bebas (`DOMAIN\user`, `user=...`, `Account Name:`, **`Workstation Name:`** di raw log Windows). Nilai yang sudah pernah terlihat di field terstruktur tetap dimasking di teks bebas. |
| `off` | Tanpa masking. Hanya untuk lab. |

- Token berbentuk `KATEGORI_16hex` (64-bit, tabrakan dideteksi) dan konsisten per pelanggan (HMAC dengan salt per profil).
- Saat Claude memakai token di tool berikutnya, server menerjemahkannya kembali ke nilai asli sebelum query ke Stellar.
- Mapping token disimpan lokal di `~/.local/state/stellar-hunt/<profil>/pii.db` (chmod 600, retensi 30 hari). Tidak pernah dikirim ke mana pun.
- IP publik, domain, hash, nama proses, dan MITRE ID tidak dimasking karena dibutuhkan untuk analisis ancaman. IP privat = RFC1918, CGNAT (100.64/10), link-local, dan IPv6 ULA/link-local; range dokumentasi (TEST-NET) dianggap publik.
- Nama host eksternal di `srcip_host`/`dstip_host` (FQDN yang pasangan IP-nya publik, misalnya domain C2) tetap terlihat sebagai IOC. Nama host internal (IP privat, atau suffix `.local`, `.corp`, `.lan`, dst.) tetap dimasking.
- Token yang tidak dikenal atau sudah kedaluwarsa (lebih dari 30 hari tidak dipakai) ditolak dengan error `guardrail`. Jalankan ulang query yang menghasilkannya.
- Varian huruf besar/kecil (`BUDI` dan `budi`) memakai token yang sama. Di query Lucene, token diterjemahkan menjadi semua varian yang pernah terlihat (`("BUDI" OR "budi")`).
- Daftar field PII bisa ditambah lewat `~/.config/stellar-hunt/<profil>.fields.yaml`.

> **Batasan.** Masking adalah usaha terbaik, **bukan jaminan**. Mekanismenya berbasis daftar field dan pola teks, sehingga bisa ada yang lolos, misalnya nama orang di teks bebas, field custom dari connector yang belum dipetakan, atau format log yang tidak biasa. Jangan menganggap masking ini sebagai kontrol kepatuhan (UU PDP, GDPR, kontrak pelanggan). Untuk data sensitif, pastikan pelanggan sudah menyetujui pemakaian LLM, gunakan `strict`, petakan field tambahan di `fields.yaml`, dan periksa output secara berkala.

## Field mapping

Nama field Stellar ada di `src/stellar_hunt/fields.yaml`. Untuk menyesuaikan per pelanggan atau versi tanpa ubah kode, buat `~/.config/stellar-hunt/<profil>.fields.yaml` (di-merge di atas default):

```yaml
indices:
  alerts: "aella-ser-*"
presets:
  dns: {index: "aella-dns-*", query: "", fields: [dns.query, dns.rcode]}
pii_fields:
  custom_user_field: USER
```

Pakai `describe_fields` untuk melihat field yang benar-benar ada di instance.

## Tenant lock

`STELLAR_TENANT_LOCK=<cust_id>` memaksa semua query data lake memakai filter tenant itu, dan semua hasil REST (case, tenant, tenant group, sensor, connector, saved query) difilter ulang secara lokal. Filternya fail-closed: baris tanpa `cust_id`/`tenantid` dibuang. Tenant group hanya menampilkan nama/id grup yang berisi tenant tersebut.

## Pagination

Tool search mengembalikan `next_cursor` (nilai sort hit terakhir: timestamp, lalu `_doc`). `_doc` hanya unik per shard, jadi event dengan milidetik yang sama di shard berbeda kadang bisa terulang atau terlewat antar halaman. Kalau kelengkapan mutlak penting, persempit rentang waktu.

## Audit

- Lokal: `~/.local/state/stellar-hunt/<profil>/audit-YYYY-MM-DD.jsonl`. Satu baris per tool call, parameter sudah dimasking. Retensi 90 hari.
- Stellar: setiap call tercatat sebagai *Public API access* di **System → Users → Activity Log** atas nama pemilik key.

## Troubleshooting

| Gejala | Penyebab / solusi |
|---|---|
| `config error: ... chmod 600` | `chmod 600 ~/.config/stellar-hunt/<profil>.env` |
| `status 401` | Key salah atau sudah di-revoke. Buat key baru. |
| Toolset hilang, `health_check` menunjukkan 403 | Role Stellar-mu tidak mengizinkan endpoint itu. Minta admin Stellar menambah privilege. |
| `status 500` dari Stellar | Error di sisi vendor. Coba lagi nanti atau hubungi support Stellar. |
| Hasil kosong padahal seharusnya ada | Cek nama field dengan `describe_fields`, lalu sesuaikan `fields.yaml`. Cek juga rentang waktu. |

## Pengembangan

```bash
uv sync
uv run ruff check .
uv run pytest
```

Arsitektur dan cara menambah tool: `docs/ARCHITECTURE.md`. Jangan pernah memakai data pelanggan asli di fixture test.

## Lisensi

[Apache License 2.0](LICENSE). Lihat juga [NOTICE](NOTICE). Proyek tidak resmi, tidak berafiliasi dengan Stellar Cyber.

Laporan celah keamanan: lihat [SECURITY.md](SECURITY.md). Jangan menempelkan log asli, data pelanggan, atau API key di issue publik.
