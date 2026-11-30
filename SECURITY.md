# Security

## Kredensial
- Repo ini **tidak pernah** berisi kredensial. Profil (`~/.config/stellar-hunt/*.env`) ada di luar repo dan harus chmod 600. Server menolak jalan kalau permission-nya lebih longgar.
- Gunakan scoped API key khusus untuk MCP, satu per orang. Jangan berbagi key.
- Kalau key bocor, revoke segera di Stellar (**Profile → API Keys**). Akses MCP langsung terputus.
- JWT hanya disimpan di memori. Respons berisi `password`, `token`, `secret`, `Authorization`, private key, atau `configuration` connector diredaksi sebelum sampai ke Claude.

## Data pelanggan
- Gunakan `STELLAR_PII=strict` untuk semua pelanggan production.
- Pastikan pelanggan sudah menyetujui pemakaian LLM sebelum MCP ini dipakai di environment mereka, walaupun data sudah dimasking.
- File `pii.db` berisi mapping token ke nilai asli. Perlakukan sebagai data sensitif dan jangan disalin keluar mesin analyst.

## Prompt injection
Isi log berasal dari sistem yang dipantau dan bisa dikendalikan penyerang. Server membungkusnya dalam `untrusted_log_content`, dan instruksi server meminta Claude memperlakukannya sebagai data saja. Tool write (fase berikutnya) selalu butuh mode `update` dan konfirmasi manusia.

## Batasan masking
Masking PII adalah usaha terbaik, bukan jaminan. Lihat bagian "PII masking" di README.

## Issue publik
Repo ini publik. Jangan pernah menempelkan API key, file profil, `pii.db`, audit log, log mentah, atau output tool yang berisi data asli ke issue, PR, atau diskusi. Issue yang berisi data pelanggan atau kredensial akan dihapus. Kalau kredensial terlanjur tertempel, segera revoke key-nya di Stellar.

## Melaporkan celah
Gunakan **GitHub private vulnerability reporting**: tab *Security* → *Report a vulnerability*
(https://github.com/imkurow/stellar-hunt-mcp/security/advisories/new). Jangan membuka issue publik untuk celah keamanan.

Yang termasuk lingkup: kebocoran PII atau kredensial lewat output, audit, atau error; bypass guardrail (rentang waktu, tenant lock, allowlist index/agregasi); bypass killswitch; eksekusi kode.
