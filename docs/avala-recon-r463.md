# Recon Avala — r463 (28 Des 2026)

Kata user 21:18 WIB. Recon, bukan hunting
hidup: program resmi diverifikasi ulang,
source SDK publik di-clone ke lab lokal
(otorisasi berdiri clone+sweep 19 Des) dan
dibaca manual. Tanpa akun, tanpa request
hunting ke API/web produksi, tanpa
email/submit/posting X. Kode target hanya
plain-read, tidak di-build/test/import,
invokasi detektor Sentinel 0.

## Program terverifikasi ulang — drift reward

security.avala.ai/rules + /rewards + /faq,
dibaca 28 Des 2026. Koreksi atas r460:
tabel launch Critical $500–1.500 sudah
tidak berlaku. Tier sejak 15 Sep 2026:
Critical CVSS $300–750, High $150–300,
Medium $50–100, Low/Info tanpa cash.
Plafon per permukaan: API/MCP, AI/LLM,
SDK maks $1.000; Mission Control + Auth0
maks $750; mobile/web/infra maks $300.
Bonus kualitas/novel +25%+25% diskresi.
Pool cap $5.000/bulan, discretionary,
tanpa kewajiban kontraktual membayar,
payout PayPal antre pool, FAQ menyatakan
payouts currently delayed, W-8BEN wajib
peneliti non-US sebelum payout pertama.

Scope: avala.ai Mission Control,
api.avala.ai Django REST + MCP read-only,
SDK avala PyPI + @avala-ai/sdk +
@avala-ai/mcp-server npm, Auth0 config,
infra publik AWS/Cloudflare, mobile
Arcade, subdomain web tertentu. Safe
harbor disclose.io eksplisit. Scanner
produksi wajib izin tertulis. AI: boleh,
tetapi wajib reproduksi independen oleh
manusia terhadap aset/paket terpublikasi
dan dinyatakan di laporan; agent tidak
boleh memegang akun peneliti/payout.
Lapor maks 48 jam sejak discovery,
confidential sampai fix + tanggal publikasi
disepakati, early disclosure = forfeit
semua laporan. Fee/deposit tidak ada.

Gerbang submit: FAQ resmi menyatakan
**new researcher intake currently closed**;
peneliti lama tetap bisa sign in magic-link,
urgent disclosure ke security@avala.ai.
Jadi jalur bounty untuk peneliti baru saat
ini tertutup — drift terpenting ronde ini.

## Audit source SDK publik

Clone lab ~/workspace/bugbounty-defi/
avala/lab/: avala-sdk-python c89c7a9
(v0.14.0), avala-sdk-ts e444095 (sdk +
mcp-server v0.8.0), avala-agents-python
2204f2e. Source inti dibaca manual:
transport HTTP sync/async, config,
path encoding, redaction, signup,
resolver, MCP httpServer/oauth/egress.

Hasil: SDK ter-hardening di atas rata-rata
target watchlist. Redirect dimatikan
eksplisit di Python (follow_redirects=
False) dan TS (redirect manual + error)
agar X-Avala-Api-Key/password signup
tidak replay lintas host. Base URL wajib
HTTPS, http hanya localhost dengan env
opt-in. Path segment menolak slash,
backslash, kontrol, dan bentuk
percent-encoded-nya sampai 8 lapis
decoding. Redaction modul khusus 242
baris. Grep pickle/yaml.load/eval/exec/
shell/extractall: 0 hit; satu subprocess
ffmpeg argv list tanpa shell. MCP server:
auth per-request API key vs OAuth broker
terpisah, header ganda ditolak, egress/
redact/untrustedText modul khusus.
Advisories publik: belum ada.

Observasi bawah gerbang: tidak ada yang
layak disebut lead. Permukaan SDK yang
dibaca bersih; kelas temuan SDK yang
dibayar program (credential exfiltration,
RCE parser, supply-chain) tidak ditemukan
di source inti yang terjangkau.

## Denominator dan skor

8 grup: 3 tested-negative source (SDK
Python inti, SDK TS + MCP server, agents
SDK permukaan), 1 pasif (program/docs/
advisories), 4 unreachable (Mission
Control + API/MCP hidup, Auth0 config,
mobile/infra, duplikat privat). Kandidat
0, slice SDK honestly-empty, program
tidak. Skor sesudah recon turun dari
39,75: plafon nyata $1.000, intake
peneliti baru tertutup, payout delayed +
discretionary — watchlist rendah,
prioritas di bawah Orca Scan/GroveX
sampai intake dibuka lagi.

## Langkah berikutnya persis

Hunting Avala belum bisa dimulai sebagai
peneliti baru karena intake tertutup.
Bila intake dibuka: user membuat akun
peneliti sendiri (magic-link, akun atas
nama manusia, W-8BEN + PayPal untuk
payout) dan akun Avala test sendiri,
lalu kata "Hunting Avala" — uji manual
API/MCP cross-tenant + MCP SELECT-only
bypass, tanpa scanner produksi. Alternatif
sekarang: hunting Orca Scan dua akun,
recon GroveX, retry mint Furlpay r461
besok 09:52 WIB.

Not checked: API/web/mobile/infra hidup,
Auth0 config aktual, tarball PyPI/npm vs
repo byte-level, duplikat privat, status
pool/payout antrean.

Metrik tidak berubah: recall 163/163,
FP 12, suite 4.160, crossref 8/8,
payout $0.
