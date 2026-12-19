# r336 — Mattermost audit lokal source publik (19 Dec 2026)

Atas kata user "Lanjut mattermost" 19 Dec 2026 13:19 WIB.
Tanpa akun Bugcrowd, tanpa hunting instance orang lain,
tanpa submit/email/X. Review teks saja; clone gagal
execution-risk check sehingga sweep detektor/PoC 0 invokasi
(bukan bukti kode bersih).

## Program

Bugcrowd Mattermost Public Bug Bounty Engagement
(bugcrowd.com/engagements/mattermost-mbb-public; halaman
resmi tidak ter-fetch penuh, tabel dari agregator
bugbounty.fyi dibaca 16 Dec 2026): Critical $2.000,
High $750, Medium $300, Low $150. Scope 16-17 aset:
repo mattermost/mattermost (baru masuk 18 Dec 2026),
13 plugin resmi termasuk mattermost-plugin-ai,
desktop/mobile, instance cloud sendiri
bugcrowd-*your-own-instance*.cloud.mattermost.com,
akun @bugcrowdninja.com. Safe harbor full eksplisit
(disclose.io). Automated scanner unconfirmed ditolak
per catatan list; AI/KYC/fee/deposit tidak dinyatakan.
Modal tidak wajib (self-host lokal).

## Pin

mattermost/mattermost HEAD a94436a3 (19 Dec 2026),
sparse server + webapp, 2.707 file Go server.
mattermost-plugin-ai HEAD shallow 19 Dec 2026.

## Denominator (r326)

8 grup: (1) SSRF link preview/OpenGraph — tested-negative
teks; (2) outgoing webhook creator/permission —
tested-negative teks; (3) config sanitization/audit
redaction — tested-negative teks sampel; (4) file
upload/ABAC — permukaan dipetakan, jalur per-path tidak
diuji runtime (unreachable runtime); (5) auth/session —
tidak diuji runtime (unreachable); (6) permission/IDOR
channel/team — sampel webhook saja; (7) plugin AI
ServeHTTP — dipetakan, handler detail tidak diaudit
penuh; (8) desktop/mobile + 12 plugin lain —
unreachable ronde ini. 0 positif.

## Temuan review teks

- SSRF: GetOpenGraphMetadata (server/channels/app/
  opengraph.go:27) memakai HTTPService MakeClient(false);
  httpservice.IsReservedIP memblokir rentang privat/
  loopback/link-local/CGNAT/IPv6 khusus termasuk
  IPv4-mapped canonicalization, dialContextFilter
  resolve+validasi IP, AllowedUntrustedInternalConnections
  opt-in admin. Matang, tanpa celah teks.
- Webhook: fix CVE-2026-147479 (creator privilege)
  hadir — create dengan CreatorId lain wajib
  PermissionManageOthersOutgoingWebhooks +
  ValidateOutgoingWebhookUser (api4/webhook.go:493-522);
  update mempertahankan CreatorId lama
  (app/webhook.go:825) dan validasi pindah channel
  (api4/webhook.go:443-461). Sibling update bersih.
- Config: SanitizedConfig/ConfigSanitizer
  (app/config.go:294-313) + history compare pada nilai
  tersanitasi; sibling CVE-2026-147478 (Redis password
  audit) tidak ditemukan di sampel teks.
- Duplicate-check: 114 CVE 12 bulan terakhir, terbaru
  17 Dec 2026; advisory Dec 2026 (webhook creator,
  Redis redaction, file-upload ABAC, remote cluster
  size, advanced logging RCE delegated admin, desktop
  auth modal) semuanya sudah ter-patch di pin ini atau
  di luar sampel. Program sangat mateng, duplikat
  privat tidak diketahui.

## Skor bau + verdict

Estimasi formal ~30 watchlist nilai rendah-sedang
(plafon $2.000 kecil, program mateng 700+ CVE historis,
tapi source publik + scope repo segar). Verdict:
honestly empty permukaan sampel terjangkau, tanpa
kandidat lolos gerbang pre-draft r237, tanpa
draft/submit. Sisa bernilai: hunting instance sendiri
(cloud bugcrowd-* atau self-host) untuk IDOR
channel/team + file ABAC runtime, butuh akun Bugcrowd
+ kata user. Mattermost ✓ list.
Recall 44/44, FP 12, suite 3.916, crossref 8/8.
