# r306 — Flexa recon + pre-flight (tanpa hunting live)

Tanggal: 17 Desember 2026. Kata pengguna: "Apakah flexa dan totalcoin
juga modal?" Tidak ada akun, login, API, transaksi, scanner, X, submit,
atau email. Halaman resmi dibaca: `flexa.co/security/bug-bounty-program`,
`flexa.co/security`, terms/support Flexa. Flexa TIDAK diberi ✓.

## Program terverifikasi verbatim

- Reward: "$500 to $150,000", tanpa tabel severity; penentuan
  "at Flexa's sole discretion".
- Scope primer: "Flexa-owned user experiences" di flexa.co (termasuk
  app.flexa.co, pay.flexa.co), flexa.app, flexa.link + subdomain.
  Lima kontrak Ethereum lama eksplisit no longer in scope; kontrak
  pihak ketiga dan admin-key out.
- Scope sekunder: backend platform dan Capacity dApp
  app.flexa.network yang bisa berujung eksploitasi akun pengguna.
- Testnet/staging: "any test contracts (on Sepolia and other
  testnets) or staging servers not listed above are out of scope,
  unless the discovered vulnerability also affects the Flexa platform
  or Capacity dApp" — tidak ada jalur testnet berbayar yang berdiri
  sendiri.
- Akun sendiri wajib verbatim: "Test only using accounts owned by you
  or your team, and do not interact with other accounts without their
  express consent".
- Safe harbor eksplisit: "Extend Safe Harbor for your vulnerability
  research related to this program (i.e., we will not threaten or
  bring legal action against anyone who makes a good faith effort to
  comply with our bug bounty program)".
- Submit security@flexa.co. Automated/AI: TIDAK dinyatakan. Rate
  limit: TIDAK dinyatakan. Enroll: tidak disebut. Sanksi OFAC dan
  legal age syarat eligibilitas; KYC payout tidak dinyatakan di
  halaman program.
- Audit terbit di halaman security: Trail of Bits Sep 2019,
  Praetorian Mei 2020 dan Mar 2026, ConsenSys Diligence Jun 2020,
  plus pentest/red-team berkala.

## Modal: sebagian ya

Permukaan web tak terautentikasi bisa dilihat tanpa modal, tapi itu
bukan permukaan bernilai dan hunting aktif tetap butuh kata + aturan
automated yang belum dinyatakan. Permukaan bernilai butuh modal/akun:

- Akun Flexa ID meminta nama legal, tanggal lahir, alamat/email;
  support resmi: nama, DOB, email, state/territory untuk screening
  OFAC sebagai money services business, limit belanja $750/minggu
  tanpa KYC onerous. Geografi pengguna Indonesia untuk akun konsumen
  belum terverifikasi — jangan diasumsikan bisa daftar.
- Membuktikan dampak payment butuh saldo/aset di wallet sendiri dan
  transaksi pembayaran nyata ke merchant.
- Capacity dApp adalah staking/kolateral AMP di Ethereum: butuh AMP
  + ETH gas di wallet sendiri (modal on-chain, risiko kolateral).
- Sisi merchant hanya entitas bisnis terdaftar US/Kanada/El Salvador/
  SEPA menurut docs resmi — di luar jangkauan akun personal.

Jadi Flexa mirip Bullpen untuk permukaan berdana (akun sendiri +
modal), tanpa demo-token gratis seperti WhiteBIT. Bedanya safe
harbor Flexa eksplisit, Bullpen bersyarat.

## Skor bau r282

8, verdict skip, confidence 0,40, ceiling 68. Audit multiple-deep
(4 terbit, terakhir ~9 bulan lalu) 3/25, config minor-drift 5/15
(kontrak lama out-of-scope masih dirujuk halaman security).
Unknown fail-closed: umur program, perubahan source, TVL, tim,
reward-crowding (crowd tidak diketahui). Skor rendah sebagian karena
data hilang, bukan bukti bersih; reward $150rb diskresi tanpa tabel
severity menurunkan nilai harapan.

## Pre-flight r288: NO-GO

Gagal verbatim-rules (automated/AI + rate-limit unknown),
enroll-own-accounts (belum ada akun Flexa ID/Capacity wallet siap),
session-readiness (kata hunting belum ada). Safe harbor eksplisit
membantu satu gerbang dibanding Bullpen/WhiteBIT, tidak cukup.

## Dokumen risiko r290

Rekomendasi: tetap-watchlist condong skip. Hunting hanya masuk akal
bila akun konsumen terbukti bisa dibuat dari yurisdiksi pengguna,
modal payment/Capacity disiapkan, dan risiko abu-abu automated/AI
diterima eksplisit atau diklarifikasi tertulis dulu.

Recall 43/43, FP 12, suite 3.796 tidak berubah (ronde recon).
