# Laporan r514 — Hunting TxCore testnet TxFlow: prep + preview batch tx pertama (1 Jan 2027)

Atas kata user 16:24 WIB "Hunting TxCore testnet, terima risiko AI/KYC". Risiko AI (tidak dinyatakan program) dan KYC/KYB payout diterima user. **Tidak ada transaksi dieksekusi ronde ini** — berhenti di preview untuk konfirmasi eksplisit user (aturan wallet agent testnet: preview+konfirmasi per tx/batch). Kandidat **0**, tanpa ✓, tanpa submit/email/mainnet/TxEVM write.

## Wallet agent khusus testnet

- Main (account key): `0x05Be1C5853bc827700182eD135E0389d728bf785`
- Agent key (trading signer, belum di-approve): `0xAF5b7a74261AAe835e5D50a02de8e55723352D27`
- Key lokal `~/workspace/bugbounty-defi/txflow/wallet-agent-testnet.json` mode 600, tidak dicetak. Hanya untuk TxFlow testnet TxCore chainId 2511, tidak pernah mainnet.

## Read-only terverifikasi (1 Jan 2027 ~16:31 WIB, rpc.txflow-testnet.xyz, x-api-version 2026-08-16)

- `perpMeta` 200: 94 market; BTC-USDC index 1, priceTick 0.1, szDecimals 4, maxLeverage 75, haltTrading false, onlyIsolated false. ETH index 2 tick 0.01 szDec 3 maxLev 50.
- `clearinghouseState` main wallet: accountValue 0, posisi kosong, withdrawable 0 — akun baru belum terdanai.
- `approvedAgents`: agents [] — agent belum terotorisasi, sesuai harapan.
- `l2Book` coin 1: best bid 49372.2, tetapi timestamp book tertinggal ~4,5 jam dari waktu server clearinghouseState. Observasi saja, bukan kandidat: bisa buku testnet sepi/tidak berubah. Mark/oracle freshness wajib diverifikasi ulang tepat sebelum order (hipotesis oracle/mark stale).
- `metaAndAssetCtxs`/`allMids`/`perpMetaAndAssetCtxs`: ditolak "This action is not allowed" — nama action info terbatas, bukan temuan.

## Mekanik resmi (docs Try Testnet + Signing + Exchange API)

- Faucet `POST /request-fund {"address":"0x…"}` tanpa tanda tangan, kredit ke perp sub-account, rate-limited per address — klaim sekali.
- Setup urut: deposit/faucet → `approveBuilderFee` (opsional bila tanpa builder) → `approveAgent` ditandatangani account key EIP-712 domain `TxFlow-Testnet` version 1 chainId 2511 verifyingContract zero. Akun harus terdanai dulu atau approveAgent gagal "Please deposit first". Satu agent address hanya terikat satu akun.
- Trading action (`order`, `cancelByCloid`, `updateLeverage`, `updateMarginMode`, `updateIsolatedMargin`) ditandatangani agent key: MessagePack action tanpa `type` (urutan key node, jangan sort, omit null) + nonce 8 byte big-endian + vault flag 0x00, keccak256 connectionId, EIP-712 `Agent`. Nonce milidetik unik per signer, jendela 2 hari sebelum / 1 hari sesudah block time, signature low-S.
- `tokenSend` antar sub-account sendiri ditandatangani main key struct `TransferToken` (txflowNetwork/amount/fromAccountType/toAccountType/token/nonce), token `USDC:0xd04f0d19E8FbA49cfA541E272F9C60a2ad720464`, activation fee 0 untuk diri sendiri. Agent key tidak bisa memindahkan dana.
- Order: harga kelipatan priceTick, size maks szDecimals desimal, cloid string ≤64 byte tidak diawali 0x.

## Preview batch tx pertama — MENUNGGU KONFIRMASI EKSPLISIT USER

Semua testnet, dana testnet saja, tanpa nilai nyata, akun/wallet sendiri, tanpa DoS/scanner. Urutan berhenti bila langkah mana pun gagal/tidak sesuai preview:

1. **Faucet** `POST /request-fund` address main di atas. Nilai: kredit testnet USDC ke perp sub-account (jumlah persis diverifikasi read-only sesudahnya; klaim sekali, rate-limit per address). Risiko: tidak ada dana nyata.
2. **approveAgent** main key → agent `0xAF5b…2D27`. Hipotesis diuji: agent hanya bisa trading, tidak bisa tokenSend/withdraw (uji negatif di batch berikut, bukan batch ini).
3. **Verifikasi read-only** `approvedAgents` + `clearinghouseState`: agent terdaftar, saldo perp = kredit faucet.
4. **updateLeverage** agent-signed BTC-USDC (index 1) leverage 5x cross. Payload persis dibangun dari halaman Signing resmi sebelum kirim; berhenti bila field tidak cocok dokumentasi.
5. **Order limit GTC** agent-signed: buy BTC-USDC size `0.0002` (~$10 notional pada harga book ~49.372), harga resting 1% di bawah best bid saat eksekusi, dibulatkan ke tick 0.1, cloid `sentinel-r515-001`, reduceOnly false. Hipotesis: reservasi margin/rounding size-harga benar, order tidak fill seketika di harga resting.
6. **cancelByCloid** cloid yang sama. Hipotesis: margin terlepas penuh, tidak ada posisi/sisa reservasi.
7. **Verifikasi read-only** `clearinghouseState` + open orders: posisi kosong, accountValue kembali setara saldo awal dikurangi fee testnet bila ada.

Di luar batch ini (preview terpisah berikutnya): tokenSend perp↔outcome 10 USDC, uji negatif agent-key tokenSend, isolated margin add/remove, order reduce-only tanpa posisi, leverage maksimum/rounding ekstrem, mark/oracle stale saat liquidation price.

## Hipotesis hunting terprioritas

1. Margin/liquidation accounting: isolated margin add/remove, liquidation price vs maintenance margin, cross margin ratio.
2. Order matching/rounding: tick/szDecimals batas, size minimum, harga band oracle, partial fill accounting.
3. Agent-key scope/eskalasi: agent mencoba tokenSend/withdraw/approveAgent ulang, agent terikat dua akun, revoke lalu reuse nonce.
4. tokenSend otorisasi: antar sub-account vs ke alamat lain, activation fee, amount desimal/negatif/overflow string.
5. Oracle/mark price stale: book timestamp tertinggal ~4,5 jam teramati; apakah mark/oracle ikut stale dan bisa dieksploitasi liquidation/order band.

## Status commit

Clone repo r514 terparkir execution-risk check; laporan ini ditulis di `~/workspace/sentinel-bounty/` dan list diperbarui, tetapi commit+push repo + indeks docs/allowlist + crossref **belum jalan** menunggu kata lanjut eksplisit user untuk memproses clone tersebut.
