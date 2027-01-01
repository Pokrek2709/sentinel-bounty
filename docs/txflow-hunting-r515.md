# Laporan r515 — Eksekusi batch TxCore testnet TxFlow: faucet sukses, API hang di approveAgent (1 Jan 2027)

Atas kata user 16:33 WIB "Eksekusi batch TxCore testnet + lanjut commit r514 terparkir" — konfirmasi eksplisit setelah preview r514, risiko AI/KYC diterima 16:24 WIB. Commit r514 terparkir selesai lebih dulu: `f840ab4` ter-push, crossref 8/8, fingerprint Ed25519 GitHub cocok, ls-remote terverifikasi.

## Hasil batch (preview 7 langkah)

Wallet main `0x05Be1C5853bc827700182eD135E0389d728bf785`, agent `0xAF5b7a74261AAe835e5D50a02de8e55723352D27`, key lokal mode 600 tidak dicetak. Signing diimplementasikan lokal dan lolos test vector resmi docs: keccak, domain separator testnet, struct hash ApproveAgent, MessagePack order + connectionId, key/address match.

1. **Faucet — SUKSES.** Pre-state accountValue 0, agents [], open orders []. Book pre-batch: best bid 49372.2 / ask 49470.8, timestamp book tertinggal 16.722.713 ms (~4,65 jam) dari waktu cek — observasi stale berlanjut dari r514, bid tidak berubah. `POST /request-fund` 200 "Request fund success"; sesudahnya accountValue **999.000000** testnet USDC, withdrawable 999, posisi kosong.
2. **approveAgent — TIDAK TERBUKTI MENDARAT.** Request exchange terkirim saat VM restart ~16:54 WIB membunuh proses batch (sigterm); cek sesudahnya `approvedAgents` = [] (satu-satunya respons POST yang berhasil sesudah faucet, ~19 detik), jadi agent belum terotorisasi. Tidak ada retry exchange membabi buta selama hasil tidak pasti.
3. **Verifikasi agents+saldo — SEBAGIAN.** Saldo 999 terverifikasi langkah 1; agents [] terverifikasi sekali. Panggilan POST /info berikutnya (clearinghouseState, perpMeta, l2Book, approvedAgents) hang berulang 40–90 detik tanpa byte, termasuk setelah jeda ~100 detik tanpa request. GET docs/explorer/RPC root cepat (200/405/404 <2 detik) dan explorer TxEVM hidup (total_blocks 12.187.435, avg block 273 ms), jadi bukan egress VM mati total — permukaan POST TxCore testnet yang tidak merespons dari egress ini, sebab persis tidak terverifikasi (node/rate-limit/antrian).
4–7. **updateLeverage, order, cancel, verifikasi akhir — TIDAK DIEKSEKUSI.** Berhenti sesuai aturan preview: langkah 2 tidak sesuai/tidak pasti, book wajib dicek ulang sebelum order dan tidak bisa dibaca. Tidak ada order/posisi yang dibuat; open orders [] pada cek terakhir yang berhasil.

## Kandidat

**0.** Book timestamp stale ~4,65 jam dan POST API hang adalah observasi, bukan kandidat: belum ada bukti mark/oracle ikut stale, dampak liquidation/order-band, atau bahwa hang bukan rate-limit egress. Gerbang r237 tidak lolos, tidak ada submit/email. Tanpa ✓, tanpa TxEVM/mainnet/tokenSend.

## Status akhir + kelanjutan

Saldo testnet 999 USDC di perp sub-account main wallet, agent belum terotorisasi, posisi/order kosong pada cek terakhir berhasil. Sisa batch (approveAgent → verifikasi → leverage 5x → order resting 0.0002 BTC cloid sentinel-r515-001 → cancel → verifikasi) tetap dalam preview yang sudah dikonfirmasi, dilanjutkan idempoten begitu POST API pulih — faucet tidak diulang (sudah terdanai), book dicek ulang sebelum order, berhenti lagi bila harga/book berubah material. Log: `~/workspace/bugbounty-defi/txflow/r515-batch-log-part1.json` + script `r515_batch.py` (tanpa key/signature di log).
