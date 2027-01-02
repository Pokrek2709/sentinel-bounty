# Laporan r516 — Coba lagi sisa batch TxCore testnet TxFlow: info pulih lambat, exchange approveAgent tetap hang (2 Jan 2027)

Atas kata user 15:55 WIB "Coba lagi sisa batch TxCore testnet" — persetujuan menjalankan sisa batch preview r514/r515 secara idempoten. Testnet saja, tanpa modal/mainnet/X/submit. Faucet tidak diulang.

## Cek API read-only (15:56–16:04 WIB)

POST `/info` rpc.txflow-testnet.xyz **pulih sebagian, lambat**: clearinghouseState 200 (5,6 dtk, accountValue 999.000000, withdrawable 999, posisi []), approvedAgents 200 (3,9 dtk, agents []), perpMeta 200 (3,5 dtk, BTC-USDC index 1 tick 0.1 szDec 4 maxLev 75), frontendOpenOrders 200 (4,0 dtk, []). l2Book timeout sekali 20 dtk, lalu 200 (3,4 dtk): best bid **46775.9**, timestamp book segar (umur ~detik, bukan stale ~4,65 jam seperti r514/r515). Sesudah batch gagal: clearinghouseState timeout sekali 20 dtk, sisanya 200 dalam 3,5–8,0 dtk, book bid 46833.2 timestamp segar.

## Eksekusi sisa batch

Wallet main `0x05Be1C5853bc827700182eD135E0389d728bf785`, agent `0xAF5b7a74261AAe835e5D50a02de8e55723352D27`, key lokal mode 600 tidak dicetak. Script `r516_batch.py` (adaptasi r515: guard approve dari approvedAgents nyata, guard duplikat cloid dari open orders, log `r516-batch-log.json`).

1. Pre-state: saldo 999, agents [], posisi [], book bid 46782.6/ask 46782.8 umur 26 ms. Faucet di-skip (sudah terdanai).
2. **approveAgent — TIDAK MENDARAT, exchange hang.** POST `/exchange` tidak merespons >6 menit (proses dihentikan), cek sesudahnya approvedAgents []. Satu retry approveAgent yang sama dengan hard deadline 100 dtk juga timeout tanpa respons. Cek akhir 16:06 WIB: agents tetap [].
3. updateLeverage/order/cancel **tidak dieksekusi** — berhenti sesuai preview karena agent belum terotorisasi. Tidak ada order/posisi dibuat.

## Kandidat

**0**, bukan honestly-empty. Exchange hang + info lambat/timeout intermiten adalah observasi ketersediaan testnet, bukan kandidat: belum ada bukti dampak keamanan/dana, sebab (node/antrian/rate-limit egress) tidak terverifikasi, gerbang r237 tidak lolos. Book stale r514/r515 tidak terulang ronde ini (timestamp segar), hipotesis oracle/mark stale belum teruji. Tanpa ✓, tanpa submit/email/tokenSend/TxEVM/mainnet.

## Status akhir + kelanjutan

Saldo 999 testnet USDC, withdrawable 999, posisi [], open orders [], agent belum terotorisasi. Sisa batch tetap sama (approveAgent → verifikasi → leverage 5x cross → order GTC 0,0002 BTC 1% bawah best bid tick 0.1 cloid sentinel-r515-001 → cancel → verifikasi), idempoten, faucet jangan diulang. Belum teruji: seluruh permukaan trading terautentikasi agent (leverage/margin/order/cancel), tokenSend + uji negatif agent-scope (butuh preview baru), isolated margin, rounding ekstrem, mark/oracle stale saat liquidation. Opsi: coba lagi nanti saat exchange merespons, atau parkir TxFlow audit target lain (Minara ~65 menunggu kata).
