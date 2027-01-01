# Laporan r513 — Recon + audit permukaan publik TxFlow (1 Jan 2027)

Atas kata user 15:51 WIB "Parkir OrbChain dulu, audit target lain". OrbChain diparkir tanpa ✓ (Turnstile gagal lagi takeover manual 1 Jan 15:51 WIB; hunting 2 akun hanya via API key dari perangkat user, belum diberikan). Target: TxFlow, skor tertinggi berikutnya yang belum disentuh. Tanpa akun/tx/submit/email/mainnet testing. Kandidat **0**, bukan honestly-empty, tanpa ✓.

## Recon resmi (docs.txflow.com/resources/bug-bounty, dicek 1 Jan 2027)

- Reward: Critical s/d 150.000 USDC, High 30.000, Medium 10.000 (maksimum, diskresi TxFlow; testnet-only bisa lebih rendah). Submit email security@txflow.com, wajib penjelasan + dampak + langkah reproduksi + PoC; first valid report menang; known/internal/audit-disclosed tidak eligible.
- Scope: TxFlow Mainnet (loss of funds, unauthorized state transition, incorrect matching/liquidation/settlement, node/API outage, state divergence, logical error TxFlow Core), TxFlow Testnet + TxEVM testnet chain 25110 (EVM execution, JSON-RPC incl. access check `eth_sendRawTransaction`, CoreRead precompiles markPx/oraclePx/l1BlockNumber/bbo, TxCore↔TxEVM transfers, gas USDC), bridge Arbitrum `0xcDE3F99bCB4c91e19124e41730489EAeFEc24565`. Out: user/third-party contracts (incl. Uniswap v4 predeploy) kecuali mengarah langsung ke vuln TxEVM, CoreWriter coming-soon, parameter gas subject-to-change tanpa dampak keamanan, fitur eksperimental testnet lain.
- Prohibited: testing Mainnet/production, phishing/social engineering, extended/large-scale DDoS, third-party testing, disclosure sebelum fix+otorisasi. Safe harbor: "will not pursue legal action over security research conducted in good faith and in compliance with this program" — eksplisit tapi terikat kepatuhan program.
- AI/automated: tidak dinyatakan. Fee submit: tidak dinyatakan (email langsung, tanpa platform). KYC/KYB + sanctions screening + metode payout yang ditunjuk TxFlow wajib untuk payout.
- Source: node/API/frontend TIDAK publik, tidak ada repo resmi di Official Links (website/docs/X/Discord/Telegram/app saja); repo/npm/PyPI bernama TxFlow bukan milik mereka kecuali terdaftar resmi. Bridge diaudit OpenZeppelin; temuan audit termasuk M-01 `updateValidatorSet` replay yang belum ter-patch di bytecode Arbitrum dinyatakan known/accepted dan tidak reward-eligible — jangan laporkan ulang.

## Gerbang akses r511

- Rute login: tidak ada akun email; app.txflow.com wallet-connect (403 dari egress VM ronde ini), testnet playground membuat throwaway key di browser + faucet `POST /request-fund` rpc.txflow-testnet.xyz. Tidak ada verifikasi email/kedaluwarsa.
- TxCore testnet: faucet gratis tanpa equity dinyatakan di Try Testnet; write ditandatangani lokal EIP-712/agent key, tanpa API key.
- TxEVM write: GERBANG MODAL — `eth_sendRawTransaction` hanya untuk alamat dengan ≥$100 total equity TxFlow mainnet ATAU whitelisted (minta via Discord resmi discord.gg/txflow); plus spot USDC testnet untuk gas (faucet→tokenSend perp→spot) dan akun TxCore di alamat penerima untuk kredit balik. Read methods terbuka.
- Base API aktual dari bukti: TxCore testnet `https://rpc.txflow-testnet.xyz` (`POST /info` unauthenticated terbukti 200 perpMeta ronde ini, header x-api-version 2026-08-16), TxEVM RPC `https://testnet-api.txflow-testnet.xyz/evm` (403 Access Denied dari egress VM ronde ini, semua method read), explorer `https://scanner.txflow-testnet.xyz` API v2 terbukti 200. Chain: TxCore testnet 2511, TxEVM 25110, mainnet 869 (tidak disentuh).

## Audit permukaan terjangkau

- Docs TxEVM overview/contracts/gas + bounty + audits + official-links dibaca penuh; drift dari r506: syarat akses tx TxEVM kini terverifikasi ($100 mainnet equity/whitelist) — sebelumnya "belum diverifikasi".
- Explorer testnet hidup: total_blocks 12.160.474, total_transactions 33.622.653, total_addresses 1.844, avg block 273 ms (stats 1 Jan 2027 ~15:53 WIB). txUSDC `0x2100…0001` is_contract+verified, system address `0x2000…0001` dan precompiles 0x806/0x809 bukan kontrak (sesuai desain genesis/precompile), PoolManager verified, Multicall3 kontrak belum verified di explorer.
- Source terverifikasi TxFlowSpotERC20 (compiler 0.8.28, fully verified 25 Nov 2026, SHA-256 source `1705cadc6c61c094cc6841058f8cc5509fbebe24c06580add317c3e42e9d4191`, 3.758 byte) audit lokal: ERC-20 standar, tanpa mint/burn/owner/pause, transferFrom allowance checked (infinite tidak dikurangi), _transfer balance checked + credit checked anti-overflow, to-zero revert. Supply penuh di system address genesis; kredit Core→EVM ditulis node langsung ke slot _balances. Tidak ada kandidat. Catatan desain: kontrak mengizinkan transfer berapa pun ke system address sedangkan docs minimum EVM→Core 1 USDC — perilaku kredit dust di sisi node belum teruji (butuh tx, tergerbang akses), bukan kandidat.
- TxCore testnet info API read-only: perpMeta 200 universe BTC/ETH dst. Tidak ada pengujian write/order/faucet ronde ini (tanpa kata hunting testnet + wallet agent khusus).

## Kebutuhan hunting (untuk user)

1. Keputusan risiko AI (tidak dinyatakan) + KYC/KYB payout.
2. Jalur tanpa modal A — TxCore testnet: wallet testnet agent khusus (key lokal mode 600, preview+konfirmasi per tx seperti pola Creek) + faucet gratis; uji order/margin/liquidation/tokenSend/agent-key di testnet saja.
3. Jalur TxEVM: whitelist Discord resmi (gratis, langkah user) ATAU $100 equity mainnet — yang kedua bermodal, di-skip sesuai aturan user; tanpa whitelist permukaan write TxEVM (deploy, CoreRead dari kontrak, transfer dua arah, gas bypass, access-check bypass) belum teruji.
4. Tanpa akun email/store/org; link resmi: docs.txflow.com/resources/bug-bounty, discord.gg/txflow untuk whitelist.

## Belum teruji

Seluruh write path TxCore testnet (order matching/margin/liquidation/tokenSend/approveAgent), TxEVM execution/CoreRead/transfers/gas/access-check, JSON-RPC admission, bridge Arbitrum di luar temuan audit known, frontend app. Skor ~46,75 dipertahankan, turun bila whitelist ditolak karena permukaan bernilai tergerbang modal.
