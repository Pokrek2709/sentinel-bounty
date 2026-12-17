# Sentinel r317 — Intmax V3 core ZK (pendalaman)

Tanggal: 18 Des 2026. Pool $21.000, deadline program 20 Des 2026 23:00 UTC, tanpa KYC (konteks parent/r314). Tanpa modal/submit/fee/login/transaksi/scanner/X/hunting live. Sweep/PoC **0 invokasi**; circuit PoC tidak dijalankan (kebutuhan RAM besar). Tidak commit/push.

## Pin dan metode

- `intmax3-zkp`: `8a126b9584c7ec010b18515eb5615dba8fa643f4` — HEAD checkout lokal terverifikasi persis.
- Verifier `intmax-plonky2`: `47cd45fddb4e9d25989b28e4241029f4f9d22f32` — HEAD checkout lokal terverifikasi persis; gitlink submodule di repo zkp juga menunjuk pin ini.
- Clone sparse teks berhasil (bukan raw/API): zkp `doc`, `src/circuits`, `src/regev` + konteks import `src/common|utils|ethereum_types|falcon_sig|poseidon_sig|wrapper_config|bin`; plonky2 sparse `mle`. Review teks manual saja, tanpa eksekusi kode target.
- Scope: `src/circuits` Plonky2 (balance/channel/validity/withdraw + witness generators, test-only excluded), `src/regev/transfer_stark.rs`, `mle/contracts/src` `PinnedMleVerifierV2`/`MleVerifierV2` + imports + generated constants. Gadget konteks import di luar scope eksplisit dibaca hanya untuk memahami binding.
- Duplicate-check: `doc/audit` internal (`final-audit-092026`, `audit-status-2026-10-20`, `circuit-contract-inventory-and-gaps`, `lean-current-safety`, `plonky3-regev-review-2026-10-16`) + ringkasan KI-01..14 dari r314 (KI tidak ada di repo; grep `KI-` kosong).

## File/baris dibaca (observed)

- Circuits: total `src/circuits/**/*.rs` 43.428 baris termasuk test inline; 67 file. Dibaca penuh/sebagian besar badan non-test: balance (`balance_circuit` 240 penuh, `switch_board:1-430`, `spend:1-430`, `tx_settlement:1-400`, `send_tx:120-380`, `receive_transfer:360-660`, `update_private_state:1-200`; `receive_deposit` hanya grep binding), channel (`close:91-171,455-1010`, `close_pis:1-285`, `cancel_close:240-530`, `withdrawal_claim:300-640`, `decryption_gadget:1-700`, `post_close_claim:359-640`, `late_incoming:1-360` penuh non-test, `late_deposit:1-230`, `close_asset_backing:442-720`; `state_update_verifier` 4.096 hanya grep, `h1_gadget`/`e2e_flow` belum penuh), validity (`validity_circuit:1-420`, `block_step:380-900`, `deposit_step:150-420`, `channel_reg_step:1-120,260-620`, `update_channel_tree:960-1450`+grep), withdraw (`single_withdrawal:380-620`, `withdrawal_step:280-520`, `withdrawal_circuit:120-233`), witness (grep struktur + `block_witness_generator:1-220,640-830`).
- Regev: `transfer_stark.rs` 5.379 baris; dibaca module docs/domain/layout `:1-345`, trace/PV/witness-check/prove-verify plumbing `:676-1150`, decryption-core docs+layout `:1387-1503`, lookup specs + `eval_decryption_core`/`eval_refresh_encryption` `:1596-1957`, `eval_decrypted_dual_key` + AIR/witness builders `:1957-2444`, E-3/refresh prove-verify `:2444-2744`, decrypted send/update prove-verify `:2744-3100`. Sisa file mayoritas test/adversarial module tidak dihitung sebagai bukti.
- MLE verifier: `PinnedMleVerifierV2.sol` 350 penuh, `MleVerifierV2.sol` 1.203 penuh, `CanonicalWhirProfileV2` 47 + `PoseidonPublicInputsHash` 14 + generated `WhirProfilesV2` 12 + `MleWhirV2` 101 + `CircuitConfigV2` 137 penuh; `TranscriptV2` 415 / `CompactMleProofV2` 279 / errors/EqPoly/Goldilocks/PackedClaimLib dibaca via struktur fungsi+grep acceptance (output gabungan terpotong, fungsi kunci terverifikasi); imports inti dipetakan via grep fungsi/revert: `OuterLogupExt3Verifier` 1.422, `PackedClaimExt3` 405, `Plonky2GateEvaluatorExt3` 1.182, `SpongefishWhirVerify` 1.579 (termasuk `_verifyPow`, exact transcript/hint consumption, `return true` hanya di akhir). Legacy V1 di luar scope V2 tidak diaudit.
- Audit internal: audit-status 93 penuh, plonky3-regev-review 144 penuh, final-audit 688 heading/grep+kesimpulan, inventory-gaps 1.445 heading+§14, lean 282 (120 pertama).
- Heuristik teks circuits: register_public_inputs 39, add_virtual_target 60, add_virtual_bool 27, assert_bool 2, range_check/split_le 113, connect 181, is_equal/assert 44, select 50, conditional 124, verify_proof in-circuit 24.

## Denominator coverage

7 aset × 8 domain = **56 sel**: balance, channel, validity, withdraw, witness generators, regev transfer_stark, MLE verifier core × underconstrained-witness, public-input-binding, nullifier-replay, range-checks, selector-boolean, transcript-fiat-shamir, verifier-acceptance, arithmetic-overflow-wrap.

Hasil: **44 tested-negative, 12 unreachable, 0 positive**. Detail per sel + evidence file:baris di `coverage-r317.json` (JSON tervalidasi parse; hitungan status = denominator).

Unreachable jujur: transcript internal Plonky2 framework untuk 4 aset circuit (config teramati, framework di luar file scope), verifier-acceptance channel (`state_update_verifier` badan native belum penuh), dan 7 sel witness generators (generator bukan verifier/definisi PI; badan utama belum penuh). Tidak ada inflasi tested-negative untuk sel-sel itu.

## Temuan kunci per aset (tested-negative, observed)

- **Balance**: switch one-hot + conditional-verify; vd bebas pada kasus initial/siklik dibebankan ke konsumen akhir (`check_cyclic_proof_verifier_data`/connect vd ke konstanta — pola terdokumentasi in-code); spend Merkle berurutan, U256 sub/add carry/borrow akhir connect 0; `is_valid` diekspos PI lalu diassert di receive/diselect di send; nullifier receive mengikat nonce sender; recipient tag kanonis.
- **Channel**: close/cancel unary monoton, member_count≥2 in-circuit, registry distinct aktif, H1/IMCH/IMCL/IMCS/TFD recompute connect PI, Falcon agg VK konstan; withdrawal-claim slot inclusion + decryption gadget (ternary/CBD/κ/<q/digit/noise tepat [0,Δ)/carry final 0) + nullifier IMW2 leaf-bound; late-incoming binding q[57]==3/tx_leaf==aux_data/amount limb; backing memaksa registry+amount inaktif nol dan membuktikan asset root tanpa leaf tak terdaftar.
- **Validity**: agg-list gated nilai terhitung bukan flag prover (fix C1 in-code); block/deposit/reg pola siklik dengan initial terekspos PI dan diikat parent; reg delegate_count=0, member_count∈[2,MAX], padding nol; update_channel_tree nonce==leaf index anti-replay, class/root rules, slot penanda signer aktif.
- **Withdraw**: single inclusion sent-tx index nonce + recipient kanonis + nullifier nonce-bound; step satu public_state tetap sepanjang chain; final PI hash + ext commitment + block number.
- **Regev live**: E-1/E-2 witnessed retired/test-only (degenerate pk `(0, Δ·1)`); live decrypted/refresh/withdraw-claim membuka `before` via decryption core dengan key binding `a·s+e_pk=b+(z^n+1)k_pk`; verifier rebuild PV sendiri termasuk domain word pertama + amount/token, cek shape sebelum `verify_batch`, lalu `check_published_evals` posisional; digit uniqueness mod q dan conservation carry anti-underflow; hiding config wajib, level Production dipilih verifier (Test tidak aman, hanya test call-site teramati).
- **MLE verifier**: ini menutup remainder terbesar r314. Pinned adapter: config immutable code-store, digest WHIR+circuit dicek constructor, evaluation points prover-derived ditolak, chain guard; PI compact dibaca hanya setelah core accept; fraud verdict hanya exact `InvalidMleProof()` mengconvict (starved/unevaluable non-convicting, klasifikasi Invalid sebelum starvation). Core: config digest pinned, compact grammar exact (magic/version/width/digest/root/caps/exact consumption/canonical limb <p), transcript absorb order statement→schema→config→WHIR ids→roots→challenges→claims→index, outer sumchecks + packed fold mask `0x1f` + WHIR bound (PoW threshold, generated `WHIR_POW_BITS_V2=28`, security 105) + Poseidon PI hash + gate terminal `eq(tau,point)·gateEvaluation==finalClaim`; `return true` hanya setelah seluruh pipeline, kegagalan proof/config/chain dibedakan error-nya.

## Kandidat dan nasib di gerbang/duplicate

Tidak ada kandidat lolos pre-draft; tidak ada yang disebut confirmed; receipt/POE tidak dibuat karena falsifier/duplicate/reachable-sequence gugur lebih dulu dan PoC circuit tidak dijalankan.

1. **Close: registry/amount posisi inaktif tidak dipaksa nol** — falsifier: backing circuit memaksa nol inaktif + TFD harus cocok L1 (materializer re-hash amounts ke TFD terverifikasi, r314) + H1/TFD ditandatangani. Gugur cross-circuit.
2. **`member_pk_g` PI bebas di withdrawal-claim** — komentar B-2 eksplisit informasional; nullifier memakai pk_digest leaf-bound, bukan PI bebas. Gugur bila L1 tidak memercayainya sebagai kunci nullifier (konsisten r314 registry-bound); dicatat observasi integrasi.
3. **Regev pk lemah (a kecil/sparse) → s alternatif/plaintext alternatif** — key binding hanya `b−a·s` kecil CBD; registrasi hanya ikat digest pk. Ini persis tracking final-audit 5.1/G.1 (high, key material saat opening) + bergantung validasi co-signer. Duplikat/known, bukan temuan baru.
4. **aux_data = tx_leaf_hash ditegakkan off-circuit co-sign** — KI-05 verbatim. Duplikat.
5. **delegate_count hanya terikat H1, floor di L1** — KI-02. Duplikat.
6. **Deterministic member Falcon keys `seed(channel_id,slot)` pub di build produksi** — jalur produksi public-only + `holds_local_signing_keys` + snapshot menolak kunci lokal; fixture/test by design, scope test-only excluded. Observasi hardening saja.
7. **Genesis seeding siklik / initial state bebas** — initial terekspos PI dan diikat parent/eksternal vs finalized on-chain; vd bebas switch/initial wajib dicek konsumen akhir (pola siklik terdokumentasi). Reachable-sequence tanpa konsumen yang lalai tidak terbukti. Gugur.
8. **Post-close claim tanpa unpaid-entitlement proof** — inventory G2, path disabled di manager. Known/disabled, bukan temuan baru.
9. **Distinctness pk_g validity bergantung root registrasi + validasi L1** — close/cancel membuktikan distinctness sendiri; terkait KI-06 consent/registrasi. Duplikat/known.
10. **`remove_3bits` pada PI hash withdraw** — wilayah KI-12 Merkle domain separation/Poseidon asymmetry; tanpa bukti beda dari KI-12 tidak diklaim baru.
11. **Late-deposit amount limb atas tak dibatasi circuit** — kontrak menolak nonzero di atas u64 (r314 materializer). Gugur cross-layer.
12. **Token_index Regev alias mod q** — komentar TM-6 + guard registry resolution H1 kedua sisi sebelum rebuild statement. Gugur; indeks registry kecil < q.
13. **MLE fraud-verdict gas steering / starved vs invalid** — residu KI-11; klasifikasi exact InvalidMleProof sebelum starvation sudah diperbaiki in-code (review 2026-10-16). Duplikat/known.

## Observasi

- Kualitas constraint in-circuit tinggi dan banyak fix audit internal terdokumentasi in-code (C1, H1, F-WD-2, WDR-CRIT-001, TM-6, F2-A/B/C); area risiko tersisa menurut dokumen sendiri: key material saat opening (5.1), aux data inter-channel (5.2), consent registrasi (5.3), delegate ceiling/one-tx truncation/late cursor (KI-02), zero-amount credit/cell (KI-03), MMCS N>2 (KI-04, tidak terinstansiasi), docs drift (KI-10).
- Perubahan pasca-review internal (Sep–Okt 2026) sampai pin Des 2026, terutama verifier PoW 28-bit/gas rewrite Nov, adalah permukaan yang paling layak dipantau koordinator bila ada ronde lanjutan dengan PoC runnable.
- `state_update_verifier.rs` (native, 4.096 baris) dan `h1_gadget.rs` adalah celah baca terbesar di sisi channel; keduanya alasan sel verifier-acceptance channel unreachable, bukan tested-negative.

## Batas jujur

- Review teks manual saja; sweep detektor 0 invokasi, PoC 0, tidak ada eksekusi kode target, tidak ada bukti runnable. Karena PoC runnable wajib per laporan program dan fee submit tidak diketahui, submit apa pun tetap butuh kata user (di luar tugas ini).
- Transcript/lookup/FRI internal framework Plonky2/Plonky3 vendored tidak diaudit penuh; yang diaudit adalah pemakaian, config, PV/absorb order, dan acceptance di file scope.
- Gadget konteks (`src/common|utils|ethereum_types|falcon_sig|poseidon_sig`) dan imports transitif MLE dibaca sebagai konteks; legacy MLE V1, BlobKZG math, dan slice Solidity r314 di luar denominator r317.
- Test state internal repo (forge/Rust/Regev timing) adalah klaim mereka, bukan verifikasi kita.

## Verdict

**Honestly empty** untuk Critical/High/Medium baru pada core ZK di pin ini: 56 sel (44 tested-negative, 12 unreachable, 0 positive), 13 kandidat gugur di falsifier/duplicate/reachable-sequence, tidak ada confirmed. Remainder jujur: `state_update_verifier`+`h1_gadget` badan penuh, transcript framework vendored, dan PoC runnable bila koordinator/user memerintahkan ronde eksekusi terpisah.
