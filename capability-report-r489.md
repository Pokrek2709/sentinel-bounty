# Laporan r489 — Reaudit Across (31 Des 2026)

Atas kata user 01:26 WIB "Bisakah
kamu reaudit across?". Clone source
publik across-protocol/contracts pin
1cf673d (19 Des 2026), lab lokal saja,
tanpa tx mainnet/submit/email.
Temuan lama bundleLpFees sudah
ditutup out-of-scope Across; ronde ini
mencari temuan baru berbeda.

Diaudit manual: HubPool (1.066 baris),
SpokePool (1.901), BondToken,
MerkleLib, LpTokenFactory. Fokus:
bypass allowlist/dispute, unprivileged
propose/execute, merkle leaf, slow
fill, relayer refund, LP token,
pause/emergency, upgrade.

Hasil per hipotesis:
- Propose tetap tergerbang allowlist
  ABT (proposer diset sebelum bond
  ditarik); dispute permissionless
  sesuai desain, tidak menciptakan
  proposal; execute butuh leaf+proof
  root usulan allowlisted + liveness.
- Merkle leaf single-hash: encoding
  struct jauh >64 byte, second-
  preimage node internal tidak
  terjangkau.
- Slow fill/refund leaf: proof +
  claimed bitmap + chainId; refund
  terikat saldo awal, deferred aman;
  claimRelayerRefund nol-kan sebelum
  transfer.
- Fill: status Filled diset sebelum
  transfer/callback, nonReentrant,
  eksklusivitas + deadline dicek;
  signature update EIP-712 terikat
  depositId/originChain; V5 terikat
  gateway executor/submitter + witness.
- LP: exchange rate dari reserves,
  donasi dinetralkan sync; mint/burn
  hanya HubPool via factory.
- Admin/pause/emergency/upgrade:
  onlyOwner/onlyAdmin, initializer
  terkunci _disableInitializers.
  Observasi: executeSlowRelayLeaf dan
  executeRelayerRefundLeaf tidak kena
  pauseFills — konsisten fungsi
  dataworker/refund, bukan kandidat.

Kandidat 0, jujur kosong di permukaan
diaudit, tanpa submit/email.

Not checked: adapter chain-specific,
periphery/mintburn/sponsored, V5
gateway sendiri, deployed bytecode
vs pin, duplikat privat.
