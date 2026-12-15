<!-- Fixture: a complete draft that MUST pass the pre-draft gate.
     Synthetic example, not a real finding. -->

# Stale price accepted in `liquidate()` after oracle update

Verdict: confirmed

## Reachable sequence

Precondition / initial state: vault holds collateral, oracle
price P0 recorded, no liquidation pending.

1. Attacker calls `updatePrice()` with a stale signed payload;
   no freshness check at `contracts/Oracle.sol:88`.
2. The stale price is stored at `contracts/Oracle.sol:104`.
3. Attacker calls `liquidate()`; it reads the stored price at
   `contracts/Vault.sol:210` and seizes collateral at the stale
   valuation, `contracts/Vault.sol:226`.

## References

Duplicate check, 2026-12-15: Certora audit report Jun 2025
(certora-core-2025-06.pdf) and OtterSec audit report Oct 2024
read in full; search terms: "stale price", "liquidate",
"freshness". Result: no prior report of this flaw; zero hits
for the freshness term in both reports.

## Not checked

Deployed bytecode against this source.
