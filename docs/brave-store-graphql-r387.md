# Brave store GraphQL reachability — r387 (2026-12-22)

Operator word 11:20 WIB: verify live whether the Keystone GraphQL
API behind `brave/store-brave-com` @ `a315638` is internet-facing,
closing the open allowAll question from r386 (`api/schema.ts:23,232,250`:
list access `allowAll` for User, ProcessedOrder, ShippingDataKey).
Manual requests only, ~1 req/s, no scanner/fuzzer, no PII touched.

## Source facts

- README architecture: "this API is not publicly available, and is
  restricted to requests coming from the `storefront` service."
  Storefront calls `${API_URL}/api/graphql` server-side from a
  private env var (`src/lib/graphql/sdk.js:6`).
- Production storefront `store.brave.com`, staging
  `store.bravesoftware.com` (README branch-promotion diagram);
  both domains in HackerOne Brave scope.

## Live requests (unauthenticated, 2026-12-22 ~11:22 WIB)

1. `GET https://store.brave.com/` → 200 text/html (storefront).
2. `POST https://store.brave.com/api/graphql` `{"query":"{__typename}"}`
   → 404 text/html (storefront 404 page, no GraphQL).
3. `GET https://store.brave.com/api/graphql` → 404 text/html.
4. `GET https://store.bravesoftware.com/` → 401 (staging gated).
5. `POST https://store.bravesoftware.com/api/graphql`
   `{"query":"{__typename}"}` → 401.

No list query was sent: reachability was disproven at the
`__typename` step, so no count/id probe and no PII surface touched.

## Verdict

GraphQL API is not reachable through either storefront host,
consistent with the README restriction to the storefront service.
The allowAll observation therefore stays below the r237 gate:
reachable-sequence fails on live evidence, not just deployment
assumption. 0 candidates, no draft, no submit. Residual unknown:
a separately-hosted API origin not named in public source/docs was
not enumerated (that would be scanning, out of method); private
duplicate status unknowable. Brave program as a whole remains
without checkmark.

Metrics unchanged: recall 154/154, FP 12, suite 4,151,
crossref 8/8, curriculum 8/8.
