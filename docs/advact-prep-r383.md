# advact AG preparation package (round 383, 21 Dec 2026)

Operator word 17:11 WIB: "Siapkan advact AG". Preparation only:
no hunting, no account created for the operator, no email sent, no
report submitted, and no hunting requests to in-scope test assets.
Official public pages were read on 21 Dec 2026:

- GObugfree program index: https://gobugfree.com/programs
- GObugfree researcher page: https://gobugfree.com/for-security-heroes
- GObugfree Terms of Use v1.5: https://gobugfree.com/terms-of-use
- advact policy: https://www.advact.ch/advact/bug-bounty-program-policy

## Verified program facts

The public GObugfree index lists **advact AG Bug Bounty** and says it
covers the **test environments** of two platforms: Winnow (Insights
application + Reporter API receiving reported emails) and Brace
(Cockpit + Board applications + phishing/landing simulation pages).
The detailed GObugfree engagement page is login-gated; its exact
asset list, reward table, rate limit, identification header, and
program-specific rules were therefore **not verified** in this round.
Do not treat the self-hosted policy below as proof of the GObugfree
engagement terms.

advact's own public policy, read in full, states:

- Scope: everything on `194.56.152.0/24`, including
  `test-aware.advact.ch`, `test-dashboard.advact.ch`,
  `test-reporting.asbas.ch`, `test-eml.advact-response.ch`, and
  `test-reporter.stopphishing.ch`, plus `https://advact.ch`.
  Anything not resolving into that network (except advact.ch) is out;
  `support.aware.advact.ch` is explicitly out.
- Safe harbor: activity adhering to the policy is authorized and
  advact commits not to initiate legal action; disclosure to third
  parties may void protection.
- Prohibited: adverse-effect actions, social engineering, spam,
  phishing, denial of service, destroying/corrupting others' data,
  and automated tools generating significant traffic
  (**> 1 request/second**).
- Reward: discretionary CHF 100–1,000 (or USD equivalent), first
  reporter only, same-root-cause reports may be merged, reports and
  communication in German or English. Minor best-practice headers,
  cookie flags, version/TLS issues, theoretical/non-exploitable
  issues, and rate-limit issues without a practical attack do not
  qualify.
- Response: acknowledgement in 5–10 business days, remediation
  target 90–120 days, payment net 30 days after validation/remediation
  confirmation.
- Payment, only two methods: CHF to a **Swiss** bank account, or USD
  via **PayPal**, in the reporter's own name. No other method.
- Contact in the policy: `security@advact.ch`.

GObugfree platform terms add a second, possibly different route:

- Registration requires first/last name, postal address, email,
  telephone, age 18+, and acceptance of platform terms plus each
  program's individual terms.
- Identification level 1 (first name, last name, email) may hunt in
  public programs; only the nickname is visible to customers.
- Identification level 2 is required to submit: date of birth,
  nationality, country of primary residence, verified by video call
  or an external identification provider.
- Payout needs full contact details, full residential address, and an
  **IBAN** in the researcher's name. This is a real blocker to check
  for an Indonesian researcher: the advact policy's PayPal-USD route
  may not be the GObugfree route. Clarify before investing hunting
  time; never send IBAN, identity documents, password, or one-time
  codes in chat.
- Reports go exclusively through the platform form, findings stay
  secret for 90 days after reporting, customer data obtained during
  testing is uploaded to the platform and local copies deleted.
- Platform evaluation target is 10 days for novelty/verifiability;
  reward transfer within 40 days after definite confirmation.
- Automated-tool documentation without additional explanation is
  rejected. AI assistance is **not stated** in the public pages read.

## Operator-only registration package

Only the operator can do these steps; the agent must not register,
verify identity, or hold credentials for the operator.

Prepare privately (do not paste into chat):

1. Legal first/last name exactly as on identity and payout account.
2. Email for the account (the standing bounty reply-to is
   muhammadfaizalazmi@gmail.com; the operator chooses the login email).
3. Telephone number and full postal/residential address.
4. Date of birth, nationality, country of primary residence for
   level-2 verification, plus identity document for the video call or
   external provider if requested.
5. Nickname to show customers.
6. Payout decision: PayPal account in the operator's own name for the
   advact-policy route, and an answer from GObugfree on whether a
   non-IBAN Indonesian payout is possible for the platform route.
7. Short experience statement, truthful and without payout claims,
   e.g. "Independent security researcher. I have submitted
   manually verified reports to Web2, wallet, and smart-contract
   bounty programs and focus on access control, API authorization,
   and email-processing surfaces. I test manually at low rate with
   my own accounts and document reproducible impact."

Exact sequence:

1. Open https://gobugfree.com/for-security-heroes and use **Register**
   (or the Register link on the GObugfree sign-in page).
2. Complete level 1, accept the Terms of Use, and confirm email.
3. Open the advact AG engagement from https://gobugfree.com/programs
   and copy/screenshot for the agent **only** the program scope,
   reward table, testing rules, rate limit, identification-header
   requirement, and submission instructions. No password, session
   cookie, identity document, or payout data.
4. Complete level-2 verification personally if the operator accepts
   the identity disclosure; stop and report back if the flow asks for
   anything beyond the published level-2 data.
5. Ask the payout and AI questions below before hunting, unless the
   logged-in program terms already answer them explicitly.
6. Return with: level reached, exact logged-in scope/rules text, and
   the operator's AI-risk decision. Hunting still needs a separate
   explicit hunting word after those gates are known.

## Draft clarification (not sent)

Subject: advact AG program — AI assistance, testing limits, payout

> Hello,
>
> I am preparing to participate in the advact AG bug bounty program
> and would like to confirm four points before testing:
>
> 1. May I use AI assistance for analysis and report drafting if every
>    test is performed manually by me, every finding is manually
>    reproduced and verified, and no automated scanner traffic is
>    sent? Reports from automated tools without explanation would not
>    be submitted.
> 2. What request-rate limit and researcher-identification header, if
>    any, apply to the GObugfree test environments (Winnow Insights,
>    Reporter API, Brace Cockpit/Board, simulation pages)?
> 3. May I register two test accounts/tenants of my own to verify
>    cross-account authorization boundaries?
> 4. I am resident in Indonesia. The advact policy offers USD via
>    PayPal, while GObugfree mentions IBAN payout. Which payout route
>    applies to a GObugfree submission, and is PayPal possible?
>
> Thank you.

Send only on the operator's explicit word, to an address taken from
the logged-in program page or `security@advact.ch` from the public
policy. This round sent nothing.

## Router and pre-flight

| Gate | State | Evidence |
|---|---|---|
| Capital / fee / deposit | pass | none stated on public pages |
| Safe harbor | pass with route caveat | explicit in advact policy and GObugfree terms, only inside the applicable scope/rules |
| Scope verified | partial | GObugfree surface names public; exact logged-in asset list unverified; self-hosted scope verified separately |
| Account | blocked | operator registration + level-2 identity verification required to submit |
| AI rule | blocked | unstated publicly; clarification or explicit operator risk decision required |
| Automation / rate | partial | advact policy prohibits automated traffic >1 req/s; GObugfree program limit unverified. Plan manual, at most 1 req/s |
| Identification header | unknown | none found publicly; check logged-in terms |
| Payout | blocked until clarified | PayPal USD (advact policy) vs IBAN (GObugfree) |
| Hunting word | not granted | "Siapkan" is preparation, not hunting |

Router verdict: **no-go for hunting today; go for operator
registration and clarification.** Score stays r382 adjusted 44.5,
confidence 0.50, watchlist. Reward remains small (CHF 1,000 max);
the attraction is fresh test-environment surface, not reward size.

## Coverage denominator (0 tested)

Eight groups, all unreachable until the account/AI/payout gates clear;
this is not honestly-empty and earns no checkmark:

1. Winnow Insights authentication, session, tenant and role boundaries.
2. Reporter API email ingestion, sender trust, attachment/header parsing.
3. Brace Cockpit authorization and simulation management.
4. Brace Board authorization, sharing, export and reporting.
5. Phishing/landing simulation tokens, redirects and result recording.
6. advact.ch public web surface (only if the governing route includes it).
7. Other services on the policy network range (only if the governing
   route includes the range; never scan the range).
8. Private duplicates and known-issue status (unreachable by design).

## Manual hypotheses after all gates clear

Each test uses only the operator's own accounts/tenants/data, manual
requests at most 1/second, a same-account control beside every
cross-account attempt, and stops at the smallest proof. No social
engineering, no real phishing, no spam, no denial of service, no
other customer's data.

1. **Cross-tenant IDOR, sibling-first:** object IDs from Insights,
   Cockpit, and Board replayed across the operator's two tenants and
   across sibling applications; falsifier is a uniform 403/404 with
   the owner control succeeding.
2. **Role boundary:** viewer/reporter roles attempting admin-only
   mutations (invite, export, simulation launch, API-key creation)
   through the API after the UI hides them.
3. **Reporter trust:** reported-email sender/header spoofing against
   the operator's own tenant only, checking whether attribution,
   triage state, or notifications can be forged.
4. **Stored XSS via email content:** subject, display name, body, and
   attachment filename rendered in Insights/Cockpit/Board and exports.
5. **Parser abuse, bounded:** malformed MIME, nested archives, and
   oversized-but-small attachments to the operator's own reporter
   address; no resource exhaustion, stop on any degradation.
6. **SSRF surface:** URL preview, webhook, avatar/import fetchers
   pointed only at an operator-controlled listener; no internal
   network probing beyond a single controlled callback proof.
7. **Simulation token integrity:** landing/result tokens for the
   operator's own simulation checked for enumeration, replay,
   cross-simulation reuse, and open redirect after token validation.
8. **Export injection:** CSV/formula and HTML injection through
   operator-owned names, subjects, and report fields in Board exports.
9. **Session/reset flow:** password-reset token reuse/expiry, session
   fixation, and logout invalidation on the operator's own account.
10. **Mass assignment:** profile/tenant update payloads adding role,
    tenant, plan, or verification fields, verified by re-reading the
    operator's own record.

Evidence standard if a hypothesis survives: Track C v2 13-point
checklist, reachable sequence, duplicate check, evidence receipt,
blind falsifier, English report, redacted request/response pairs,
and the platform's exclusivity/secrecy rules. A finding is not
"confirmed" before those gates pass.

## Next step

Operator registers personally and returns the logged-in program
terms, or approves sending the clarification draft first. Either way,
hunting starts only after account + AI decision + payout route +
explicit hunting word are all settled.
