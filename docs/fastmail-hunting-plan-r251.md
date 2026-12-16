# Fastmail hunting plan (round 251, 16 Dec 2026) — preparation + public recon only

Preparation round on the user word 16 Dec 2026 14:23 WIB ("Mulai
fastmail"), after Ticko was parked following two empty testnet
sessions (r249–r250) and Betterteam was skipped by the user.
**No hunting ran:** no account, no sign-in, no probing, no scanner,
no email. This round re-verified the official program page live,
read the public hall of fame as the duplicate/known-issue map, and
mapped the manual test order so the first session can start as soon
as the user provides trial accounts.

## Official verification (re-read live 16 Dec 2026 ~14:23 WIB)

Source: `https://www.fastmail.com/bug-bounty/` and
`https://www.fastmail.com/bug-bounty/hall-of-fame/`, both crawled
2026-12-16 07:23 UTC; trial terms from
`https://www.fastmail.help/hc/en-us/articles/1500000277442-Trial-accounts`
and plan surface from `https://www.fastmail.com/pricing/`, crawled
07:24 UTC. Facts confirmed, unchanged in substance from the
15 Dec verification:

- Submit by email to **security@fastmailteam.com**. One problem per
  report; four problems means four emails. Subject names the
  problem in a few words (example given: "Script in contact name
  runs when contact is opened"); subjects like "Critical
  vulnerability found in Fastmail" are explicitly unwanted.
- Body format is strict and enforced: exactly four short bullets —
  **If** a user/attacker is in some situation, **and** they do
  something, **then** something should happen, **but instead**
  something else happens. The bullets must name the specific
  Fastmail parts involved (screens/menu items/settings such as
  *Settings → Privacy & Security*, or protocol + command such as a
  JMAP `Email/set` call or an IMAP `APPEND`); a report that could
  describe any email provider is not enough. Nothing else goes in
  the body — in particular **no severity rating or CVSS score**;
  Fastmail assesses severity itself. PoC, request/response
  captures, screenshots, source analysis, or a longer write-up go
  as **attachments**, never in the body. A report that does not
  follow the format is closed with a note saying what was missing,
  and a corrected report is welcome.
- Response expectations stated on the page: all reports read
  within 24 hours; up to 10 business days before a reply, because
  senior staff personally investigate.
- Responsible disclosure / safe harbor, brief but explicit:
  researchers must maintain the integrity of users' data, avoid
  violating privacy or degrading the service, and give reasonable
  time to fix before going public; in return Fastmail promises to
  investigate promptly and **not take legal action** against the
  researcher.
- Bounty qualification, all required: follow the disclosure
  policy; report to Fastmail first and allow reasonable fix time;
  be the **first** reporter; use the report format; test only with
  a test account (a free trial is fine) or an account the
  researcher controls — never interact with other accounts without
  the owner's consent, and the security team cannot help acquire
  or activate a trial account; and find a bug that **gives access
  to another user's private data or enables access to a system
  running Fastmail infrastructure**. That last clause is the whole
  scope: there is no host list, the qualifying-impact test is the
  scope.
- Valid vulnerability types named as examples: authentication or
  session management issues; XSS **only on `*.fastmail.com`** (e.g.
  `app.fastmail.com`), explicitly not on `user.fm` or
  `fastmailusercontent.com`; CSRF/XSRF; remote code execution;
  privilege escalation.
- Reward: minimum **US$100**, maximum **$5,000**, exact value at
  Fastmail's sole discretion (severity, number of users affected,
  etc.). Paid via PayPal or WISE; taxes/fees are the recipient's.
  Full credit in any public postmortem after the fix.
- Specific exclusions (reported regularly, stated up front as not
  bugs): email spoofing (arbitrary From, SPF allowing arbitrary
  hosts, non-enforcing DMARC are by design; the actual sender is
  tracked in a separate header); CSV/Excel macro injection via
  address-book export; per-event "privacy"/"hideAttendees"
  property enforcement (not supported, not exposed in the UI).
- General exclusions: denial of service and social engineering
  (must not be attempted at all); exceedingly unlikely user
  interaction or browser-extension insecurities; brute-force login
  attempts; XSS on `user.fm` / `fastmailusercontent.com` (separate
  security domains hosting potentially unsafe user content; user
  websites redirect there); sites associated with Fastmail but not
  run by Fastmail (e.g. `www.fastmailfbl.com` — reports are passed
  on, no bounty); username enumeration; unpatched/outdated/rare
  browsers or client software; software/version/path "leakage"
  (Fastmail is public about what it runs).
- Not stated on the official page: automated/AI rules, a deadline,
  enrollment, a fee or deposit, KYC, or a provided test account.
  The absence of an automated/AI statement is not permission for
  scanners: the qualifying-impact scope, the other-accounts
  prohibition, and the brute-force/DoS bans bound the method to
  manual testing on own accounts regardless.

## Trial-account facts (official help page, read live)

- Trial is free at signup, lasts **up to 30 days**, no credit card
  required. Fastmail may ask for a mobile number and send an SMS
  verification code to prevent spam abuse.
- Trial limits that shape the test plan: maximum five email
  addresses (cannot be deleted or changed); only the first five
  users in the account are active, later users stay inactive until
  paid; sending capped at 120 messages/day; plan cannot be changed
  during trial; trial accounts **cannot create websites, forwarding
  rules, or custom Sieve rules, and are not permitted to share
  files**; users not verified via SMS cannot download mail via
  IMAP/POP and cannot see the contents of certain emails in the
  web interface; some features stay locked until SMS verification,
  and in rarer cases until payment.
- Consequence: a bare unverified trial covers the web app surface
  (mail/calendar/contacts/settings) but not IMAP/POP download,
  file sharing, forwarding/Sieve, or websites. SMS verification by
  the user unlocks the protocol surfaces; a paid plan unlocks the
  rest. Which surfaces are in play therefore depends on what the
  user provisions, and the plan below is ordered web-first.
- Plan surface from the pricing page: every plan includes Email,
  Calendar, Contacts, Files; Masked Email; custom domains and many
  addresses; shared calendars; admin tools for additional users;
  JMAP underneath; third-party app access (IMAP/CalDAV/CardDAV via
  app passwords) except Basic plans, which are Fastmail-apps-only.
  Individual is $6/month ($60/year); Duo $10 ($96/year, 2 users);
  Family $14 ($132/year, up to 6); business Basic $4/user/month,
  Standard $6, Professional $10. No purchase is needed or planned
  for the first session; prices are recorded only so a later
  paid-surface decision has the numbers.

## Hall of fame as duplicate map (read live 16 Dec 2026)

The 2026 hall of fame lists **34 paid reports totalling $24,850**
by direct summation of the live table (the 15 Dec note of 33
entries / $24,750 is superseded; one $100 entry has landed since).
The program has paid every year since 2014; it is mature and the
hit rate for generic classes is low. The 2026 entries are the
practical duplicate map — a candidate in one of these exact shapes
is presumed duplicate until the difference is proven:

- Top of the range is infrastructure/protocol depth, not web UI:
  read access to server files $5,000; missing calendar ACL checks
  + Cyrus memory mismanagement $3,750; attachment preview sandbox
  RCE $3,000; Android app credentials, CSS sanitisation bypasses,
  OAuth redirect-URI verification bypass, and object prototype
  pollution $2,000 each.
- The $100–$850 band is dominated by mail-authentication and
  content-sanitisation edges: multiple image-blocking bypasses
  $850; XSS on `autodiscover.fastmail.com` $500; email
  authentication bypass $400; step-up authentication bypass $250
  (plus a $100 auto-bcc-only variant); external credential
  mismanagement, identity verification bypass, internal metrics
  leak, ARC/Authentication-Results forgery (three separate
  entries), reauthentication bypasses, attachment-preview sandbox
  blind SSRF $200 each; DMARC enforcement bypass $150 twice;
  authentication-header metadata forgery, external link protection
  bypass (three entries), BIMI validation, trial-abuse prevention
  bypass (twice), quoted-reply CSS containment bypass, phishing
  link warning bypass, image blocking bypass, DMARC evaluation
  bypass, user-id leak on reply, API token revocation delay $100
  each.
- Reading for test design: (1) sanitisation of attacker-controlled
  mail content (CSS, images, links, quoted replies) is the most
  repeatedly paid web class, and each bypass variant pays again —
  but only when it crosses into another user's data or script
  execution on `*.fastmail.com`; (2) step-up/reauthentication and
  token-revocation timing are live classes with recent payouts;
  (3) calendar/contacts ACL and sharing checks have paid at the
  top ($3,750) and historically ($500 shared-calendar link, $500
  CalDAV ACL); (4) mail-auth header handling (ARC/DMARC/BIMI/
  Authentication-Results) pays small and often, and is testable
  between two own accounts plus an external sender the researcher
  controls; (5) generic XSS/CSRF/session findings with no
  cross-user impact do not meet the qualifying-impact test and
  are not worth session time.

## Public surface map (in-scope by the qualifying-impact test)

No probing was done; this is the documented surface a manual
session would touch, all on own trial accounts:

- Web app `app.fastmail.com`: mail (reading attacker-controlled
  HTML/CSS/images/links, attachment preview), calendar (sharing,
  invites, ACL), contacts (address books, sharing, import/export),
  files (sharing — paid only), notes, settings (identities,
  aliases, Masked Email, rules/Sieve — paid only, app passwords
  and API tokens, 2FA/step-up, sessions, recovery).
- Protocols (SMS-verified trial or paid): JMAP, IMAP, POP, SMTP
  submission, CalDAV (`caldav.fastmail.com`), CardDAV
  (`carddav.fastmail.com`), each with scoped app passwords
  (Mail / Mail+Contacts+Calendars) — scope enforcement between
  app-password levels is itself a testable boundary.
- Multi-user surface: a trial account can hold up to five active
  users, so sibling/ACL tests can run **inside one trial account**
  (admin vs member, shared calendars/contacts/folders) without a
  second signup; a second independent trial account is still the
  cleaner control for cross-account claims.
- Explicitly out: `user.fm`, `fastmailusercontent.com`, user
  websites, `www.fastmailfbl.com`, spoofing/DMARC-policy reports,
  CSV macro injection, username enumeration, brute force, DoS,
  social engineering.

## Test order once accounts exist (manual, own accounts only)

1. **Cross-user ACL / sibling authorization** (highest historical
   value): two users in one trial account plus, if available, a
   second trial account. Shared calendar/contact/folder ACL edges:
   read/write beyond the granted level, revoked-share access
   persistence, invite/attendee data exposure, admin-vs-member
   privilege edges in user management. Control: same object with
   no share must be invisible; stop at first proof with own data.
2. **Mail-content sanitisation**: send crafted mail between own
   accounts (HTML/CSS in body, quoted reply, contact name,
   calendar invite fields, attachment names/preview) and check
   rendering on `app.fastmail.com` for script execution or
   containment escape. Marker-only payloads, own accounts both
   ends; a result confined to `user.fm`/
   `fastmailusercontent.com` is out of scope and stops there.
3. **Step-up authentication and session/token lifecycle**: which
   sensitive settings actions demand reauthentication, whether
   step-up state leaks across actions/tabs, app-password/API-token
   scope enforcement (mail-only token against calendar/contacts),
   revocation delay for tokens and sessions, 2FA recovery edges.
   No brute force; single-account state checks only.
4. **Mail-auth header handling**: ARC/DMARC/BIMI/
   Authentication-Results display and filtering decisions on mail
   sent from an external address the researcher controls into the
   trial account, checking for forgery that changes what the UI
   asserts about the sender. Spoofing-policy observations are
   excluded by the program and are not candidates.
5. **CSRF on state-changing settings** and **attachment preview**
   boundaries, only where a cross-user impact story exists;
   self-only effects do not qualify and are recorded as killed.
6. **Protocol ACL** (only if SMS-verified/paid): CalDAV/CardDAV
   principal and shared-collection access with own credentials,
   JMAP method-level authorization between the two own users,
   IMAP shared-folder ACL. Same stop-at-first-proof rule.

Stop conditions: any step needing another person's account or
data, brute force, load/DoS, social engineering, or content on
the excluded domains; any candidate whose impact stays inside
the researcher's own account (does not meet the qualifying test).
Evidence per candidate: the four-bullet statement drafted first,
then attachment-grade proof (request/response or screenshot with
own marker data), the control that kills the innocent
explanation, and the hall-of-fame duplicate check by name.
No email is sent without the user's word; the format gate above
is applied before any draft is called ready.

## What is needed from the user

1. **One Fastmail trial account** created by the user (free, up to
   30 days, no card): signup may ask for a mobile number for SMS
   verification. SMS verification is strongly preferred — without
   it IMAP/POP download and some mail contents stay locked.
2. **Ideally a second identity for sibling tests**: either a
   second user inside the same trial account (up to five active
   trial users, no second signup) or a second independent trial
   account. The in-account second user is enough to start.
3. Sign-in path for the session (the user signs in; no password
   in chat), and acceptance that payout, if any, is PayPal/WISE
   at Fastmail's discretion with no KYC stated on the page.
4. Optional later decision, only if a candidate needs it: a paid
   plan ($6/month Individual) to unlock file sharing,
   forwarding/Sieve rules, and websites. Not needed to start.

## Verdict

Program verified live and unchanged in substance; scope is the
narrow qualifying-impact test (another user's private data or
Fastmail infrastructure), reward $100–$5,000 at Fastmail's
discretion, strict four-bullet report format, brief explicit safe
harbor, automated/AI and deadline not stated. The 2026 hall of
fame (34 reports, $24,850) shows a mature program where generic
classes are duplicates and the paid shapes are ACL/sharing,
mail-content sanitisation, step-up/token lifecycle, and
mail-auth header handling. **No hunting ran: no account, sign-in,
probing, scanner, or email.** Execution waits on the user's trial
account (SMS-verified preferred) plus a second in-account user.
Detectors/recall/FP untouched (recall 43/43, FP 12).
