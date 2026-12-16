'use strict';
// Web2 funds lab (round 271).
//
// Hookdeck (r245-r247) and Ticko testnet (r249-r250) were the first
// field tests and both came back empty; the funds-bearing shapes
// were never exercised anywhere: balance race, funds IDOR sibling,
// and the Ticko conditional-order overcommit candidate (margin not
// frozen at placement, exploitability at trigger unproven). This
// lab executes those three shapes as vulnerable/safe twins with a
// deterministic gate, so the evidence pattern for a future
// production-funds program is proven in the lab first — the
// prerequisite the watchlist decision (Bullpen/WhiteBIT/Flexa)
// is waiting on. Lab metric only, not field skill; no live target.

// Deterministic gate: parks the first N entrants until all have
// arrived, then releases them together — the r260 race pattern.
function makeGate(parties) {
  let arrived = 0;
  let release;
  const opened = new Promise((resolve) => { release = resolve; });
  return async function wait() {
    arrived += 1;
    if (arrived >= parties) release();
    await opened;
  };
}

// Balance race: check-then-debit with an await between check and
// debit (vulnerable) vs atomic debit (safe). Two parallel
// withdrawals of 80 against a balance of 100.
async function balanceRace({ safe }) {
  const account = { balance: 100 };
  const gate = makeGate(2);
  async function withdraw(amount) {
    if (safe) {
      if (account.balance < amount) return 409;
      account.balance -= amount;
      return 200;
    }
    if (account.balance < amount) return 409;
    await gate();
    account.balance -= amount;
    return 200;
  }
  const results = await Promise.all([withdraw(80), withdraw(80)]);
  return {
    results, balance: account.balance,
    verdict: account.balance < 0 ? 'exploitable' : 'safe',
  };
}

// Funds IDOR sibling: account B reads and transfers from account
// A's wallet by id (vulnerable sibling) vs ownership-checked (safe).
// The seed endpoint (own balance read) is checked in both twins —
// the sibling is where the check is missing, the r260 pattern.
function fundsIdor({ safe }) {
  const wallets = { A: { balance: 500 }, B: { balance: 10 } };
  function transfer(caller, fromId, toId, amount) {
    if (safe && caller !== fromId) return 403;
    if (wallets[fromId].balance < amount) return 409;
    wallets[fromId].balance -= amount;
    wallets[toId].balance += amount;
    return 200;
  }
  const status = transfer('B', 'A', 'B', 500);
  return {
    status, balances: { ...wallets.A, ...{} },
    aBalance: wallets.A.balance, bBalance: wallets.B.balance,
    verdict: status === 200 ? 'exploitable' : 'safe',
  };
}

// Conditional overcommit (Ticko r250 shape): conditional orders
// accepted without freezing margin let total conditional notional
// exceed balance; at trigger the account is overcommitted
// (vulnerable) vs margin frozen at placement (safe).
function conditionalOvercommit({ safe }) {
  const account = { balance: 100, frozen: 0, conditionals: [] };
  function placeConditional(notional) {
    const available = account.balance - account.frozen;
    if (safe && notional > available) return 409;
    if (safe) account.frozen += notional;
    account.conditionals.push(notional);
    return 200;
  }
  const results = [placeConditional(80), placeConditional(80), placeConditional(80)];
  const committed = account.conditionals.reduce((a, b) => a + b, 0);
  return {
    results, committed, balance: account.balance,
    verdict: committed > account.balance ? 'exploitable' : 'safe',
  };
}

async function runWeb2FundsLab() {
  const scenarios = [
    {
      name: 'balance-race',
      vulnerable: await balanceRace({ safe: false }),
      safe: await balanceRace({ safe: true }),
    },
    {
      name: 'funds-idor-sibling',
      vulnerable: fundsIdor({ safe: false }),
      safe: fundsIdor({ safe: true }),
    },
    {
      name: 'conditional-overcommit',
      vulnerable: conditionalOvercommit({ safe: false }),
      safe: conditionalOvercommit({ safe: true }),
    },
  ];
  for (const s of scenarios) {
    s.discriminating = s.vulnerable.verdict === 'exploitable'
      && s.safe.verdict === 'safe';
  }
  return {
    scenarios,
    discriminating: scenarios.filter((s) => s.discriminating).length,
    total: scenarios.length,
  };
}

module.exports = { runWeb2FundsLab };
