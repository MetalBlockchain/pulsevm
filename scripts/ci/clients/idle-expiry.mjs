#!/usr/bin/env node
// Idle-chain client outcomes (matrix C22, C23). With a 60000 ms heartbeat and
// ~70 s idle, Paul measured: eosjs/@proton/js with blocksBehind:3 and a
// head+30 s transaction are refused with expired_tx_exception, while
// LIB-anchored and WharfKit transactions are included. This judge pins that
// documented outcome exactly; if the behaviour changes, this file and the doc
// line change together. C22: get_required_keys returns exactly the signing
// key at LIVE and again after 300 s idle, for every client.
//
// Judge: node idle-expiry.mjs --self-test
//        node idle-expiry.mjs --judge outcomes.json   (captured live outcomes)
// Live capture runs against a 60000-interval cluster after the caller has
// idled it; see the client-idle workflow (nightly).
import { readFile } from 'node:fs/promises';

// outcomes: {blocks_behind_3, head_plus_30s, lib_anchored, wharfkit} each
// "expired_tx_exception" | "included"; required_keys: {client: {live:[...], after_idle:[...]}}
export function judgeIdleExpiry(outcomes, signingKey) {
  const want = {
    blocks_behind_3: 'expired_tx_exception',
    head_plus_30s: 'expired_tx_exception',
    lib_anchored: 'included',
    wharfkit: 'included',
  };
  for (const [style, expected] of Object.entries(want)) {
    if (outcomes[style] !== expected) {
      throw new Error(`${style}: expected ${expected}, got ${outcomes[style] ?? 'missing'}`);
    }
  }
  for (const [client, phases] of Object.entries(outcomes.required_keys || {})) {
    for (const phase of ['live', 'after_idle']) {
      const keys = phases?.[phase];
      if (!Array.isArray(keys) || keys.length !== 1 || keys[0] !== signingKey) {
        throw new Error(`${client} get_required_keys (${phase}): expected exactly [${signingKey}], got ${JSON.stringify(keys)}`);
      }
    }
  }
  if (!outcomes.required_keys || !Object.keys(outcomes.required_keys).length) {
    throw new Error('no get_required_keys outcomes were captured');
  }
  return outcomes;
}

const KEY = 'EOS6MRyAjQq8ud7hVNYcfnVPJqcVpscN5So8BhtHuGYqET5GDW5CV';
const good = () => ({
  blocks_behind_3: 'expired_tx_exception',
  head_plus_30s: 'expired_tx_exception',
  lib_anchored: 'included',
  wharfkit: 'included',
  required_keys: {
    eosjs: { live: [KEY], after_idle: [KEY] },
    protonjs: { live: [KEY], after_idle: [KEY] },
    proton_cli: { live: [KEY], after_idle: [KEY] },
  },
});

function selfTest() {
  const red = (label, mutate) => {
    const o = good(); mutate(o);
    try { judgeIdleExpiry(o, KEY); } catch { console.log(`self-test ok: ${label}`); return; }
    throw new Error(`self-test regression: ${label}`);
  };
  judgeIdleExpiry(good(), KEY);
  console.log('self-test ok: the documented idle outcomes pass');
  red('blocksBehind:3 being included fails', (o) => { o.blocks_behind_3 = 'included'; });
  red('a LIB-anchored transaction expiring fails', (o) => { o.lib_anchored = 'expired_tx_exception'; });
  red('WharfKit expiring fails', (o) => { o.wharfkit = 'expired_tx_exception'; });
  red('a head+30s transaction being included fails', (o) => { o.head_plus_30s = 'included'; });
  red('get_required_keys returning a different key after idle fails', (o) => { o.required_keys.eosjs.after_idle = ['EOS7different']; });
  red('get_required_keys returning two keys fails', (o) => { o.required_keys.proton_cli.live = [KEY, KEY]; });
  red('missing required-keys evidence fails', (o) => { delete o.required_keys; });
  console.log('idle-expiry self-test passed');
}

const args = process.argv.slice(2);
if (args.includes('--self-test')) { selfTest(); process.exit(0); }
const judgeIdx = args.indexOf('--judge');
if (judgeIdx >= 0 && args[judgeIdx + 1] && process.env.PARITY_SIGNING_KEY) {
  const outcomes = JSON.parse(await readFile(args[judgeIdx + 1], 'utf8'));
  judgeIdleExpiry(outcomes, process.env.PARITY_SIGNING_KEY);
  console.log('idle-expiry judge passed: documented expiry outcomes and required keys matched exactly');
  process.exit(0);
}
console.error('usage: idle-expiry.mjs --self-test | PARITY_SIGNING_KEY=... idle-expiry.mjs --judge outcomes.json');
process.exit(2);
