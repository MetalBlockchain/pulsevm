#!/usr/bin/env node
// Capture the four idle-chain client outcomes (matrix C23) on a cluster the
// caller has already idled at a 60000 ms heartbeat: eosjs blocksBehind:3 with
// a 30 s expiry, a transaction expiring 30 s after the head block's time, a
// LIB-anchored transaction, and a WharfKit session transaction. Each outcome
// is recorded as "included" or "expired_tx_exception"; idle-expiry.mjs judges
// the file against the documented behaviour. Any other error fails the
// capture loudly instead of being relabelled.
//
// Live: SMOKE_WIF=<per-run wif> node idle-capture.mjs --url <v1 base>
//       --account <actor> --out outcomes.json
// Test: node idle-capture.mjs --self-test   (outcome classification only)
import { createRequire } from 'node:module';
import { randomInt } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';

export function classifyOutcome(errorText) {
  if (!errorText) return 'included';
  if (/expired_tx_exception|transaction.*expired|expired transaction/i.test(errorText)) return 'expired_tx_exception';
  throw new Error(`unclassifiable client outcome: ${errorText.slice(0, 300)}`);
}

function selfTest() {
  const ok = (label, got, want) => {
    if (got !== want) throw new Error(`self-test regression: ${label}: ${got} != ${want}`);
    console.log(`self-test ok: ${label}`);
  };
  ok('no error is included', classifyOutcome(''), 'included');
  ok('expired_tx_exception name classifies', classifyOutcome('{"error":{"name":"expired_tx_exception"}}'), 'expired_tx_exception');
  ok('expired wording classifies', classifyOutcome('Transaction expired'), 'expired_tx_exception');
  let threw = false;
  try { classifyOutcome('insufficient ram'); } catch { threw = true; }
  if (!threw) throw new Error('self-test regression: an unrelated error was relabelled');
  console.log('self-test ok: an unrelated error is not relabelled');
  console.log('idle-capture self-test passed');
}

const args = process.argv.slice(2);
if (args.includes('--self-test')) { selfTest(); process.exit(0); }
const opt = (k, d = '') => { const i = args.indexOf(`--${k}`); return i >= 0 ? args[i + 1] : d; };
const base = opt('url', process.env.PARITY_API_URL || '').replace(/\/+$/, '');
const account = opt('account', 'eosio');
const out = opt('out', 'idle-outcomes.json');
const wif = process.env.SMOKE_WIF || '';
if (!base || !wif) {
  console.error('usage: SMOKE_WIF=... idle-capture.mjs --url <v1 base> [--account name] [--out file]');
  process.exit(2);
}

const require = createRequire(import.meta.url);
const { Api, JsonRpc } = require('eosjs');
const { JsSignatureProvider } = require('eosjs/dist/eosjs-jssig');
const antelope = await import('@wharfkit/antelope');
const { Session } = await import('@wharfkit/session');
const { WalletPluginPrivateKey } = await import('@wharfkit/wallet-plugin-privatekey');

const NEWACCOUNT_ABI = {
  version: 'eosio::abi/1.1', types: [],
  structs: [
    { name: 'permission_level', base: '', fields: [{ name: 'actor', type: 'name' }, { name: 'permission', type: 'name' }] },
    { name: 'key_weight', base: '', fields: [{ name: 'key', type: 'public_key' }, { name: 'weight', type: 'uint16' }] },
    { name: 'permission_level_weight', base: '', fields: [{ name: 'permission', type: 'permission_level' }, { name: 'weight', type: 'uint16' }] },
    { name: 'wait_weight', base: '', fields: [{ name: 'wait_sec', type: 'uint32' }, { name: 'weight', type: 'uint16' }] },
    { name: 'authority', base: '', fields: [{ name: 'threshold', type: 'uint32' }, { name: 'keys', type: 'key_weight[]' }, { name: 'accounts', type: 'permission_level_weight[]' }, { name: 'waits', type: 'wait_weight[]' }] },
    { name: 'newaccount', base: '', fields: [{ name: 'creator', type: 'name' }, { name: 'name', type: 'name' }, { name: 'owner', type: 'authority' }, { name: 'active', type: 'authority' }] },
  ],
  actions: [{ name: 'newaccount', type: 'newaccount', ricardian_contract: '' }],
  tables: [], ricardian_clauses: [], error_messages: [], abi_extensions: [], variants: [],
};

const rpc = new JsonRpc(base, { fetch });
const signatureProvider = new JsSignatureProvider([wif]);
const api = new Api({ rpc, signatureProvider, textEncoder: new TextEncoder(), textDecoder: new TextDecoder() });
api.cachedAbis.set('eosio', { rawAbi: api.jsonToRawAbi(NEWACCOUNT_ABI), abi: NEWACCOUNT_ABI });
const [availableKey] = await signatureProvider.getAvailableKeys();
if (args.includes('--head-snapshot')) {
  const info = await rpc.get_info();
  await writeFile(out, `${JSON.stringify({
    head_block_num: info.head_block_num,
    head_block_id: info.head_block_id,
    head_block_time: info.head_block_time,
  }, null, 2)}\n`, { mode: 0o600 });
  console.log(`idle head snapshot captured at block ${info.head_block_num}`);
  process.exit(0);
}
const staleHeadPath = opt('head-json', '');
const staleHead = staleHeadPath ? JSON.parse(await readFile(staleHeadPath, 'utf8')) : null;
const freshName = () => `ic${Array.from({ length: 10 }, () => 'abcdefghijklmnopqrstuvwxyz12345'[randomInt(31)]).join('')}`;
const actions = () => {
  const auth = { threshold: 1, keys: [{ key: availableKey, weight: 1 }], accounts: [], waits: [] };
  return [{
    account: 'eosio', name: 'newaccount', authorization: [{ actor: account, permission: 'active' }],
    data: { creator: account, name: freshName(), owner: auth, active: auth },
  }];
};
const post = async (path, body) => {
  const res = await fetch(`${base}${path}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body), signal: AbortSignal.timeout(15_000),
  });
  return { status: res.status, body: await res.json().catch(() => ({})) };
};
const waitIncluded = async (txid) => {
  const deadline = Date.now() + 180_000; // a 60 s heartbeat can take two slots
  for (;;) {
    const st = (await post('/v1/chain/get_transaction_status', { id: txid })).body.status;
    if (st === 'included') return;
    if (st === 'expired') throw new Error('expired_tx_exception (status after admission)');
    if (st === 'execution_failed') throw new Error(`execution_failed for ${txid}`);
    if (Date.now() > deadline) throw new Error(`transaction ${txid} still ${st} after 180 s`);
    await new Promise((r) => setTimeout(r, 2000));
  }
};
const attempt = async (label, fn) => {
  try {
    const txid = await fn();
    if (txid) await waitIncluded(txid);
    console.log(`${label}: included`);
    return 'included';
  } catch (error) {
    const text = `${error.message || error} ${error.json ? JSON.stringify(error.json) : ''}`;
    const outcome = classifyOutcome(text);
    console.log(`${label}: ${outcome}`);
    return outcome;
  }
};

// Manually TAPOS-anchored push through WharfKit's core types: eosjs serializes
// the action, @wharfkit/antelope builds and signs the transaction.
async function manualPush(refBlockNum, refBlockId, expiration) {
  const info = await rpc.get_info();
  const serialized = await api.serializeActions(actions());
  const prefix = Buffer.from(refBlockId, 'hex').readUInt32LE(8);
  const tx = antelope.Transaction.from({
    expiration, ref_block_num: refBlockNum & 0xffff, ref_block_prefix: prefix,
    max_net_usage_words: 0, max_cpu_usage_ms: 0, delay_sec: 0,
    context_free_actions: [],
    actions: serialized.map((a) => ({
      account: a.account, name: a.name, authorization: a.authorization,
      data: typeof a.data === 'string' ? a.data : Buffer.from(a.data).toString('hex'),
    })),
    transaction_extensions: [],
  });
  const key = antelope.PrivateKey.from(wif);
  const signature = key.signDigest(tx.signingDigest(info.chain_id));
  const client = new antelope.APIClient({ url: base });
  const signed = antelope.SignedTransaction.from({ ...tx, signatures: [signature] });
  const pushed = await client.v1.chain.push_transaction(signed);
  return String(pushed.transaction_id);
}
const plusSeconds = (iso, secs) => new Date(Date.parse(`${iso}Z`) + secs * 1000).toISOString().slice(0, 19);

if (args.includes('--warmup')) {
  try {
    let info = await rpc.get_info();
    let head = Number(info.head_block_num);
    for (let attempt = 0; attempt < 10 && head < 8; attempt += 1) {
      // The fixture has a fixed 2023 chain clock, which can differ from the
      // runner's wall clock by years. Anchor expiration to the chain head just
      // as the idle-expiry cases do; eosjs expireSeconds would use wall time.
      const txid = await manualPush(info.head_block_num, info.head_block_id,
        plusSeconds(info.head_block_time, 300));
      await waitIncluded(txid);
      info = await rpc.get_info();
      head = Number(info.head_block_num);
    }
    if (head < 8) throw new Error(`warmup stopped at head ${head}; need at least 8`);
    console.log(`idle warmup: reached head ${head} for the blocksBehind:3 capture`);
    process.exit(0);
  } catch (error) {
    console.error(`idle warmup failed: ${error.message}`);
    process.exit(1);
  }
}

try {
  const outcomes = {};
  outcomes.blocks_behind_3 = await attempt('blocks_behind_3', async () => {
    const r = await api.transact({ actions: actions() }, { blocksBehind: 3, expireSeconds: 30 });
    return r.transaction_id;
  });
  outcomes.head_plus_30s = await attempt('head_plus_30s', async () => {
    // This transaction models a client which cached head time before the idle
    // gap, then tried to use a 30 s expiry against that stale head afterwards.
    const info = staleHead || await rpc.get_info();
    return manualPush(info.head_block_num, info.head_block_id, plusSeconds(info.head_block_time, 30));
  });
  outcomes.lib_anchored = await attempt('lib_anchored', async () => {
    const info = await rpc.get_info();
    return manualPush(info.last_irreversible_block_num, info.last_irreversible_block_id,
      new Date(Date.now() + 120_000).toISOString().slice(0, 19));
  });
  outcomes.wharfkit = await attempt('wharfkit', async () => {
    const info = await rpc.get_info();
    const session = new Session({
      actor: account, permission: 'active', chain: { id: info.chain_id, url: base },
      walletPlugin: new WalletPluginPrivateKey(wif),
    });
    const serialized = await api.serializeActions(actions());
    const result = await session.transact({
      action: antelope.Action.from({
        account: 'eosio', name: 'newaccount',
        authorization: [{ actor: account, permission: 'active' }],
        data: typeof serialized[0].data === 'string' ? serialized[0].data : Buffer.from(serialized[0].data).toString('hex'),
      }),
    });
    return String(result.response.transaction_id);
  });
  await writeFile(out, `${JSON.stringify(outcomes, null, 2)}\n`, { mode: 0o600 });
  console.log(`idle outcomes captured in ${out}`);
} catch (error) {
  console.error(`idle capture failed: ${error.message}`);
  process.exitCode = 1;
}
