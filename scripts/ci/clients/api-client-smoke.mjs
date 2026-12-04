#!/usr/bin/env node
// Drive one real client library (eosjs or @proton/js, versions pinned in package-lock.json) through
// what a wallet does against PulseVM's native /v1: read the chain, ask which keys a transaction
// needs, sign and push it, and confirm it with get_transaction_status.
//
//   SMOKE_WIF=<private key of the account> node api-client-smoke.mjs --lib eosjs --url <native base> [--account t1]
//
// The transaction is a newaccount by --account (t1 in the handover rehearsal, whose active key is the
// rehearsal's per-run traffic key), creating a fresh 12-character name owned by the same key. Its
// action data is serialized by the library itself from a small newaccount ABI handed to its cache,
// so nothing depends on which contract the chain has on eosio.
//
// get_required_keys is checked twice with explicit fractional-second expirations (".000", ".500"),
// and the body the library sends on its own is recorded to show which spelling it used: eosjs and
// @proton/js print expiration with ".000", which PulseVM once refused with a 500.
//
// Exit 0 when every step passed, 1 otherwise. Never prints the private key.
import { createRequire } from 'node:module';
import { randomInt } from 'node:crypto';

const require = createRequire(import.meta.url);
const argv = process.argv.slice(2);
const opt = (k, d) => { const i = argv.indexOf(`--${k}`); return i >= 0 ? argv[i + 1] : d; };
const LIB = opt('lib');
const URL_ = (opt('url') || '').replace(/\/+$/, '');
const ACCOUNT = opt('account', 't1');
const TIMEOUT_S = Number(opt('timeout', '120'));
const WIF = process.env.SMOKE_WIF;
if (!['eosjs', 'proton'].includes(LIB) || !URL_ || !WIF) {
  console.error('usage: SMOKE_WIF=... api-client-smoke.mjs --lib eosjs|proton --url <base> [--account t1] [--timeout 120]');
  process.exit(2);
}

function load(lib) {
  if (lib === 'eosjs') {
    const { Api, JsonRpc, Numeric } = require('eosjs');
    const { JsSignatureProvider } = require('eosjs/dist/eosjs-jssig');
    return { Api, JsonRpc, Numeric, JsSignatureProvider, name: `eosjs ${require('eosjs/package.json').version}` };
  }
  const { Api, JsonRpc, Numeric, JsSignatureProvider } = require('@proton/js');
  return { Api, JsonRpc, Numeric, JsSignatureProvider, name: `@proton/js ${require('@proton/js/package.json').version}` };
}

// newaccount as the system ABI declares it; enough for the library to serialize the action.
const NEWACCOUNT_ABI = {
  version: 'eosio::abi/1.1',
  types: [],
  structs: [
    { name: 'permission_level', base: '', fields: [{ name: 'actor', type: 'name' }, { name: 'permission', type: 'name' }] },
    { name: 'key_weight', base: '', fields: [{ name: 'key', type: 'public_key' }, { name: 'weight', type: 'uint16' }] },
    { name: 'permission_level_weight', base: '', fields: [{ name: 'permission', type: 'permission_level' }, { name: 'weight', type: 'uint16' }] },
    { name: 'wait_weight', base: '', fields: [{ name: 'wait_sec', type: 'uint32' }, { name: 'weight', type: 'uint16' }] },
    { name: 'authority', base: '', fields: [{ name: 'threshold', type: 'uint32' }, { name: 'keys', type: 'key_weight[]' },
      { name: 'accounts', type: 'permission_level_weight[]' }, { name: 'waits', type: 'wait_weight[]' }] },
    { name: 'newaccount', base: '', fields: [{ name: 'creator', type: 'name' }, { name: 'name', type: 'name' },
      { name: 'owner', type: 'authority' }, { name: 'active', type: 'authority' }] },
  ],
  actions: [{ name: 'newaccount', type: 'newaccount', ricardian_contract: '' }],
  tables: [], ricardian_clauses: [], error_messages: [], abi_extensions: [], variants: [],
};

const L = load(LIB);
const sent = []; // every request the library made: [path, body]
const recordingFetch = (url, init = {}) => { sent.push([new URL(url).pathname, init.body]); return fetch(url, init); };
const rpc = new L.JsonRpc(URL_, { fetch: recordingFetch });
const signatureProvider = new L.JsSignatureProvider([WIF]);
const api = new L.Api({ rpc, signatureProvider, textEncoder: new TextEncoder(), textDecoder: new TextDecoder() });
api.cachedAbis.set('eosio', { rawAbi: api.jsonToRawAbi(NEWACCOUNT_ABI), abi: NEWACCOUNT_ABI });

const results = [];
async function step(name, fn) {
  try {
    const detail = await fn();
    results.push({ name, ok: true });
    console.log(`ok   [${L.name}] ${name}${detail ? `: ${detail}` : ''}`);
    return true;
  } catch (e) {
    const json = e && e.json ? ` ${JSON.stringify(e.json).slice(0, 400)}` : '';
    results.push({ name, ok: false });
    console.log(`FAIL [${L.name}] ${name}: ${(e && e.message) || e}${json}`);
    return false;
  }
}
const assert = (cond, msg) => { if (!cond) throw new Error(msg); };
const pubK1 = (k) => L.Numeric.convertLegacyPublicKey(k);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const freshName = () => `sm${LIB[0]}${Array.from({ length: 9 }, () => 'abcdefghijklmnopqrstuvwxyz12345'[randomInt(31)]).join('')}`;

let info, availableKey, txId;
const newName = freshName();
const auth = () => ({ threshold: 1, keys: [{ key: availableKey, weight: 1 }], accounts: [], waits: [] });
const actions = () => [{
  account: 'eosio', name: 'newaccount', authorization: [{ actor: ACCOUNT, permission: 'active' }],
  data: { creator: ACCOUNT, name: newName, owner: auth(), active: auth() },
}];

const okInfo = await step('get_info', async () => {
  info = await rpc.get_info();
  assert(/^[0-9a-f]{64}$/.test(info.chain_id), `chain_id ${info.chain_id}`);
  assert(info.head_block_num > 0, `head_block_num ${info.head_block_num}`);
  return `head ${info.head_block_num}, chain ${info.chain_id.slice(0, 12)}…`;
});

const okKey = okInfo && await step(`get_account ${ACCOUNT} holds the signing key`, async () => {
  [availableKey] = await signatureProvider.getAvailableKeys();
  const acct = await rpc.get_account(ACCOUNT);
  const active = acct.permissions.find((p) => p.perm_name === 'active');
  const keys = active.required_auth.keys.map((k) => pubK1(k.key));
  assert(keys.includes(pubK1(availableKey)), `${ACCOUNT}@active keys ${JSON.stringify(keys)} do not include the signing key`);
  return `${ACCOUNT}@active key ${active.required_auth.keys[0].key.slice(0, 12)}…`;
});

if (okKey) {
  for (const fraction of ['.000', '.500']) {
    await step(`get_required_keys with expiration "…${fraction}"`, async () => {
      const exp = new Date(Date.now() + 60_000).toISOString().slice(0, 19) + fraction;
      const serialized = await api.serializeActions(actions());
      const data = serialized.map((a) => ({ ...a, data: typeof a.data === 'string' ? a.data : Buffer.from(a.data).toString('hex') }));
      const transaction = { expiration: exp, ref_block_num: info.last_irreversible_block_num & 0xffff, ref_block_prefix: 0,
        max_net_usage_words: 0, max_cpu_usage_ms: 0, delay_sec: 0, context_free_actions: [], actions: data, transaction_extensions: [] };
      const r = await rpc.fetch('/v1/chain/get_required_keys', { transaction, available_keys: [availableKey] });
      assert(Array.isArray(r.required_keys) && r.required_keys.length === 1, `required_keys ${JSON.stringify(r.required_keys)}`);
      assert(pubK1(r.required_keys[0]) === pubK1(availableKey), `required ${r.required_keys[0]} is not the signing key`);
      return `required ${r.required_keys[0].slice(0, 12)}…`;
    });
  }

  const pushed = await step(`transact newaccount ${newName} (blocksBehind 3, expireSeconds 60)`, async () => {
    const r = await api.transact({ actions: actions() }, { blocksBehind: 3, expireSeconds: 60 });
    txId = r.transaction_id;
    assert(/^[0-9a-f]{64}$/.test(txId || ''), `no transaction_id in ${JSON.stringify(r).slice(0, 300)}`);
    // @proton/js uses its own fetch and ignores an injected one, so its requests are not recorded.
    if (!sent.some(([p]) => p.endsWith('/get_info'))) return `id ${txId.slice(0, 12)}… (this library's requests are not observable here)`;
    const rk = sent.find(([p]) => p.endsWith('/get_required_keys'));
    const exp = rk && JSON.parse(rk[1]).transaction.expiration;
    const tapos = sent.filter(([p]) => /get_block_header_state|get_block_info|\/get_block$/.test(p)).map(([p]) => p.split('/').pop());
    return `id ${txId.slice(0, 12)}…, library's get_required_keys expiration "${exp}", TAPOS via ${tapos.join(' -> ') || 'get_info'}`;
  });

  if (pushed) {
    await step('get_transaction_status reaches included', async () => {
      const stop = Date.now() + TIMEOUT_S * 1000;
      let last;
      while (Date.now() < stop) {
        last = await rpc.fetch('/v1/chain/get_transaction_status', { id: txId });
        if (last.status === 'included') return `block ${last.block_num}`;
        assert(!['execution_failed', 'expired'].includes(last.status), `status ${JSON.stringify(last)}`);
        await sleep(1000);
      }
      throw new Error(`still ${JSON.stringify(last)} after ${TIMEOUT_S} s`);
    });
    await step(`get_account ${newName} exists`, async () => {
      const a = await rpc.get_account(newName);
      assert(a.account_name === newName, `account_name ${a.account_name}`);
    });
  }
}

const failed = results.filter((r) => !r.ok).length;
console.log(`[${L.name}] ${results.length - failed}/${results.length} steps passed`);
process.exit(failed ? 1 : 0);
