#!/usr/bin/env node
// get_required_keys capture (matrix C22) through the real client libraries:
// for each of eosjs and @proton/js, ask the node which keys a transaction
// signed by the per-run key needs, and record the answer. The judge pins the
// C22 rule exactly: every client returns exactly [the signing key]. Used at
// LIVE by the post-live clients hook and again after the idle window by the
// client-idle workflow, which feeds both captures to idle-expiry.mjs.
//
// Live:  SMOKE_WIF=<per-run wif> node required-keys.mjs --url <v1 base>
//        --account <actor whose @active is that key> --out capture.json
// Test:  node required-keys.mjs --self-test
import { createRequire } from 'node:module';
import { writeFile } from 'node:fs/promises';

export function judgeRequiredKeys(capture) {
  if (!capture.signing_key) throw new Error('capture has no signing key');
  const clients = Object.keys(capture.required_keys || {});
  if (!clients.length) throw new Error('capture holds no client answers');
  for (const client of clients) {
    const keys = capture.required_keys[client];
    if (!Array.isArray(keys) || keys.length !== 1 || keys[0] !== capture.signing_key) {
      throw new Error(`${client} get_required_keys: expected exactly [${capture.signing_key}], got ${JSON.stringify(keys)}`);
    }
  }
  return capture;
}

const KEY = 'EOS6MRyAjQq8ud7hVNYcfnVPJqcVpscN5So8BhtHuGYqET5GDW5CV';
function selfTest() {
  judgeRequiredKeys({ signing_key: KEY, required_keys: { eosjs: [KEY], protonjs: [KEY] } });
  console.log('self-test ok: every client returning exactly the signing key passes');
  const red = (label, capture) => {
    try { judgeRequiredKeys(capture); } catch { console.log(`self-test ok: ${label}`); return; }
    throw new Error(`self-test regression: ${label}`);
  };
  red('a different key fails', { signing_key: KEY, required_keys: { eosjs: ['EOS7different'] } });
  red('two keys fail', { signing_key: KEY, required_keys: { eosjs: [KEY, KEY] } });
  red('no keys fail', { signing_key: KEY, required_keys: { eosjs: [] } });
  red('no clients captured fails', { signing_key: KEY, required_keys: {} });
  console.log('required-keys self-test passed');
}

const args = process.argv.slice(2);
if (args.includes('--self-test')) { selfTest(); process.exit(0); }

const opt = (k, d = '') => { const i = args.indexOf(`--${k}`); return i >= 0 ? args[i + 1] : d; };
const base = opt('url', process.env.PARITY_API_URL || '').replace(/\/+$/, '');
const account = opt('account', 'eosio');
const out = opt('out', '');
const wif = process.env.SMOKE_WIF || '';
if (!base || !wif) {
  console.error('usage: SMOKE_WIF=... required-keys.mjs --url <v1 base> [--account name] [--out file]');
  process.exit(2);
}

const require = createRequire(import.meta.url);
// Same minimal newaccount ABI the client smoke hands the library cache, so
// action serialization never depends on the contract deployed on eosio.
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

function load(lib) {
  if (lib === 'eosjs') {
    const { Api, JsonRpc, Numeric } = require('eosjs');
    const { JsSignatureProvider } = require('eosjs/dist/eosjs-jssig');
    return { Api, JsonRpc, Numeric, JsSignatureProvider };
  }
  const { Api, JsonRpc, Numeric, JsSignatureProvider } = require('@proton/js');
  return { Api, JsonRpc, Numeric, JsSignatureProvider };
}

try {
  const capture = { signing_key: '', required_keys: {} };
  for (const lib of ['eosjs', 'proton']) {
    const L = load(lib);
    const rpc = new L.JsonRpc(base, { fetch });
    const signatureProvider = new L.JsSignatureProvider([wif]);
    const api = new L.Api({ rpc, signatureProvider, textEncoder: new TextEncoder(), textDecoder: new TextDecoder() });
    api.cachedAbis.set('eosio', { rawAbi: api.jsonToRawAbi(NEWACCOUNT_ABI), abi: NEWACCOUNT_ABI });
    const info = await rpc.get_info();
    const [availableKey] = await signatureProvider.getAvailableKeys();
    // One spelling everywhere: the server may answer PUB_K1_... where the
    // library holds EOS..., which is the same key (the client smoke compares
    // after this same conversion).
    const pubK1 = (k) => L.Numeric.convertLegacyPublicKey(k);
    if (!capture.signing_key) capture.signing_key = pubK1(availableKey);
    if (pubK1(availableKey) !== capture.signing_key) throw new Error('the two libraries disagree on the signing key');
    const auth = { threshold: 1, keys: [{ key: availableKey, weight: 1 }], accounts: [], waits: [] };
    const serialized = await api.serializeActions([{
      account: 'eosio', name: 'newaccount', authorization: [{ actor: account, permission: 'active' }],
      data: { creator: account, name: 'rkprobe11111', owner: auth, active: auth },
    }]);
    const data = serialized.map((a) => ({ ...a, data: typeof a.data === 'string' ? a.data : Buffer.from(a.data).toString('hex') }));
    const transaction = {
      expiration: new Date(Date.now() + 60_000).toISOString().slice(0, 19),
      ref_block_num: info.last_irreversible_block_num & 0xffff, ref_block_prefix: 0,
      max_net_usage_words: 0, max_cpu_usage_ms: 0, delay_sec: 0,
      context_free_actions: [], actions: data, transaction_extensions: [],
    };
    const r = await rpc.fetch('/v1/chain/get_required_keys', { transaction, available_keys: [availableKey] });
    // proton-cli exposes no scriptable get_required_keys surface, so the
    // captured clients are the two libraries; idle-expiry judges what is here.
    capture.required_keys[lib === 'eosjs' ? 'eosjs' : 'protonjs'] = (r.required_keys || []).map(pubK1);
  }
  judgeRequiredKeys(capture);
  if (out) await writeFile(out, `${JSON.stringify(capture, null, 2)}\n`, { mode: 0o600 });
  console.log(`get_required_keys passed for ${Object.keys(capture.required_keys).join(', ')}: exactly the signing key`);
} catch (error) {
  console.error(`required-keys failed: ${error.message}`);
  process.exitCode = 1;
}
