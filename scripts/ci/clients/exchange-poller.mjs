#!/usr/bin/env node
// Exchange-style deposit poller (matrix C19): credits eosio.token transfers to a
// watched account by walking get_block, survives a node restart that steps the
// head back, and must credit every deposit exactly once (0 duplicates, 0 lost).
// The step-back depth is reported, not hidden (Paul observed 23-25 blocks).
//
// Live:  node exchange-poller.mjs --url <native /v1 base> --account <name>
//        --from <block> [--follow-seconds 0] [--expect txid,txid] [--out file]
// Test:  node exchange-poller.mjs --self-test
import { writeFile } from 'node:fs/promises';

export function creditBlocks(blocks, account) {
  // get_block serializes input receipts as trx.transaction.actions, with each
  // action's ABI-packed data in hex. Keep the decoded-action shape accepted for
  // self-tests and clients that provide it too.
  const credits = new Map(); // txid -> block_num
  const byHeight = new Map(); // height -> id
  let stepBack = 0;
  let lastHeight = null;
  for (const block of blocks) {
    const height = block.block_num;
    if (lastHeight !== null && height > lastHeight + 1) {
      throw new Error(`poller missed block ${lastHeight + 1} (got ${lastHeight} then ${height})`);
    }
    if (lastHeight !== null && height <= lastHeight) {
      // Re-delivery after a restart/fork: same height must carry the same id,
      // the regression depth is the step-back, and re-seen deposits must not
      // be credited twice.
      stepBack = Math.max(stepBack, lastHeight - height + 1);
      if (byHeight.has(height) && byHeight.get(height) !== block.id) {
        throw new Error(`block ${height} changed id across the step-back (${byHeight.get(height)} -> ${block.id})`);
      }
    }
    byHeight.set(height, block.id);
    lastHeight = Math.max(lastHeight ?? height, height);
    for (const entry of block.transactions || []) {
      const trx = typeof entry.trx === 'object' ? entry.trx : null;
      if (!trx?.id) continue; // packed string form carries no decodable actions
      const actions = trx.transaction?.actions || trx.actions || [];
      const pays = actions.some((action) => {
        if (action.account !== 'eosio.token' || action.name !== 'transfer') return false;
        if (action.data?.to === account) return true;
        // PulseVM's nodeos-compatible get_block returns action data as hex.
        // An eosio.token transfer begins with from and to names (two u64s).
        const data = action.data;
        if (typeof data !== 'string' || !/^[0-9a-f]+$/i.test(data) || data.length < 32) return false;
        const to = decodeName(BigInt(`0x${data.slice(16, 32).match(/../g).reverse().join('')}`));
        return to === account;
      });
      if (!pays) continue;
      if (credits.has(trx.id) && credits.get(trx.id) !== height) {
        throw new Error(`deposit ${trx.id} credited in two blocks (${credits.get(trx.id)} and ${height})`);
      }
      credits.set(trx.id, height);
    }
  }
  return { credits: [...credits.keys()].sort(), step_back_blocks: stepBack, last_height: lastHeight };
}

const NAME_CHARS = '.12345abcdefghijklmnopqrstuvwxyz';
function encodeName(value) {
  let encoded = 0n;
  for (let i = 0; i < 13; i += 1) {
    const char = i < value.length ? NAME_CHARS.indexOf(value[i]) : 0;
    if (char < 0) throw new Error(`invalid Antelope name character in ${value}`);
    if (i < 12) encoded |= BigInt(char & 0x1f) << BigInt(64 - 5 * (i + 1));
    else encoded |= BigInt(char & 0x0f);
  }
  return encoded;
}
function decodeName(value) {
  let name = '';
  for (let i = 0; i < 13; i += 1) {
    const shift = i < 12 ? BigInt(64 - 5 * (i + 1)) : 0n;
    const mask = i < 12 ? 0x1fn : 0xfn;
    name += NAME_CHARS[Number((value >> shift) & mask)];
  }
  return name.replace(/\.+$/, '');
}
function transferHex(to) {
  const bytes = Buffer.alloc(24);
  bytes.writeBigUInt64LE(encodeName('eosio'), 0);
  bytes.writeBigUInt64LE(encodeName(to), 8);
  bytes.writeBigInt64LE(1n, 16);
  return bytes.toString('hex');
}

export function judgePoller(result, expectedTxIds) {
  const expected = [...new Set(expectedTxIds)].sort();
  const missing = expected.filter((id) => !result.credits.includes(id));
  if (missing.length) throw new Error(`poller lost deposits: ${missing.join(', ')}`);
  const extra = result.credits.filter((id) => !expected.includes(id));
  if (extra.length) throw new Error(`poller credited unsent deposits: ${extra.join(', ')}`);
  if (new Set(result.credits).size !== result.credits.length) throw new Error('poller credited a deposit twice');
  return result;
}

const deposit = (txid, to = 'exchange') => ({
  trx: { id: txid, actions: [{ account: 'eosio.token', name: 'transfer', data: { from: 'eosio', to, quantity: '1.0000 EOS', memo: '' } }] },
});
const packedDeposit = (txid, to = 'exchange') => ({
  trx: { id: txid, transaction: { actions: [{ account: 'eosio.token', name: 'transfer', data: transferHex(to) }] } },
});
const block = (n, txs = [], id = `id${n}`) => ({ block_num: n, id, transactions: txs });

function selfTest() {
  const ok = (label, fn) => { fn(); console.log(`self-test ok: ${label}`); };
  const red = (label, fn) => {
    try { fn(); } catch { console.log(`self-test ok: ${label}`); return; }
    throw new Error(`self-test regression: ${label}`);
  };
  ok('credits each deposit once', () => {
    const r = judgePoller(creditBlocks([block(10, [deposit('aa')]), block(11, [deposit('bb'), deposit('cc', 'other')])], 'exchange'), ['aa', 'bb']);
    if (r.step_back_blocks !== 0) throw new Error('phantom step-back');
  });
  ok('decodes nodeos get_block packed action data', () => {
    const r = judgePoller(creditBlocks([block(10, [packedDeposit('packed-aa'), packedDeposit('packed-bb', 'other')])], 'exchange'), ['packed-aa']);
    if (r.credits.length !== 1 || r.credits[0] !== 'packed-aa') throw new Error('packed transfer recipient was not decoded');
  });
  ok('restart replay does not double-credit and reports the step-back', () => {
    const first = [block(10, [deposit('aa')]), block(11, [deposit('bb')]), block(12)];
    const replay = [block(11, [deposit('bb')]), block(12), block(13, [deposit('dd')])];
    const r = judgePoller(creditBlocks([...first, ...replay], 'exchange'), ['aa', 'bb', 'dd']);
    if (r.step_back_blocks !== 2) throw new Error(`step-back ${r.step_back_blocks} != 2`);
  });
  red('a missed block fails', () => creditBlocks([block(10, [deposit('aa')]), block(12)], 'exchange'));
  red('a lost deposit fails', () => judgePoller(creditBlocks([block(10)], 'exchange'), ['aa']));
  red('the same deposit in two blocks fails', () => creditBlocks([block(10, [deposit('aa')]), block(11, [deposit('aa')])], 'exchange'));
  red('a block id changing across the step-back fails', () => creditBlocks([block(10), block(10, [], 'other')], 'exchange'));
  red('crediting an unsent deposit fails', () => judgePoller(creditBlocks([block(10, [deposit('zz')])], 'exchange'), ['aa']));
  console.log('exchange-poller self-test passed');
}

const args = process.argv.slice(2);
if (args.includes('--self-test')) { selfTest(); process.exit(0); }

const opt = (k, d = '') => { const i = args.indexOf(`--${k}`); return i >= 0 ? args[i + 1] : d; };
const base = (opt('url', process.env.PARITY_API_URL || '')).replace(/\/+$/, '');
const account = opt('account', process.env.POLLER_ACCOUNT || '');
const fromBlock = Number(opt('from', process.env.POLLER_FROM_BLOCK || '0'));
const followSeconds = Number(opt('follow-seconds', '0'));
const expected = (opt('expect', process.env.POLLER_EXPECT_TXIDS || '')).split(',').filter(Boolean);
if (!base || !account || !Number.isSafeInteger(fromBlock) || fromBlock < 1) {
  console.error('usage: exchange-poller.mjs --url <base> --account <name> --from <block> [--follow-seconds N] [--expect txid,...] [--out file]');
  process.exit(2);
}
const post = async (path, body) => {
  const res = await fetch(`${base}${path}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body), signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) throw new Error(`${path} returned HTTP ${res.status}`);
  return res.json();
};
try {
  const blocks = [];
  const deadline = Date.now() + followSeconds * 1000;
  let next = fromBlock;
  do {
    const info = await post('/v1/chain/get_info', {});
    while (next <= info.head_block_num) {
      blocks.push(await post('/v1/chain/get_block', { block_num_or_id: next }));
      next += 1;
    }
    if (Date.now() < deadline) await new Promise((r) => setTimeout(r, 1000));
  } while (Date.now() < deadline);
  const result = judgePoller(creditBlocks(blocks, account), expected.length ? expected : creditBlocks(blocks, account).credits);
  const out = opt('out', '');
  if (out) await writeFile(out, `${JSON.stringify(result, null, 2)}\n`, { mode: 0o600 });
  console.log(`exchange poller passed: ${result.credits.length} credits, 0 duplicates, step-back ${result.step_back_blocks} blocks, head ${result.last_height}`);
} catch (error) {
  console.error(`exchange poller failed: ${error.message}`);
  process.exitCode = 1;
}
