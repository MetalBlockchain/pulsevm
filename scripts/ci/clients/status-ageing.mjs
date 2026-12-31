#!/usr/bin/env node
// Transaction-status ageing (matrix C16). The node tracks a bounded window of
// recent transaction statuses (crates/pulsevm/src/chain/service.rs,
// MAX_TRACKED_TRANSACTION_STATUSES = 10_000): Paul measured the first of
// ~11,000 transactions reading `included` until >=10,000 later ones were
// tracked, then `unknown`, and `unknown` again after a node restart (#129:
// ~10,500 at ~220 tx/s). The judge pins exactly that shape on samples the
// flood driver records: included below the bound, unknown at/above it, never
// included again once aged out, unknown after the restart.
//
// Flood:  node status-ageing.mjs --flood --url <v1 base> --probe <bin>
//         --wif-file <file> [--count 11000] [--sample-every 500] --out samples.json
// Status: node status-ageing.mjs --status --url <v1 base> --txid <id>
// Judge:  node status-ageing.mjs --judge samples.json
// Test:   node status-ageing.mjs --self-test
import { execFile } from 'node:child_process';
import { randomInt } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { promisify } from 'node:util';

const run = promisify(execFile);
export const TRACKED_BOUND = 10_000;

// samples: [{later_tracked, status}...] in submission order, plus any sample
// flagged after_restart. later_tracked counts transactions tracked after the
// first at the moment of the sample.
export function judgeAgeing(doc, bound = TRACKED_BOUND) {
  const samples = doc.samples || [];
  if (!doc.first_txid) throw new Error('no first transaction was recorded');
  if (!samples.length) throw new Error('no status samples were recorded');
  let agedOut = false;
  let sawOverBound = false;
  let sawRestart = false;
  for (const s of samples) {
    if (s.after_restart) {
      sawRestart = true;
      if (s.status !== 'unknown') throw new Error(`after restart the first transaction reads ${s.status}, expected unknown`);
      continue;
    }
    if (s.later_tracked < bound && s.status !== 'included') {
      throw new Error(`first transaction aged out early: ${s.status} after only ${s.later_tracked} later tracked (bound ${bound})`);
    }
    if (s.later_tracked >= bound) sawOverBound = true;
    if (s.status === 'unknown') agedOut = true;
    if (agedOut && s.status === 'included') throw new Error('first transaction read included again after ageing out');
  }
  const lastPreRestart = [...samples].reverse().find((s) => !s.after_restart);
  if (!sawOverBound) throw new Error(`no sample at >= ${bound} later tracked; the flood was too small to judge`);
  if (!lastPreRestart || lastPreRestart.status !== 'unknown') {
    throw new Error(`first transaction still reads ${lastPreRestart?.status} after ${lastPreRestart?.later_tracked} later tracked, expected unknown`);
  }
  if (!sawRestart) throw new Error('no after-restart sample was recorded');
  return doc;
}

function selfTest() {
  const good = () => ({
    first_txid: 'ab'.repeat(32),
    samples: [
      { later_tracked: 0, status: 'included' },
      { later_tracked: 5_000, status: 'included' },
      { later_tracked: 9_999, status: 'included' },
      { later_tracked: 10_500, status: 'unknown' },
      { later_tracked: 10_500, status: 'unknown', after_restart: true },
    ],
  });
  judgeAgeing(good());
  console.log('self-test ok: included below 10000, unknown above and after restart passes');
  const red = (label, mutate) => {
    const d = good(); mutate(d);
    try { judgeAgeing(d); } catch { console.log(`self-test ok: ${label}`); return; }
    throw new Error(`self-test regression: ${label}`);
  };
  red('unknown at 9999 later tracked fails', (d) => { d.samples[2].status = 'unknown'; });
  red('still included at 10500 fails', (d) => { d.samples[3].status = 'included'; });
  red('included again after ageing out fails', (d) => { d.samples.splice(4, 0, { later_tracked: 10_600, status: 'included' }); });
  red('included after restart fails', (d) => { d.samples[4].status = 'included'; });
  red('a flood that never reaches the bound fails', (d) => { d.samples = d.samples.slice(0, 3); });
  red('a missing after-restart sample fails', (d) => { d.samples.pop(); });
  console.log('status-ageing self-test passed');
}

const args = process.argv.slice(2);
if (args.includes('--self-test')) { selfTest(); process.exit(0); }
const opt = (k, d = '') => { const i = args.indexOf(`--${k}`); return i >= 0 ? args[i + 1] : d; };

if (args.includes('--judge')) {
  const doc = JSON.parse(await readFile(args[args.indexOf('--judge') + 1], 'utf8'));
  judgeAgeing(doc);
  console.log(`status ageing passed: first transaction aged out at the ${TRACKED_BOUND} bound and stayed unknown across the restart`);
  process.exit(0);
}

const base = opt('url', process.env.PARITY_API_URL || '').replace(/\/+$/, '');
const post = async (path, body) => {
  const res = await fetch(`${base}${path}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body), signal: AbortSignal.timeout(15_000),
  });
  return { status: res.status, body: await res.json().catch(() => ({})) };
};
const txStatus = async (txid) => (await post('/v1/chain/get_transaction_status', { id: txid })).body.status;

if (args.includes('--status')) {
  if (!base || !opt('txid')) { console.error('usage: status-ageing.mjs --status --url <v1 base> --txid <id>'); process.exit(2); }
  console.log(await txStatus(opt('txid')));
  process.exit(0);
}

if (!args.includes('--flood') || !base || !opt('probe') || !opt('wif-file')) {
  console.error('usage: status-ageing.mjs --self-test | --judge samples.json | --status --url <base> --txid <id> | --flood --url <base> --probe <make_probe_tx> --wif-file <file> [--count 11000] [--sample-every 500] --out samples.json');
  process.exit(2);
}

const probe = opt('probe');
const wif = (await readFile(opt('wif-file'), 'utf8')).trim().split(/\s+/)[0];
const count = Number(opt('count', '11000'));
const sampleEvery = Number(opt('sample-every', '500'));
const out = opt('out', 'status-ageing-samples.json');
if (!wif || !Number.isSafeInteger(count) || count < TRACKED_BOUND + 1) {
  console.error(`flood count must exceed the tracked bound ${TRACKED_BOUND}`);
  process.exit(2);
}
const freshName = () => `sa${Array.from({ length: 10 }, () => 'abcdefghijklmnopqrstuvwxyz12345'[randomInt(31)]).join('')}`;

async function sendOne() {
  const info = (await post('/v1/chain/get_info', {})).body;
  const prefix = Buffer.from(info.head_block_id, 'hex').readUInt32LE(8);
  const { stdout } = await run(probe, [
    'newaccount', info.chain_id, wif, String(info.head_block_num & 0xffff), String(prefix),
    String(Math.floor(Date.now() / 1000) + 1800), freshName(),
  ]);
  const params = JSON.parse(stdout).params;
  const pushed = await post('/v1/chain/push_transaction', {
    signatures: params.signatures, compression: 'none',
    packed_context_free_data: params.packed_context_free_data, packed_trx: params.packed_trx,
  });
  if (pushed.status !== 200 || !pushed.body.transaction_id) {
    throw new Error(`flood push refused: HTTP ${pushed.status} ${JSON.stringify(pushed.body).slice(0, 200)}`);
  }
  return pushed.body.transaction_id;
}

try {
  const firstTxid = await sendOne();
  // The first transaction must actually land before its ageing means anything.
  const deadline = Date.now() + 120_000;
  while ((await txStatus(firstTxid)) !== 'included') {
    if (Date.now() > deadline) throw new Error('first flood transaction never read included');
    await new Promise((r) => setTimeout(r, 1000));
  }
  const samples = [{ later_tracked: 0, status: 'included' }];
  let sent = 1;
  while (sent < count) {
    await sendOne();
    sent += 1;
    if (sent % sampleEvery === 0 || sent === count) {
      samples.push({ later_tracked: sent - 1, status: await txStatus(firstTxid) });
      console.log(`flood ${sent}/${count}: first transaction ${samples[samples.length - 1].status}`);
    }
  }
  await writeFile(out, `${JSON.stringify({ first_txid: firstTxid, samples }, null, 2)}\n`, { mode: 0o600 });
  console.log(`flood done: ${sent} transactions, samples in ${out}; restart the node, append the after-restart sample, then --judge`);
} catch (error) {
  console.error(`status-ageing flood failed: ${error.message}`);
  process.exitCode = 1;
}
