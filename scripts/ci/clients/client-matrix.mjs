#!/usr/bin/env node
// Client-visible /v1 matrix on the XPR-shaped fixture (matrix C08, C09, C29,
// C30, C31). Every entry is an exact Paul/Leap expectation, not a shape check:
// PulseVM now executes a transaction speculatively at push like nodeos, so a
// rejected transaction is refused in the push response at every endpoint with
// the exact #75 message, and there is no transaction id to poll.
// Overdraft and deleteauth retain their exact push refusal messages. The #75
// messages are pinned from the sources in this repo: "failed to retrieve
// permission: <name>" and "failed to retrieve code for account: <name>"
// (crates/pulsevm_core/src/chain/pulse_contract/pulse_contract.rs, linkauth)
// and "cannot delete a linked authority; unlink it first."
// (crates/pulsevm_database/src/database.rs, delete_auth), each asserted by the
// #75 unit tests in crates/pulsevm_unittests/src/unittests/auth_tests.rs;
// get_block -1 answers 400 unknown_block_exception; server_version_string
// carries the PulseVM build id. The float64 producer-index query runs only
// against the XPR fixture, whose real system contract declares that index.
// Push outcomes are judged from captured evidence (--responses, written by the
// post-live client hook); read-only entries run live.
//
// Live reads: PARITY_API_URL=<base> node client-matrix.mjs [--account voter]
// Judge file: node client-matrix.mjs --responses captured.json
// Test:       node client-matrix.mjs --self-test
import { readFile } from 'node:fs/promises';

const text = (body) => JSON.stringify(body ?? {});
function pushErrorText(entry) {
  const error = entry && entry.body && entry.body.error;
  if (!error || typeof error !== 'object') return text(entry && entry.body);
  const details = Array.isArray(error.details)
    ? error.details.map((d) => (d && typeof d.message === 'string' ? d.message : '')).join(' ')
    : '';
  return `${error.name || ''} ${error.message || ''} ${details}`;
}
function refusedWithExactMessage(response, marker, expectedName = 'transaction_exception') {
  const entries = Object.entries((response && response.nodes) || {});
  if (!entries.length) throw new Error('no push refusal responses captured');
  for (const [root, entry] of entries) {
    if (!entry || !Number.isInteger(entry.http_status)) {
      throw new Error(`push at ${root} has no HTTP status`);
    }
    if (entry.http_status === 200) throw new Error(`push was admitted at ${root}`);
    if (entry.http_status !== 500) {
      throw new Error(`push at ${root} answered HTTP ${entry.http_status}, expected 500 ${expectedName}`);
    }
    const error = entry.body && entry.body.error;
    if (!error || error.name !== expectedName) {
      throw new Error(`push at ${root} did not answer ${expectedName}: ${text(entry.body)}`);
    }
    if (!pushErrorText(entry).includes(marker)) {
      throw new Error(`push at ${root} lacks the exact message ${JSON.stringify(marker)}: ${pushErrorText(entry)}`);
    }
  }
}
export const CHECKS = {
  overdraft(response) {
    // A contract assert is nodeos's eosio_assert_message_exception (3050003).
    refusedWithExactMessage(response, 'overdrawn balance', 'eosio_assert_message_exception');
  },
  linkauth_missing_permission(response) {
    refusedWithExactMessage(response, 'failed to retrieve permission: nosuchperm');
  },
  linkauth_missing_code(response) {
    refusedWithExactMessage(response, 'failed to retrieve code for account: nosuchcode');
  },
  deleteauth_linked(response) {
    refusedWithExactMessage(response, 'cannot delete a linked authority; unlink it first.');
  },
  get_block_minus_one({ status, body }) {
    if (status !== 400) throw new Error(`get_block -1: HTTP ${status}, expected 400`);
    if (!text(body).includes('unknown_block_exception')) throw new Error('get_block -1: unknown_block_exception missing');
  },
  producers_by_total_votes({ status, body }) {
    if (status !== 200) throw new Error(`producers by total_votes: HTTP ${status}`);
    if (!Array.isArray(body.rows) || body.rows.length < 1) throw new Error('producers by total_votes returned no rows (float64 index)');
  },
  staked_voter_account({ status, body }) {
    if (status !== 200) throw new Error(`get_account voter: HTTP ${status}`);
    for (const field of ['voter_info', 'total_resources', 'self_delegated_bandwidth']) {
      if (body[field] == null) throw new Error(`get_account voter: ${field} is null`);
    }
  },
  get_block_trx_id({ status, body }) {
    if (status !== 200) throw new Error(`get_block: HTTP ${status}`);
    const withTx = (body.transactions || []).filter((t) => t.trx && typeof t.trx === 'object');
    if (!withTx.length) throw new Error('get_block: no decoded transaction to check (inconclusive block)');
    if (!withTx.every((t) => /^[0-9a-f]{64}$/i.test(t.trx.id || ''))) throw new Error('get_block: a transaction lacks trx.id');
  },
  server_version({ status, body }, buildId = '') {
    if (status !== 200) throw new Error(`get_info: HTTP ${status}`);
    if (body.server_version_string === 'v5.0.3') throw new Error('server_version_string is the hardcoded "v5.0.3" literal');
    if (!body.server_version_string) throw new Error('server_version_string is missing');
    if (buildId && !String(body.server_version_string).includes(buildId)) {
      throw new Error(`server_version_string ${body.server_version_string} does not carry build id ${buildId}`);
    }
  },
};

export function judgeResponses(responses, buildId = '') {
  const failures = [];
  for (const [name, response] of Object.entries(responses)) {
    if (!CHECKS[name]) { failures.push(`${name}: unknown matrix entry`); continue; }
    try { CHECKS[name](response, buildId); } catch (e) { failures.push(e.message); }
  }
  if (failures.length) throw new Error(failures.join('; '));
  return Object.keys(responses);
}

const refusal = (detail, code = 3040000, name = 'transaction_exception', what = 'Transaction exception') => ({
  nodes: {
    node1: { http_status: 500, body: { code: 500, message: 'Internal Service Error', error: { code, name, what, details: [{ message: detail }] } } },
    node2: { http_status: 500, body: { code: 500, message: 'Internal Service Error', error: { code, name, what, details: [{ message: detail }] } } },
  },
});
const GOOD = {
  // A contract's own assert is nodeos's eosio_assert_message_exception
  // (3050003), not a blanket transaction_exception (Paul, 2026-12-16).
  overdraft: refusal('transaction error: apply error: eosio assert failed: overdrawn balance', 3050003, 'eosio_assert_message_exception', 'eosio_assert_message assertion failure'),
  linkauth_missing_permission: refusal('transaction error: failed to retrieve permission: nosuchperm'),
  linkauth_missing_code: refusal('transaction error: failed to retrieve code for account: nosuchcode'),
  deleteauth_linked: refusal("action validation error: cannot delete a linked authority; unlink it first. 'eosio@spending' is linked to eosio.token::transfer"),
  get_block_minus_one: { status: 400, body: { error: { name: 'unknown_block_exception' } } },
  producers_by_total_votes: { status: 200, body: { rows: [{ owner: 'prod1', total_votes: '1.0' }] } },
  staked_voter_account: { status: 200, body: { voter_info: {}, total_resources: {}, self_delegated_bandwidth: {} } },
  get_block_trx_id: { status: 200, body: { transactions: [{ trx: { id: 'a'.repeat(64), actions: [] } }] } },
  server_version: { status: 200, body: { server_version_string: 'pulsevm-abc1234' } },
};

function selfTest() {
  judgeResponses(GOOD);
  console.log('self-test ok: every matrix entry accepts its expected API answer');
  const reds = {
    'overdraft admitted instead of refused': ['overdraft', { nodes: { node1: { http_status: 200, body: { transaction_id: 'a'.repeat(64), status: 'admitted' } } } }],
    'overdraft missing the assertion message': ['overdraft', refusal('transaction error: something else')],
    'linkauth refusal with only a permission keyword (not the #75 message)': ['linkauth_missing_permission', refusal('permission does not exist')],
    'linkauth missing-code refusal with only an account keyword': ['linkauth_missing_code', refusal('code account does not exist')],
    'linkauth refused at one endpoint but admitted at another': ['linkauth_missing_permission', { nodes: { node1: refusal('failed to retrieve permission: nosuchperm').nodes.node1, node2: { http_status: 200, body: { transaction_id: 'b'.repeat(64), status: 'admitted' } } } }],
    'deleteauth refusal mentioning a link but not the #75 message': ['deleteauth_linked', refusal('permission is linked')],
    'deleteauth of linked permission admitted instead of refused': ['deleteauth_linked', { nodes: { node1: { http_status: 200, body: { transaction_id: 'c'.repeat(64), status: 'admitted' } } } }],
    'get_block -1 answering 500': ['get_block_minus_one', { status: 500, body: { error: { name: 'unknown_block_exception' } } }],
    'float64 producers query returning no rows': ['producers_by_total_votes', { status: 200, body: { rows: [] } }],
    'voter_info null': ['staked_voter_account', { status: 200, body: { voter_info: null, total_resources: {}, self_delegated_bandwidth: {} } }],
    'get_block transaction without trx.id': ['get_block_trx_id', { status: 200, body: { transactions: [{ trx: { actions: [] } }] } }],
    'hardcoded v5.0.3 version': ['server_version', { status: 200, body: { server_version_string: 'v5.0.3' } }],
  };
  for (const [label, [name, response]] of Object.entries(reds)) {
    try { judgeResponses({ [name]: response }); } catch { console.log(`self-test ok: ${label} fails`); continue; }
    throw new Error(`self-test regression: ${label}`);
  }
  console.log('client-matrix self-test passed');
}

const args = process.argv.slice(2);
if (args.includes('--self-test')) { selfTest(); process.exit(0); }
const respIdx = args.indexOf('--responses');
if (respIdx >= 0 && args[respIdx + 1]) {
  const passed = judgeResponses(JSON.parse(await readFile(args[respIdx + 1], 'utf8')), process.env.PARITY_BUILD_ID || '');
  console.log(`client matrix passed: ${passed.join(', ')}`);
  process.exit(0);
}

const base = (process.env.PARITY_API_URL || '').replace(/\/+$/, '');
const xprFixture = args.includes('--xpr-fixture');
const voter = (args.includes('--account') ? args[args.indexOf('--account') + 1] : '') || process.env.PARITY_VOTER || '';
if (!base) { console.error('usage: client-matrix.mjs --self-test | --responses file | PARITY_API_URL=<base> [--xpr-fixture] [--account voter]'); process.exit(2); }
const post = async (path, body) => {
  const res = await fetch(`${base}${path}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body), signal: AbortSignal.timeout(15_000),
  });
  return { status: res.status, body: await res.json().catch(() => ({})) };
};
try {
  const info = await post('/v1/chain/get_info', {});
  const head = Number(info.body.head_block_num);
  let txBlock = { status: 200, body: { transactions: [] } };
  for (let height = head; height >= Math.max(1, head - 64); height -= 1) {
    const candidate = await post('/v1/chain/get_block', { block_num_or_id: height });
    if (candidate.status !== 200) continue;
    txBlock = candidate;
    if ((candidate.body.transactions || []).some((t) => t.trx && typeof t.trx === 'object')) break;
  }
  const responses = {
    server_version: info,
    get_block_minus_one: await post('/v1/chain/get_block', { block_num_or_id: -1 }),
    get_block_trx_id: txBlock,
  };
  if (xprFixture) responses.producers_by_total_votes = await post('/v1/chain/get_table_rows', {
    json: true, code: 'eosio', scope: 'eosio', table: 'producers', index_position: 2, key_type: 'float64', limit: 10,
  });
  if (voter) responses.staked_voter_account = await post('/v1/chain/get_account', { account_name: voter });
  const passed = judgeResponses(responses, process.env.PARITY_BUILD_ID || '');
  console.log(`client matrix (live reads) passed: ${passed.join(', ')}`);
  if (!voter) console.log('note: staked_voter_account skipped live (set --account/PARITY_VOTER); push entries are judged from --responses');
} catch (error) {
  console.error(`client matrix failed: ${error.message}`);
  process.exitCode = 1;
}
