#!/usr/bin/env node
// Client-visible /v1 matrix on the XPR-shaped fixture (matrix C08, C09, C29,
// C30, C31). Every entry is an exact Paul/Leap expectation, not a shape check:
// PulseVM admits pushes asynchronously, so the fixture captures terminal
// get_transaction_status results. Peer failure gossip carries transaction IDs
// but not error text, so linkauth statuses must be execution_failed at every
// validator and the exact #75 reason must appear in at least one API response.
// Overdraft and deleteauth retain their exact terminal API
// errors. The #75 messages are pinned from the
// sources in this repo: "failed to retrieve permission: <name>" and "failed
// to retrieve code for account: <name>"
// (crates/pulsevm_core/src/chain/pulse_contract/pulse_contract.rs, linkauth)
// and "cannot delete a linked authority; unlink it first."
// (crates/pulsevm_database/src/database.rs, delete_auth), each asserted by the
// #75 unit tests in crates/pulsevm_unittests/src/unittests/auth_tests.rs;
// get_block -1 answers 400 unknown_block_exception; server_version_string
// carries the PulseVM build id. The float64 producer-index query runs only
// against the XPR fixture, whose real system contract declares that index.
// Terminal push outcomes are judged from captured evidence (--responses,
// written by the post-live client hook); read-only entries run live.
//
// Live reads: PARITY_API_URL=<base> node client-matrix.mjs [--account voter]
// Judge file: node client-matrix.mjs --responses captured.json
// Test:       node client-matrix.mjs --self-test
import { readFile } from 'node:fs/promises';

const text = (body) => JSON.stringify(body ?? {});
export const CHECKS = {
  overdraft(response) {
    const { status, body } = response;
    if (status !== 200) throw new Error(`overdraft status lookup: HTTP ${status}, expected 200`);
    if (body.status !== 'execution_failed') throw new Error(`overdraft: terminal status ${body.status}, expected execution_failed`);
    if (!everyNodeFailed(response)) throw new Error('overdraft status was not execution_failed on every validator');
    if (!hasErrorEvidence(response, 'overdrawn balance')) throw new Error('overdraft: execution error message "overdrawn balance" missing');
  },
  linkauth_missing_permission(response) {
    const { status, body } = response;
    if (status !== 200 || body.status !== 'execution_failed') throw new Error('linkauth to a missing permission did not reach execution_failed');
    if (!everyNodeFailed(response)) throw new Error('linkauth missing-permission status was not execution_failed on every validator');
    if (!hasErrorEvidence(response, 'failed to retrieve permission:')) {
      throw new Error('linkauth refusal is not the exact #75 message "failed to retrieve permission: <name>"');
    }
  },
  linkauth_missing_code(response) {
    const { status, body } = response;
    if (status !== 200 || body.status !== 'execution_failed') throw new Error('linkauth to a missing code account did not reach execution_failed');
    if (!everyNodeFailed(response)) throw new Error('linkauth missing-code status was not execution_failed on every validator');
    if (!hasErrorEvidence(response, 'failed to retrieve code for account:')) {
      throw new Error('linkauth missing-code refusal is not the exact #75 message "failed to retrieve code for account: <name>"');
    }
  },
  deleteauth_linked(response) {
    const { status, body } = response;
    if (status !== 200 || body.status !== 'execution_failed') throw new Error('deleteauth of a linked permission did not reach execution_failed');
    if (!everyNodeFailed(response)) throw new Error('deleteauth linked-permission status was not execution_failed on every validator');
    if (!hasErrorEvidence(response, 'cannot delete a linked authority; unlink it first.')) {
      throw new Error('deleteauth refusal is not the exact #75 message "cannot delete a linked authority; unlink it first."');
    }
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

function everyNodeFailed(response) {
  const statuses = Object.values(response.node_statuses || {});
  return statuses.length > 0 && statuses.every((status) => status === 'execution_failed');
}

function hasErrorEvidence(response, marker) {
  return [response.body.error, ...Object.values(response.node_errors || {})]
    .some((error) => String(error || '').includes(marker));
}

export function judgeResponses(responses, buildId = '') {
  const failures = [];
  for (const [name, response] of Object.entries(responses)) {
    if (!CHECKS[name]) { failures.push(`${name}: unknown matrix entry`); continue; }
    try { CHECKS[name](response, buildId); } catch (e) { failures.push(e.message); }
  }
  if (failures.length) throw new Error(failures.join('; '));
  return Object.keys(responses);
}

const GOOD = {
  overdraft: { status: 200, body: { status: 'execution_failed', error: 'a peer reported that transaction execution failed' }, node_statuses: { node1: 'execution_failed' }, node_errors: { node1: 'apply error: eosio assert failed: overdrawn balance' } },
  linkauth_missing_permission: { status: 200, body: { status: 'execution_failed', error: 'a peer reported that transaction execution failed' }, node_statuses: { node1: 'execution_failed' }, node_errors: { node1: 'transaction error: failed to retrieve permission: nosuchperm' } },
  linkauth_missing_code: { status: 200, body: { status: 'execution_failed', error: 'failed to retrieve code for account: nosuchcode' }, node_statuses: { node1: 'execution_failed' } },
  deleteauth_linked: { status: 200, body: { status: 'execution_failed', error: 'a peer reported that transaction execution failed' }, node_statuses: { node1: 'execution_failed' }, node_errors: { node1: "action validation error: cannot delete a linked authority; unlink it first. 'eosio@spending' is linked to eosio.token::transfer" } },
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
    'overdraft admitted but not execution-failed': ['overdraft', { status: 200, body: { status: 'admitted' } }],
    'overdraft missing the assertion message': ['overdraft', { status: 200, body: { status: 'execution_failed', error: 'a peer reported that transaction execution failed' }, node_statuses: { node1: 'execution_failed' } }],
    'linkauth to missing permission admitted': ['linkauth_missing_permission', { status: 200, body: { status: 'admitted' } }],
    'linkauth refusal with only a permission keyword (not the #75 message)': ['linkauth_missing_permission', { status: 200, body: { status: 'execution_failed', error: 'permission does not exist' } }],
    'linkauth missing-code refusal with only an account keyword': ['linkauth_missing_code', { status: 200, body: { status: 'execution_failed', error: 'code account does not exist' } }],
    'peer execution-failed status without source error evidence': ['linkauth_missing_permission', { status: 200, body: { status: 'execution_failed', error: 'a peer reported that transaction execution failed' }, node_statuses: { node1: 'execution_failed' } }],
    'validator log error without detailed API response': ['linkauth_missing_permission', { status: 200, body: { status: 'execution_failed', error: 'a peer reported that transaction execution failed' }, node_statuses: { node1: 'execution_failed' }, source_error_evidence: 'transaction error: failed to retrieve permission: nosuchperm', source_error_log: 'node-restart-1.log' }],
    'deleteauth of linked permission admitted': ['deleteauth_linked', { status: 200, body: { status: 'admitted' } }],
    'deleteauth refusal mentioning a link but not the #75 message': ['deleteauth_linked', { status: 200, body: { status: 'execution_failed', error: 'a peer reported that transaction execution failed' }, node_statuses: { node1: 'execution_failed' }, node_errors: { node1: 'permission is linked' } }],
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
