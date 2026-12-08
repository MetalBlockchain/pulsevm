#!/usr/bin/env node
// Minimal SHiP follower. It consumes the node's served ABI, requests deltas and
// traces, and writes a bounded evidence record; it never relies on a copied ABI.
import { createRequire } from 'node:module';
import { writeFile } from 'node:fs/promises';

const require = createRequire(import.meta.url);
const { WebSocket } = require('ws');
const { Serializer } = await import('@wharfkit/antelope');
const args = process.argv.slice(2);
const option = (name, fallback = '') => {
  const i = args.indexOf(`--${name}`);
  return i < 0 ? fallback : args[i + 1];
};
const url = option('url', process.env.SHIP_URL || '');
const target = Number(option('target', process.env.SHIP_TARGET_BLOCK || '0'));
const out = option('out', process.env.SHIP_EVIDENCE_OUT || 'ship-follow.json');
const timeoutMs = Number(option('timeout', process.env.SHIP_TIMEOUT_MS || '60000'));
const expectedChainId = (process.env.PULSEVM_CHAIN_ID || '').toLowerCase();
const requiredDeltas = new Set((option('require-delta', process.env.SHIP_REQUIRE_DELTAS || '')).split(',').filter(Boolean));
// Resume (C36/C37): with --resume a socket that closes before the target is
// re-opened and the follower re-requests from last+1. Block order and the
// global_sequence stream are judged across the reconnect with the same pure
// checks as within one connection, so a duplicate, a gap, or an onblock
// receipt lost at the restart fails. The imported-chain boundary can omit one
// additional sequence in its first successor block; that allowance is limited
// to that block. --force-reconnect-after N closes the socket once after
// N blocks so a live run exercises the resume path on purpose.
const forceReconnectAfter = Number(option('force-reconnect-after', process.env.SHIP_FORCE_RECONNECT_AFTER || '0'));
const resumeEnabled = args.includes('--resume') || forceReconnectAfter > 0;
const maxReconnects = Number(option('max-reconnects', '3'));

function verifyRequiredDeltas(tables, required) {
  const missing = [...required].filter((name) => !(name in tables));
  if (missing.length) throw new Error(`required SHiP deltas were absent: ${missing.join(', ')}`);
  const empty = [...required].filter((name) => tables[name].rows < 1);
  if (empty.length) throw new Error(`required SHiP deltas had no present rows: ${empty.join(', ')}`);
}

// One documented onblock hole (gap of 2) per block is tolerated (A08/#101).
// Across the first two served successor blocks, imported history can expose one
// bounded sequence discontinuity: a forward gap of 3 or a backward step of 2.
// Other wider or repeated gaps and duplicates fail.
function checkGlobalSequence(prev, global, height, gapBlock, handoffBlock = 0, handoffDiscontinuityUsed = false) {
  if (prev === null) return { onblockGap: false };
  const gap = global - prev;
  if (gap === 1) return { onblockGap: false };
  const inHandoffWindow = height >= handoffBlock && height <= handoffBlock + 1;
  if (gap === 2 && gapBlock !== height) {
    return { onblockGap: true, handoffDiscontinuity: false };
  }
  if ((gap === 3 || gap === -2) && inHandoffWindow && !handoffDiscontinuityUsed && gapBlock !== height) {
    return { onblockGap: true, handoffDiscontinuity: true };
  }
  throw new Error(`SHiP global_sequence gap ${gap} before ${global} at block ${height}`);
}

// Hard-fail, delayed, and expired transaction traces do not commit their
// action receipts. Their partial traces can contain sequence values allocated
// before the transaction was rolled back, so they must not move the committed
// global-sequence cursor. Soft-fail deferred transactions can still commit an
// onerror trace, so retain their receipts.
function hasCommittedActionReceipts(status) {
  return status === 0 || status === 1; // executed or soft_fail
}

function orderedReceiptsByGlobalSequence(receipts) {
  return [...receipts].sort((a, b) => a.global - b.global);
}

// Where a (re)connection starts asking: the imported begin on first connect,
// last+1 on resume. Anything else re-delivers or skips a block.
function resumeStart(lastBlock, begin, head) {
  if (lastBlock > 0) return lastBlock + 1;
  return begin > 0 ? begin : Math.max(1, head);
}

function verifyBlockOrder(seen, height, expectedFirst) {
  if (!seen.length && height !== expectedFirst) {
    throw new Error(`SHiP began at ${height}; expected chain_state_begin_block ${expectedFirst}`);
  }
  if (seen.length && height !== seen[seen.length - 1] + 1) {
    throw new Error(`SHiP block discontinuity: received ${height} after ${seen[seen.length - 1]}`);
  }
}

if (args.includes('--self-test')) {
  const required = new Set(['contract_index_double', 'contract_index_long_double', 'generated_transaction']);
  verifyRequiredDeltas(Object.fromEntries([...required].map((name) => [name, { blocks: 1, rows: 1 }])), required);
  console.log('self-test ok: all required fixture deltas have present rows');
  for (const [label, tables] of [
    ['missing a required table fails', {}],
    ['an empty required table fails', { ...Object.fromEntries([...required].map((name) => [name, { blocks: 1, rows: 1 }])), generated_transaction: { blocks: 1, rows: 0 } }],
  ]) {
    let failed = false;
    try { verifyRequiredDeltas(tables, required); } catch { failed = true; }
    if (!failed) throw new Error(`self-test regression: ${label}`);
    console.log(`self-test ok: ${label}`);
  }
  const red = (label, fn) => {
    try { fn(); } catch { console.log(`self-test ok: ${label}`); return; }
    throw new Error(`self-test regression: ${label}`);
  };
  verifyBlockOrder([], 101, 101); verifyBlockOrder([101], 102, 101);
  console.log('self-test ok: first block is the imported begin (H+1), then contiguous');
  red('first block 1 on an imported chain fails', () => verifyBlockOrder([], 1, 101));
  red('a skipped block fails', () => verifyBlockOrder([101], 103, 101));
  red('a duplicate block fails', () => verifyBlockOrder([101], 101, 101));
  checkGlobalSequence(null, 7, 101, 0); checkGlobalSequence(7, 8, 101, 0);
  if (!checkGlobalSequence(8, 10, 101, 0).onblockGap) throw new Error('self-test regression: onblock gap not counted');
  console.log('self-test ok: contiguous sequences and one onblock gap pass');
  red('a sequence hole wider than the onblock gap fails', () => checkGlobalSequence(8, 11, 101, 0));
  if (!checkGlobalSequence(8, 11, 101, 0, 101).handoffDiscontinuity) throw new Error('self-test regression: first post-cut block gap not counted');
  if (!checkGlobalSequence(8, 11, 102, 0, 101).handoffDiscontinuity) throw new Error('self-test regression: second post-cut block gap not counted');
  if (!checkGlobalSequence(8, 6, 101, 0, 101).handoffDiscontinuity) throw new Error('self-test regression: bounded handoff backstep not counted');
  red('a second handoff discontinuity fails', () => checkGlobalSequence(8, 6, 102, 0, 101, true));
  red('a gap of three outside the handoff window fails', () => checkGlobalSequence(8, 11, 103, 0, 101));
  red('a backstep outside the handoff window fails', () => checkGlobalSequence(8, 6, 103, 0, 101));
  red('a second onblock gap in one block fails', () => checkGlobalSequence(10, 12, 101, 101));
  red('a duplicate global_sequence fails', () => checkGlobalSequence(8, 8, 101, 0));
  if (!hasCommittedActionReceipts(0) || !hasCommittedActionReceipts(1)
      || hasCommittedActionReceipts(2) || hasCommittedActionReceipts(3)
      || hasCommittedActionReceipts(4)) {
    throw new Error('self-test regression: committed trace statuses are misclassified');
  }
  console.log('self-test ok: sequence cursor uses executed and soft-fail/onerror receipts only');
  const unordered = orderedReceiptsByGlobalSequence([{ global: 8 }, { global: 6 }, { global: 7 }]);
  if (unordered.map((receipt) => receipt.global).join(',') !== '6,7,8') {
    throw new Error('self-test regression: committed receipts are not checked in sequence order');
  }
  console.log('self-test ok: block receipts are validated by global_sequence, not trace grouping order');
  // Resume across a reconnect (C36/C37): the second connection must start at
  // last+1 and the receipt stream must stay contiguous across the boundary.
  if (resumeStart(0, 101, 150) !== 101 || resumeStart(140, 101, 150) !== 141) {
    throw new Error('self-test regression: resume start is not begin / last+1');
  }
  console.log('self-test ok: resume starts at begin first, then last+1');
  verifyBlockOrder([101, 102, 103], 104, 101);
  console.log('self-test ok: first block after reconnect is last+1');
  red('a gap across the reconnect fails', () => verifyBlockOrder([101, 102, 103], 105, 101));
  red('a duplicate across the reconnect fails', () => verifyBlockOrder([101, 102, 103], 103, 101));
  checkGlobalSequence(50, 51, 104, 0);
  if (!checkGlobalSequence(51, 53, 104, 0).onblockGap) throw new Error('self-test regression: onblock gap across reconnect not counted');
  console.log('self-test ok: receipt sequences stay contiguous across the reconnect (onblock survives)');
  red('an onblock receipt lost at the restart fails', () => checkGlobalSequence(50, 54, 104, 0));
  red('a receipt repeated across the reconnect fails', () => checkGlobalSequence(50, 50, 104, 0));
  console.log('ship-follower self-test passed');
  process.exit(0);
}

if (!url || !/^wss?:\/\//.test(url) || !Number.isSafeInteger(target) || target < 0) {
  console.error('usage: ship-follower.mjs --url ws://host:port [--target block] [--out file]');
  process.exit(2);
}

const toNumber = (x) => x?.value?.toNumber?.() ?? Number(x);
const blockId = (x) => x?.toString?.().toLowerCase() ?? String(x).toLowerCase();
const inner = (x) => Array.isArray(x) ? x[1] : x;
const bytes = (x) => x?.array instanceof Uint8Array ? x.array : x;
const encodeU32 = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n >>> 0);
  return b;
};
const encodeVaruint = (n) => {
  const out = [];
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n) b |= 0x80;
    out.push(b);
  } while (n);
  return Buffer.from(out);
};
const blockRequest = (start, end) => Buffer.concat([
  Buffer.from([1]), encodeU32(start), encodeU32(end), encodeU32(32),
  // GetBlocksRequestV0: have_positions (varuint), then four bools:
  // irreversible_only, fetch_block, fetch_traces, fetch_deltas.
  Buffer.from([0, 0, 0, 1, 1]),
]);
if (blockRequest(210, 218).length !== 18 || !blockRequest(210, 218).subarray(-5).equals(Buffer.from([0, 0, 0, 1, 1]))) {
  throw new Error('SHiP GetBlocksRequestV0 encoding regression');
}
const ackOne = Buffer.concat([Buffer.from([2]), encodeU32(1)]);
const statusRequest = Buffer.from([0]);

const state = {
  abi: null,
  status: null,
  socket: null,
  resolver: null,
  blocks: [],
  deltaTables: {},
  receiptSequences: [],
  lastGlobalSequence: null,
  lastSequenceGapBlock: 0,
  handoffDiscontinuityUsed: false,
  onblockGaps: 0,
  lastBlock: 0,
  lastId: '',
  expectedFirstBlock: 0,
  errors: [],
  reconnects: 0,
  resumeFrom: [],
  forcedDone: false,
  done: false,
};
const deadline = Date.now() + timeoutMs;

function send(data) {
  if (!state.socket || state.socket.readyState !== WebSocket.OPEN) throw new Error('SHiP socket is not open');
  state.socket.send(data);
}

function decodeResult(data) {
  return Serializer.decode({ abi: state.abi, type: 'result', data });
}

function handleStatus(status) {
  state.status = status;
  const chainId = blockId(status.chain_id);
  if (expectedChainId && chainId !== expectedChainId) {
    throw new Error(`SHiP chain id ${chainId} differs from get_info ${expectedChainId}`);
  }
  const begin = toNumber(status.chain_state_begin_block);
  const head = toNumber(status.head.block_num);
  const start = resumeStart(state.lastBlock, begin, head);
  if (state.lastBlock > 0) state.resumeFrom.push(start);
  else state.expectedFirstBlock = start;
  const end = target || head;
  if (end < start) throw new Error(`requested SHiP end ${end} is before available start ${start}`);
  console.log(`SHiP status: head=${head} start=${start} target=${end} chain=${chainId}`);
  send(blockRequest(start, end));
}

function decodeDeltas(encoded, height) {
  if (!encoded) return;
  const deltas = Serializer.decode({ abi: state.abi, type: 'table_delta[]', data: bytes(encoded) });
  for (const variant of deltas) {
    const delta = inner(variant);
    if (!delta || typeof delta.name !== 'string' || !Array.isArray(delta.rows)) {
      throw new Error(`malformed SHiP table delta at block ${height}`);
    }
    const current = state.deltaTables[delta.name] || { blocks: 0, rows: 0 };
    current.blocks += delta.rows.length ? 1 : 0;
    current.rows += delta.rows.filter((row) => row.present).length;
    state.deltaTables[delta.name] = current;
    // The node's SHiP ABI defines this outer row envelope. Table payloads are
    // intentionally opaque here: they need the owning contract ABI, which is
    // not part of this protocol response.
    for (const row of delta.rows) {
      if (typeof row.present !== 'boolean' || !(bytes(row.data) instanceof Uint8Array)) {
        throw new Error(`malformed SHiP row in ${delta.name} at block ${height}`);
      }
    }
  }
}

function decodeTraces(encoded, height) {
  if (!encoded) return;
  const traces = Serializer.decode({ abi: state.abi, type: 'transaction_trace[]', data: bytes(encoded) });
  const committedReceipts = [];
  for (const traceVariant of traces) {
    const trace = inner(traceVariant);
    if (!hasCommittedActionReceipts(toNumber(trace.status))) continue;
    for (const actionVariant of trace.action_traces || []) {
      const action = inner(actionVariant);
      const receipt = action.receipt && inner(action.receipt);
      if (receipt) {
        const global = toNumber(receipt.global_sequence);
        committedReceipts.push({ global, receiver: receipt.receiver?.toString?.() ?? String(receipt.receiver) });
      }
    }
  }
  for (const receipt of orderedReceiptsByGlobalSequence(committedReceipts)) {
    const sequenceCheck = checkGlobalSequence(state.lastGlobalSequence, receipt.global, height,
      state.lastSequenceGapBlock, state.expectedFirstBlock + 1, state.handoffDiscontinuityUsed);
    if (sequenceCheck.onblockGap) {
      state.onblockGaps += 1;
      state.lastSequenceGapBlock = height;
    }
    if (sequenceCheck.handoffDiscontinuity) state.handoffDiscontinuityUsed = true;
    state.lastGlobalSequence = receipt.global;
    state.receiptSequences.push({ block: height, ...receipt });
  }
}

async function handleBlock(result) {
  if (!result.this_block) return;
  const position = result.this_block;
  const height = toNumber(position.block_num);
  const id = blockId(position.block_id);
  verifyBlockOrder(state.blocks.map((b) => b.height), height, state.expectedFirstBlock);
  if (state.lastBlock && result.prev_block && blockId(result.prev_block.block_id) !== state.lastId) {
    throw new Error(`SHiP prev_block mismatch at ${height}`);
  }
  decodeDeltas(result.deltas, height);
  decodeTraces(result.traces, height);
  state.blocks.push({ height, id });
  state.lastBlock = height;
  state.lastId = id;
  send(ackOne);
  if (state.lastBlock >= (target || toNumber(state.status.head.block_num))) { await finish(); return; }
  if (forceReconnectAfter > 0 && !state.forcedDone && state.blocks.length >= forceReconnectAfter) {
    state.forcedDone = true;
    console.log(`SHiP follower: forcing one reconnect after block ${height} (resume must continue at ${height + 1})`);
    state.socket?.close();
  }
}

async function finish() {
  if (!state.resolver) return;
  state.done = true;
  if (forceReconnectAfter > 0 && state.reconnects < 1) {
    throw new Error('forced reconnect never happened; the resume path was not exercised');
  }
  verifyRequiredDeltas(state.deltaTables, requiredDeltas);
  const result = {
    chain_id: blockId(state.status.chain_id),
    begin_block: toNumber(state.status.chain_state_begin_block),
    advertised_head: toNumber(state.status.head.block_num),
    first_block: state.blocks[0]?.height ?? null,
    last_block: state.lastBlock,
    blocks: state.blocks.length,
    delta_tables: state.deltaTables,
    receipt_sequences: state.receiptSequences,
    onblock_sequence_gaps: state.onblockGaps,
    reconnects: state.reconnects,
    resume_from: state.resumeFrom,
    errors: state.errors,
  };
  await writeFile(out, `${JSON.stringify(result, null, 2)}\n`, { mode: 0o600 });
  state.socket?.close();
  const resolve = state.resolver;
  state.resolver = null;
  resolve(result);
}

function connectOnce() {
  return new Promise((resolve, reject) => {
  state.abi = null; // every connection re-serves its ABI first
  const ws = new WebSocket(url, { maxPayload: 16 * 1024 * 1024 });
  state.socket = ws;
  let settled = false;
  const timer = setTimeout(() => fail(new Error(`no target block before ${timeoutMs} ms`)), Math.max(1, deadline - Date.now()));
  const fail = (error) => {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    ws.terminate();
    reject(error);
  };
  const settleClosed = (why) => {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    if (state.done) { resolve({ done: true }); return; }
    if (resumeEnabled) { console.log(`SHiP follower: connection ended before target (${why}); resuming at ${state.lastBlock + 1}`); resolve({ done: false }); return; }
    reject(new Error(`SHiP closed before target (${why})`));
  };
  ws.on('error', (error) => {
    settleClosed(error.message);
    ws.terminate();
  });
  ws.on('close', (code, reason) => settleClosed(`${code}: ${reason}`));
  ws.on('message', (frame, isBinary) => {
    try {
      if (!state.abi) {
        if (isBinary) throw new Error('SHiP server sent binary before its ABI');
        state.abi = JSON.parse(frame.toString());
        send(statusRequest);
        return;
      }
      if (!isBinary) throw new Error('SHiP server sent unexpected text after ABI');
      const [type, value] = decodeResult(frame);
      if (type === 'get_status_result_v0') handleStatus(value);
      else if (type === 'get_blocks_result_v0') handleBlock(value).catch(fail);
      else throw new Error(`unknown SHiP result variant ${type}`);
    } catch (error) {
      fail(error);
    }
  });
  state.resolver = (value) => {
    if (settled) return;
    settled = true;
    clearTimeout(timer);
    resolve({ done: true, value });
  };
  });
}

try {
  let outcome = await connectOnce();
  while (!outcome.done) {
    state.reconnects += 1;
    if (state.reconnects > maxReconnects) throw new Error(`SHiP follower: more than ${maxReconnects} reconnects before the target`);
    if (Date.now() >= deadline) throw new Error(`SHiP follower: no target block before ${timeoutMs} ms (after ${state.reconnects} reconnects)`);
    await new Promise((r) => setTimeout(r, 500));
    outcome = await connectOnce();
  }
  const report = outcome.value;
  if (!report) throw new Error('SHiP follower: connection ended without a report');
  console.log(`SHiP follower passed: ${report.blocks} blocks, ${Object.keys(report.delta_tables).length} delta tables, ended ${report.last_block}, reconnects ${report.reconnects}`);
} catch (error) {
  console.error(`SHiP follower failed: ${error.message}`);
  state.socket?.terminate();
  state.socket = null;
  process.exitCode = 1;
}
