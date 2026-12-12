#!/usr/bin/env node
// Read-only WharfKit parity check against the live native /v1 endpoint.
import assert from 'node:assert/strict';
import { APIClient } from '@wharfkit/antelope';

const url = process.env.PARITY_API_URL;
const expectedChainId = (process.env.PARITY_CHAIN_ID || '').toLowerCase();
const accountName = process.env.PARITY_ACCOUNT || 'eosio';
assert(url, 'PARITY_API_URL is required');
assert(expectedChainId, 'PARITY_CHAIN_ID is required');

const client = new APIClient({ url });
const info = await client.v1.chain.get_info();
assert.equal(String(info.chain_id).toLowerCase(), expectedChainId, 'WharfKit get_info chain id differs');
const account = await client.v1.chain.get_account(accountName);
assert.equal(String(account.account_name), accountName, 'WharfKit get_account returned the wrong account');
assert(Array.isArray(account.permissions) && account.permissions.length > 0, 'account permissions are missing');
console.log(`WharfKit parity passed: get_info and get_account(${accountName}) on ${expectedChainId}`);
