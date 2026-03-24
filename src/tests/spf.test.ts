/**
 * SPF validation tests.
 * Uses the shared DNS mock so that only one patch is applied to dns.resolveTxt.
 */
import assert from 'node:assert/strict';
import { setMockTxt, clearMockTxt } from './dnsMock.js';
import { validateSPF } from '../backend/services/authentication/spf.js';

function pass(name: string): void {
  console.log(`  ✓ ${name}`);
}

function fail(name: string, err: unknown): void {
  console.error(`  ✗ ${name}: ${err instanceof Error ? err.message : String(err)}`);
  throw err;
}

// --- Test cases ---------------------------------------------------------------

async function testParseSPFRecordBasicIP4(): Promise<void> {
  const name = 'parseSPFRecord – basic ip4 mechanism';
  try {
    setMockTxt({ 'example.com': [['v=spf1 ip4:203.0.113.5 -all']] });
    const result = await validateSPF('203.0.113.5', 'example.com', 'sender@example.com');
    assert.equal(result.result, 'pass', 'ip4 match should pass');
    pass(name);
  } catch (e) { fail(name, e); }
}

async function testParseSPFRecordMultipleIPv4(): Promise<void> {
  const name = 'parseSPFRecord – multiple ip4 mechanisms';
  try {
    setMockTxt({ 'example.com': [['v=spf1 ip4:10.0.0.0/8 ip4:192.168.1.1 -all']] });
    const r1 = await validateSPF('10.0.0.1', 'example.com', 'a@example.com');
    assert.equal(r1.result, 'pass', '10.0.0.1 should match /8 network');
    const r2 = await validateSPF('192.168.1.1', 'example.com', 'a@example.com');
    assert.equal(r2.result, 'pass', '192.168.1.1 exact match should pass');
    pass(name);
  } catch (e) { fail(name, e); }
}

async function testEvaluateIPv4CIDR(): Promise<void> {
  const name = 'evaluateIP – ip4 CIDR matching';
  try {
    setMockTxt({ 'example.com': [['v=spf1 ip4:192.168.0.0/16 -all']] });
    const hit = await validateSPF('192.168.5.5', 'example.com', 'x@example.com');
    assert.equal(hit.result, 'pass', '192.168.5.5 inside /16 should pass');
    const miss = await validateSPF('10.0.0.1', 'example.com', 'x@example.com');
    assert.equal(miss.result, 'fail', '10.0.0.1 outside /16 should fail');
    pass(name);
  } catch (e) { fail(name, e); }
}

async function testEvaluateIPv6Exact(): Promise<void> {
  const name = 'evaluateIP – ip6 exact match';
  try {
    setMockTxt({ 'example.com': [['v=spf1 ip6:2001:db8::1 -all']] });
    const hit = await validateSPF('2001:db8::1', 'example.com', 'x@example.com');
    assert.equal(hit.result, 'pass', 'exact IPv6 match should pass');
    const miss = await validateSPF('2001:db8::2', 'example.com', 'x@example.com');
    assert.equal(miss.result, 'fail', 'different IPv6 should fail');
    pass(name);
  } catch (e) { fail(name, e); }
}

async function testAllMechanismPass(): Promise<void> {
  const name = 'evaluateSPFResult – +all (pass all)';
  try {
    setMockTxt({ 'example.com': [['v=spf1 +all']] });
    const result = await validateSPF('1.2.3.4', 'example.com', 'x@example.com');
    assert.equal(result.result, 'pass');
    pass(name);
  } catch (e) { fail(name, e); }
}

async function testAllMechanismFail(): Promise<void> {
  const name = 'evaluateSPFResult – -all (fail all)';
  try {
    setMockTxt({ 'example.com': [['v=spf1 -all']] });
    const result = await validateSPF('1.2.3.4', 'example.com', 'x@example.com');
    assert.equal(result.result, 'fail');
    pass(name);
  } catch (e) { fail(name, e); }
}

async function testAllMechanismSoftFail(): Promise<void> {
  const name = 'evaluateSPFResult – ~all (softfail)';
  try {
    setMockTxt({ 'example.com': [['v=spf1 ~all']] });
    const result = await validateSPF('1.2.3.4', 'example.com', 'x@example.com');
    assert.equal(result.result, 'softfail');
    pass(name);
  } catch (e) { fail(name, e); }
}

async function testAllMechanismNeutral(): Promise<void> {
  const name = 'evaluateSPFResult – ?all (neutral)';
  try {
    setMockTxt({ 'example.com': [['v=spf1 ?all']] });
    const result = await validateSPF('1.2.3.4', 'example.com', 'x@example.com');
    assert.equal(result.result, 'neutral');
    pass(name);
  } catch (e) { fail(name, e); }
}

async function testMissingSPFRecord(): Promise<void> {
  const name = 'none result – no SPF record in DNS';
  try {
    setMockTxt({});
    const result = await validateSPF('1.2.3.4', 'nodns.example', 'x@nodns.example');
    assert.equal(result.result, 'none');
    assert.match(result.explanation, /No SPF record/i);
    pass(name);
  } catch (e) { fail(name, e); }
}

async function testPermerrorTooManyLookups(): Promise<void> {
  const name = 'permerror – >10 DNS lookups via include: chain';
  try {
    const chain: Record<string, string[][]> = {};
    for (let i = 0; i < 12; i++) {
      chain[`chain${i}.example`] = [[`v=spf1 include:chain${i + 1}.example -all`]];
    }
    chain['chain12.example'] = [['v=spf1 -all']];
    setMockTxt(chain);
    const result = await validateSPF('1.2.3.4', 'chain0.example', 'x@chain0.example');
    assert.equal(result.result, 'permerror');
    pass(name);
  } catch (e) { fail(name, e); }
}

async function testLookupCountTracked(): Promise<void> {
  const name = 'lookupCount – is incremented and returned';
  try {
    setMockTxt({ 'counted.example': [['v=spf1 ip4:1.1.1.1 -all']] });
    const result = await validateSPF('1.1.1.1', 'counted.example', 'x@counted.example');
    assert.ok(result.lookupCount >= 1, 'lookupCount should be at least 1');
    pass(name);
  } catch (e) { fail(name, e); }
}

// --- Entry point --------------------------------------------------------------
export async function runTests(): Promise<void> {
  console.log('SPF Tests:');
  await testParseSPFRecordBasicIP4();
  await testParseSPFRecordMultipleIPv4();
  await testEvaluateIPv4CIDR();
  await testEvaluateIPv6Exact();
  await testAllMechanismPass();
  await testAllMechanismFail();
  await testAllMechanismSoftFail();
  await testAllMechanismNeutral();
  await testMissingSPFRecord();
  await testPermerrorTooManyLookups();
  await testLookupCountTracked();
  clearMockTxt();
}
