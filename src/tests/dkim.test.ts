/**
 * DKIM verification tests.
 * Uses the shared DNS mock so no real network calls are made.
 * All DKIM-Signature headers are written as a single line (no folding)
 * because verifyDKIM splits on newlines before passing to the parser.
 */
import assert from 'node:assert/strict';
import { setMockTxt, clearMockTxt } from './dnsMock.js';
import { verifyDKIM } from '../backend/services/authentication/dkim.js';

function pass(name: string): void {
  console.log(`  ✓ ${name}`);
}

function fail(name: string, err: unknown): void {
  console.error(`  ✗ ${name}: ${err instanceof Error ? err.message : String(err)}`);
  throw err;
}

// Build a minimal valid email headers string with the given DKIM-Signature value
// (all on one line – no folding).
function makeHeaders(dkimValue: string, from = 'sender@example.com'): string {
  return [
    `DKIM-Signature: ${dkimValue}`,
    `From: ${from}`,
    'To: recv@example.com',
    'Subject: Test',
  ].join('\r\n');
}

// --- Test cases ---------------------------------------------------------------

async function testParseDKIMHeaderBasic(): Promise<void> {
  const name = 'parseDKIMHeader – well-formed header: domain/selector/algorithm extracted';
  try {
    setMockTxt({ 'selector1._domainkey.example.com': [] });
    const headers = makeHeaders(
      'v=1; a=rsa-sha256; d=example.com; s=selector1; c=relaxed/relaxed; bh=abc123=; b=sig==; h=from:to:subject',
    );
    const result = await verifyDKIM(headers, 'example.com');
    // Header WAS parsed → domain/selector populated; no key → fail (not none/permerror)
    assert.equal(result.domain, 'example.com', 'domain should be extracted from d= tag');
    assert.equal(result.selector, 'selector1', 'selector should be extracted from s= tag');
    assert.equal(result.algorithm, 'rsa-sha256', 'algorithm should be extracted from a= tag');
    assert.equal(result.result, 'fail', 'no public key → fail result');
    pass(name);
  } catch (e) { fail(name, e); }
}

async function testParseDKIMHeaderAllFields(): Promise<void> {
  const name = 'parseDKIMHeader – v, a, d, s, bh, b, h, c fields all parsed';
  try {
    setMockTxt({ 'dkim2024._domainkey.mail.org': [] });
    const headers = makeHeaders(
      'v=1; a=rsa-sha1; d=mail.org; s=dkim2024; c=simple/simple; bh=bodyHash==; b=sigData==; h=from:date',
      'x@mail.org',
    );
    const result = await verifyDKIM(headers, 'mail.org');
    assert.equal(result.domain, 'mail.org');
    assert.equal(result.selector, 'dkim2024');
    assert.equal(result.algorithm, 'rsa-sha1');
    assert.notEqual(result.result, 'permerror', 'complete header should not yield permerror');
    pass(name);
  } catch (e) { fail(name, e); }
}

async function testValidateDKIMFieldsMissingRequired(): Promise<void> {
  const name = 'validateDKIMFields – missing bh= and b= fields returns permerror';
  try {
    // No bh= or b= → parseDKIMSignature returns null → permerror
    const headers = makeHeaders('v=1; a=rsa-sha256; d=example.com; s=sel1');
    const result = await verifyDKIM(headers, 'example.com');
    assert.equal(result.result, 'permerror', 'missing required fields should yield permerror');
    assert.match(result.explanation, /parse/i);
    pass(name);
  } catch (e) { fail(name, e); }
}

async function testValidateDKIMFieldsMissingDomain(): Promise<void> {
  const name = 'validateDKIMFields – missing d= field returns permerror';
  try {
    const headers = makeHeaders('v=1; a=rsa-sha256; s=sel1; bh=x==; b=y==');
    const result = await verifyDKIM(headers, 'example.com');
    assert.equal(result.result, 'permerror');
    pass(name);
  } catch (e) { fail(name, e); }
}

async function testValidateDKIMFieldsMissingSelector(): Promise<void> {
  const name = 'validateDKIMFields – missing s= field returns permerror';
  try {
    const headers = makeHeaders('v=1; a=rsa-sha256; d=example.com; bh=x==; b=y==');
    const result = await verifyDKIM(headers, 'example.com');
    assert.equal(result.result, 'permerror');
    pass(name);
  } catch (e) { fail(name, e); }
}

async function testGetDKIMDomain(): Promise<void> {
  const name = 'getDKIMDomain – domain and selector reflected in result';
  try {
    setMockTxt({ 'smtp2024._domainkey.mycompany.io': [] });
    const headers = makeHeaders(
      'v=1; a=rsa-sha256; d=mycompany.io; s=smtp2024; bh=BH==; b=SIG==; h=from',
      'hr@mycompany.io',
    );
    const result = await verifyDKIM(headers, 'mycompany.io');
    assert.equal(result.domain, 'mycompany.io', 'domain must match d= tag');
    assert.equal(result.selector, 'smtp2024', 'selector must match s= tag');
    pass(name);
  } catch (e) { fail(name, e); }
}

async function testMissingDKIMSignatureHeader(): Promise<void> {
  const name = 'none result – no DKIM-Signature header present';
  try {
    const headers = [
      'From: sender@example.com',
      'To: recv@example.com',
      'Subject: Hello',
    ].join('\r\n');
    const result = await verifyDKIM(headers, 'example.com');
    assert.equal(result.result, 'none', 'missing header should give none result');
    assert.match(result.explanation, /No DKIM-Signature/i);
    assert.equal(result.domain, '');
    assert.equal(result.selector, '');
    pass(name);
  } catch (e) { fail(name, e); }
}

async function testDKIMPublicKeyNotInDNS(): Promise<void> {
  const name = 'fail result – DKIM header valid but no public key in DNS';
  try {
    setMockTxt({ 'k1._domainkey.example.net': [] });
    const headers = makeHeaders(
      'v=1; a=rsa-sha256; d=example.net; s=k1; bh=hash==; b=signature==; h=from',
      'x@example.net',
    );
    const result = await verifyDKIM(headers, 'example.net');
    assert.equal(result.result, 'fail');
    assert.match(result.explanation, /public key not found/i);
    pass(name);
  } catch (e) { fail(name, e); }
}

async function testDKIMHeaderCaseInsensitive(): Promise<void> {
  const name = 'parseDKIMHeader – lowercase header name is found';
  try {
    // verifyDKIM looks for l.toLowerCase().startsWith('dkim-signature:')
    const headers = [
      'dkim-signature: v=1; a=rsa-sha256; d=case.example; s=cs1; bh=x==; b=y==; h=from',
      'From: a@case.example',
    ].join('\r\n');
    setMockTxt({ 'cs1._domainkey.case.example': [] });
    const result = await verifyDKIM(headers, 'case.example');
    assert.notEqual(result.result, 'none', 'lowercase header name should still be found');
    pass(name);
  } catch (e) { fail(name, e); }
}

// --- Entry point --------------------------------------------------------------
export async function runTests(): Promise<void> {
  console.log('DKIM Tests:');
  await testParseDKIMHeaderBasic();
  await testParseDKIMHeaderAllFields();
  await testValidateDKIMFieldsMissingRequired();
  await testValidateDKIMFieldsMissingDomain();
  await testValidateDKIMFieldsMissingSelector();
  await testGetDKIMDomain();
  await testMissingDKIMSignatureHeader();
  await testDKIMPublicKeyNotInDNS();
  await testDKIMHeaderCaseInsensitive();
  clearMockTxt();
}
