import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { stable } from '../lib/format.js';
import { sample, START, PRIMARY, SECONDARY } from './harness.js';
import { policy } from '../lib/policy.js';
import { signResumeBatch, verifyResumeBatch } from '../evidence/resume.js';
import { adjudicateResume, evaluateResumptions } from '../gate/resume.js';
import { resumeSample, R_START, R_PRIMARY, R_SECONDARY, OLD_TRUST_PIN, NEW_TRUST_PIN } from '../operator/resume-example.js';
import { runResumeAcceptance } from '../operator/resume-acceptance.js';

const CLI = fileURLToPath(new URL('../operator/main.js', import.meta.url));

function tool(options) {
  const result = spawnSync(process.execPath, [CLI, ...options], { encoding: 'utf-8', timeout: 10000 });
  if (result.error) throw result.error;
  if (result.status === 0) return { status: 0, data: JSON.parse(result.stdout) };
  const errors = result.stderr.split('\n').filter(line => line.startsWith('{'));
  assert.equal(errors.length, 1, result.stderr);
  return { status: result.status, error: JSON.parse(errors[0]) };
}

function resumeRecord(overrides) {
  const data = sample();
  const route = data.auth.routes.get(PRIMARY);
  return {
    id: 'resume-unit', route: PRIMARY, scenario: 'routine', session: 'sess-unit',
    resumedAt: START + 100,
    original: { batch: 'd'.repeat(64), exchange: 'orig-unit' },
    request: { target: route.target, method: 'POST' },
    outbound: {
      target: route.target, method: 'POST', elapsedMs: 1, state: 'transmitted',
      fields: route.mandatory, response: { result: 'accepted', next: null }, channel: { version: '1.3' },
    },
    ...overrides,
  };
}

function originalExchange(data, pin) {
  return data.item('orig-unit', PRIMARY, 'routine', START + 50, {
    tls: { version: '1.3', pin: pin ?? 'a'.repeat(64), peerVerified: true, clientVerified: true },
  });
}

test('the two-review resumption scenario classifies all three states and approves after evidence', () => {
  const summary = runResumeAcceptance();
  assert.deepEqual(summary.review1.blockers, [R_PRIMARY]);
  assert.equal(summary.review1.states['resume-continue'].status, 'continuing');
  assert.equal(summary.review1.states['resume-continue'].label, '确实继续');
  assert.equal(summary.review1.states['resume-pending'].status, 'awaiting-evidence');
  assert.equal(summary.review1.states['resume-pending'].label, '暂待补证');
  assert.equal(summary.review1.states['resume-stale'].status, 'no-inheritance');
  assert.equal(summary.review1.states['resume-stale'].label, '无权承继');
  assert.equal(summary.review1.approveAttempt, 'review-blocked');
  assert.deepEqual(summary.review2.blockers, []);
  assert.equal(summary.review2.states['resume-pending'].status, 'continuing');
  assert.equal(summary.review2.states['resume-stale'].status, 'no-inheritance');
  assert.equal(summary.review2.approval.active, summary.candidate);
  assert.equal(summary.activeAfter, summary.candidate);
  assert.equal(summary.journal.releases, 1);
  assert.equal(summary.journal.resumeBatches, 3);
  assert.equal(summary.packageProof.digest, summary.review2.digest);
  assert.deepEqual(summary.packageProof.blockers, []);
  assert.equal(summary.packageProof.resumePackets, 2);
  // History under the old generation was valid; under the new one it has no inheritance.
  assert.equal(summary.queries.historyOldPolicy['resume-hist-ok'].status, 'continuing');
  assert.equal(summary.queries.historyNewPolicy['resume-hist-ok'].status, 'no-inheritance');
  assert.equal(summary.frozenReview1Pending.status, 'awaiting-evidence');
});

test('resumption documents are signed, scope-checked and reject contract drift', () => {
  const assets = resumeSample(R_START);
  const record = assets.resumeRecord({
    id: 'contract-one', route: R_PRIMARY, session: 'sess-contract', resumedAt: R_START + 100,
    originalBatch: 'd'.repeat(64), originalExchange: 'missing-orig',
  });
  const packet = assets.resumePacket('contract-batch', assets.baselineDigest, R_START + 200, [record]);
  const verified = verifyResumeBatch(packet, assets.authority);
  assert.equal(verified.body.records[0].id, 'contract-one');
  assert.equal(verified.digest, assets.batchDigest(packet));
  assert.throws(() => verifyResumeBatch(structuredClone(packet), { ...assets.authority, digest: 'e'.repeat(64) }),
    { code: 'registry-binding' });
  const tampered = structuredClone(packet);
  tampered.body.records[0].session = 'other-session';
  assert.throws(() => verifyResumeBatch(tampered, assets.authority), { code: 'signature' });
  const outOfScope = assets.resumePacket('scope-batch', assets.baselineDigest, R_START + 200, [record], 1);
  assert.throws(() => verifyResumeBatch(outOfScope, assets.authority), { code: 'collector-scope' });
  const early = assets.resumeRecord({
    id: 'early-record', route: R_PRIMARY, session: 'sess-early', resumedAt: R_START - 20_000,
    originalBatch: 'd'.repeat(64), originalExchange: 'x',
  });
  const earlyPacket = assets.resumePacket('early-batch', assets.baselineDigest, R_START + 200, [early]);
  assert.throws(() => verifyResumeBatch(earlyPacket, assets.authority), { code: 'capture-time' });
  const drifted = {
    version: 1, id: 'drift', registry: assets.authority.digest, collector: 'review-station',
    policy: assets.baselineDigest, issuedAt: R_START + 200,
    records: [{ ...record, unexpected: true }],
  };
  assert.throws(() => signResumeBatch(drifted, generateKeyPairSync('ed25519').privateKey), { code: 'shape' });
  assert.throws(() => signResumeBatch(drifted, generateKeyPairSync('x25519').privateKey), { code: 'key' });
});

test('adjudication confirms a fully aligned lineage', () => {
  const data = sample();
  const rule = policy(data.baseline, data.auth).rules.get(PRIMARY);
  const original = { payload: originalExchange(data), batch: 'b'.repeat(64), collector: 'review-station',
    policyDigest: data.auth.digest, rule };
  const verdict = adjudicateResume(data.auth, rule, resumeRecord(), () => original);
  assert.equal(verdict.status, 'continuing');
  assert.equal(verdict.statusLabel, '确实继续');
  assert.deepEqual(verdict.findings, []);
  assert.equal(verdict.original.pin, 'a'.repeat(64));
});

test('a present resume record without its original evidence stays pending', () => {
  const data = sample();
  const rule = policy(data.baseline, data.auth).rules.get(PRIMARY);
  const verdict = adjudicateResume(data.auth, rule, resumeRecord(), () => null);
  assert.equal(verdict.status, 'awaiting-evidence');
  assert.equal(verdict.statusLabel, '暂待补证');
  assert.ok(verdict.findings.some(finding => finding.code === 'original-evidence-missing'));
  assert.equal(verdict.original, null);
});

test('a trust pin change supersedes the inherited old authentication', () => {
  const data = sample();
  const baselineRule = policy(data.baseline, data.auth).rules.get(PRIMARY);
  const rotated = policy(data.candidate('rotation', [PRIMARY, { pin: 'c'.repeat(64) }]), data.auth).rules.get(PRIMARY);
  const original = { payload: originalExchange(data, 'a'.repeat(64)), batch: 'b'.repeat(64),
    collector: 'review-station', policyDigest: policy(data.baseline, data.auth).digest, rule: baselineRule };
  const verdict = adjudicateResume(data.auth, rotated, resumeRecord(), () => original);
  assert.equal(verdict.status, 'no-inheritance');
  assert.equal(verdict.statusLabel, '无权承继');
  assert.ok(verdict.findings.some(finding => finding.code === 'inherited-trust-superseded'));
});

test('lineage elements must stay on the same registered route and compliant outbound', () => {
  const data = sample();
  const rule = policy(data.baseline, data.auth).rules.get(PRIMARY);
  const original = { payload: originalExchange(data), batch: 'b'.repeat(64), collector: 'review-station',
    policyDigest: policy(data.baseline, data.auth).digest, rule };
  const wrongTarget = resumeRecord({
    request: { target: data.routes[1].target, method: 'POST' },
    outbound: { ...resumeRecord().outbound, target: data.routes[1].target },
  });
  const misaligned = adjudicateResume(data.auth, rule, wrongTarget, () => original);
  assert.equal(misaligned.status, 'no-inheritance');
  assert.ok(misaligned.findings.some(finding => finding.code === 'resume-request-destination'));
  assert.ok(misaligned.findings.some(finding => finding.code === 'resume-outbound-destination'));

  const leaky = resumeRecord({ outbound: { ...resumeRecord().outbound, fields: ['private-contact'] } });
  const leaked = adjudicateResume(data.auth, rule, leaky, () => original);
  assert.equal(leaked.status, 'no-inheritance');
  assert.ok(leaked.findings.some(finding => finding.code === 'unauthorized-field'));

  const wrongOriginalRoute = {
    ...original,
    payload: data.item('orig-unit', SECONDARY, 'routine', START + 50),
  };
  const crossRoute = adjudicateResume(data.auth, rule, resumeRecord(), () => wrongOriginalRoute);
  assert.equal(crossRoute.status, 'no-inheritance');
  assert.ok(crossRoute.findings.some(finding => finding.code === 'resume-original-route'));
});

test('evaluateResumptions tallies both policy sides in review order', () => {
  const data = sample();
  const active = policy(data.baseline, data.auth);
  const candidate = policy(data.candidate('same'), data.auth);
  const record = resumeRecord();
  const items = [{ batch: 'b'.repeat(64), collector: 'review-station', payload: record }];
  const section = evaluateResumptions(data.auth, active, candidate, items, items, () => null);
  assert.equal(section.active[0].status, 'awaiting-evidence');
  assert.equal(section.candidate[0].status, 'awaiting-evidence');
  assert.deepEqual(section.counts.candidate,
    { continuing: 0, 'awaiting-evidence': 1, 'no-inheritance': 0 });
});

test('CLI imports resumption packets and the query returns the three-state verdict', t => {
  const assets = resumeSample(Date.now());
  const dir = mkdtempSync(join(tmpdir(), 'resume-cli-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const db = join(dir, 'cli.db');
  const write = (name, value) => {
    const path = join(dir, name);
    writeFileSync(path, stable(value) + '\n');
    return path;
  };
  const registryPath = write('registry.json', assets.directory);
  const baselinePath = write('baseline.json', assets.baseline);
  const init = tool(['init', '--db', db, '--registry', registryPath, '--baseline', baselinePath]);
  assert.equal(init.status, 0, JSON.stringify(init));
  const help = spawnSync(process.execPath, [CLI, '--help'], { encoding: 'utf-8' });
  assert.match(help.stdout, /resume-import/);
  assert.match(help.stdout, /\bresume\b/);

  const t0 = Date.now();
  const record = assets.resumeRecord({
    id: 'cli-resume-one', route: R_PRIMARY, session: 'sess-cli', resumedAt: t0 - 1000,
    originalBatch: 'e'.repeat(64), originalExchange: 'not-imported-orig',
  });
  const packetPath = write('resume.json', assets.resumePacket('cli-resume-batch', assets.baselineDigest, t0, [record]));
  const imported = tool(['resume-import', '--db', db, '--input', packetPath]);
  assert.equal(imported.status, 0, JSON.stringify(imported));
  assert.equal(imported.data.records, 1);
  const again = tool(['resume-import', '--db', db, '--input', packetPath]);
  assert.equal(again.data.duplicate, true);

  const queryPath = write('query.json', { from: t0 - 60_000, through: t0, policy: assets.baselineDigest });
  const queried = tool(['resume', '--db', db, '--input', queryPath]);
  assert.equal(queried.status, 0, JSON.stringify(queried));
  assert.equal(queried.data.total, 1);
  assert.equal(queried.data.verdicts[0].id, 'cli-resume-one');
  assert.equal(queried.data.verdicts[0].status, 'awaiting-evidence');
  assert.equal(queried.data.verdicts[0].statusLabel, '暂待补证');
  assert.deepEqual(queried.data.counts,
    { continuing: 0, 'awaiting-evidence': 1, 'no-inheritance': 0 });

  const badQuery = write('bad-query.json', { from: t0, through: t0 - 1, policy: assets.baselineDigest });
  const failed = tool(['resume', '--db', db, '--input', badQuery]);
  assert.equal(failed.status, 1);
  assert.equal(failed.error.code, 'review-window');
});
