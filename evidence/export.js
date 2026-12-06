import { evaluate, MAX_OBSERVATIONS, windowBounds } from '../gate/review.js';
import { registry } from '../lib/register.js';
import { policy } from '../lib/policy.js';
import { bounded, check, compare, distinct, hex, id, shape } from '../lib/format.js';
import { verifyBatch } from './signed.js';
import { verifyResumeBatch } from './resume.js';

function reviewSide(raw, name, loaded, expectedPolicy, scope, lowerBound, used) {
  const list = distinct(bounded(raw, MAX_OBSERVATIONS, name).map(pair => {
    check(Array.isArray(pair) && pair.length === 2, 'binding-shape', 'An input reference requires a batch and exchange');
    return [hex(pair[0], 'batch digest'), id(pair[1], 'exchange id')];
  }), pair => pair.join('/'), name);
  return list.map(([batch, exchange]) => {
    const envelope = loaded.get(batch);
    check(envelope && envelope.body.policy === expectedPolicy, 'proof-policy', 'Referenced observation is missing or belongs to another policy');
    const payload = envelope.exchanges.get(exchange);
    check(payload && payload.capturedAt >= lowerBound && payload.capturedAt < scope.through,
      'proof-window', 'Referenced capture does not belong in the original period');
    used.add(batch);
    return { batch, collector: envelope.body.collector, payload };
  }).sort((a, b) => a.payload.capturedAt - b.payload.capturedAt || compare(a.collector, b.collector) ||
    compare(a.payload.id, b.payload.id));
}

function resumeSide(raw, name, loaded, scope, lowerBound) {
  const list = distinct(bounded(raw, MAX_OBSERVATIONS, name).map(pair => {
    check(Array.isArray(pair) && pair.length === 2, 'binding-shape', 'A resume reference requires a batch and record');
    return [hex(pair[0], 'resume batch digest'), id(pair[1], 'resumption record id')];
  }), pair => pair.join('/'), name);
  return list.map(([batch, recordId]) => {
    const envelope = loaded.get(batch);
    check(envelope, 'proof-resume', 'Referenced resumption packet is missing');
    const payload = envelope.records.get(recordId);
    check(payload && payload.resumedAt >= lowerBound && payload.resumedAt < scope.through,
      'proof-window', 'Referenced resumption does not belong in the original period');
    return { batch, collector: envelope.body.collector, payload };
  }).sort((a, b) => a.payload.resumedAt - b.payload.resumedAt || compare(a.collector, b.collector) ||
    compare(a.payload.id, b.payload.id));
}

export function verifyReviewPackage(raw, expected) {
  shape(raw, ['version', 'registry', 'active', 'candidate', 'review', 'reviewedAt', 'stagedAt', 'window',
    'bindings', 'packets', 'resumePackets', 'extraPolicies'], 'review package');
  shape(expected, ['registry', 'review'], 'independently recorded anchors');
  check(raw.version === 1, 'version', 'review package version');
  const authority = registry(raw.registry);
  check(authority.digest === hex(expected.registry, 'registry anchor') &&
    raw.review === hex(expected.review, 'review anchor'), 'proof-anchor', 'Package does not match the independent anchors');
  const active = policy(raw.active, authority);
  const candidate = policy(raw.candidate, authority);
  shape(raw.window, ['from', 'through'], 'review window');
  const window = windowBounds(raw.window.from, raw.window.through, raw.reviewedAt, false);
  const stagedAt = raw.stagedAt;
  check(Number.isSafeInteger(stagedAt) && stagedAt >= 0 && stagedAt <= raw.reviewedAt,
    'proof-window', 'Staging time is later than the original review');
  shape(raw.bindings, ['active', 'candidate', 'resume'], 'proof input references');
  shape(raw.bindings.resume, ['active', 'candidate'], 'proof resumption references');
  const envelopes = distinct(bounded(raw.packets, MAX_OBSERVATIONS, 'signed packets').map(value =>
    verifyBatch(value, authority)), item => item.digest, 'signed packets');
  const seen = new Set();
  for (const item of envelopes) {
    check(item.body.issuedAt <= raw.reviewedAt, 'proof-window', 'Packet was issued after the original review');
    for (const payload of item.body.exchanges) {
      const identity = `${item.body.collector}/${payload.id}`;
      check(!seen.has(identity), 'proof-replay', 'Packet list repeats a collector exchange');
      seen.add(identity);
    }
    item.exchanges = new Map(item.body.exchanges.map(payload => [payload.id, payload]));
  }
  const loaded = new Map(envelopes.map(item => [item.digest, item]));
  const used = new Set();
  const observations = {
    active: reviewSide(raw.bindings.active, 'active references', loaded, active.digest, window, window.from, used),
    candidate: reviewSide(raw.bindings.candidate, 'candidate references', loaded, candidate.digest, window,
      Math.max(window.from, stagedAt), used),
  };

  const resumeEnvelopes = distinct(bounded(raw.resumePackets, MAX_OBSERVATIONS, 'resumption packets').map(value =>
    verifyResumeBatch(value, authority)), item => item.digest, 'resumption packets');
  const resumeSeen = new Set();
  for (const item of resumeEnvelopes) {
    check(item.body.issuedAt <= raw.reviewedAt, 'proof-window', 'Resumption packet was issued after the original review');
    for (const payload of item.body.records) {
      const identity = `${item.body.collector}/${payload.id}`;
      check(!resumeSeen.has(identity), 'proof-replay', 'Resume packet list repeats a collector record');
      resumeSeen.add(identity);
    }
    item.records = new Map(item.body.records.map(payload => [payload.id, payload]));
  }
  const resumeLoaded = new Map(resumeEnvelopes.map(item => [item.digest, item]));
  const resumeUsed = new Set();
  const trackResume = list => list.map(item => { resumeUsed.add(item.batch); return item; });
  const resumeActive = trackResume(resumeSide(raw.bindings.resume.active, 'active resume references',
    resumeLoaded, window, window.from));
  const resumeCandidate = trackResume(resumeSide(raw.bindings.resume.candidate, 'candidate resume references',
    resumeLoaded, window, Math.max(window.from, stagedAt)));
  check(resumeUsed.size === resumeLoaded.size, 'proof-extra', 'Package contains unrelated resumption packets');

  const extraPolicies = new Map();
  for (const document of distinct(bounded(raw.extraPolicies, 16, 'extra policies').map(value => policy(value, authority)),
    item => item.digest, 'extra policies')) {
    extraPolicies.set(document.digest, document);
  }
  const policyByDigest = new Map([[active.digest, active], [candidate.digest, candidate], ...extraPolicies]);
  // Original full-connection batches live among the observation packets; mark them as
  // used so the package's packet closure stays exact.
  const resolveOriginal = reference => {
    const envelope = loaded.get(reference.batch);
    if (!envelope) return null;
    const payload = envelope.exchanges.get(reference.exchange);
    if (!payload) return null;
    used.add(reference.batch);
    const originPolicy = policyByDigest.get(envelope.body.policy) ?? null;
    return { payload, batch: reference.batch, collector: envelope.body.collector,
      policyDigest: envelope.body.policy, rule: originPolicy?.rules.get(payload.route) ?? null };
  };

  const rebuilt = evaluate(authority, active, candidate, window, observations, stagedAt,
    { resumeActive, resumeCandidate, resolveOriginal });
  check(used.size === loaded.size, 'proof-extra', 'Package contains unrelated batches');
  check(rebuilt.digest === expected.review, 'proof-review', 'Reconstructed result differs from the trusted review');
  return { digest: rebuilt.digest, report: rebuilt.report, packets: used.size,
    resumePackets: resumeUsed.size };
}
