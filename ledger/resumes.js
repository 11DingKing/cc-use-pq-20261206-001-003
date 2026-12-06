import { verifyArrival } from '../evidence/signed.js';
import { verifyResumeBatch } from '../evidence/resume.js';
import { MAX_OBSERVATIONS } from '../gate/review.js';
import { check, compare, hex, parse, stable } from '../lib/format.js';
import { event } from './timeline.js';

function span(records) {
  const times = records.map(entry => entry.resumedAt);
  return { first: Math.min(...times), last: Math.max(...times) };
}

function consistentIndex(record, row, batch) {
  return record && batch.body.policy === row.policy && batch.body.collector === row.collector &&
    record.route === row.route && record.resumedAt === row.resumed;
}

export function admitResume(q, authorized, raw, at) {
  const verified = verifyResumeBatch(raw, authorized);
  verifyArrival(verified, at);
  const { body, digest } = verified;
  const policy = q.get('SELECT digest FROM policies WHERE digest=?', body.policy);
  check(policy, 'observation-policy', 'The reported policy is not recorded');
  const old = q.get('SELECT digest FROM resume_batches WHERE collector=? AND name=?', body.collector, body.id);
  if (old) {
    check(old.digest === digest, 'batch-conflict', 'Resume batch identifier already refers to a different signed packet');
    loadResumeBatch(q, authorized, old.digest);
    return { digest, duplicate: true, records: body.records.length };
  }
  const coverage = span(body.records);
  q.run('INSERT INTO resume_batches VALUES (?,?,?,?,?,?,?,?,?)', digest, body.collector, body.id, body.policy,
    body.issuedAt, at, coverage.first, coverage.last, stable(verified.packet));
  for (const record of body.records) {
    const conflict = q.get('SELECT batch FROM resume_records WHERE collector=? AND identifier=?',
      body.collector, record.id);
    check(!conflict, 'resume-record-conflict', 'Collector has already attached this resumption to another batch');
    q.run('INSERT INTO resume_records VALUES (?,?,?,?,?,?)', body.collector, record.id, digest, body.policy,
      record.resumedAt, record.route);
  }
  event(q, at, 'resume-admitted', digest,
    { collector: body.collector, policy: body.policy, records: body.records.length });
  return { digest, duplicate: false, records: body.records.length };
}

export function loadResumeBatch(q, authorized, reference) {
  const row = q.get('SELECT * FROM resume_batches WHERE digest=?', hex(reference, 'resume batch digest'));
  check(row, 'resume-batch-missing', 'Recorded resumption batch is absent');
  const checked = verifyResumeBatch(parse(row.document, 'stored resumption batch'), authorized);
  const { body } = checked;
  check(checked.digest === row.digest && body.collector === row.collector && body.id === row.name &&
    body.policy === row.policy && body.issuedAt === row.issued && body.issuedAt <= row.arrived,
    'resume-batch-integrity', 'Stored resumption does not match its registered context');
  const coverage = span(body.records);
  check(row.first_at === coverage.first && row.last_at === coverage.last,
    'resume-batch-index', 'Stored resumption range differs from the signed batch');
  const indexes = q.all('SELECT * FROM resume_records WHERE batch=?', row.digest);
  const records = new Map(body.records.map(item => [item.id, item]));
  check(indexes.length === body.records.length &&
    indexes.every(index => consistentIndex(records.get(index.identifier), index, checked)),
    'resume-batch-index', 'Stored resumption index does not match the signed batch');
  return { ...checked, arrived: row.arrived, records };
}

export function selectResumes(q, authorization, policy, window, stage = null) {
  const from = Math.max(window.from, stage ?? 0);
  const batches = q.all(`SELECT digest FROM resume_batches WHERE policy=? AND last_at>=? AND first_at<?
    LIMIT ?`, policy, from, window.through, MAX_OBSERVATIONS + 1);
  check(batches.length <= MAX_OBSERVATIONS, 'review-volume', 'Choose a narrower review window');
  const envelopes = new Map(batches.map(({ digest }) => [digest, loadResumeBatch(q, authorization, digest)]));
  const rows = q.all(`SELECT * FROM resume_records WHERE policy=? AND resumed>=? AND resumed<?
    ORDER BY resumed, collector, identifier LIMIT ?`, policy, from, window.through, MAX_OBSERVATIONS + 1);
  check(rows.length <= MAX_OBSERVATIONS, 'review-volume', 'Choose a narrower review window');
  return rows.map(row => {
    const batch = envelopes.get(row.batch);
    const payload = batch?.records.get(row.identifier);
    check(payload && consistentIndex(payload, row, batch),
      'resume-batch-index', 'Indexed resumption does not match signed evidence');
    return { batch: row.batch, collector: row.collector, payload };
  });
}

// History queries name the policy generation whose conditions apply; every admitted
// resumption in the window is returned so the caller can adjudicate against that policy.
export function allResumeRecords(q, authorization, window) {
  const rows = q.all(`SELECT * FROM resume_records WHERE resumed>=? AND resumed<?
    ORDER BY resumed, collector, identifier LIMIT ?`, window.from, window.through, MAX_OBSERVATIONS + 1);
  check(rows.length <= MAX_OBSERVATIONS, 'review-volume', 'Choose a narrower query window');
  const cache = new Map();
  return rows.map(row => {
    if (!cache.has(row.batch)) cache.set(row.batch, loadResumeBatch(q, authorization, row.batch));
    const batch = cache.get(row.batch);
    const payload = batch.records.get(row.identifier);
    check(payload && consistentIndex(payload, row, batch),
      'resume-batch-index', 'Indexed resumption does not match signed evidence');
    return { batch: row.batch, collector: row.collector, policy: row.policy, payload };
  });
}

export function freezeResumeInputs(records) {
  return records.map(record => [record.batch, record.payload.id]);
}

export function retakeResumes(q, authorization, bindings, policy, window, stage, cache = new Map()) {
  const found = bindings.map(([batchDigest, identifier]) => {
    if (!cache.has(batchDigest)) cache.set(batchDigest, loadResumeBatch(q, authorization, batchDigest));
    const batch = cache.get(batchDigest);
    const item = batch.records.get(identifier);
    check(item && batch.body.policy === policy &&
      item.resumedAt >= Math.max(window.from, stage ?? 0) && item.resumedAt < window.through,
      'historical-evidence', 'Selected resumption falls outside the original review');
    return { batch: batchDigest, collector: batch.body.collector, payload: item };
  });
  return found.sort((left, right) => left.payload.resumedAt - right.payload.resumedAt ||
    compare(left.collector, right.collector) || compare(left.payload.id, right.payload.id));
}
