import { sign, verify } from 'node:crypto';
import { SCENARIOS } from '../lib/register.js';
import {
  bounded, bytes, check, compare, digest, distinct, hex, id, names, number, one, required, shape, stable, time,
} from '../lib/format.js';
import { destination, METHODS, tlsVersion } from '../lib/endpoint.js';

const DOMAIN = 'case-transfer.resumption-evidence.v1';
const MAX_AGE = 7 * 24 * 60 * 60 * 1000;
const STATES = ['transmitted', 'handshake-refused', 'policy-blocked'];

function resumeChannel(raw) {
  if (raw === null) return null;
  shape(raw, ['version'], 'resumed TLS channel');
  return { version: tlsVersion(raw.version) };
}

function resumeResponse(raw) {
  if (raw === null) return null;
  shape(raw, ['result', 'next'], 'resumed response');
  const result = one(raw.result, ['accepted', 'redirect', 'rejected', 'timeout'], 'response result');
  check((result === 'redirect') === (raw.next !== null), 'redirect-target', 'Only redirects have a next destination');
  return { result, next: raw.next === null ? null : destination(raw.next) };
}

function originalReference(raw) {
  shape(raw, ['batch', 'exchange'], 'original connection reference');
  return { batch: hex(raw.batch, 'original signed batch digest'), exchange: id(raw.exchange, 'original exchange') };
}

function requestLine(raw) {
  shape(raw, ['target', 'method'], 'resumption request');
  return { target: destination(raw.target), method: one(raw.method, METHODS, 'resumption method') };
}

function outbound(raw) {
  shape(raw, ['target', 'method', 'elapsedMs', 'state', 'fields', 'response', 'channel'], 'resumed outbound');
  const record = {
    target: destination(raw.target), method: one(raw.method, METHODS, 'observed method'),
    elapsedMs: number(raw.elapsedMs, 0, 300_000, 'hop elapsed milliseconds'),
    state: one(raw.state, STATES, 'hop state'),
    fields: names(raw.fields, 96, 'observed field names'),
    response: resumeResponse(raw.response),
    channel: resumeChannel(raw.channel),
  };
  if (record.state === 'transmitted') {
    check(record.response, 'hop-state', 'A transmitted resumption needs a response outcome');
  } else {
    check(record.fields.length === 0 && record.response === null, 'hop-state',
      'Unsent resumptions cannot disclose fields or have responses');
  }
  return record;
}

function resumeRecord(raw) {
  shape(raw, ['id', 'route', 'scenario', 'session', 'resumedAt', 'original', 'request', 'outbound'], 'resumption record');
  return {
    id: id(raw.id, 'resumption record'), route: id(raw.route, 'observed route'),
    scenario: one(raw.scenario, SCENARIOS, 'scenario'),
    session: id(raw.session, 'TLS session handle'),
    resumedAt: time(raw.resumedAt, 'resumption time'),
    original: originalReference(raw.original),
    request: requestLine(raw.request),
    outbound: outbound(raw.outbound),
  };
}

export function resumeDocument(raw) {
  shape(raw, ['version', 'id', 'registry', 'collector', 'policy', 'issuedAt', 'records'], 'resumption batch');
  return {
    version: one(raw.version, [1], 'resumption batch version'), id: id(raw.id, 'resumption batch'),
    registry: hex(raw.registry, 'trusted registry'), collector: id(raw.collector, 'collector'),
    policy: hex(raw.policy, 'reported policy'), issuedAt: time(raw.issuedAt, 'issue time'),
    records: distinct(required(bounded(raw.records, 64, 'resumption records'), 'resumption records')
      .map(resumeRecord), item => item.id, 'resumption record identifiers')
      .sort((a, b) => compare(a.id, b.id)),
  };
}

function signedBytes(value) {
  return Buffer.from(stable([DOMAIN, value]));
}

export function signResumeBatch(raw, key) {
  check(key?.type === 'private' && key.asymmetricKeyType === 'ed25519', 'key', 'An Ed25519 signing key is required');
  const body = resumeDocument(raw);
  return { body, signature: sign(null, signedBytes(body), key).toString('base64url') };
}

export function verifyResumeBatch(raw, authority) {
  shape(raw, ['body', 'signature'], 'signed resumption batch');
  const body = resumeDocument(raw.body);
  check(body.registry === authority.digest, 'registry-binding', 'Resumption evidence names another trusted registry');
  const source = authority.collectors.get(body.collector);
  check(source, 'unknown-collector', 'Collector is not registered');
  const receivedSignature = bytes(raw.signature, 64, 'resumption batch signature');
  check(verify(null, signedBytes(body), source.verification, receivedSignature), 'signature',
    'Resumption signature is invalid');
  const { from, until, routes } = source.record;
  check(body.issuedAt >= from && body.issuedAt < until, 'collector-time', 'Collector could not sign at the stated time');
  for (const record of body.records) {
    check(routes.includes(record.route), 'collector-scope', 'Collector is not allowed to report this route');
    check(record.resumedAt >= from && record.resumedAt <= body.issuedAt &&
      record.outbound.elapsedMs <= body.issuedAt - record.resumedAt &&
      body.issuedAt - record.resumedAt <= MAX_AGE, 'capture-time',
      'Resumption falls outside the signed observation window');
  }
  const packet = { body, signature: raw.signature };
  return { packet, body, digest: digest(packet) };
}
