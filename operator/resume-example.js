import { generateKeyPairSync } from 'node:crypto';
import { registry } from '../lib/register.js';
import { policy } from '../lib/policy.js';
import { digest } from '../lib/format.js';
import { signBatch } from '../evidence/signed.js';
import { signResumeBatch } from '../evidence/resume.js';

export const R_START = 1_800_000_000_000;
export const R_PRIMARY = 'heritage-case';
export const R_SECONDARY = 'accessibility-case';
export const OLD_TRUST_PIN = 'a'.repeat(64);
export const NEW_TRUST_PIN = 'c'.repeat(64);
export const KEEP_TRUST_PIN = 'b'.repeat(64);

function publicKeyPair() {
  const keyPair = generateKeyPairSync('ed25519');
  const key = keyPair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64url');
  return { privateKey: keyPair.privateKey, key };
}

// Synthetic cast for the resumption-inheritance review:
// - heritage-case received the new trust arrangement (registered pin c); its previous
//   approved policy generation still pinned the old certificate digest a.
// - accessibility-case stays in the old work phase (pin b unchanged across generations).
export function resumeSample(epoch = R_START) {
  const station = publicKeyPair();
  const second = publicKeyPair();
  const routes = [
    {
      id: R_PRIMARY, sender: 'coordinator', recipient: 'heritage-desk',
      target: { origin: 'https://heritage.test', path: '/review' }, pin: NEW_TRUST_PIN,
      classes: ['public', 'case'], mandatory: ['case-token'], scenarios: ['routine', 'retry'],
    },
    {
      id: R_SECONDARY, sender: 'coordinator', recipient: 'accessibility-desk',
      target: { origin: 'https://accessibility.test', path: '/notice' }, pin: KEEP_TRUST_PIN,
      classes: ['public'], mandatory: ['document-type'], scenarios: ['routine'],
    },
  ];
  const directory = {
    version: 1, workspace: 'resumption-lineage-desk',
    fields: [
      { name: 'case-token', class: 'case' },
      { name: 'document-type', class: 'public' },
      { name: 'private-contact', class: 'restricted' },
    ],
    routes,
    collectors: [
      { id: 'review-station', key: station.key, routes: [R_PRIMARY, R_SECONDARY],
        from: epoch - 10_000, until: epoch + 24 * 60 * 60 * 1000 },
      { id: 'second-station', key: second.key, routes: [R_SECONDARY],
        from: epoch - 10_000, until: epoch + 24 * 60 * 60 * 1000 },
    ],
  };
  const authority = registry(directory);
  const ruleFor = (route, pin, fields) => ({
    route: route.id, target: route.target, pin, method: 'POST', minTls: '1.3', mutual: true,
    fields: fields ?? route.mandatory, enabled: true,
  });
  const baseline = { version: 1, id: 'resume-baseline-current-trust',
    rules: routes.map(route => ruleFor(route, route.pin)) };
  const oldPolicy = { version: 1, id: 'resume-old-trust-generation', rules: [
    ruleFor(routes[0], OLD_TRUST_PIN, ['case-token']),
    ruleFor(routes[1], KEEP_TRUST_PIN, ['document-type']),
  ] };
  const candidate = { version: 1, id: 'resume-candidate-field-scope', rules: [
    ruleFor(routes[0], NEW_TRUST_PIN, ['case-token', 'document-type']),
    ruleFor(routes[1], KEEP_TRUST_PIN, ['document-type']),
  ] };
  return {
    epoch, directory, authority, routes, baseline, oldPolicy, candidate,
    baselineDigest: policy(baseline, authority).digest,
    oldDigest: policy(oldPolicy, authority).digest,
    candidateDigest: policy(candidate, authority).digest,
    // A complete first-round connection with full peer authentication material.
    fullExchange(spec) {
      const route = routes.find(item => item.id === spec.route);
      return {
        id: spec.id, route: spec.route, scenario: spec.scenario ?? 'routine', capturedAt: spec.at,
        hops: [{
          target: spec.target ?? route.target, method: spec.method ?? 'POST',
          elapsedMs: spec.elapsedMs ?? 1, state: spec.state ?? 'transmitted',
          tls: spec.tls === null ? null : {
            version: spec.version ?? '1.3', pin: spec.pin ?? route.pin,
            peerVerified: spec.peerVerified ?? true, clientVerified: spec.clientVerified ?? true,
          },
          fields: spec.fields ?? route.mandatory,
          response: spec.response ?? { result: 'accepted', next: null },
        }],
      };
    },
    observationPacket(id, policyDigest, issuedAt, exchanges, collectorIndex = 0) {
      return signBatch({
        version: 1, id, registry: authority.digest,
        collector: collectorIndex === 0 ? 'review-station' : 'second-station',
        policy: policyDigest, issuedAt, exchanges,
      }, collectorIndex === 0 ? station.privateKey : second.privateKey);
    },
    resumeRecord(spec) {
      const route = routes.find(item => item.id === spec.route);
      const target = spec.target ?? route.target;
      return {
        id: spec.id, route: spec.route, scenario: spec.scenario ?? 'routine', session: spec.session,
        resumedAt: spec.resumedAt,
        original: { batch: spec.originalBatch, exchange: spec.originalExchange },
        request: { target, method: spec.method ?? 'POST' },
        outbound: {
          target, method: spec.method ?? 'POST', elapsedMs: spec.elapsedMs ?? 1,
          state: spec.state ?? 'transmitted', fields: spec.fields ?? route.mandatory,
          response: spec.response ?? { result: 'accepted', next: null },
          channel: spec.channel === null ? null : { version: spec.channelVersion ?? '1.3' },
        },
      };
    },
    resumePacket(id, policyDigest, issuedAt, records, collectorIndex = 0) {
      return signResumeBatch({
        version: 1, id, registry: authority.digest,
        collector: collectorIndex === 0 ? 'review-station' : 'second-station',
        policy: policyDigest, issuedAt, records,
      }, collectorIndex === 0 ? station.privateKey : second.privateKey);
    },
    batchDigest(packet) {
      return digest(packet);
    },
  };
}
