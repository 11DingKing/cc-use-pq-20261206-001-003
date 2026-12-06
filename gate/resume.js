import { compare } from '../lib/format.js';
import { minimumTls, sameDestination } from '../lib/endpoint.js';
import { forbidden } from './authorize.js';

// Three query states required by the handover procedure.
export const CONTINUING = 'continuing';
export const AWAITING_EVIDENCE = 'awaiting-evidence';
export const NO_INHERITANCE = 'no-inheritance';

export const RESUME_STATE_LABELS = {
  [CONTINUING]: '确实继续',
  [AWAITING_EVIDENCE]: '暂待补证',
  [NO_INHERITANCE]: '无权承继',
};

export function resumeIssue(code, details = []) {
  return { code, details: details.slice().sort(compare) };
}

function transmittedHop(payload) {
  return payload?.hops?.find(hop => hop.state === 'transmitted') ?? null;
}

function summarizeOriginal(original) {
  const hop = transmittedHop(original.payload);
  const tls = hop?.tls ?? null;
  return {
    batch: original.batch, collector: original.collector, exchange: original.payload.id,
    at: original.payload.capturedAt, policy: original.policyDigest ?? null,
    route: original.payload.route, pin: tls?.pin ?? null, version: tls?.version ?? null,
    peerVerified: tls?.peerVerified ?? false, clientVerified: tls?.clientVerified ?? false,
    terminal: hop ? (hop.state === 'transmitted' ? hop.response?.result ?? 'transmitted' : hop.state) : null,
  };
}

// Checks that the resumed request and the actual egress stay on the registered line
// and disclose only what the applicable rule permits. The resumed hop itself carries
// no fresh certificate material, so no pin is checked here.
function outboundFindings(authority, route, rule, record) {
  const problems = [];
  const { request, outbound } = record;
  if (!sameDestination(request.target, route.target)) problems.push(resumeIssue('resume-request-destination'));
  if (!sameDestination(outbound.target, route.target)) problems.push(resumeIssue('resume-outbound-destination'));
  if (request.method !== outbound.method) problems.push(resumeIssue('resume-request-method'));
  if (!rule || !rule.enabled) {
    problems.push(resumeIssue('disabled-rule-transmitted'));
  } else {
    if (outbound.method !== rule.method) problems.push(resumeIssue('unexpected-method'));
    const excessive = forbidden(outbound.fields, route, authority);
    if (excessive.length) problems.push(resumeIssue('unauthorized-field', excessive));
    const unconfigured = outbound.fields.filter(field => !rule.fields.includes(field));
    if (unconfigured.length) problems.push(resumeIssue('unexpected-field', unconfigured));
    if (outbound.state === 'transmitted' && outbound.response?.result === 'accepted') {
      const missing = route.mandatory.filter(field => !outbound.fields.includes(field));
      if (missing.length) problems.push(resumeIssue('missing-required-field', missing));
    }
    if (outbound.channel?.version && !minimumTls(outbound.channel.version, rule.minTls)) {
      problems.push(resumeIssue('unapproved-channel'));
    }
  }
  return problems;
}

// The original full connection must itself be a complete, compliant peer-authenticated
// exchange on the same route and destination, and satisfy the policy generation under
// which it was first established when that policy is available.
function originalFindings(route, original) {
  const problems = [];
  const payload = original.payload;
  if (payload.route !== route.id) problems.push(resumeIssue('resume-original-route', [payload.route]));
  const hop = transmittedHop(payload);
  if (!hop) return [resumeIssue('original-authentication-incomplete')];
  if (!sameDestination(route.target, hop.target)) problems.push(resumeIssue('resume-original-destination'));
  const tls = hop.tls;
  if (!tls || !/^[a-f0-9]{64}$/u.test(tls.pin)) {
    problems.push(resumeIssue('original-authentication-incomplete'));
    return problems;
  }
  if (!tls.peerVerified) problems.push(resumeIssue('original-unapproved-peer'));
  if (!tls.clientVerified) problems.push(resumeIssue('original-client-auth-missing'));
  if (tls.version !== '1.3') problems.push(resumeIssue('original-unapproved-channel'));
  if (original.rule) {
    if (tls.pin !== original.rule.pin) {
      problems.push(resumeIssue('original-unapproved-peer', [tls.pin, original.rule.pin]));
    }
    if (original.rule.mutual && !tls.clientVerified) {
      problems.push(resumeIssue('original-client-auth-missing'));
    }
    if (!minimumTls(tls.version, original.rule.minTls ?? '1.3')) {
      problems.push(resumeIssue('original-unapproved-channel'));
    }
  }
  return problems;
}

// The inherited authentication is only recognized while the conditions applicable to
// the resumption still accept the original peer identity and mutual-auth level.
// A fingerprint/trust-arrangement change that took effect supersedes the old session:
// its mere existence can no longer prove the current business was verified.
function inheritanceFindings(rule, record, original) {
  const problems = [];
  if (!rule) return [resumeIssue('applicable-rule-missing')];
  const hop = transmittedHop(original.payload);
  const pin = hop?.tls?.pin ?? null;
  if (pin && pin !== rule.pin) {
    problems.push(resumeIssue('inherited-trust-superseded', [pin, rule.pin]));
  }
  if (rule.mutual && hop?.tls && !hop.tls.clientVerified) {
    problems.push(resumeIssue('inherited-client-auth-missing'));
  }
  if (hop?.tls?.version && !minimumTls(hop.tls.version, rule.minTls ?? '1.3')) {
    problems.push(resumeIssue('inherited-channel-too-old'));
  }
  return problems;
}

function verdict(record, status, findings, original, extra = {}) {
  return {
    id: record.id, route: record.route, scenario: record.scenario, session: record.session,
    at: record.resumedAt, status, statusLabel: RESUME_STATE_LABELS[status],
    findings: findings.slice().sort((a, b) => compare(a.code, b.code) ||
      compare(a.details.join('/'), b.details.join('/'))),
    original: original ? summarizeOriginal(original) : null,
    ...extra,
  };
}

// resolveOriginal(reference) -> { payload, batch, collector, policyDigest, rule } | null.
// A missing batch or exchange is the "only current record" case and stays pending.
export function adjudicateResume(authority, rule, record, resolveOriginal) {
  const route = authority.routes.get(record.route);
  if (!route) {
    return verdict(record, NO_INHERITANCE, [resumeIssue('unknown-route', [record.route])], null);
  }
  const selfFindings = outboundFindings(authority, route, rule, record);
  let original = null;
  try {
    original = resolveOriginal?.(record.original) ?? null;
  } catch {
    original = null;
  }
  if (!original || !original.payload) {
    return verdict(record, AWAITING_EVIDENCE,
      [resumeIssue('original-evidence-missing', [record.original.batch, record.original.exchange]), ...selfFindings],
      null);
  }
  const findings = [
    ...selfFindings,
    ...originalFindings(route, original),
    ...inheritanceFindings(rule, record, original),
  ];
  return verdict(record, findings.length ? NO_INHERITANCE : CONTINUING, findings, original);
}

function side(authority, policy, items, resolveOriginal) {
  return items.map(item => {
    const rule = policy?.rules.get(item.payload.route) ?? null;
    const judged = adjudicateResume(authority, rule, item.payload, resolveOriginal);
    return { batch: item.batch, collector: item.collector, ...judged };
  }).sort((a, b) => a.at - b.at || compare(a.collector, b.collector) || compare(a.id, b.id));
}

export function resumeCounts(verdicts) {
  return verdicts.reduce((counts, item) => {
    counts[item.status] = (counts[item.status] ?? 0) + 1;
    return counts;
  }, { [CONTINUING]: 0, [AWAITING_EVIDENCE]: 0, [NO_INHERITANCE]: 0 });
}

// Builds the resume section embedded in a candidate review. Active-side records are
// adjudicated against the baseline rule generation, candidate-side against the proposal.
export function evaluateResumptions(authority, active, candidate, activeItems, candidateItems, resolveOriginal) {
  const activeVerdicts = side(authority, active, activeItems ?? [], resolveOriginal);
  const candidateVerdicts = side(authority, candidate, candidateItems ?? [], resolveOriginal);
  return {
    active: activeVerdicts, candidate: candidateVerdicts,
    counts: { active: resumeCounts(activeVerdicts), candidate: resumeCounts(candidateVerdicts) },
  };
}
