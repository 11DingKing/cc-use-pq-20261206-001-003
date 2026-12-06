import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { verifyReviewPackage } from '../evidence/export.js';
import { initialize, workspace } from './workspace.js';
import {
  R_START, R_PRIMARY, R_SECONDARY, OLD_TRUST_PIN, NEW_TRUST_PIN,
  resumeSample,
} from './resume-example.js';

function stateMap(verdicts) {
  return Object.fromEntries(verdicts.map(item => [item.id, { status: item.status, label: item.statusLabel }]));
}

// Runs the prescribed two candidate reviews against a fresh local workspace:
// review 1 classifies a continuing resume, a resume whose original evidence is
// missing, and an old-trust resume denied inheritance; after the missing original
// and new complete handshakes are admitted, review 2 clears the route and the
// candidate policy is approved. History queries stay read-only and never approve.
export function runResumeAcceptance() {
  const assets = resumeSample();
  const root = mkdtempSync(join(tmpdir(), 'case-transfer-resume-'));
  const db = join(root, 'resume-audit.db');
  let now = R_START;
  const clock = () => now;
  const step = ms => { now += ms; return now; };
  let api = null;
  try {
    const identity = initialize(db, assets.directory, assets.baseline, clock);
    api = workspace(db, clock);

    // ---- Phase 0: the previous approved trust generation (pin a) is on record. ----
    const tOld = step(60_000);
    const oldStage = api.stage(assets.oldPolicy);
    assert.equal(oldStage.digest, assets.oldDigest);
    assert.equal(oldStage.duplicate, false);

    const origStale = assets.fullExchange({
      id: 'orig-stale-heritage', route: R_PRIMARY, scenario: 'routine', at: tOld - 15_000,
      pin: OLD_TRUST_PIN, fields: ['case-token'],
    });
    const origHist = assets.fullExchange({
      id: 'orig-hist-heritage', route: R_PRIMARY, scenario: 'routine', at: tOld - 14_000,
      pin: OLD_TRUST_PIN, fields: ['case-token'],
    });
    const oldPacket = assets.observationPacket('resume-phase0-old-generation', assets.oldDigest, tOld,
      [origStale, origHist]);
    assert.equal(api.import(oldPacket).duplicate, false);
    const oldPacketDigest = assets.batchDigest(oldPacket);

    const histRecord = assets.resumeRecord({
      id: 'resume-hist-ok', route: R_PRIMARY, scenario: 'routine', session: 'sess-hist-old-trust',
      resumedAt: tOld - 10_000, originalBatch: oldPacketDigest, originalExchange: 'orig-hist-heritage',
      fields: ['case-token'],
    });
    const historyPacket = assets.resumePacket('resume-history-recoveries', assets.oldDigest, tOld, [histRecord]);
    assert.equal(api.importResume(historyPacket).records, 1);

    const origContinue = assets.fullExchange({
      id: 'orig-continue-access', route: R_SECONDARY, scenario: 'routine', at: tOld - 12_000,
      pin: assets.routes[1].pin, fields: ['document-type'],
    });
    const currentPacket = assets.observationPacket('resume-phase0-current', identity.active, tOld, [origContinue]);
    api.import(currentPacket);
    const currentPacketDigest = assets.batchDigest(currentPacket);

    // ---- New trust arrangement is staged as candidate P1 (pin c for heritage). ----
    const tStage = step(60_000);
    const staged = api.stage(assets.candidate);
    assert.equal(staged.digest, assets.candidateDigest);

    // ---- First candidate review window: the three required cases arrive together. ----
    const tRound1 = step(30_000);
    const accessRoutine = assets.fullExchange({
      id: 'cand-access-routine', route: R_SECONDARY, scenario: 'routine', at: tRound1 - 8_000,
      pin: assets.routes[1].pin, fields: ['document-type'],
    });
    api.import(assets.observationPacket('resume-candidate-round1', assets.candidateDigest, tRound1, [accessRoutine]));

    // The pending resume's original full connection exists in the world but its signed
    // packet has not been brought into this workspace yet.
    const pendingOriginal = assets.observationPacket('resume-pending-original', assets.candidateDigest, tRound1,
      [assets.fullExchange({
        id: 'orig-pending-new', route: R_PRIMARY, scenario: 'routine', at: tRound1 - 9_000,
        pin: NEW_TRUST_PIN, fields: ['case-token'],
      })]);
    const pendingOriginalDigest = assets.batchDigest(pendingOriginal);

    const continueRecord = assets.resumeRecord({
      id: 'resume-continue', route: R_SECONDARY, scenario: 'routine', session: 'sess-continue-keep-phase',
      resumedAt: tRound1 - 6_000, originalBatch: currentPacketDigest, originalExchange: 'orig-continue-access',
      fields: ['document-type'],
    });
    const pendingRecord = assets.resumeRecord({
      id: 'resume-pending', route: R_PRIMARY, scenario: 'routine', session: 'sess-pending-new-trust',
      resumedAt: tRound1 - 4_000, originalBatch: pendingOriginalDigest, originalExchange: 'orig-pending-new',
      fields: ['case-token'],
    });
    const staleRecord = assets.resumeRecord({
      id: 'resume-stale', route: R_PRIMARY, scenario: 'retry', session: 'sess-stale-old-trust',
      resumedAt: tRound1 - 2_000, originalBatch: oldPacketDigest, originalExchange: 'orig-stale-heritage',
      fields: ['case-token'],
    });
    const round1Packet = assets.resumePacket('resume-round1-candidate', assets.candidateDigest, tRound1,
      [continueRecord, pendingRecord, staleRecord]);
    assert.equal(api.importResume(round1Packet).records, 3);

    const window1 = { from: R_START, through: tRound1 };
    const review1 = api.review(window1);
    assert.deepEqual(review1.report.blockers, [R_PRIMARY]);
    const round1States = stateMap(review1.report.resumptions.candidate);
    assert.deepEqual(round1States['resume-continue'],
      { status: 'continuing', label: '确实继续' });
    assert.deepEqual(round1States['resume-pending'],
      { status: 'awaiting-evidence', label: '暂待补证' });
    assert.deepEqual(round1States['resume-stale'],
      { status: 'no-inheritance', label: '无权承继' });
    const staleVerdict = review1.report.resumptions.candidate
      .find(item => item.id === 'resume-stale');
    assert.ok(staleVerdict.findings.some(finding => finding.code === 'inherited-trust-superseded'));

    // The first candidate cannot be approved while its review is blocked.
    assert.throws(
      () => api.approve({ review: review1.digest, expectedActive: identity.active, operator: 'duty-officer' }),
      { code: 'review-blocked' });

    // Standing query over the first window against the candidate (new) conditions.
    const queryRound1 = api.resumeQuery({ from: R_START, through: tRound1, policy: assets.candidateDigest });
    assert.equal(queryRound1.total, 4);
    assert.deepEqual(queryRound1.counts,
      { continuing: 1, 'awaiting-evidence': 1, 'no-inheritance': 2 });

    // History is queryable under the old policy generation: the earlier recovery was
    // valid then...
    const historyWindow = { from: R_START, through: tStage };
    const historyOld = api.resumeQuery({ ...historyWindow, policy: assets.oldDigest });
    assert.equal(historyOld.total, 1);
    assert.equal(historyOld.verdicts[0].id, 'resume-hist-ok');
    assert.equal(historyOld.verdicts[0].status, 'continuing');
    assert.equal(historyOld.verdicts[0].statusLabel, '确实继续');
    // ...but the same historical recovery has no inheritance right under the new policy.
    const historyNew = api.resumeQuery({ ...historyWindow, policy: assets.candidateDigest });
    assert.equal(historyNew.verdicts[0].status, 'no-inheritance');

    // ---- Remediation: bring the missing original and new complete verifications. ----
    const tSupplement = step(30_000);
    assert.equal(api.import(pendingOriginal).duplicate, false);
    const freshPacket = assets.observationPacket('resume-fresh-full-verification', assets.candidateDigest,
      tSupplement, [
        assets.fullExchange({
          id: 'fresh-heritage-routine', route: R_PRIMARY, scenario: 'routine', at: tSupplement - 12_000,
          pin: NEW_TRUST_PIN, fields: ['case-token'],
        }),
        assets.fullExchange({
          id: 'fresh-heritage-retry', route: R_PRIMARY, scenario: 'retry', at: tSupplement - 10_000,
          pin: NEW_TRUST_PIN, fields: ['case-token'],
        }),
      ]);
    api.import(freshPacket);
    const freshDigest = assets.batchDigest(freshPacket);
    const recoveredRecord = assets.resumeRecord({
      id: 'resume-recovered', route: R_PRIMARY, scenario: 'routine', session: 'sess-recovered-new-trust',
      resumedAt: tSupplement - 5_000, originalBatch: freshDigest, originalExchange: 'fresh-heritage-routine',
      fields: ['case-token'],
    });
    api.importResume(assets.resumePacket('resume-round2-after-evidence', assets.candidateDigest,
      tSupplement, [recoveredRecord]));

    // ---- Second candidate review over the extended window: gaps closed, route clear. ----
    const tReview2 = step(10_000);
    const window2 = { from: R_START, through: tReview2 };
    const review2 = api.review(window2);
    assert.notEqual(review2.digest, review1.digest);
    assert.deepEqual(review2.report.blockers, []);
    const round2States = stateMap(review2.report.resumptions.candidate);
    assert.deepEqual(round2States['resume-continue'], { status: 'continuing', label: '确实继续' });
    assert.deepEqual(round2States['resume-pending'], { status: 'continuing', label: '确实继续' });
    assert.deepEqual(round2States['resume-stale'], { status: 'no-inheritance', label: '无权承继' });
    assert.deepEqual(round2States['resume-recovered'], { status: 'continuing', label: '确实继续' });
    assert.deepEqual(review2.report.resumptions.counts.candidate,
      { continuing: 3, 'awaiting-evidence': 0, 'no-inheritance': 1 });

    // The frozen first review keeps its original 暂待补证 verdict; late evidence does
    // not rewrite history.
    const frozen1 = api.report(review1.digest);
    assert.deepEqual(frozen1.report.blockers, [R_PRIMARY]);
    assert.deepEqual(stateMap(frozen1.report.resumptions.candidate)['resume-pending'],
      { status: 'awaiting-evidence', label: '暂待补证' });

    // Now the second review can be approved; the first blocked review cannot be used.
    const approval = api.approve({
      review: review2.digest, expectedActive: identity.active, operator: 'duty-officer',
    });
    assert.equal(approval.active, assets.candidateDigest);
    assert.equal(approval.duplicate, false);
    assert.equal(api.approve({
      review: review2.digest, expectedActive: identity.active, operator: 'duty-officer',
    }).duplicate, true);
    assert.equal(api.status().active, assets.candidateDigest);

    const journal = api.verifyJournal();
    assert.equal(journal.releases, 1);
    assert.equal(journal.resumeBatches, 3);

    const finalQuery = api.resumeQuery({ from: R_START, through: tReview2, policy: assets.candidateDigest });
    assert.deepEqual(finalQuery.counts,
      { continuing: 3, 'awaiting-evidence': 0, 'no-inheritance': 2 });
    // Window-wide query also includes the historical old-policy recovery, which under
    // the current candidate conditions remains 无权承继.
    const finalStates = stateMap(finalQuery.verdicts);
    assert.equal(finalStates['resume-hist-ok'].status, 'no-inheritance');
    assert.equal(finalStates['resume-stale'].status, 'no-inheritance');
    assert.equal(finalStates['resume-pending'].status, 'continuing');

    api.close();
    api = null;
    const restarted = workspace(db, clock);
    try {
      const exported = restarted.export(review2.digest);
      const proof = verifyReviewPackage(exported, {
        registry: assets.authority.digest, review: review2.digest,
      });
      assert.equal(proof.digest, review2.digest);
      assert.deepEqual(proof.report.blockers, []);
      assert.equal(proof.resumePackets, 2);
      const restartJournal = restarted.verifyJournal();
      assert.equal(restartJournal.releases, 1);
      const restartQuery = restarted.resumeQuery({
        from: R_START, through: tReview2, policy: assets.candidateDigest,
      });
      assert.equal(restartQuery.total, 5);
      return {
        root, db,
        registry: assets.authority.digest, activeBefore: identity.active, activeAfter: assets.candidateDigest,
        oldPolicy: assets.oldDigest, candidate: assets.candidateDigest,
        review1: { digest: review1.digest, window: window1, blockers: review1.report.blockers,
          states: round1States, approveAttempt: 'review-blocked' },
        review2: { digest: review2.digest, window: window2, blockers: review2.report.blockers,
          states: round2States, approval },
        queries: {
          round1Candidate: { total: queryRound1.total, counts: queryRound1.counts,
            states: stateMap(queryRound1.verdicts) },
          historyOldPolicy: { policy: assets.oldDigest, ...stateMap(historyOld.verdicts) },
          historyNewPolicy: { policy: assets.candidateDigest, ...stateMap(historyNew.verdicts) },
          finalCandidate: { total: finalQuery.total, counts: finalQuery.counts, states: finalStates },
        },
        frozenReview1Pending: stateMap(frozen1.report.resumptions.candidate)['resume-pending'],
        journal: { releases: journal.releases, resumeBatches: journal.resumeBatches, head: journal.head },
        packageProof: { digest: proof.digest, blockers: proof.report.blockers,
          packets: proof.packets, resumePackets: proof.resumePackets },
      };
    } finally {
      restarted.close();
    }
  } finally {
    if (api) api.close();
    rmSync(root, { recursive: true, force: true });
  }
}

const invokedDirectly = Boolean(process.argv[1]) &&
  import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (invokedDirectly) {
  try {
    const summary = runResumeAcceptance();
    process.stdout.write(JSON.stringify(summary, null, 2) + '\n');
  } catch (error) {
    process.stderr.write(JSON.stringify({
      code: error.code ?? 'resume-acceptance-failed', message: error.message,
    }, null, 2) + '\n');
    process.exitCode = 1;
  }
}
