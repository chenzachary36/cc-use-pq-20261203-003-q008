import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { applyStage, inspectPlan } from '../changes/plan.js';
import { openReview } from '../changes/session.js';
import {
  CHANGE_MS, BASELINE_MS, buildGroupPlan, groupChangeDraft, groupNet,
  groupChangeDraft as draft, operators, promises, registryV1, targetRules
} from '../examples/group-scenario.js';
import {
  declaredSharedCovered, effectiveMembers, groupChange, groupRegistry, memberDiff
} from '../policy/groups.js';
import { digest } from '../policy/values.js';
import { impactAnalysis } from '../verification/impact.js';
import { adjustmentView, causalityReport, syncReport } from '../verification/group-causality.js';

const error = code => exception => exception.code === code;

function parsedV1() {
  return groupRegistry(registryV1);
}
function parsedChange() {
  return groupChange(draft);
}

test('地址组登记校验归属、授权生命周期与撤销时间', () => {
  const registry = parsedV1();
  const group = registry.groups[0];
  assert.equal(group.owner, 'station-authority');
  assert.deepEqual(registry.managementGroups.map(item => item.id), ['hospital-mgmt', 'vehicle-mgmt']);
  const atBefore = BASELINE_MS;
  const atChange = CHANGE_MS;
  assert.deepEqual(effectiveMembers(group, atBefore).map(item => item.id),
    ['st-alpha', 'st-beta', 'st-gamma']);
  // v1 登记中 gamma 的共享窗口恰在生效时刻结束；beta 的 v1 共享授权仍有效。
  assert.deepEqual(effectiveMembers(group, atChange).map(item => item.id), ['st-alpha', 'st-beta']);
  const beta = group.members.find(item => item.id === 'st-beta');
  assert.equal(declaredSharedCovered(beta), true);
  const change = parsedChange();
  const target = change.registry.groups[0];
  // 目标修订在生效时刻只剩 alpha：beta 已撤销、gamma 共享授权已过期。
  assert.deepEqual(effectiveMembers(target, atChange).map(item => item.id), ['st-alpha']);
  const diff = memberDiff(group, target, atChange);
  assert.deepEqual(diff.map(item => [item.member, item.change]), [
    ['st-beta', 'revoked'], ['st-gamma', 'shared-removed']
  ]);
  const alphaDiff = diff.find(item => item.member === 'st-alpha');
  assert.equal(alphaDiff, undefined);
  const auth = { id: 'auth-x', state: 'valid', scope: 'shared' };
  assert.throws(() => groupRegistry({ groups: [{
    id: 'g', owner: 'o', purpose: 'p', members: [
      { id: 'm1', address: '10.1.1.1', status: 'revoked', authorizations: [auth] }
    ] }] }), error('revocation_time'));
  assert.throws(() => groupRegistry({ groups: [{
    id: 'g', owner: 'o', purpose: 'p', members: [
      { id: 'm1', address: '10.1.1.1', status: 'active', authorizations: [auth] },
      { id: 'm2', address: '10.1.1.1', status: 'active', authorizations: [auth] }
    ] }] }), error('duplicate_member_address'));
});

test('影响评估定位两台管理组设备、成员差异与专项规则并存，且无安全问题', () => {
  const net = groupNet();
  const impact = impactAnalysis(net, promises, registryV1, groupChangeDraft);
  assert.deepEqual(impact.issues, []);
  assert.equal(impact.reports.baseline.counts.pass, 5);
  assert.equal(impact.reports.target.counts.pass, 5);
  assert.deepEqual(impact.devices.map(item => item.device).sort(), ['hosp-edge', 'veh-edge']);
  const hosp = impact.devices.find(item => item.device === 'hosp-edge');
  assert.equal(hosp.managementGroup, 'hospital-mgmt');
  assert.equal(hosp.independentRules[0].id, 'special-gamma-partner');
  assert.equal(hosp.independentRules[0].authorization, 'auth-local-gamma-partner');
  const veh = impact.devices.find(item => item.device === 'veh-edge');
  assert.equal(veh.managementGroup, 'vehicle-mgmt');
  assert.ok(hosp.commitments.some(c => c.contract === 'fleet-to-alpha'));
  assert.ok(veh.commitments.some(c => c.contract === 'fleet-to-alpha'));
  assert.equal(impact.revocation.enforced, true);
  const betaGuard = impact.guardTraces.find(item => item.member === 'st-beta'
    && item.direction === 'to-member' && item.flow.from === 'car-a');
  assert.equal(betaGuard.result, 'blocked');
  // 影响评估模拟的是目标修订全量展开后的拓扑：车载边界自身已无 beta，阻断在 veh-edge。
  assert.equal(betaGuard.at, 'veh-edge');
});

test('第一波后医院边界确认而车载边界仍 pending，并保留陈旧 beta 引用因果', () => {
  const net = groupNet();
  const plan = buildGroupPlan(net);
  const stageOne = applyStage(net, plan.stages[0]);
  const change = parsedChange();
  const view = adjustmentView(stageOne, change, { contracts: promises });
  assert.equal(view.revocationEnforced, true);
  assert.equal(view.sync.complete, false);
  const hosp = view.sync.devices.find(item => item.device === 'hosp-edge');
  const veh = view.sync.devices.find(item => item.device === 'veh-edge');
  assert.equal(hosp.status, 'confirmed');
  assert.deepEqual(hosp.actualMembers, ['st-alpha']);
  assert.equal(veh.status, 'pending');
  const betaStale = veh.staleReferences.find(ref => ref.rule === 'grp-recv-stations-st-beta');
  assert.ok(betaStale.reasons.includes('revision-mismatch'));
  assert.ok(betaStale.reasons.includes('member-no-longer-effective'));
  // 两台设备快照里都有该组，但分属不同修订阶段，不得被算作同一阶段。
  assert.deepEqual(hosp.seenRevisions, ['recv-stations-v2']);
  assert.deepEqual(veh.seenRevisions, ['recv-stations-v1']);

  const betaCar = view.causality.guards.find(g => g.member === 'st-beta'
    && g.direction === 'to-member' && g.flow.from === 'car-a');
  assert.equal(betaCar.result, 'blocked');
  assert.equal(betaCar.at, 'hosp-edge');
  const [vehHop, coreHop, hospHop] = betaCar.path;
  assert.equal(vehHop.device, 'veh-edge');
  assert.equal(vehHop.action, 'allow');
  assert.equal(vehHop.ruleDetail.member, 'st-beta');
  assert.equal(vehHop.ruleDetail.revision, 'recv-stations-v1');
  assert.equal(coreHop.device, 'core');
  assert.equal(hospHop.action, 'deny');
  assert.equal(hospHop.rule, null);
  assert.equal(hospHop.ruleDetail.provenance, 'default-deny');

  const gammaPartner = view.causality.traces.find(t => t.contract === 'gamma-to-partner');
  assert.equal(gammaPartner.outcome, 'accessible');
  assert.equal(gammaPartner.path[0].rule, 'special-gamma-partner');
  assert.equal(gammaPartner.path[0].ruleDetail.order, 0);
  assert.equal(gammaPartner.path[0].ruleDetail.authorization, 'auth-local-gamma-partner');
  assert.equal(gammaPartner.path[0].ruleDetail.authorizationState, 'valid');
});

test('整组完成后逐设备同步确认，撤销流在车载边界自身被默认阻断，alpha 交接继续', () => {
  const net = groupNet();
  const plan = buildGroupPlan(net);
  const stageOne = applyStage(net, plan.stages[0]);
  const stageTwo = applyStage(stageOne, plan.stages[1]);
  const view = adjustmentView(stageTwo, parsedChange(), { contracts: promises });
  assert.equal(view.sync.complete, true);
  assert.ok(view.sync.devices.every(d => d.status === 'confirmed'));
  assert.deepEqual(view.staleReferences, []);
  const betaCar = view.causality.guards.find(g => g.member === 'st-beta'
    && g.direction === 'to-member' && g.flow.from === 'car-a');
  assert.equal(betaCar.result, 'blocked');
  assert.equal(betaCar.at, 'veh-edge');
  assert.equal(betaCar.path.length, 1);
  const gammaCar = view.causality.guards.find(g => g.member === 'st-gamma'
    && g.direction === 'to-member' && g.flow.from === 'car-a');
  assert.equal(gammaCar.at, 'veh-edge');
  const alpha = view.causality.traces.find(t => t.contract === 'fleet-to-alpha' && t.flow.from === 'car-a');
  assert.equal(alpha.pass, true);
  assert.equal(alpha.outcome, 'accessible');
  assert.ok(alpha.path.some(step => step.ruleDetail.group === 'recv-stations'
    && step.ruleDetail.member === 'st-alpha' && step.ruleDetail.revision === 'recv-stations-v2'));
});

function setup(t) {
  const dir = mkdtempSync(join(tmpdir(), 'group-workflow-'));
  const file = join(dir, 'group-review.sqlite');
  let now = Date.parse('2026-12-03T08:00:00.000Z');
  const clock = () => new Date(now).toISOString();
  let api = openReview(file, clock);
  const net = groupNet();
  const plan = buildGroupPlan(net);
  const original = api.initialize({ topology: net, contracts: promises, operators, groups: registryV1 });
  t.after(() => {
    api.close();
    rmSync(dir, { recursive: true, force: true });
  });
  return {
    dir, file, get now() { return now; }, advance(ms) { now += ms; },
    api: () => api, restart() {
      api.close();
      api = openReview(file, clock);
      return api;
    },
    net, plan, original
  };
}

test('真实账簿流程：两波观察按管理组次序确认，group-status 从 pending 到 complete 且账证一致', t => {
  const f = setup(t);
  let api = f.api();
  const registered = api.register('net-operator', f.plan);
  assert.equal(registered.review.allStagesPass, true);
  assert.equal(registered.review.group.revocationEnforced, true);
  api.approve('safety-reviewer', f.plan.id, registered.review.candidate);

  const stageOne = applyStage(f.net, f.plan.stages[0]);
  const observedOne = api.observe('field-observer', f.plan.id, { step: 1, topology: stageOne });
  assert.equal(observedOne.cursor, 1);
  const statusOne = api.groupStatus(f.plan.id);
  assert.equal(statusOne.sync.devices.find(d => d.device === 'hosp-edge').status, 'confirmed');
  assert.equal(statusOne.sync.devices.find(d => d.device === 'veh-edge').status, 'pending');

  // 车载侧现场窗口延后 45 分钟。
  f.advance(45 * 60 * 1000);
  const stageTwo = applyStage(stageOne, f.plan.stages[1]);
  const observedTwo = api.observe('field-observer', f.plan.id, { step: 2, topology: stageTwo });
  assert.equal(observedTwo.status, 'completed');
  assert.equal(api.status().current, digest(stageTwo));
  const statusTwo = api.groupStatus(f.plan.id);
  assert.equal(statusTwo.sync.complete, true);
  assert.ok(statusTwo.sync.devices.every(d => d.status === 'confirmed'));

  const verified = api.verifyRecords();
  assert.deepEqual(verified.issues, []);
  const events = api.history({ limit: 10 }).entries.map(entry => entry.entry);
  const observed = events.filter(event => event.kind === 'observed');
  assert.equal(observed.length, 2);
  assert.equal(Date.parse(observed[1].at) - Date.parse(observed[0].at), 45 * 60 * 1000);

  // 重启后状态与同步视图仍可复核。
  api = f.restart();
  const reopened = api.groupStatus(f.plan.id);
  assert.equal(reopened.sync.complete, true);
  assert.deepEqual(api.verifyRecords().issues, []);
});

test('某阶段仍让撤销成员端到端可达时，安全审查员不能批准该组调整', t => {
  const f = setup(t);
  const badHospRules = [
    ...targetRules('hosp-edge'),
    { id: 'broad-station-allow', action: 'allow', source: {},
      destination: { network: '10.70.2.0/24' }, protocol: 'tcp', ports: [443, 443], track: false }
  ];
  const badPlan = {
    ...f.plan,
    id: 'group-revoke-beta-leak',
    stages: f.plan.stages.map((stage, index) => index === 0
      ? { ...stage, operations: [{ kind: 'replace-rules', target: 'hosp-edge', value: badHospRules }] }
      : stage)
  };
  const preflight = inspectPlan(f.net, promises, badPlan);
  assert.equal(preflight.allStagesPass, true);
  assert.equal(preflight.group.revocationEnforced, false);
  const registered = f.api().register('net-operator', badPlan);
  assert.throws(() => f.api().approve('safety-reviewer', badPlan.id, registered.review.candidate),
    error('unsafe_group_revocation'));
  assert.equal(f.api().status(badPlan.id).plan.status, 'proposed');
});

test('syncReport 不把同组在两台设备的已知快照误判为同一阶段', () => {
  const net = groupNet();
  const plan = buildGroupPlan(net);
  const stageOne = applyStage(net, plan.stages[0]);
  const report = syncReport(stageOne, registryV1, groupChangeDraft.registry,
    'recv-stations', 'recv-stations-v2', CHANGE_MS);
  const phases = new Map(report.devices.map(d => [d.device, d.seenRevisions.join(',')]));
  assert.equal(phases.get('hosp-edge'), 'recv-stations-v2');
  assert.equal(phases.get('veh-edge'), 'recv-stations-v1');
  assert.notEqual(phases.get('hosp-edge'), phases.get('veh-edge'));
});

test('公开 group-demo 命令完成三种结果并通过审计', () => {
  const result = spawnSync(process.execPath,
    [join(import.meta.dirname, '..', 'examples', 'group-adjustment.js')], { encoding: 'utf-8' });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /GROUP_ADJUSTMENT_DEMO_OK/);
  assert.match(result.stdout, /结果 A —— 组成员撤销/);
  assert.match(result.stdout, /结果 B —— 局部授权仍有效/);
  assert.match(result.stdout, /结果 C —— 整组现场完成/);
  assert.match(result.stdout, /GROUP_ADJUSTMENT_DEMO_OK/);
});
