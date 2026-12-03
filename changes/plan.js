import { normalizeTopology } from '../policy/topology.js';
import { groupChange } from '../policy/groups.js';
import { array, checkHash, description, digest, id, indexed, must, number, object, options } from '../policy/values.js';
import { adjustmentView } from '../verification/group-causality.js';
import { lostCoverage } from '../verification/invariants.js';
import { compare, review } from '../verification/review.js';

function operation(raw) {
  object(raw, ['kind', 'target'], ['value']);
  const kind = options(raw.kind, ['replace-rules', 'replace-routes', 'set-active', 'move-endpoint']);
  must(Object.hasOwn(raw, 'value'), 'missing_field', '变更动作缺少 value');
  return { kind, target: id(raw.target), value: raw.value };
}

function stage(raw) {
  object(raw, ['id', 'reason', 'operations']);
  const operations = array(raw.operations, 40, operation, 1);
  indexed(operations, op => op.kind + '/' + op.target);
  return { id: id(raw.id), reason: description(raw.reason), operations };
}

function isNormalizedGroupAdjustment(value) {
  return value && typeof value === 'object'
    && typeof value.effectiveAtMillis === 'number'
    && Array.isArray(value.registry?.groups)
    && value.registry.groups[0]?.members?.[0]?.ip !== undefined;
}

export function normalizePlan(raw) {
  object(raw, ['id', 'base', 'reason', 'stages'], ['groupAdjustment']);
  const stages = array(raw.stages, 24, stage, 1);
  indexed(stages);
  const document = {
    id: id(raw.id),
    base: checkHash(raw.base),
    reason: description(raw.reason),
    stages
  };
  if (raw.groupAdjustment !== undefined) {
    document.groupAdjustment = isNormalizedGroupAdjustment(raw.groupAdjustment)
      ? raw.groupAdjustment : groupChange(raw.groupAdjustment);
  }
  return document;
}

export function applyStage(net, change) {
  const edited = structuredClone(net);
  const devices = indexed(edited.devices);
  const endpoints = indexed(edited.endpoints);
  for (const op of change.operations) {
    if (op.kind === 'move-endpoint') {
      const current = endpoints.get(op.target);
      must(current, 'unknown_device', '迁移对象不是已登记的终端');
      object(op.value, ['zone', 'address']);
      current.zone = op.value.zone;
      current.address = op.value.address;
      continue;
    }
    const device = devices.get(op.target);
    must(device, 'unknown_device', '变更对象不是已登记的边界节点');
    const field = { 'replace-rules': 'rules', 'replace-routes': 'routes', 'set-active': 'active' }[op.kind];
    device[field] = op.value;
  }
  return normalizeTopology(edited);
}

export function inspectPlan(base, obligations, rawPlan) {
  const plan = normalizePlan(rawPlan);
  must(plan.base === digest(base), 'base_mismatch', '变更基线指纹已过期');
  const initial = review(base, obligations);
  const stages = [];
  let previous = initial;
  let candidate = base;
  for (const [i, phase] of plan.stages.entries()) {
    const next = applyStage(candidate, phase);
    const report = review(next, obligations);
    const vanished = lostCoverage(initial, report);
    const group = plan.groupAdjustment
      ? adjustmentView(next, plan.groupAdjustment, { contracts: obligations }) : null;
    stages.push({
      step: number(i + 1, 1, 24),
      id: phase.id,
      before: digest(candidate),
      after: digest(next),
      pass: report.pass && vanished.length === 0,
      findings: report.findings.filter(item => !item.pass).concat(vanished),
      warnings: report.warnings,
      difference: compare(previous, report),
      group
    });
    previous = report;
    candidate = next;
  }
  const groupSummary = plan.groupAdjustment ? {
    group: plan.groupAdjustment.group,
    revision: plan.groupAdjustment.revision,
    effectiveAt: plan.groupAdjustment.effectiveAt,
    revocationEnforced: stages.every(item => item.group?.revocationEnforced === true),
    syncCompleteAtEveryStage: stages.every(item => item.group?.sync.complete === true)
  } : null;
  return {
    plan: plan.id,
    base: plan.base,
    candidate: digest(candidate),
    allStagesPass: stages.every(item => item.pass),
    originalPass: initial.pass,
    stages,
    finalPass: stages.at(-1).pass,
    group: groupSummary
  };
}
