import {
  groupChange, groupRegistry, materializeGroupRevision, memberDiff, findGroup, isGroupRule
} from '../policy/groups.js';
import { topology } from '../policy/topology.js';
import { compare, review } from './review.js';
import { adjustmentView, causalityReport } from './group-causality.js';

// 改成员之前的影响评估：成员差异 → 设备/规则定位 → 承诺前后对照 → 授权优先点与撤销护栏。
export function impactAnalysis(rawNet, rawContracts, rawRegistry, rawChange) {
  const registry = groupRegistry(rawRegistry);
  const change = groupChange(rawChange);
  const atMillis = change.effectiveAtMillis;
  const currentGroup = findGroup(registry, change.group);
  const targetGroup = findGroup(change.registry, change.group);
  if (!currentGroup) {
    const error = new Error(`当前组登记中没有地址组 ${change.group}`);
    error.code = 'unknown_group';
    throw error;
  }

  const memberChanges = memberDiff(currentGroup, targetGroup, atMillis);

  const baselineReport = review(rawNet, rawContracts, registry, atMillis);
  const targetNet = materializeGroupRevision(rawNet, change, atMillis);
  const targetReport = review(targetNet, rawContracts, change.registry, atMillis);
  const contractEffects = compare(baselineReport, targetReport);

  const baselineCausality = causalityReport(rawNet, registry, {
    atMillis, focusGroup: change.group, contracts: rawContracts
  });
  const targetView = adjustmentView(targetNet, change, { contracts: rawContracts });

  const parsed = topology(rawNet);
  const devices = [];
  for (const device of parsed.devices.values()) {
    const owned = device.rules
      .map((rule, order) => ({ rule, order }))
      .filter(entry => isGroupRule(entry.rule, change.group));
    if (!owned.length) continue;
    const mgmt = registry.managementGroups.find(item => item.devices.includes(device.id))
      ?? change.registry.managementGroups.find(item => item.devices.includes(device.id)) ?? null;
    const commitments = new Map();
    for (const trace of baselineCausality.traces) {
      for (const step of trace.path) {
        if (step.device !== device.id || step.ruleDetail?.group !== change.group) continue;
        const key = trace.contract;
        if (!commitments.has(key)) {
          commitments.set(key, { contract: trace.contract, kind: trace.kind, flows: [] });
        }
        commitments.get(key).flows.push({
          from: trace.flow.from, to: trace.flow.to, protocol: trace.flow.protocol, port: trace.flow.port,
          rule: step.ruleDetail.id, order: step.ruleDetail.order, action: step.ruleDetail.action
        });
      }
    }
    devices.push({
      device: device.id,
      active: device.active,
      managementGroup: mgmt?.id ?? null,
      owner: mgmt?.owner ?? null,
      currentRevision: [...new Set(owned.map(entry => entry.rule.groupRevision).filter(Boolean))].sort(),
      targetRevision: change.revision,
      blockOrder: [owned[0].order, owned.at(-1).order],
      currentRules: owned.map(entry => ({
        order: entry.order, id: entry.rule.id, action: entry.rule.action,
        member: entry.rule.member ?? null, revision: entry.rule.groupRevision ?? null
      })),
      affectedMembers: [...new Set(owned.map(entry => entry.rule.member).filter(Boolean))].sort(),
      independentRules: device.rules
        .map((rule, order) => ({ order, id: rule.id, action: rule.action,
          authorization: rule.authorization ?? null }))
        .filter(item => !isGroupRule(device.rules[item.order], change.group)),
      commitments: [...commitments.values()]
    });
  }

  const issues = [];
  for (const mgmt of [...registry.managementGroups, ...change.registry.managementGroups]) {
    for (const deviceId of mgmt.devices) {
      if (!parsed.devices.has(deviceId)) {
        issues.push({ code: 'managed_device_missing', managementGroup: mgmt.id, device: deviceId,
          message: `管理组 ${mgmt.id} 登记的边界 ${deviceId} 不在拓扑中` });
      }
    }
  }
  if (!targetView.revocationEnforced) {
    issues.push({ code: 'revocation_still_reachable',
      message: '目标展开后仍有已撤销成员的守卫流没有被策略阻断',
      guards: targetView.revokedGuards.filter(item => item.result !== 'blocked') });
  }
  if (targetReport.pass === false) {
    issues.push({ code: 'contract_would_fail',
      message: '目标组展开后已有通信承诺不再满足',
      failures: targetReport.findings.filter(item => !item.pass)
        .map(item => ({ contract: item.contract, outcome: item.outcome, flow: item.flow })) });
  }
  for (const point of targetView.causality.authorizationPoints) {
    if (!point.registered) {
      issues.push({ code: 'authorization_unregistered', device: point.device, rule: point.rule,
        authorization: point.authorization, message: '规则引用了组登记中不存在的授权' });
    }
  }

  return {
    change: { id: change.id, group: change.group, revision: change.revision, effectiveAt: change.effectiveAt },
    group: { id: currentGroup.id, owner: currentGroup.owner, purpose: currentGroup.purpose },
    memberChanges,
    devices,
    contractEffects: contractEffects.map(item => ({ change: item.change, unit: item.unit ?? null,
      from: item.from ? { outcome: item.from.outcome, pass: item.from.pass } : null,
      to: item.to ? { outcome: item.to.outcome, pass: item.to.pass } : null })),
    reports: {
      baseline: { pass: baselineReport.pass, counts: baselineReport.counts },
      target: { pass: targetReport.pass, counts: targetReport.counts }
    },
    revocation: { enforced: targetView.revocationEnforced, guards: targetView.revokedGuards },
    precedencePoints: targetView.causality.authorizationPoints,
    keyTraces: targetView.causality.traces
      .filter(trace => trace.origin === 'contract')
      .map(trace => ({ contract: trace.contract, kind: trace.kind, flow: trace.flow,
        outcome: trace.outcome, pass: trace.pass, result: trace.result, at: trace.at,
        path: trace.path.map(step => ({ device: step.device, action: step.action,
          rule: step.rule, mechanism: step.mechanism,
          provenance: step.ruleDetail.provenance, group: step.ruleDetail.group,
          member: step.ruleDetail.member, revision: step.ruleDetail.revision,
          authorization: step.ruleDetail.authorization,
          authorizationState: step.ruleDetail.authorizationState })),
        laterPrecedence: trace.laterPrecedence })),
    guardTraces: targetView.causality.guards
      .filter(item => ['st-beta', 'st-gamma'].includes(item.member))
      .map(item => ({ member: item.member, memberStatus: item.memberStatus, direction: item.direction,
        flow: item.flow, result: item.result, at: item.at, blockedByRule: item.blockedByRule,
        path: item.path.map(step => ({ device: step.device, action: step.action, rule: step.rule,
          provenance: step.ruleDetail.provenance, group: step.ruleDetail.group,
          member: step.ruleDetail.member, revision: step.ruleDetail.revision,
          authorization: step.ruleDetail.authorization,
          authorizationState: step.ruleDetail.authorizationState })) })),
    targetSync: targetView.sync,
    issues
  };
}
