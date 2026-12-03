import { contracts, expansion } from '../policy/contracts.js';
import {
  createGroupResolver, effectiveMembers, findAuthorization, findGroup, isGroupRule, sharedCovered
} from '../policy/groups.js';
import { filter } from '../policy/filters.js';
import { topology } from '../policy/topology.js';
import { evaluateFlow, walk } from './path.js';

function ruleView(device, ruleId) {
  if (ruleId === null || ruleId === undefined) {
    return { order: null, id: null, action: null, provenance: 'default-deny',
      group: null, member: null, revision: null, authorization: null,
      authorizationState: null, authorizationScope: null };
  }
  const order = device.rules.findIndex(item => item.id === ruleId);
  const rule = device.rules[order];
  if (!rule) throw new Error(`路径引用了不存在的规则 ${ruleId}`);
  return {
    order,
    id: rule.id,
    action: rule.action,
    protocol: rule.protocol,
    ports: rule.ports,
    provenance: rule.group ? 'shared-group' : rule.authorization ? 'authorized-independent' : 'independent',
    group: rule.group ?? null,
    member: rule.member ?? null,
    revision: rule.groupRevision ?? null,
    authorization: rule.authorization ?? null,
    authorizationState: null,
    authorizationScope: null
  };
}

function enrichAuthorization(view, registry) {
  if (view.authorization && registry) {
    const found = findAuthorization(registry, view.authorization);
    if (found) {
      view.authorizationState = found.authorization.state;
      view.authorizationScope = found.authorization.scope;
      view.authorizationOwnerMember = found.member.id;
    }
  }
  return view;
}

function annotateTrace(parsedNet, trace, registry) {
  return trace.map(step => {
    const device = parsedNet.devices.get(step.device);
    const ruleDetail = enrichAuthorization(ruleView(device, step.rule), registry);
    return { ...step, ruleDetail };
  });
}

function laterAuthorizedMatch(parsedNet, hopStep, flow, resolveGroup) {
  const device = parsedNet.devices.get(hopStep.device);
  const index = device.rules.findIndex(item => item.id === hopStep.rule);
  if (index < 0) return null;
  const later = filter(device.rules.slice(index + 1), flow, false, resolveGroup);
  if (!later.rule) return null;
  const rule = device.rules.find(item => item.id === later.rule);
  if (!rule.group && !rule.authorization) return null;
  return { device: device.id, ...ruleView(device, later.rule) };
}

function endpointByIp(net) {
  const map = new Map();
  for (const endpoint of net.endpoints.values()) map.set(endpoint.ip, endpoint);
  return map;
}

// 组成员（按地址对应到已登记终端）与其他分区终端之间的方向性守卫流。
function guardFlows(net, groupItem, atMillis, limit = 240) {
  const byIp = endpointByIp(net);
  const flows = [];
  const seen = new Set();
  for (const member of groupItem.members) {
    const memberEndpoint = byIp.get(member.ip);
    if (!memberEndpoint) continue;
    for (const other of net.endpoints.values()) {
      if (other.id === memberEndpoint.id || other.zone === memberEndpoint.zone) continue;
      for (const direction of ['to-member', 'from-member']) {
        const flow = direction === 'to-member'
          ? { source: other, destination: memberEndpoint, protocol: 'tcp', port: 443 }
          : { source: memberEndpoint, destination: other, protocol: 'tcp', port: 443 };
        const key = `${flow.source.id}/${flow.destination.id}/${flow.protocol}/${flow.port}`;
        if (seen.has(key)) continue;
        seen.add(key);
        flows.push({ flow, member: member.id, memberStatus: member.status,
          covered: sharedCovered(member, atMillis), direction });
      }
      if (flows.length >= limit) return flows;
    }
  }
  return flows;
}

// 从组成员变更到逐跳允许/阻断结果的因果报告。
export function causalityReport(rawNet, registry, options = {}) {
  const atMillis = options.atMillis ?? Date.now();
  const net = topology(rawNet);
  const resolveGroup = createGroupResolver(registry, atMillis);
  const focusGroup = options.focusGroup ?? registry.groups[0]?.id ?? null;
  const groupItem = focusGroup ? findGroup(registry, focusGroup) : null;
  const traces = [];

  if (options.contracts !== undefined && options.contracts !== null) {
    const promised = contracts(options.contracts);
    for (const clause of promised) {
      for (const flow of expansion(net, clause)) {
        const result = evaluateFlow(net, flow, clause, resolveGroup);
        const path = annotateTrace(net, result.forward.trace, registry);
        const deciding = result.forward.trace.at(-1);
        traces.push({
          origin: 'contract',
          contract: clause.id,
          kind: clause.kind,
          flow: { from: flow.source.id, to: flow.destination.id, protocol: flow.protocol, port: flow.port },
          outcome: result.outcome,
          pass: result.pass,
          result: result.forward.result,
          at: result.forward.at,
          path,
          laterPrecedence: deciding ? laterAuthorizedMatch(net, deciding, flow, resolveGroup) : null
        });
      }
    }
  }

  const guards = [];
  if (groupItem && options.guards !== false) {
    for (const entry of guardFlows(net, groupItem, atMillis)) {
      const result = walk(net, entry.flow, new Set(), resolveGroup);
      const path = annotateTrace(net, result.trace, registry);
      guards.push({
        origin: 'group-guard',
        group: groupItem.id,
        member: entry.member,
        memberStatus: entry.memberStatus,
        sharedCovered: entry.covered,
        direction: entry.direction,
        flow: { from: entry.flow.source.id, to: entry.flow.destination.id,
          protocol: entry.flow.protocol, port: entry.flow.port },
        result: result.result,
        at: result.at,
        blockedByRule: result.result === 'blocked' ? (result.trace.at(-1)?.rule ?? null) : null,
        path
      });
    }
  }

  const authorizationPoints = [];
  for (const device of net.devices.values()) {
    device.rules.forEach((rule, order) => {
      if (!rule.authorization && !rule.group) return;
      const authInfo = rule.authorization ? findAuthorization(registry, rule.authorization) : null;
      authorizationPoints.push({
        device: device.id,
        order,
        rule: rule.id,
        action: rule.action,
        kind: rule.group ? 'group-expansion' : 'local-authorization',
        group: rule.group ?? null,
        member: rule.member ?? null,
        revision: rule.groupRevision ?? null,
        authorization: rule.authorization ?? null,
        authorizationState: authInfo?.authorization.state ?? null,
        authorizationScope: authInfo?.authorization.scope ?? null,
        authorizationOwnerMember: authInfo?.member.id ?? null,
        registered: Boolean(authInfo) || !rule.authorization
      });
    });
  }

  const members = groupItem ? groupItem.members.map(memberItem => ({
    id: memberItem.id,
    address: memberItem.address,
    status: memberItem.status,
    revokedAt: memberItem.revokedAt,
    coveredAt: sharedCovered(memberItem, atMillis),
    authorizations: memberItem.authorizations.map(auth => ({
      id: auth.id, scope: auth.scope, state: auth.state,
      active: auth.state === 'valid'
        && (auth.validFromMillis === null || atMillis >= auth.validFromMillis)
        && (auth.validUntilMillis === null || atMillis < auth.validUntilMillis)
    }))
  })) : [];

  return { atMillis, group: focusGroup, members, traces, guards, authorizationPoints };
}

// 逐管理组、逐边界设备核对目标组修订是否已在观察快照中确认。
export function syncReport(rawNet, currentRegistry, targetRegistry, groupId, revision, atMillis) {
  const net = topology(rawNet);
  const targetGroup = findGroup(targetRegistry, groupId);
  if (!targetGroup) throw new Error('目标登记缺少地址组');
  const expected = new Map(effectiveMembers(targetGroup, atMillis).map(item => [item.id, item]));
  const managementGroups = targetRegistry.managementGroups.length
    ? targetRegistry.managementGroups : currentRegistry?.managementGroups ?? [];
  const devices = [];
  for (const mgmt of managementGroups) {
    for (const deviceId of mgmt.devices) {
      const device = net.devices.get(deviceId);
      if (!device) {
        devices.push({ managementGroup: mgmt.id, owner: mgmt.owner, device: deviceId,
          status: 'unknown-device', seenRevisions: [], expectedMembers: [...expected.keys()].sort(),
          actualMembers: [], rules: [], staleReferences: [] });
        continue;
      }
      const owned = device.rules
        .map((rule, order) => ({ rule, order }))
        .filter(entry => isGroupRule(entry.rule, groupId));
      const seenRevisions = [...new Set(owned.map(entry => entry.rule.groupRevision).filter(Boolean))].sort();
      const actualMembers = new Set();
      const staleReferences = [];
      for (const { rule, order } of owned) {
        let coveredMember = rule.member ?? null;
        if (!coveredMember && rule.destination?.network && typeof rule.destination.network === 'object') {
          const ipValue = rule.destination.network.first;
          const hit = targetGroup.members.find(item => item.ip === ipValue)
            ?? currentRegistry?.groups?.find(g => g.id === groupId)?.members.find(item => item.ip === ipValue);
          coveredMember = hit?.id ?? null;
        }
        if (coveredMember) actualMembers.add(coveredMember);
        const revisionStale = Boolean(revision && rule.groupRevision && rule.groupRevision !== revision);
        const memberWithdrawn = Boolean(coveredMember && !expected.has(coveredMember));
        if (revisionStale || memberWithdrawn) {
          staleReferences.push({
            device: deviceId, order, rule: rule.id, action: rule.action,
            revision: rule.groupRevision ?? null, expectedRevision: revision ?? null,
            member: coveredMember,
            reasons: [
              ...(revisionStale ? ['revision-mismatch'] : []),
              ...(memberWithdrawn ? ['member-no-longer-effective'] : [])
            ]
          });
        }
      }
      const expectedIds = [...expected.keys()].sort();
      const actualIds = [...actualMembers].sort();
      const memberSetMatches = expectedIds.length === actualIds.length
        && expectedIds.every((id, i) => id === actualIds[i]);
      const status = owned.length === 0 ? 'pending'
        : staleReferences.length > 0 || seenRevisions.some(rev => rev !== revision) || !memberSetMatches
          ? 'pending' : 'confirmed';
      devices.push({
        managementGroup: mgmt.id, owner: mgmt.owner, device: deviceId, status,
        seenRevisions, expectedRevision: revision ?? null,
        expectedMembers: expectedIds, actualMembers: actualIds,
        rules: owned.map(({ rule, order }) => ({ order, ...ruleView(device, rule.id) })),
        staleReferences
      });
    }
  }
  const pending = devices.filter(item => item.status !== 'confirmed');
  return {
    group: groupId, revision: revision ?? null, atMillis,
    complete: devices.length > 0 && pending.length === 0,
    managementGroups: managementGroups.map(item => ({ id: item.id, owner: item.owner, devices: item.devices })),
    devices,
    pending: pending.map(item => ({ managementGroup: item.managementGroup, device: item.device,
      status: item.status, staleReferences: item.staleReferences }))
  };
}

// 一个计划阶段（一份现场拓扑）对组调整的完整核对：撤销护栏 + 陈旧引用 + 逐设备同步。
export function adjustmentView(rawNet, change, options = {}) {
  const atMillis = change.effectiveAtMillis;
  const causality = causalityReport(rawNet, change.registry, {
    atMillis, focusGroup: change.group, contracts: options.contracts ?? null
  });
  const sync = syncReport(rawNet, change.registry, change.registry,
    change.group, change.revision, atMillis);
  const revokedGuards = causality.guards.filter(item => item.memberStatus === 'revoked');
  const revocationEnforced = revokedGuards.length > 0
    && revokedGuards.every(item => item.result === 'blocked');
  const staleReferences = sync.devices.flatMap(device => device.staleReferences.map(ref => ({
    ...ref, managementGroup: device.managementGroup
  })));
  return {
    group: change.group,
    revision: change.revision,
    effectiveAt: change.effectiveAt,
    revocationEnforced,
    revokedGuardCount: revokedGuards.length,
    revokedGuards: revokedGuards.map(item => ({
      member: item.member, direction: item.direction, flow: item.flow,
      result: item.result, at: item.at, blockedByRule: item.blockedByRule
    })),
    staleReferences,
    sync,
    causality: options.includeCausality === false ? undefined : causality
  };
}
