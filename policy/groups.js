import { ip } from './address.js';
import { array, date, description, id, indexed, must, object, options, ordered } from './values.js';

const AUTH_SCOPES = ['shared', 'local'];
const AUTH_STATES = ['valid', 'revoked', 'expired'];
const MEMBER_STATES = ['active', 'revoked'];

function timeOrNull(raw, field) {
  if (raw[field] === undefined || raw[field] === null) return null;
  return date(raw[field]);
}

function authorization(raw) {
  object(raw, ['id', 'state'], ['scope', 'validFrom', 'validUntil', 'revokedAt', 'reason']);
  const state = options(raw.state, AUTH_STATES);
  const scope = raw.scope === undefined ? 'shared' : options(raw.scope, AUTH_SCOPES);
  return {
    id: id(raw.id),
    scope,
    state,
    validFrom: raw.validFrom === undefined ? null : raw.validFrom,
    validUntil: raw.validUntil === undefined ? null : raw.validUntil,
    revokedAt: raw.revokedAt === undefined ? null : raw.revokedAt,
    validFromMillis: timeOrNull(raw, 'validFrom'),
    validUntilMillis: timeOrNull(raw, 'validUntil'),
    revokedAtMillis: timeOrNull(raw, 'revokedAt'),
    reason: raw.reason === undefined ? '' : description(raw.reason)
  };
}

function member(raw) {
  object(raw, ['id', 'address', 'status', 'authorizations'], ['label', 'revokedAt', 'reason']);
  const address = ip(raw.address);
  const status = options(raw.status, MEMBER_STATES);
  const authorizations = array(raw.authorizations, 12, authorization, 1);
  indexed(authorizations);
  must(status !== 'revoked' || raw.revokedAt !== undefined, 'revocation_time', '撤销成员必须登记撤销生效时间');
  return {
    id: id(raw.id),
    address: raw.address,
    ip: address,
    status,
    revokedAt: raw.revokedAt === undefined ? null : raw.revokedAt,
    revokedAtMillis: timeOrNull(raw, 'revokedAt'),
    label: raw.label === undefined ? '' : description(raw.label),
    reason: raw.reason === undefined ? '' : description(raw.reason),
    authorizations: ordered(authorizations)
  };
}

function group(raw) {
  object(raw, ['id', 'owner', 'purpose', 'members'], ['revision']);
  const members = array(raw.members, 200, member, 1);
  indexed(members);
  const addresses = new Set();
  for (const item of members) {
    must(!addresses.has(item.ip), 'duplicate_member_address', `地址组成员地址重复 ${item.address}`);
    addresses.add(item.ip);
  }
  return {
    id: id(raw.id),
    owner: id(raw.owner),
    purpose: description(raw.purpose),
    revision: raw.revision === undefined ? null : id(raw.revision),
    members: ordered(members)
  };
}

function managementGroup(raw) {
  object(raw, ['id', 'owner', 'devices'], ['note']);
  const devices = array(raw.devices, 24, id, 1);
  must(new Set(devices).size === devices.length, 'duplicate_managed_device', '管理组重复登记设备');
  return {
    id: id(raw.id),
    owner: id(raw.owner),
    devices,
    note: raw.note === undefined ? '' : description(raw.note)
  };
}

export function groupRegistry(raw) {
  object(raw, ['groups'], ['managementGroups']);
  const groups = ordered(array(raw.groups, 24, group, 1));
  indexed(groups);
  const managementGroups = raw.managementGroups === undefined
    ? [] : ordered(array(raw.managementGroups, 24, managementGroup, 0));
  indexed(managementGroups);
  return { groups, managementGroups };
}

export function groupChange(raw) {
  object(raw, ['id', 'group', 'effectiveAt', 'revision', 'registry']);
  const effectiveAtMillis = date(raw.effectiveAt);
  const registry = groupRegistry(raw.registry);
  must(registry.groups.some(item => item.id === id(raw.group)), 'unknown_group', '调整草案引用了登记中不存在的地址组');
  return {
    id: id(raw.id),
    group: id(raw.group),
    effectiveAt: raw.effectiveAt,
    effectiveAtMillis,
    revision: id(raw.revision),
    registry
  };
}

export function findGroup(registry, groupId) {
  return registry.groups.find(item => item.id === groupId) ?? null;
}

export function authorizationActive(auth, atMillis) {
  if (auth.state !== 'valid') return false;
  if (auth.validFromMillis !== null && atMillis < auth.validFromMillis) return false;
  if (auth.validUntilMillis !== null && atMillis >= auth.validUntilMillis) return false;
  return true;
}

// 成员在某时刻是否仍被该组的共享授权覆盖。撤销状态或共享授权失效都排除。
export function sharedCovered(memberItem, atMillis) {
  if (memberItem.status !== 'active') return false;
  return memberItem.authorizations.some(auth => auth.scope === 'shared' && authorizationActive(auth, atMillis));
}

// 修订结构对比用：只看登记的授权状态，不随评估时刻的时间窗翻转。
export function declaredSharedCovered(memberItem) {
  return memberItem.status === 'active'
    && memberItem.authorizations.some(auth => auth.scope === 'shared' && auth.state === 'valid');
}

export function effectiveMembers(groupItem, atMillis) {
  return groupItem.members.filter(item => sharedCovered(item, atMillis));
}

export function revokedMembers(groupItem) {
  return groupItem.members.filter(item => item.status === 'revoked'
    || item.authorizations.some(auth => auth.scope === 'shared' && (auth.state === 'revoked' || auth.state === 'expired')));
}

export function findAuthorization(registry, authorizationId) {
  for (const groupItem of registry.groups) {
    for (const memberItem of groupItem.members) {
      const auth = memberItem.authorizations.find(item => item.id === authorizationId);
      if (auth) return { authorization: auth, group: groupItem, member: memberItem };
    }
  }
  return null;
}

// 供路径引擎使用的地址组选择器解析器：返回组内当时有效成员的 IP 集合。
export function createGroupResolver(registry, atMillis) {
  const tables = new Map();
  for (const groupItem of registry.groups) {
    tables.set(groupItem.id, new Set(effectiveMembers(groupItem, atMillis).map(item => item.ip)));
  }
  return function resolve(groupId) {
    const table = tables.get(groupId);
    must(table, 'unknown_group', `规则引用了未登记的地址组 ${groupId}`);
    return table;
  };
}

function ruleIdFor(prefix, memberItem) {
  const candidate = `${prefix}-${memberItem.id}`;
  must(/^[a-z][a-z0-9-]{0,47}$/.test(candidate), 'invalid_rule_id', '地址组展开规则编号超出约定');
  return candidate;
}

// 把组内在 at 时刻有效的成员展开为逐主机规则；模板（源侧范围、协议、端口、跟踪）沿用原共享块首条规则。
export function renderGroupBlock(groupItem, options = {}) {
  const atMillis = options.atMillis ?? Date.now();
  const revision = options.revision ?? groupItem.revision;
  const template = options.template ?? {};
  const source = template.source ?? {};
  const protocol = template.protocol ?? 'tcp';
  const ports = template.ports ?? [443, 443];
  const track = template.track ?? (protocol === 'tcp');
  const idPrefix = options.idPrefix ?? `grp-${groupItem.id}`;
  return effectiveMembers(groupItem, atMillis).map(memberItem => ({
    id: ruleIdFor(idPrefix, memberItem),
    action: template.action ?? 'allow',
    source: JSON.parse(JSON.stringify(source)),
    destination: { network: `${memberItem.address}/32` },
    protocol,
    ports: Array.isArray(ports) ? [...ports] : [443, 443],
    track: Boolean(track),
    group: groupItem.id,
    member: memberItem.id,
    ...(revision ? { groupRevision: revision } : {})
  }));
}

export function isGroupRule(rule, groupId) {
  return rule.group === groupId
    || rule.source?.group === groupId
    || rule.destination?.group === groupId;
}

// 在一份（原始形态的）拓扑上，用目标组修订替换每台设备上属于该组的规则块，保持块的位置与其余规则顺序。
export function materializeGroupRevision(rawNet, change, atMillis = change.effectiveAtMillis) {
  const net = structuredClone(rawNet);
  const targetGroup = findGroup(change.registry, change.group);
  must(targetGroup, 'unknown_group', '调整草案缺少目标地址组');
  for (const device of net.devices ?? []) {
    const owned = device.rules
      .map((rule, order) => ({ rule, order }))
      .filter(entry => isGroupRule(entry.rule, change.group));
    if (!owned.length) continue;
    const firstOrder = owned[0].order;
    const template = owned[0].rule;
    const block = renderGroupBlock(targetGroup, {
      atMillis,
      revision: change.revision,
      template: {
        action: template.action,
        source: template.source,
        protocol: template.protocol ?? 'tcp',
        ports: template.ports,
        track: template.track
      }
    });
    const ownedOrders = new Set(owned.map(entry => entry.order));
    device.rules = device.rules.filter((_, order) => !ownedOrders.has(order));
    device.rules.splice(firstOrder, 0, ...block);
  }
  return net;
}

export function memberDiff(currentGroup, targetGroup, atMillis) {
  const current = new Map(currentGroup.members.map(item => [item.id, item]));
  const target = new Map(targetGroup.members.map(item => [item.id, item]));
  const changes = [];
  for (const targetItem of targetGroup.members) {
    const old = current.get(targetItem.id);
    if (!old) {
      changes.push({ member: targetItem.id, address: targetItem.address, change: 'added',
        targetStatus: targetItem.status, targetCovered: sharedCovered(targetItem, atMillis) });
      continue;
    }
    const oldDeclared = declaredSharedCovered(old);
    const newDeclared = declaredSharedCovered(targetItem);
    const oldCovered = sharedCovered(old, atMillis);
    const newCovered = sharedCovered(targetItem, atMillis);
    let change = 'retained';
    if (old.status === 'active' && targetItem.status === 'revoked') change = 'revoked';
    else if (oldDeclared && !newDeclared) change = 'shared-removed';
    else if (!oldDeclared && newDeclared) change = 'shared-restored';
    else if (old.status !== targetItem.status) change = 'status-changed';
    if (change !== 'retained' || authorizationDiff(old, targetItem).length) {
      changes.push({
        member: targetItem.id, address: targetItem.address, change,
        oldStatus: old.status, targetStatus: targetItem.status,
        oldCovered, targetCovered: newCovered,
        authorizationChanges: authorizationDiff(old, targetItem)
      });
    }
  }
  for (const oldItem of currentGroup.members) {
    if (!target.has(oldItem.id)) {
      changes.push({ member: oldItem.id, address: oldItem.address, change: 'removed',
        oldStatus: oldItem.status, oldCovered: sharedCovered(oldItem, atMillis) });
    }
  }
  return changes;
}

function authorizationDiff(oldMember, newMember) {
  const oldAuth = new Map(oldMember.authorizations.map(item => [item.id, item]));
  const newAuth = new Map(newMember.authorizations.map(item => [item.id, item]));
  const notes = [];
  for (const [id, next] of newAuth) {
    const prev = oldAuth.get(id);
    if (!prev) notes.push({ authorization: id, scope: next.scope, change: 'added', state: next.state });
    else if (prev.state !== next.state) notes.push({ authorization: id, scope: next.scope, change: 'state',
      from: prev.state, to: next.state });
  }
  for (const [id, prev] of oldAuth) {
    if (!newAuth.has(id)) notes.push({ authorization: id, scope: prev.scope, change: 'removed', state: prev.state });
  }
  return notes;
}
