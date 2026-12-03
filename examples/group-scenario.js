import { normalizeTopology } from '../policy/topology.js';
import { groupRegistry, renderGroupBlock } from '../policy/groups.js';
import { digest } from '../policy/values.js';

// 固定合成时钟：撤销生效时刻与基线展开时刻。
export const BASELINE_AT = '2026-12-03T01:30:00.000Z';
export const CHANGE_AT = '2026-12-03T02:00:00.000Z';
export const BASELINE_MS = Date.parse(BASELINE_AT);
export const CHANGE_MS = Date.parse(CHANGE_AT);

export const GROUP_ID = 'recv-stations';
export const PLAN_ID = 'group-revoke-beta-v2';

export const operators = [
  { id: 'net-operator', role: 'network' },
  { id: 'safety-reviewer', role: 'safety' },
  { id: 'field-observer', role: 'observer' }
];

// 两个设备管理组共用同一份有归属的获准接收站组。
export const registryV1 = {
  groups: [
    {
      id: GROUP_ID,
      owner: 'station-authority',
      revision: 'recv-stations-v1',
      purpose: '多个设备管理组共用的获准接收站清单',
      members: [
        {
          id: 'st-alpha', address: '10.70.2.21', status: 'active', label: '阿尔法接收站',
          authorizations: [
            { id: 'auth-shared-alpha', state: 'valid', scope: 'shared',
              validFrom: '2026-11-01T00:00:00.000Z', validUntil: '2027-11-01T00:00:00.000Z',
              reason: '年度接收资质有效' }
          ]
        },
        {
          id: 'st-beta', address: '10.70.2.22', status: 'active', label: '贝塔接收站',
          authorizations: [
            { id: 'auth-shared-beta', state: 'valid', scope: 'shared',
              validFrom: '2026-10-01T00:00:00.000Z', validUntil: '2026-12-31T00:00:00.000Z',
              reason: '原共享授权登记有效，但站点资质已明确撤销' }
          ]
        },
        {
          id: 'st-gamma', address: '10.70.2.23', status: 'active', label: '伽马接收站（本站调度）',
          authorizations: [
            { id: 'auth-shared-gamma', state: 'valid', scope: 'shared',
              validFrom: '2026-11-01T00:00:00.000Z', validUntil: CHANGE_AT,
              reason: '共享清单授权窗口到本次调整生效为止' },
            { id: 'auth-local-gamma-partner', state: 'valid', scope: 'local',
              validFrom: '2026-11-15T00:00:00.000Z', validUntil: null,
              reason: '边界专项规则允许本站调度联系合作方，归属本地授权' }
          ]
        }
      ]
    }
  ],
  managementGroups: [
    { id: 'hospital-mgmt', owner: 'hospital-ops', devices: ['hosp-edge'],
      note: '医院侧管理组：医院边界确认窗口通常更快' },
    { id: 'vehicle-mgmt', owner: 'vehicle-ops', devices: ['veh-edge'],
      note: '车载侧管理组：车载现场窗口可能延后' }
  ]
};

// 调整草案：beta 明确撤销；gamma 的共享授权到期退出共享组，但本地合作方授权仍有效。
export const groupChangeDraft = {
  id: 'group-change-revoke-beta',
  group: GROUP_ID,
  effectiveAt: CHANGE_AT,
  revision: 'recv-stations-v2',
  registry: {
    groups: [
      {
        id: GROUP_ID,
        owner: 'station-authority',
        revision: 'recv-stations-v2',
        purpose: '多个设备管理组共用的获准接收站清单',
        members: [
          {
            id: 'st-alpha', address: '10.70.2.21', status: 'active', label: '阿尔法接收站',
            authorizations: [
              { id: 'auth-shared-alpha', state: 'valid', scope: 'shared',
                validFrom: '2026-11-01T00:00:00.000Z', validUntil: '2027-11-01T00:00:00.000Z',
                reason: '年度接收资质有效，继续办理交接' }
            ]
          },
          {
            id: 'st-beta', address: '10.70.2.22', status: 'revoked', revokedAt: CHANGE_AT,
            label: '贝塔接收站（已撤销）',
            reason: '接收资质明确撤销；自撤销生效时起不得借旧引用建立通信',
            authorizations: [
              { id: 'auth-shared-beta', state: 'revoked', scope: 'shared',
                validFrom: '2026-10-01T00:00:00.000Z', revokedAt: CHANGE_AT,
                reason: '共享授权随站点撤销' }
            ]
          },
          {
            id: 'st-gamma', address: '10.70.2.23', status: 'active', label: '伽马接收站（本站调度）',
            authorizations: [
              { id: 'auth-shared-gamma', state: 'expired', scope: 'shared',
                validFrom: '2026-11-01T00:00:00.000Z', validUntil: CHANGE_AT,
                reason: '共享授权到期，不再进入共享组展开' },
              { id: 'auth-local-gamma-partner', state: 'valid', scope: 'local',
                validFrom: '2026-11-15T00:00:00.000Z', validUntil: null,
                reason: '本地专项授权仍有效，覆盖本站调度到合作方的方向' }
            ]
          }
        ]
      }
    ],
    managementGroups: registryV1.managementGroups
  }
};

export const promises = [
  { id: 'fleet-to-alpha', source: { zone: 'fleet' }, destination: { endpoint: 'station-alpha' },
    protocol: 'tcp', port: 443, kind: 'required',
    reason: '车载终端应能向仍有效的阿尔法接收站办理交接' },
  { id: 'dispatch-to-alpha', source: { endpoint: 'dispatch' }, destination: { endpoint: 'station-alpha' },
    protocol: 'tcp', port: 443, kind: 'required',
    reason: '调度应能向仍有效的阿尔法接收站办理交接' },
  { id: 'gamma-to-partner', source: { endpoint: 'gamma-dispatch' }, destination: { endpoint: 'partner-desk' },
    protocol: 'tcp', port: 443, kind: 'required',
    reason: '伽马站调度凭本地专项授权联系合作方，专项规则顺序在共用规则之前' },
  { id: 'public-beta-isolated', source: { endpoint: 'booking' }, destination: { endpoint: 'station-beta' },
    protocol: 'tcp', port: 443, kind: 'isolated',
    reason: '公网预约侧始终不得到达已撤销的贝塔站' }
];

// 伽马站设备上的原有独立规则：精确到本站调度地址与合作方地址，顺序排在共用块之前。
export function specialGammaPartnerRule() {
  return {
    id: 'special-gamma-partner',
    action: 'allow',
    source: { network: '10.70.2.23/32' },
    destination: { network: '10.70.4.20/32' },
    protocol: 'tcp',
    ports: [443, 443],
    track: true,
    authorization: 'auth-local-gamma-partner'
  };
}

const hospTemplate = { source: {}, protocol: 'tcp', ports: [443, 443], track: true };
const vehTemplate = { source: { zone: 'fleet' }, protocol: 'tcp', ports: [443, 443], track: true };

function parsedGroup(doc) {
  return groupRegistry({ groups: doc.groups, managementGroups: doc.managementGroups ?? [] }).groups[0];
}

export function baselineRules(deviceId) {
  const v1 = parsedGroup(registryV1);
  const block = renderGroupBlock(v1, { atMillis: BASELINE_MS, revision: 'recv-stations-v1',
    template: deviceId === 'hosp-edge' ? hospTemplate : vehTemplate });
  return deviceId === 'hosp-edge' ? [specialGammaPartnerRule(), ...block] : block;
}

export function targetRules(deviceId) {
  const v2 = parsedGroup(groupChangeDraft.registry);
  const block = renderGroupBlock(v2, { atMillis: CHANGE_MS, revision: 'recv-stations-v2',
    template: deviceId === 'hosp-edge' ? hospTemplate : vehTemplate });
  return deviceId === 'hosp-edge' ? [specialGammaPartnerRule(), ...block] : block;
}

export function groupTopologyRaw() {
  return {
    zones: [
      { id: 'fleet', network: '10.70.1.0/24', edge: 'veh-edge' },
      { id: 'hospital', network: '10.70.2.0/24', edge: 'hosp-edge' },
      { id: 'dispatch-zone', network: '10.70.3.0/24', edge: 'core' },
      { id: 'partner-zone', network: '10.70.4.0/24', edge: 'core' },
      { id: 'public', network: '10.70.5.0/24', edge: 'core' }
    ],
    endpoints: [
      { id: 'car-a', zone: 'fleet', address: '10.70.1.11' },
      { id: 'car-b', zone: 'fleet', address: '10.70.1.12' },
      { id: 'station-alpha', zone: 'hospital', address: '10.70.2.21' },
      { id: 'station-beta', zone: 'hospital', address: '10.70.2.22' },
      { id: 'gamma-dispatch', zone: 'hospital', address: '10.70.2.23' },
      { id: 'dispatch', zone: 'dispatch-zone', address: '10.70.3.10' },
      { id: 'partner-desk', zone: 'partner-zone', address: '10.70.4.20' },
      { id: 'booking', zone: 'public', address: '10.70.5.9' }
    ],
    devices: [
      {
        id: 'core', active: true, peers: ['hosp-edge', 'veh-edge'],
        routes: [
          { network: '10.70.1.0/24', via: 'veh-edge', metric: 10 },
          { network: '10.70.2.0/24', via: 'hosp-edge', metric: 10 }
        ],
        rules: [
          { id: 'core-public-station-deny', action: 'deny', protocol: 'tcp', ports: [443, 443], track: false,
            source: { network: '10.70.5.0/24' }, destination: { network: '10.70.2.0/24' } },
          { id: 'core-fleet-hospital', action: 'allow', protocol: 'tcp', ports: [443, 443], track: true,
            source: { network: '10.70.1.0/24' }, destination: { network: '10.70.2.0/24' } },
          { id: 'core-dispatch-hospital', action: 'allow', protocol: 'tcp', ports: [443, 443], track: true,
            source: { network: '10.70.3.0/24' }, destination: { network: '10.70.2.0/24' } },
          { id: 'core-hospital-partner', action: 'allow', protocol: 'tcp', ports: [443, 443], track: true,
            source: { network: '10.70.2.0/24' }, destination: { network: '10.70.4.0/24' } }
        ]
      },
      {
        id: 'hosp-edge', active: true, peers: ['core'],
        routes: [{ network: '10.70.0.0/16', via: 'core', metric: 10 }],
        rules: baselineRules('hosp-edge')
      },
      {
        id: 'veh-edge', active: true, peers: ['core'],
        routes: [{ network: '10.70.0.0/16', via: 'core', metric: 10 }],
        rules: baselineRules('veh-edge')
      }
    ]
  };
}

export function groupNet() {
  return normalizeTopology(groupTopologyRaw());
}

export function buildGroupPlan(net = groupNet()) {
  return {
    id: PLAN_ID,
    base: digest(net),
    reason: '共享获准接收站组真实调整：撤销贝塔站、伽马站共享授权到期，保留伽马到合作方的独立专项规则',
    groupAdjustment: groupChangeDraft,
    stages: [
      {
        id: 'hospital-wave-fast',
        reason: '第一波（医院侧管理组，确认更快）：hosp-edge 展开 recv-stations-v2，专项规则仍在共用块之前',
        operations: [
          { kind: 'replace-rules', target: 'hosp-edge', value: targetRules('hosp-edge') }
        ]
      },
      {
        id: 'vehicle-wave-delayed',
        reason: '第二波（车载侧管理组，窗口可能延后）：veh-edge 展开 recv-stations-v2',
        operations: [
          { kind: 'replace-rules', target: 'veh-edge', value: targetRules('veh-edge') }
        ]
      }
    ]
  };
}

export function evidenceObservations(finalSnapshot) {
  const windowFrom = '2026-12-03T02:30:00.000Z';
  const windowUntil = '2026-12-03T03:00:00.000Z';
  const at = '2026-12-03T02:45:00.000Z';
  const row = (id, from, to, signal, device) => ({
    id, from, to, protocol: 'tcp', port: 443, signal, observedAt: at, ...(device ? { device } : {})
  });
  return {
    snapshot: finalSnapshot,
    from: windowFrom,
    until: windowUntil,
    observations: [
      row('obs-car-alpha', 'car-a', 'station-alpha', 'delivered'),
      row('obs-carb-alpha', 'car-b', 'station-alpha', 'delivered'),
      row('obs-dispatch-alpha', 'dispatch', 'station-alpha', 'delivered'),
      row('obs-gamma-partner', 'gamma-dispatch', 'partner-desk', 'delivered'),
      row('obs-booking-beta-blocked', 'booking', 'station-beta', 'blocked', 'core')
    ]
  };
}
