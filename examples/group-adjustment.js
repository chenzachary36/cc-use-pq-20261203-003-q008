import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { applyStage } from '../changes/plan.js';
import {
  CHANGE_AT, buildGroupPlan, evidenceObservations, groupChangeDraft, groupNet,
  operators, promises, registryV1
} from './group-scenario.js';

const here = dirname(fileURLToPath(import.meta.url));
const reviewCli = join(here, '..', 'bin', 'review.js');
const folder = mkdtempSync(join(tmpdir(), 'group-adjustment-demo-'));

function command(...args) {
  try {
    const out = execFileSync(process.execPath, [reviewCli, ...args], { encoding: 'utf-8' });
    return JSON.parse(out);
  } catch (error) {
    console.error('命令失败:', args.join(' '));
    console.error(error.stdout ?? '', error.stderr ?? error.message);
    throw error;
  }
}

function local(name, value) {
  const file = join(folder, name);
  writeFileSync(file, JSON.stringify(value), { mode: 0o600 });
  return file;
}

function guard(view, member, from) {
  return view.causality.guards.find(g => g.member === member && g.direction === 'to-member'
    && g.flow.from === from);
}

function renderPath(path) {
  return path.map(step => {
    const d = step.ruleDetail ?? {};
    const tag = d.group ? `组规则 ${d.id}（${d.member}@${d.revision}）`
      : d.authorization ? `独立规则 ${d.id}（授权 ${d.authorization}=${d.authorizationState ?? '?'}，次序#${d.order}）`
        : step.rule ? `规则 ${step.rule}` : '默认阻断';
    return `    - ${step.device}: ${step.action} ← ${tag}`;
  }).join('\n');
}

const report = [];
function line(text = '') { report.push(text); }

try {
  const net = groupNet();
  const plan = buildGroupPlan(net);
  const db = join(folder, 'group-review.sqlite');

  const topologyFile = local('topology.json', net);
  const contractsFile = local('contracts.json', promises);
  const registryFile = local('registry-v1.json', registryV1);
  const changeFile = local('group-change.json', groupChangeDraft);
  const planFile = local('plan.json', plan);
  const initFile = local('init.json', { topology: net, contracts: promises, operators, groups: registryV1 });
  const targetRegistryFile = local('registry-v2.json', groupChangeDraft.registry);

  line('════════════════════════════════════════════════════════════');
  line(' 共享获准接收站组 · 真实组调整演练（合成两个管理组）');
  line(` 撤销生效时刻 ${CHANGE_AT}；医院侧先确认，车载侧窗口延后`);
  line('════════════════════════════════════════════════════════════');

  // ── 0. 改成员前：影响评估（独立预检命令，不触碰记录库） ──
  const impact = command('impact', topologyFile, contractsFile, registryFile, changeFile);
  assert.deepEqual(impact.issues, [], `影响评估不应有阻断问题: ${JSON.stringify(impact.issues)}`);
  const diffs = Object.fromEntries(impact.memberChanges.map(c => [c.member, c.change]));
  assert.equal(diffs['st-beta'], 'revoked');
  assert.equal(diffs['st-gamma'], 'shared-removed');
  line('\n【0】改成员前影响评估（impact）');
  line(`  组 ${impact.group.id}（归属 ${impact.group.owner}）：${impact.group.purpose}`);
  for (const change of impact.memberChanges) {
    line(`  · 成员 ${change.member} ${change.address}: ${change.change}`
      + (change.authorizationChanges?.length ? `；授权变化 ${change.authorizationChanges.map(a => `${a.authorization}:${a.from ?? a.state}→${a.to ?? a.state}`).join('，')}` : ''));
  }
  for (const device of impact.devices) {
    line(`  · 设备 ${device.device}（管理组 ${device.managementGroup}/${device.owner}）：`
      + `组块次序 #${device.blockOrder[0]}-#${device.blockOrder[1]}，现版本 ${device.currentRevision.join(',')} → 目标 ${device.targetRevision}`);
    line(`    受影响成员 ${device.affectedMembers.join(', ')}；登记承诺流经该组规则：`
      + (device.commitments.map(c => c.contract).join(', ') || '（无登记承诺直接流经）'));
    line(`    并存的原有独立规则：${device.independentRules.map(r => `${r.order}:${r.id}${r.authorization ? `[${r.authorization}]` : ''}`).join('、') || '无'}`);
  }
  line(`  登记通信承诺对照：基线 ${impact.reports.baseline.counts.pass}/${impact.reports.baseline.counts.checked} 通过 → `
    + `目标展开 ${impact.reports.target.counts.pass}/${impact.reports.target.counts.checked} 通过；承诺结果变化 ${impact.contractEffects.length} 条`);
  line(`  撤销护栏（目标展开）：${impact.revocation.enforced ? '全部已撤销成员流被策略阻断' : '存在未阻断'}`);

  // ── 1. 初始化记录库并办理方案 ──
  const initialized = command('initialize', db, initFile);
  assert.equal(initialized.replayed, false);
  const registered = command('register', db, 'net-operator', planFile);
  assert.equal(registered.review.originalPass, true);
  assert.equal(registered.review.allStagesPass, true, '两个阶段都必须满足承诺');
  assert.equal(registered.review.group.revocationEnforced, true, '撤销护栏必须逐阶段成立');
  const candidate = registered.review.candidate;
  const approved = command('approve', db, 'safety-reviewer', plan.id, candidate);
  assert.equal(approved.status, 'approved');
  line('\n【1】方案已登记并由安全审查员批准');
  line(`  方案 ${plan.id}；预检阶段 ${registered.review.stages.length} 个；候选指纹 ${candidate.slice(0, 16)}…`);
  line(`  逐阶段撤销护栏：${registered.review.stages.map(s => `阶段${s.step}:${s.group.revocationEnforced ? '成立' : '不成立'}`).join('，')}`);

  // ── 2. 第一波：医院侧管理组确认（更快） ──
  const stageOne = applyStage(net, plan.stages[0]);
  const obsOne = local('observed-step1.json', { step: 1, topology: stageOne });
  const observeOne = command('observe', db, 'field-observer', plan.id, obsOne);
  assert.equal(observeOne.cursor, 1);
  assert.equal(observeOne.status, 'observing');
  const wave1 = command('group-status', db, plan.id);
  const hosp1 = wave1.sync.devices.find(d => d.device === 'hosp-edge');
  const veh1 = wave1.sync.devices.find(d => d.device === 'veh-edge');
  assert.equal(hosp1.status, 'confirmed');
  assert.equal(hosp1.seenRevisions.join(','), 'recv-stations-v2');
  assert.equal(veh1.status, 'pending');
  assert.ok(veh1.staleReferences.some(r => r.rule === 'grp-recv-stations-st-beta'
    && r.reasons.includes('member-no-longer-effective')));
  assert.equal(wave1.sync.complete, false);

  const betaCar1 = guard(wave1, 'st-beta', 'car-a');
  const gammaCar1 = guard(wave1, 'st-gamma', 'car-a');
  const gammaPartner1 = wave1.causality.traces.find(t => t.contract === 'gamma-to-partner');
  assert.equal(betaCar1.result, 'blocked');
  assert.equal(betaCar1.at, 'hosp-edge');
  assert.equal(betaCar1.path[0].ruleDetail.member, 'st-beta');
  assert.equal(betaCar1.path[0].ruleDetail.revision, 'recv-stations-v1');
  assert.equal(gammaCar1.result, 'blocked');
  assert.equal(gammaPartner1.outcome, 'accessible');
  assert.equal(gammaPartner1.path[0].rule, 'special-gamma-partner');
  assert.equal(gammaPartner1.path[0].ruleDetail.authorizationState, 'valid');

  line('\n【2】第一波完成：hospital-mgmt / hosp-edge 已确认 v2（医院端更快）');
  line(`  同步状态：hosp-edge=${hosp1.status}（成员 ${hosp1.actualMembers.join(',')}，版本 ${hosp1.seenRevisions.join('/')}）`);
  line(`            veh-edge=${veh1.status}（仍见 ${veh1.seenRevisions.join('/')}，未确认继续上线）`);
  line('  尚未确认的边界与陈旧引用：');
  for (const pending of wave1.sync.pending) {
    for (const ref of pending.staleReferences) {
      line(`    ! ${pending.managementGroup}/${pending.device} #${ref.order} ${ref.rule} [${ref.revision}] 成员=${ref.member} 原因=${ref.reasons.join('+')}`);
    }
  }
  line('  结果 A —— 组成员撤销（beta 自生效时刻起不得借旧引用通信）：');
  line('    car-a → station-beta 逐跳因果（第一波现场快照）：');
  line(renderPath(betaCar1.path));
  line(`    结论：veh-edge 旧展开虽仍放行 beta@v1，但 hosp-edge 的 v2 共享块已无 beta，首条匹配落空 → 默认阻断于 ${betaCar1.at}；`);
  line('          撤销在授权层生效，陈旧引用只存在于尚未确认的车载边界，安全员可见该 pending 项。');
  line('  结果 B —— 局部授权仍有效（gamma 的共享授权退出，但本站调度→合作方的独立专项规则在共用块之前）：');
  line('    gamma-dispatch → partner-desk 逐跳因果：');
  line(renderPath(gammaPartner1.path));
  line('    结论：hosp-edge 次序 #0 的 special-gamma-partner 先匹配，授权 auth-local-gamma-partner=valid；');
  line('          共享组是否包含 gamma 不影响该方向；更新没有把整组一刀切断（alpha 仍在组内并正常交接）。');
  line('    对照方向 car-a → gamma-dispatch（共享交接方向）：');
  line(renderPath(gammaCar1.path));
  line(`    结论：该方向在 ${gammaCar1.at} 被新边界阻断（车载旧引用的放行被医院侧新规则终结），说明效果取决于方向与边界版本。`);

  // ── 3. 第二波：车载侧窗口延后后确认 ──
  const stageTwo = applyStage(stageOne, plan.stages[1]);
  const obsTwo = local('observed-step2.json', { step: 2, topology: stageTwo });
  const observeTwo = command('observe', db, 'field-observer', plan.id, obsTwo);
  assert.equal(observeTwo.cursor, 2);
  assert.equal(observeTwo.status, 'completed');
  const wave2 = command('group-status', db, plan.id);
  assert.equal(wave2.sync.complete, true);
  assert.ok(wave2.sync.devices.every(d => d.status === 'confirmed'));
  assert.deepEqual(wave2.staleReferences, []);
  const betaCar2 = guard(wave2, 'st-beta', 'car-a');
  const gammaCar2 = guard(wave2, 'st-gamma', 'car-a');
  const gammaPartner2 = wave2.causality.traces.find(t => t.contract === 'gamma-to-partner');
  const alphaCar2 = wave2.causality.traces.find(t => t.contract === 'fleet-to-alpha' && t.flow.from === 'car-a');
  assert.equal(betaCar2.result, 'blocked');
  assert.equal(betaCar2.at, 'veh-edge');
  assert.equal(gammaCar2.result, 'blocked');
  assert.equal(gammaCar2.at, 'veh-edge');
  assert.equal(gammaPartner2.outcome, 'accessible');
  assert.equal(alphaCar2.pass, true);

  line('\n【3】第二波完成：vehicle-mgmt / veh-edge 在延后窗口后确认 v2');
  line(`  同步状态：${wave2.sync.devices.map(d => `${d.device}=${d.status}(${d.seenRevisions.join('/')},成员${d.actualMembers.join('+')})`).join('；')}`);
  line('  结果 C —— 整组现场完成：两个管理组、两台边界均按同一修订 recv-stations-v2 确认；');
  line('    car-a → station-beta 最终路径：');
  line(renderPath(betaCar2.path));
  line(`    阻断位置随版本推进移到 ${betaCar2.at}（车载边界自身已无 beta 展开）；gamma 共享交接方向同样在 ${gammaCar2.at} 阻断。`);
  line('    仍有效站点 alpha 的交接保持放行：');
  line(renderPath(alphaCar2.path));
  line('    gamma→合作方仍由次序在前的本地专项规则放行（结果 B 在两波之后不变）。');

  // ── 4. 观察工具佐证与账簿审计 ──
  const finalStatus = command('status', db, plan.id);
  assert.equal(finalStatus.plan.status, 'completed');
  const finalSnapshot = finalStatus.current;
  const inspected = command('inspect', db);
  assert.equal(inspected.report.pass, true);
  assert.equal(inspected.report.counts.checked, 5);

  const evidenceFile = local('evidence.json', evidenceObservations(finalSnapshot));
  const evidence = command('evidence', db, evidenceFile);
  assert.deepEqual(evidence.results.map(r => r.status),
    ['confirmed', 'confirmed', 'confirmed', 'confirmed', 'confirmed']);
  assert.deepEqual(evidence.missing, []);

  const verified = command('verify', db);
  assert.equal(verified.passed, true, JSON.stringify(verified.issues));
  assert.equal(verified.through, 5);

  const finalCheck = command('check', local('topology-final.json', stageTwo), contractsFile, targetRegistryFile);
  assert.equal(finalCheck.report.pass, true);

  line('\n【4】观察与审计');
  line(`  evidence：5 条现场观察全部与预测一致（含 booking→station-beta 在 core 的显式 blocked），missing=[]`);
  line(`  inspect：最终快照承诺检查 ${inspected.report.counts.pass}/${inspected.report.counts.checked} 通过`);
  line(`  verify：账簿哈希链核对通过，事件数 ${verified.through}（initialized/proposed/approved/observed×2），issues=[]`);
  line(`  check（最终拓扑 + v2 组登记）：pass=${finalCheck.report.pass}`);

  const summary = {
    plan: plan.id,
    impact: {
      memberChanges: impact.memberChanges.map(c => ({ member: c.member, change: c.change })),
      devices: impact.devices.map(d => ({ device: d.device, managementGroup: d.managementGroup })),
      issues: impact.issues.length
    },
    wave1: {
      hospEdge: hosp1.status, vehEdge: veh1.status,
      vehStale: veh1.staleReferences.map(r => `${r.rule}@${r.revision}`),
      betaCar: { result: betaCar1.result, at: betaCar1.at },
      gammaPartner: gammaPartner1.outcome
    },
    wave2: {
      complete: wave2.sync.complete,
      devices: wave2.sync.devices.map(d => ({ device: d.device, status: d.status })),
      betaCar: { result: betaCar2.result, at: betaCar2.at },
      gammaCar: { result: gammaCar2.result, at: gammaCar2.at },
      gammaPartner: gammaPartner2.outcome,
      alphaHandover: alphaCar2.pass
    },
    evidence: { confirmed: evidence.results.filter(r => r.status === 'confirmed').length, missing: evidence.missing.length },
    verify: { passed: verified.passed, through: verified.through }
  };
  line('\n【结构化结果】');
  line(JSON.stringify(summary, null, 2));
  console.log(report.join('\n'));
  console.log('\nGROUP_ADJUSTMENT_DEMO_OK');
} finally {
  rmSync(folder, { recursive: true, force: true });
}
