import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, findFrom, fsFileText, fsState, samAudit
} from './labAudit';

export const PRIVILEGE_LAB_CHECK = 'machine.privilegeLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'distinction', 'rights-source', 'policy-token', 'luid-state', 'adjust',
    'traverse', 'backup', 'sensitive', 'review', 'restore'
  ])
});

interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName: string | null; principalSid: string | null;
  tokenSids: string[]; denyOnlySids: string[];
  integrityLevel: string | null; isElevated: boolean;
  authenticationId: { lowPart: number; highPart: number } | null;
  privileges: Array<{ name: string; enabled: boolean; luid: number; attributes: number }>;
}
interface Snapshot {
  audit?: AuditEntry[];
  groups?: Array<{ name: string; sid: string; members: string[]; memberSids: string[] }>;
  users?: Array<{ name: string; sid: string }>;
  userRights?: Record<string, string[]>;
  readme?: { aces?: Array<{ sid: string; type: string; rights: string }> } | null;
  traverse?: { aces?: Array<{ sid: string; type: string; rights: string }> } | null;
  note?: { aces?: Array<{ sid: string; type: string; rights: string }> } | null;
  backupDemo?: { aces?: Array<{ sid: string; type: string; rights: string }> } | null;
  rightsInfPresent?: boolean;
  rightsInfHasTimeZone?: boolean;
  demos?: {
    adjust?: { held: string; absent: string; mixedPartial: boolean;
      handleDenied: boolean; removedIrreversible: boolean };
    traverse?: { listEnabled: boolean; readEnabled: boolean;
      readDisabled: boolean; readRestored: boolean };
    backup?: { held: boolean; normalDisabled: boolean; backupDisabled: boolean;
      normalEnabled: boolean; backupEnabled: boolean;
      restoreNormal: boolean; restoreIntent: boolean };
    services?: { contexts: Array<{ name: string; privileges: string[] }> };
  };
}

const ADMIN = 'S-1-5-32-544';
const USERS = 'S-1-5-32-545';
const LOCAL_SERVICE = 'S-1-5-19';
const BACKUP_OPS = 'S-1-5-32-551';
const ANSWERS = 'C:\\Users\\labadmin\\lab14-answers.txt';
const authKey = (a: AuditEntry) => a.authenticationId
  ? `${a.authenticationId.highPart >>> 0}-${a.authenticationId.lowPart >>> 0}` : null;

/**
 * Lab 14 (privileges) checkpoints. Evidence is the captured-token
 * audit (whoami, real file reads/listings, secedit, Select-String,
 * user-rights policy changes), the effective User Rights Assignment,
 * SAM membership/audit, fixture DACLs, inspector demo results (real
 * engine operations on isolated test tokens) and the answer file.
 * Policy timing is ordered around the recorded policy change and a
 * fresh logon is proven by a changed AuthenticationId. The snapshot
 * deliberately assigns SeTimeZonePrivilege to Administrators + Local
 * Service only (real Windows also includes Users); the preset text
 * discloses this and restore targets the snapshot state.
 */
export const checkPrivilegeLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.privileges');
  if (!machine || !snap || !snap.audit) {
    item('WS01 特权状态可用', false,
      '先登录 WS01 并运行 whoami /priv。');
    return done();
  }
  const audit = snap.audit;
  const sam = samAudit(world, machineId);
  const answers = fsFileText(fsState(world, machineId), ANSWERS);
  const user = (name: string) => (snap.users ?? []).find(u => u.name.toLowerCase() === name);
  const alice = user('alice'), bob = user('bob'), labadmin = user('labadmin');
  const operators = (snap.groups ?? []).find(g => g.name.toLowerCase() === 'winlaboperators');
  const who = (name: string, detail?: string) => audit.filter(a =>
    a.action === 'whoami' && (a.principalName || '').toLowerCase() === name
    && (detail == null || (a.detail || '').toLowerCase().includes(detail)));
  const hasPriv = (a: AuditEntry, name: string) =>
    a.privileges.some(p => p.name === name);
  const privEnabled = (a: AuditEntry, name: string) =>
    a.privileges.some(p => p.name === name && p.enabled);
  const did = (action: string, name: string, file: string, ok: boolean) =>
    audit.some(a => a.action === action
      && (a.principalName || '').toLowerCase() === name
      && (a.detail || '').toLowerCase().includes(file) && a.ok === ok);
  const rights = snap.userRights ?? {};
  const tzAssigned = (rights.SeTimeZonePrivilege ?? [])
    .map(s => s.toLowerCase());
  const operatorsAssigned = !!operators
    && tzAssigned.includes(operators.sid.toLowerCase());
  const answer = (prefix: string, needles: string[], label: string) => {
    item(label, containsAll(answerLine(answers, prefix), needles),
      `在 ${ANSWERS} 中写入 ${prefix} 行，并引用：${needles.join(', ')}。`);
  };

  switch (mode) {
    case 'distinction': {
      item('已查询 alice 令牌：whoami /user 和 /priv',
        who('alice', '/user').length >= 1 && who('alice', '/priv').length >= 1);
      item('alice 持有 SeChangeNotifyPrivilege 且 Enabled，无 SeBackupPrivilege',
        who('alice', '/priv').some(a =>
          privEnabled(a, 'SeChangeNotifyPrivilege') && !hasPriv(a, 'SeBackupPrivilege')));
      item('alice 已实际读取 readme.txt 并查看其 DACL（icacls/Get-Acl）',
        did('read', 'alice', 'readme.txt', true)
        && audit.some(a => (a.action === 'get-acl')
          && (a.detail || '').toLowerCase().includes('readme.txt') && a.ok));
      item('readme.txt DACL 授予 Users RX（读取由 DACL 授权，不是特权授权）',
        (snap.readme?.aces ?? []).some(a =>
          a.sid === USERS && a.type === 'allow' && a.rights === 'RX'));
      return done();
    }
    case 'rights-source': {
      item('secedit 已从提升令牌导出 USER_RIGHTS',
        audit.some(a => a.action === 'secedit-export' && a.ok && a.isElevated));
      item('rights.inf 已导出并含 SeTimeZonePrivilege 行，且用 Select-String 搜索过',
        audit.some(a => a.action === 'secedit-export' && a.ok)
        && audit.some(a => a.action === 'select-string' && a.ok
          && (a.detail || '').toLowerCase().includes('rights.inf')));
      item('有效策略中 SeTimeZonePrivilege 分配给 Administrators（快照：无 Users，任务文本已说明）',
        tzAssigned.includes(ADMIN.toLowerCase()));
      answer('T2', ['senetworklogonright'],
        'T2 答案指明了一个从不出现在 whoami /priv 中的登录权利');
      return done();
    }
    case 'policy-token': {
      const alicePriv = who('alice', '/priv');
      const changeIdx = (withOperators: boolean) => audit.findIndex(a =>
        a.action === 'user-rights-change'
        && (a.detail || '').toLowerCase().includes('setimezoneprivilege')
        && ((a.detail || '').toLowerCase().includes(operators?.sid.toLowerCase() ?? '\0')
          || (a.detail || '').toLowerCase().includes('winlaboperators')) === withOperators);
      const grantedAt = changeIdx(true);
      const revokedAt = grantedAt >= 0
        ? findFrom(audit, grantedAt + 1, a => a.action === 'user-rights-change'
            && (a.detail || '').toLowerCase().includes('setimezoneprivilege')
            && !(a.detail || '').toLowerCase().includes(operators?.sid.toLowerCase() ?? '\0')
            && !(a.detail || '').toLowerCase().includes('winlaboperators'))
        : -1;
      const privIdx = (from: number, held: boolean) => findFrom(audit, from, a =>
        a.action === 'whoami' && (a.principalName || '').toLowerCase() === 'alice'
        && (a.detail || '').toLowerCase().includes('/priv')
        && hasPriv(a, 'SeTimeZonePrivilege') === held);
      const before = privIdx(0, false);
      const oldAfterGrant = grantedAt >= 0 ? privIdx(grantedAt + 1, false) : -1;
      const newLogon = oldAfterGrant >= 0 ? privIdx(oldAfterGrant + 1, true) : -1;
      const retained = revokedAt >= 0 ? privIdx(revokedAt + 1, true) : -1;
      const freshAfterRevoke = retained >= 0 ? privIdx(retained + 1, false) : -1;
      item('WinLabOperators 存在且 alice 为成员',
        !!operators && (operators.memberSids ?? []).some(s => s === alice?.sid));
      item('策略曾把 SeTimeZonePrivilege 授予 WinLabOperators，后又撤销（策略变更审计）',
        grantedAt >= 0 && revokedAt > grantedAt);
      item('旧 alice 令牌在授予前后都缺该特权（同一 AuthenticationId）',
        before >= 0 && before < grantedAt && oldAfterGrant > grantedAt
        && authKey(audit[oldAfterGrant]) === authKey(audit[before]));
      item('新 alice 登录（新 AuthenticationId）持有了该特权',
        newLogon > oldAfterGrant
        && authKey(audit[newLogon]) !== authKey(audit[before]));
      item('撤销后保留的登录仍持有它；新登录则没有',
        retained > revokedAt && authKey(audit[retained]) === authKey(audit[newLogon])
        && freshAfterRevoke > retained
        && authKey(audit[freshAfterRevoke]) !== authKey(audit[newLogon]));
      item('有效策略已不再把 SeTimeZonePrivilege 分配给 WinLabOperators',
        !operatorsAssigned && tzAssigned.includes(ADMIN.toLowerCase()));
      void alicePriv;
      return done();
    }
    case 'luid-state': {
      item('已从 labadmin 窗口打开特权观察器',
        audit.some(a => a.action === 'privilege-inspector'
          && (a.principalName || '').toLowerCase() === 'labadmin'));
      const filtered = who('labadmin', '/priv').find(a => !a.isElevated
        && a.integrityLevel === 'Medium'
        && a.denyOnlySids.some(x => x.toUpperCase() === ADMIN)
        && !hasPriv(a, 'SeDebugPrivilege'));
      const elevated = who('labadmin', '/priv').find(a => a.isElevated
        && a.principalSid === labadmin?.sid
        && a.privileges.some(p => p.name === 'SeDebugPrivilege'
          && !p.enabled && p.luid === 20));
      item('过滤的 labadmin 令牌：Medium、Administrators deny-only、无 SeDebugPrivilege，特权少于提升令牌',
        !!filtered && !!elevated
        && filtered.privileges.length < elevated.privileges.length);
      item('提升的 labadmin 令牌：同一 SID，SeDebugPrivilege 存在但 Disabled，LUID 20',
        !!elevated);
      item('labadmin 令牌中 SeChangeNotifyPrivilege LUID 23，带 ENABLED_BY_DEFAULT|ENABLED',
        who('labadmin', '/priv').some(a => a.privileges.some(p =>
          p.name === 'SeChangeNotifyPrivilege' && p.luid === 23
          && (p.attributes & 0x3) === 0x3)));
      return done();
    }
    case 'adjust': {
      const d = snap.demos?.adjust;
      item('调整演示已从 labadmin 窗口运行（审计），作用于令牌副本',
        audit.some(a => a.action === 'adjust-demo'
          && (a.principalName || '').toLowerCase() === 'labadmin') && !!d);
      item('持有的特权已切换；不存在的特权未被添加（演示结果中已指明）',
        !!d && !!d.held && !!d.absent && d.held !== d.absent);
      item('混合请求部分成功（ERROR_NOT_ALL_ASSIGNED 1300）',
        !!d && d.mixedPartial);
      item('无 TOKEN_ADJUST_PRIVILEGES 的句柄被拒绝；移除不可逆',
        !!d && d.handleDenied && d.removedIrreversible);
      answer('T5', ['1300'],
        'T5 答案记录了不存在特权的 ERROR_NOT_ALL_ASSIGNED (1300)');
      return done();
    }
    case 'traverse': {
      const d = snap.demos?.traverse;
      item('alice 列 Traverse 被拒绝，已知路径 note.txt 读取成功（真实操作）',
        did('list', 'alice', 'winlab-privileges\\traverse', false)
        && did('read', 'alice', 'note.txt', true));
      item('遍历演示已运行：特权禁用时已知路径被拒绝，重新启用后可读',
        audit.some(a => a.action === 'traverse-demo')
        && !!d && d.readEnabled && !d.listEnabled
        && !d.readDisabled && d.readRestored);
      item('Traverse DACL 不授予 Users 任何权限；note.txt 授予 Users R',
        !(snap.traverse?.aces ?? []).some(a => a.sid === USERS)
        && (snap.note?.aces ?? []).some(a =>
          a.sid === USERS && a.type === 'allow' && a.rights === 'R'));
      return done();
    }
    case 'backup': {
      const d = snap.demos?.backup;
      // Historical: Task 10 removes bob again, so membership is
      // judged from the SAM audit + bob token, not final state.
      item('bob 已加入 Backup Operators（SAM 审计）',
        sam.some(e => e.action === 'sam-group.add-member'
          && [((e as { groupName?: string }).groupName || ''), e.detail || '']
            .some(v => v.toLowerCase().includes('backup operators')
              || v === BACKUP_OPS)));
      item('bob 令牌持有 SeBackupPrivilege 与 SeRestorePrivilege，默认均为 Disabled',
        who('bob', '/priv').some(a => a.privileges.some(p =>
            p.name === 'SeBackupPrivilege' && !p.enabled && p.luid === 17)
          && a.privileges.some(p =>
            p.name === 'SeRestorePrivilege' && !p.enabled)));
      item('bob 普通读取 BackupDemo.txt 被拒绝（真实操作）',
        did('read', 'bob', 'backupdemo.txt', false));
      item('备份演示：普通读取在禁用/启用时均被拒绝；备份意图读取仅启用时允许',
        audit.some(a => a.action === 'backup-demo')
        && !!d && d.held && !d.normalDisabled && !d.backupDisabled
        && !d.normalEnabled && d.backupEnabled);
      item('还原意图写入允许，普通写入被拒绝',
        !!d && !d.restoreNormal && d.restoreIntent);
      item('BackupDemo.txt DACL 从未直接授予 Users/bob',
        !(snap.backupDemo?.aces ?? []).some(a =>
          a.sid === USERS || a.sid === bob?.sid));
      return done();
    }
    case 'sensitive': {
      const contexts = snap.demos?.services?.contexts ?? [];
      item('已在观察器中比较服务上下文（审计）：Local Service 与 Network Service',
        audit.some(a => a.action === 'service-contexts') && contexts.length >= 2);
      item('服务上下文持有 SeImpersonatePrivilege，不持有 SeDebugPrivilege',
        contexts.length >= 2 && contexts.every(c =>
          c.privileges.includes('SeImpersonatePrivilege')
          && !c.privileges.includes('SeDebugPrivilege')));
      item('提升的 labadmin 持有敏感特权集（Debug/LoadDriver/TakeOwnership）',
        who('labadmin', '/priv').some(a => a.isElevated
          && hasPriv(a, 'SeDebugPrivilege')
          && hasPriv(a, 'SeLoadDriverPrivilege')
          && hasPriv(a, 'SeTakeOwnershipPrivilege')));
      answer('T8', ['seimpersonateprivilege'],
        'T8 答案指明了一个敏感特权及还需验证什么');
      return done();
    }
    case 'review': {
      const line = answerLine(answers, 'T9');
      item('T9 调查记录引用了 alice 与 labadmin 的 SID',
        containsAll(line, [alice?.sid ?? 'alice-sid', labadmin?.sid ?? 'labadmin-sid']),
        `在 ${ANSWERS} 中写入 T9 行，包含两个用户 SID。`);
      item('T9 记录区分了 Medium/deny-only 与 High，以及 SeDebugPrivilege 仅提升时存在',
        containsAll(line, ['medium', 'high', 'sedebugprivilege']),
        '按上下文记录完整性与 SeDebugPrivilege 是否存在。');
      item('三种上下文都实际查询过（/user、/groups、/priv）',
        who('alice', '/priv').length >= 1
        && who('labadmin', '/priv').some(a => !a.isElevated && !hasPriv(a, 'SeDebugPrivilege'))
        && who('labadmin', '/priv').some(a => a.isElevated && hasPriv(a, 'SeDebugPrivilege'))
        && who('alice', '/groups').length >= 1
        && who('labadmin', '/groups').length >= 1);
      return done();
    }
    case 'restore': {
      const backupOps = (snap.groups ?? []).find(g => g.sid === BACKUP_OPS);
      item('bob 已从 Backup Operators 移除（SAM 审计与当前成员关系）',
        sam.some(e => e.action === 'sam-group.remove-member'
          && [((e as { groupName?: string }).groupName || ''), e.detail || '']
            .some(v => v.toLowerCase().includes('backup operators')
              || v === BACKUP_OPS))
        && !!backupOps && !(backupOps.memberSids ?? []).some(s => s === bob?.sid));
      item('SeTimeZonePrivilege 已恢复快照分配（Administrators + Local Service，无 WinLabOperators、无 Users）',
        !operatorsAssigned
        && tzAssigned.includes(ADMIN.toLowerCase())
        && tzAssigned.includes(LOCAL_SERVICE.toLowerCase())
        && !tzAssigned.includes(USERS.toLowerCase()));
      item('rights.inf 导出后已删除（删除审计，文件不存在）',
        snap.rightsInfPresent === false
        && audit.some(a => a.action === 'delete'
          && (a.detail || '').toLowerCase().includes('rights.inf')));
      const lastAlice = who('alice', '/priv').slice(-1)[0];
      const heldAlice = who('alice', '/priv')
        .filter(a => hasPriv(a, 'SeTimeZonePrivilege')).slice(-1)[0];
      item('实验后的新 alice 登录不再持有 SeTimeZonePrivilege',
        !!lastAlice && !hasPriv(lastAlice, 'SeTimeZonePrivilege')
        && (!heldAlice || authKey(lastAlice) !== authKey(heldAlice)));
      return done();
    }
  }
};
