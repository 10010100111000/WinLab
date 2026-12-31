import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, findFrom, fsFileText, fsState, samAudit
} from './labAudit';

export const TOKEN_LAB_CHECK = 'machine.tokenLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'identity', 'structure', 'group-token', 'deny-only', 'privileges',
    'primary', 'impersonation', 'sessions', 'default-dacl', 'review'
  ])
});

interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName: string | null; principalSid: string | null;
  tokenSids: string[]; denyOnlySids: string[];
  integrityLevel: string | null; isElevated: boolean;
  elevationType: string | null; tokenId: string | null;
  ownerSid: string | null; primaryGroupSid: string | null;
  defaultDacl: Array<{ sid: string; rights: string }>;
  logonSid: string | null; sessionId?: number | null;
  authenticationId: { lowPart: number; highPart: number } | null;
  privileges: Array<{ name: string; enabled: boolean }>;
}
interface Snapshot {
  audit?: AuditEntry[];
  groups?: Array<{ name: string; sid: string; members: string[] }>;
  users?: Array<{ name: string; sid: string }>;
  report?: { owner?: string; aces?: Array<{ sid: string; type: string; rights: string }> } | null;
  clientReport?: { owner?: string; aces?: Array<{ sid: string; type: string; rights: string }> } | null;
  impersonation?: {
    processUser: string; threadARead: boolean; threadBRead: boolean;
    afterRevertRead: boolean; identificationRefused: boolean;
  } | null;
  demoFilePresent?: boolean;
}

const ADMIN = 'S-1-5-32-544';
const SYSTEM = 'S-1-5-18';
const USERS = 'S-1-5-32-545';
const ANSWERS = 'C:\\Users\\labadmin\\lab13-answers.txt';
const authKey = (a: AuditEntry) => a.authenticationId
  ? `${a.authenticationId.highPart >>> 0}-${a.authenticationId.lowPart >>> 0}` : null;

/**
 * Lab 13 (access token) checkpoints. Evidence is the captured-token
 * audit (whoami / WindowsIdentity / Inspector / real report reads,
 * each with the caller's AuthenticationId), the SAM operation audit
 * (group create/add/remove timing), the report/client-report DACLs
 * and the learner's answer file. Sequence tasks order real reads
 * around the SAM change and prove a fresh logon by a changed
 * AuthenticationId, never by record order alone. The review task
 * binds to its own investigation record citing live SIDs, so
 * evidence from earlier tasks cannot auto-pass it.
 */
export const checkTokenLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.token');
  if (!machine || !snap || !snap.audit) {
    item('WS01 令牌状态可用', false,
      '先登录 WS01 并运行 whoami /all。');
    return done();
  }
  const audit = snap.audit;
  const sam = samAudit(world, machineId);
  const answers = fsFileText(fsState(world, machineId), ANSWERS);
  const user = (name: string) => (snap.users ?? []).find(u => u.name.toLowerCase() === name);
  const alice = user('alice'), bob = user('bob'), labadmin = user('labadmin');
  const readers = (snap.groups ?? []).find(g => g.name.toLowerCase() === 'winlabreaders');
  const who = (name: string, detail?: string) => audit.filter(a =>
    a.action === 'whoami' && (a.principalName || '').toLowerCase() === name
    && (detail == null || (a.detail || '').toLowerCase().includes(detail)));
  const idxOf = (pred: (a: AuditEntry) => boolean, from = 0) =>
    findFrom(audit, from, pred);
  const isRead = (name: string, file: string, ok: boolean) => (a: AuditEntry) =>
    a.action === 'read' && (a.principalName || '').toLowerCase() === name
    && (a.detail || '').toLowerCase().includes(file) && a.ok === ok;
  const hasSid = (a: AuditEntry, sid?: string) =>
    !!sid && a.tokenSids.some(x => x.toLowerCase() === sid.toLowerCase());
  const answer = (prefix: string, needles: string[], label: string) => {
    item(label, containsAll(answerLine(answers, prefix), needles),
      `在 ${ANSWERS} 中写入 ${prefix} 行，并引用：${needles.join(', ')}。`);
  };

  switch (mode) {
    case 'identity': {
      const bare = who('alice').filter(a => (a.detail || '').trim() === '(none)');
      item('alice 已运行 whoami、/user、/groups 和 /priv',
        bare.length >= 1 && who('alice', '/user').length >= 1
        && who('alice', '/groups').length >= 1 && who('alice', '/priv').length >= 1);
      item('查询后再次运行裸 whoami，仍为同一 alice SID（USERNAME 字符串改不了它）',
        !!alice && bare.length >= 2
        && bare.every(a => a.principalSid === alice.sid)
        && audit.indexOf(bare[bare.length - 1]) > audit.indexOf(who('alice', '/priv')[0])
        && who('alice').some(a => a.integrityLevel === 'Medium'));
      answer('T1', [alice?.sid ?? 'alice-sid', 'medium'],
        'T1 答案引用了令牌中的 alice SID 与 Medium 完整性');
      return done();
    }
    case 'structure': {
      item('alice 的 whoami /all 与 WindowsIdentity.GetCurrent() 读到同一令牌',
        who('alice', '/all').length >= 1
        && audit.some(a => a.action === 'windows-identity'
          && a.principalSid === alice?.sid));
      item('已从 alice 窗口打开令牌观察器；令牌带有 TokenId/Owner/PrimaryGroup/DefaultDacl',
        audit.some(a => a.action === 'token-inspector'
          && (a.principalName || '').toLowerCase() === 'alice' && !!a.tokenId
          && !!a.ownerSid && !!a.primaryGroupSid && a.defaultDacl.length >= 2));
      return done();
    }
    case 'group-token': {
      // SAM timing: group created, alice added, later removed.
      // net localgroup resolves the group to its SID before the SAM
      // call, so groupName/detail carry the SID, not the name.
      const samIdx = (action: string) => sam.findIndex(e => e.action === action
        && [((e as { groupName?: string }).groupName || ''), e.detail || '']
          .some(v => v.toLowerCase().includes('winlabreaders')
            || (!!readers && v === readers.sid)));
      const addedAt = samIdx('sam-group.add-member');
      const removedAt = samIdx('sam-group.remove-member');
      item('WinLabReaders 已在 SAM 中创建，alice 已加入后又移除（SAM 审计）',
        !!readers && addedAt >= 0 && removedAt > addedAt
        && !(readers.members || []).some(m =>
          m.toLowerCase() === 'alice' || m === alice?.sid));
      // Real reads ordered around the membership change, with the
      // logon-session identity proving old vs fresh tokens.
      const oldDenied = idxOf(isRead('alice', 'report.txt', false));
      const newRead = oldDenied >= 0
        ? idxOf(a => isRead('alice', 'report.txt', true)(a)
            && hasSid(a, readers?.sid)
            && authKey(a) !== authKey(audit[oldDenied]), oldDenied + 1)
        : -1;
      const retained = newRead >= 0
        ? idxOf(a => isRead('alice', 'report.txt', true)(a)
            && authKey(a) === authKey(audit[newRead]), newRead + 1)
        : -1;
      const freshDenied = retained >= 0
        ? idxOf(a => isRead('alice', 'report.txt', false)(a)
            && !hasSid(a, readers?.sid)
            && authKey(a) !== authKey(audit[newRead])
            && authKey(a) !== authKey(audit[oldDenied]), retained + 1)
        : -1;
      item('旧 alice 令牌（无 WinLabReaders SID）读 report.txt 被拒绝',
        oldDenied >= 0 && !hasSid(audit[oldDenied], readers?.sid));
      item('新 alice 登录（新 AuthenticationId，令牌含组 SID）读到 report.txt；bob 被拒绝',
        newRead > oldDenied && idxOf(isRead('bob', 'report.txt', false)) >= 0);
      item('移除后保留的登录仍可读，新登录（另一 AuthenticationId，无组 SID）被拒绝',
        retained > newRead && freshDenied > retained);
      item('whoami /groups 显示同样的旧/新/移除后令牌序列',
        who('alice', '/groups').some(a => !hasSid(a, readers?.sid))
        && who('alice', '/groups').some(a => hasSid(a, readers?.sid)));
      item('report.txt DACL 授予 WinLabReaders RX（精确），且从未授予 Users',
        !!readers && (snap.report?.aces ?? []).some(a =>
          a.sid === readers.sid && a.type === 'allow' && a.rights === 'RX')
        && !(snap.report?.aces ?? []).some(a => a.sid === USERS));
      return done();
    }
    case 'deny-only': {
      const filtered = who('labadmin', '/groups').find(a =>
        a.denyOnlySids.some(x => x.toUpperCase() === ADMIN)
        && a.integrityLevel === 'Medium' && !a.isElevated);
      const elevated = who('labadmin', '/groups').find(a =>
        hasSid(a, ADMIN) && !a.denyOnlySids.some(x => x.toUpperCase() === ADMIN)
        && a.integrityLevel === 'High' && a.isElevated);
      item('过滤的 labadmin 令牌：Administrators 为 deny-only、Medium；其读 report 被拒绝',
        !!filtered && audit.some(a => isRead('labadmin', 'report.txt', false)(a)
          && !a.isElevated
          && a.denyOnlySids.some(x => x.toUpperCase() === ADMIN)));
      item('提升的 labadmin 令牌：同一用户 SID，Administrators 已启用、High；其读 report 成功',
        !!elevated && !!labadmin && filtered?.principalSid === labadmin.sid
        && elevated.principalSid === labadmin.sid
        && audit.some(a => isRead('labadmin', 'report.txt', true)(a) && a.isElevated));
      item('两个窗口都查询了 /user 和 /priv',
        who('labadmin', '/user').some(a => !a.isElevated)
        && who('labadmin', '/user').some(a => a.isElevated)
        && who('labadmin', '/priv').some(a => !a.isElevated)
        && who('labadmin', '/priv').some(a => a.isElevated));
      return done();
    }
    case 'privileges': {
      const adj = audit.filter(a => a.action === 'adjust-privilege');
      item('已在自身令牌上禁用再重新启用存在的特权',
        adj.some(a => a.ok && (a.detail || '').includes('SeChangeNotifyPrivilege=disable'))
        && adj.some(a => a.ok && (a.detail || '').includes('SeChangeNotifyPrivilege=enable')));
      item('不存在的特权无法添加（ERROR_NOT_ALL_ASSIGNED 1300）',
        adj.some(a => !a.ok && (a.detail || '').includes('SeDebugPrivilege')
          && (a.detail || '').includes('1300')));
      item('提升令牌持有 SeDebugPrivilege 但为 Disabled；过滤令牌不持有它',
        who('labadmin', '/priv').some(a => a.isElevated
          && a.privileges.some(p => p.name === 'SeDebugPrivilege' && !p.enabled))
        && who('labadmin', '/priv').some(a => !a.isElevated
          && !a.privileges.some(p => p.name === 'SeDebugPrivilege')));
      item('alice 令牌中 SeChangeNotifyPrivilege 默认 Enabled',
        who('alice', '/priv').some(a => a.privileges.some(p =>
          p.name === 'SeChangeNotifyPrivilege' && p.enabled)));
      return done();
    }
    case 'primary': {
      const started = idxOf(a => a.action === 'start-process'
        && (a.principalName || '').toLowerCase() === 'alice');
      item('alice 已从其窗口启动子进程（Start-Process）',
        started >= 0);
      item('子窗口 whoami /all 的 AuthenticationId 与父 alice 登录相同',
        started >= 0 && audit.some((a, i) => i > started
          && a.action === 'whoami' && (a.detail || '').includes('/all')
          && (a.principalName || '').toLowerCase() === 'alice'
          && authKey(a) === authKey(audit[started])));
      item('runas bob 是不同的登录：bob SID 与不同的 AuthenticationId',
        !!bob && who('bob', '/user').some(a => a.principalSid === bob.sid
          && !!a.authenticationId
          && who('alice').every(x => authKey(x) !== authKey(a))));
      return done();
    }
    case 'impersonation': {
      const d = snap.impersonation;
      item('模拟演示已运行（审计）：线程 A（bob）可读，线程 B（alice）被拒绝',
        audit.some(a => a.action === 'impersonation-demo')
        && !!d && d.processUser === 'alice' && d.threadARead && !d.threadBRead);
      item('Identification 级别被拒绝；恢复后 alice 再次被拒绝',
        !!d && d.identificationRefused && !d.afterRevertRead);
      item('client-report.txt DACL 仅允许 bob（无 alice、无 Users；保留 SYSTEM/Administrators）',
        !!bob && (snap.clientReport?.aces ?? []).some(a => a.sid === bob.sid && a.type === 'allow')
        && !(snap.clientReport?.aces ?? []).some(a => a.sid === alice?.sid || a.sid === USERS)
        && (snap.clientReport?.aces ?? []).some(a => a.sid === SYSTEM)
        && (snap.clientReport?.aces ?? []).some(a => a.sid === ADMIN));
      answer('T7', ['bob', 'identification'],
        'T7 答案记录了哪个线程可读、Identification 被拒绝');
      return done();
    }
    case 'sessions': {
      const logonIds = audit.filter(a => a.action === 'whoami'
        && (a.detail || '').includes('/logonid') && a.logonSid);
      const aliceSessions = new Set(logonIds
        .filter(a => (a.principalName || '').toLowerCase() === 'alice')
        .map(a => a.logonSid));
      item('alice 已在两个不同登录会话中查询 /logonid，bob 在另一个会话中查询',
        aliceSessions.size >= 2
        && logonIds.some(a => (a.principalName || '').toLowerCase() === 'bob'));
      item('已运行 query session',
        audit.some(a => a.action === 'query-session' && a.ok));
      item('登录 SID 形式 S-1-5-5-X-Y 与同次查询的 AuthenticationId LUID 对应',
        logonIds.some(a => a.authenticationId
          && a.logonSid === `S-1-5-5-${a.authenticationId.highPart >>> 0}-${a.authenticationId.lowPart >>> 0}`));
      answer('T8', ['sessionid', 'authenticationid'],
        'T8 答案区分了 SessionId 与 AuthenticationId');
      return done();
    }
    case 'default-dacl': {
      item('已查看令牌 DefaultDacl（SYSTEM/用户 Full；Administrators 仅提升时出现）',
        audit.some(a => a.action === 'token-inspector'
          && a.defaultDacl.some(x => x.sid === SYSTEM && x.rights === 'F')
          && !!a.principalSid
          && a.defaultDacl.some(x => x.sid === a.principalSid && x.rights === 'F')
          && (a.isElevated
            ? a.defaultDacl.some(x => x.sid === ADMIN)
            : !a.defaultDacl.some(x => x.sid === ADMIN))));
      const created = idxOf(a => a.action === 'create'
        && (a.detail || '').toLowerCase().includes('winlab-token-demo.txt'));
      const aclRead = created >= 0 ? idxOf(a => a.action === 'get-acl'
        && (a.detail || '').toLowerCase().includes('winlab-token-demo.txt') && a.ok,
        created + 1) : -1;
      const deleted = aclRead >= 0 ? idxOf(a => a.action === 'delete'
        && (a.detail || '').toLowerCase().includes('winlab-token-demo.txt'),
        aclRead + 1) : -1;
      item('演示文件已创建、用 Get-Acl 读其 DACL、再删除（按此顺序）',
        created >= 0 && aclRead > created && deleted > aclRead
        && snap.demoFilePresent === false);
      return done();
    }
    case 'review': {
      // Bound to this task's own investigation record: it must cite
      // the live SIDs and the three contexts' distinguishing facts.
      const line = answerLine(answers, 'T10');
      item('T10 调查记录引用了 alice 与 labadmin 的 SID',
        containsAll(line, [alice?.sid ?? 'alice-sid', labadmin?.sid ?? 'labadmin-sid']),
        `在 ${ANSWERS} 中写入 T10 行，包含 whoami /user 查到的两个用户 SID。`);
      item('T10 记录区分了 deny-only/Medium 与 enabled/High 及 report 读取结果',
        containsAll(line, ['deny', 'medium', 'high']),
        '记录 Administrators deny-only + Medium（过滤，读取被拒绝）与 enabled + High（提升，读取成功）的对照。');
      item('三种上下文都实际查询过（各自 /groups，且有 /logonid）',
        who('alice', '/groups').length >= 1
        && who('labadmin', '/groups').some(a => !a.isElevated
          && a.denyOnlySids.some(x => x.toUpperCase() === ADMIN))
        && who('labadmin', '/groups').some(a => a.isElevated
          && a.integrityLevel === 'High')
        && who('alice', '/logonid').length >= 1
        && who('labadmin', '/logonid').length >= 1);
      return done();
    }
  }
};
