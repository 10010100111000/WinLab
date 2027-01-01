import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const MIC_LAB_CHECK = 'machine.micLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'identity', 'processes', 'label-location', 'no-write-up',
    'no-read-execute', 'set-label', 'mic-vs-dacl', 'uac-uipi',
    'investigate', 'restore'
  ])
});

interface AuditEntry {
  action: string; detail: string | null; ok: boolean;
  principalName: string | null; principalSid: string | null;
  denyOnlySids?: string[]; integrityLevel: string | null;
  integrityRid?: number | null; isElevated: boolean;
  probe?: string; integrity?: string | null; integrityPolicy?: number | null;
  right?: string;
  processes?: Array<{ pid: number; image: string; user: string; sessionId: number }>;
}
interface Ace { sid: string; type: string; rights: string; io?: boolean }
interface Sec {
  owner?: string; protected?: boolean; aces?: Ace[];
  sacl?: Ace[]; integrity?: string; integrityPolicy?: number;
}
interface Snapshot {
  audit?: AuditEntry[];
  users?: Array<{ name: string; sid: string }>;
  groups?: Array<{ name: string; sid: string; memberSids: string[] }>;
  tree?: Record<string, Sec | null>;
  contents?: Record<string, string | null>;
  demos?: {
    execute?: { nwMedium: boolean; nxMedium: boolean; nxLow: boolean; nxHigh: boolean };
    tokens?: Array<{ name: string; sid: string; integrityLevel: string; integrityRid: number }>;
    uipi?: { lowToHighMessageBlocked: boolean; highToLowMessageBlocked: boolean };
  };
}

const same = (a?: string | null, b?: string | null) =>
  !!a && !!b && a.toLowerCase() === b.toLowerCase();
const ADMIN = 'S-1-5-32-544';

/**
 * Lab 19 (MIC) checkpoints. Reads the real descriptors/contents of
 * C:\WinLab-MIC, the operation audit (whoami token facts, real
 * reads/appends, icacls label edits, MIC Probe batches) and probe
 * demos, published as lab.mic. Never command text.
 */
export const checkMicLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const machine = world?.getMachine(machineId);
  const snap = machine?.getVolatile<Snapshot>('lab.mic');
  if (!machine || !snap || !snap.audit || !snap.tree) {
    item('WS01 MIC 状态可用', false,
      '先登录 WS01 并运行 whoami /groups。');
    return done();
  }
  const audit = snap.audit;
  const tree = snap.tree;
  const contents = snap.contents ?? {};
  const user = (name: string) => (snap.users ?? []).find(u => u.name.toLowerCase() === name);
  const alice = user('alice'), bob = user('bob'), labadmin = user('labadmin');
  const sec = (file: string) => tree[('c:\\winlab-mic\\' + file).toLowerCase()] ?? null;
  const content = (file: string) => contents[('c:\\winlab-mic\\' + file).toLowerCase()] ?? '';
  const aliceRights = (file: string) =>
    (sec(file)?.aces ?? []).find(a => same(a.sid, alice?.sid) && a.type === 'allow')?.rights;
  const labelOf = (file: string) => sec(file)?.integrity ?? null;
  const policyOf = (file: string) => sec(file)?.integrityPolicy ?? 1;
  const did = (action: string, name: string | null, frag: string, ok: boolean,
    extra?: (a: AuditEntry) => boolean) =>
    audit.some(a => a.action === action
      && (name == null || (a.principalName || '').toLowerCase() === name)
      && (a.detail || '').toLowerCase().includes(frag.toLowerCase()) && a.ok === ok
      && (!extra || extra(a)));
  const whoami = (level: string, elevated: boolean, frag = '') =>
    did('whoami', 'labadmin', frag, true,
      a => a.integrityLevel === level && a.isElevated === elevated
        && same(a.principalSid, labadmin?.sid));
  const probe = (action: string, file: string, ok: boolean, probeName = 'alice-Low') =>
    did(action, null, file, ok, a => a.probe === probeName);

  if (mode === 'identity') {
    item('labadmin 筛选令牌为 Medium 且 Administrators 仅拒绝（whoami /user + /groups）',
      whoami('Medium', false, '/user') && whoami('Medium', false, '/groups')
      && audit.some(a => a.action === 'whoami' && a.integrityLevel === 'Medium'
        && (a.detail || '').includes('/groups')
        && (a.denyOnlySids ?? []).some(s => same(s, ADMIN))),
      '在普通 labadmin 窗口运行 whoami /user 与 whoami /groups。');
    item('labadmin 提升令牌为 High 且用户 SID 相同（whoami /user + /groups）',
      whoami('High', true, '/user') && whoami('High', true, '/groups'),
      '用 Start-Process powershell -Verb RunAs 提升，再运行 whoami /user + /groups。');
  } else if (mode === 'processes') {
    const tokens = snap.demos?.tokens ?? [];
    item('alice Low 教学令牌已记录（RID 4096，alice SID）',
      tokens.some(t => same(t.sid, alice?.sid) && t.integrityLevel === 'Low' && t.integrityRid === 4096),
      '打开 mic-probe 并点击“显示令牌 / UIPI”。');
    item('alice Medium 与桌面令牌已记录以供对照',
      tokens.some(t => same(t.sid, alice?.sid) && t.integrityLevel === 'Medium' && t.integrityRid === 8192)
      && tokens.length >= 3,
      '打开 mic-probe 并点击“显示令牌 / UIPI”。');
    item('labadmin Medium 与 High whoami /groups 事实已记录',
      whoami('Medium', false, '/groups') && whoami('High', true, '/groups'),
      '在两个 labadmin 窗口运行 whoami /groups。');
    item('Get-Process 观察到真实 PowerShell 进程（PID/SessionId）',
      audit.some(a => a.action === 'get-process' && a.ok
        && (a.processes ?? []).some(pr => /powershell/i.test(pr.image) && pr.pid > 0)),
      '在 PowerShell 窗口运行 Get-Process -Id $PID。');
  } else if (mode === 'label-location') {
    item('五个教学标签：Low/Medium/High/High+NR/无标签',
      labelOf('low.txt') === 'Low' && labelOf('medium.txt') === 'Medium'
      && labelOf('high.txt') === 'High' && policyOf('high.txt') === 1
      && labelOf('private.txt') === 'High' && policyOf('private.txt') === 3
      && labelOf('unlabeled.txt') === null,
      '预置标签不在初始状态；若已被改请重置实验。');
    item('五个文件 DACL 相同（alice“修改”）',
      ['low.txt', 'medium.txt', 'high.txt', 'private.txt', 'unlabeled.txt']
        .every(f => aliceRights(f) === 'M'),
      'alice 应在全部五个教学文件上持有“修改”。');
    item('已查看全部五个描述符（每文件 icacls / Get-Acl）',
      ['low.txt', 'medium.txt', 'high.txt', 'private.txt', 'unlabeled.txt']
        .every(f => did('get-acl', null, f, true)),
      '对 low/medium/high/private/unlabeled.txt 逐个运行 icacls。');
  } else if (mode === 'no-write-up') {
    item('alice（Medium）读 high.txt 但追加被 NW 拒绝',
      did('read', 'alice', 'high.txt', true, a => a.integrityLevel === 'Medium')
      && did('write', 'alice', 'high.txt', false, a => a.integrityLevel === 'Medium'),
      '在 alice PowerShell：Get-Content high.txt，然后 Add-Content high.txt。');
    item('提升 labadmin（High）向 high.txt 追加',
      did('write', 'labadmin', 'high.txt', true, a => a.integrityLevel === 'High'),
      '从提升窗口向 high.txt 追加。');
    item('alice Low 探针读 Low/Medium/High/无标签（NW 不阻止读取）',
      ['low.txt', 'medium.txt', 'high.txt', 'unlabeled.txt']
        .every(f => probe('probe-read', f, true)),
      '打开 mic-probe 并点击“运行 alice Low 探针”。');
    item('alice Low 探针读 private.txt 被 NR 拒绝',
      probe('probe-read', 'private.txt', false),
      '打开 mic-probe 并点击“运行 alice Low 探针”。');
    item('alice Low 探针仅追加 low.txt；Medium/High/无标签被拒绝',
      probe('probe-write', 'low.txt', true)
      && probe('probe-write', 'medium.txt', false)
      && probe('probe-write', 'high.txt', false)
      && probe('probe-write', 'unlabeled.txt', false),
      '打开 mic-probe 并点击“运行 alice Low 探针”。');
  } else if (mode === 'no-read-execute') {
    item('alice（Medium）读 private.txt（High NW+NR）被拒绝',
      did('read', 'alice', 'private.txt', false, a => a.integrityLevel === 'Medium'),
      '在 alice PowerShell：Get-Content private.txt。');
    item('提升 labadmin（High）读 private.txt',
      did('read', 'labadmin', 'private.txt', true, a => a.integrityLevel === 'High'),
      '从提升窗口读取 private.txt。');
    const ex = snap.demos?.execute;
    item('执行演示：NW 允许 Medium，NW+NX 拒绝 Medium/Low、允许 High',
      !!ex && ex.nwMedium && !ex.nxMedium && !ex.nxLow && ex.nxHigh,
      '打开 mic-probe 并点击“运行执行演示”。');
  } else if (mode === 'set-label') {
    item('alice（“修改”、无 WRITE_OWNER）重标 medium.txt 的尝试被拒绝',
      did('security-edit', 'alice', 'medium.txt', false,
        a => a.right === 'WRITE_OWNER' && same(a.principalSid, alice?.sid)),
      '在 alice PowerShell：icacls medium.txt /setintegritylevel L（必须被拒绝）。');
    const edits = audit.filter(a => a.action === 'security-edit' && a.ok
      && (a.detail || '').toLowerCase().includes('medium.txt'));
    const toLow = edits.findIndex(a => a.integrity === 'Low');
    const toMedium = edits.findIndex((a, i) => i > toLow && a.integrity === 'Medium');
    item('提升 labadmin 将 medium.txt 标签改为 Low，然后恢复 Medium',
      toLow >= 0 && toMedium > toLow && labelOf('medium.txt') === 'Medium'
      && edits[toLow].principalName?.toLowerCase() === 'labadmin'
      && edits[toLow].isElevated && edits[toLow].integrityLevel === 'High'
      && edits[toMedium].principalName?.toLowerCase() === 'labadmin'
      && edits[toMedium].isElevated,
      '提升窗口：icacls medium.txt /setintegritylevel L，之后 /setintegritylevel M。');
    item('alice Low 探针在 Low 时追加 medium.txt 成功，恢复后被拒绝',
      (() => {
        const writes = audit.map((a, i) => ({ a, i })).filter(({ a }) =>
          a.action === 'probe-write' && a.probe === 'alice-Low'
          && (a.detail || '').toLowerCase().includes('medium.txt'));
        const lowEditAt = audit.findIndex(a => a.action === 'security-edit'
          && (a.detail || '').toLowerCase().includes('medium.txt') && a.integrity === 'Low');
        const medEditAt = audit.findIndex((a, i) => i > lowEditAt
          && a.action === 'security-edit'
          && (a.detail || '').toLowerCase().includes('medium.txt') && a.integrity === 'Medium');
        return writes.some(({ a, i }) => a.ok && i > lowEditAt && (medEditAt < 0 || i < medEditAt))
          && writes.some(({ a, i }) => !a.ok && medEditAt >= 0 && i > medEditAt);
      })(),
      '每次标签更改后运行 alice Low 探针。');
    item('DACL 未被标签编辑改变（alice 在 medium.txt 上仍为“修改”）',
      aliceRights('medium.txt') === 'M',
      'icacls medium.txt 应仍显示 alice (M)。');
  } else if (mode === 'mic-vs-dacl') {
    item('alice 追加 denied-low.txt 被拒绝（MIC 通过，DACL 仅读取）',
      did('write', 'alice', 'denied-low.txt', false)
      && labelOf('denied-low.txt') === 'Low' && aliceRights('denied-low.txt') === 'R',
      '在 alice PowerShell：Add-Content denied-low.txt。');
    item('alice 追加 low.txt 成功（MIC 与 DACL 都允许）',
      did('write', 'alice', 'low.txt', true),
      '在 alice PowerShell：Add-Content low.txt。');
    item('bob High 教学令牌在 low.txt 上仍被 DACL 拒绝',
      probe('probe-read', 'low.txt', false, 'bob-High')
      && probe('probe-write', 'low.txt', false, 'bob-High')
      && !(sec('low.txt')?.aces ?? []).some(a => same(a.sid, bob?.sid)),
      '打开 mic-probe 并点击“运行 bob High 探针”。');
  } else if (mode === 'uac-uipi') {
    item('已记录筛选与提升 labadmin 的 whoami /all',
      did('whoami', 'labadmin', '/all', true, a => a.integrityLevel === 'Medium')
      && did('whoami', 'labadmin', '/all', true, a => a.integrityLevel === 'High'),
      '在两个 labadmin 窗口运行 whoami /all。');
    item('筛选令牌保持 Administrators 仅拒绝（UAC 不只是标签）',
      audit.some(a => a.action === 'whoami' && a.integrityLevel === 'Medium'
        && (a.denyOnlySids ?? []).some(s => same(s, ADMIN)))
      && audit.some(a => a.action === 'whoami' && a.integrityLevel === 'High'
        && !(a.denyOnlySids ?? []).some(s => same(s, ADMIN))),
      '比较两个窗口的 whoami /groups。');
    item('已查看 token-inspector（TokenIntegrityLevel / TokenMandatoryPolicy）',
      did('token-inspector', null, 'open', true),
      '打开 token-inspector。');
    item('UIPI 边界已记录（Low->High 被阻止，High->Low 不被阻止）',
      snap.demos?.uipi?.lowToHighMessageBlocked === true
      && snap.demos?.uipi?.highToLowMessageBlocked === false,
      '打开 mic-probe 并点击“显示令牌 / UIPI”。');
  } else if (mode === 'investigate') {
    item('report-a：alice 可读，追加被拒绝（High 标签，“修改”DACL）',
      did('read', 'alice', 'report-a.txt', true)
      && did('write', 'alice', 'report-a.txt', false)
      && labelOf('report-a.txt') === 'High' && aliceRights('report-a.txt') === 'M',
      'alice：Get-Content 与 Add-Content report-a.txt。');
    item('report-b：alice 可读，追加被拒绝（Low 标签，仅读取 DACL）',
      did('read', 'alice', 'report-b.txt', true)
      && did('write', 'alice', 'report-b.txt', false)
      && labelOf('report-b.txt') === 'Low' && aliceRights('report-b.txt') === 'R',
      'alice：Get-Content 与 Add-Content report-b.txt。');
    item('report-c：alice 可读且可追加（Medium 标签，“修改”DACL）',
      did('read', 'alice', 'report-c.txt', true)
      && did('write', 'alice', 'report-c.txt', true)
      && content('report-c.txt').includes('Report C'),
      'alice：Get-Content 与 Add-Content report-c.txt。');
    item('已查看 report-a/b/c 描述符（每文件 icacls / Get-Acl）',
      ['report-a.txt', 'report-b.txt', 'report-c.txt']
        .every(f => did('get-acl', null, f, true)),
      '对 report-a.txt、report-b.txt 与 report-c.txt 运行 icacls。');
    item('提升 labadmin 追加 report-a.txt（对照，权限未动）',
      did('write', 'labadmin', 'report-a.txt', true, a => a.integrityLevel === 'High'),
      '从提升窗口追加 report-a.txt；不要编辑其 ACL。');
  } else if (mode === 'restore') {
    item('medium.txt 已恢复 Medium NW 且 alice 为“修改”',
      labelOf('medium.txt') === 'Medium' && policyOf('medium.txt') === 1
      && aliceRights('medium.txt') === 'M'
      && content('medium.txt').includes('Medium report'),
      'icacls medium.txt 应显示 Medium (NW) 与 alice (M)。');
    item('教学标签完好（Low/High/High+NR/无标签）',
      labelOf('low.txt') === 'Low' && labelOf('high.txt') === 'High'
      && labelOf('private.txt') === 'High' && policyOf('private.txt') === 3
      && labelOf('unlabeled.txt') === null,
      '不要重标其他教学文件。');
    item('全部五个 DACL 完好（alice“修改”）且已重新查看',
      ['low.txt', 'medium.txt', 'high.txt', 'private.txt', 'unlabeled.txt']
        .every(f => aliceRights(f) === 'M' && did('get-acl', null, f, true)),
      '对五个教学文件逐个运行 icacls；alice 必须保留“修改”。');
    item('alice 仍可读 medium.txt',
      did('read', 'alice', 'medium.txt', true),
      '在 alice PowerShell：Get-Content medium.txt。');
  }
  return done();
};
