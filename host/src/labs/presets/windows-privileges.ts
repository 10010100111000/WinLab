import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB14_DOC_SECTIONS } from '../generated/lab14Doc';

/**
 * Lab 14：Windows 特权 (docs/labs/WinLab-Lab14.md, adapted to the
 * single WS01 workstation: Windows 11 Pro, workgroup, labadmin desktop
 * with alice/bob runas logons). WinLabOperators (alice) starts with no
 * extra user-right assignment; the snapshot removes Users from
 * SeTimeZonePrivilege so the Task 3 assignment change is observable.
 * C:\WinLab-Privileges fixtures: Users-readable readme, traverse-only
 * known path, SYSTEM/Administrators-only backup/restore documents.
 * Checks read machine.privilegeLab (captured-token audit + effective
 * user rights + SAM + DACL + inspector demos).
 */
const machineId = 'ws-01';

function privilegeLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: 'machine.privilegeLab',
    parameters: { machineId, mode },
    label
  };
}

export const WINDOWS_PRIVILEGES_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-privileges',
  title: 'Lab 14：Windows 特权（Privileges）',
  summary: '特权是令牌中的系统操作能力，由用户权限分配在登录时写入令牌：策略变化不改旧令牌，AdjustTokenPrivileges 只能调整已有特权，遍历/备份特权只在限定操作下生效。',
  difficulty: 'intermediate',
  estimatedMinutes: 135,
  capabilities: ['local-sam', 'filesystem'],
  topology: {
    segments: [{ id: 'seg-lan-01', name: 'Default LAN', cidr: '192.168.10.0/24', gateway: '192.168.10.1' }],
    machines: [{
      id: machineId, displayName: 'WS01', kind: 'windows-workstation',
      osProfileId: 'windows-11-workstation', osProfileVersion: 'winlab-1', roleBadge: 'Workstation',
      nics: [{ name: 'Ethernet', segmentId: 'seg-lan-01', ip: '192.168.10.10', prefixLength: 24, dns: [] }],
      initialPower: 'running'
    }]
  },
  credentials: [
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '预置本地管理员（桌面主体）' },
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '预置普通本地用户，WinLabOperators 成员' },
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '预置标准用户' }
  ],
  localGroups: [
    { machine: 'WS01', name: 'WinLabOperators', description: 'WinLab privilege teaching operators', members: ['alice'] }
  ],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    {
      id: 'distinction', title: 'Task 1：特权和访问权限有什么区别？', targetMachine: machineId,
      docHtml: LAB14_DOC_SECTIONS['Task 1：特权和访问权限有什么区别？'],
      body: 'runas 以 alice 打开 CMD，执行 whoami /user、whoami /priv，icacls 看 readme.txt 的 DACL 并 type 读取。读取成功由 DACL 的 Users RX 授权，不证明持有 SeBackupPrivilege；alice 令牌只有 SeChangeNotifyPrivilege 等默认特权。',
      code: 'runas /user:WS01\\alice cmd\nwhoami /user\nwhoami /priv\nicacls C:\\WinLab-Privileges\\readme.txt\ntype C:\\WinLab-Privileges\\readme.txt',
      check: privilegeLab('distinction', 'alice 特权与文件 DACL 是两套数据')
    },
    {
      id: 'rights-source', title: 'Task 2：谁赋予用户特权？', targetMachine: machineId,
      docHtml: LAB14_DOC_SECTIONS['Task 2：谁赋予用户特权？'],
      body: 'labadmin 打开 secpol.msc → 本地策略 → 用户权限分配，查看「更改时区」与「从网络访问此计算机」。提升 CMD 导出 secedit /export /cfg C:\\WinLab-Privileges\\rights.inf /areas USER_RIGHTS，PowerShell Select-String 查 SeTimeZonePrivilege 行（*S-1-... 为 SID）。注意：本实验快照把该权利只分配给 Administrators 与 Local Service，移除了真实 Windows 默认的 Users，否则 Task 3 的变化不可观察；恢复目标是这一快照状态。登录权利不出现在 whoami /priv；把一项登录权利名称写入 lab14-answers.txt 的 T2 行。',
      code: 'secpol.msc\n# 提升 CMD:\nsecedit /export /cfg C:\\WinLab-Privileges\\rights.inf /areas USER_RIGHTS\n# PowerShell:\nSelect-String -Path C:\\WinLab-Privileges\\rights.inf -Pattern \'^SeTimeZonePrivilege\\s*=\'\nAdd-Content C:\\Users\\labadmin\\lab14-answers.txt "T2 SeNetworkLogonRight is a logon right, absent from whoami /priv"',
      check: privilegeLab('rights-source', 'GUI 策略与 secedit 导出同源，登录权利不进令牌')
    },
    {
      id: 'policy-token', title: 'Task 3：策略改变后，已有令牌会发生什么？', targetMachine: machineId,
      docHtml: LAB14_DOC_SECTIONS['Task 3：策略改变后，已有令牌会发生什么？'],
      body: 'alice 旧窗口 whoami /priv 确认无 SeTimeZonePrivilege。labadmin 在 secpol「更改时区」添加 WinLabOperators；alice 旧窗口仍无，新 runas 窗口有。管理员移除该组后，保留窗口仍有，再新窗口无。策略不重写已有令牌。',
      code: '# alice 旧窗口:\nwhoami /priv\n# labadmin secpol 添加 WinLabOperators 后，alice 旧窗口再查（仍无）:\nwhoami /priv\n# 新 runas alice 窗口（有）:\nwhoami /priv\n# secpol 移除该组后，保留窗口再查（仍有），再新 runas alice 查（无）:\nwhoami /priv',
      check: privilegeLab('policy-token', '新增/撤销策略后旧令牌不变，新登录才生效')
    },
    {
      id: 'luid-state', title: 'Task 4：阅读特权的名称、LUID 和状态', targetMachine: machineId,
      docHtml: LAB14_DOC_SECTIONS['Task 4：阅读特权的名称、LUID 和状态'],
      body: 'labadmin 普通与提升 PowerShell 分别 whoami /priv，执行 privilege-inspector 看 Name/DisplayName/LUID/Attributes/State。同 SID 不保证同特权集合：过滤令牌无 SeDebugPrivilege，提升令牌有且 Disabled（LUID 20）；SeChangeNotifyPrivilege LUID 23 默认启用。',
      code: 'whoami /priv\nprivilege-inspector',
      check: privilegeLab('luid-state', '特权名称/LUID/属性与双令牌差异可读')
    },
    {
      id: 'adjust', title: 'Task 5：程序如何启用已有特权？', targetMachine: machineId,
      docHtml: LAB14_DOC_SECTIONS['Task 5：程序如何启用已有特权？'],
      body: '在提升 labadmin 窗口执行 privilege-inspector，点「调整演示」（Adjust demo）（在令牌副本上）：已有特权启用/禁用，不存在的特权返回 ERROR_NOT_ALL_ASSIGNED（1300）且不新增，混合请求部分成功，无 TOKEN_ADJUST_PRIVILEGES 的句柄被拒，移除后不可恢复。真实令牌不受影响。',
      code: 'privilege-inspector\nAdd-Content C:\\Users\\labadmin\\lab14-answers.txt "T5 absent privilege: ERROR_NOT_ALL_ASSIGNED 1300, not added"',
      check: privilegeLab('adjust', 'AdjustTokenPrivileges 语义：不能添加、部分成功、移除不可逆')
    },
    {
      id: 'traverse', title: 'Task 6：SeChangeNotifyPrivilege 与目录遍历', targetMachine: machineId,
      docHtml: LAB14_DOC_SECTIONS['Task 6：SeChangeNotifyPrivilege 与目录遍历'],
      body: 'alice 执行 dir C:\\WinLab-Privileges\\Traverse（拒绝）与 type ...\\Traverse\\Known\\note.txt（成功）。Inspector 点「遍历演示」（Traverse demo）：禁用 SeChangeNotifyPrivilege 后已知路径也拒绝，恢复后成功。遍历特权不授予列目录或目标读取权。',
      code: 'dir C:\\WinLab-Privileges\\Traverse\ntype C:\\WinLab-Privileges\\Traverse\\Known\\note.txt\nprivilege-inspector',
      check: privilegeLab('traverse', '遍历绕过只跳过遍历检查，不授予列举/读取')
    },
    {
      id: 'backup', title: 'Task 7：备份和还原特权的边界', targetMachine: machineId,
      docHtml: LAB14_DOC_SECTIONS['Task 7：备份和还原特权的边界'],
      body: '提升 CMD 把 bob 加入 Backup Operators，新 runas bob 窗口 whoami /priv 确认 SeBackupPrivilege/SeRestorePrivilege 存在且 Disabled，并 type C:\\WinLab-Privileges\\BackupDemo.txt 普通读取被拒。Inspector 点「备份演示」（Backup demo）：普通读取启用前后都拒绝，备份意图读取仅启用时允许；还原意图写入允许、普通写入拒绝。',
      code: '# 提升 CMD:\nnet localgroup "Backup Operators" bob /add\n# 新 bob 窗口:\nrunas /user:WS01\\bob cmd\nwhoami /priv\ntype C:\\WinLab-Privileges\\BackupDemo.txt\nprivilege-inspector',
      check: privilegeLab('backup', '备份/还原意图与普通访问采用不同限定检查')
    },
    {
      id: 'sensitive', title: 'Task 8：进程、模拟与安全敏感特权', targetMachine: machineId,
      docHtml: LAB14_DOC_SECTIONS['Task 8：进程、模拟与安全敏感特权'],
      body: 'Inspector 点「服务上下文」（Service contexts），比较 Local Service / Network Service 的特权集合（含 SeImpersonatePrivilege、无 SeDebugPrivilege）。对照提升 labadmin 的 SeDebug/SeLoadDriver/SeTakeOwnership。拥有某特权不等于漏洞，要结合可达接口与实际行为。',
      code: 'privilege-inspector\nwhoami /priv\nAdd-Content C:\\Users\\labadmin\\lab14-answers.txt "T8 SeImpersonatePrivilege in service contexts; verify reachable interface before claiming impact"',
      check: privilegeLab('sensitive', '服务上下文与管理员敏感特权集合可比较')
    },
    {
      id: 'review', title: 'Task 9：独立调查', targetMachine: machineId,
      docHtml: LAB14_DOC_SECTIONS['Task 9：独立调查'],
      body: '分别在 alice、labadmin 普通、labadmin 提升窗口查 whoami /user、/groups、/priv。调查记录写入 C:\\Users\\labadmin\\lab14-answers.txt 的 T9 行：alice 与 labadmin 的 SID、Medium/High、SeDebugPrivilege 只在提升令牌出现。策略已分配、令牌存在、已启用、操作成功四者不可互相直接推导。',
      code: 'whoami /user\nwhoami /groups\nwhoami /priv\nAdd-Content C:\\Users\\labadmin\\lab14-answers.txt "T9 alice=<SID> Medium; labadmin=<SID> Medium deny-only / High SeDebugPrivilege"',
      check: privilegeLab('review', '三种上下文加服务摘要调查完成')
    },
    {
      id: 'restore', title: 'Task 10：恢复实验环境', targetMachine: machineId,
      docHtml: LAB14_DOC_SECTIONS['Task 10：恢复实验环境'],
      body: '确认「更改时区」已撤销 WinLabOperators（Task 3 已做），把 bob 移出 Backup Operators，删除 C:\\WinLab-Privileges\\rights.inf，alice 新窗口 whoami /priv 确认 SeTimeZonePrivilege 不再出现。恢复目标是实验快照分配（Administrators + Local Service，无 Users，见 Task 2 说明），不要导入整份策略覆盖未知配置。',
      code: '# 提升 CMD:\nnet localgroup "Backup Operators" bob /delete\ndel C:\\WinLab-Privileges\\rights.inf\n# 新 alice 窗口:\nrunas /user:WS01\\alice cmd\nwhoami /priv',
      check: privilegeLab('restore', '策略、临时文件与新令牌回到预期状态')
    }
  ]
});
