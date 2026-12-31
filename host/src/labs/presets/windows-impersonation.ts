import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB24_DOC_SECTIONS } from '../generated/lab24Doc';

/**
 * Lab 24：Windows 身份模拟 (docs/labs/WinLab-Lab24.md, adapted to
 * WS01 Windows 11 Pro workgroup). WinLabDocService runs as the
 * dedicated DocService account; report.txt DACL allows alice and
 * DocService, not bob. Impersonation Inspector is a labelled WinLab
 * teaching tool driving the unified thread-token model; checks read
 * machine lab.impersonation (real DACL/SACL access, thread tokens,
 * request traces, structured 4656/4663 events).
 */
const machineId = 'ws-01';
function impersonationLab(mode: string, label: string): CheckRule {
  return { type: 'custom', capability: 'local-sam', handler: 'machine.impersonationLab',
    parameters: { machineId, mode }, label };
}
const task = (id: string, title: string, body: string, code: string, mode: string, label: string) => ({
  id, title, targetMachine: machineId,
  docHtml: LAB24_DOC_SECTIONS[title], body, code, check: impersonationLab(mode, label)
});

export const WINDOWS_IMPERSONATION_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-impersonation',
  title: 'Lab 24：Windows 身份模拟（Impersonation）',
  summary: '服务进程主令牌不变，工作线程附加模拟令牌后文件访问按客户端检查；Identification 不能 impersonate，Delegation 不保证远程访问，恢复身份不关闭已授权句柄。',
  difficulty: 'advanced',
  estimatedMinutes: 135,
  capabilities: ['local-sam', 'filesystem'],
  topology: {
    segments: [{ id: 'seg-lan-01', name: 'Default LAN', cidr: '192.168.10.0/24', gateway: '192.168.10.1' }],
    machines: [{
      id: machineId, displayName: 'WS01', kind: 'windows-workstation',
      osProfileId: 'windows-11-workstation', osProfileVersion: 'winlab-1', roleBadge: 'Workstation',
      nics: [{ name: 'Ethernet', segmentId: 'seg-lan-01', ip: '192.168.10.10', prefixLength: 24, dns: [] }],
      initialServices: { WinLabDocService: 'running' },
      initialPower: 'running'
    }]
  },
  credentials: [
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '预置本地管理员（桌面主体）' },
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '普通用户，报告 DACL 允许读取' },
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '普通用户，报告 DACL 不允许读取' },
    { machine: 'WS01', username: 'DocService', password: 'WinLab2026!', note: '专用普通服务账户，WinLabDocService 运行身份' }
  ],
  setup: { steps: [{ action: 'machine.setIdentity', machineId,
    parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true } }] },
  tasks: [
    task('service-vs-client', 'Task 1：服务为什么需要代表客户端访问文件',
      'icacls/Get-Acl 看 DACL；alice/bob 各自 whoami /user 后读报告；观察器先用服务自身身份请求 alice/bob，再代表已验证客户端请求。',
      "icacls 'C:\\WinLab-Impersonation\\report.txt'\nGet-Acl -LiteralPath 'C:\\WinLab-Impersonation\\report.txt' | Format-List Owner,AccessToString\nwhoami /user\nGet-Content -LiteralPath 'C:\\WinLab-Impersonation\\report.txt'\nimpersonation-inspector",
      'service-vs-client', '服务身份与客户端身份访问结果分离'),
    task('process-thread', 'Task 2：进程令牌与线程令牌',
      'Get-CimInstance Win32_Service 查 WinLabDocService；观察器对照进程 Primary Token、线程 A 模拟令牌、线程 B 无线程令牌。',
      "Get-CimInstance -ClassName Win32_Service -Filter \"Name='WinLabDocService'\" | Select-Object Name,StartName,State,ProcessId\nimpersonation-inspector",
      'process-thread', '进程主令牌与线程模拟令牌分离'),
    task('lifecycle', 'Task 3：从请求到恢复身份',
      '观察器先试未认证用户名（不能换令牌），再单步 alice 成功请求与 bob 失败请求；两者都必须关闭句柄并 RevertToSelf，空闲线程回到 DocService。Task 1 的请求不计本 task，必须在本 task 重新执行。',
      'impersonation-inspector', 'lifecycle', '成功与失败请求均恢复身份'),
    task('levels', 'Task 4：四种身份模拟级别',
      '观察器依次试 Anonymous/Identification/Impersonation/Delegation 的识别、本地读取与远程条件；级别不能在 UI 任意提升。',
      'impersonation-inspector', 'levels', 'Identification 不可 impersonate，Delegation 不保证远程'),
    task('privileges', 'Task 5：SeImpersonatePrivilege 与 SeAssignPrimaryTokenPrivilege',
      'secpol 看用户权限分配，whoami /priv 看自己令牌；观察器 Privileges 对照 DocService 服务令牌状态。DocService 经 SERVICE SID（S-1-5-6）获得 SeImpersonatePrivilege，不经普通用户组。',
      'secpol.msc\nwhoami /priv\nimpersonation-inspector',
      'privileges', '模拟特权与分配主令牌特权不互替'),
    task('duplicate', 'Task 6：令牌复制、类型与访问权',
      '观察器比较 alice 模拟令牌与副本：SID/AuthenticationId 不变、TokenId 独立；TOKEN_QUERY 不能复制，级别不能越来源提升，普通子进程用进程主令牌。',
      'impersonation-inspector', 'duplicate', '复制不是新登录，句柄访问权独立'),
    task('events', 'Task 7：使用日志调查服务代表谁访问了资源',
      '在本 task 重新执行 alice 成功与 bob 失败的客户端请求（Task 1/3 的旧事件不计），提升 PowerShell 按结构化字段查 4656/4663，关联 Subject、SubjectLogonId、ProcessName。',
      "$start = (Get-Date).AddMinutes(-10)\nGet-WinEvent -FilterHashtable @{LogName='Security'; Id=4656,4663; StartTime=$start}",
      'events', '同一服务进程对应不同访问主体'),
    task('investigate', 'Task 8：独立调查——线程池中的身份混淆',
      '观察器运行 A/B/C 三段轨迹并做句柄演示：C 在读取前被阻止；alice 模拟期间打开的句柄恢复后仍可读，随后关闭。',
      'impersonation-inspector', 'investigate', '残留模拟被阻止，句柄授权独立'),
    task('restore', 'Task 9：结课与恢复',
      '观察器关闭请求，确认线程无残留模拟令牌、报告句柄全关、DACL 未改、服务仍运行。',
      'impersonation-inspector', 'restore', '无残留线程令牌与句柄')
  ]
});
