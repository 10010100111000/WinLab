import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB06_DOC_SECTIONS, LAB06_CHEATSHEET_SECTIONS } from '../generated/lab06Doc';

/**
 * Lab 06：用户账户控制 UAC (docs/labs/WinLab-Lab06.md).
 * Single standalone WS01, local admin labadmin (Admin Approval Mode,
 * consent prompt) and standard user bob (credential prompt).
 * C:\WinLab\Protected seeded by js/model/fs.js (SYSTEM/Administrators
 * Full, Users RX). UAC policy lives in the real registry key
 * HKLM\...\Policies\System (EnableLUA=1, ConsentPromptBehaviorAdmin=5,
 * ConsentPromptBehaviorUser=3, PromptOnSecureDesktop=1,
 * FilterAdministratorToken=0); the host AppInfo service decides every
 * elevation from that policy and the desktop only draws the dialog; MIC
 * No-Write-Up is enforced in the fs access check. Checks read real
 * process tokens + policy + fixture state via machine.uacLab.
 */
const machineId = 'ws-01';

function uacLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: 'machine.uacLab',
    parameters: { machineId, mode },
    label
  };
}

export const WINDOWS_UAC_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-uac',
  title: 'Lab 06：用户账户控制（UAC）',
  summary: '管理员账户为什么也会被拒绝：过滤令牌与完整令牌、同意提示与凭据提示、完整性级别与强制完整性控制、程序如何请求提升、UAC 组策略与注册表配置，最后独立判断三个窗口的真实权限。',
  difficulty: 'beginner',
  estimatedMinutes: 105,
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
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '预置本地管理员（管理员审批模式，同意提示）' },
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '预置标准用户（凭据提示）' }
  ],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    {
      id: 'admin-access-denied', title: 'Task 1：管理员账户为什么也会遇到访问拒绝？', targetMachine: machineId,
      docHtml: LAB06_DOC_SECTIONS['Task 1：管理员账户为什么也会遇到访问拒绝？'],
      cheatsheetHtml: LAB06_CHEATSHEET_SECTIONS['Task 1：管理员账户为什么也会遇到访问拒绝？'],
      body: '以 labadmin 登录，打开普通命令提示符（不要以管理员身份运行），保持打开。whoami 与 whoami /groups 查看当前进程令牌：Administrators（S-1-5-32-544）标记为仅用于拒绝（Deny only）。尝试 echo normal > C:\\WinLab\\Protected\\normal.txt，预期拒绝访问；dir C:\\WinLab\\Protected 读取应成功。再用 net localgroup Administrators 确认 labadmin 是成员——组数据库成员关系与当前令牌属性是两回事。',
      code: 'whoami\nwhoami /groups\necho normal > C:\\WinLab\\Protected\\normal.txt\ndir C:\\WinLab\\Protected\nnet localgroup Administrators',
      check: uacLab('filtered-denied', 'labadmin 过滤令牌实际列 Protected 成功、写 normal.txt 被拒绝且未创建')
    },
    {
      id: 'compare-two-prompts', title: 'Task 2：比较两个命令提示符', targetMachine: machineId,
      docHtml: LAB06_DOC_SECTIONS['Task 2：比较两个命令提示符'],
      cheatsheetHtml: LAB06_CHEATSHEET_SECTIONS['Task 2：比较两个命令提示符'],
      body: '保留普通窗口。右键命令提示符选择“以管理员身份运行”，在 UAC 同意提示中点“是”。两个窗口分别执行 whoami /user、whoami /groups、whoami /priv：用户 SID 相同，普通窗口 Administrators 为 Deny only，提升窗口可用于允许检查。在提升窗口 echo elevated > C:\\WinLab\\Protected\\elevated.txt 应成功；回普通窗口再写 normal.txt 仍失败——提升只作用于新进程。两个窗口都保持打开。',
      code: 'whoami /user\nwhoami /groups\nwhoami /priv\necho elevated > C:\\WinLab\\Protected\\elevated.txt\ntype C:\\WinLab\\Protected\\elevated.txt',
      check: uacLab('elevated-write', 'elevated.txt 由 High 提升令牌写入，普通窗口仍为过滤令牌')
    },
    {
      id: 'admin-approval-mode', title: 'Task 3：管理员审批模式与双令牌', targetMachine: machineId,
      docHtml: LAB06_DOC_SECTIONS['Task 3：管理员审批模式与双令牌'],
      cheatsheetHtml: LAB06_CHEATSHEET_SECTIONS['Task 3：管理员审批模式与双令牌'],
      body: '管理员审批模式下登录时建立关联的完整令牌与筛选令牌：桌面和普通启动的应用用筛选令牌，提升时经 UAC 用完整令牌创建新进程。筛选还移除部分特权；特权不存在与存在未启用不同。在任务管理器“详细信息”比较两个 cmd.exe 的用户名与会话（模拟的任务管理器没有“已提升”列，也没有选择列入口，不要在 GUI 里找；提升状态用各窗口的 whoami /groups 判断 Medium/High 与 Administrators 属性）。在各窗口启动 powershell 后 whoami /groups，确认子进程继承启动者安全上下文，两个子窗口保持打开供验收核对父子令牌。',
      code: 'powershell\nGet-Process -Id $PID | Select-Object Id, ProcessName, SessionId\nwhoami /groups',
      check: uacLab('dual-token', '同一 SID 的 Medium/High 双令牌并存，子进程分别继承 Medium/High')
    },
    {
      id: 'integrity-level', title: 'Task 4：完整性级别不是管理员组', targetMachine: machineId,
      docHtml: LAB06_DOC_SECTIONS['Task 4：完整性级别不是管理员组'],
      cheatsheetHtml: LAB06_CHEATSHEET_SECTIONS['Task 4：完整性级别不是管理员组'],
      body: '强制完整性控制（MIC）与 DACL 是不同机制：普通进程 Medium（S-1-16-8192），提升进程 High（S-1-16-12288）。在提升窗口创建对照文件：echo integrity > C:\\WinLab\\integrity.txt，给 Users 修改权限，再 icacls /setintegritylevel H 设置高完整性标签，icacls 查看 Mandatory Label。普通窗口 type 读取应成功，echo test >> 追加应失败（No Write Up，即使 DACL 允许修改）；提升窗口追加成功。三次实际操作都会被验收核对。',
      code: 'echo integrity > C:\\WinLab\\integrity.txt\nicacls C:\\WinLab\\integrity.txt /grant *S-1-5-32-545:(M)\nicacls C:\\WinLab\\integrity.txt /setintegritylevel H\nicacls C:\\WinLab\\integrity.txt',
      check: uacLab('integrity-label', 'integrity.txt High 标签 + Users Modify，Medium 读成功追加被拒，High 追加成功')
    },
    {
      id: 'consent-vs-credentials', title: 'Task 5：同意提示与凭据提示', targetMachine: machineId,
      docHtml: LAB06_DOC_SECTIONS['Task 5：同意提示与凭据提示'],
      cheatsheetHtml: LAB06_CHEATSHEET_SECTIONS['Task 5：同意提示与凭据提示'],
      body: '注销 labadmin，以标准用户 bob 登录，打开普通 CMD 保持打开，whoami /user 记录 SID。右键以管理员身份运行：先取消提示，确认没有新提升窗口；再次操作，输入 labadmin 凭据（见凭据面板）。新窗口 whoami /user 应为 labadmin——凭据提升以该管理员身份运行，不是给 bob 令牌加权限；bob 原窗口身份不变。三个窗口都保持打开。',
      code: 'whoami /user\nwhoami /groups',
      check: uacLab('credential-elevation', 'bob 先取消凭据提示再凭据提升为 labadmin，bob 原窗口令牌未改变')
    },
    {
      id: 'request-elevation', title: 'Task 6：程序如何请求提升', targetMachine: machineId,
      docHtml: LAB06_DOC_SECTIONS['Task 6：程序如何请求提升'],
      cheatsheetHtml: LAB06_CHEATSHEET_SECTIONS['Task 6：程序如何请求提升'],
      body: '应用清单 requestedExecutionLevel 有 asInvoker / highestAvailable / requireAdministrator，系统仍按调用者身份、策略和授权决定。切回 labadmin 普通 PowerShell：Start-Process -FilePath cmd.exe -Verb RunAs，先取消（不产生进程），再执行并同意，在新窗口 whoami /groups 验证 High。对照 Start-Process -FilePath cmd.exe 普通启动为 Medium。注意 runas /user:WS01\\labadmin 是切换账户，不等价于 RunAs 提升动词。',
      code: 'Start-Process -FilePath cmd.exe -Verb RunAs\nStart-Process -FilePath cmd.exe\nwhoami /groups',
      check: uacLab('runas-verb', '本 Task 新的取消→同意记录（不借用前面 Task 的批准），提升窗口 High')
    },
    {
      id: 'uac-policy', title: 'Task 7：查看 UAC 策略，而不是凭经验猜测', targetMachine: machineId,
      docHtml: LAB06_DOC_SECTIONS['Task 7：查看 UAC 策略，而不是凭经验猜测'],
      cheatsheetHtml: LAB06_CHEATSHEET_SECTIONS['Task 7：查看 UAC 策略，而不是凭经验猜测'],
      body: '打开本地安全策略（secpol.msc）→ 本地策略 → 安全选项，查找“用户账户控制”开头的策略：管理员审批模式、管理员/标准用户提升提示行为、安全桌面。也可以在 gpedit.msc 相同位置查看。再用 PowerShell 只读查询注册表五字段：EnableLUA、ConsentPromptBehaviorAdmin、ConsentPromptBehaviorUser、PromptOnSecureDesktop、FilterAdministratorToken。本节只观察不修改；EnableLUA 变更需重启，域策略可覆盖本地配置。把查到的五字段值写入提交文件 C:\\Users\\labadmin\\lab06-answers.txt 的 T7 行（格式 EnableLUA=1 ...），验收与注册表真实值核对；只打开 secpol 不点检查不能通过。',
      code: "Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' | Select-Object EnableLUA, ConsentPromptBehaviorAdmin, ConsentPromptBehaviorUser, PromptOnSecureDesktop, FilterAdministratorToken",
      check: uacLab('uac-policy', 'UAC 策略为默认值且提交文件 T7 行记录了五字段查询值')
    },
    {
      id: 'review-investigation', title: 'Task 8：独立调查——判断当前进程的真实权限', targetMachine: machineId,
      docHtml: LAB06_DOC_SECTIONS['Task 8：独立调查——判断当前进程的真实权限'],
      cheatsheetHtml: LAB06_CHEATSHEET_SECTIONS['__lab__'],
      body: 'Task 5 注销后原窗口已消失，本 Task 重新凑齐三个窗口：labadmin 普通窗口、labadmin 提升窗口，再用 runas /user:WS01\\bob cmd 打开 bob 普通窗口（不要注销 labadmin）。用 whoami /user、whoami /groups 判断每个窗口的用户 SID、Administrators 属性、完整性级别。把证据表写入 C:\\Users\\labadmin\\lab06-investigation.txt（每窗口一行：用户 SID、Administrators 属性、完整性级别），并在同一文件回答：属于 Administrators 组为什么不代表当前进程能修改受保护文件（过滤令牌/deny-only）？High 完整性为什么不代表可访问任意对象（还要看对象 DACL）？UAC 不是隔离同一管理员账户下恶意代码的可靠安全边界。',
      code: 'whoami /user\nwhoami /groups\ndir C:\\WinLab\\Protected',
      check: uacLab('review-investigation', '三类令牌窗口并存，证据表引用两 SID 与 Medium/High/deny-only 并回答两问')
    }
  ]
});
