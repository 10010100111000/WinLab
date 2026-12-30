import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB02_DOC_SECTIONS } from '../generated/lab02Doc';

/**
 * Lab 02：Windows 安全标识符（SID） (docs/labs/WinLab-Lab02.md).
 * Single standalone WS01 (Windows 11 Pro) in WORKGROUP, signed in as local
 * labadmin (preset admin; built-in Administrator stays disabled), with
 * preset ordinary local users alice and bob. Observation tasks are
 * lecture-only (check: none); state-changing tasks check the real local
 * SAM / file ACL through the machine.sidLab custom handler.
 */
const machineId = 'ws-01';

function sidLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: 'machine.sidLab',
    parameters: { machineId, mode },
    label
  };
}

export const WINDOWS_SID_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-sid',
  title: 'Lab 02：Windows 安全标识符（SID）',
  summary: '在独立工作站上认识 SID：拆解结构、比较多个帐户、观察重命名与删除重建对身份和文件 ACL 的影响、认识组 SID 与访问令牌。',
  difficulty: 'beginner',
  estimatedMinutes: 75,
  capabilities: ['local-sam'],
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
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '预置本地管理员帐户' },
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '预置普通本地用户' },
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '预置普通本地用户' }
  ],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    {
      id: 'account-name-to-sid', title: 'Task 1：从账户名称找到 SID', targetMachine: machineId,
      docHtml: LAB02_DOC_SECTIONS['Task 1：从账户名称找到 SID'],
      body: '打开命令提示符，执行 whoami 和 whoami /user。第一条显示当前安全上下文的帐户名称（如 ws01\\labadmin），第二条还显示该帐户的 SID。帐户名称便于人类识别，SID 才是 Windows 标识安全主体的值；whoami /user 查询的是当前进程的安全上下文，不是计算机上的所有帐户。记录当前完整帐户名称及 SID，指出哪个字段适合区分两个同名帐户。',
      code: 'whoami\nwhoami /user',
      check: { type: 'none' }
    },
    {
      id: 'sid-structure', title: 'Task 2：拆解 SID 的结构', targetMachine: machineId,
      docHtml: LAB02_DOC_SECTIONS['Task 2：拆解 SID 的结构'],
      body: '以 labadmin 的 SID 为例拆解结构：S-1-5-21-…-1002 中，1 是 Revision，5 是 Identifier Authority（NT Authority），中间部分是本地帐户域 SID，末尾的 1002 是该帐户在此帐户域中的 RID（相对标识符）。这里的“帐户域”是安全帐户的命名范围，不意味着机器已加入 Active Directory 域；S-1-5-18（Local System）、S-1-1-0（Everyone）等 SID 也不要强行套入这种结构。将自己的 SID 拆分为 Revision、Identifier Authority、帐户域 SID 和 RID。',
      code: 'whoami /user',
      check: { type: 'none' }
    },
    {
      id: 'compare-local-accounts', title: 'Task 3：比较同一台计算机的多个账户', targetMachine: machineId,
      docHtml: LAB02_DOC_SECTIONS['Task 3：比较同一台计算机的多个账户'],
      body: '打开 Windows PowerShell，执行 Get-LocalUser | Select-Object Name, Enabled, SID，比较 Administrator、Guest、labadmin、alice、bob 的启用状态和 SID。再查询 alice 的帐户域 SID。alice 与 bob 共享相同的帐户域 SID，但 RID 不同；RID 不是权限等级，数字大不代表权限更高。分别记录 alice、bob 的 SID 和帐户域 SID，解释两者的共同部分与不同部分。',
      code: 'Get-LocalUser | Select-Object Name, Enabled, SID\nGet-LocalUser -Name alice | Select-Object Name, SID\n(Get-LocalUser -Name alice).SID.AccountDomainSid.Value',
      check: { type: 'none' }
    },
    {
      id: 'builtin-identities', title: 'Task 4：识别内置账户与常见安全主体', targetMachine: machineId,
      docHtml: LAB02_DOC_SECTIONS['Task 4：识别内置账户与常见安全主体'],
      body: 'Windows 为部分内置身份规定了固定 SID 或固定 RID：帐户域 SID + 500 是内置 Administrator，+ 501 是内置 Guest，S-1-5-32-544 是内置 Administrators 组，S-1-5-32-545 是内置 Users 组。用 Where-Object 按末尾 RID 筛选本地用户，再列出本地组及其 SID。注意 Administrator 是帐户、Administrators 是组，二者不是同一个主体。找出 RID 500 的帐户和 SID 为 S-1-5-32-544 的组，分别说明它们是什么，不要修改内置帐户。',
      code: "Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' }\nGet-LocalUser | Where-Object { $_.SID.Value -like '*-501' }\nGet-LocalGroup | Select-Object Name, SID",
      check: { type: 'none' }
    },
    {
      id: 'rename-keeps-sid', title: 'Task 5：账户重命名是否改变身份', targetMachine: machineId,
      docHtml: LAB02_DOC_SECTIONS['Task 5：账户重命名是否改变身份'],
      body: '先在提升权限的 PowerShell 中记录 alice 的 SID 并保持窗口打开，再将 alice 重命名为 anna：可以在“本地用户和组”（lusrmgr.msc）中右键重命名，也可以用 Rename-LocalUser -Name alice -NewName anna。重新查询 anna 的 SID 并与旧值比较，预期相等：帐户名称变了，但仍是原来的安全主体，密码和组成员关系不会因重命名而重新创建。',
      code: '$oldSid = (Get-LocalUser -Name alice).SID.Value\nRename-LocalUser -Name alice -NewName anna\n$newSid = (Get-LocalUser -Name anna).SID.Value\n$oldSid -eq $newSid',
      check: sidLab('renamed-anna', 'alice 已重命名为 anna（anna 存在且 SID 不变，alice 不存在）')
    },
    {
      id: 'acl-stores-sid', title: 'Task 6：观察文件权限实际保存的身份', targetMachine: machineId,
      docHtml: LAB02_DOC_SECTIONS['Task 6：观察文件权限实际保存的身份'],
      body: '以管理员身份打开 PowerShell，创建实验目录 C:\\WinLab-SID 和其中的 note.txt，关闭目录继承，只保留 Administrators 组与 SYSTEM 的完全控制，并按 anna 的 SID 授予读取和执行权限，再用 icacls 查看目录 ACL。图形界面一般显示帐户名称，但底层 ACE 的受托者是 SID；可用 Get-Acl 将 DACL 转为 SDDL 字符串核对。找出 anna 对应的 ACE，解释为什么界面显示名称不意味着 ACL 保存的是名称。',
      code: 'New-Item -ItemType Directory -Path C:\\WinLab-SID\nSet-Content -Path C:\\WinLab-SID\\note.txt -Value \'SID lab\'\n$sid = (Get-LocalUser -Name anna).SID.Value\nicacls C:\\WinLab-SID /inheritance:r\nicacls C:\\WinLab-SID /grant:r \'*S-1-5-32-544:(OI)(CI)F\' \'*S-1-5-18:(OI)(CI)F\' "*${sid}:(OI)(CI)RX"\nicacls C:\\WinLab-SID\\note.txt /reset\nicacls C:\\WinLab-SID',
      check: sidLab('acl-anna', 'C:\\WinLab-SID 已创建且关闭继承，ACL 按 SID 授予 anna 读取权限')
    },
    {
      id: 'rename-back-keeps-access', title: 'Task 7：验证访问权限，再次重命名', targetMachine: machineId,
      docHtml: LAB02_DOC_SECTIONS['Task 7：验证访问权限，再次重命名'],
      body: '用 runas /user:WS01\\anna cmd 以普通用户 anna 的凭据启动独立命令提示符（密码为预置密码，输入时不显示），执行 whoami /user 并读取 C:\\WinLab-SID\\note.txt，预期能看到 SID lab。关闭该窗口，在管理员窗口将 anna 改回 alice，再以 WS01\\alice 启动新窗口，确认 SID 不变且仍能读取文件：决定权限是否仍属于该帐户的是 SID，不是名称。',
      code: 'runas /user:WS01\\anna cmd\nwhoami /user\ntype C:\\WinLab-SID\\note.txt\nRename-LocalUser -Name anna -NewName alice\nicacls C:\\WinLab-SID',
      check: sidLab('acl-alice', 'anna 已改回 alice，C:\\WinLab-SID 的 ACL 仍指向同一 SID')
    },
    {
      id: 'recreate-same-name', title: 'Task 8：删除并重建同名账户', targetMachine: machineId,
      docHtml: LAB02_DOC_SECTIONS['Task 8：删除并重建同名账户'],
      body: '关闭 alice 的所有实验进程，在管理员 PowerShell 中记录 alice 的 SID，删除该帐户，再用 Read-Host 交互输入新密码重建同名帐户 alice（记住新密码，后续以新 alice 启动窗口要用），比较新旧 SID，预期不相等。确认新帐户属于 Users 组且不属于 Administrators 组，再查看实验目录 ACL：原 ACE 仍指向旧 SID。以新 alice 身份启动新窗口读取 note.txt，预期拒绝访问——新帐户通过了身份验证，但不满足文件访问授权条件。',
      code: "$before = (Get-LocalUser -Name alice).SID.Value\nRemove-LocalUser -Name alice\n$password = Read-Host '输入新的实验账户密码' -AsSecureString\nNew-LocalUser -Name alice -Password $password\n$after = (Get-LocalUser -Name alice).SID.Value\n$before -eq $after\nicacls C:\\WinLab-SID",
      check: sidLab('recreated-alice', 'alice 已删除重建为新 SID，C:\\WinLab-SID 的 ACL 仍保留旧 SID 的 ACE')
    },
    {
      id: 'group-sid-token', title: 'Task 9：认识组 SID 与访问令牌', targetMachine: machineId,
      docHtml: LAB02_DOC_SECTIONS['Task 9：认识组 SID 与访问令牌'],
      body: '在新 alice 的普通命令窗口执行 whoami /groups，查看令牌中的组名称、SID 和 Attributes（如 Everyone、Authenticated Users、BUILTIN\\Users）。组 SID 不是当前用户的第二个用户 SID；访问检查可以利用令牌中的组 SID 匹配资源 DACL。回到管理员窗口，为内置 Users 组（S-1-5-32-545）授予实验目录读取权限，再在普通用户窗口重新读取文件，预期成功。这里改的是资源 ACL 而非组成员关系，通常不需要重新登录。',
      code: "whoami /groups\nicacls C:\\WinLab-SID /grant '*S-1-5-32-545:(OI)(CI)RX'\ntype C:\\WinLab-SID\\note.txt",
      check: sidLab('users-group-grant', 'C:\\WinLab-SID 的 ACL 已授予内置 Users 组（S-1-5-32-545）读取权限')
    },
    {
      id: 'local-vs-domain-sid', title: 'Task 10：本地账户与域账户的 SID', targetMachine: machineId,
      docHtml: LAB02_DOC_SECTIONS['Task 10：本地账户与域账户的 SID'],
      body: '当前机器没有加入 AD 域，本 Task 只做概念比较：WS01\\alice、CLIENT01\\alice、CORP\\alice 三个帐户同名、甚至 RID 相同，但完整 SID 不同，不是同一个安全主体。域帐户 SID 的帐户域部分来自 AD 域，本地帐户 SID 的帐户域部分来自本机 SAM；域成员计算机上的本地帐户不会因加入域就自动变成域帐户。判断三个示例是否属于同一个安全主体，并说明为什么不能仅比较 RID。',
      code: 'whoami /user\nGet-LocalUser -Name alice | Select-Object Name, SID',
      check: { type: 'none' }
    },
    {
      id: 'exercise-access-failure', title: '独立练习：排查一次文件访问失败', targetMachine: machineId,
      docHtml: LAB02_DOC_SECTIONS['独立练习：排查一次文件访问失败'],
      body: '新员工 alice 无法访问前任 alice 的资料，有人认为是密码不正确，也有人认为是文件 ACL 出错。请提交简短调查记录，写入 C:\\Users\\labadmin\\investigation.txt（不要写入实验目录 C:\\WinLab-SID：未提升的管理员令牌中 Administrators 组为仅拒绝，写入会被拒绝，这是真实行为）：用当前普通用户窗口确认完整身份和 SID；查询本地帐户状态和当前令牌中的组 SID；用管理员窗口检查实验目录 ACL，找到旧帐户 SID；解释 Task 8 访问失败与 Task 9 访问成功的区别；提出更合适的授权方式——为指定业务组授权，而不是向所有普通用户授权。验收依据是实际帐户 SID、ACL 与访问结果。',
      code: 'whoami /user\nwhoami /groups\nicacls C:\\WinLab-SID',
      check: sidLab('users-group-grant', 'C:\\WinLab-SID 的 ACL 已授予内置 Users 组（S-1-5-32-545）读取权限，新 alice 可经组 SID 访问')
    }
  ]
});
