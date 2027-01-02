import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LOCAL_SAM_CHECK } from '../../engine/validation/LocalSamCheck';
import { LAB01_DOC_SECTIONS, LAB01_CHEATSHEET_SECTIONS, LAB01_KNOWLEDGE_SECTIONS, LAB01_TASK_SECTIONS } from '../generated/lab01Doc';

/**
 * Lab 01：Windows 用户与组 (docs/labs/WinLab-Lab01.md).
 * Single standalone WS01 (Windows 11 Pro) in WORKGROUP, signed in as local labadmin (preset admin; built-in Administrator stays disabled).
 * State-changing tasks check the real local SAM (re-enable also
 * requires the recorded disable in the SAM audit); observation tasks
 * bind to command-execution evidence (recordQuery audit). No answers
 * file, no check:none. Lesson is two-part per task: knowledge first,
 * then the task (docs/labs/WinLab-Lab01.md).
 */
const machineId = 'ws-01';

function sam(user: string, label: string, enabled?: boolean, group?: string,
  extra: Record<string, unknown> = {}): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: LOCAL_SAM_CHECK,
    parameters: { machineId, mode: 'account', user,
      ...(enabled === undefined ? {} : { enabled }), ...(group ? { group } : {}), ...extra },
    label
  };
}

function observe(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: LOCAL_SAM_CHECK,
    parameters: { machineId, mode },
    label
  };
}

export const WINDOWS_USERS_GROUPS_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-users-groups',
  title: 'Lab 01：Windows 用户与组',
  introHtml: LAB01_DOC_SECTIONS['intro'],
  summary: '在独立工作站上认识本地用户与组：枚举帐户、创建用户和组、管理成员、禁用与启用帐户。',
  difficulty: 'beginner',
  estimatedMinutes: 35,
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
  credentials: [{ machine: 'WS01', username: 'labadmin', password: 'Password123!', note: '预置本地管理员帐户' }],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    {
      id: 'current-identity', title: 'Task 1：认识当前用户身份', targetMachine: machineId,
      docHtml: LAB01_DOC_SECTIONS['Task 1：认识当前用户身份'],
      knowledgeHtml: LAB01_KNOWLEDGE_SECTIONS['Task 1：认识当前用户身份'],
      taskHtml: LAB01_TASK_SECTIONS['Task 1：认识当前用户身份'],
      cheatsheetHtml: LAB01_CHEATSHEET_SECTIONS['Task 1：认识当前用户身份'],
      body: 'Windows 是多用户操作系统。打开命令提示符（CMD），执行 hostname 和 whoami。hostname 显示主机名，whoami 显示当前安全上下文中的用户身份。ws01\\labadmin 中反斜杠前面是帐户所属的计算机，后面是用户名；以后接触域帐户时，这个前缀也可能是域名。确认 whoami 前缀与 hostname 一致。',
      code: 'hostname\nwhoami',
      check: observe('identity', '已执行 hostname 与 whoami 确认当前身份')
    },
    {
      id: 'enumerate-local-users', title: 'Task 2：枚举本地用户', targetMachine: machineId,
      docHtml: LAB01_DOC_SECTIONS['Task 2：枚举本地用户'],
      knowledgeHtml: LAB01_KNOWLEDGE_SECTIONS['Task 2：枚举本地用户'],
      taskHtml: LAB01_TASK_SECTIONS['Task 2：枚举本地用户'],
      cheatsheetHtml: LAB01_CHEATSHEET_SECTIONS['Task 2：枚举本地用户'],
      body: 'Windows 使用安全帐户管理器（SAM）管理本地用户和组的帐户数据库。执行 net user 列出本地用户帐户，常见内置帐户有 Administrator 和 Guest（通常默认禁用）。再运行 lusrmgr.msc 打开“本地用户和组”，选择左侧的“用户（Users）”，比较图形界面与命令行中的帐户列表，两处读的是同一份 SAM 数据。',
      code: 'net user\nlusrmgr.msc',
      check: { type: 'all', rules: [
        { type: 'windowOpen', machine: machineId, appId: 'lusrmgr', label: '“本地用户和组”已在 WS01 打开' },
        observe('enumerate', '已执行 net user 枚举本地用户')
      ] }
    },
    {
      id: 'account-properties', title: 'Task 3：查看帐户属性', targetMachine: machineId,
      docHtml: LAB01_DOC_SECTIONS['Task 3：查看帐户属性'],
      knowledgeHtml: LAB01_KNOWLEDGE_SECTIONS['Task 3：查看帐户属性'],
      taskHtml: LAB01_TASK_SECTIONS['Task 3：查看帐户属性'],
      cheatsheetHtml: LAB01_CHEATSHEET_SECTIONS['Task 3：查看帐户属性'],
      body: '执行 net user Administrator 和 net user Guest，观察 User name、Full Name、Account active、Password last set、Last logon、Local Group Memberships 等字段。在“本地用户和组”中双击 Guest 查看属性。帐户被禁用不等于被删除：身份仍然存在，但通常无法用它建立新的登录会话。确认 Administrator 与 Guest 的 Account active 均为 No。',
      code: 'net user Administrator\nnet user Guest',
      check: observe('guest-state', '已查询 Administrator 与 Guest 详情，Guest 保持禁用')
    },
    {
      id: 'local-groups', title: 'Task 4：认识本地组', targetMachine: machineId,
      docHtml: LAB01_DOC_SECTIONS['Task 4：认识本地组'],
      knowledgeHtml: LAB01_KNOWLEDGE_SECTIONS['Task 4：认识本地组'],
      taskHtml: LAB01_TASK_SECTIONS['Task 4：认识本地组'],
      cheatsheetHtml: LAB01_CHEATSHEET_SECTIONS['Task 4：认识本地组'],
      body: '把员工加入组、再把资源权限授予组，比逐个给员工分配权限更容易管理。执行 net localgroup 列出本地组，常见内置组有 Administrators、Users、Guests、Remote Desktop Users、Backup Operators、Event Log Readers。组成员关系会影响权限，但最终能否访问资源还取决于访问令牌、对象权限及安全策略。在“本地用户和组”中选择“组（Groups）”，找到 Administrators 和 Users 并对照列表。',
      code: 'net localgroup',
      check: observe('groups', '已执行 net localgroup 枚举本地组')
    },
    {
      id: 'group-members', title: 'Task 5：查看组成员', targetMachine: machineId,
      docHtml: LAB01_DOC_SECTIONS['Task 5：查看组成员'],
      knowledgeHtml: LAB01_KNOWLEDGE_SECTIONS['Task 5：查看组成员'],
      taskHtml: LAB01_TASK_SECTIONS['Task 5：查看组成员'],
      cheatsheetHtml: LAB01_CHEATSHEET_SECTIONS['Task 5：查看组成员'],
      body: '执行 net localgroup Administrators 和 net localgroup "Remote Desktop Users"。组名称包含空格时用引号将其作为一个参数传递。在图形界面双击 Administrators，比较成员列表与命令输出。确认 labadmin 在 Administrators 成员名单中；不要仅凭帐户名称判断权限。',
      code: 'net localgroup Administrators\nnet localgroup "Remote Desktop Users"',
      check: observe('members', '已查询 Administrators 组成员')
    },
    {
      id: 'create-alice', title: 'Task 6：创建本地用户 alice', targetMachine: machineId,
      docHtml: LAB01_DOC_SECTIONS['Task 6：创建本地用户'],
      knowledgeHtml: LAB01_KNOWLEDGE_SECTIONS['Task 6：创建本地用户'],
      taskHtml: LAB01_TASK_SECTIONS['Task 6：创建本地用户'],
      cheatsheetHtml: LAB01_CHEATSHEET_SECTIONS['Task 6：创建本地用户'],
      body: '为研究部门的新员工 Alice 创建本地帐户。创建/修改帐户需要提升权限：普通窗口的过滤令牌做不了，先用 Start-Process powershell -Verb RunAs 打开提升的 PowerShell 并同意 UAC（图形界面 lusrmgr 修改时也会弹 UAC）。打开“本地用户和组 → 用户”，右键选择“新用户（New User）”：用户名 alice，全名 Alice，描述 Research employee，密码 WinLab2026!，不勾选“帐户已禁用”，不勾选“用户下次登录时须更改密码”。创建后执行 net user alice 确认帐户存在且已启用。也可以在提升窗口用命令行创建并补齐全名与描述（已用图形界面创建时无须重复执行）。',
      code: 'Start-Process powershell -Verb RunAs\nnet user alice * /add /fullname:"Alice" /comment:"Research employee"\nnet user alice',
      hint: '* 表示交互式输入密码，避免将密码直接写入命令行。',
      check: sam('alice', 'alice 已创建：启用、全名 Alice、描述 Research employee、未要求下次登录改密', true, undefined,
        { fullName: 'Alice', description: 'Research employee', mustChange: false })
    },
    {
      id: 'create-research-group', title: 'Task 7：创建 Research 组并加入 alice', targetMachine: machineId,
      docHtml: LAB01_DOC_SECTIONS['Task 7：创建组并管理成员'],
      knowledgeHtml: LAB01_KNOWLEDGE_SECTIONS['Task 7：创建组并管理成员'],
      taskHtml: LAB01_TASK_SECTIONS['Task 7：创建组并管理成员'],
      cheatsheetHtml: LAB01_CHEATSHEET_SECTIONS['Task 7：创建组并管理成员'],
      body: '在提升窗口创建名为 Research 的本地组并将 alice 加入：net localgroup Research /add 创建组，net localgroup Research alice /add 添加成员，net localgroup Research 查看成员。注意两条带 /add 的命令的区别：是否指定成员名称决定操作对象。返回“本地用户和组 → 组”双击 Research 确认 alice 在成员列表中，再执行 net user alice 观察 Local Group Memberships，从用户和组两个方向验证同一份成员关系。创建组本身不会自动赋予成员访问研究资料的权限。',
      code: 'net localgroup Research /add\nnet localgroup Research alice /add\nnet localgroup Research\nnet user alice',
      check: sam('alice', 'alice 已启用且是 Research 组成员', true, 'Research')
    },
    {
      id: 'disable-alice', title: 'Task 8：禁用 alice', targetMachine: machineId,
      docHtml: LAB01_DOC_SECTIONS['Task 8：禁用帐户'],
      knowledgeHtml: LAB01_KNOWLEDGE_SECTIONS['Task 8：禁用帐户'],
      taskHtml: LAB01_TASK_SECTIONS['Task 8：禁用帐户'],
      cheatsheetHtml: LAB01_CHEATSHEET_SECTIONS['Task 8：禁用帐户'],
      body: 'Alice 暂时离职，需要停止她使用该帐户登录，但保留帐户及其成员关系。在提升窗口执行 net user alice /active:no 禁用帐户，再执行 net user alice 观察 Account active 字段，并查询 Research 组确认 alice 的成员关系仍然存在。先点检查确认禁用状态，再做下一 Task。',
      code: 'net user alice /active:no\nnet user alice\nnet localgroup Research',
      check: sam('alice', 'alice 已禁用且仍是 Research 组成员', false, 'Research')
    },
    {
      id: 'enable-alice', title: 'Task 9：重新启用 alice', targetMachine: machineId,
      docHtml: LAB01_DOC_SECTIONS['Task 9：重新启用帐户'],
      knowledgeHtml: LAB01_KNOWLEDGE_SECTIONS['Task 9：重新启用帐户'],
      taskHtml: LAB01_TASK_SECTIONS['Task 9：重新启用帐户'],
      cheatsheetHtml: LAB01_CHEATSHEET_SECTIONS['Task 9：重新启用帐户'],
      body: 'Alice 返回后，在提升窗口执行 net user alice /active:yes 重新启用帐户，再执行 net user alice 观察 Account active 字段，并查询 Research 组确认 alice 的成员关系在禁用期间一直保留。验收会核对禁用记录：从未禁用过、直接点检查不能通过。',
      code: 'net user alice /active:yes\nnet user alice\nnet localgroup Research',
      check: sam('alice', 'alice 确曾禁用后重新启用，且仍是 Research 组成员', true, 'Research',
        { requireDisableHistory: true })
    },
    {
      id: 'token-groups', title: 'Task 10：认识当前登录身份的组', targetMachine: machineId,
      docHtml: LAB01_DOC_SECTIONS['Task 10：认识当前登录身份的组'],
      knowledgeHtml: LAB01_KNOWLEDGE_SECTIONS['Task 10：认识当前登录身份的组'],
      taskHtml: LAB01_TASK_SECTIONS['Task 10：认识当前登录身份的组'],
      cheatsheetHtml: LAB01_CHEATSHEET_SECTIONS['Task 10：认识当前登录身份的组'],
      body: '在普通（未提升）窗口执行 whoami /groups。它显示当前安全上下文访问令牌中的组信息，而不是重新查询本地帐户数据库。观察组名称、SID 和 Attributes；Administrators 显示 Group used for deny only，表示该组 SID 只能匹配拒绝访问的 ACE，这与 UAC 的令牌过滤有关。修改组成员关系后，已存在的访问令牌通常不会自动重新生成：查询帐户所属组与查询当前令牌中的组是两件不同的事。确认 Administrators SID 为 S-1-5-32-544 且属性含 Group used for deny only。',
      code: 'whoami /groups',
      check: observe('token-groups', '已在普通窗口执行 whoami /groups 查看令牌中的组')
    },
    {
      id: 'exercise-create-bob', title: 'Task 11（综合练习）：创建 bob 并加入 Research', targetMachine: machineId,
      docHtml: LAB01_DOC_SECTIONS['综合练习'],
      knowledgeHtml: LAB01_KNOWLEDGE_SECTIONS['综合练习'],
      taskHtml: LAB01_TASK_SECTIONS['综合练习'],
      cheatsheetHtml: LAB01_CHEATSHEET_SECTIONS['__lab__'],
      body: '不看前面的操作步骤：在提升窗口查看当前主机名与用户身份；创建一个名为 bob 的本地用户并确认其已启用；将 bob 加入 Research 组；查询 Research 的全部成员。',
      code: 'hostname\nwhoami\nnet localgroup Research',
      check: sam('bob', 'bob 已启用且是 Research 组成员', true, 'Research')
    },
    {
      id: 'exercise-disable-bob', title: 'Task 12（综合练习）：禁用 bob', targetMachine: machineId,
      docHtml: LAB01_DOC_SECTIONS['综合练习'],
      knowledgeHtml: LAB01_KNOWLEDGE_SECTIONS['综合练习'],
      taskHtml: LAB01_TASK_SECTIONS['综合练习'],
      cheatsheetHtml: LAB01_CHEATSHEET_SECTIONS['__lab__'],
      body: '禁用 bob，并确认其仍然属于 Research 组。先点检查确认禁用状态。',
      code: 'net user bob /active:no\nnet localgroup Research',
      check: sam('bob', 'bob 已禁用且仍是 Research 组成员', false, 'Research')
    },
    {
      id: 'exercise-enable-bob', title: 'Task 13（综合练习）：重新启用 bob', targetMachine: machineId,
      docHtml: LAB01_DOC_SECTIONS['综合练习'],
      knowledgeHtml: LAB01_KNOWLEDGE_SECTIONS['综合练习'],
      taskHtml: LAB01_TASK_SECTIONS['综合练习'],
      cheatsheetHtml: LAB01_CHEATSHEET_SECTIONS['__lab__'],
      body: '重新启用 bob。验收同样核对禁用记录。',
      code: 'net user bob /active:yes',
      check: sam('bob', 'bob 确曾禁用后重新启用，且仍是 Research 组成员', true, 'Research',
        { requireDisableHistory: true })
    }
  ]
});
