import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB04_DOC_SECTIONS, LAB04_CHEATSHEET_SECTIONS } from '../generated/lab04Doc';

/**
 * Lab 04：Windows 文件访问权限 (docs/labs/WinLab-Lab04.md).
 * Single standalone WS01 (Windows 11 Pro) in WORKGROUP. Preset local
 * admin labadmin, ordinary users alice/bob/charlie, and preset local
 * groups ResearchReaders (bob) / ResearchEditors (alice) seeded into
 * the real SAM. C:\WinLab\Research (protected DACL, owner
 * Administrators, Users Read & execute) and the Task 9
 * C:\WinLab\Review fixture are seeded by js/model/fs.js; Bob's review
 * ACEs are completed once the SAM projection resolves his SID.
 * Observation tasks (1, 2, 8) check actual I/O / Get-Acl audit and
 * a submission file; the rest read the real SAM + DACL state plus
 * the file-operation audit through machine.accessLab. No check:none. Tasks 5
 * and 6 check the intermediate state (temporary charlie grant /
 * bob Deny ACE) before the lesson's cleanup step; the Task 9 check
 * verifies that cleanup happened.
 */
const machineId = 'ws-01';

function accessLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'filesystem', handler: 'machine.accessLab',
    parameters: { machineId, mode },
    label
  };
}

export const WINDOWS_ACCESS_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-access',
  title: 'Lab 04：Windows 文件访问权限',
  summary: '在独立工作站上配置 NTFS 访问控制：安全描述符与 DACL/ACE、部门组授权、读取/修改/完全控制的区别、权限继承与禁用继承、允许与拒绝的共同作用、所有者与有效访问，最后独立调查一个预置目录。',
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
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '预置本地管理员帐户' },
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '预置普通本地用户，ResearchEditors 成员' },
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '预置普通本地用户，ResearchReaders 成员' },
    { machine: 'WS01', username: 'charlie', password: 'WinLab2026!', note: '预置普通本地用户，不属于 Research 部门组' }
  ],
  localGroups: [
    { machine: 'WS01', name: 'ResearchReaders', description: 'Research department readers', members: ['bob'] },
    { machine: 'WS01', name: 'ResearchEditors', description: 'Research department editors', members: ['alice'] }
  ],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    {
      id: 'same-file-different-operations', title: 'Task 1：同一个文件，不同的操作', targetMachine: machineId,
      docHtml: LAB04_DOC_SECTIONS['Task 1：同一个文件，不同的操作'],
      cheatsheetHtml: LAB04_CHEATSHEET_SECTIONS['Task 1：同一个文件，不同的操作'],
      body: '先以 bob 登录（密码见实验面板“凭据”）。打开 C:\\WinLab\\Research\\note.txt 读取内容，再尝试修改并保存：能读取不意味着能够写入。在 PowerShell 中用 whoami 确认身份，Get-Content 读取成功，Add-Content 追加应被拒绝且原文件不变。Windows 的权限不是简单的“可访问/不可访问”开关：读取、写入、删除、修改权限是不同的操作，程序打开文件时会请求相应的访问权。记录 bob 的身份、读取结果和写入结果，并解释为什么能看到内容却不能保存修改。',
      code: "whoami\nGet-Content -LiteralPath 'C:\\WinLab\\Research\\note.txt'\nAdd-Content -LiteralPath 'C:\\WinLab\\Research\\note.txt' -Value 'Bob edit' -ErrorAction Stop",
      check: accessLab('bob-read-write', 'bob 实际读成功、写被拒绝，note.txt 未被改动')
    },
    {
      id: 'security-descriptor-gui', title: 'Task 2：在图形界面中认识安全描述符', targetMachine: machineId,
      docHtml: LAB04_DOC_SECTIONS['Task 2：在图形界面中认识安全描述符'],
      cheatsheetHtml: LAB04_CHEATSHEET_SECTIONS['Task 2：在图形界面中认识安全描述符'],
      body: '切换至 labadmin。右键 note.txt → 属性 → 安全，选择 Users 查看权限列表，再单击“高级”打开高级安全设置，注意所有者、主体、访问权限和继承来源。文件的安全描述符包含所有者 SID、DACL 等信息；DACL 由 ACE 组成，每条 ACE 描述某个安全主体的允许或拒绝权限及适用范围。图形界面显示的账户名称只是便于阅读的表示，实际身份依据 SID。再用 Get-Acl 查看 Owner、AreAccessRulesProtected 和 Access 列表，找到 bob 能读取文件的那条组 ACE，并联系 Lab 01 的组成员关系解释为什么不必出现 bob 的名字。',
      code: "$acl = Get-Acl -LiteralPath 'C:\\WinLab\\Research\\note.txt'\n$acl | Format-List Owner,Group,AreAccessRulesProtected\n$acl.Access | Format-Table IdentityReference,FileSystemRights,AccessControlType,IsInherited -AutoSize",
      check: accessLab('descriptor-gui', '已用 Get-Acl/安全页查看 note.txt 描述符，Users 继承 RX 使 bob 可读')
    },
    {
      id: 'department-permissions', title: 'Task 3：配置部门权限', targetMachine: machineId,
      docHtml: LAB04_DOC_SECTIONS['Task 3：配置部门权限'],
      cheatsheetHtml: LAB04_CHEATSHEET_SECTIONS['Task 3：配置部门权限'],
      body: '以 labadmin 配置 Research 部门权限。修改 DACL 需要提升：先用 Start-Process powershell -Verb RunAs 打开提升的 PowerShell（同意 UAC），在其中用 icacls 给 ResearchReaders 授予 (OI)(CI)RX、给 ResearchEditors 授予 (OI)(CI)M，再移除原有的 Users 读取 ACE（/remove:g *S-1-5-32-545），保留 SYSTEM 和 Administrators 完全控制。也可以在资源管理器中右键 Research → 属性 → 安全 → Edit，同意 UAC 后添加两个组并移除 Users。先添加新规则再删除旧规则，不要修改 C: 根目录权限。然后分别以 alice、bob、charlie 的新登录会话测试读取与追加：alice 应能读写，bob 只读，charlie 无法读取。',
      code: 'Start-Process powershell -Verb RunAs\nicacls C:\\WinLab\\Research /grant ResearchReaders:(OI)(CI)RX\nicacls C:\\WinLab\\Research /grant ResearchEditors:(OI)(CI)M\nicacls C:\\WinLab\\Research /remove:g *S-1-5-32-545\nicacls C:\\WinLab\\Research\\note.txt',
      check: accessLab('department-permissions', 'Research 已授予 ResearchReaders RX、ResearchEditors M 并移除 Users ACE，note.txt 继承部门权限')
    },
    {
      id: 'read-modify-full-control', title: 'Task 4：读取、修改与完全控制不是一回事', targetMachine: machineId,
      docHtml: LAB04_DOC_SECTIONS['Task 4：读取、修改与完全控制不是一回事'],
      cheatsheetHtml: LAB04_CHEATSHEET_SECTIONS['Task 4：读取、修改与完全控制不是一回事'],
      body: '基本权限是若干具体访问权的组合：读取数据、写入数据、删除、读取权限、更改权限、取得所有权是不同的权利。以 alice 登录，在 Research 中创建 alice-test.txt、修改、再删除它；然后尝试在 note.txt 的安全页添加新主体。note.txt 由 Administrators 所有，alice 只有修改权限，预期不能更改其 DACL——修改不是完全控制。不要用 alice 自己创建的文件验证这一结论，因为创建者可能成为所有者。删除还可能由父目录的 Delete Child 权限允许，不能仅凭文件自身没有 Delete 权限断言无法删除。',
      code: "New-Item -Path 'C:\\WinLab\\Research\\alice-test.txt' -ItemType File\nSet-Content -LiteralPath 'C:\\WinLab\\Research\\alice-test.txt' -Value 'test'\nRemove-Item -LiteralPath 'C:\\WinLab\\Research\\alice-test.txt'\nicacls C:\\WinLab\\Research\\note.txt /grant alice:F",
      check: accessLab('modify-not-full', 'alice 实际建删 alice-test.txt 成功、改 note.txt DACL 被拒绝（Modify≠完全控制）')
    },
    {
      id: 'permission-inheritance', title: 'Task 5：理解权限继承', targetMachine: machineId,
      docHtml: LAB04_DOC_SECTIONS['Task 5：理解权限继承'],
      cheatsheetHtml: LAB04_CHEATSHEET_SECTIONS['Task 5：理解权限继承'],
      body: '以 labadmin（提升的 PowerShell）在 Research 下新建 Archive 子目录和其中的 old.txt，查看两者的高级安全设置与 icacls 输出中的继承标记。父目录的可继承 ACE 传播到子对象，但子对象仍有自己的安全描述符。在 Archive 的高级安全设置中点“禁用继承”，选择“将继承的权限转换为此对象的显式权限”（Convert），观察权限仍在但继承来源变化；也可以用 icacls /inheritance:d。然后临时给 Research 添加 charlie 的 (OI)(CI)RX，比较 note.txt（应获得新继承项）与 Archive\\old.txt（不应通过受保护的 Archive 获得），并以 charlie 实际读取两份文件验证。先点检查确认这一状态，再移除 Research 上临时添加的 charlie ACE。禁用继承的另一个选项是删除所有继承权限，不能与转换为显式权限混为一谈。',
      code: 'New-Item -ItemType Directory -Path C:\\WinLab\\Research\\Archive\nSet-Content -LiteralPath C:\\WinLab\\Research\\Archive\\old.txt -Value \'old research\'\nicacls C:\\WinLab\\Research\\Archive\nicacls C:\\WinLab\\Research\\Archive\\old.txt\nicacls C:\\WinLab\\Research\\Archive /inheritance:d\nicacls C:\\WinLab\\Research /grant charlie:(OI)(CI)RX',
      check: accessLab('inheritance-archive', 'Archive 禁用继承转显式 RX/M，charlie 实际读 note 成功、读 Archive\\old.txt 被拒绝（检查后再移除授权）')
    },
    {
      id: 'allow-and-deny', title: 'Task 6：允许与拒绝如何共同作用', targetMachine: machineId,
      docHtml: LAB04_DOC_SECTIONS['Task 6：允许与拒绝如何共同作用'],
      cheatsheetHtml: LAB04_CHEATSHEET_SECTIONS['Task 6：允许与拒绝如何共同作用'],
      body: '先移除 Task 5 临时添加的 charlie ACE（icacls C:\\WinLab\\Research /remove:g charlie）。管理员临时将 bob 加入 ResearchEditors（保留 ResearchReaders），bob 注销重新登录后用 whoami /groups 确认令牌中出现新组——/groups 显示当前访问令牌中的组，不是实时查询账户数据库。此时 bob 应获得修改权限。再在 note.txt 上添加 bob 的显式拒绝 ACE，只拒绝写入（icacls /deny bob:W，或安全页 Edit 中勾选 Write 的 Deny），以 bob 测试：读取成功、追加失败。访问检查针对请求的具体权限位进行，拒绝写入不应导致读取失败。先点检查确认这一状态，再清理：删除 bob 的拒绝 ACE、将 bob 移出 ResearchEditors、bob 重新登录恢复只读。',
      code: 'icacls C:\\WinLab\\Research /remove:g charlie\nAdd-LocalGroupMember -Group ResearchEditors -Member bob\nwhoami /groups\nicacls C:\\WinLab\\Research\\note.txt /deny bob:W',
      check: accessLab('deny-write', 'bob 入组后实际读成功、追加被 Deny Write 拒绝（检查后再清理）')
    },
    {
      id: 'owner-and-permission-management', title: 'Task 7：所有者与权限管理', targetMachine: machineId,
      docHtml: LAB04_DOC_SECTIONS['Task 7：所有者与权限管理'],
      cheatsheetHtml: LAB04_CHEATSHEET_SECTIONS['Task 7：所有者与权限管理'],
      body: '先完成 Task 6 清理：删除 bob 在 note.txt 上的拒绝 ACE（icacls /remove:d bob），将 bob 移出 ResearchEditors。管理员查看 note.txt 的所有者：alice 虽能修改内容，但不是所有者。Windows 通常允许对象所有者读取并修改 DACL，即使没有普通数据访问权；管理员凭特权取得所有权与直接拥有读取权限是不同机制。本实验只观察，不更改所有者。用 (Get-Acl).Owner 确认，并对比 alice 自己新建文件的所有者。思考：如果某用户拥有一个重要文件，为什么不能立即断言他当前能够读取它，又为什么仍需关注所有权？',
      code: "icacls C:\\WinLab\\Research\\note.txt /remove:d bob\nRemove-LocalGroupMember -Group ResearchEditors -Member bob\n(Get-Acl -LiteralPath 'C:\\WinLab\\Research\\note.txt').Owner",
      check: accessLab('owner-administrators', 'Task 5/6 临时授权已清理，note.txt 所有者为 Administrators 且已实际查询')
    },
    {
      id: 'effective-access', title: 'Task 8：有效访问与实际访问', targetMachine: machineId,
      docHtml: LAB04_DOC_SECTIONS['Task 8：有效访问与实际访问'],
      cheatsheetHtml: LAB04_CHEATSHEET_SECTIONS['Task 8：有效访问与实际访问'],
      body: '管理员打开 note.txt → 属性 → 安全 → 高级，在“有效访问”中选择 bob 查看结果，再选择 alice 比较。有效访问是根据指定主体和安全配置进行的计算；实际进程的令牌、特权、完整性级别、共享权限、文件占用等因素仍可能影响操作。再查看 (Get-Acl).Sddl：SDDL 是安全描述符的字符串表示，O: 表示所有者，D: 表示 DACL，ACE 中的 A 和 D 分别表示允许和拒绝。从安全评估角度不能只搜索账户名，应结合 SID、组关系、继承范围和当前令牌判断。把证据链写入提交文件 C:\\Users\\labadmin\\lab04-answers.txt 的 T8 行：所有者 SID、bob 读取/写入结果、alice 修改结果。',
      code: "(Get-Acl -LiteralPath 'C:\\WinLab\\Research\\note.txt').Sddl",
      check: accessLab('effective-access', '提交文件 T8 行记录 bob/alice 有效访问证据链')
    },
    {
      id: 'review-investigation', title: 'Task 9：独立调查', targetMachine: machineId,
      docHtml: LAB04_DOC_SECTIONS['Task 9：独立调查'],
      cheatsheetHtml: LAB04_CHEATSHEET_SECTIONS['__lab__'],
      body: '实验环境另行预置 C:\\WinLab\\Review，其中包含 public.txt、draft.txt、archive\\old.txt，三份文件的安全描述符各不相同，具体配置不在正文中给出。以 bob 登录，使用资源管理器、whoami、icacls、Get-Acl 和无破坏性的读取操作调查三份文件。写入测试只允许在 draft.txt 中追加 review-test，不要删除任何文件。把记录写入 C:\\Users\\bob\\lab04-investigation.txt（Review 目录本身不允许 bob 创建文件）：每份文件的实际读取结果、写入权限判断、对应 ACE（权限与显式/继承）、bob 的 SID，并说明为什么能列出目录不等于能读取目录中的每个文件。验收核对记录内容与 bob 的实际 I/O 记录。',
      code: "whoami\nicacls C:\\WinLab\\Review\nicacls C:\\WinLab\\Review\\public.txt\nicacls C:\\WinLab\\Review\\draft.txt\nGet-Content -LiteralPath 'C:\\WinLab\\Review\\public.txt'\nAdd-Content -LiteralPath 'C:\\WinLab\\Review\\draft.txt' -Value 'review-test'",
      check: accessLab('review-investigation', 'bob 实际读 public、追加 draft、读 archive\\old.txt 被拒绝，调查记录引用真实 ACE，临时授权已清理')
    }
  ]
});
