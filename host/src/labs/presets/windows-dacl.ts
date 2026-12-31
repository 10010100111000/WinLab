import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB16_DOC_SECTIONS } from '../generated/lab16Doc';

/**
 * Lab 16：自主访问控制列表 DACL (docs/labs/WinLab-Lab16.md, adapted
 * to the single WS01 workstation: Windows 11 Pro, workgroup, labadmin
 * desktop with alice/bob runas logons). C:\WinLab-DACL fixtures:
 * report grants WinLabReaders R (alice in, bob out), narrow grants
 * alice FILE_READ_DATA only, edit starts admin/SYSTEM only, handle
 * grants alice R, review denies bob write-data and allows readers R
 * plus bob R. The Access Check Observer (dacl-inspector) runs the
 * sequential engine over stored ACE order. Checks read machine
 * lab.dacl (real operation audit + fixture DACLs + engine traces).
 */
const machineId = 'ws-01';

function daclLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: 'machine.daclLab',
    parameters: { machineId, mode },
    label
  };
}

const task = (id: string, title: string, body: string, code: string, mode: string, label: string) => ({
  id, title, targetMachine: machineId,
  docHtml: LAB16_DOC_SECTIONS[title], body, code, check: daclLab(mode, label)
});

export const WINDOWS_DACL_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-dacl',
  title: 'Lab 16：自主访问控制列表（DACL）',
  summary: '访问检查按 DACL 中 ACE 的存储顺序逐条求值：剩余访问位逐步消减，拒绝只拦截尚未满足的位，全部满足即通过。规范顺序是编辑属性，不是检查算法；通用权限先经对象类型映射，MAXIMUM_ALLOWED 计算最大授权集合。',
  difficulty: 'intermediate',
  estimatedMinutes: 135,
  capabilities: ['local-sam', 'filesystem'],
  topology: {
    segments: [{ id: 'seg-lan-01', name: 'Default LAN', cidr: '192.168.10.0/24', gateway: '192.168.10.1' }],
    machines: [{
      id: machineId, displayName: 'WS01', kind: 'windows-workstation',
      osProfileId: 'windows-11-workstation', osProfileVersion: 'winlab-1', roleBadge: 'Workstation',
      nics: [{ name: 'Ethernet', segmentId: 'seg-lan-01', ip: '192.168.10.10', prefixLength: 24, dns: [] }],
      initialServices: { WinLabDemo: 'stopped', WinLabReport: 'running', WinLabHostA: 'running', WinLabHostB: 'running' },
      initialPower: 'running'
    }]
  },
  credentials: [
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '预置本地管理员（桌面主体）' },
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '预置普通本地用户，WinLabReaders 成员' },
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '预置标准用户，非 WinLabReaders 成员' }
  ],
  localGroups: [
    { machine: 'WS01', name: 'WinLabReaders', description: 'WinLab DACL readers', members: ['alice'] }
  ],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    task('identity', 'Task 1：从一次读取失败开始',
      'runas 分别以 alice、bob 打开命令提示符，whoami /user、/groups 后 type report.txt。alice 成功（WinLabReaders 允许 ACE 匹配其令牌组 SID），bob 拒绝。管理员查看高级安全设置与 Get-Acl/icacls 对照同一 DACL。',
      'runas /user:WS01\\alice cmd\nwhoami /user\nwhoami /groups\ntype C:\\WinLab-DACL\\report.txt\n# bob 窗口同样 type（被拒）；labadmin PowerShell:\nGet-Acl -LiteralPath \'C:\\WinLab-DACL\\report.txt\'',
      'identity', '同一文件，alice 可读 bob 不可读'),
    task('mask', 'Task 2：权限名称背后的 Access Mask',
      'PowerShell 位运算合并 0x1 与 0x2 得 0x3；Get-Acl 看真实 ACE；dacl-inspector 跑「访问掩码」（Access mask）：narrow.txt 只授 alice 读取数据，请求 0x1 通过、0x3 失败且剩余 0x2（明确请求无部分成功）。结论写入 lab16-answers.txt 的 T2 行。',
      '$request = 0x1 -bor 0x2\n\'{0:X8}\' -f $request\nGet-Acl -LiteralPath \'C:\\WinLab-DACL\\report.txt\'\ndacl-inspector\nAdd-Content C:\\Users\\labadmin\\lab16-answers.txt \'T2 request 0x3, remaining 0x2\'',
      'mask', '掩码组合与剩余位判定'),
    task('generic', 'Task 3：Generic Mapping——通用权限如何变成具体权限',
      'dacl-inspector 跑「通用映射」（Generic mapping）：文件 GENERIC_READ 映射 0x00120089；narrow.txt 请求 0x1 通过、GENERIC_READ 失败；report.txt GENERIC_READ 通过。注册表与服务映射不同。映射值写入 lab16-answers.txt 的 T3 行。',
      'dacl-inspector\nAdd-Content C:\\Users\\labadmin\\lab16-answers.txt \'T3 FILE_GENERIC_READ 0x00120089\'',
      'generic', '通用权限经对象类型映射后检查'),
    task('manual', 'Task 4：手工推导访问检查',
      '先纸上推导，再 dacl-inspector 跑「手动推导」（Manual derivation） 核对：两条允许分别满足读/写位、第二条改拒绝、第二条改无关位、请求改 0x1 四种结果与剩余位变化。把四种预测结果（granted/denied）写入 lab16-answers.txt 的 T4 行。',
      'dacl-inspector\nAdd-Content C:\\Users\\labadmin\\lab16-answers.txt \'T4 granted denied denied granted\'',
      'manual', '剩余访问位逐步消减'),
    task('order', 'Task 5：Allow、Deny 与 ACE 顺序',
      'dacl-inspector 跑「ACE 顺序」（ACE order）：order-a（拒绝在前）与 order-b（允许在前）对 0x1/0x2/0x3 六个结果；Get-Acl 看 AreAccessRulesCanonical；icacls /verify /T 检查规范顺序。Deny 不是永远优先，顺序决定。',
      '(Get-Acl -LiteralPath \'C:\\WinLab-DACL\\report.txt\').AreAccessRulesCanonical\nicacls C:\\WinLab-DACL /verify /T',
      'order', '存储顺序决定检查结果'),
    task('group-attr', 'Task 6：SID 匹配与组属性',
      'whoami /groups 比较 alice 与 labadmin 普通/提升窗口的 Administrators 属性；在 labadmin 普通（非提升）窗口执行 dacl-inspector 跑「组属性」（Group attributes）：Enabled/Disabled/Deny-only 三种组属性对组允许、组拒绝后用户允许的不同结果。',
      'whoami /groups\ndacl-inspector',
      'group-attr', '组属性决定允许/拒绝匹配资格'),
    task('edit', 'Task 7：使用原生工具修改与核实 DACL',
      'bob 先读 edit.txt（拒绝）；管理员 GUI 或 icacls 给 WinLabReaders 读取、给 WS01\\Bob (R)，bob 再读成功、alice 经组可读；icacls /remove:g 撤销 bob，bob 再读拒绝。每次修改后新打开验证，不看旧句柄。',
      '# bob 窗口先读（被拒）:\ntype C:\\WinLab-DACL\\edit.txt\n# 提升窗口授权（GUI 或 icacls 均可）:\nicacls C:\\WinLab-DACL\\edit.txt /grant \'WS01\\WinLabReaders:(R)\'\nicacls C:\\WinLab-DACL\\edit.txt /grant \'WS01\\Bob:(R)\'\n# bob 再读（成功）、alice 读（成功）后撤销:\nicacls C:\\WinLab-DACL\\edit.txt /remove:g \'WS01\\Bob\'\n# bob 再读（被拒）',
      'edit', 'GUI/命令修改与新打开结果一致'),
    task('maximum-handle', 'Task 8：MAXIMUM_ALLOWED 与句柄授权',
      'dacl-inspector 跑 MAXIMUM_ALLOWED：narrow.txt 明确 0x3 失败、最大授权只含读取数据 0x1。alice 用 File::Open 保留 handle.txt 句柄；管理员撤销 alice 授权后，旧句柄 ReadByte 仍成功（撤销后读才算证据）、新打开拒绝，最后 Dispose。',
      '# alice PowerShell:\n$h = [System.IO.File]::Open(\'C:\\WinLab-DACL\\handle.txt\',[System.IO.FileMode]::Open,[System.IO.FileAccess]::Read,[System.IO.FileShare]::ReadWrite)\n# 提升窗口撤销 alice 授权:\nicacls C:\\WinLab-DACL\\handle.txt /remove:g \'WS01\\Alice\'\n# 回 alice 窗口：旧句柄仍可读，新打开被拒:\n$h.ReadByte()\nGet-Content C:\\WinLab-DACL\\handle.txt\n$h.Dispose()',
      'maximum-handle', '最大授权集合与句柄授权不追溯撤销'),
    task('types', 'Task 9：对象类型不同，权限含义不同',
      '只读调查注册表项与教学服务描述符，dacl-inspector 跑「对象类型」（Object types）：0x2 在文件/注册表/服务分别是 FILE_WRITE_DATA、KEY_SET_VALUE、SERVICE_CHANGE_CONFIG。',
      'Get-Acl -LiteralPath \'HKLM:\\SOFTWARE\\WinLab\\DaclDemo\' | Format-List Owner,Sddl\nsc.exe sdshow WinLabDemo',
      'types', '同一掩码按对象类型解释'),
    task('review', 'Task 10：独立调查与结课',
      '调查 review.txt：dacl-inspector 跑「复查」（Review）核对 alice/bob 读/写/读写六结果；真实读取交叉验证，bob 追加被拒；管理员撤销 bob 读取授权后 bob 新打开拒绝、alice 不受影响。',
      'dacl-inspector\nicacls C:\\WinLab-DACL\\review.txt /remove:g \'WS01\\Bob\'',
      'review', '独立调查六结果与撤销验证')
  ]
});
