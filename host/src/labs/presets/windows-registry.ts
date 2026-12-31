import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB08_DOC_SECTIONS } from '../generated/lab08Doc';

/**
 * Lab 08：Windows 注册表 (docs/labs/WinLab-Lab08.md, adapted to the
 * single WS01 workstation: labadmin + alice/bob). One registry state
 * behind regedit, reg.exe and the PowerShell registry provider; key
 * DACLs are enforced against the caller token (Users read HKLM, only
 * an explicit SetValue grant lets alice write); WOW64 /reg:32 redirects
 * HKLM\SOFTWARE to WOW6432Node; export/import merge. Checks read the
 * real registry + access audit via machine.registryLab.
 */
const machineId = 'ws-01';

function registryLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: 'machine.registryLab',
    parameters: { machineId, mode },
    label
  };
}

export const WINDOWS_REGISTRY_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-registry',
  title: 'Lab 08：Windows 注册表',
  summary: '注册表是分层配置存储：键含子键和带类型的值；HKCU 按用户隔离、HKU 用真实 SID；DWORD/ExpandString/MultiString/Binary 类型不同；HKLM 键 DACL 控制 QueryValues/SetValue/CreateSubKey；WOW64 两视图可不同；服务配置与 SCM 对照；导出导入是合并不是回滚。教案中的「练习/思考」为自查、不计分，验收以各 task 的真实落点为准。',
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
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '预置本地管理员（提升后写 HKLM、改键权限）' },
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '预置普通本地用户（HKCU 实验、HKLM 只读）' },
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '预置标准用户（HKCU 隔离对照）' }
  ],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    {
      id: 'observe', title: 'Task 1：从一个配置认识注册表', targetMachine: machineId,
      docHtml: LAB08_DOC_SECTIONS['Task 1：从一个配置认识注册表'],
      body: 'Win+R 输入 regedit 打开注册表编辑器，展开 HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion，看右侧名称/类型/数据三列的 ProductName 与 CurrentBuild，不要修改。再在 CMD 查询同一位置。CurrentBuild 数据像数字但类型是 REG_SZ。键类似目录，值由名称、类型、数据组成；(默认) 显示不等于已设置数据。',
      code: 'regedit\nreg query "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion" /v CurrentBuild',
      check: registryLab('observe', 'CurrentVersion 中 ProductName/CurrentBuild 为 REG_SZ，CurrentBuild=26100')
    },
    {
      id: 'user-scope', title: 'Task 2：认识根键、配置单元与用户范围', targetMachine: machineId,
      docHtml: LAB08_DOC_SECTIONS['Task 2：认识根键、配置单元与用户范围'],
      body: '以 alice 身份（runas /user:WS01\\alice cmd 或注销切换）在普通 CMD 写 HKCU Theme=Blue，再用 whoami /user 的真实 SID 查 HKU\\<SID> 同一路径，应一致。以 bob 身份先查 Theme 应找不到，再写 Green；切回 alice 仍是 Blue。若 bob 已写过 Green，先删 Theme 再查一次未命中、然后重写 Green。HKCU 是当前用户入口，不是共享设置；HKU 只列已加载的配置单元。',
      code: '# alice 窗口:\nwhoami /user\nreg add "HKCU\\Software\\WinLab\\Registry" /v Theme /t REG_SZ /d Blue /f\nreg query "HKCU\\Software\\WinLab\\Registry" /v Theme\nreg query "HKU\\<上一步 alice 的 SID>\\Software\\WinLab\\Registry" /v Theme\n# bob 窗口（先查不到，再写）:\nreg query "HKCU\\Software\\WinLab\\Registry" /v Theme\nreg add "HKCU\\Software\\WinLab\\Registry" /v Theme /t REG_SZ /d Green /f\nreg query "HKCU\\Software\\WinLab\\Registry" /v Theme',
      check: registryLab('user-scope', 'alice 的 HKCU Theme=Blue，bob 的 Theme=Green，两份配置隔离')
    },
    {
      id: 'types', title: 'Task 3：创建键和值，理解数据类型', targetMachine: machineId,
      docHtml: LAB08_DOC_SECTIONS['Task 3：创建键和值，理解数据类型'],
      body: 'alice 的 PowerShell（runas /user:WS01\\alice powershell）创建 RetryCount(DWord 3)、LogPath(ExpandString %TEMP%\\WinLab.log)、Servers(MultiString)、Marker(Binary 0x41,0x42)，Get-ItemProperty 查看；CMD 查 RetryCount 显示 REG_DWORD 0x3。把 RetryCount 改为 10 保持 DWORD（CMD 显示 0xa）。用 Get-Item 的 GetValueKind/GetValue 对比原始 %TEMP% 与展开路径：展开取决于读取 API，不是写入时替换。',
      code: "$p = 'HKCU:\\Software\\WinLab\\Registry'\nNew-Item -Path $p -Force | Out-Null\nNew-ItemProperty -Path $p -Name RetryCount -PropertyType DWord -Value 3 -Force\nNew-ItemProperty -Path $p -Name LogPath -PropertyType ExpandString -Value '%TEMP%\\WinLab.log' -Force\nNew-ItemProperty -Path $p -Name Servers -PropertyType MultiString -Value @('server01','server02') -Force\nNew-ItemProperty -Path $p -Name Marker -PropertyType Binary -Value ([byte[]](0x41,0x42)) -Force\nSet-ItemProperty -Path $p -Name RetryCount -Value 10\n$key = Get-Item -Path $p; $key.GetValueKind('LogPath'); $key.GetValue('LogPath', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); $key.GetValue('LogPath')",
      check: registryLab('types', 'RetryCount DWORD 10、LogPath ExpandString 原始 %TEMP%、Servers MultiString、Marker Binary 41 42')
    },
    {
      id: 'enumerate', title: 'Task 4：枚举、筛选与修改配置', targetMachine: machineId,
      docHtml: LAB08_DOC_SECTIONS['Task 4：枚举、筛选与修改配置'],
      body: 'alice 的 CMD 创建 Client 子键 Enabled=1，reg query /s 递归、/s /f Enabled /e 精确搜索；PowerShell Get-ChildItem 枚举子键、Get-ItemProperty 查值，Set-ItemProperty 把 Enabled 改 0（没有消费程序，不会停止任何程序）。然后 reg delete 删 Enabled 值，Client 键仍在。再创建 Mode 字符串值、查询、删除，证明父键仍存在。删值与删键是不同操作。',
      code: 'reg add "HKCU\\Software\\WinLab\\Registry\\Client" /v Enabled /t REG_DWORD /d 1 /f\nreg query "HKCU\\Software\\WinLab\\Registry" /s\nreg query "HKCU\\Software\\WinLab\\Registry" /s /f Enabled /e\n# alice 的 PowerShell: Set-ItemProperty -Path \'HKCU:\\Software\\WinLab\\Registry\\Client\' -Name Enabled -Value 0\nreg delete "HKCU\\Software\\WinLab\\Registry\\Client" /v Enabled /f\nreg add "HKCU\\Software\\WinLab\\Registry" /v Mode /t REG_SZ /d Test /f\nreg delete "HKCU\\Software\\WinLab\\Registry" /v Mode /f',
      check: registryLab('enumerate', 'Client 键存在、Enabled 与 Mode 值已删除、父键完好')
    },
    {
      id: 'key-acl', title: 'Task 5：计算机范围配置与注册表访问权限', targetMachine: machineId,
      docHtml: LAB08_DOC_SECTIONS['Task 5：计算机范围配置与注册表访问权限'],
      body: '管理员提升 CMD 创建 HKLM\\SOFTWARE\\WinLab\\Registry 的 Policy=ReadOnly。alice 普通 CMD 查询成功、改 Policy 应访问被拒绝且数据不变。管理员在 regedit 右键该键→Permissions→Add 添加 alice，权利只给 SetValue；alice 再改 Policy 为 Changed 应成功，但创建子键 Sub 应被拒绝。管理员撤销 alice 的 ACE，alice 再改应失败。Get-Acl 看 Owner 与 RegistryRights。值没有独立 DACL，键的安全描述符控制访问。',
      code: '# labadmin 提升 CMD:\nreg add "HKLM\\SOFTWARE\\WinLab\\Registry" /v Policy /t REG_SZ /d ReadOnly /f\n# alice 普通 CMD（改应被拒绝）:\nreg query "HKLM\\SOFTWARE\\WinLab\\Registry" /v Policy\nreg add "HKLM\\SOFTWARE\\WinLab\\Registry" /v Policy /t REG_SZ /d Changed /f\n# 管理员在 regedit Permissions 只给 alice SetValue 后，alice 再执行:\nreg add "HKLM\\SOFTWARE\\WinLab\\Registry" /v Policy /t REG_SZ /d Changed /f\nreg add "HKLM\\SOFTWARE\\WinLab\\Registry\\Sub" /f\n# 管理员撤销 alice 的 ACE 后，alice 再改应失败；PowerShell 查看:\nGet-Acl \'HKLM:\\SOFTWARE\\WinLab\\Registry\'',
      check: registryLab('key-acl', 'Policy=Changed，alice 授权前/撤销后被拒、授权中成功、无 CreateSubKey、ACE 已撤销')
    },
    {
      id: 'wow64', title: 'Task 6：32 位与 64 位注册表视图', targetMachine: machineId,
      docHtml: LAB08_DOC_SECTIONS['Task 6：32 位与 64 位注册表视图'],
      body: '管理员提升 CMD 用 /reg:64 与 /reg:32 在同一逻辑路径 ViewDemo 写 Architecture=Native64 与 Compat32，再分别查询。64 位 regedit 可在 HKLM\\SOFTWARE\\WOW6432Node 下看到 32 位配置，但程序应使用视图选择机制而非硬编码物理路径。PowerShell 查 [Environment]::Is64BitOperatingSystem 与 Is64BitProcess：系统位数不等于进程位数。不是所有键都被重定向。',
      code: 'reg add "HKLM\\SOFTWARE\\WinLab\\Registry\\ViewDemo" /v Architecture /t REG_SZ /d Native64 /f /reg:64\nreg add "HKLM\\SOFTWARE\\WinLab\\Registry\\ViewDemo" /v Architecture /t REG_SZ /d Compat32 /f /reg:32\nreg query "HKLM\\SOFTWARE\\WinLab\\Registry\\ViewDemo" /v Architecture /reg:64\nreg query "HKLM\\SOFTWARE\\WinLab\\Registry\\ViewDemo" /v Architecture /reg:32',
      check: registryLab('wow64', '64 位视图 Native64、32 位视图 Compat32')
    },
    {
      id: 'service-config', title: 'Task 7：关联 Windows 服务配置', targetMachine: machineId,
      docHtml: LAB08_DOC_SECTIONS['Task 7：关联 Windows 服务配置'],
      body: '只读对照 EventLog：sc.exe qc 与注册表 ImagePath/Start/ObjectName。Start 2=Automatic、3=Demand、4=Disabled；ImagePath 可含环境变量与参数。SCM 接口与配置存储是两种观察，直接写注册表不等价于通过 SCM 修改服务，运行中进程也不会立即更新。不要修改系统服务。',
      code: 'sc.exe qc EventLog\nreg query "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog" /v ImagePath\nreg query "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog" /v Start\nreg query "HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog" /v ObjectName',
      check: registryLab('service-config', 'EventLog ImagePath/Start=2/ObjectName 与 SCM 配置一致')
    },
    {
      id: 'startup', title: 'Task 8：认识程序自启动配置与证据边界', targetMachine: machineId,
      docHtml: LAB08_DOC_SECTIONS['Task 8：认识程序自启动配置与证据边界'],
      body: '只读查询 HKCU 与 HKLM（/reg:64、/reg:32）的 Run 键，某些键不存在或无值是正常结果。预置样例在 HKLM\\SOFTWARE\\WinLab\\Registry\\StartupExample 的 ReportViewer，不是自启动入口，不要向真实 Run 键写入。识别路径、参数、引号与范围：配置存在不证明程序已执行或有管理员权限；文件存在、配置存在、进程运行是三种事实。把判断写入 C:\\Users\\labadmin\\lab08-answers.txt 的 T8 行（写明 ReportViewer 配置能证明什么、不能证明什么）。',
      code: 'reg query "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"\nreg query "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" /reg:64\nreg query "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" /reg:32\nreg query "HKLM\\SOFTWARE\\WinLab\\Registry\\StartupExample" /v ReportViewer\necho T8 ReportViewer <能证明什么/不能证明什么> >> C:\\Users\\labadmin\\lab08-answers.txt',
      check: registryLab('startup', 'StartupExample 样例完好，真实 Run 键未写入 ReportViewer')
    },
    {
      id: 'review', title: 'Task 9：导出、恢复与独立调查', targetMachine: machineId,
      docHtml: LAB08_DOC_SECTIONS['Task 9：导出、恢复与独立调查'],
      body: 'alice 先确认 Theme=Blue（不是则按 Task 2 先设 Blue），再导出 HKCU 教学分支到 %TEMP%\\WinLabRegistry\\backup.reg，用记事本看文件头与 DWORD 表示；把 Theme 改 Orange 并创建 Extra 值，再 reg import：Theme 恢复 Blue、Extra 仍在，导入是合并不是回滚，导出不含安全描述符。独立调查预置 Inventory：两视图 InventoryVersion、Count 类型、LogPath 原始与展开、alice/bob 各自 HKCU Inventory，并以 alice 尝试改 HKLM Inventory 的 Count 应被拒绝且数据不变。',
      code: 'mkdir "%TEMP%\\WinLabRegistry"\nreg export "HKCU\\Software\\WinLab\\Registry" "%TEMP%\\WinLabRegistry\\backup.reg" /y\nreg add "HKCU\\Software\\WinLab\\Registry" /v Theme /t REG_SZ /d Orange /f\nreg add "HKCU\\Software\\WinLab\\Registry" /v Extra /t REG_SZ /d keep /f\nreg import "%TEMP%\\WinLabRegistry\\backup.reg"\nreg query "HKLM\\SOFTWARE\\WinLab\\Registry\\Inventory" /v InventoryVersion /reg:64\nreg query "HKLM\\SOFTWARE\\WinLab\\Registry\\Inventory" /v InventoryVersion /reg:32\nreg add "HKLM\\SOFTWARE\\WinLab\\Registry\\Inventory" /v Count /t REG_DWORD /d 99 /f',
      check: registryLab('review', '导入恢复 Theme 且 Extra 保留，两视图版本不同，用户 Inventory 隔离，拒绝写入有审计')
    }
  ]
});
