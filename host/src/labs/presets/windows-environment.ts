import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB10_DOC_SECTIONS } from '../generated/lab10Doc';

/**
 * Lab 10：Windows 环境变量 (docs/labs/WinLab-Lab10.md, adapted to the
 * single WS01 workstation: alice is the standard user, labadmin the
 * administrator). Persistent User/Machine variables live in the
 * registry; every terminal session holds its own copied environment
 * block; child shells inherit a copy. Checks read machine.environmentLab.
 */
const machineId = 'ws-01';

function envLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: 'machine.environmentLab',
    parameters: { machineId, mode },
    label
  };
}

export const WINDOWS_ENVIRONMENT_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-environment',
  title: 'Lab 10：Windows 环境变量',
  summary: '环境变量是进程环境块中的字符串，不是访问令牌。用户/系统持久化配置在注册表，登录时构建进程环境（用户覆盖系统，Path 例外合并）；子进程继承副本，改子不影响父。PATH/PATHEXT 参与命令搜索，顺序决定同名程序谁先运行。教案中的「练习/思考」为自查、不计分，验收以各 task 的真实落点为准。',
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
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '预置本地管理员' },
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '预置普通本地用户（本课主体）' },
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '预置标准用户（用户隔离对照）' }
  ],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    {
      id: 'observe', title: 'Task 1：认识环境变量', targetMachine: machineId,
      docHtml: LAB10_DOC_SECTIONS['Task 1：认识环境变量'],
      body: '以 alice 登录（或 runas /user:WS01\\alice 打开 CMD）。读 COMPUTERNAME/USERNAME/USERPROFILE/SystemRoot/TEMP，set 查看与前缀筛选。再把 USERNAME 改成 TrainingName 对照 whoami：字符串变了，令牌没变。关掉该窗口重开确认恢复。',
      code: 'whoami\necho %COMPUTERNAME%\necho %USERNAME%\necho %USERPROFILE%\necho %SystemRoot%\necho %TEMP%\nset USER\nset "USERNAME=TrainingName"\necho %USERNAME%\nwhoami',
      check: envLab('observe', 'alice 环境正确，USERNAME 改名只影响该进程')
    },
    {
      id: 'ps-vars', title: 'Task 2：CMD 与 PowerShell 中的变量', targetMachine: machineId,
      docHtml: LAB10_DOC_SECTIONS['Task 2：CMD 与 PowerShell 中的变量'],
      body: 'alice 的 PowerShell：Get-ChildItem Env:、$env:USERPROFILE、$env:Path -split \';\'。建 WINLAB_MODE=Training 再 Remove-Item Env:WINLAB_MODE 验证 Test-Path 为 False。再对照 PowerShell 本地变量 $WinLabMode 与环境变量 $env:WINLAB_MODE（本地变量只观察、不验收，最终 WINLAB_MODE 留在进程中是预期状态）。',
      code: "Get-ChildItem Env:\n$env:USERPROFILE\n$env:Path -split ';'\n$env:WINLAB_MODE = 'Training'\nGet-Item Env:WINLAB_MODE\nRemove-Item Env:WINLAB_MODE\nTest-Path Env:WINLAB_MODE\n$WinLabMode = 'LocalVariable'\n$env:WINLAB_MODE = 'EnvironmentVariable'\n$WinLabMode\n$env:WINLAB_MODE",
      check: envLab('ps-vars', 'Env: 增删与本地/环境变量对照完成')
    },
    {
      id: 'inherit', title: 'Task 3：进程环境块与父子进程继承', targetMachine: machineId,
      docHtml: LAB10_DOC_SECTIONS['Task 3：进程环境块与父子进程继承'],
      body: 'CMD A 设 WINLAB_SCOPE=Parent 后运行 cmd.exe 进入子 CMD B：先读到 Parent，改成 Child，exit 回父仍是 Parent。再把父改成 Second 新建子进程验证创建时复制。PowerShell 里 $env:WINLAB_SCOPE 与 cmd.exe /d /c 对照。',
      code: 'set "WINLAB_SCOPE=Parent"\ncmd.exe\nset WINLAB_SCOPE\nset "WINLAB_SCOPE=Child"\nexit\nset WINLAB_SCOPE\nset "WINLAB_SCOPE=Second"\ncmd.exe /d /c "set WINLAB_SCOPE"',
      check: envLab('inherit', '子继承 Parent、改 Child 不影响父、新子见 Second')
    },
    {
      id: 'persistent', title: 'Task 4：用户变量、系统变量与持久化配置', targetMachine: machineId,
      docHtml: LAB10_DOC_SECTIONS['Task 4：用户变量、系统变量与持久化配置'],
      body: '先查 Process/User/Machine 三种 WINLAB_PROFILE 均为空。系统属性→高级→环境变量，在 alice 用户变量新建 WINLAB_PROFILE=AliceProfile；旧窗口 Process 仍为空。再 setx WINLAB_PERSIST SavedValue 并 reg query HKCU\\Environment 验证；系统键只读查看。注销重登或新开终端验证新进程包含。',
      code: "[Environment]::GetEnvironmentVariable('WINLAB_PROFILE','Process')\n[Environment]::GetEnvironmentVariable('WINLAB_PROFILE','User')\n[Environment]::GetEnvironmentVariable('WINLAB_PROFILE','Machine')\n# GUI: 系统属性->高级->环境变量，在 alice 用户变量新建 WINLAB_PROFILE=AliceProfile（不要用 setx 代替）\nreg query HKCU\\Environment /v WINLAB_PROFILE\nsetx WINLAB_PERSIST SavedValue\nreg query HKCU\\Environment /v WINLAB_PERSIST\nreg query \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment\"",
      check: envLab('persistent', 'WINLAB_PROFILE/WINLAB_PERSIST 只在 alice User 持久化')
    },
    {
      id: 'path', title: 'Task 5：PATH 与 PATHEXT', targetMachine: machineId,
      docHtml: LAB10_DOC_SECTIONS['Task 5：PATH 与 PATHEXT'],
      body: 'where.exe whoami、where.exe cmd.exe、echo %PATHEXT%。PowerShell Get-Command whoami -All 与 Get-Command where -All 对照 where.exe where.exe：where 是 Where-Object 别名，where.exe 才是文件搜索工具。',
      code: 'where.exe whoami\nwhere.exe cmd.exe\nwhere.exe where.exe\necho %PATHEXT%\n# PowerShell:\nGet-Command whoami -All\nGet-Command where -All',
      check: envLab('path', 'where 解析 System32，Path 合并顺序与 PATHEXT 正确')
    },
    {
      id: 'search-order', title: 'Task 6：观察搜索顺序', targetMachine: machineId,
      docHtml: LAB10_DOC_SECTIONS['Task 6：观察搜索顺序'],
      body: '普通 CMD 进入 C:\\WinLab-Env\\Work，把 ToolsA;ToolsB 临时放进本窗口 PATH：where.exe winlab-report.cmd 两候选、运行输出 ToolsA。交换顺序后输出 ToolsB，绝对路径运行 ToolsA 仍输出 ToolsA。最后恢复 PATH。',
      code: 'cd /d C:\\WinLab-Env\\Work\nset "WINLAB_OLD_PATH=%PATH%"\nset "PATH=C:\\WinLab-Env\\ToolsA;C:\\WinLab-Env\\ToolsB;%WINLAB_OLD_PATH%"\nwhere.exe winlab-report.cmd\nwinlab-report.cmd\nset "PATH=C:\\WinLab-Env\\ToolsB;C:\\WinLab-Env\\ToolsA;%WINLAB_OLD_PATH%"\nwhere.exe winlab-report.cmd\nwinlab-report.cmd\nC:\\WinLab-Env\\ToolsA\\winlab-report.cmd\nset "PATH=%WINLAB_OLD_PATH%"',
      check: envLab('search-order', '交换 PATH 后候选顺序与实际输出改变，绝对路径不变')
    },
    {
      id: 'expand', title: 'Task 7：变量展开与路径安全', targetMachine: machineId,
      docHtml: LAB10_DOC_SECTIONS['Task 7：变量展开与路径安全'],
      body: 'PowerShell 设 $env:WINLAB_ROOT，对照双引号/单引号与 ExpandEnvironmentVariables。Join-Path 拼 Report Files 并 Test-Path -LiteralPath。reg query 预置 ReportDirectory（REG_EXPAND_SZ），GetValue 原始与展开对照。',
      code: "$env:WINLAB_ROOT = 'C:\\WinLab-Env'\n\"$env:WINLAB_ROOT\\ToolsA\"\n'$env:WINLAB_ROOT\\ToolsA'\n[Environment]::ExpandEnvironmentVariables('%WINLAB_ROOT%\\ToolsA')\n$folder = Join-Path $env:WINLAB_ROOT 'Report Files'\nTest-Path -LiteralPath $folder\nreg query HKCU\\Software\\WinLab\\Env /v ReportDirectory\n$key = Get-Item 'HKCU:\\Software\\WinLab\\Env'; $key.GetValue('ReportDirectory', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); $key.GetValue('ReportDirectory')",
      check: envLab('expand', 'REG_EXPAND_SZ 原始引用保留，展开与空格路径正确')
    },
    {
      id: 'audit-acl', title: 'Task 8：从环境变量调查过渡到安全分析', targetMachine: machineId,
      docHtml: LAB10_DOC_SECTIONS['Task 8：从环境变量调查过渡到安全分析'],
      body: '盘点 PATH 目录是否存在，icacls 对照 ToolsA 与 System32。只读 sc.exe qc Winmgmt 看 BINARY_PATH_NAME/SERVICE_START_NAME。区分目录在 PATH、可写、程序实际搜索机制、运行身份四件事。',
      code: 'icacls "C:\\WinLab-Env\\ToolsA"\nicacls "%SystemRoot%\\System32"\nsc.exe qc Winmgmt',
      check: envLab('audit-acl', '教学目录 Users Modify，System32 只读，系统 Path 完好')
    },
    {
      id: 'review', title: 'Task 9：独立调查与清理', targetMachine: machineId,
      docHtml: LAB10_DOC_SECTIONS['Task 9：独立调查与清理'],
      body: '调查预置 WINLAB_AUDIT_TAG 与 AuditA/AuditB 候选：where.exe winlab-check.cmd、实际运行、绝对路径各跑一次、本窗口交换顺序再验证、子 CMD 继承。不得改系统 PATH。最后删除自己建的 WINLAB_PROFILE/WINLAB_PERSIST，保留预置变量。',
      code: "whoami /user\nreg query HKCU\\Environment /v WINLAB_AUDIT_TAG\n[Environment]::GetEnvironmentVariable('WINLAB_AUDIT_TAG','Process')\n[Environment]::GetEnvironmentVariable('WINLAB_AUDIT_TAG','User')\nwhere.exe winlab-check.cmd\nwinlab-check.cmd\n$oldPath = $env:Path; $env:Path = 'C:\\WinLab-Env\\AuditB;C:\\WinLab-Env\\AuditA;' + $oldPath\nwhere.exe winlab-check.cmd\nwinlab-check.cmd\n$env:Path = $oldPath\nC:\\WinLab-Env\\AuditA\\winlab-check.cmd\nC:\\WinLab-Env\\AuditB\\winlab-check.cmd\nicacls C:\\WinLab-Env\\AuditA\nicacls C:\\WinLab-Env\\AuditB\ncmd.exe /d /c \"set WINLAB_AUDIT_TAG\"\n[Environment]::SetEnvironmentVariable('WINLAB_PROFILE',$null,'User')\n[Environment]::SetEnvironmentVariable('WINLAB_PERSIST',$null,'User')",
      check: envLab('review', 'Audit 调查双顺序、绝对路径运行、清理完成且预置保留')
    }
  ]
});
