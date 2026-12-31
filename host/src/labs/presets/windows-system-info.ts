import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB12_DOC_SECTIONS } from '../generated/lab12Doc';

/**
 * Lab 12：Windows 系统信息 (docs/labs/WinLab-Lab12.md, adapted to the
 * single WS01 workstation: Windows 11 Pro, workgroup, labadmin).
 * winver / Settings About / msinfo32 / systeminfo / Get-ComputerInfo /
 * CIM / CurrentVersion registry are projections of one machine info
 * model. Checks read machine.systemInfoLab.
 */
const machineId = 'ws-01';

function infoLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'local-sam', handler: 'machine.systemInfoLab',
    parameters: { machineId, mode },
    label
  };
}

export const WINDOWS_SYSTEM_INFO_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-system-info',
  title: 'Lab 12：Windows 系统信息',
  summary: '接手陌生机器先确认：哪台机器、什么账户、什么产品与 Build、域成员状态、硬件与更新。GUI、systeminfo、Get-ComputerInfo、CIM、注册表是同一状态的不同投影，交叉验证而不是背命令。教案中的「练习/思考」为自查、不计分，验收以各 task 的真实落点为准。',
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
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '预置本地管理员（本课主体）' },
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '预置普通本地用户' },
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '预置标准用户' }
  ],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    {
      id: 'identity', title: 'Task 1：确认自己所在的计算机', targetMachine: machineId,
      docHtml: LAB12_DOC_SECTIONS['Task 1：确认自己所在的计算机'],
      body: 'CMD 执行 hostname、whoami、whoami /user。PowerShell 查 Win32_ComputerSystem 的 Name/Domain/PartOfDomain/Workgroup：Domain 显示 WORKGROUP 不等于已加入 AD，结合 PartOfDomain 判断。%USERNAME% 只是字符串，不是令牌。',
      code: 'hostname\nwhoami\nwhoami /user\nGet-CimInstance -ClassName Win32_ComputerSystem | Select-Object Name, Domain, PartOfDomain, Workgroup',
      check: infoLab('identity', 'WS01 身份确认，工作组 PartOfDomain=False')
    },
    {
      id: 'version', title: 'Task 2：认识 Windows 版本、版本号和内部版本号', targetMachine: machineId,
      docHtml: LAB12_DOC_SECTIONS['Task 2：认识 Windows 版本、版本号和内部版本号'],
      body: 'Win+R 输入 winver 看关于 Windows；CMD 执行 ver 与 systeminfo（OS Name/OS Version 只到基础 Build）。PowerShell 查 Win32_OperatingSystem 与注册表 CurrentVersion 的 ProductName/EditionID/DisplayVersion/CurrentBuild/UBR/InstallationType，完整 Build = CurrentBuild.UBR。10.0 不等于 Windows 10。',
      code: "ver\nsysteminfo\nGet-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture, ProductType\nGet-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' | Select-Object ProductName, EditionID, DisplayVersion, CurrentBuild, UBR, InstallationType\nGet-ComputerInfo -Property WindowsProductName, WindowsEditionId, WindowsVersion, OsBuildNumber, OsArchitecture",
      check: infoLab('version', 'GUI/systeminfo/CIM/注册表版本一致，完整 Build=CurrentBuild.UBR')
    },
    {
      id: 'arch', title: 'Task 3：区分操作系统、处理器和进程架构', targetMachine: machineId,
      docHtml: LAB12_DOC_SECTIONS['Task 3：区分操作系统、处理器和进程架构'],
      body: '64 位 PowerShell 查 Is64BitOperatingSystem/Is64BitProcess 与 PROCESSOR_ARCHITECTURE。再从 SysWOW64 启动 32 位 PowerShell 重查：系统仍 True，进程变 False，PROCESSOR_ARCHITEW6432=AMD64。exit 返回。System32 是原生 64 位，SysWOW64 是 32 位。',
      code: '[Environment]::Is64BitOperatingSystem\n[Environment]::Is64BitProcess\n$env:PROCESSOR_ARCHITECTURE\n& "$env:windir\\SysWOW64\\WindowsPowerShell\\v1.0\\powershell.exe" -NoProfile\n[Environment]::Is64BitOperatingSystem\n[Environment]::Is64BitProcess\n$env:PROCESSOR_ARCHITECTURE\n$env:PROCESSOR_ARCHITEW6432\nexit',
      check: infoLab('arch', 'x64 系统上 32 位进程 Is64BitProcess=False')
    },
    {
      id: 'hardware', title: 'Task 4：了解硬件、虚拟化与资源信息', targetMachine: machineId,
      docHtml: LAB12_DOC_SECTIONS['Task 4：了解硬件、虚拟化与资源信息'],
      body: 'Win+R 输入 msinfo32 看系统摘要（制造商/型号/处理器/BIOS/内存）。PowerShell 查 Win32_ComputerSystem、Win32_Processor、Win32_BIOS，TotalPhysicalMemory 字节换算 GiB。虚拟机看到的是分配资源；HypervisorPresent 不能单独证明是虚拟机。',
      code: 'msinfo32\nGet-CimInstance Win32_ComputerSystem | Select-Object Manufacturer, Model, NumberOfLogicalProcessors, TotalPhysicalMemory, HypervisorPresent\nGet-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors, AddressWidth\nGet-CimInstance Win32_BIOS | Select-Object Manufacturer, SMBIOSBIOSVersion\n$cs = Get-CimInstance Win32_ComputerSystem\n[math]::Round($cs.TotalPhysicalMemory / 1GB, 2)',
      check: infoLab('hardware', 'msinfo32/CIM 硬件一致，内存单位换算正确')
    },
    {
      id: 'boot-time', title: 'Task 5：启动时间、时区与运行时间', targetMachine: machineId,
      docHtml: LAB12_DOC_SECTIONS['Task 5：启动时间、时区与运行时间'],
      body: '查 Win32_OperatingSystem 的 LastBootUpTime/LocalDateTime/InstallDate，Get-Date、Get-TimeZone，算运行时间。再查 System 日志 Kernel-General 12 号事件（操作系统启动）。记录时区与采集时间，UTC 与本地时间不要混。',
      code: "$os = Get-CimInstance Win32_OperatingSystem\n$os | Select-Object LastBootUpTime, LocalDateTime, InstallDate\nGet-Date\nGet-TimeZone\n(Get-Date) - $os.LastBootUpTime\nGet-WinEvent -FilterHashtable @{ LogName='System'; ProviderName='Microsoft-Windows-Kernel-General'; Id=12 } -MaxEvents 3 | Select-Object TimeCreated, Id, ProviderName",
      check: infoLab('boot-time', '启动时间/时区/运行时间与 Kernel-General 12 事件核对')
    },
    {
      id: 'updates', title: 'Task 6：查看更新与补丁信息', targetMachine: machineId,
      docHtml: LAB12_DOC_SECTIONS['Task 6：查看更新与补丁信息'],
      body: 'Get-HotFix 只返回 CBS 提供的更新，不是完整清单；查不存在的 KB0000000 观察未命中行为，缺少某 KB 不能证明漏洞存在。提升 CMD 执行 dism /Online /Get-Packages 看包状态，包与 KB 不是一一对应，Install Pending 不等于已生效。',
      code: 'Get-HotFix | Select-Object HotFixID, Description, InstalledOn\nGet-HotFix -Id KB0000000\ndism.exe /Online /Get-Packages /Format:Table',
      check: infoLab('updates', 'Get-HotFix CBS 投影与 DISM 包列表区分，未命中 KB 正确处理')
    },
    {
      id: 'cim', title: 'Task 7：认识 CIM/WMI 查询方法', targetMachine: machineId,
      docHtml: LAB12_DOC_SECTIONS['Task 7：认识 CIM/WMI 查询方法'],
      body: 'Get-CimClass 看类定义，Get-Member 看对象属性。Win32_LogicalDisk 用 -Filter \'DriveType = 3\' 在提供程序阶段筛选固定磁盘，对照 Where-Object 管道筛选。wmic 已弃用，优先 CIM cmdlet。',
      code: "Get-CimClass -ClassName Win32_OperatingSystem\nGet-CimClass -ClassName Win32_LogicalDisk\nGet-CimInstance -ClassName Win32_OperatingSystem | Get-Member\nGet-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType = 3' | Select-Object DeviceID, FileSystem, Size, FreeSpace\nGet-CimInstance Win32_LogicalDisk | Where-Object { $_.DriveType -eq 3 } | Select-Object DeviceID, FileSystem",
      check: infoLab('cim', 'CIM 类定义与 DriveType=3 过滤查询完成')
    },
    {
      id: 'report', title: 'Task 8：把信息整理为可复核的调查记录', targetMachine: machineId,
      docHtml: LAB12_DOC_SECTIONS['Task 8：把信息整理为可复核的调查记录'],
      body: '把采集时间、主机、账户、产品、完整 Build、架构、域状态、启动时间整理为结构化对象，导出到用户目录 winlab-system.csv。不要把 Format-List 输出交给 Export-Csv。注明每项数据来源。',
      code: "$os = Get-CimInstance Win32_OperatingSystem\n$cs = Get-CimInstance Win32_ComputerSystem\n$cv = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'\n$report = [pscustomobject]@{ CollectedAt = (Get-Date).ToString('o'); Computer = $cs.Name; Account = (whoami); Product = $os.Caption; Build = \"$($cv.CurrentBuild).$($cv.UBR)\"; OS64Bit = [Environment]::Is64BitOperatingSystem; Process64Bit = [Environment]::Is64BitProcess; DomainJoined = $cs.PartOfDomain; LastBoot = $os.LastBootUpTime; Source = 'CIM+Registry' }\n$report | Format-List\n$report | Export-Csv -Path \"$env:USERPROFILE\\winlab-system.csv\" -NoTypeInformation -Encoding UTF8\nGet-Content \"$env:USERPROFILE\\winlab-system.csv\"",
      check: infoLab('report', '结构化调查记录导出且与真实状态一致')
    },
    {
      id: 'review', title: 'Task 9：独立调查与交叉验证', targetMachine: machineId,
      docHtml: LAB12_DOC_SECTIONS['Task 9：独立调查与交叉验证'],
      body: '合上前面记录独立重查：至少两种数据源交叉验证，导出 winlab-review.csv（主机/账户/产品/完整 Build/域状态/时区/启动时间/磁盘剩余/更新数量）。教学公告：假想缺陷只影响 Windows Server 且 Build<26100.2000，先核实本机产品与 Build 再下结论，并把结论（适用/不适用+产品+完整 Build）写入 C:\\Users\\labadmin\\lab12-answers.txt 的 T9 行。',
      code: "hostname\nwhoami /user\nsysteminfo\nGet-ComputerInfo -Property CsName, WindowsProductName, OsBuildNumber, CsPartOfDomain, TimeZone, OsLastBootUpTime\nGet-HotFix | Select-Object HotFixID, Description\n$disk = Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType = 3' | Select-Object -First 1\n$review = [pscustomobject]@{ Computer = (hostname); Account = (whoami); Product = (Get-CimInstance Win32_OperatingSystem).Caption; Build = \"$((Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion').CurrentBuild).$((Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion').UBR)\"; DomainJoined = (Get-CimInstance Win32_ComputerSystem).PartOfDomain; TimeZone = (Get-TimeZone).Id; LastBoot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime; DiskFreeGB = [math]::Round($disk.FreeSpace / 1GB, 2); HotFixCount = @(Get-HotFix).Count }\n$review | Export-Csv -Path \"$env:USERPROFILE\\winlab-review.csv\" -NoTypeInformation -Encoding UTF8\nGet-Content \"$env:USERPROFILE\\winlab-review.csv\"\necho T9 <适用/不适用> <产品> <完整Build> >> C:\\Users\\labadmin\\lab12-answers.txt",
      check: infoLab('review', '独立调查交叉验证完成，review 记录与状态一致')
    }
  ]
});
