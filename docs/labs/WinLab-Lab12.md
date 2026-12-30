# Lab 12：Windows 系统信息

**标签：** Windows 基础、系统管理、信息收集

**建议时间：** 90–120 分钟

接手一台陌生的 Windows 计算机时，先不要急着运行安全扫描工具。你需要知道自己在哪台计算机上、使用什么账户、操作系统是什么版本，以及当前程序运行在怎样的环境中。即使两台计算机都显示 Windows Server 2025，它们的更新状态、安装选项和安全配置也可能不同。

本实验使用 Windows Server 2025 Desktop Experience（64 位）作为参考环境，主机名 SERVER01，普通账户 Alice 和独立管理员账户 LabAdmin。另有一台供最终调查使用的 WS01。所有查询均针对授权实验环境。以下输出为教学示例，不是实机采集记录；具体版本号、日期、语言、硬件容量以实验实例为准。

## Task 1：确认自己所在的计算机

打开命令提示符。假设你刚刚接手一个终端，甚至不知道它属于哪台机器。

```cmd
hostname
whoami
whoami /user
```

示例：

```text
SERVER01
server01\alice
```

`hostname` 返回计算机名称；`whoami` 返回当前安全上下文中的账户名称；`/user` 进一步显示用户 SID。计算机名称不是域名，账户名称也不代表当前进程已经提升。回顾 Lab 02 和 Lab 06：SID 与访问令牌才是分析身份和权限的基础。

在 PowerShell 中执行：

```powershell
Get-CimInstance -ClassName Win32_ComputerSystem |
    Select-Object Name, Domain, PartOfDomain, Workgroup
```

- `-ClassName`：指定 CIM 类，此处为计算机系统。
- `Select-Object`：选择需要展示的属性，不会修改原始对象。
- `Name`：计算机名称。
- `Domain`：加入域时通常为域名，未加入域时可返回工作组名称。
- `PartOfDomain`：是否加入域，应结合它解释 Domain 字段。
- `Workgroup`：工作组信息，域成员上不应将其当作域名。

示例：

```text
Name     Domain    PartOfDomain Workgroup
----     ------    ------------ ---------
SERVER01 WORKGROUP        False WORKGROUP
```

不要因为 `Domain` 一列有内容，就认定机器已经加入 Active Directory。

**动手任务：** 记录主机名、当前账户、用户 SID 和域成员状态。说明为什么只看 `%USERNAME%` 不足以确认身份。使用普通用户完成，不需要为了查询而提升权限。

## Task 2：认识 Windows 版本、版本号和内部版本号

按 Win+R，输入 `winver`，查看「关于 Windows」。再打开「设置 → 系统 → 关于」，查看 Windows 规格。不同系统版本的设置界面可能略有差异。

你会看到产品名称、版本以及 OS 内部版本等信息。Windows Server 2025 和 Windows 11 的某些发行版本可能共享相同的基础 Build，因此不能仅凭 Build 推断产品名称。

在 CMD 中执行：

```cmd
ver
systeminfo
```

`ver` 是 CMD 内置命令，显示 Windows 版本字符串；`systeminfo` 是独立工具，输出操作系统、硬件、启动时间、网络等信息。它可能需要较长时间，不同语言下字段名称也不同。

在 PowerShell 中查询结构化信息：

```powershell
Get-CimInstance Win32_OperatingSystem |
    Select-Object Caption, Version, BuildNumber, OSArchitecture, ProductType
```

示例：

```text
Caption        : Microsoft Windows Server 2025 Standard
Version        : 10.0.26100
BuildNumber    : 26100
OSArchitecture : 64-bit
ProductType    : 3
```

- Caption：产品显示名称。
- Version：操作系统版本字符串。10.0 并不等于产品一定是 Windows 10。
- BuildNumber：基础内部版本号，通常不包含累计更新修订号。
- OSArchitecture：操作系统架构描述。
- ProductType：1 表示工作站，2 表示域控制器，3 表示其他服务器。

接着查看注册表：

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' |
    Select-Object ProductName, EditionID, DisplayVersion, CurrentBuild, UBR, InstallationType
```

`UBR`（Update Build Revision）是更新修订号。将 CurrentBuild 与 UBR 组合可以得到类似 `26100.1234` 的内部版本表示。这里的 1234 仅为示例，并不表示某个实际补丁。

ProductName 等兼容性字段可能与实际营销名称不完全一致；DisplayVersion 在不同发行版本中也可能缺失。应结合 CIM、winver 和注册表判断。InstallationType 可帮助区分 Server Core 与带桌面体验的服务器安装。

**动手任务：** 写下产品名称、EditionID、基础 Build、UBR、安装类型。指出哪两个字段用于表示完整 Build，并说明为什么不能仅凭 10.0 判断产品。

## Task 3：区分操作系统、处理器和进程架构

打开「任务管理器 → 详细信息」，右击列标题，选择「选择列」，在支持的平台上启用体系结构或平台相关列。观察不同程序。并非每个 Windows 版本都提供完全相同的列。

在 64 位 Windows PowerShell 中执行：

```powershell
[Environment]::Is64BitOperatingSystem
[Environment]::Is64BitProcess
$env:PROCESSOR_ARCHITECTURE
$env:PROCESSOR_ARCHITEW6432
```

前两个属性分别回答操作系统和当前进程是否为 64 位。后两个是环境变量，可能缺失或被修改，不能作为唯一证据。

从 64 位 PowerShell 启动 32 位 Windows PowerShell（本实验限定 x64 Windows，且预置该组件）：

```powershell
& "$env:windir\SysWOW64\WindowsPowerShell\v1.0\powershell.exe" -NoProfile
```

- `&`：PowerShell 调用运算符，用于执行指定路径。
- `-NoProfile`：不加载 PowerShell 配置文件，减少实验干扰。

在新窗口或嵌套终端中再次执行两个布尔属性。预期操作系统仍为 True，进程为 False。执行 `exit` 返回原终端。

在 x64 Windows 上，System32 通常存放原生 64 位系统程序，SysWOW64 存放 32 位系统程序。32 位进程访问某些 System32 路径时会发生文件系统重定向；Sysnative 是供受支持的 32 位进程访问原生系统目录的虚拟别名，并不是普通物理目录。

结合 Lab 08：同一逻辑注册表路径也可能因 WOW64 视图不同而返回不同结果。

**动手任务：** 分别记录两个进程的架构。解释为什么在 64 位系统中运行的程序不一定是 64 位，以及为什么调查程序路径时要关注查询工具自身的架构。

## Task 4：了解硬件、虚拟化与资源信息

按 Win+R 输入 `msinfo32`，打开「系统信息」。在「系统摘要」中查看系统制造商、系统型号、处理器、BIOS 版本和已安装的物理内存。再打开「任务管理器 → 性能」，观察 CPU 与内存。

```powershell
Get-CimInstance Win32_ComputerSystem |
    Select-Object Manufacturer, Model, NumberOfLogicalProcessors, TotalPhysicalMemory
Get-CimInstance Win32_Processor |
    Select-Object Name, NumberOfCores, NumberOfLogicalProcessors, AddressWidth
Get-CimInstance Win32_BIOS |
    Select-Object Manufacturer, SMBIOSBIOSVersion
```

TotalPhysicalMemory 的单位为字节，可转换为 GiB：

```powershell
$cs = Get-CimInstance Win32_ComputerSystem
[math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
```

PowerShell 的 `1GB` 为 1024 的三次方字节；这里计算的是 GiB。CPU 核心数与逻辑处理器数不同，多插槽机器还可能返回多个处理器对象。虚拟机看到的 CPU 和内存是分配给客户机的资源，不等于物理宿主机资源。

制造商和型号可以提供虚拟化线索，但字符串并不是可靠的唯一证明。HypervisorPresent 也不能单独证明当前机器是虚拟机，因为物理 Windows 启用 Hyper-V 等功能时也可能报告存在 hypervisor。

**动手任务：** 记录 CPU、逻辑处理器数量和内存容量。指出哪些字段可以作为虚拟化线索，哪些结论还需要额外证据。

## Task 5：启动时间、时区与运行时间

```powershell
$os = Get-CimInstance Win32_OperatingSystem
$os | Select-Object LastBootUpTime, LocalDateTime, InstallDate
Get-Date
Get-TimeZone
(Get-Date) - $os.LastBootUpTime
```

- LastBootUpTime：操作系统报告的最近启动时间。
- LocalDateTime：目标系统报告的本地时间。
- InstallDate：操作系统安装相关时间，不一定是设备首次投入使用的时间。
- Get-TimeZone：当前时区配置。
- 最后一条表达式返回 TimeSpan，可查看 Days、Hours 或 TotalHours。

在任务管理器的 CPU 性能页查看运行时间，与查询结果比较。由于查询时刻、休眠、快速启动及计时语义不同，不应要求所有工具的显示值精确相等。

在「事件查看器 → Windows 日志 → 系统」中查看系统启动相关记录。使用 PowerShell 查询最近的 Kernel-General 12 号事件：

```powershell
Get-WinEvent -FilterHashtable @{
    LogName='System'; ProviderName='Microsoft-Windows-Kernel-General'; Id=12
} -MaxEvents 3 | Select-Object TimeCreated, Id, ProviderName
```

- `-FilterHashtable`：由日志服务按条件筛选事件。
- `LogName`：日志通道。
- `ProviderName`：事件提供程序；事件 ID 必须结合提供程序解释。
- `-MaxEvents`：限制返回数量。

如果日志已轮转或权限不足，可能无法获得对应记录。这不代表系统从未启动。调查时记录时区与采集时间，避免把 UTC 和本地时间混在一起。

**动手任务：** 记录最近启动时间、当前时区和估算运行时间，尝试寻找相应事件。若无法找到，记录原因而不是编造结果。

## Task 6：查看更新与补丁信息

打开「设置 → Windows 更新 → 更新历史记录」，观察质量更新、驱动更新等类别。服务器的具体界面可能不同。

```powershell
Get-HotFix | Select-Object HotFixID, Description, InstalledOn
Get-HotFix -Id KB0000000
```

第二条使用刻意不存在的示例编号，用于观察查询未命中的行为；不要将它当作真实 KB。`-Id` 按指定更新标识查询。

Get-HotFix 基于 Win32_QuickFixEngineering，主要返回该提供程序报告的 CBS 更新，并不是完整的软件和更新清单。InstalledOn 也可能为空。不能用缺少某个 KB 直接证明漏洞存在。

在提升后的 CMD 中执行只读查询：

```cmd
dism.exe /Online /Get-Packages /Format:Table
```

- `/Online`：查询正在运行的 Windows 映像，不是指联网。
- `/Get-Packages`：列出映像中的服务包。
- `/Format:Table`：以表格形式输出。

关注 Package Identity、State、Release Type 和 Install Time。DISM 的包记录和 KB 列表不是一一对应关系。累计更新可能替代较早更新；包处于 Install Pending 时也不能简单认为所有修复已生效。

本实验提供离线教学公告：产品 A 的某项假想缺陷只影响指定版本和组件，修复版本为公告中明确列出的 Build。它不是实际 CVE。学员需要先核实产品、Build、UBR、组件是否存在以及是否满足公告条件，再给出结论。

**动手任务：** 比较更新历史、Get-HotFix 与 DISM 的覆盖范围。对不存在的 KB 查询结果给出合理解释，并写出判断补丁适用性还需要哪些证据。

## Task 7：认识 CIM/WMI 查询方法

前面已经多次使用 Get-CimInstance。它不是专门的系统信息命令，而是访问管理信息的一种通用接口。CIM 定义管理对象的模型，WMI 是 Windows 的管理基础设施之一，提供程序负责返回具体系统信息。

```powershell
Get-CimClass -ClassName Win32_OperatingSystem
Get-CimInstance -ClassName Win32_OperatingSystem | Get-Member
Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType = 3' |
    Select-Object DeviceID, FileSystem, Size, FreeSpace
```

- Get-CimClass：查询类定义。
- Get-Member：查看返回对象的属性和方法。
- `-Filter`：使用 WQL 条件在提供程序查询阶段筛选。
- DriveType = 3：本地固定磁盘类型，不代表所有存储设备。

对照以下命令：

```powershell
Get-CimInstance Win32_LogicalDisk |
    Where-Object { $_.DriveType -eq 3 } |
    Select-Object DeviceID, FileSystem
```

后者先取得对象，再在 PowerShell 管道中筛选。两者在本实验静态数据中应得到相同的目标集合，但查询过程不同。

旧教程常用 `wmic`，该命令行工具已被弃用，并可能未安装；这不等于 WMI 基础设施被移除。优先使用 CIM cmdlet。远程查询还涉及传输协议、身份验证、防火墙和授权，本课仅进行本地查询。

**动手任务：** 自行使用 Get-Member 找出 Win32_LogicalDisk 的 FreeSpace 属性，查询固定磁盘剩余空间并转换为 GiB。解释过滤与显示字段选择的区别。

## Task 8：把信息整理为可复核的调查记录

单条命令输出通常不足以支撑安全判断。现在把前面收集的信息整理为结构化记录。

```powershell
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
[pscustomobject]@{
    CollectedAt = (Get-Date).ToString('o')
    Computer = $cs.Name
    Account = (whoami)
    Product = $os.Caption
    Build = "$($cv.CurrentBuild).$($cv.UBR)"
    OS64Bit = [Environment]::Is64BitOperatingSystem
    Process64Bit = [Environment]::Is64BitProcess
    DomainJoined = $cs.PartOfDomain
    LastBoot = $os.LastBootUpTime
} | Format-List
```

`[pscustomobject]` 创建一个自定义对象；`$()` 在字符串内计算表达式；`ToString('o')` 使用往返日期时间格式，保留时间偏移；Format-List 只改变显示方式。真实脚本还应检查缺失字段和查询错误，不能把空值拼接成看似有效的 Build。

若要保存记录，将自定义对象赋给变量 `$report`，再执行 `$report | Export-Csv -Path "$env:TEMP\winlab-system.csv" -NoTypeInformation -Encoding UTF8`。不要把 Format-List 的输出交给 Export-Csv，否则导出的是格式化对象而不是原始数据。

在普通用户与提升终端中重复调查。操作系统版本不会因提升改变，但某些数据源的可访问性可能变化。访问失败、字段为空和查询成功但没有匹配项应分别记录。

**动手任务：** 输出一份记录，至少包含采集时间、主机、账户、产品、完整 Build、系统及进程架构、域状态和启动时间。为每项注明数据来源。

## Task 9：独立调查一台陌生计算机

切换至 WS01。该机器的产品、更新状态、架构和域状态不在题面中公布。不要沿用 SERVER01 的结论。

你需要提交：

1. 主机名、当前账户和用户 SID。
2. 操作系统产品、版本、完整 Build 和安装类型。
3. 系统架构与当前进程架构。
4. 域成员状态及判断依据。
5. CPU、逻辑处理器、内存及固定磁盘剩余空间。
6. 最近启动时间、时区和采集时间。
7. 更新信息及其数据源的局限性。
8. 对离线教学公告给出「适用」「不适用」或「证据不足」结论，并说明理由。

不要求使用固定命令组合。可以通过图形工具、CMD 和 PowerShell 相互核实。至少选择两项信息进行交叉验证。不要因为权限不足而自行更改系统安全设置，也不要把未验证的猜测写成事实。

### 课后思考

- 两台机器 Build 相同但 ProductType 不同，能否认定它们适用完全相同的更新？
- 为什么 32 位进程可能看不到 64 位视图中的某些配置？
- 某个 KB 不在 Get-HotFix 输出中，有哪些可能原因？
- 为什么运行时间不能直接用来判断系统是否完成了所有更新？

---

## 开发者附录（不展示给学员）

本教案先定义真实 Windows 的教学行为，不假定当前 WinLab 已经实现这些能力。以下为待实现或核对的模拟契约，不是代码修改记录。

### 环境与数据模型

SERVER01 和 WS01 必须拥有独立的 Machine 状态。SERVER01 为 x64 Windows Server 2025 Standard Desktop Experience、工作组成员；WS01 可设为不同产品及更新状态。产品名、EditionID、ProductType、InstallationType、Build 和 UBR 应来自同一版本配置对象，并符合所选产品实际组合。不要用示例修订号冒充真实补丁数据。

每台机器维护硬件资源、系统时区、安装时间、启动时间、磁盘容量、域成员状态及更新记录。运行时间由模拟时钟和启动状态计算。进程架构和账户来自实际进程对象及令牌；环境变量可变但不能反向改变这些事实。

更新模型区分 CBS 包、KB 投影、安装状态、替代关系及历史记录。教学公告使用明确虚构的标识与适用条件。若实现重启，待处理更新的状态转换必须由统一更新模型驱动。

### 工具投影

winver、设置、msinfo32、任务管理器、systeminfo、ver、注册表及 CIM 查询共享 Machine 状态。Get-HotFix 只展示对应提供程序的更新投影；DISM 展示包投影。CIM 查询应返回结构化对象，支持本课所需的 Select-Object、Where-Object、Get-Member 和过滤条件。不得为每条命令单独保存固定文本。

事件记录应由模拟启动行为生成，带提供程序、事件 ID 和时间。日志缺失与权限拒绝必须是不同状态。DISM 查询按实验授权策略检查提升状态；普通 CIM 查询不应一律要求管理员。

### 验收条件

| 验收项 | 正向与负向验证 |
|---|---|
| 主机隔离 | 切换 WS01 后所有查询指向 WS01，不泄漏 SERVER01 数据 |
| 身份 | 修改 USERNAME 不改变 whoami 和 SID |
| 版本 | GUI、CIM、注册表的基础 Build 一致，UBR 独立存在 |
| 架构 | x64 系统启动 x86 进程后 OS64Bit 不变、Process64Bit 改变 |
| 域状态 | 工作组名称非空时 PartOfDomain 仍为 False |
| 硬件 | 修改模拟内存后 GUI 与 CIM 同步，单位转换正确 |
| 时钟 | 推进模拟时钟后运行时间增加，重启后重新计算 |
| 更新 | 缺少被替代 KB 不自动判定未修复；待处理包不冒充已生效 |
| 授权 | 普通用户的受限查询返回明确拒绝，不能返回伪造空列表 |
| CIM | 筛选无匹配项返回空集合，非法类或语法返回错误 |
| 事件 | 启动事件来自实际模拟行为，清除日志后不凭空重建 |
| 独立任务 | 根据实例状态核对学员答案，允许多种查询路径 |

检查规则应读取真实模拟状态及必要的任务提交证据，而不是只判断是否打开过某个窗口或输入过指定命令。调查任务的结论应允许证据不足，并要求理由；不要把固定命令历史当作唯一通过条件。

### 验证状态

本文为教学设计，未在真实 Windows 或 WinLab 中执行。具体 GUI 字段、版本组合、事件可用性及权限行为需在目标镜像上验收后发布。
