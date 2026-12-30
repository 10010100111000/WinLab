# Lab 11：Windows 软件安装

**建议用时：90–120 分钟**  
**前置课程：** Lab 03 文件系统、Lab 04 文件访问权限、Lab 05 进程、Lab 06 UAC、Lab 07 服务、Lab 08 注册表、Lab 10 环境变量。

一台计算机上安装了某个软件，究竟意味着什么？如果把程序目录复制到另一台计算机，它还能正常运行吗？为什么有的软件安装时需要管理员批准，而有的软件不需要？本课通过安装、调查和卸载两个教学软件回答这些问题。

## 实验环境

使用 Windows Server 2025（桌面体验，64 位）独立工作组计算机 SERVER01，Windows PowerShell 5.1。Alice 是普通用户，LabAdmin 是启用管理员审批模式的管理员。所有操作限于可恢复的教学快照，不使用生产软件或联网下载。

实验镜像需要预置两个无害教学安装包：`C:\WinLab\Packages\ReportViewer-x64.msi` 和 `C:\WinLab\Packages\NoteViewer-Setup.exe`。它们是待实现的教学素材，不是 Windows 自带文件。ReportViewer 1.2.0 为按计算机安装的 x64 MSI，NoteViewer 2.0.0 为按用户安装的 EXE；两者只显示版本和当前用户名，不创建服务、不联网、不处理真实数据。安装包的签名状态由实际素材决定，不能预设为有效。开发者附录给出安装契约。

以下输出均为教学示例，路径和产品名称按实验契约设计；PID、时间、哈希和 MSI 产品 GUID 以实际环境为准。不要在自己的计算机上随意卸载软件。

## Task 1：安装软件究竟改变了什么？

打开「文件资源管理器」，进入 `C:\WinLab\Packages`。在「查看 → 显示 → 文件扩展名」中启用扩展名显示。观察两个安装包的扩展名。

MSI 是 Windows Installer 使用的安装数据库格式，其中可以描述文件、组件、功能、注册表配置及安装操作。EXE 是可执行文件格式，安装程序可以自行完成安装，也可能调用 Windows Installer。扩展名本身不能告诉你安装程序是否可信、是否需要提升权限或是否会安装服务。

先记录安装前的状态。在普通 PowerShell 中执行：

```powershell
Test-Path 'C:\Program Files\WinLab\ReportViewer'
Test-Path "$env:LOCALAPPDATA\WinLab\NoteViewer"
```

预期均为 `False`。`Test-Path` 检查指定路径是否存在；这里第二条使用当前进程的 LOCALAPPDATA 环境变量。注意访问受限时不能只凭一个 False 就断定对象不存在，应结合错误和访问上下文判断。

再打开「控制面板 → 程序 → 程序和功能」，查看已安装程序列表。两个教学产品此时均不应出现。

安装通常涉及多个对象：程序文件、配置、快捷方式、卸载注册信息，有时还有服务、驱动或计划任务。并不是每个软件都包含所有这些对象。便携程序甚至可能没有传统安装过程。

**动手检查：** 记录两个预期目录和程序列表的初始状态。为什么只看到一个安装包不能证明软件已经安装？

## Task 2：检查安装包的属性、哈希和签名

在安装包上右键选择「属性」，查看「常规」「详细信息」以及存在时的「数字签名」选项卡。注意 MSI 与 EXE 的属性页不一定相同；没有数字签名选项卡也不是完整的信任判断。

```powershell
$pkg = 'C:\WinLab\Packages\ReportViewer-x64.msi'
Get-Item -LiteralPath $pkg | Select-Object Name,Length,LastWriteTime
Get-FileHash -LiteralPath $pkg -Algorithm SHA256
Get-AuthenticodeSignature -LiteralPath $pkg | Format-List Status,StatusMessage,SignerCertificate
```

参数说明：

- `-LiteralPath`：按字面路径处理，不把方括号等字符当作通配符。
- `-Algorithm SHA256`：计算文件默认数据流的 SHA-256 哈希。
- `Select-Object`：选择输出属性；Length 的单位是字节。
- `Format-List`：以列表形式显示属性，不改变原始对象。

哈希用于比较文件内容是否与可信参考值一致；如果没有可信参考值，一个哈希字符串不能证明安全。数字签名用于检查签名及其信任状态。`Valid` 表示在当前验证条件下签名有效，不代表软件不存在漏洞；`NotSigned` 表示未签名，也不自动意味着恶意。

对 NoteViewer 安装包重复检查。记录实际 Status，不要把教学软件的名称当成发布者身份。安装包的签名与安装后程序文件的签名也需要分别检查。

**思考：** 如果两份文件名称相同而哈希不同，可以断言其中一份恶意吗？不能；它们可能是不同版本、重新打包或不同构建，需要进一步核实来源。

## Task 3：使用图形界面完成按用户安装

确认当前账户：

```cmd
whoami
```

预期 `server01\alice`。双击 NoteViewer-Setup.exe，按向导完成安装。实验安装器使用 asInvoker 清单，只写 Alice 有权修改的目录和注册表，不请求管理员权限。

打开「文件资源管理器」，在地址栏输入 `%LOCALAPPDATA%\WinLab\NoteViewer`。观察 `NoteViewer.exe`。从开始菜单启动 NoteViewer，记录程序显示的版本与用户名。

```powershell
Get-Item "$env:LOCALAPPDATA\WinLab\NoteViewer\NoteViewer.exe" |
    Select-Object FullName,Length,@{Name='FileVersion';Expression={$_.VersionInfo.FileVersion}}
```

`VersionInfo.FileVersion` 来自文件版本资源，可能缺失，也可能与产品版本不同。这里的计算属性只是为输出列命名。

打开注册表编辑器（`regedit`），导航到：

```text
HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Uninstall
```

查找教学产品的卸载项 `WinLab.NoteViewer`。不要修改其他项。

```cmd
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\WinLab.NoteViewer"
```

示例：

```text
DisplayName       REG_SZ    WinLab NoteViewer
DisplayVersion    REG_SZ    2.0.0
InstallLocation   REG_SZ    C:\Users\Alice\AppData\Local\WinLab\NoteViewer
```

这些值是安装器登记的信息，不是 Windows 自动验证的事实。InstallLocation 可能缺失或过时。

切换到 LabAdmin 的独立登录会话，查询相同 HKCU 路径。预期不存在 NoteViewer 的卸载项。切换用户并不会把 Alice 的 HKCU 变成全局配置；回忆 Lab 08 中 HKCU 与用户 SID 的关系。

**动手检查：** 说明 NoteViewer 的安装范围，并给出文件路径和注册表范围两项证据。按用户安装不等于软件绝对不能被其他账户访问，实际访问仍由文件 ACL 等机制决定。

## Task 4：使用 Windows Installer 安装 MSI

返回 Alice 的会话。先在普通命令提示符中尝试启动 MSI 安装向导，观察计算机级安装的授权提示。如果出现管理员凭据提示，取消；不要反复输入密码。随后切换到 LabAdmin 的会话，通过「以管理员身份运行」打开命令提示符。

先创建日志目录（实验预置 C:\WinLab\Logs 供管理员使用），执行：

```cmd
msiexec.exe /i "C:\WinLab\Packages\ReportViewer-x64.msi" /L*v "C:\WinLab\Logs\ReportViewer-install.log"
echo %ERRORLEVEL%
```

- `/i`：安装或配置指定 MSI 产品。
- `/L*v`：启用常规类别及详细日志；星号选择常规日志类别，v 添加 verbose 信息。
- `/x`：卸载指定 MSI 产品，本任务暂不使用。

在安装向导中接受教学包的默认路径。等待安装完成后再读取退出代码。0 通常表示成功，3010 表示成功但需要重新启动，1603 表示安装过程中发生严重错误；具体原因需要结合日志判断。实验包设计为无需重启。

```powershell
Get-Content 'C:\WinLab\Logs\ReportViewer-install.log' -Tail 30
Get-Service -Name msiserver
```

`-Tail 30` 读取文件末尾 30 行。Windows Installer 服务的服务名为 `msiserver`，它可以按需启动并在空闲时停止；安装完成后查询到 Stopped 并不说明安装失败。安装客户端与服务端执行上下文可能不同，不应推断所有 MSI 操作都以 SYSTEM 执行。

MSI 的安装范围由包设计、安装属性及系统策略共同决定。不是所有 MSI 都必须以管理员身份安装，也不是所有 EXE 都能以普通用户安装。本实验的 ReportViewer 明确采用计算机级安装。

**动手检查：** 在「控制面板 → 程序 → 程序和功能」找到 ReportViewer，确认版本，再检查 `C:\Program Files\WinLab\ReportViewer\ReportViewer.exe`。如果安装失败，保留日志并调查，不要通过关闭 UAC 或修改系统安全策略来解决。

## Task 5：安装权限与运行权限是两回事

切回 Alice 的普通会话。从资源管理器打开 ReportViewer.exe。软件虽然由管理员安装，但当前启动的程序应以 Alice 的身份运行。

```powershell
$p = Get-CimInstance Win32_Process -Filter "Name='ReportViewer.exe'" | Select-Object -First 1
$p | Select-Object ProcessId,ExecutablePath,CommandLine
Invoke-CimMethod -InputObject $p -MethodName GetOwner
```

- `-Filter`：WQL 查询条件，在 CIM 提供程序端筛选。
- `-First 1`：本实验只启动一个实例；真实调查中应按 PID 确认目标，而不是任意取第一个。
- `GetOwner`：查询进程运行账户；检查 ReturnValue 是否为 0，再读取 Domain 和 User。

预期 Domain 为 SERVER01、User 为 Alice。路径和命令行是否可读取决于调用者权限与提供程序行为。

接着查询目录权限：

```cmd
icacls "C:\Program Files\WinLab\ReportViewer"
icacls "%LOCALAPPDATA%\WinLab\NoteViewer"
```

关注 `(RX)`（读取和执行）、`(M)`（修改）、`(F)`（完全控制）、`(I)`（继承 ACE）。不要把单个 ACE 当成完整有效权限结论，需要结合令牌、继承和其他 ACE。

在两个目录分别尝试创建无害文件 `permission-test.txt`：

```powershell
New-Item -ItemType File -Path 'C:\Program Files\WinLab\ReportViewer\permission-test.txt' -ErrorAction Stop
New-Item -ItemType File -Path "$env:LOCALAPPDATA\WinLab\NoteViewer\permission-test.txt" -ErrorAction Stop
```

在预设 ACL 下第一条拒绝访问，第二条成功。若结果不同，先调查 ACL 和当前令牌，不要擅自修复权限。删除成功创建的测试文件。

**思考：** 管理员安装的软件为什么能由普通用户启动？因为读取、执行和修改是不同的访问权，程序启动时使用的令牌也不由安装者身份决定。

## Task 6：枚举已安装软件，而不是只看控制面板

传统桌面软件经常在 Uninstall 注册表分支登记信息。打开 64 位 PowerShell，查询三个常见位置：

```powershell
$paths = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
Get-ItemProperty -Path $paths -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -like 'WinLab*' } |
    Select-Object DisplayName,DisplayVersion,Publisher,InstallLocation,PSPath
```

- `Get-ItemProperty`：读取注册表键的值。
- `-like`：使用通配符比较字符串。
- `-ErrorAction SilentlyContinue`：不显示非终止错误；这里只用于允许某个枚举分支不存在。正式调查应记录访问错误，不能把查询失败当成没有软件。
- `PSPath`：保留记录来源，便于判断用户范围和注册表视图。

示例：

| DisplayName | DisplayVersion | 来源 |
|---|---|---|
| WinLab ReportViewer | 1.2.0 | HKLM 64 位视图 |
| WinLab NoteViewer | 2.0.0 | Alice 的 HKCU |

32 位程序可能在不同注册表视图登记信息，回忆 Lab 08。不要把所有 HKCU 键都理解为重定向键。

这个方法不能覆盖所有软件：便携程序、未登记的应用、其他用户的配置以及 MSIX/AppX 应用可能需要其他调查方法。支持 AppX 模块的系统可以使用 `Get-AppxPackage` 查询当前用户的包，但它与传统 Uninstall 记录不是同一套清单。

不要将 `Get-CimInstance Win32_Product` 当作日常软件枚举命令。它主要针对 MSI 产品，并可能触发 Windows Installer 一致性检查或重新配置，产生额外开销和系统变化。

**动手检查：** 分别使用 Alice 和 LabAdmin 查询清单，解释为什么 HKLM 产品仍然存在，而 HKCU 产品记录不同。

## Task 7：版本、文件和运行状态的交叉核实

安全调查不能只依赖 DisplayVersion。对 ReportViewer 收集以下信息：

```powershell
$f = Get-Item 'C:\Program Files\WinLab\ReportViewer\ReportViewer.exe'
$f.VersionInfo | Select-Object FileVersion,ProductVersion,CompanyName,OriginalFilename
Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256
Get-AuthenticodeSignature -LiteralPath $f.FullName | Select-Object Status,StatusMessage
```

再从 Task 5 的进程查询中记录实际映像路径。比较卸载项、文件版本资源、运行进程与安装日志。

不同来源的版本字段可能不一致：安装包版本、产品版本和单个组件的文件版本可以采用不同编号规则。文件可能被更新、替换或移动，注册表记录可能未同步。出现差异时记录差异，不要直接判定恶意。

假设某公告称某软件 1.2.0 受影响，仅凭显示版本还不能证明当前系统可利用。需要核对厂商、产品、组件、补丁、配置、暴露面和公告的适用条件。本实验使用虚构产品，不存在需要查找的真实 CVE。

**练习：** 写出一条有证据边界的调查结论，例如“HKLM 登记版本为 1.2.0，运行映像位于指定目录；文件版本与签名状态已记录，尚未验证任何漏洞适用性。”

## Task 8：卸载、日志与残留文件

关闭两个教学程序。先在 Alice 会话中打开「控制面板 → 程序 → 程序和功能」，选择 WinLab NoteViewer，执行卸载。实验包保留 Alice 创建的用户笔记目录，但删除程序文件和卸载记录。

ReportViewer 使用 MSI 卸载。切换到提升的 LabAdmin 命令提示符，执行：

```cmd
msiexec.exe /x "C:\WinLab\Packages\ReportViewer-x64.msi" /L*v "C:\WinLab\Logs\ReportViewer-uninstall.log"
echo %ERRORLEVEL%
```

这里使用原始 MSI 包定位产品；实际环境也可以使用确认过的 ProductCode。不要复制未知卸载命令直接执行，不要对其他产品进行操作。

在 PowerShell 中检查安装事件：

```powershell
Get-WinEvent -FilterHashtable @{
    LogName='Application'
    ProviderName='MsiInstaller'
    StartTime=(Get-Date).AddHours(-2)
} | Select-Object TimeCreated,Id,LevelDisplayName,Message
```

- `LogName`：应用程序日志。
- `ProviderName`：筛选 Windows Installer 事件提供程序。
- `StartTime`：限制查询时间范围。

图形界面路径为「事件查看器 → Windows 日志 → 应用程序」，选择「筛选当前日志」，按事件来源 MsiInstaller 筛选。事件 ID 和消息取决于安装行为及系统版本，不要求固定事件编号。EXE 安装器不一定产生 MsiInstaller 事件。日志缺失也不等于没有安装行为。

再次检查文件、卸载记录和运行进程。卸载不保证删除用户数据、日志、缓存或所有历史痕迹；残留目录也不证明软件仍然安装。直接删除程序目录不是正常卸载方式。

## Task 9：独立软件调查

恢复到专用调查快照。该快照预置两个教学产品，其中一个正在运行，另有一个仅包含用户数据的历史目录。不要直接执行安装或卸载程序。

请独立完成以下工作：

1. 确认当前用户和 PowerShell 位数（`[Environment]::Is64BitProcess`）。
2. 找到计算机级和当前用户级的教学产品记录，记录来源。
3. 核实每个产品的程序路径、文件版本、哈希和签名状态。
4. 找到正在运行的教学程序，记录 PID、映像路径和运行账户。
5. 检查程序目录的访问权限，说明普通用户是否具有修改权限；不要修改程序文件。
6. 区分历史用户数据目录与当前已安装产品，说明依据及不确定性。

提交调查表：产品、登记版本、登记范围、实际映像路径、文件版本、运行身份、目录权限、证据限制。未运行的产品不填写虚构 PID；无法读取的字段标记为无法确认。

完成标准不是找到某个漏洞，而是能够用多个来源说明软件的安装与运行状态，并区分事实、推断和未验证事项。

---

## 开发者附录（不向学员展示）

### 教学素材与状态契约

- 两个安装器必须是真实可交互的模拟对象或可执行教学素材，不能仅在终端返回安装成功。ReportViewer 按计算机安装，NoteViewer 按 Alice 安装；安装文件、版本资源、卸载记录和快捷方式来自同一安装事务。
- ReportViewer 的安装目录只允许预设管理员和 SYSTEM 修改，普通用户可读取执行。NoteViewer 目录允许 Alice 修改。安装器本身不得包含真实漏洞、外部下载、持久化服务或真实凭据。
- MSI ProductCode 使用固定且有效的实验 GUID，由实现方生成并登记；不得在教学正文虚构实际 GUID。签名状态必须与模拟信任模型或实际文件一致。
- 调查快照独立于前八个 Task 的卸载状态，提供可验证的历史数据目录、运行实例和完整安装记录。

### 底层模拟能力

安装产品记录应区分安装范围、用户 SID、产品标识、版本、组件文件、安装状态和卸载行为。注册表视图与 HKCU 解析沿用 Lab 08；文件权限沿用 Lab 04；进程创建沿用 Lab 05；提升流程沿用 Lab 06；Windows Installer 服务状态沿用 Lab 07。不要创建彼此不一致的 GUI、CMD 和 PowerShell 专用数据副本。

安装事务至少包含授权检查、文件创建、注册信息写入、快捷方式更新、退出代码和日志；失败或取消不得留下虚假的成功记录。模拟日志应由实际状态变化生成。卸载应按产品标识和用户范围定位对象，保留契约规定的用户数据。文件哈希应基于实际模拟文件内容；版本资源和签名状态不得从文件名猜测。

### 验收条件

| 验收项 | 正向结果 | 负向或边界结果 |
|---|---|---|
| 用户级安装 | Alice 的文件与 HKCU 记录存在 | LabAdmin 的 HKCU 不出现该记录 |
| 计算机级安装 | 提升后安装成功，HKLM 记录可查询 | 取消授权后无成功记录或安装文件 |
| 安装日志 | 成功操作产生对应日志 | 失败操作不得生成虚假成功结果 |
| 运行身份 | Alice 启动 ReportViewer 使用 Alice 令牌 | 不因管理员安装而自动获得管理员令牌 |
| 文件访问 | Alice 可执行计算机级程序 | Alice 无权在受保护目录创建测试文件 |
| 用户目录 | Alice 可创建测试文件 | 不得据此授予其他账户写权限 |
| 软件枚举 | GUI 与注册表查询结果一致 | 便携文件或残留目录不自动成为已安装产品 |
| 版本调查 | 文件属性来自对应文件对象 | 修改卸载登记版本不自动修改文件版本 |
| 卸载 | 删除契约指定文件和记录 | 保留规定用户数据，不删除其他产品 |
| 持久化 | 重载后安装状态与文件一致 | 不得通过重载恢复已卸载产品 |

Task 判定以底层对象状态、实际访问结果和调查答案为准，不以是否输入指定命令为唯一条件。允许学员通过图形界面或等效命令完成操作。独立调查题应根据快照真实数据生成答案，不使用固定 PID、哈希或日志时间。

### 验证状态

本教案为教学设计，尚未在真实 Windows 或 WinLab 中执行。教学安装包、安装事务、签名模型和调查快照需要实现后逐项验收。当前不修改仓库代码，也不假设模拟器已具备这些能力。
