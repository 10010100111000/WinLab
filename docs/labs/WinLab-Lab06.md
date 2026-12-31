# Lab 06：用户账户控制（UAC）

预计用时：90–120 分钟。前置知识：Lab 01–05。

## 开始之前

在 Windows 中，管理员账户并不意味着该账户启动的每个程序都拥有管理员权限。假设你使用管理员账户登录，打开浏览器阅读网页，再打开记事本编辑文件。如果这些程序默认都以完整管理员权限运行，那么普通的程序错误也可能影响整个系统。用户账户控制（User Account Control，UAC）正是为了减少这种不必要的高权限运行。

本课使用隔离的 Windows 11 Pro 教学计算机 WS01，Windows PowerShell 5.1，NTFS 系统卷。预置本地管理员 labadmin（非 RID 500 内置管理员，密码见凭据面板）和标准用户 bob（密码见凭据面板）。启用默认管理员审批模式及安全桌面；labadmin 的提升采用同意提示，Bob 的提升采用凭据提示。管理员预置 `C:\WinLab\Protected`，SYSTEM 和 Administrators 完全控制，Users 读取和执行，不允许普通用户写入；目录不包含其他授权。实验不改变真实机器的 UAC 配置。下文输出为示意，SID、PID 和显示语言以实际环境为准。

## Task 1：管理员账户为什么也会遇到访问拒绝？

使用 labadmin 登录。打开开始菜单，搜索“命令提示符”，直接打开，不要选择“以管理员身份运行”。

```cmd
whoami
whoami /groups
```

第一条命令返回当前安全上下文中的用户名称。第二条命令列出令牌中的组及其属性。注意这里查询的是当前进程的令牌，而不是 SAM 数据库中记录的全部账户关系。

尝试在受保护目录中创建文件：

```cmd
echo normal > C:\WinLab\Protected\normal.txt
```

预期出现“拒绝访问”。`>` 是 CMD 的输出重定向符号，由命令解释器打开目标文件；不是 echo 命令本身赋予了写权限。随后运行 `dir C:\WinLab\Protected`，读取目录仍应成功。这说明同一个身份可以获得读取权限而没有写入权限。

打开“计算机管理 → 系统工具 → 本地用户和组 → 组 → Administrators”，确认 labadmin 是成员。也可以运行：

```cmd
net localgroup Administrators
```

中文系统的组名称可能本地化，应使用实际名称。这里的 `localgroup` 查询本地组数据库，组名指定查询对象。它与 `whoami /groups` 的观察角度不同。

**思考：** labadmin 明明属于管理员组，为什么写入失败？先保留两个查询结果，下一节将解释这种差异。

**完成条件：** 记录 labadmin 的管理员组成员关系、普通进程的组属性和写入失败结果。

## Task 2：比较两个命令提示符

保留原窗口。再次搜索“命令提示符”，右键选择“以管理员身份运行”，在 UAC 提示中确认。不要关闭原窗口。

分别在两个窗口执行：

```cmd
whoami /user
whoami /groups
whoami /priv
```

参数说明：

- `/user`：显示当前用户及用户 SID。
- `/groups`：显示当前令牌的组 SID 和属性。
- `/priv`：显示当前令牌包含的特权及其启用状态。

对照两个窗口中的用户 SID。它们应该相同，因为这次提升没有切换账户。再查找 SID `S-1-5-32-544`，这是内置 Administrators 组的 SID，不受系统显示语言影响。

普通窗口中，该组通常标记为仅用于拒绝（Deny only）；提升窗口中，该组可用于允许访问的检查。仅用于拒绝的 SID 不会满足允许 ACE，却仍可匹配拒绝 ACE。这不是把账户从 Administrators 组删除，而是改变令牌中组 SID 的使用方式。

在提升窗口执行：

```cmd
echo elevated > C:\WinLab\Protected\elevated.txt
type C:\WinLab\Protected\elevated.txt
```

预期写入成功。回到普通窗口，再尝试写入 `normal.txt`，仍应失败。提升一个程序不会把桌面上已经运行的所有程序一起提升。

**完成条件：** 两个窗口具有相同用户 SID，但管理员组属性不同，写入结果不同。

## Task 3：管理员审批模式与双令牌

当启用管理员审批模式的普通管理员交互式登录时，Windows 通常建立完整管理员令牌和经过筛选的令牌，两者存在关联。桌面及通常由桌面启动的应用使用筛选后的令牌。需要提升时，系统经过 UAC 流程创建使用完整令牌的新进程。

筛选不仅涉及管理员组属性，也涉及某些特权的移除。特权不存在与特权存在但未启用是不同状态：程序不能仅通过启用操作获得一个原本不在令牌中的特权。

打开“任务管理器 → 详细信息”比较两个 cmd.exe 的用户名与会话（模拟的任务管理器没有“已提升”列，也没有选择列入口；提升状态用各窗口 whoami /groups 的完整性级别与 Administrators 属性判断）。为便于区分，可在两个 CMD 窗口分别执行 `title Normal` 和 `title Elevated`；标题仅用于人工识别，不是安全属性。

在各窗口启动 Windows PowerShell（直接输入 `powershell`），执行：

```powershell
Get-Process -Id $PID | Select-Object Id, ProcessName, SessionId
```

- `$PID`：当前 PowerShell 进程的 PID。
- `-Id`：按 PID 查询进程。
- `Select-Object`：选择需要展示的属性。

随后执行 `whoami /groups`，观察普通启动的子进程通常继承启动者的安全上下文。这里说的是普通进程创建，不包括显式指定其他令牌或经系统代理提升的情况。

即使真实 Windows 的“已提升”列也只是令牌状态标记，不是组成员关系查询，也不能说明目标进程拥有所有特权；本模拟用 whoami /groups 取得同样的令牌事实。进程的实际权限还需要结合令牌和目标对象的访问控制。

**完成条件：** 能指出哪个进程已提升，并解释为什么同一个账户能同时拥有两种运行状态。

## Task 4：完整性级别不是管理员组

Windows 的强制完整性控制（Mandatory Integrity Control，MIC）使用完整性标签约束访问。它与 DACL 的自主访问控制是不同机制。普通桌面进程通常是 Medium，提升后的管理员进程通常是 High，许多系统服务是 System。Low 常用于受限制的应用场景。

在两个窗口运行：

```cmd
whoami /groups
```

在输出中寻找 Mandatory Label（强制标签）及其 SID：

| SID | 常见完整性级别 |
|---|---|
| S-1-16-4096 | Low |
| S-1-16-8192 | Medium |
| S-1-16-12288 | High |
| S-1-16-16384 | System |

这些 SID 表示完整性级别，不是 Administrators 之类的普通授权组。不要因为它们出现在组列表中，就将它们当作可以通过本地组管理工具添加的成员关系。

使用提升窗口创建一个专门用于对照的文件。以下命令在 CMD 中执行：

```cmd
echo integrity > C:\WinLab\integrity.txt
icacls C:\WinLab\integrity.txt /grant *S-1-5-32-545:(M)
icacls C:\WinLab\integrity.txt /setintegritylevel H
icacls C:\WinLab\integrity.txt
```

- `/grant`：添加指定主体的允许权限，此处 Users 组获得修改权限。
- `*`：告诉 icacls 后面的主体是数字 SID。
- `(M)`：修改权限。
- `/setintegritylevel H`：为文件设置高完整性标签。

预置要求：该文件所在目录允许 labadmin 和 Bob 遍历，文件无额外拒绝 ACE，管理员可管理该文件。普通窗口尝试 `type C:\WinLab\integrity.txt`，再尝试 `echo test >> C:\WinLab\integrity.txt`。在默认 No Write Up 策略下，预期读取可以成功，追加写入失败，即使 DACL 已允许修改。提升窗口再次追加应成功。

这次拒绝的原因与 Task 1 不同。Task 1 的允许 ACE 未被普通令牌满足；本次 DACL 可以允许写入，但完整性检查仍然限制低于目标标签的写入请求。实际访问必须同时满足适用的安全检查。

**完成条件：** 记录文件完整性标签及两个窗口的读取、写入结果，区分 DACL 与 MIC。

## Task 5：同意提示与凭据提示

labadmin 的提升通常只需确认同意，因为系统已经有该管理员登录时建立的完整令牌。现在注销 labadmin，使用标准用户 Bob 登录，打开普通 CMD，执行 `whoami /user` 和 `whoami /groups`。

再次选择“以管理员身份运行”。在预设策略下，系统要求提供管理员凭据。先取消提示，确认没有新的提升窗口。再次操作，使用实验提供的 labadmin 凭据完成授权。

在新窗口执行：

```cmd
whoami /user
whoami /groups
```

比较 Bob 原窗口与新窗口的用户 SID。新窗口应以 labadmin 身份运行，而不是给 Bob 的原令牌添加管理员权限。回到 Bob 的原窗口，确认其身份没有改变。

这里有两种不同情况：管理员批准使用自己的完整令牌；标准用户提供另一个管理员账户的凭据，以该管理员身份运行程序。企业策略也可能直接拒绝标准用户的提升请求，或要求管理员重新输入凭据，因此不能只根据弹窗样式推断账户类型。

**完成条件：** 验证取消提示不会创建提升进程，凭据提升后两个窗口的用户 SID 不同。

## Task 6：程序如何请求提升

应用可以在清单（manifest）中声明 requestedExecutionLevel。常见值如下：

| 值 | 含义 |
|---|---|
| asInvoker | 使用调用者的权限级别运行 |
| highestAvailable | 请求当前用户可获得的最高权限级别 |
| requireAdministrator | 要求管理员权限，必要时触发提升 |

这不是程序自行给自己添加权限的机制。系统仍根据调用者身份、策略和用户授权决定是否允许启动。

回到 labadmin 的普通 PowerShell，执行：

```powershell
Start-Process -FilePath cmd.exe -Verb RunAs
```

- `-FilePath`：要启动的程序。
- `-Verb RunAs`：通过 Shell 的 RunAs 动词请求提升。

先取消，再重新执行并同意。在成功启动的窗口中运行 `whoami /groups` 验证结果。取消时，PowerShell 可能报告操作被用户取消；不要把它误判为程序不存在。

对照执行 `Start-Process -FilePath cmd.exe`，在普通启动的新窗口检查完整性级别。两个命令启动相同映像，但请求的启动方式不同。

注意：CMD 的 `runas /user:WS01\labadmin cmd.exe` 主要用于以指定账户运行程序，并不等价于 Shell 的 RunAs 提升动词。切换账户和请求提升是两种操作，不能仅凭命令名称判断结果。

**完成条件：** 分别验证普通启动、取消提升和同意提升的结果。

## Task 7：查看 UAC 策略，而不是凭经验猜测

在 Windows 11 Pro 中打开“本地安全策略 → 本地策略 → 安全选项”。查找名称以“用户账户控制”开头的策略，重点观察管理员审批模式、管理员提升提示行为、标准用户提升提示行为、是否切换到安全桌面。

在 PowerShell 中只读查询：

```powershell
Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' |
    Select-Object EnableLUA, ConsentPromptBehaviorAdmin, ConsentPromptBehaviorUser, PromptOnSecureDesktop, FilterAdministratorToken
```

- `-Path`：注册表提供程序中的键路径。
- `HKLM:`：HKEY_LOCAL_MACHINE 的 PowerShell 驱动器。
- `Select-Object`：筛选指定属性，不修改配置。

`EnableLUA` 与管理员审批模式相关；`ConsentPromptBehaviorAdmin` 和 `ConsentPromptBehaviorUser` 分别控制两类用户的提示行为；`PromptOnSecureDesktop` 控制提示是否使用安全桌面；`FilterAdministratorToken` 涉及内置 Administrator 的审批模式。不要把任一字段孤立地解释为整个 UAC 状态。

安全桌面用于隔离提升提示与普通交互桌面，减少普通应用干扰提示的机会。它不是文件权限，也不是新的用户账户。

本节只观察配置，不修改注册表。某些设置需要重启才能完全生效，域策略也可能覆盖本地配置。对于安全评估，配置值是证据之一，实际令牌与访问结果才是验证行为的重要依据。

**完成条件：** 记录五个字段，并解释为什么管理员与标准用户的提示行为不同。

## Task 8：独立调查——判断当前进程的真实权限

Task 5 注销后原窗口已消失，本 Task 重新凑齐三个窗口：labadmin 普通窗口、labadmin 提升窗口，再用 runas /user:WS01\bob cmd 打开 Bob 普通窗口（不要注销 labadmin）。学员需要自行选择本课工具，判断每个窗口的用户 SID、管理员组状态、完整性级别。

把证据表写入 `C:\Users\labadmin\lab06-investigation.txt`：每窗口一行用户 SID、Administrators SID 属性、完整性级别，并回答下面两问。再回答：为什么一个账户属于 Administrators 组，却不代表当前进程能够修改受保护文件？为什么 High 完整性也不代表可以访问任意对象？

红队基础认知：信息收集时，应先区分账户的潜在权限与当前进程已经拥有的权限。发现管理员组成员身份不是已经获得提升的证据；发现某项特权存在也不是该特权已经启用的证据。UAC 本身不应被当作隔离同一管理员账户下恶意代码的可靠安全边界，但这不意味着标准用户能够无条件取得管理员身份。本课不涉及绕过方法。

## 开发者附录（不进入学员正文）

- 账户数据库、进程令牌、登录会话和文件访问检查必须分离；组数据库成员关系不能代替令牌属性。
- 为审批模式下的 labadmin 建立关联的筛选令牌与完整令牌；保留用户 SID，正确处理 deny-only、特权集合、完整性 SID 与提升类型。Bob 不应凭空获得关联管理员令牌。
- 普通进程创建继承适用的安全上下文；Shell 提升请求应经过策略和授权状态机，取消不得创建目标进程。凭据提升使用被验证的管理员身份。
- 文件访问同时考虑 DACL 和强制标签；Task 4 的允许读取、拒绝写入应来自真实检查，而非命令字符串匹配。
- 任务管理器、whoami、PowerShell、注册表和安全策略界面读取一致状态；安全桌面可教学模拟，但必须明确区别于真实操作系统隔离。
- 验收分别断言普通与提升进程的 SID、组属性、完整性、文件写入结果；断言取消提升不产生进程；断言 Bob 原进程令牌未改变；断言普通窗口不会因另一窗口提升而改变权限。
- 初始化每次实验的账户、目录 ACL、完整性标签和策略；禁止使用真实账户凭据。独立调查的窗口编号应随机化，验收依据状态而非固定 PID 或文本。

本教案依据 Windows 的一般行为设计，尚未在真实 Windows 或 WinLab 中执行验证。所有预期结果均为教学预期，具体策略默认值及界面译名需要在目标版本核对。
