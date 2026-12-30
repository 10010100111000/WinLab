# Lab 27：共享权限与 NTFS 权限

建议时间：120–150 分钟。前置课程：Lab 04、16、18、22、26。

## 实验环境

SERVER01 为 Windows Server 2025 桌面体验版，WS01 为 Windows 客户端，两台机器处于同一隔离工作组网络。SERVER01 地址 192.168.50.10，WS01 地址 192.168.50.20。使用 64 位 Windows PowerShell 5.1。LabAdmin 是服务器实验管理员；Alice、Bob 是服务器普通本地账户。所有文件均为虚构教学资料。管理操作在 SERVER01 提升权限的终端中完成，访问测试使用普通账户。密码由实验环境单独提供，不写入命令行。

预置目录 C:\WinLab\ShareLab\Reports，包含 notice.txt 和 draft.txt。共享名称 Reports。服务器本地组 ReportReaders 包含 Alice、Bob，ReportEditors 仅包含 Alice。共享 DACL 初始允许 ReportReaders Read、ReportEditors Change；NTFS DACL 允许 Readers 读取、Editors 修改，并保留 SYSTEM 和 Administrators 完全控制。实验目录不继承其他宽泛授权；管理员预先验证两个普通账户的有效权限。以下输出均为教学示例，不是实机采集记录。

## Task 1：连接成功为什么不代表有文件权限

Alice 和 Bob 分别从 WS01 打开文件资源管理器，在地址栏输入 `\\SERVER01\Reports`。先阅读 notice.txt，再尝试在目录中创建自己的临时文本文件。记录结果，不要使用管理员账户代替普通用户测试。

如果需要显式指定服务器账户，在 CMD 中执行：

```cmd
net use \\SERVER01\Reports * /user:SERVER01\Alice
```

参数：`\\SERVER01\Reports` 是 UNC 路径；`*` 提示输入密码；`/user` 指定远端账户。改用 Bob 测试时，应使用独立客户端登录上下文，或者先关闭文件并断开该实验服务器的相关连接。Windows 通常不允许同一客户端登录上下文同时以不同凭据连接同一服务器，可能返回 1219。不要删除其他业务连接。

预期：两人都能读取 notice.txt，Alice 能创建文件，Bob 不能。此时仅凭结果不能断定拒绝来自哪一层。成功认证、连接共享、打开文件和写入文件是不同操作。

在 SERVER01 查看：

```powershell
Get-SmbSession | Select-Object ClientComputerName,ClientUserName,NumOpens
```

ClientUserName 是服务器识别的身份，不一定等于 WS01 的 whoami 输出。记录实际身份后再继续。

检查点：说明为什么 TCP 445 可达、登录成功、目录可见均不能证明写权限存在。

## Task 2：找到共享权限

在 SERVER01 打开「计算机管理 → 系统工具 → 共享文件夹 → 共享」，找到 Reports，打开属性中的共享权限。也可在文件资源管理器中右键 Reports 实际目录，选择「属性 → 共享 → 高级共享 → 权限」。注意不要把这里的权限与「安全」选项卡混淆。

```powershell
Get-SmbShare -Name Reports | Select-Object Name,Path,Description
Get-SmbShareAccess -Name Reports
```

`-Name` 指定共享名称，不是磁盘路径。第一条命令确认共享映射，第二条查询共享访问控制条目。

示例：

```text
Name     AccountName             AccessControlType AccessRight
----     -----------             ----------------- -----------
Reports  SERVER01\ReportReaders  Allow             Read
Reports  SERVER01\ReportEditors  Allow             Change
```

Read 允许适用的读取操作；Change 包含读取以及适用的创建、修改和删除；Full 包含更广泛的共享访问权。它们不会自动修改底层 NTFS DACL，也不保证每个文件都可执行对应操作。

Alice 同时属于两个组，允许权限可以累积，但仍需考虑拒绝 ACE 和具体请求的访问权。不要把组列表当成最终访问检查结果。

检查点：指出共享名称、实际路径、授权主体、允许或拒绝类型和访问级别。

## Task 3：找到 NTFS 权限

在服务器打开实际目录的「属性 → 安全 → 高级」。观察所有者、权限条目、继承来源、应用于哪些对象。比较共享权限中的三个级别与 NTFS 更细粒度的权限。

```powershell
icacls 'C:\WinLab\ShareLab\Reports'
Get-Acl -LiteralPath 'C:\WinLab\ShareLab\Reports' |
    Select-Object -ExpandProperty Access |
    Format-Table IdentityReference,FileSystemRights,AccessControlType,IsInherited,InheritanceFlags,PropagationFlags
```

`-LiteralPath` 按字面解释路径；`-ExpandProperty Access` 展开 ACE 集合。icacls 的 `(OI)` 表示对象继承，`(CI)` 表示容器继承，`(RX)` 表示读取和执行，`(M)` 表示修改，`(F)` 表示完全控制，`(I)` 表示继承条目。

继续检查 draft.txt 自身的 DACL。目录允许读取并不意味着所有子文件一定允许读取：子对象可能具有独立的显式权限或受保护的 DACL。

在「高级安全设置 → 有效访问」选择 Bob，查看 NTFS 有效访问结果。这个页面是辅助判断，不能替代实际 SMB 请求；还需考虑共享限制和真实登录令牌。

检查点：解释为何共享权限与 NTFS 权限是两个独立的安全描述符。

## Task 4：两层访问检查的对照实验

每轮仅修改一个变量，使用 Alice 的普通账户从 WS01 重新打开文件进行测试。关闭已有文件句柄；共享权限变化后按实验需要重新建立共享连接，避免旧连接或句柄影响观察。

| 轮次 | Alice 的共享权限 | Alice 的 NTFS 权限 | 预期读取 | 预期创建文件 |
|---|---|---|---|---|
| A | Change | Modify | 成功 | 成功 |
| B | Read | Modify | 成功 | 拒绝 |
| C | Change | Read & Execute | 成功 | 拒绝 |
| D | Read | Read & Execute | 成功 | 拒绝 |

在服务器共享权限界面修改 ReportEditors 的授权；也可使用以下管理命令完成 B 轮：

```powershell
Revoke-SmbShareAccess -Name Reports -AccountName 'SERVER01\ReportEditors' -Force
Grant-SmbShareAccess -Name Reports -AccountName 'SERVER01\ReportEditors' -AccessRight Read -Force
```

`-AccountName` 指定授权主体；`-AccessRight` 指定 Read、Change 或 Full；`-Force` 跳过确认，仅用于隔离教学共享。Revoke 移除对应允许授权，不等同于添加拒绝条目。每次操作后重新查询权限确认结果。

C 轮先恢复共享 Change，再通过 NTFS 高级安全设置把 ReportEditors 的 Modify 改为 Read & Execute，并应用到实验目录及其子对象。保留管理员和 SYSTEM 权限。每轮记录两层配置、远程身份、实际操作及结果。

所谓“两者取交集”是教学简化：对具体请求而言，两层均须允许所需访问权。不是把两个界面上的权限名称机械比较大小。目录遍历、文件打开、删除等操作可能涉及不同对象及访问权。

检查点：在 B 和 C 轮都出现访问拒绝时，指出不同的拒绝来源。

## Task 5：本地访问与远程访问

保持 B 轮配置：共享 Read，NTFS Modify。使用 SERVER01 上 Alice 的普通交互登录，在文件资源管理器直接打开 C:\WinLab\ShareLab\Reports，创建 local-test.txt。然后在 WS01 使用 Alice 访问 UNC 路径，尝试创建 remote-test.txt。

预期：本地创建成功，远程创建失败。本地直接文件系统访问不经过 SMB 共享权限检查；远程访问同时受共享和文件系统权限约束。不要用服务器上的 UNC 路径代替本地磁盘路径，因为 UNC 仍可能经过 SMB。

用 `whoami /user` 和 `whoami /groups` 核对服务器本地测试账户。远程身份以服务器 SMB 会话和适用安全日志为证据。

检查点：为什么不能通过管理员在服务器本地成功写入文件，证明普通用户的远程写入一定成功？

## Task 6：组成员变化与已有安全上下文

恢复初始权限。Bob 初始只属于 ReportReaders。管理员打开「计算机管理 → 本地用户和组 → 组 → ReportEditors」，添加 Bob。

```powershell
Get-LocalGroupMember -Group ReportEditors
```

查询确认数据库中的组关系已经变化。先使用 Bob 原有 SMB 会话尝试创建文件，再关闭实验文件、断开相关连接并建立新的网络登录，重复测试。若客户端仍复用旧会话，应由管理员确认服务端会话状态并仅清理该实验会话。

组关系变化不保证已存在的令牌立即更新。预期新建立的适用安全上下文反映新的组成员关系；旧会话行为需要结合实际令牌、会话复用和访问缓存判断。不要把每次文件打开都解释成重新验证密码。

完成后移除 Bob 的临时编辑组成员资格，并重新建立测试会话。

检查点：区分账户数据库中的组关系与当前请求使用的安全上下文。

## Task 7：删除权限与文件句柄

在独立子目录 DeleteDemo 中准备两个无业务价值的文本文件。共享层允许 Change。教师预置两种 NTFS 情况：第一种文件本身允许 DELETE；第二种文件没有 DELETE，但父目录允许 FILE_DELETE_CHILD。两种情况均保留完成测试所需的遍历等权限，且无其他拒绝、只读属性或打开句柄冲突。

学员在「高级安全设置」查看「删除」和「删除子文件夹及文件」，分别尝试删除对应测试文件。理解删除可能由文件自身的 DELETE 权限或父目录的 FILE_DELETE_CHILD 权限授权。不能只检查文件 DACL 中是否出现“删除”。

再观察一个已打开的教学文件：服务端使用 `Get-SmbOpenFile` 查询 FileId、SessionId、Path、ClientUserName。说明打开句柄时已授予的访问权与之后新打开文件时的访问检查不同。修改 ACL 不保证立即撤销既有句柄访问权；具体结果还受共享状态、句柄和文件系统行为影响。

检查点：说明为什么修改 ACL 后需要关闭旧句柄并重新测试。

## Task 8：隐藏共享与管理共享

在服务器使用 `Get-SmbShare` 查看 C$、ADMIN$、IPC$（是否存在以实验配置为准）。普通账户仅对教师指定的共享进行访问测试。

以 `$` 结尾的共享通常不会出现在常规浏览列表中，但隐藏名称不构成访问控制。C$ 和 ADMIN$ 属于管理用途共享，IPC$ 用于进程间通信，不是普通磁盘目录。访问管理共享需要满足适用的管理员授权、远程 UAC 限制及其他安全策略；本地管理员组成员身份本身不足以保证远程访问成功。

不要关闭远程 UAC、启用 Guest 或放宽管理共享权限来完成本课。观察并解释拒绝即可。

检查点：区分共享是否可枚举、是否存在、是否允许连接、是否允许文件操作。

## Task 9：通过日志定位拒绝发生在哪一层

在 SERVER01 打开「本地安全策略 → 高级审核策略配置 → 系统审核策略 → 对象访问」。教师预置文件共享、详细文件共享及文件系统的适用成功/失败审核；目标文件系统对象还需设置匹配的审核 SACL。审核策略显示名称随系统语言变化，可先用 `auditpol /get /category:*` 核对。

```powershell
Get-WinEvent -FilterHashtable @{
    LogName='Security'
    Id=5140,5145,4656,4663
    StartTime=(Get-Date).AddMinutes(-15)
} | ForEach-Object {
    $xml=[xml]$_.ToXml()
    $fields=@{}
    foreach($d in $xml.Event.EventData.Data){ $fields[$d.Name]=$d.'#text' }
    [pscustomobject]@{
        Time=$_.TimeCreated; Id=$_.Id
        User=$fields['SubjectUserName']; LogonId=$fields['SubjectLogonId']
        Share=$fields['ShareName']; RelativePath=$fields['RelativeTargetName']
        Object=$fields['ObjectName']; Mask=$fields['AccessMask']
    }
} | Format-Table -AutoSize
```

`-FilterHashtable` 在事件查询阶段筛选日志、事件编号和时间；`ToXml()` 获取结构化字段。不同事件的字段不完全相同，空字段不代表查询错误。

5140 用于共享访问相关记录，5145 用于详细共享访问检查，4656 表示请求对象句柄，4663 表示适用的对象访问权被使用。不能期待每次操作都生成全部事件；尤其不能把 5145 成功直接解释成 NTFS 写入成功。结合审核结果、访问掩码、目标路径、服务器登录 ID 和实际客户端错误判断。缺少事件时先检查审核策略和 SACL，不直接认定没有发生访问。

检查点：找出与自己测试时间和账户匹配的记录，解释它能够证明什么、不能证明什么。

## Task 10：独立调查与恢复

教师提供三个独立共享：CaseA 的共享层只读但 NTFS 可修改；CaseB 的共享层允许修改但目标文件 NTFS 只读；CaseC 的目录可读但一个子文件具有独立限制。学员不预先知道对应关系。

对每个案例提交：UNC 路径、实际服务器身份、共享 DACL、目录和目标文件 DACL、实际读取/创建/修改结果、拒绝来源、最小修复建议。仅在教师授权后修改相应教学对象，不得通过 Everyone Full Control 或关闭安全机制解决问题。

恢复初始共享权限和 NTFS DACL，移除临时组成员，关闭实验句柄和映射，删除自己创建的临时文件。教师通过基线快照恢复审核设置及其他实验状态。

结课问题：为什么同一目录可以本地写入而远程不能？为什么共享 Change 不能保证所有文件可修改？为什么组成员变化后应重新验证登录上下文？为什么日志不能代替实际访问测试？

---

## 开发者附录（不展示给学员）

教学优先，不要求当前 WinLab 已实现全部能力。共享对象与文件系统对象分别保存安全描述符；账户与组使用真实 SID 引用；SMB 会话关联服务端登录上下文和令牌；树连接及文件句柄保存各自状态和适用的访问权。禁止为特定命令硬编码预期结果。GUI、PowerShell、CMD 和实际文件操作必须读取同一状态。审核事件由实际操作及审核策略生成，不为完成任务直接插入日志。

验收条件：

1. 共享名称与真实目录映射一致。
2. GUI 修改共享权限后命令查询同步变化。
3. 修改共享 DACL 不改变 NTFS DACL。
4. 修改 NTFS DACL 不改变共享 DACL。
5. Alice 初始可读写，Bob 初始只读。
6. 共享 Read、NTFS Modify 时远程创建被拒绝。
7. 共享 Change、NTFS Read 时远程创建被拒绝。
8. 两层均允许时创建成功且真实文件出现。
9. 本地磁盘访问不执行共享 DACL 检查。
10. 子文件独立 DACL 能改变访问结果。
11. 普通账户不能任意修改共享配置。
12. 服务器记录真实远端账户而非客户端显示名。
13. 组成员变化与已有令牌分离。
14. 新登录能反映更新后的组关系。
15. 连接复用和凭据冲突有明确状态。
16. 删除检查覆盖 DELETE 与 FILE_DELETE_CHILD 两种授权路径。
17. 已有句柄与新打开请求分别建模。
18. 隐藏共享不自动获得额外授权或拒绝。
19. 审核策略关闭时不凭空生成对应审核事件。
20. 审核事件字段来自真实请求和对象。
21. 恢复操作不影响非教学资源。

建议新增 SMB 权限观察器：显示请求操作、服务端有效令牌、共享访问检查、目标文件访问检查及结果。观察器是教学辅助，不冒充 Windows 原生工具。对于访问掩码映射、共享权限变更后的连接行为、删除语义及审核事件组合，须在真实 Windows Server 2025 环境核验后再确定 E2E 断言。
