# Lab 02：Windows 安全标识符（SID）

- 难度：入门
- 建议时间：60–90 分钟
- 前置知识：Lab 01 Windows 用户与组
- 实验环境：独立 Windows 11 Pro 工作站（WS01），工作组 WORKGROUP，64 位 Windows PowerShell 5.1；管理员使用预置本地管理员帐户 labadmin 登录并使用提升权限的终端（内置 Administrator 默认禁用），另预置普通本地用户 alice、bob。

上一节我们通过 `whoami` 确认当前身份，通过 `net user` 和 `net localgroup` 查看用户和组。现在考虑一个问题：如果 Alice 离职，公司删除她的账户，后来又招了一名叫 Alice 的员工，新员工是否应该自动获得前任的文件权限？

显然不应该。Windows 必须能够区分两个名称完全相同、却在不同时间创建的账户。安全标识符（Security Identifier，SID）正是解决这一问题的机制。

本节所有输出均为说明格式的示例，不是实机采集记录。实际 SID、语言和显示顺序以实验环境为准。只在可重置的实验机中修改专用账户，不修改内置管理员账户。

## Task 1：从账户名称找到 SID

打开命令提示符，执行：

```cmd
whoami
whoami /user
```

第一条命令显示当前安全上下文的账户名称；第二条增加了 SID 信息。

```text
USER INFORMATION
----------------
User Name                SID
======================== ============================================
ws01\labadmin            S-1-5-21-111111111-222222222-333333333-1002
```

- `/user`：显示当前访问令牌中的用户名称和用户 SID。
- `/groups`：显示当前访问令牌中的组信息，稍后使用。
- `/all`：显示用户、组和特权等信息。

`WS01\labadmin` 是便于人类识别的账户名称，其中 WS01 指账户所属的计算机。SID 则是 Windows 用于标识安全主体的值。用户、组和计算机账户都可以是安全主体；并非所有目录对象都拥有 SID。

注意，`whoami /user` 查询的是当前进程的安全上下文，而不是计算机上所有账户。如果使用其他凭据启动终端，结果可能与桌面登录用户不同。今后在陌生机器上进行授权的信息收集时，应先确认正在使用哪个身份，而不是根据窗口标题或用户目录猜测。

**练习：** 把当前完整账户名称及 SID 写入提交文件 `C:\Users\labadmin\lab02-answers.txt` 的 T1 行（SID 是区分两个同名账户的字段）。后续观察练习的 T2/T3/T4/T10 行同样写入该文件，验收与真实 SAM 核对。

## Task 2：拆解 SID 的结构

以刚才的示例为例：

```text
S-1-5-21-111111111-222222222-333333333-1002
  | | |                               |
  | | +---- SubAuthority 序列 ---------+
  | +------ Identifier Authority
  +-------- Revision
```

SID 的字符串形式通常写作 `S-R-I-S1-S2-...-Sn`。

| 字段 | 示例 | 含义 |
|---|---|---|
| S | S | 表明这是 SID 字符串 |
| Revision | 1 | SID 结构的修订版本 |
| Identifier Authority | 5 | 标识符授权机构，此处为 NT Authority |
| SubAuthority | 21、111111111 等 | 一系列子授权值，具体含义取决于 SID 类型 |
| RID | 1002 | 对于这种账户域 SID，末尾为相对标识符 |

在二进制结构中，Revision 和 SubAuthorityCount 各占一个字节，IdentifierAuthority 占六个字节，每个 SubAuthority 占四个字节。字符串没有单独显示 SubAuthorityCount，但系统能够从结构中知道有多少个子授权值。初学阶段不需要手工解析二进制，重要的是理解这些数字不是随意拼接的用户名编码。

对于示例中的本地账户，`S-1-5-21-111111111-222222222-333333333` 是本地账户域 SID，1002 是该账户在此账户域中的 RID（Relative Identifier）。这里的“账户域”是安全账户的命名范围，不意味着机器已经加入 Active Directory 域。

不要把所有 SID 都套入这种结构。例如 `S-1-5-18` 表示 Local System，`S-1-1-0` 表示 Everyone，它们不是某个本地 SAM 账户域加上 RID 的普通账户形式。

**练习：** 将自己的 SID 拆分为 Revision、Identifier Authority、账户域 SID 和 RID。若当前身份不是普通账户域主体，说明为什么不能强行拆分。

## Task 3：比较同一台计算机的多个账户

打开 Windows PowerShell，执行：

```powershell
Get-LocalUser | Select-Object Name, Enabled, SID
```

- `Get-LocalUser`：返回本地用户对象，而不是 Active Directory 域用户列表。
- `|`：管道，将前一个命令返回的对象传递给后一个命令。
- `Select-Object`：选择需要显示的对象属性。
- `Name`、`Enabled`、`SID`：分别为名称、启用状态和安全标识符。

示例：

```text
Name          Enabled SID
----          ------- ---
Administrator False   S-1-5-21-111111111-222222222-333333333-500
Guest         False   S-1-5-21-111111111-222222222-333333333-501
labadmin      True    S-1-5-21-111111111-222222222-333333333-1002
alice         True    S-1-5-21-111111111-222222222-333333333-1003
bob           True    S-1-5-21-111111111-222222222-333333333-1004
```

观察 alice 和 bob：它们共享相同的账户域 SID，但 RID 不同。这与同一公司为不同员工分配不同工号类似。不过 RID 不是权限等级，1004 不比 1003 权限更高，也不能根据 RID 精确推断创建时间。

继续执行：

```powershell
Get-LocalUser -Name alice | Select-Object Name, SID
(Get-LocalUser -Name alice).SID.AccountDomainSid.Value
```

- `-Name`：按本地用户名查询。
- 圆括号：先执行内部命令，再读取返回对象的属性。
- `AccountDomainSid`：取得该账户 SID 所属的账户域 SID。
- `Value`：取得 SID 的字符串表示。

如果提示找不到 Get-LocalUser，先确认使用的是支持 LocalAccounts 模块的 64 位 Windows PowerShell；在 64 位系统的 32 位 PowerShell 中该模块不可用。

**练习：** 把 alice、bob 的 SID 和账户域 SID 写入提交文件 T3 行，解释两者的共同部分与不同部分。

## Task 4：识别内置账户与常见安全主体

Windows 为部分内置身份规定了固定 SID 或固定 RID。即使管理员账户被重命名，其 RID 仍为 500。

```powershell
Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' }
Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }
Get-LocalGroup | Select-Object Name, SID
```

- `Where-Object`：根据条件筛选对象。
- `$_`：当前管道对象。
- `-like`：使用通配符进行字符串匹配，`*` 表示任意长度字符。

这里先限定查询范围为本地用户，因此可以用末尾 RID 识别内置账户。不能在任意 SID 列表中只凭末尾数字判断身份。

| SID 或形式 | 身份 |
|---|---|
| 账户域 SID + 500 | 内置 Administrator |
| 账户域 SID + 501 | 内置 Guest |
| S-1-5-32-544 | 内置 Administrators 组 |
| S-1-5-32-545 | 内置 Users 组 |
| S-1-5-18 | Local System |
| S-1-5-19 | Local Service |
| S-1-5-20 | Network Service |
| S-1-5-11 | Authenticated Users |
| S-1-1-0 | Everyone |

注意 Administrator 是账户，Administrators 是组，二者不是同一个主体。内置组 SID 在不同机器上可以相同，但每台机器的本地组成员关系和实际资源权限可以不同。Local System 也不是 SAM 中一个可用普通密码登录的本地用户。

打开“计算机管理 → 系统工具 → 本地用户和组 → 组”，查看管理员组成员。界面可能使用本地化名称，SID 则不受显示语言影响。

**练习：** 找出 RID 500 的账户和 SID 为 S-1-5-32-544 的组，分别说明它们是什么。不要修改内置账户。

## Task 5：账户重命名是否改变身份

先记录 alice 的 SID：

```powershell
$oldSid = (Get-LocalUser -Name alice).SID.Value
$oldSid
```

`$oldSid` 是 PowerShell 变量，用于保存原来的字符串。保持这个 PowerShell 窗口打开。

按 Win + R，输入 `lusrmgr.msc`，进入“本地用户和组 → 用户”，右键 alice，选择“重命名”，输入 anna。也可以在提升权限的 PowerShell 中使用以下等效命令，两种方式任选一种：

```powershell
Rename-LocalUser -Name alice -NewName anna
```

- `-Name`：原账户名称。
- `-NewName`：新账户名称。

重新查询：

```powershell
$newSid = (Get-LocalUser -Name anna).SID.Value
$oldSid -eq $newSid
```

`-eq` 比较两个值是否相等。预期返回 `True`。账户名称变了，但仍是原来的安全主体。账户的密码和组成员关系不会仅因重命名而被重新创建，已有用户配置文件目录也不一定跟着改名。

**练习：** 解释为什么将 Administrator 改名不能让它失去 RID 500，也不能代替权限管理。

## Task 6：观察文件权限实际保存的身份

接下来使用一个独立的实验目录，验证 SID 不只是账户列表里的数字。以管理员身份打开 PowerShell：

```powershell
New-Item -ItemType Directory -Path C:\WinLab-SID
Set-Content -Path C:\WinLab-SID\note.txt -Value 'SID lab'
$sid = (Get-LocalUser -Name anna).SID.Value
icacls C:\WinLab-SID /inheritance:r
icacls C:\WinLab-SID /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "*${sid}:(OI)(CI)RX"
icacls C:\WinLab-SID\note.txt /reset
icacls C:\WinLab-SID
```

本实验假设目录此前不存在，且管理员终端已提升。不要将这些命令用于其他目录。

- `New-Item -ItemType Directory`：创建目录；`-Path` 指定路径。
- `Set-Content`：写入实验文件；`-Value` 指定内容。
- `/inheritance:r`：关闭继承并移除已有继承 ACE。
- `/grant:r`：替换指定主体已有的显式允许权限；不代表删除其他主体的 ACE。
- `*`：在 icacls 中指定数字 SID 时使用的前缀。
- `(OI)`、`(CI)`：分别允许文件和子目录继承。
- `F`：完全控制；`RX`：读取和执行。
- `/reset`：将指定文件 ACL 重置为默认继承 ACL，使它继承实验目录的新权限。

我们保留管理员组和 SYSTEM 的完全控制，只给 anna 读取权限。检查目录及文件 ACL，确认不存在额外允许普通用户读取的 ACE；如环境与预置状态不同，应停止并恢复实验快照，而不是直接修改其他系统权限。

打开“文件资源管理器 → C:\WinLab-SID → 属性 → 安全 → 高级”，查看权限条目。图形界面一般显示账户名称，但底层 ACE 的受托者是 SID。

```powershell
(Get-Acl C:\WinLab-SID).GetSecurityDescriptorSddlForm('Access')
```

`Get-Acl` 读取安全描述符；`GetSecurityDescriptorSddlForm('Access')` 将 DACL 转为 SDDL 字符串。示例片段：

```text
D:P...(A;OICI;...;;;S-1-5-21-111111111-222222222-333333333-1003)
```

这里省略了其他字段，不能作为可直接导入的 SDDL。`D:` 表示 DACL，`A` 表示允许 ACE，末尾的 SID 表示权限授予的主体。后续文件权限实验会详细解释访问掩码和 ACE。

**练习：** 找出 anna 对应的 ACE，并解释为什么图形界面显示名称并不意味着 ACL 保存的是名称。

## Task 7：验证访问权限，再次重命名

使用普通用户 anna 的凭据启动独立命令提示符：

```cmd
runas /user:WS01\anna cmd
```

- `/user`：指定用于启动程序的账户。
- `cmd`：需要启动的程序。

输入实验账户密码（输入时不显示字符）。在新窗口执行：

```cmd
whoami /user
type C:\WinLab-SID\note.txt
```

预期能看到 `SID lab`。若 runas 失败，检查账户是否启用、密码是否正确、Secondary Logon 服务是否可用以及本地登录限制。不要使用 `/netonly`，它不会将本地进程身份切换为指定用户。

关闭普通用户窗口，在管理员窗口将 anna 改回 alice：

```powershell
Rename-LocalUser -Name anna -NewName alice
icacls C:\WinLab-SID
```

再次使用 `runas /user:WS01\alice cmd` 启动新窗口，确认 SID 不变并读取文件。ACL 中的名称显示可能更新，也可能暂时受名称解析缓存影响，但实际 SID 没有改变。

**练习：** 比较重命名前后的 SID、ACL 和读取结果，说明哪个因素决定了权限是否仍然属于该账户。

## Task 8：删除并重建同名账户

关闭 alice 的所有实验进程，确保没有使用该账户的其他实验登录会话。此操作只针对专用实验账户 alice，不能对真实用户执行。

在管理员 PowerShell 中执行：

```powershell
$before = (Get-LocalUser -Name alice).SID.Value
Remove-LocalUser -Name alice
$password = Read-Host '输入新的实验账户密码' -AsSecureString
New-LocalUser -Name alice -Password $password
$after = (Get-LocalUser -Name alice).SID.Value
$before
$after
$before -eq $after
```

- `Remove-LocalUser`：删除本地账户，不等于删除所有引用该 SID 的 ACL。
- `Read-Host -AsSecureString`：交互读取密码，避免直接将密码写入命令文本。
- `New-LocalUser`：创建新的本地账户。
- `-Password`：接收 SecureString 类型的密码。

在“本地用户和组 → 组 → Users（用户）”确认新账户属于普通用户组且不属于管理员组；必要时通过图形界面加入 Users。预期比较返回 `False`。新账户名称相同，但 SID 不同。

```powershell
icacls C:\WinLab-SID
```

原 ACE 仍指向旧 SID。无法解析名称时，界面可能直接显示数字 SID；名称解析缓存也可能暂时保留旧显示。使用 SDDL 再次核对实际值。

以新 alice 身份启动新命令窗口，先执行 `whoami /user` 确认是新 SID，再执行 `type C:\WinLab-SID\note.txt`。在预置 ACL 下，预期拒绝访问。

这不是密码错误，也不是文件损坏。新账户已经通过身份验证，但不满足文件访问授权条件。身份验证回答“你是谁”，授权回答“你可以做什么”。

如果旧登录会话仍存在，其令牌不会因为账户删除就自动变成新账户令牌，因此必须关闭旧进程再进行对照实验。

**练习：** 记录新旧 SID、文件 ACE 和访问结果，解释为什么同名账户不能继承前任权限。

## Task 9：认识组 SID 与访问令牌

在新 alice 的普通命令窗口执行：

```cmd
whoami /groups
```

重点查看 Group Name、SID 和 Attributes。示例可能包含 Everyone、Authenticated Users、BUILTIN\Users。具体组取决于登录方式及账户配置。

组 SID 并不是当前用户的第二个用户 SID。Windows 在建立访问令牌时记录用户 SID 和适用的组 SID，访问检查可以利用这些组 SID 匹配资源 DACL。组属性也很重要，例如 deny-only SID 只能用于匹配拒绝 ACE，不能用于授予访问。完整性标签也可能出现在输出中，但它并不是普通 SAM 组。

回到管理员窗口，为内置 Users 组授予实验目录读取权限：

```powershell
icacls C:\WinLab-SID /grant '*S-1-5-32-545:(OI)(CI)RX'
```

在普通用户窗口重新读取文件。若 Users SID 已在令牌中且为启用状态，预期读取成功。这里修改的是资源 ACL，而不是组成员关系，因此通常不需要重新登录。反之，如果修改的是用户的组成员关系，则应重新建立登录会话后观察新令牌。

**练习：** 解释新 alice 为什么能通过组 ACE 访问文件，即使旧用户 SID 的 ACE 仍存在。思考为什么生产环境不应为了恢复一个人的访问而随意向整个 Users 组授权。

## Task 10：本地账户与域账户的 SID

当前机器没有加入 AD 域，因此本 Task 只进行概念比较，不要求连接真实域。假设另一教学环境中存在以下身份：

| 名称 | 示例 SID |
|---|---|
| WS01\alice | S-1-5-21-111-222-333-1001 |
| CLIENT01\alice | S-1-5-21-444-555-666-1001 |
| CORP\alice | S-1-5-21-777-888-999-1001 |

三个账户都叫 alice，甚至 RID 都为 1001，但完整 SID 不同。域账户 SID 的账户域部分来自 AD 域，RID 由域内机制分配；本地账户 SID 的账户域部分来自本机 SAM。域成员计算机上的本地账户不会因为加入域就自动变成域账户。

在后续域环境中，可通过 `whoami /user` 查看当前身份，通过 `Get-ADUser -Identity alice -Properties SID` 查询指定域用户（需要 AD PowerShell 模块及可访问的域环境）。本机的 `Get-LocalUser` 并不替代域查询。

对于同一域账户，在不同域成员计算机上建立登录会话时，用户 SID 通常相同，但本地组、特权和访问令牌的其他内容可以不同。跨域迁移时还可能涉及 SIDHistory，留到 AD 模块讨论，不把它误解为普通重命名行为。

**练习：** 判断三个示例是否属于同一个安全主体，并说明为什么不能仅比较 RID。

## 独立练习：排查一次文件访问失败

管理员发现新员工 alice 无法访问前任 alice 的资料。有人认为是密码不正确，也有人认为是文件 ACL 出错。请在当前实验机中提交一份简短的调查记录，写入管理员个人目录的 `C:\Users\labadmin\investigation.txt`（不要写入实验目录 `C:\WinLab-SID`：该目录只授予 Administrators 组与 Users 组读取权限，未提升的管理员令牌中 Administrators 组为仅拒绝（deny-only），写入会被拒绝，这是真实 Windows 行为）：

1. 使用当前普通用户窗口确认完整身份和 SID。
2. 查询本地账户状态和当前令牌中的组 SID。
3. 使用管理员窗口检查实验目录 ACL，找到旧账户 SID。
4. 解释 Task 8 中访问失败与 Task 9 中访问成功的区别。
5. 提出更合适的授权方式：为指定业务组授权，而不是向所有普通用户授权；不要求实际修改其他资源。

验收依据是实际账户 SID、ACL 与访问结果，不是记住示例中的数字。完成后关闭实验进程，由管理员恢复实验快照；如需手动清理，只删除本节专用目录和账户，并恢复初始 alice、bob 状态。

## 本节小结

账户名称用于识别和管理，SID 用于标识安全主体。重命名保留 SID，删除后重建产生新 SID。访问令牌中的用户及组 SID 与资源 DACL 共同参与访问检查，不能仅根据用户名、RID 或组名称判断权限。下一节将进一步认识文件系统和资源对象。

---

## 教学实施附录（不展示给学员）

### 初始状态

独立 WS01（Windows 11 Pro，工作组 WORKGROUP），预置本地管理员 labadmin 提升终端（内置 Administrator 默认禁用）；alice、bob 为预置的不同 SID 的启用普通用户，密码由实验初始化器设置；实验目录不存在；允许普通用户通过 runas 建立新进程。域账户对照仅为文字教学，不依赖多域能力。

### 模拟要求

- SAM 账户域 SID 持久化；RID 分配不得因删除账户而复用旧身份；重命名只修改名称索引，不改变 SID 或组关系。
- 名称解析与 SID 存储分离；删除账户后 ACL 保留原 SID，无法解析时显示 SID，不自动绑定同名新账户。
- Get-LocalUser、Get-LocalGroup、Rename-LocalUser、Remove-LocalUser、New-LocalUser、whoami、icacls、Get-Acl 与 GUI 共用同一状态；未实现的命令应明确报错，不伪造输出。
- 文件 DACL 支持显式与继承 ACE、SID 受托者、OI/CI、继承保护、重置和访问检查；保留管理员与 SYSTEM 的控制权限。
- runas 创建独立身份的进程和令牌；普通用户读取文件必须通过真实模拟访问检查；账户重命名或删除不得悄悄替换旧令牌 SID。

### 验收与反例

| 检查点 | 正向结果 | 反例 |
|---|---|---|
| 重命名 | SID 不变，原 ACE 仍有效 | 只修改界面名称而命令查询不同步 |
| 删除重建 | 新 SID 不同，旧 ACE 保留 | 复用 RID 或按用户名重绑定 ACE |
| 访问检查 | 旧身份允许、新身份拒绝 | 仅根据用户名允许访问 |
| 组授权 | 启用的 Users SID 匹配 ACE 后允许 | 不检查令牌直接允许 |
| 会话隔离 | 新进程使用新 SID | 所有终端共享管理员身份 |

建议以状态断言和实际读取操作联合验收，而不是匹配固定输出字符串。学员练习的观察记录可单独保存，不作为底层状态的替代。本文为教学设计，未在真实 Windows 或当前 WinLab 版本执行验证。
