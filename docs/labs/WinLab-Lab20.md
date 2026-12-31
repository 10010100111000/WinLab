# Lab 20：SAM 安全账户管理器

模块：Windows 身份验证｜建议用时：100–120 分钟
> 验收说明：各 task 以实际操作证据（查询、访问结果、事件、状态改变）验收；文中练习/思考及完成条件中的解释部分为自查，不提交报告、不计验收。

## 实验环境

WS01，Windows 11 Pro，工作组成员，不是域控制器。使用 Windows PowerShell 5.1 的 64 位版本。labadmin 为本地管理员，alice、bob 为普通本地用户。另预置普通账户 SamStudent（全名 SAM Training Account），专用于修改实验；调查任务另有 MaintAdmin、MaintSvc、OldMaint、HelpDesk 等预置账户，不要修改它们。实验另提供 SAM Inspector（`sam-inspector`）教学观察器，只展示账户记录字段与 CredentialPresent，不显示密码或 Hash。所有账户及密码均为隔离环境中的教学数据，凭据见实验凭据面板。

本课延续 Lab 01 的账户管理、Lab 02 的 SID、Lab 08 的注册表和 Lab 13 的访问令牌。命令输出均为教学示例，SID、时间和本地化文字以实际环境为准。需要管理员权限的操作会单独说明。

## Task 1：账户关闭了，为什么文件还认识它？

假设 Alice 在计算机上创建了一个文件。管理员随后禁用了 Alice 的账户，但文件属性中的所有者仍然显示 Alice。这说明账户能否登录与对象如何记录身份不是同一个问题。

Windows 需要一个持久化的账户数据库，保存本地用户、组及其账户属性。SAM（Security Accounts Manager，安全账户管理器）负责管理这些本地安全主体的信息。SAM 既可以指账户管理子系统，也常被用于指其持久化数据库；阅读技术资料时需要结合上下文判断。

打开「计算机管理 → 系统工具 → 本地用户和组 → 用户」（compmgmt.msc），或直接运行 lusrmgr.msc。双击 SamStudent，观察常规选项卡中的全名、描述、账户已禁用等字段。再切换到「隶属于」选项卡，观察账户所在的本地组。

在普通 PowerShell 中执行：

```powershell
Get-LocalUser -Name SamStudent | Format-List Name,FullName,Description,Enabled,SID,PasswordLastSet,LastLogon
```

参数说明：

- `-Name`：指定本地账户名称。
- `Format-List`：按属性逐行显示对象，后面的名称是需要显示的属性。

示例：

```text
Name            : SamStudent
FullName        : SAM Training Account
Enabled         : True
SID             : S-1-5-21-111111111-222222222-333333333-1105
PasswordLastSet : [实验时间]
LastLogon       :
```

LastLogon 为空不应直接解释为账户从未在任何环境登录过；它只反映该查询返回的本地账户属性。SID 的最后一段 1105 是示例 RID，不是固定值。

现在打开命令提示符，执行 `net user SamStudent`。比较两种工具展示的信息。它们不是两套独立的账户数据库，而是通过不同管理接口查询同一逻辑账户。

**练习（自查，不计验收）：** 找出 SamStudent 的 SID、启用状态和所属组。指出哪些属性属于账户本身，哪些描述组关系。不要使用当前终端的 `whoami` 结果代替目标账户信息。

## Task 2：SAM 数据库在哪里？

打开注册表编辑器（`regedit.exe`），定位到 `HKEY_LOCAL_MACHINE\SAM`。使用普通用户观察可见范围，再在提升后的管理员窗口观察。不要更改该键的所有者或访问权限。

SAM 的持久化 hive 通常位于 `%SystemRoot%\System32\config\SAM`，运行时由系统管理并映射到 HKLM\SAM。注册表中的逻辑键和磁盘上的 hive 文件不是两个互不相关的账户库。

在 PowerShell 中查看文件元数据（不读取文件内容）：

```powershell
Get-Item -LiteralPath "$env:SystemRoot\System32\config\SAM" -Force |
    Select-Object FullName,Length,LastWriteTime,Attributes
```

- `-LiteralPath`：按原样解释路径，不使用通配符。
- `-Force`：允许枚举隐藏或系统项，但不会绕过访问控制。
- `Select-Object`：选择输出属性，不修改文件。

如果当前环境拒绝访问，记录错误即可。能看见文件名不代表能够读取数据库内容；管理员身份也不等于自动获得所有对象的访问权。运行中的 hive 还涉及系统持有的文件句柄及共享访问约束。

对照其他 hive：SYSTEM 保存大量系统配置，SECURITY 保存 LSA 策略及受保护的安全信息。它们不应统称为 SAM。账户管理 API 可以返回经过授权的账户属性，并不意味着调用者可以读取所有底层数据库字段。

**练习（自查，不计验收）：** 用自己的话解释为什么 `net user` 可以列出账户，而注册表编辑器不一定允许展开 SAM 的内部数据。不要尝试复制、导出或修改受保护 hive。

## Task 3：账户名称、RID 与组关系

本地账户 SID 通常由本机账户域 SID 和 RID 构成。例如：

```text
S-1-5-21-111111111-222222222-333333333-1105
|---------------- 本机账户域 SID ----------------| RID
```

这里的账户域是本地 SAM 的逻辑命名空间，并不意味着计算机加入了 Active Directory。

```powershell
Get-LocalUser | Select-Object Name,SID,Enabled
Get-LocalGroup | Select-Object Name,SID
Get-LocalGroupMember -SID 'S-1-5-32-544'
```

- `Get-LocalUser`：枚举本地用户。
- `Get-LocalGroup`：枚举本地组。
- `Get-LocalGroupMember -SID`：按组 SID 查询直接成员；544 是内置 Administrators 组的 RID，完整 SID 为 S-1-5-32-544，避免依赖中文或英文组名。

注意内置组使用 S-1-5-32 命名空间，而普通本地账户通常使用 S-1-5-21 开头的本机账户域 SID。不要把所有本地组都归入同一个 SID 前缀。

找到 RID 500 和 501 对应的本地账户。即使账户改名，RID 仍可用于识别这两个内置账户。不能仅凭 RID 判断普通账户的管理员身份；管理员权限还取决于组成员关系、令牌和操作上下文。

在提升后的 PowerShell 中记录 SamStudent 的 SID，然后改名：

```powershell
$before = (Get-LocalUser -Name SamStudent).SID.Value
Rename-LocalUser -Name SamStudent -NewName SamStudent2
$after = (Get-LocalUser -Name SamStudent2).SID.Value
$before -eq $after
```

`-NewName` 指定新账户名称。预期比较结果为 True。再使用计算机管理刷新用户列表，确认名称改变而 SID 不变。随后将账户改回 SamStudent。

**练习（自查，不计验收）：** 为什么改名后原有文件 ACL 通常仍然有效？为什么在另一台计算机上创建同名用户不能自动获得这些权限？结合 Lab 02 的知识回答。

## Task 4：密码不是账户的 SID

账户记录包含身份属性和用于身份验证的受保护凭据信息。SID 用来标识安全主体，不是密码，也不是密码 Hash。

Windows 本地密码身份验证涉及 NT 密码散列等凭据材料。NT Hash 是对密码的 UTF-16LE 表示计算 MD4 所得的 16 字节值；它不是可逆加密，也不是一次登录时发送的 NTLM 挑战响应。SAM 中的凭据材料还受到额外的存储保护。现代系统不应被假定一定保存 LM Hash。

本课不读取真实凭据材料。打开 `sam-inspector` 教学观察器，查看账户记录字段：Name、RID、Enabled、CredentialPresent、PasswordLastSet、SID。观察器不显示真实密码或可复用的凭据。先在提升窗口尝试用弱密码（如 `123`）重置 SamStudent，记录密码策略拒绝；再用符合策略的实验密码重置。

管理员通过「计算机管理 → 本地用户和组 → 用户 → SamStudent → 设置密码」可以重置教学账户密码。注意界面关于加密文件、保存的凭据等可能受影响的警告。管理员重置密码与用户提供旧密码进行密码更改是不同操作。

也可以使用提升后的 PowerShell：

```powershell
$pw = Read-Host '输入新的实验密码' -AsSecureString
Set-LocalUser -Name SamStudent -Password $pw
Get-LocalUser -Name SamStudent | Select-Object SID,PasswordLastSet
Remove-Variable pw
```

- `-AsSecureString`：以 SecureString 接收输入，避免在终端直接显示明文。
- `-Password`：传入新密码对象。
- `Remove-Variable`：移除当前会话中的变量，不代表保证擦除所有内存副本。

预期 SID 不变，PasswordLastSet 更新。记下新密码：Task 5/6 的 runas 必须输入它（预置密码已失效），Task 9 再恢复预置密码。若密码策略拒绝新密码，记录错误并使用符合实验策略的密码，不要为了通过实验关闭密码策略。

**练习（自查，不计验收）：** 密码改变后，为什么文件 ACL 不需要重写？密码最后设置时间能否证明密码强度？

## Task 5：账户状态与身份验证

账户存在不等于账户能够登录。启用状态、密码状态、锁定状态、登录限制及用户权利都可能影响登录。

先使用 `net user SamStudent` 阅读账户启用状态、账户过期时间、密码相关属性及登录限制。打开「本地安全策略 → 账户策略 → 密码策略」及「账户锁定策略」，记录当前设置，不修改全局策略。

在提升后的 PowerShell 中：

```powershell
Disable-LocalUser -Name SamStudent
Get-LocalUser -Name SamStudent | Select-Object Name,Enabled,SID
```

在普通命令提示符中尝试建立一个新的本地登录上下文：

```cmd
runas /user:WS01\SamStudent cmd.exe
```

- `/user:`：指定登录账户，此处明确使用本机账户命名空间。
- `cmd.exe`：成功登录后启动的程序。

输入 Task 4 设置的新密码。禁用账户时预期新登录失败。不要反复尝试错误密码，以免触发锁定策略。若 Secondary Logon 服务不可用，先记录环境问题，不能将服务故障误判为账户禁用。

管理员重新启用账户：

```powershell
Enable-LocalUser -Name SamStudent
```

再次执行 runas，成功后在新窗口运行 `whoami /user`。注意新窗口的身份与原窗口不同。关闭新窗口，避免混淆后续实验。

**练习（自查，不计验收）：** 比较禁用前后的 SID 和 Enabled。指出账户状态变化影响的是新身份验证还是文件中已经保存的 SID。

## Task 6：账户数据库不是访问令牌

先用 SamStudent（Task 4 的新密码）成功启动一个 cmd 窗口，执行 `whoami /all`，保持窗口打开。管理员随后禁用 SamStudent。在已有窗口中再次运行 `whoami /user`。另从原窗口发起一次新的 runas 登录。

预期：已有进程的令牌不会因为账户被禁用而自动消失；新的登录通常失败。实际资源访问还可能受服务重新验证、会话终止或其他安全策略影响，因此不能把这个结论扩展为所有网络会话永久有效。

理解以下时间关系：

1. SAM 保存账户记录。
2. 本地身份验证使用适用的账户信息和凭据验证机制。
3. LSA 建立登录会话并协调令牌生成。
4. 进程持有访问令牌，访问对象时使用令牌中的安全上下文。
5. 后续账户修改不等于直接修改所有已存在的令牌。

重新启用账户并关闭实验窗口。下一课会进一步介绍 LSA 和 LSASS 的职责。

**练习（自查，不计验收）：** 如果管理员将用户移出某个组，为什么调查现有进程时仍需要查看 `whoami /groups`，而不是只查看账户当前的组成员关系？

## Task 7：本地账户与域账户的边界

执行：

```powershell
Get-CimInstance -ClassName Win32_ComputerSystem |
    Select-Object Name,Domain,PartOfDomain,DomainRole
```

- `-ClassName`：指定 CIM 类。
- `PartOfDomain`：表示计算机是否为域成员。
- `Domain`：在工作组计算机上可能返回工作组名称，不能仅凭这个字段判断加入域。
- `DomainRole`：计算机角色的数值属性。

本实验为工作组环境。`WS01\alice` 明确表示本机账户；在支持该写法的登录界面中，`.\Alice` 也表示本机账户。域环境中的 `CORP\Alice` 则指向另一个账户命名空间。两者即使名称和密码相同，也不是同一个安全主体。

成员服务器仍有本地 SAM，同时可以使用域账户。域账户由 AD DS 管理，不能把域用户数据库理解为每台成员机 SAM 的副本。域控制器正常运行时的账户管理以 AD DS 为中心，不提供普通成员机那样的本地用户和组管理；目录服务还原模式账户属于特殊情况。

本课只要求区分这些边界，不要求部署域控制器。域身份验证将在后续模块展开。

**练习（自查，不计验收）：** 给定两台同名用户的机器，说明应收集哪些证据才能判断它们是否代表同一个安全主体。

## Task 8：独立调查——识别账户配置问题

场景：管理员发现服务器上有多个名称相似的维护账户，需要判断哪些账户仍然启用、哪些具有管理员组成员关系、哪些只是普通账户。你只负责调查，不修改账户。

预置数据由环境生成：一个改名的内置管理员账户（RID 500，工作站上禁用）、一个启用的普通维护账户 MaintSvc、一个禁用的旧维护账户 OldMaint，以及一个普通名称但属于 Administrators 的账户 HelpDesk。不要根据名称猜测权限。

使用本课命令及计算机管理逐个调查四个目标账户（Get-LocalUser 枚举、`net user OldMaint`、`net user HelpDesk`、按 SID 查 Administrators 成员），按下表自查记录（不提交报告）：

| 账户 | SID | Enabled | 管理员组直接成员 | 密码最后设置时间 | 证据来源 |
|---|---|---|---|---|---|
| 自行调查 | | | | | |

进一步区分直接组成员关系与实际令牌中的有效管理员组属性。当前账户配置只能作为权限调查线索，不能证明某个进程已经提升。密码设置时间也不能证明密码泄露、弱密码或账户被滥用。

验收：四个目标账户都被实际查询过（cmdlet 与 net user 两种界面、Administrators 按 SID 查询），且 RID 500、禁用账户、普通名称的管理员组成员均与查询结果一致。本机账户命名空间的说明为自查。

## Task 9：恢复与知识检查

恢复 SamStudent 的名称、启用状态；提升窗口把密码重置回实验预设密码 `WinLab2026!` 后再 `Get-LocalUser -Name SamStudent` 复查。关闭额外登录窗口。不要恢复真实系统的账户密码或修改其他账户。

回答：

- SAM、LSA、访问令牌分别解决什么问题？
- 为什么 SAM 注册表键的访问限制与账户枚举接口的授权不是同一件事？
- 为什么账户改名和密码重置不改变 SID？
- 为什么禁用账户不能直接等同于终止所有已有进程？
- 为什么不能通过用户名判断账户是否具有管理员权限？
- 本地 SAM 与 AD DS 账户数据库有何区别？

---

## 开发者附录（不向学员展示）

本节是实现需求，不代表 WinLab 当前已经支持这些能力。以实际 Windows 行为为基准，后续逐项补足。

### 统一状态模型

本地账户库以机器账户域 SID 和独立 RID 分配器为基础。用户记录保存名称、SID、启用状态、描述、密码设置时间及适用账户限制；组关系引用 SID 而非名称。内置组与本地账户域分别建模。账户改名必须更新名称索引，不改变 SID 或组引用。密码验证数据仅使用隔离教学环境的合成数据，不将真实凭据或可复用 Hash 暴露给学员接口。

GUI、net user、LocalAccounts cmdlet 和注册表观察视图读取同一逻辑状态。注册表视图应表达受保护 hive 的访问限制，不允许为了教学方便直接暴露账户凭据。登录服务从账户库读取当前状态，成功后创建独立登录会话和令牌快照；不能让已有令牌动态引用可变组列表。账户禁用不应自动删除进程。实验重置需同时恢复账户状态与实验会话。

### 验收条件

| 编号 | 操作 | 预期 |
|---|---|---|
| 1 | GUI 查询账户 | 与 Get-LocalUser 的 SID、状态一致 |
| 2 | 普通用户枚举账户 | 返回允许查询的属性，不泄露凭据 |
| 3 | 普通用户访问受保护 SAM 内部键 | 按授权拒绝，不返回伪造内容 |
| 4 | Force 枚举 | 不绕过 ACL |
| 5 | 账户改名 | SID、组关系及已有 ACL 不变 |
| 6 | 按旧名称查询改名账户 | 查询失败 |
| 7 | 内置管理员改名 | RID 500 仍可识别 |
| 8 | 重置密码 | SID 不变，密码设置时间更新 |
| 9 | 不符合密码策略 | 拒绝修改，旧状态保持 |
| 10 | 禁用账户 | 新登录失败 |
| 11 | 重新启用且凭据正确 | 在其他登录条件满足时成功 |
| 12 | 已有进程后禁用账户 | 已有令牌不被直接删除 |
| 13 | 两台机器同名账户 | SID 不同，不共享本地账户授权 |
| 14 | 查询管理员组 | 以 SID 返回真实直接成员 |
| 15 | 非管理员尝试禁用他人账户 | 拒绝，状态不变 |
| 16 | 独立调查 | 根据实际账户状态判定，不匹配预设命令字符串 |
| 17 | 重置实验 | 恢复预置账户、会话和实验文件 |

### 待验证事项

Windows Server 2025 实机核对：SAM 根键可见范围、普通用户账户枚举权限、LastLogon 字段表现、runas 失败状态与 Secondary Logon 服务依赖、密码策略及本地化输出。教学观察器仅展示合成字段，不能冒充原生 Windows 工具。当前教案未执行实机或 WinLab E2E 测试，也未修改仓库代码。
