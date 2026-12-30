# Lab 40：Active Directory 组账户与组作用域

假设财务部门有 30 名员工，他们都需要读取文件服务器上的财务报表。管理员可以逐个为员工授予权限，但每次员工入职、离职或调岗，都需要重新检查文件服务器上的访问控制列表。随着服务器数量增加，这种管理方式很容易遗漏权限。

Active Directory 安全组提供了一种间接管理权限的方式：将具有共同职责的账户加入组，再将资源权限授予组。本节将亲手建立这套关系，并观察目录中的组成员关系如何影响实际访问。

> 参考 Windows Server 2019。以下输出为预期教学行为，不代表已经在 WinLab 中运行验证。

## 实验环境

| 对象 | 配置 |
|---|---|
| SRV01 | 域控制器、DNS，192.168.10.10 |
| WS01 | 域成员客户端，192.168.10.20 |
| FS01 | 成员文件服务器，192.168.10.30 |
| 域 | corp.example.com（CORP） |
| 用户 | alice（财务）、bob（普通员工） |
| OU | Groups、Employees，均位于域根下 |
| 资源 | FS01 上的 D:\\Finance，预置 report.txt |

使用独立快照。两个用户均为普通域用户，不属于特权组。FS01 上的共享 Finance 预先配置共享读取权限给 Authenticated Users；NTFS 仅保留 SYSTEM 和本地 Administrators 的完全控制权限，且不继承上级目录的宽泛权限。管理员操作与普通用户操作分别在对应会话中执行。所有实验仅针对模拟环境。

## Task 1：为什么需要组？

组（Group）是用于组织账户的目录对象。组可以包含用户、计算机以及其他符合嵌套规则的组。安全组具有 SID，可以作为访问控制项中的受托者。组本身不是供用户输入密码登录的账户。

例如，Alice 和 Bob 是两个独立的用户。如果将 Alice 加入财务安全组，再将读取权限授予该组，那么 Alice 可以通过组成员身份获得访问权限。Bob 不属于该组，就不会因为这一条授权而获得权限。

注意：组成员关系本身并不意味着具有某种文件权限。必须存在资源授权，或者系统通过其他机制为该组赋予相应能力。

### 查看现有组

在 SRV01 打开“服务器管理器”→“工具”→“Active Directory 用户和计算机”，也可以运行 `dsa.msc`。展开域，查看 Users 和 Builtin 容器。

```powershell
Get-ADGroup -Filter * | Select-Object Name,GroupCategory,GroupScope
```

- `Get-ADGroup`：查询 AD 组对象，需要 ActiveDirectory 模块。
- `-Filter *`：匹配搜索范围内所有组。
- `GroupCategory`：安全组或分发组。
- `GroupScope`：全局、域本地或通用作用域。

Builtin 是容器名称，不是一种普通的组作用域。内置组具有特殊的系统语义，不能仅凭名称推断其权限。

在 WS01 上执行 `Get-LocalGroup`，比较结果。这个命令查询当前计算机的本地组，不等于查询 AD 域本地组。域本地组是目录对象，而成员计算机的本地组由该计算机管理。

### 练习

1. 安全组能否直接使用密码登录？
2. Alice 加入一个新建安全组后，是否自动获得财务文件的读取权限？
3. 域本地组和成员计算机的本地组是否相同？

## Task 2：安全组与分发组

AD 将组分为安全组（Security Group）与分发组（Distribution Group）。安全组用于访问控制，也可以在支持的邮件系统中用于邮件分发；分发组主要用于组织邮件收件人，不能作为有效的安全授权组参与 Windows 访问检查。

组类型与组作用域是两个不同维度。例如，一个全局组可以是安全组，也可以是分发组。不能将“全局组”理解为“具有全域管理权限的组”。

### 创建两种组

在“Active Directory 用户和计算机”中右击 Groups 组织单位，选择“新建”→“组”。分别创建 GG_Finance 和 Mail_Finance，均选择“全局”作用域，前者选择“安全”，后者选择“通讯”（分发组）。

也可以使用以下 PowerShell 命令代替图形化创建，不要重复创建同名对象：

```powershell
$ou = 'OU=Groups,DC=corp,DC=example,DC=com'
New-ADGroup -Name GG_Finance -GroupScope Global -GroupCategory Security -Path $ou
New-ADGroup -Name Mail_Finance -GroupScope Global -GroupCategory Distribution -Path $ou
Get-ADGroup GG_Finance -Properties groupType | Select Name,GroupCategory,GroupScope,groupType,SID
Get-ADGroup Mail_Finance -Properties groupType | Select Name,GroupCategory,GroupScope,groupType,SID
```

- `-Name`：组对象名称。
- `-GroupScope`：指定组作用域。
- `-GroupCategory`：指定组类别。
- `-Path`：对象所在容器或 OU 的 DN。
- `-Properties groupType`：额外读取底层组类型位标志。

`groupType` 中 0x2 表示全局组，0x4 表示域本地组，0x8 表示通用组；0x80000000 表示启用安全属性。全局安全组通常显示为有符号整数 -2147483646，全局分发组则为 2。负数不是错误，而是最高位被设置后的有符号表示。内置组还可能包含其他标志。

不要根据分发组是否存在 objectSid 属性来判断其能否参与授权；关键是安全启用标志以及实际令牌构建规则。

### 练习

1. 全局组是否必然是安全组？
2. 为什么两个组的 groupType 不同？
3. 邮件分发功能是否需要 WinLab 实现 Exchange 才能讲解组类别？

## Task 3：全局、域本地与通用组

组作用域决定哪些对象能够成为组成员，以及该组通常可以在哪些范围内被用于资源授权。作用域不是权限等级。

| 作用域 | 可以包含的典型成员 | 授权范围 |
|---|---|---|
| 全局（Global） | 同域账户、同域全局组 | 本林及信任关系允许的其他域 |
| 域本地（Domain Local） | 受信任域账户、全局组、通用组，以及同域域本地组 | 组所在域的资源 |
| 通用（Universal） | 同林各域账户、全局组、通用组 | 本林及信任关系允许的其他域 |

信任关系、身份验证限制和资源 ACL 仍然影响最终访问。上表描述常见 AD DS 安全组规则，不表示跨域访问自动成功。

### 创建资源组和通用组

```powershell
New-ADGroup -Name DL_Finance_Read -GroupScope DomainLocal -GroupCategory Security -Path $ou
New-ADGroup -Name UG_Finance -GroupScope Universal -GroupCategory Security -Path $ou
```

在图形化管理工具中打开各组属性，观察“组作用域”和“组类型”。全局组通常用于组织同域中职责相同的账户；域本地组通常用于表达资源权限；通用组适合汇总林中多个域的成员关系。通用组成员关系会涉及全局编录复制，因此不应不加区分地将所有组设计为通用组。

### 验证嵌套限制

```powershell
Add-ADGroupMember -Identity DL_Finance_Read -Members GG_Finance
Add-ADGroupMember -Identity GG_Finance -Members DL_Finance_Read
```

第一条应成功；第二条应失败，因为全局组不能包含域本地组，而且此时还会构成循环关系。为了单独验证作用域限制，可另建一个没有任何成员关系的域本地测试组，再尝试将其加入 GG_Finance，预期仍失败。

- `-Identity`：要修改的目标组。
- `-Members`：准备加入目标组的成员对象。

阅读错误信息并重新查询成员，确认失败的操作没有改变目录状态。不同 Windows 版本或模拟实现的错误文字可以不同，但拒绝结果必须一致。

### 练习

1. 全局组能否包含同域的域本地组？
2. 为什么域本地组适合表示某个文件服务器上的资源权限？
3. 通用组是否天然拥有整个林的管理员权限？

## Task 4：直接成员与嵌套成员

在企业目录中，用户不一定直接加入具有资源权限的组。组之间可以形成嵌套关系。Alice 属于 GG_Finance，而 GG_Finance 属于 DL_Finance_Read，那么 Alice 就是后者的间接成员。

```powershell
Add-ADGroupMember -Identity GG_Finance -Members alice
Get-ADGroupMember -Identity GG_Finance
Get-ADGroupMember -Identity DL_Finance_Read
Get-ADGroupMember -Identity DL_Finance_Read -Recursive
```

- `Get-ADGroupMember`：查询指定组的成员。
- `-Recursive`：递归展开嵌套成员，返回层级中的叶成员，而不是完整的关系路径。

在不使用 `-Recursive` 时，DL_Finance_Read 的直接成员应包含 GG_Finance，而不是 Alice。使用递归查询时，应能看到 Alice。Bob 不应出现在结果中。

再查看用户对象：

```powershell
Get-ADUser alice -Properties memberOf,primaryGroupID | Select Name,memberOf,primaryGroupID
```

`memberOf` 是直接成员关系的反向链接，不是完整的有效组列表，也通常不包含通过 primaryGroupID 表达的主组。默认情况下普通域用户的主组通常是 Domain Users，RID 为 513。

在“Active Directory 用户和计算机”中打开 Alice 的属性，选择“隶属于”选项卡；再打开 GG_Finance 的属性，查看“成员”和“隶属于”。从两个方向观察同一条成员关系。

### 练习

1. Alice 是否为 DL_Finance_Read 的直接成员？
2. 为什么仅查看 Alice 的 memberOf 可能遗漏资源授权路径？
3. 递归查询是否能直接告诉你某个组对文件拥有何种权限？

## Task 5：使用 AGDLP 管理资源权限

AGDLP 是一种常见的权限组织方式，并非 Windows 强制要求的协议。

- A（Accounts）：账户，例如 Alice。
- G（Global Groups）：按业务职责组织账户，例如 GG_Finance。
- DL（Domain Local Groups）：按资源和访问级别组织授权，例如 DL_Finance_Read。
- P（Permissions）：资源上的权限，例如读取财务目录。

```text
alice → GG_Finance → DL_Finance_Read → Finance 目录读取权限
```

当新员工加入财务部门时，只需修改业务组成员；当财务部门需要访问新资源时，可调整业务组与资源组的关系。这将人员管理和资源权限管理分离。

### 配置 NTFS 权限

在 FS01 使用管理员会话打开 D:\\Finance 的“属性”→“安全”→“编辑”→“添加”。位置选择 CORP 域，输入 DL_Finance_Read，检查名称后授予“读取和执行”，保留系统和管理员原有权限。

命令行等价操作：

```cmd
icacls D:\Finance /grant "CORP\DL_Finance_Read:(OI)(CI)RX"
icacls D:\Finance
```

- `/grant`：添加或扩展指定主体的允许权限。
- `(OI)`：对象继承，供子文件继承。
- `(CI)`：容器继承，供子目录继承。
- `RX`：读取和执行。

检查 report.txt 是否继承该权限。实验预置文件必须启用继承，否则需要检查文件自身 ACL。

### 使用普通用户验证

在 WS01 分别以 Alice 和 Bob 建立新的登录会话，打开 `\\FS01\Finance\report.txt`，或执行：

```powershell
Get-Content '\\FS01\Finance\report.txt'
```

Alice 应能读取，Bob 应被拒绝。Alice 尝试在共享目录新建文件也应失败，因为当前共享权限和 NTFS 权限都不允许普通用户写入。网络文件访问同时受共享权限与 NTFS 权限约束，不能仅根据其中一项推断结果。

### 练习

1. 哪个组直接出现在资源 ACL 中？
2. 为什么 Bob 即使是域用户也不能读取报表？
3. 如果 Alice 调离财务部门，应优先修改哪条关系？

## Task 6：组成员变化与访问令牌

AD 中的组成员关系是目录状态；访问令牌是 Windows 在建立安全上下文时生成的授权信息。两者并不是实时同步的同一个对象。

在 Alice 的 WS01 会话中执行：

```cmd
whoami /user
whoami /groups
```

- `/user`：显示当前用户身份及 SID。
- `/groups`：显示当前令牌中的组及其属性。

检查 GG_Finance 是否存在。不要强制要求资源域的域本地组一定出现在客户端交互式令牌中；资源服务器建立网络登录安全上下文时也可能根据资源域成员关系扩展组信息。文件访问应以 FS01 的实际授权结果为准。

在 SRV01 管理员会话中执行：

```powershell
Remove-ADGroupMember -Identity GG_Finance -Members alice -Confirm:$false
Get-ADGroupMember GG_Finance
```

`-Confirm:$false` 关闭本次确认提示，仅用于明确知道目标的实验操作。此时目录已不再包含 Alice 的成员关系，但原有交互式令牌不会因此立即重建。

返回 Alice 的旧会话，再执行 `whoami /groups`。观察旧令牌中的 GG_Finance。已有 SMB 会话和已签发的 Kerberos 票据也可能保留旧授权信息，不能保证撤销后下一次网络读取必然立即失败。

注销 Alice，确保旧 SMB 会话不再被复用，再重新登录并访问共享。新安全上下文应不再具有该授权路径，读取应失败。实验采用单 DC，排除复制延迟。

重新将 Alice 加入 GG_Finance 并建立新会话，验证读取恢复。

### 练习

1. 为什么目录成员已删除，旧令牌仍可能显示该组？
2. `klist purge` 是否会重建当前进程的访问令牌？
3. 为什么测试权限撤销需要区分目录、票据、登录会话和 SMB 会话？

## Task 7：多域环境与 AGUDLP

如果企业林中有多个域，例如 corp.example.com 和 branch.corp.example.com，每个域都可以用自己的全局组组织财务人员。通用组可以汇总这些全局组，再加入资源所在域的域本地组。

```text
CORP\\alice → CORP\\GG_Finance ─┐
                                ├→ UG_Finance → CORP\\DL_Finance_Read → P
BRANCH\\carol → BRANCH\\GG_Finance ┘
```

这就是 AGUDLP，其中 U 表示 Universal Group。它适用于需要跨域汇总职责的场景，不是所有多域部署都必须采用的方案。AGDLP 也可以在符合信任和作用域规则的跨域场景使用。

在当前单域环境中，先建立等价的嵌套层次：

```powershell
Add-ADGroupMember UG_Finance -Members GG_Finance
Add-ADGroupMember DL_Finance_Read -Members UG_Finance
Remove-ADGroupMember DL_Finance_Read -Members GG_Finance -Confirm:$false
Get-ADGroupMember DL_Finance_Read
Get-ADGroupMember DL_Finance_Read -Recursive
```

建立新会话后，Alice 应仍能读取报表。ACL 没有变化，但授权路径增加了一层。该操作仅验证单域中的通用组嵌套，不等于验证跨域身份验证或全局编录复制。

如果未来 WinLab 支持多域林，再增加 BRANCH 域的 Carol，验证同林跨域成员关系。不同林之间的通用组成员限制不能简单套用同林规则；跨林授权需要另外考虑信任关系和外部安全主体等机制。

### 练习

1. AGUDLP 中通用组承担什么职责？
2. 单域实验成功能否证明跨域认证已经实现？
3. 为什么不需要修改 Finance 目录 ACL 就能改变人员组织方式？

## Task 8：从安全评估角度分析组关系

在获得授权的企业安全评估中，组信息可以帮助判断账户可能拥有的访问能力。但组名称只是命名约定，不能直接证明权限。例如，一个名为 IT_Admins 的自定义组可能没有任何管理权限，而普通名称的组可能被赋予敏感资源权限。

在安装了 RSAT 且能连接目录服务的普通域用户会话中执行：

```powershell
Get-ADGroup -Filter * | Select Name,GroupScope,GroupCategory,SID
Get-ADGroupMember DL_Finance_Read -Recursive
Get-ADPrincipalGroupMembership alice | Select Name,GroupScope
```

`Get-ADPrincipalGroupMembership` 用于查询主体所属的组，需要全局编录支持；不能将它当成完整的跨域资源授权或令牌分析工具。普通用户通常可以读取大量目录信息，但读取权限可由目录 ACL 调整。查询成功不意味着可以修改组成员。

在 FS01 管理员会话中查看资源证据：

```powershell
(Get-Acl 'D:\Finance').Access | Select IdentityReference,FileSystemRights,AccessControlType,IsInherited
Get-SmbShareAccess -Name Finance
```

- `Get-Acl`：读取对象安全描述符中的访问控制信息。
- `Access`：显示访问规则。
- `IdentityReference`：规则对应的主体。
- `FileSystemRights`：文件系统权限。
- `AccessControlType`：允许或拒绝。
- `IsInherited`：是否继承。
- `Get-SmbShareAccess`：查看 SMB 共享授权。

根据目录关系、资源 ACL 和实际访问结果绘制 Alice 的授权路径。最后使用 Bob 的普通用户会话尝试通过管理工具修改 GG_Finance 的成员，预期在默认且未委派的实验配置下被拒绝。目录读取能力与目录修改能力是两回事。

### 综合练习

1. 找出 Alice 到 Finance 读取权限的完整关系路径。
2. 给出至少两类证据证明 Bob 不具有该资源的读取权限。
3. 为什么只枚举 Domain Admins 不足以完成企业权限评估？
4. 设计一个新的财务写入组，但不修改现有读取组的权限。说明还需调整哪些共享权限。

---

## 教师参考答案

| Task | 参考结论 |
|---|---|
| 1 | 组不是登录账户；成员关系需结合授权；域本地组与机器本地组不同。 |
| 2 | 类别和作用域独立；groupType 是位标志；不需要真实邮件服务器。 |
| 3 | 全局组不能包含域本地组；域本地组适合资源域授权；通用组不是管理员组。 |
| 4 | Alice 是间接成员；memberOf 不递归且不含通常的主组关系；递归成员不等于资源权限。 |
| 5 | DL_Finance_Read 出现在 ACL；Bob 无匹配授权；调岗优先修改业务组成员。 |
| 6 | 旧令牌不会实时重建；清除票据不重建令牌；不同会话和缓存有独立生命周期。 |
| 7 | 通用组汇总同林多域业务组；单域实验不能证明跨域能力；资源组 SID 未变。 |
| 8 | Alice 经 GG、UG、DL 到 ACL；Bob 缺少有效授权且实测拒绝；特权可能来自自定义组及委派；写入需同时允许共享和 NTFS 写入。 |

## WinLab 开发者附录

### 状态模型

- 目录组：objectGUID、objectSid、DN、sAMAccountName、groupType、直接成员 ID 集合；组名不可作为稳定主键。
- 用户：主组 RID 与普通成员关系独立；memberOf 由正向成员关系派生。
- 组操作：校验作用域、对象类型、域归属及调用者修改权限；递归遍历必须防止循环导致无限递归，不应假设真实 AD 一定拒绝所有循环关系。
- 登录会话：保存生成时的令牌快照；目录变化不直接修改旧令牌。
- 资源：共享 ACL、NTFS ACL、继承状态独立；网络登录上下文与客户端交互式令牌独立。
- 单域阶段不伪造跨域信任、GC 复制或真实 Kerberos 协议。尚未实现的能力在 UI 明确标注。

### 自动判题与 E2E 验收

| 检查项 | 判定依据 |
|---|---|
| 创建组 | 实际目录对象存在，类别和作用域正确，SID 唯一 |
| 非法嵌套 | 独立域本地组加入全局组失败，目录状态不变 |
| 递归成员 | 直接查询返回组，递归查询返回 Alice，不返回 Bob |
| 资源授权 | ACL 以资源组 SID 授权，Alice 可读不可写，Bob 不可读 |
| 权限撤销 | 旧令牌保持原状态；新会话不再具有相应访问能力 |
| 权限恢复 | 重新加入后新会话可读，未修改资源 ACL |
| 通用组 | 替换为 GG→UG→DL 后读取仍成功 |
| 目录权限 | Bob 可查询允许读取的属性，但不能修改未委派组 |

E2E 应从独立快照开始，通过实际 UI 或命令接口修改共享状态，再从另一接口读取验证。不要以命令文本匹配、固定输出或学员点击完成按钮作为权限实验的通过依据。对多域场景单独建立测试套件，当前单域教案不以多域实现为发布前置条件。
