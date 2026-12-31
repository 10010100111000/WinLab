# Lab 04：Windows 文件访问权限

建议用时：90–120 分钟。前置课程：Lab 01–03。

## 实验背景

Research 部门有一份研究记录。Alice 负责维护，Bob 只负责阅读，Charlie 不属于该部门。三人使用同一台 Windows 计算机。我们希望系统能够区分这三个人，而不是依赖他们自觉遵守规定。

Windows 通过访问控制实现这一要求。你将亲自配置权限、切换身份、尝试访问，再解释系统为什么允许或拒绝操作。不要只看权限界面：配置结果和实际访问结果需要相互印证。

## 实验环境

使用独立工作站 WS01（Windows 11 Pro），C: 为 NTFS。预置普通本地用户 alice、bob、charlie，另有本地管理员账户 labadmin；三名普通用户不属于 Administrators。预置本地安全组 ResearchReaders（bob 为成员）、ResearchEditors（alice 为成员）。各账户密码见实验面板的“凭据”，不使用真实业务凭据。labadmin 登录后是 UAC 过滤令牌：需要管理员权限时，用 `Start-Process powershell -Verb RunAs` 打开提升的 PowerShell，或在安全页点 Edit 后同意 UAC 提示。

管理员预置 C:\WinLab\Research\note.txt，内容为 `Research draft`。Research 目录禁用来自父目录的继承，DACL 仅保留 SYSTEM 和 Administrators 完全控制，以及三名学员用户所属 Users 组的读取和执行权限（应用到此文件夹、子文件夹和文件）。目录及文件所有者为 Administrators。父目录允许三名用户遍历。实验中逐步替换这条 Users 权限。所有操作限定于该实验目录，不修改系统目录。每个 Task 接续前一 Task，独立练习另有初始状态。

使用 Windows PowerShell 5.1；标明 CMD 的命令在命令提示符中执行。以下输出均为教学示例，不是实机采集记录。SID、语言和账户前缀随环境变化。

## Task 1：同一个文件，不同的操作

先以 Bob 登录。打开文件资源管理器，在地址栏输入 `C:\WinLab\Research`，双击 note.txt。尝试修改内容并保存。能读取不意味着能够写入。注意记事本可能提供另存为选项；另存到其他目录不代表原文件可写。

打开 PowerShell：

```powershell
whoami
Get-Content -LiteralPath 'C:\WinLab\Research\note.txt'
Add-Content -LiteralPath 'C:\WinLab\Research\note.txt' -Value 'Bob edit' -ErrorAction Stop
```

- `whoami`：显示当前命令进程所使用的用户身份。
- `-LiteralPath`：按字面解释路径，不将方括号等字符当作通配符。
- `-Value`：指定追加的内容。
- `-ErrorAction Stop`：将此命令的非终止错误提升为终止错误，便于明确观察失败。

预期读取成功，追加失败，原文件不变。错误文字可能是“拒绝访问”或 UnauthorizedAccessException。不要把错误消息当成唯一证据：管理员随后读取原文件，确认没有出现 Bob edit。

Windows 的权限不是一个简单的“可访问/不可访问”开关。读取、写入、删除、修改权限是不同的操作。程序打开文件时会请求相应的访问权。

**练习：** 以 Bob 实际读取并尝试写入（验收核对实际 I/O 记录）。解释为什么能够看到文件内容却不能保存修改。

## Task 2：在图形界面中认识安全描述符

切换至 labadmin。右键 note.txt → 属性 → 安全。选择 Users，查看下方权限列表。再单击“高级”，打开“高级安全设置”。修改权限需要提升：安全页点 Edit 时同意 UAC，或先用 `Start-Process powershell -Verb RunAs` 打开提升的 PowerShell 再运行 icacls。

注意四类信息：所有者、主体、访问权限、继承来源。主体可以是用户、组或其他安全主体，并不局限于一个具体的人。

文件关联的安全描述符（Security Descriptor）包含所有者 SID、主要组 SID、DACL 和 SACL 等信息；其中 DACL 用于访问控制，SACL 可用于审计及其他系统安全信息。这里先研究 DACL。

DACL 是由 ACE 组成的列表。每条访问控制项（ACE）描述某个安全主体的允许或拒绝权限，以及适用范围等信息。图形界面显示的账户名称是便于阅读的表示，实际身份依据 SID。

```powershell
$acl = Get-Acl -LiteralPath 'C:\WinLab\Research\note.txt'
$acl | Format-List Owner,Group,AreAccessRulesProtected
$acl.Access | Format-Table IdentityReference,FileSystemRights,AccessControlType,IsInherited -AutoSize
```

- `Get-Acl`：获取对象的安全描述符表示。
- `Owner`：所有者；不等同于拥有全部数据访问权限。
- `AreAccessRulesProtected`：DACL 是否受到保护，不接受正常父级继承。
- `IdentityReference`：ACE 对应的主体。
- `FileSystemRights`：权限集合。
- `AccessControlType`：Allow 或 Deny。
- `IsInherited`：该 ACE 是否为继承项。

示例：Users 对应 ReadAndExecute、Allow、True；SYSTEM 对应 FullControl、Allow、True。实际名称可能带 BUILTIN 或 NT AUTHORITY 前缀。

**练习：** 找到 Bob 能够读取文件的那条组 ACE。为什么不必出现 Bob 的名字？联系 Lab 01 中的组成员关系。

## Task 3：配置部门权限

管理员在 Research 文件夹的“属性 → 安全 → 高级”中添加 ResearchReaders，类型为允许，应用于“此文件夹、子文件夹和文件”，基本权限选择“读取和执行”。再添加 ResearchEditors，授予“修改”，范围相同。最后移除实验目录中原有的 Users 读取 ACE；保留 SYSTEM 和 Administrators 的完全控制。

先添加新规则再删除旧规则，避免操作中断。不要修改 C: 根目录权限。

也可在管理员 CMD 中使用：

```cmd
icacls C:\WinLab\Research /grant ResearchReaders:(OI)(CI)RX
icacls C:\WinLab\Research /grant ResearchEditors:(OI)(CI)M
icacls C:\WinLab\Research /remove:g *S-1-5-32-545
icacls C:\WinLab\Research\note.txt
```

图形界面和命令行是两种完成同一任务的方式，不必重复配置。

- `/grant`：添加允许权限；未使用 `:r` 时与已有显式允许权限合并。
- `/remove:g`：移除指定主体的允许 ACE。
- `*S-1-5-32-545`：以 SID 指定内置 Users 组，避免系统语言差异。
- `(OI)`：对象继承，适用于文件等非容器子对象。
- `(CI)`：容器继承，适用于子目录。
- `RX`：读取和执行；`M`：修改；`F`：完全控制。
- `(I)`：输出中表示该 ACE 是继承得到的，不是这里手工指定的继承范围。

分别以 Alice、Bob、Charlie 的新登录会话执行 Task 1 的读取与追加命令。Alice 应能读写，Bob 应能读但不能追加，Charlie 应无法读取。每次使用 whoami 确认身份。

如果结果不符，先检查文件是否仍有其他允许 ACE、组成员关系是否正确，以及是否误用了管理员窗口。不要通过添加 Everyone 完全控制来解决问题。

**练习：** 制作三名用户的读写结果表，并指出每个允许结果来自哪条 ACE。

## Task 4：读取、修改与完全控制不是一回事

回到管理员会话，查看 Research 的高级安全设置，双击 ResearchEditors 的 ACE，再选择“显示高级权限”。基本权限是若干具体访问权的组合。

读取数据、写入数据、追加数据、读取属性、删除、读取权限、更改权限、取得所有权是不同的权利。文件和目录的某些访问权使用相同位值但语义不同，例如文件的读取数据与目录的列出文件夹。

让 Alice 在 Research 中创建临时文件 alice-test.txt，再修改、删除它。然后让 Alice 尝试在 note.txt 的安全界面添加一个新主体。note.txt 仍由 Administrators 所有，Alice 只有修改权限，预期不能更改其 DACL。不要用 Alice 自己创建的文件验证此结论，因为创建者可能成为所有者。

```powershell
New-Item -Path 'C:\WinLab\Research\alice-test.txt' -ItemType File
Set-Content -LiteralPath 'C:\WinLab\Research\alice-test.txt' -Value 'test'
Remove-Item -LiteralPath 'C:\WinLab\Research\alice-test.txt'
```

- `-ItemType File`：创建文件而非目录。
- `Set-Content`：替换文件内容，不同于 Add-Content 的追加。
- `Remove-Item`：删除对象，不是清空文件内容。

删除还可能由父目录的 Delete Child 权限允许，因此不能仅凭文件自身没有 Delete 权限断言无法删除。

**练习：** 解释为什么“修改”不是“完全控制”，以及为什么测试修改 ACL 时需要选择管理员拥有的文件。

## Task 5：理解权限继承

管理员在 Research 下新建 Archive 子目录，再创建 old.txt。查看两者的高级安全设置，注意“继承自”列。运行：

```cmd
icacls C:\WinLab\Research\Archive
icacls C:\WinLab\Research\Archive\old.txt
```

父目录的可继承 ACE 可以传播到子对象，但子对象仍然拥有自己的安全描述符。继承不是每次访问时简单地把所有父目录权限相加。

在 Archive 的高级安全设置中选择“禁用继承”，然后选择“将继承的权限转换为此对象的显式权限”。观察权限仍存在，但继承来源发生变化。保留 SYSTEM 和 Administrators 权限。

在 Research 上临时添加 Charlie 的读取和执行权限，应用到此文件夹、子文件夹和文件。比较 note.txt 和 Archive\old.txt。前者应获得新继承项，后者不应通过受保护的 Archive 获得这条新权限。以 Charlie 实际读取两份文件验证。**先单击任务面板的“检查”确认这一状态，再移除 Research 上临时添加的 Charlie ACE**；检查读取的是清理前的临时授权状态，提前移除会使检查失败。

禁用继承时的另一个选项是删除所有继承权限。这可能导致对象失去原有访问规则，不能与转换为显式权限混为一谈。

**练习：** 解释为什么禁用继承并不必然导致访问失败。指出保护状态和显式 ACE 的区别。

## Task 6：允许与拒绝如何共同作用

管理员临时将 Bob 加入 ResearchEditors，同时保留 ResearchReaders 成员关系。Bob 注销并重新登录，检查：

```cmd
whoami /groups
```

`/groups` 显示当前访问令牌中的组及属性，而不是实时查询账户数据库。Bob 现在应获得修改权限。

管理员在 note.txt 的高级安全设置中添加 Bob 的显式拒绝 ACE，只拒绝“写入数据”和“追加数据”，不拒绝读取。以 Bob 再次测试 Get-Content 和 Add-Content。预期读取成功、追加失败。

访问检查针对请求的具体权限位进行。系统按 DACL 中 ACE 的顺序处理匹配主体；典型规范顺序为显式拒绝、显式允许，再按继承层次处理继承项。不能简单记成任何拒绝都永远覆盖任何允许：ACE 顺序、请求权限及已满足的权限位都重要。

**先单击任务面板的“检查”确认这一状态，再清理**：管理员删除 Bob 的显式拒绝 ACE，将 Bob 从 ResearchEditors 移除；Bob 注销重新登录，恢复只读状态。检查读取的是清理前的临时状态，提前清理会使检查失败。

**练习：** 为什么拒绝写入不应导致读取也失败？为什么改变组成员关系后需要刷新登录会话？

## Task 7：所有者与权限管理

管理员查看 note.txt 的所有者。Alice 虽能修改内容，但不是所有者。Windows 通常允许对象所有者读取安全描述符的 DACL 并修改 DACL，即使没有普通数据访问权；OWNER RIGHTS ACE 可以限制这类隐含权利。管理员也可能凭特权取得所有权，但这与直接拥有文件读取权限是不同的机制。

本实验只观察，不更改真实系统文件的所有者。管理员在高级安全设置中查看“所有者”旁的“更改”入口，并通过以下命令确认：

```powershell
(Get-Acl -LiteralPath 'C:\WinLab\Research\note.txt').Owner
```

对比 Alice 自己新建的临时文件的所有者与 note.txt 的所有者。创建者通常成为所有者，但具体结果由令牌默认所有者及创建行为决定，应以实际查询为准。

**练习：** 如果发现某用户拥有一个重要文件，为什么不能立即断言他当前能够读取该文件？为什么仍然需要关注所有权？

## Task 8：有效访问与实际访问

管理员打开 note.txt → 属性 → 安全 → 高级 → 有效访问，选择 Bob 并查看有效访问结果。再选择 Alice 比较。有效访问是根据指定主体和安全配置进行的计算；实际进程的令牌、特权、完整性级别、共享权限、文件占用等因素仍可能影响操作。

```powershell
(Get-Acl -LiteralPath 'C:\WinLab\Research\note.txt').Sddl
```

SDDL 是安全描述符的字符串表示。常见字段 `O:` 表示所有者，`G:` 表示主要组，`D:` 表示 DACL，`S:` 表示 SACL（是否出现取决于所取得的信息）。ACE 中的 A 和 D 分别可表示允许和拒绝类型。暂不要求背诵全部缩写。

从安全评估角度，不能只搜索账户名。应结合 SID、组关系、继承范围和当前令牌判断权限。发现可写文件也不等于发现提权漏洞，还需要确认是否有高权限程序信任该文件等额外条件。本课只做授权范围内的权限观察。

**练习：** 把证据链写入提交文件 `C:\Users\labadmin\lab04-answers.txt` 的 T8 行：所有者 SID、Bob 读取/写入结果、Alice 修改结果。

## Task 9：独立调查

实验环境另行预置 C:\WinLab\Review，其中包含 public.txt、draft.txt、archive\old.txt。三份文件的安全描述符各不相同，具体配置不在正文中给出，需要自行调查。

以 Bob 登录，不提前查看配置答案。使用文件资源管理器、whoami、icacls、Get-Acl 和无破坏性的读取操作，调查三份文件。写入测试只允许在 draft.txt 中追加 `review-test`，不要删除任何文件。

把记录写入 `C:\Users\bob\lab04-investigation.txt`（Review 目录本身不允许 Bob 创建文件）：每份文件的完整路径、实际读取结果、写入权限判断、对应 ACE、是否继承、Bob 的 SID，以及判断依据。无法读取安全描述符时记录访问失败，不要猜测；可请求切换管理员视角补充证据。最后说明为什么能列出目录不等于能读取目录中的每个文件。

## 课程小结

权限分析不是背诵 F、M、RX。首先确认执行操作的身份，再确认请求的访问权，最后分析目标对象的安全描述符和实际结果。下一课将学习进程：访问令牌如何与进程关联，以及为什么同一个账户启动的不同进程可能拥有不同的安全上下文。

---

## 开发者附录（不显示在学员正文）

### 初始状态与数据模型

- 文件对象保存独立安全描述符，主体使用 SID 而非显示名称；DACL 有序，区分空 DACL 与 NULL DACL。
- ACE 保存访问掩码、允许/拒绝类型、继承标志及继承来源；支持保护 DACL、转换继承项和传播变更。
- 登录会话生成令牌快照，包含用户 SID、启用组及相关属性；修改组成员关系不得直接改写现有令牌。
- GUI、icacls、Get-Acl、文件读写必须使用同一权限模型。不要通过命令字符串匹配伪造成功或拒绝。
- 访问检查覆盖读取、写入、追加、删除、READ_CONTROL、WRITE_DAC；删除考虑父目录 Delete Child。所有者规则与特权单独建模。

### 验收断言

1. 初始 Bob 读取成功、追加失败，文件内容保持不变。
2. 部门授权后 Alice 读写成功、Bob 只读、Charlie 无读取权；检查实际 I/O 和 ACE，不只检查界面。
3. Alice 对管理员拥有的 note.txt 没有 WRITE_DAC；修改权限不能等同完全控制。
4. Archive 转换继承后保留原权限且保护标志生效；父目录新增 ACE 不传播到受保护分支。
5. Bob 新登录获得新增组 SID；显式拒绝写入时读取仍成功，追加失败。移除组后旧令牌与新令牌分别验证。
6. 有效访问界面与实际权限引擎一致；若暂未支持特权或完整性级别，明确显示模拟范围，不伪造结果。
7. 独立练习以真实访问结果和学员提交的证据为准；拒绝操作不得产生部分写入。

本教案未在 Windows 实机或 WinLab 中执行验证。建议实现后使用同一初始快照进行正向和负向 E2E 测试，并以真实 Windows 行为校正模拟差异。
