# Lab 18：Windows 权限继承（Inheritance）

预计时间：120–150 分钟。前置课程：Lab 04、13、15、16、17。

在一个部门共享目录中，管理员通常不会逐个给几千份文件配置权限。更合理的做法是在部门目录上定义访问规则，让新建的文件和子目录获得适当的权限。但是，某个子目录可能需要保留独立的规则；某份文件也可能因为曾经移动过而保留原来的权限。今天我们就来调查这些情况。

## 实验环境

SERVER01，Windows Server 2025 Desktop Experience，NTFS，Windows PowerShell 5.1。Alice、Bob 为普通本地用户，LabAdmin 为管理员。WinLabReaders 包含 Alice，WinLabEditors 包含 Bob。使用新登录会话确保组 SID 已进入令牌。管理员操作在提升窗口执行，访问验证在对应普通用户窗口执行。

实验专用目录为 `C:\WinLab-Inherit`，另有 NTFS 卷 D: 用于跨卷实验。所有数据均为无害教学文件。不要对系统目录执行递归权限修改。下文输出为预期教学示例，并非实机采集。

初始目录树：

```text
C:\WinLab-Inherit
├── Department
│   ├── Reports
│   │   └── january.txt
│   └── Private
│       └── budget.txt
├── Flags
├── Source
│   └── sample.txt
└── Destination
```

实验根目录允许普通用户遍历；SYSTEM 与 Administrators 保留管理权限。Department 初始具有 WinLabReaders 的读取和执行授权，作用于本文件夹、子文件夹及文件；Private 初始也继承该规则。Source 与 Destination 使用不同的教学组授权。具体权限见各 Task，不使用生产数据。

## Task 1：从父目录找到一条权限的来源

Alice 能读取 january.txt。打开文件资源管理器，右击 `Department\Reports\january.txt`，选择「属性 → 安全 → 高级」。在权限条目中找到 WinLabReaders，观察「继承自」列。再打开 Reports 和 Department 的高级安全设置。

不要只看权限名称。先记录主体、类型、访问权限、继承自、应用于。Department 上的规则是显式配置，Reports 与 january.txt 上的相应规则是继承得到的。界面显示的来源可能追溯到最初定义规则的祖先，不应把它当成 ACE 内部存储的完整路径。

在 PowerShell 中查询：

```powershell
$p = 'C:\WinLab-Inherit\Department'
(Get-Acl -LiteralPath $p).Access |
    Format-Table IdentityReference,AccessControlType,FileSystemRights,IsInherited,InheritanceFlags,PropagationFlags -AutoSize
(Get-Acl -LiteralPath "$p\Reports\january.txt").Access |
    Format-Table IdentityReference,FileSystemRights,IsInherited -AutoSize
```

参数说明：

- `-LiteralPath`：按原样解释路径，不进行通配符匹配。
- `Access`：返回 DACL 中的访问规则集合。
- `IsInherited`：表示该 ACE 是否具有继承属性，不表示当前访问一定被允许。
- `InheritanceFlags`：描述可以传播到哪些类型的子对象。
- `PropagationFlags`：描述传播深度和规则是否仅用于继承。

再执行 `icacls "$p\Reports\january.txt"`。示例中可见 `SERVER01\WinLabReaders:(I)(RX)`。`I` 表示继承，`RX` 表示读取和执行的组合权限。文件自身通常没有继续传播给子对象的标志。

请回答：如果父目录有一条允许读取的规则，为什么不能仅凭这一条就断言所有后代都可读？提示：子对象可能受保护，也可能存在其他 ACE；实际访问还需要令牌和完整访问检查。

## Task 2：认识 OI、CI、IO、NP

打开 Flags 的「属性 → 安全 → 高级 → 添加 → 选择主体」，选择 WinLabReaders。在「应用于」下拉框中观察不同范围。先不要保存。

| 标志 | 英文 | 含义 |
|---|---|---|
| OI | Object Inherit | 可向非容器子对象传播，例如文件 |
| CI | Container Inherit | 可向容器子对象传播，例如目录 |
| IO | Inherit Only | 此 ACE 不参与当前对象的普通访问检查，仅供继承 |
| NP | No Propagate Inherit | 继承时清除继续传播所需的标志，限制后续传播 |
| I | Inherited | 当前 ACE 来自继承，不是传播范围设置 |

常见组合：本文件夹、子文件夹和文件为 OI+CI；仅子文件夹和文件为 OI+CI+IO；仅本文件夹无传播标志。仅文件通常使用 OI+IO，途中目录可能获得仅供传播的 ACE，因此不能将 OI 理解为目录中绝对不会出现该 ACE。

使用五个独立案例目录 Both、FolderOnly、FileOnly、ChildrenOnly、OneLevel。每个案例有 direct.txt、Sub、Sub\deep.txt、Sub\Deep 四个对象。管理员保留管理 ACE，教学组初始无其他数据访问授权。先预测每个对象是否得到有效读取 ACE，再配置规则。

```powershell
$base = 'C:\WinLab-Inherit\Flags'
icacls "$base\Both" /grant 'SERVER01\WinLabReaders:(OI)(CI)(RX)'
icacls "$base\FolderOnly" /grant 'SERVER01\WinLabReaders:(CI)(IO)(RX)'
icacls "$base\FileOnly" /grant 'SERVER01\WinLabReaders:(OI)(IO)(RX)'
icacls "$base\ChildrenOnly" /grant 'SERVER01\WinLabReaders:(OI)(CI)(IO)(RX)'
icacls "$base\OneLevel" /grant 'SERVER01\WinLabReaders:(OI)(CI)(NP)(RX)'
```

`/grant` 添加授权或扩展已有显式授权；`/grant:r` 替换指定主体已有的显式允许权限，不等于清除所有 ACE。括号中的标志是 icacls 的语法，PowerShell 中应整体引用，避免括号被解释为表达式。

预期有效读取 ACE（仅讨论这条教学规则，不代表最终授权）：

| 案例 | 根目录 | direct.txt | Sub | deep.txt | Deep |
|---|---|---|---|---|---|---|
| Both | 有 | 有 | 有 | 有 | 有 |
| FolderOnly | 无 | 无 | 有 | 无 | 有 |
| FileOnly | 无 | 有 | 无 | 有 | 无 |
| ChildrenOnly | 无 | 有 | 有 | 有 | 有 |
| OneLevel | 有 | 有 | 有 | 无 | 无 |

使用 Get-Acl 检查每一级的标志，而不是只检查是否出现主体名称。FileOnly 的 Sub 可能包含 IO 规则；它不是 Sub 本身的读取授权。OneLevel 的直接子目录获得有效规则，但不会继续通过该规则向后传播。

如果实际结果不同，先确认没有残留的同主体显式规则、子对象未启用继承保护，并检查工具是否合并了相同 ACE。记录差异，不要修改预期来掩盖错误。

## Task 3：显式规则与继承规则同时存在

Department 允许 WinLabReaders 读取。现在管理员在 Reports 上显式允许 WinLabEditors 修改，范围仅本文件夹。

```powershell
$p = 'C:\WinLab-Inherit\Department\Reports'
icacls $p /grant 'SERVER01\WinLabEditors:(M)'
icacls $p
icacls "$p\january.txt"
```

`M` 是修改权限组合，不是单个访问位。这里未指定 OI、CI，所以新增规则不向 january.txt 传播。Bob 能否读取文件，还需看文件本身的 DACL；父目录的修改权限不是自动授予文件内容读取权限。目录的删除子项权利也可能影响删除操作，不能把“文件无 DELETE”直接等同于“文件无法删除”。

回到 Lab 16：规范 DACL 通常将显式 ACE 放在继承 ACE 之前，显式拒绝在显式允许之前；继承 ACE 按继承层级组织，同一层级通常拒绝在允许之前。访问检查仍然按实际顺序处理，而不是先收集所有拒绝再统一判断。

教学观察器提供一个独立的普通访问掩码实验：Alice 请求 FILE_READ_DATA，显式 Allow Alice READ 在继承 Deny WinLabReaders READ 之前。若请求已全部满足，后续 ACE 不再改变该普通请求结果。反过来，若匹配的拒绝先遇到且请求位仍未满足，则失败。此实验不包含 MIC、特权或所有者例外。

请在观察器中改变请求为 READ|WRITE，记录剩余访问位。不要用图形界面的“有效访问”结果替代逐位推导。

## Task 4：关闭继承时的两个选项

Private 包含预算文件。管理员希望该目录不再随 Department 的读取规则变化。打开「属性 → 安全 → 高级 → 禁用继承」。Windows 通常提供两个选择：将继承的权限转换为此对象的显式权限，或者删除所有继承的权限。

使用两个预置副本 PrivateConvert 与 PrivateRemove 进行对照。两者初始均继承 WinLabReaders 的读取规则，并保留显式 SYSTEM、Administrators 完全控制，避免失去管理能力。

```powershell
$p = 'C:\WinLab-Inherit\Department'
icacls "$p\PrivateConvert" /inheritancelevel:d
icacls "$p\PrivateRemove" /inheritancelevel:r
(Get-Acl "$p\PrivateConvert").AreAccessRulesProtected
(Get-Acl "$p\PrivateRemove").AreAccessRulesProtected
```

- `/inheritancelevel:d`：禁用继承，并复制继承 ACE 为显式 ACE。
- `/inheritancelevel:r`：禁用继承，并删除继承 ACE。
- `/inheritancelevel:e`：启用继承。
- `AreAccessRulesProtected`：DACL 是否受到继承保护。

部分 Windows 版本的 icacls 帮助显示 `/inheritance:e|d|r` 形式；以实验系统 `icacls /?` 为准。

两者的保护状态均应为 True，但 Convert 保留了转换后的读取规则，Remove 不再包含该继承授权。Alice 分别尝试读取两个目录中预置的测试文件。为了避免把子文件的独立权限混入实验，先在目录自身验证列举权限，再检查每个文件实际 DACL；不能仅凭目录的保护状态推断整个子树已经隔离。

现在检查 SDDL：D:P 中的 P 表示 DACL 保护；它不意味着 SACL 同时受到保护。重新启用继承也不会自动删除以前转换得到的显式规则。

## Task 5：父目录修改如何传播

在 Department 增加 WinLabEditors 的读取规则，范围为本文件夹、子文件夹和文件。修改前先记录 Reports、PrivateConvert、PrivateRemove 的 DACL。

```powershell
icacls 'C:\WinLab-Inherit\Department' /grant 'SERVER01\WinLabEditors:(OI)(CI)(RX)'
```

再次检查三个目录。Reports 应获得适用的继承规则；两个受保护目录不应从 Department 获得这条新规则。受保护目录仍然可以把自己拥有的可继承规则传播给其未受保护的子对象。保护是针对对象的继承边界，不是禁止所有向下传播的开关。

在 Reports 创建 new.txt，再在 PrivateConvert 创建 new.txt，比较新文件的 ACL。新对象通常依据父对象的可继承 ACE、创建者安全上下文和对象创建时提供的安全描述符构建权限；并不是把父目录的 DACL 原样复制。

注意：图形界面中的「使用可从此对象继承的权限项目替换所有子对象的权限项目」是具有破坏性的递归操作，与普通启用继承不同。它可能覆盖子对象显式权限和继承保护设置。本课只允许在预置的 ResetDemo 副本中观察，不对 Department 使用。

调查任务：找出一条父目录新增但未传播到某个子目录的规则，说明原因，并用 AreAccessRulesProtected 和 ACE 标志作为证据。

## Task 6：CREATOR OWNER 与新对象的所有者

在专用 DropBox 目录中，管理员预置允许 Alice、Bob 创建文件的目录权限，并添加 CREATOR OWNER 的仅继承规则，作用于文件，授予修改权限。目录本身不向两人授予对其他人文件的读取权限；保留 SYSTEM 和管理员管理权限。实验不依赖目录列举来发现文件，文件名由教案提供。

CREATOR OWNER（S-1-3-0）是继承过程中的占位 SID，不是一个可以登录的账户。对于本实验中新建的普通文件，继承时有效 ACE 中的占位主体被替换为新对象所有者的 SID。容器继承时可能保留用于后续传播的占位 ACE。

Alice 和 Bob 分别创建 alice.txt 与 bob.txt。管理员检查：

```powershell
Get-Acl 'C:\WinLab-Inherit\DropBox\alice.txt' |
    Format-List Owner,AccessToString,Sddl
Get-Acl 'C:\WinLab-Inherit\DropBox\bob.txt' |
    Format-List Owner,AccessToString,Sddl
```

普通用户分别尝试读取自己和对方的文件。预期自己可读写，对方不可读；前提是没有其他授权、特权或适用的所有者权利。请不要把这个例子理解为完整的安全投递箱设计：目录删除子项权限、文件创建权限和所有者修改 DACL 的能力都需要另外考虑。

思考：管理员事后改变文件所有者，原来已经生成的显式或继承主体 SID 会不会因此自动替换成新所有者？不要假设会；检查实际 ACE。CREATOR OWNER 的替换发生于适用的继承处理，不是每次访问时动态解析所有者。

## Task 7：复制与移动为什么可能改变权限

Source 的 sample.txt 具有 WinLabReaders 的读取授权；Destination 的可继承规则则向 WinLabEditors 授予读取。管理员在每次实验前从独立快照恢复样本，确保源文件的 ACL 相同，目标名称不存在。D: 上的 Destination 采用相同目标策略。使用资源管理器的复制、剪切和粘贴操作，不使用保留安全信息的备份工具。

| 操作 | 常见默认行为（NTFS 资源管理器） |
|---|---|
| 同卷复制 | 创建新对象，通常继承目标目录权限 |
| 同卷移动 | 通常保留原安全描述符 |
| 跨卷移动 | 通常为复制后删除，新对象继承目标权限 |

以上不是所有 API 和工具的强制规则。工具选项、系统配置、目标已存在以及继承重新计算均可能影响结果。必须查看操作后的实际安全描述符。

每次操作前后执行：

```powershell
Get-Acl -LiteralPath 'C:\WinLab-Inherit\Source\sample.txt' |
    Format-List Owner,Sddl
Get-Acl -LiteralPath 'C:\WinLab-Inherit\Destination\sample.txt' |
    Format-List Owner,Sddl
```

跨卷实验将目标路径改为 D:；移动后源路径不存在是预期行为，因此源 ACL 必须在操作前记录。另使用 `Get-FileHash` 验证内容相同。哈希相同不意味着 ACL 相同。

让 Alice 与 Bob 分别读取结果文件。记录操作类型、源与目标卷、目标 DACL、所有者和实际读取结果。特别注意同卷移动后保留的继承 ACE：它们可能来自原位置，后续继承传播可能重新计算，不能仅凭 I 标志断言当前父目录授予了该权限。

补充：`robocopy /COPY:DAT` 默认复制数据、属性、时间戳；`/COPY:DATS` 额外请求复制 NTFS ACL，`/COPYALL` 还涉及所有者与审计信息。后两者可能需要额外权限，不在普通用户实验中执行。不同复制方式不能混为一谈。

## Task 8：DACL 与 SACL 的继承相互独立

复习 Lab 17。管理员在 AuditDemo 上设置可继承的成功读取审计 ACE，并启用有效的 File System 成功审计策略。保留正常读取 DACL。创建 child.txt 后检查审计规则：

```powershell
$sd = Get-Acl -LiteralPath 'C:\WinLab-Inherit\AuditDemo\child.txt' -Audit
$sd | Format-List AreAccessRulesProtected,AreAuditRulesProtected
$sd.Audit | Format-Table IdentityReference,AuditFlags,IsInherited,InheritanceFlags,PropagationFlags
```

`-Audit` 请求审计信息，调用者需要适用权限及特权。普通用户查询失败不代表没有 SACL。管理员通过高级安全设置的「审核」选项卡单独控制审核继承，在「权限」选项卡控制 DACL 继承。

在教学副本中分别关闭 DACL 继承和 SACL 继承，选择保留已有规则，再在父目录新增对应类型的规则。检查两个保护状态及新规则传播结果。Alice 读取文件后，通过安全日志核实适用的 4663 事件。关闭 SACL 继承不等于关闭审计，保留的审核 ACE 仍可能生效；关闭 DACL 继承也不等于拒绝读取。

## Task 9：独立调查——部门目录权限为什么不一致

管理员收到报告：同一个部门下，有些文件 Alice 能读，有些不能读；新建文件与历史文件表现不同。你需要调查 CaseStudy 下四个预置对象：Current、Legacy、Restricted、Drop。教案不提前告诉学员各自的配置。

先以 Alice 身份执行 `whoami /groups`，确认令牌。随后使用管理员只读调查窗口检查目录及文件 ACL，不修改权限来让测试通过。对每个对象记录：

- 完整路径、所有者、DACL 保护状态。
- 匹配主体的显式和继承 ACE、访问掩码、传播标志。
- 父对象对应规则，以及是否存在继承边界。
- Alice 的实际读取结果与解释；如无法确认历史移动操作，应标记历史原因未知。

最终提交四条调查结论。至少指出一个“有继承 ACE 但不能据此确定当前父目录来源”的案例，以及一个“关闭继承但仍保留读取权限”的案例。不能仅以文件夹颜色、权限名称或组成员数据库记录作结论。

教师预置答案（不向学员显示）：Current 正常继承；Legacy 为同卷移动后保留源规则的样本；Restricted 为保护并移除继承授权的对象；Drop 为保护并转换继承授权的对象。Legacy 的历史只能由预置操作记录证明，单看 ACL 不足以还原历史。

## Task 10：恢复环境与知识检查

使用实验快照恢复教学目录及审计策略。不要使用 `icacls C:\ /reset /T` 等全局操作。若使用 `icacls /save` 与 `/restore`，注意其主要保存和恢复 DACL，不是完整安全描述符或完整系统快照。验证原有组关系、目录内容、保护状态和审计策略均已恢复。

结课问题：

1. IO 与 I 的区别是什么？
2. 为什么只有 OI 的规则可能出现在子目录中？
3. 禁用继承并转换 ACE 后，父目录删除原规则会发生什么？
4. 为什么同卷移动后的文件需要重新检查 ACL？
5. DACL 保护与 SACL 保护是否共享一个开关？
6. 为什么父目录的读取权限不能证明子文件可读？

参考答案：IO 决定当前 ACE 是否仅供继承，I 表示来源；OI 可以通过仅继承的目录 ACE 继续向文件传播；转换后的显式 ACE 不随原父规则删除；移动可能保留旧安全描述符；两个保护标志独立；最终授权由目标对象、有效令牌、请求访问权及其他安全约束共同决定。

---

## 开发者附录（不显示给学员）

### 模拟能力与数据约束

本教案以真实 Windows 行为为目标，不假定 WinLab 已经支持全部操作。建议统一安全描述符模型，保存 Owner、Group、DACL/SACL 三态、各自控制标志、有序 ACE、SID、访问掩码和 ACE flags。I 与 IO 不得合并；OI、CI、NP 必须分别表示。可选的来源追踪是教学元数据，不应伪装成原生 ACE 字段。

文件系统应保存卷标识、对象标识、父子关系及安全描述符。创建、复制、移动、修改父 ACL、设置保护和重新启用继承必须是不同的状态转换。传播时保留适用的显式 ACE，依据对象类型转换继承标志；对受保护对象停止从祖先更新对应 ACL，但允许该对象自身的规则向下传播。DACL 与 SACL 分别处理。CREATOR OWNER 在适用继承过程中替换为具体 SID，保留必要的传播占位规则。

GUI、Get-Acl、icacls、SDDL 解析和实际文件访问使用同一状态。不能因为学员输入正确命令就返回成功；检查调用者令牌、WRITE_DAC 等权限，修改 SACL 时检查适用特权。事件由真实模拟访问生成，复用 Lab 17 的审计模型。

访问检查观察器仅用于展示真实引擎计算或明确标记的独立教学沙箱，不是 Windows 原生工具。若当前版本不能实现某一行为，标记该 Task 待实现，不伪造命令结果。

### 验收条件

| 编号 | 正向验证 | 反向验证 |
|---|---|---|
| 1 | 父目录 OI+CI 传播至文件和目录 | 无传播标志的 ACE 不向下传播 |
| 2 | OI-only 可经目录传播至深层文件 | 中间 IO ACE 不授予目录自身访问 |
| 3 | CI-only 授予子目录适用访问位 | 不向普通文件授予该规则 |
| 4 | IO 在适用子对象上转为有效规则 | 不授予原对象访问 |
| 5 | NP 允许直接子对象继承 | 不继续传播至孙对象 |
| 6 | 显式 ACE 在父规则更新后保留 | 不将显式 ACE 错误覆盖为继承 ACE |
| 7 | 禁用并转换保留权限且清除继承标志 | 禁用并删除不保留被删除的继承授权 |
| 8 | 保护对象阻止对应祖先规则更新 | 不阻止自身可继承规则向子对象传播 |
| 9 | 重新启用继承获得适用父规则 | 不自动删除此前转换的显式规则 |
| 10 | 新文件的 CREATOR OWNER 有效 ACE 匹配所有者 | 不把占位 SID 当作登录主体 |
| 11 | 默认复制创建新对象并按目标规则构建 ACL | 不无条件克隆源 ACL |
| 12 | 默认同卷移动保留样本安全描述符 | 不将移动一律实现为新建文件 |
| 13 | 默认跨卷移动生成目标对象 | 不错误保留源对象标识 |
| 14 | DACL/SACL 保护独立生效 | 不共享一个保护状态 |
| 15 | 审计匹配时由实际访问生成事件 | 不因仅查询 ACL 而伪造文件读取事件 |
| 16 | 未授权主体修改 DACL 失败 | 不因 GUI 可打开就允许写权限 |
| 17 | 普通访问检查尊重实际 ACE 顺序 | 不全局优先处理所有 Deny |
| 18 | 快照恢复文件、ACL、策略和组关系 | 不残留上一次实验的授权 |

验收须同时检查状态与实际操作结果，不能只匹配命令文本或输出字符串。案例目录、用户、卷及教学观察器均为建议预置素材，尚未进行 Windows 实机或 WinLab E2E 验证。

### 技术参考（实现阶段核对）

- Microsoft Learn：ACE Inheritance Rules；ACE Inheritance Flags；Order of ACEs in a DACL。
- Microsoft Learn：icacls；File Security and Access Rights；Automatic Propagation of Inheritable ACEs。
- Microsoft Learn：SetNamedSecurityInfo；SetSecurityDescriptorControl；Well-known SIDs。
- Microsoft Learn：Permissions when you copy and move files and folders；robocopy。

上述为建议核对的官方主题，本稿未在线逐条核验。尤其需要实机核实资源管理器复制移动、继承传播和审核事件细节。
