# Lab 16：自主访问控制列表（DACL）

预计用时：120–150 分钟。前置知识：Lab 02、04、13、14、15。

## 实验环境

使用独立的 SERVER01（Windows Server 2025 Desktop Experience，工作组，NTFS，64 位 Windows PowerShell 5.1）。LabAdmin 是管理员，Alice 和 Bob 是普通用户，WinLabReaders 是本地安全组，初始仅 Alice 属于该组。管理员负责准备对象；访问测试必须使用指定普通用户的新登录会话。所有文件均为虚构教学资料，不涉及系统文件。以下输出为预期示例，并非实机采集记录。

预置 C:\WinLab-DACL，允许两名普通用户遍历该目录，但不允许修改实验配置。每个测试文件使用独立的受保护 DACL，保留 SYSTEM 和 Administrators 的完全控制，除特别说明外所有者为 Administrators。不要在系统目录上执行本课的权限修改。

本课需要一个待实现的 WinLab「访问检查观察器」，用于选择真实模拟令牌、对象及请求掩码，并展示访问检查过程。它不是 Windows 自带工具；没有该工具时，可以先进行原生 GUI 和命令实验，其余步骤作为结构推演。观察器不得通过固定答案代替底层授权。

## Task 1：从一次读取失败开始

Alice 打开命令提示符，尝试读取 report.txt；Bob 执行相同操作。

```cmd
whoami /user
whoami /groups
type C:\WinLab-DACL\report.txt
```

预期 Alice 看到 `Quarterly training report`，Bob 看到拒绝访问。两人面对的是同一个文件，文件内容没有变化。为什么结果不同？

管理员在资源管理器中右击 report.txt，选择「属性 → 安全 → 高级」。查看所有者、权限条目、类型、主体、访问权限、继承来源和应用范围。文件预置向 WinLabReaders 授予读取权限，不向 Bob 或其其他组授予读取权限。

```powershell
$p = 'C:\WinLab-DACL\report.txt'
(Get-Acl -LiteralPath $p).Access | Format-Table IdentityReference,AccessControlType,FileSystemRights,IsInherited -AutoSize
icacls $p
```

参数：

- `-LiteralPath`：按字面路径定位对象，不解释通配符。
- `Access`：返回访问规则集合，而不是实际访问结果。
- `-AutoSize`：调整表格列宽，不改变数据。

注意 `icacls` 的 `(R)` 表示文件读取权限集合，并非一个独立的底层访问位。`whoami /groups` 列出的 SID 还需要结合组属性判断能否用于允许或拒绝匹配。

访问检查至少需要三个输入：有效安全上下文、对象安全描述符、请求的访问权。仅知道账户名或文件所有者不足以判断结果。线程正在以适当级别模拟客户端时，检查可能使用线程模拟令牌而非进程主令牌。

**任务要求：** 找到允许 Alice 读取的 ACE，记录其主体 SID，并说明 Bob 为什么不能借用 Alice 的组成员身份。用两人的实际读取结果验证判断。

## Task 2：权限名称背后的 Access Mask

Windows API 通常使用 32 位访问掩码表达请求。每个访问位对应某种操作能力；一个请求可以同时包含多个位。

| 文件访问权 | 十六进制 | 含义 |
|---|---:|---|
| FILE_READ_DATA | 0x00000001 | 读取文件数据 |
| FILE_WRITE_DATA | 0x00000002 | 写入文件数据 |
| FILE_APPEND_DATA | 0x00000004 | 追加文件数据 |
| FILE_READ_ATTRIBUTES | 0x00000080 | 读取文件属性 |
| FILE_WRITE_ATTRIBUTES | 0x00000100 | 写入文件属性 |
| DELETE | 0x00010000 | 删除对象所需的一种访问权 |
| READ_CONTROL | 0x00020000 | 读取所有者、组和 DACL 等安全信息 |
| WRITE_DAC | 0x00040000 | 修改 DACL |
| WRITE_OWNER | 0x00080000 | 修改所有者（仍受所有者选择规则约束） |
| SYNCHRONIZE | 0x00100000 | 同步等待对象 |

同一个低位数值在不同对象类型中可能含义不同。例如 0x1 对文件是 FILE_READ_DATA，对目录是 FILE_LIST_DIRECTORY，对注册表项是 KEY_QUERY_VALUE。不要把文件权限表直接套到服务对象上。

在 PowerShell 中进行位运算：

```powershell
$read = 0x1
$write = 0x2
$request = $read -bor $write
'{0:X8}' -f $request
($request -band $write) -eq $write
```

预期输出 `00000003` 和 `True`。

- `-bor`：按位或，合并访问位。
- `-band`：按位与，检查共同访问位。
- `-eq`：比较两个值是否相等。
- `-f`：格式化字符串，X8 表示八位十六进制。

在高级安全设置中选择一个权限条目，点击「编辑 → 显示高级权限」。将读取数据、读取属性、读取权限分别对应到上表。使用下面的命令观察实际 ACE 的掩码，而不是猜测 GUI 权限组合。

```powershell
$raw = [System.Security.AccessControl.RawSecurityDescriptor]::new((Get-Acl -LiteralPath $p).Sddl)
$raw.DiscretionaryAcl | ForEach-Object {
    [pscustomobject]@{ Type=$_.AceType; SID=$_.SecurityIdentifier.Value; Mask=('0x{0:X8}' -f $_.AccessMask) }
}
```

`RawSecurityDescriptor` 用于解析安全描述符；`DiscretionaryAcl` 保留 ACE 的顺序。上述代码针对本课普通允许和拒绝 ACE，不是任意 ACE 类型的通用解析器。

**任务要求：** 计算读取数据与追加数据的组合掩码；解释为什么能读取文件属性不代表能读取文件内容。

## Task 3：Generic Mapping——通用权限如何变成具体权限

应用程序可能请求 GENERIC_READ，而不是自行列出所有读取相关访问位。对象类型提供通用权限映射，将通用位转换为具体访问权。

| 通用权限 | 掩码 | 文件对象的典型映射 |
|---|---:|---:|
| GENERIC_READ | 0x80000000 | 0x00120089 |
| GENERIC_WRITE | 0x40000000 | 0x00120116 |
| GENERIC_EXECUTE | 0x20000000 | 0x001200A0 |
| GENERIC_ALL | 0x10000000 | 0x001F01FF |

以 FILE_GENERIC_READ 为例，它包含读取数据、读取扩展属性、读取属性、READ_CONTROL 和 SYNCHRONIZE。并非只有 FILE_READ_DATA。

观察器中选择 report.txt 和 Alice，分别请求 0x1 与 GENERIC_READ。再切换到预置的 narrow.txt：它只向 Alice 授予 FILE_READ_DATA，不授予其他读取位。观察器应显示前者通过、后者失败（假定其他安全约束不影响实验）。

不要用 `Get-Content` 的成功或失败直接证明单个访问位是否获得授权，因为应用程序打开文件时可能请求多个访问位。普通命令用于观察业务行为，精确掩码测试由观察器或受控原生测试工具完成。

Windows API `MapGenericMask` 根据 GENERIC_MAPPING 展开通用位。调用 `AccessCheck` 的程序需要先正确映射请求中的通用权限。内核对象打开路径也有相应的对象类型映射处理。

**任务要求：** 拆解 0x00120089，列出组成它的访问位，并说明为什么只授予 0x1 不一定能满足普通文本读取程序的打开请求。

## Task 4：手工推导访问检查

先限定实验范围：普通非所有者、正常启用的 SID、普通允许和拒绝 ACE、无额外适用特权、无完整性级别冲突、无条件 ACE 或受限令牌。以下算法用于理解这一范围内的 DACL 检查，不是整个 Windows 授权引擎的完整伪代码。

请求掩码为 0x3（读数据和写数据）。令牌包含 Alice 与 WinLabReaders 的启用 SID。对象的 DACL 依次为：

| 顺序 | 类型 | 主体 | 掩码 |
|---|---|---|---:|
| 1 | Allow | WinLabReaders | 0x1 |
| 2 | Allow | Alice | 0x2 |
| 3 | Allow | Bob | 0x4 |

开始时 RemainingAccess = 0x3。第一条匹配组 SID，授予 0x1，剩余 0x2。第二条匹配 Alice，授予 0x2，剩余 0。请求已全部满足，检查成功。第三条不需要处理。

如果第二条改成拒绝 Alice 的 0x2，则剩余请求与拒绝位相交，检查失败。如果第二条改成允许 Alice 的 0x4，写数据请求仍未满足；即使遍历到末尾，也应拒绝。

观察器需要逐步显示 ACE 序号、SID 是否匹配、组属性、请求剩余位、ACE 掩码及结果。学员先在纸上计算，再点击「执行访问检查」核对。

注意：普通明确掩码请求不是部分成功。请求读取和写入但只获得读取时，整个打开请求应失败；调用者可以另行发起较小的读取请求。

**任务要求：** 分别推导上述三个场景，再将请求改为 0x1，解释结果为何发生变化。

## Task 5：Allow、Deny 与 ACE 顺序

打开两个预置的观察器对象 order-a 与 order-b。它们是隔离的教学对象，不要求通过 NTFS GUI 保存非规范 ACL。两者仅 ACE 顺序不同。

| 对象 | 第一条 | 第二条 |
|---|---|---|
| order-a | Deny Alice 0x2 | Allow WinLabReaders 0x3 |
| order-b | Allow WinLabReaders 0x3 | Deny Alice 0x2 |

Alice 请求 0x3。order-a 第一条拒绝与剩余请求相交，失败。order-b 第一条已经满足全部请求，在本课限定的普通访问检查模型中成功，不再由后续拒绝 ACE 撤销。

再请求 0x1：order-a 的拒绝位不相交，随后允许 ACE 满足请求，因此成功。拒绝写入不等于拒绝读取。

Windows 常见的规范 DACL 顺序是显式 ACE 在继承 ACE 前；显式拒绝在显式允许前；继承 ACE 按继承层级排列，同层级中通常拒绝在允许前。具体对象及 ACE 类型还可能有额外排序规则。GUI 或 ACL 编辑 API 可能重新排序，或者拒绝编辑非规范 ACL。不能把界面显示的排序规则当成访问检查算法本身。

```powershell
(Get-Acl -LiteralPath $p).AreAccessRulesCanonical
icacls C:\WinLab-DACL /verify /T
```

- `/verify`：检查非规范 ACL 或 ACL 长度与 ACE 数量不一致等问题。
- `/T`：递归处理子目录及文件。

不要为了验证顺序而在生产文件上构造非规范 ACL。

**任务要求：** 对两个对象分别测试 0x1、0x2、0x3，记录六个结果，并解释为什么「Deny 永远优先」不是精确的算法描述。

## Task 6：SID 匹配与组属性

复习 Lab 13。令牌中的组不是简单的 SID 列表。启用组可以参与允许和拒绝匹配；仅用于拒绝的组（SE_GROUP_USE_FOR_DENY_ONLY）不能满足允许 ACE，但仍可参与拒绝 ACE 匹配。普通未启用且非 deny-only 的组不用于这两种匹配。

在 Alice 的普通登录会话执行 `whoami /groups`。再使用 LabAdmin 的普通和提升窗口比较 Administrators 组属性。不要把 LabAdmin 的 UAC 双令牌误认为 Alice 也拥有管理员组。

观察器提供三个来自真实模拟令牌状态的组属性场景：Enabled、Disabled、Deny-only。对同一个只允许该组读取的对象请求 0x1，再对一个先拒绝该组读取、随后允许用户读取的对象请求 0x1。

| 组属性 | 仅组 Allow | 组 Deny 后用户 Allow |
|---|---|---|
| Enabled | 通过 | 拒绝 |
| Disabled（非 deny-only） | 拒绝 | 通过 |
| Deny-only | 拒绝 | 拒绝 |

以上不包含其他匹配 ACE 或特殊安全约束。受限令牌还可能需要额外的限制 SID 检查，本课只介绍其存在，不将其混入普通组属性实验。

**任务要求：** 找出普通管理员令牌中的 deny-only 组（如果实验策略产生此令牌），并解释为什么不能用该组的 Allow ACE 获得访问权。

## Task 7：使用原生工具修改与核实 DACL

管理员准备 edit.txt，其初始 DACL 仅包含管理员和 SYSTEM 的完全控制。使用图形界面「属性 → 安全 → 编辑 → 添加」，输入 SERVER01\WinLabReaders，检查名称后授予读取。切换 Alice 和 Bob 验证。

随后在管理员 PowerShell 中操作同一文件：

```powershell
$f = 'C:\WinLab-DACL\edit.txt'
icacls $f /grant 'SERVER01\Bob:(R)'
icacls $f
icacls $f /remove:g 'SERVER01\Bob'
icacls $f
```

- `/grant`：授予指定主体访问权限；不带 `:r` 时通常在已有显式授权基础上添加权限。
- `/grant:r`：替换该主体已有的显式允许权限。
- `/remove:g`：移除该主体的允许 ACE，不是删除账户。
- `(R)`：读取权限集合。

每次修改后重新以 Bob 打开文件，记录读取结果。不要在同一个已经打开的句柄上判断新 DACL 是否生效。

再使用「高级安全设置 → 有效访问 → 选择用户」查看 Bob 的有效访问。有效访问页面是针对所选主体的评估工具，不等同于任意现有进程的真实令牌或完整网络访问路径。实际测试仍需要核实登录上下文、共享权限及其他约束。

**任务要求：** 在不改变 Alice 组成员关系的情况下，先使 Bob 可以读取，再撤销 Bob 的显式允许。保存修改前后的 SDDL，指出变化的 ACE。

## Task 8：MAXIMUM_ALLOWED 与句柄授权

普通明确请求要求全部访问位得到满足。MAXIMUM_ALLOWED（0x02000000）则请求系统计算可授予的最大访问集合。它不是 GENERIC_ALL，也不表示无条件完全控制。不要把前面明确掩码的简化算法原样用于 MAXIMUM_ALLOWED。

在观察器中选择 narrow.txt 与 Alice，比较请求 0x3 和 MAXIMUM_ALLOWED。前者失败；后者应返回实际可授予的访问集合，其中包含读取数据但不包含写入数据（具体其他位由完整安全配置决定）。

Windows 对象打开成功后，句柄记录已授予的访问权。随后通过该句柄执行操作时，系统会检查句柄是否具有操作所需的访问权。更改对象 DACL 通常不会追溯撤销已授予的句柄权限。

使用专门的 handle.txt 进行对照。初始 Alice 具有读取权限，文件共享模式允许管理员修改安全信息。Alice 在 PowerShell 中打开并保留句柄：

```powershell
$f = 'C:\WinLab-DACL\handle.txt'
$h = [System.IO.File]::Open($f,[System.IO.FileMode]::Open,[System.IO.FileAccess]::Read,[System.IO.FileShare]::ReadWrite)
```

管理员在另一会话移除 Alice 的读取授权（预置文件没有其他适用读取 ACE）。Alice 再执行：

```powershell
try {
    $h.Position = 0
    $h.ReadByte()
    Get-Content -LiteralPath $f -ErrorAction Stop
} finally {
    $h.Dispose()
}
```

预期原有句柄仍能读取首字节，新打开请求被拒绝。文件预置非空；若管理员修改 ACL 失败，应先检查对象权限及实验共享条件，不得将失败当成预期现象。某些对象或操作另有运行时检查，本实验仅说明普通文件句柄行为。

**任务要求：** 解释为什么同一用户、同一文件在同一时刻可以出现旧句柄读取成功而新打开失败的情况。

## Task 9：对象类型不同，权限含义不同

管理员使用以下只读命令调查预置注册表项和教学服务：

```powershell
Get-Acl -LiteralPath 'HKLM:\SOFTWARE\WinLab\DaclDemo' | Format-List Owner,Sddl
sc.exe sdshow WinLabDemo
```

`sdshow` 获取服务安全描述符；这里明确使用 `sc.exe`，避免 Windows PowerShell 中 `sc` 别名造成混淆。服务必须由实验预置，命令失败时应核实服务是否存在以及查询权限。

服务的 0x2 表示 SERVICE_CHANGE_CONFIG，注册表项的 0x2 表示 KEY_SET_VALUE，文件的 0x2 表示 FILE_WRITE_DATA。相同掩码不能脱离对象类型解释。

对照 READ_CONTROL、WRITE_DAC、WRITE_OWNER 等标准访问权与各对象的特定访问权。安全评估时，应分别调查服务对象权限、服务程序文件权限、服务配置及运行身份；它们不是同一个安全描述符。发现某个允许 ACE 只是证据的一部分，不直接等于存在可利用的提权路径。

**任务要求：** 记录三个对象的类型、所有者、一个匹配 ACE 和对应的权限语义。不修改服务配置，不执行高权限程序。

## Task 10：独立调查与结课

预置 review.txt，DACL 中显式拒绝 Bob 写数据，允许 WinLabReaders 读取，允许 Bob 读取，并保留管理员和 SYSTEM 完全控制。Alice 与 Bob 都不是所有者；两者均无额外适用特权。

不提供最终命令，要求学员自行完成：

1. 确认当前身份、组 SID 和组属性。
2. 使用图形界面查看对象所有者及权限条目。
3. 导出 SDDL，解析 ACE 顺序和掩码。
4. 分别推导 Alice、Bob 的读数据、写数据、读写组合请求。
5. 使用观察器核实六个结果，并用普通文件读取操作交叉验证。
6. 解释 Bob 的读取允许为何不被写入拒绝覆盖。
7. 由管理员将 Bob 的读取授权撤销，验证新打开请求失败；Alice 的读取不受影响。

提交记录应包含对象路径、用户 SID、令牌来源、请求掩码、匹配 ACE、剩余访问位、预期与实际结果。若实际结果不符，应检查其他组 ACE、所有者隐含权利、特权、MIC、继承状态、请求的真实掩码以及是否复用了旧句柄。不要直接将不符结果写成漏洞。

恢复环境：关闭所有实验句柄和普通用户会话，通过实验重置恢复文件 ACL 与组成员关系。不要递归重置系统目录 ACL。

---

## 开发者附录（不展示给初学者）

### 模型与边界

沿用 Lab 13–15 的令牌及安全描述符模型。每个可保护对象必须具有对象类型和对应的 GENERIC_MAPPING、有效访问位集合。ACE 保存原始顺序、类型、SID、掩码、继承标志及适用范围；不得以主体到权限的字典替代 ACL。NULL、缺失、空 ACL 保持不同状态。规范排序属于编辑操作，不应在每次访问检查时偷偷排序。

访问检查输入为有效令牌、对象安全描述符、请求掩码、对象类型及操作上下文。普通明确请求按实际顺序消减剩余访问位；拒绝 ACE 仅在匹配主体且与尚未满足的请求位相交时拒绝。跳过不适用于当前对象的 inherit-only ACE。所有者权利、OWNER RIGHTS、特权、MIC、受限令牌等需要在完整模型中分别处理，不能直接用本课简化算法替代。未实现的复杂 ACE 类型应明确标为不支持，不能静默允许。

MAXIMUM_ALLOWED 需要独立计算最大授权集合，处理与明确请求位组合的情况；不能把 0x02000000 当作普通对象访问位。句柄记录对象引用、GrantedAccess、生命周期，操作使用句柄授权检查；ACL 修改影响后续打开，不任意改写已有句柄。文件共享模式与 DACL 授权分别建模。

观察器应调用实际授权引擎，并从引擎获得可选 trace。GUI、icacls、Get-Acl、SDDL 解析、文件读取与观察器共用状态。精确掩码实验对象可以是独立模拟对象，必须明确其与 NTFS GUI 编辑实验的区别。

### 验收条件

| 编号 | 操作与断言 |
|---|---|
| A01 | Alice 组 SID 匹配 report.txt 读取 ACE；Bob 新打开失败。 |
| A02 | 0x1 与 0x2 合并为 0x3；单独允许 0x1 不满足 0x3。 |
| A03 | 文件 GENERIC_READ 映射为 0x00120089；注册表与服务使用自身映射。 |
| A04 | 两个匹配 Allow ACE 分别满足不同位时，组合请求通过。 |
| A05 | 未满足的位命中 Deny 时失败；不相交的 Deny 不阻止读取。 |
| A06 | 非规范 ACL 的原始顺序保留，order-a 与 order-b 的 0x3 请求结果不同。 |
| A07 | Enabled、Disabled、Deny-only 三种组属性产生 Task 6 的不同结果。 |
| A08 | GUI 修改 ACE 后，命令查询与新打开请求立即反映同一对象状态。 |
| A09 | MAXIMUM_ALLOWED 不返回未授权写入位；明确读写请求失败。 |
| A10 | 旧读取句柄在 ACL 修改后仍可读取；新打开失败；关闭句柄后不可继续使用。 |
| A11 | 仅继承用 ACE 不参与当前对象检查；NULL DACL 与空 DACL 结果不同。 |
| A12 | 同一数值掩码在文件、注册表、服务对象中显示不同语义。 |
| A13 | 普通用户不能通过 GUI 或命令修改无 WRITE_DAC 的实验对象；管理员合法修改成功。 |
| A14 | 结课检查读取真实 ACL、令牌及操作结果，不以执行过某条命令作为完成依据。 |

参考阅读（官方 API 文档，供实现时进一步核对）：Microsoft Learn 的 How DACLs Control Access to an Object、Order of ACEs in a DACL、AccessCheck、MapGenericMask、File Security and Access Rights。本文尚未进行实机或 WinLab E2E 验证。
