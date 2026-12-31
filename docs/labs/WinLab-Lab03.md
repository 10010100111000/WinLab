# Lab 03：Windows 文件系统

- 难度：入门
- 建议时间：75–100 分钟
- 前置知识：Lab 01 Windows 用户与组、Lab 02 Windows 安全标识符（SID）
- 实验环境：独立 Windows 11 Pro 工作站（WS01），工作组 WORKGROUP，64 位 Windows PowerShell 5.1；使用预置本地管理员帐户 labadmin 登录（内置 Administrator 默认禁用），另预置普通本地用户 alice、bob。

## 实验准备

实验目录为 `C:\WinLab\Filesystem`，系统盘 C: 为 NTFS 卷。所有练习仅在该目录进行，不要修改系统目录。下文的输出均为教学示例或预期现象，并非实机采集记录。

完成本课后，你应当能够解释路径解析、文件扩展名、属性、数据流和链接的区别，并能在不依赖资源管理器默认显示设置的情况下检查文件。

## Task 1：认识卷、驱动器号和文件系统

打开“文件资源管理器”，选择“此电脑”。你通常会看到 C:，也可能看到 D:。驱动器号不是物理磁盘的编号，而是 Windows 为卷等对象提供的一种访问名称。一块磁盘可以包含多个卷；卷也不一定拥有驱动器号。

右键 C:，选择“属性”，观察“文件系统”。NTFS 支持安全描述符、备用数据流和硬链接等功能；FAT32 并不提供同样的 NTFS 权限机制。因此，不能认为所有 Windows 驱动器都具备相同的安全属性。

打开 PowerShell：

```powershell
Get-Volume -DriveLetter C
Get-PSDrive -PSProvider FileSystem
```

参数说明：

- `-DriveLetter`：按驱动器号筛选卷，不带冒号。
- `-PSProvider`：筛选 PowerShell 提供程序；FileSystem 表示文件系统提供程序。

观察 FileSystem、DriveLetter、SizeRemaining。第二条命令显示 PowerShell 可访问的文件系统驱动器，它不等同于物理磁盘清单，也可能包含映射的网络位置。

**练习：** 找出 C: 的文件系统类型并写入提交文件 `C:\Users\labadmin\lab03-answers.txt` 的 T1 行，并说明为什么仅凭驱动器号不能判断它对应哪块物理磁盘。

## Task 2：当前目录与路径解析

在命令提示符中输入 `cd`，在 PowerShell 中输入 `Get-Location`。它们显示当前工作位置。程序收到相对路径时，通常需要以当前目录或程序明确指定的基准目录解析它。

```powershell
Set-Location -LiteralPath C:\WinLab\Filesystem
New-Item -ItemType Directory -Path reports
Set-Content -LiteralPath .\reports\note.txt -Value 'training note'
Get-Content -LiteralPath .\reports\note.txt
Set-Location -LiteralPath .\reports
Get-Content -LiteralPath .\note.txt
```

- `-LiteralPath`：按字面解释路径，不把方括号等字符当作通配符。
- `-ItemType Directory`：创建目录。
- `-Value`：指定写入文件的内容；Set-Content 会替换已有内容。

两次读取的是同一个文件，但相对路径不同。`.` 表示当前位置，`..` 表示上一级目录。

在 CMD 中，`C:\reports` 是从 C: 根目录开始的路径，而 `C:reports` 是相对于 C: 当前目录的路径，两者不能混用。`cd /d C:\WinLab\Filesystem` 可以同时切换驱动器和目录；`/d` 是 CMD 的参数，不适用于 PowerShell 的 Set-Location。

UNC 路径形如 `\\FILE01\Public\note.txt`，其中 FILE01 是服务器名，Public 是共享名，不一定等于服务器本地目录名。本课不要求连接远程共享。

**练习：** 在 reports 目录中，分别使用绝对路径和相对路径读取 note.txt，再切换到父目录验证原来的相对路径是否仍然有效。

## Task 3：目录枚举与通配符

```powershell
Set-Location C:\WinLab\Filesystem
Set-Content -LiteralPath '.\reports\draft[1].txt' -Value 'draft'
Get-ChildItem -LiteralPath .\reports
Get-ChildItem -LiteralPath .\reports -Filter '*.txt' -File
Get-Content -LiteralPath '.\reports\draft[1].txt'
```

- `-Filter`：将筛选条件交给提供程序；这里筛选 txt 文件。
- `-File`：只返回文件，不返回目录。
- `-Recurse`：递归进入子目录，本任务暂不使用。

`Get-ChildItem` 返回对象，而不只是屏幕上的文本。默认表格中的 Mode、LastWriteTime、Length、Name 是选定的显示字段。Length 对普通文件表示字节长度，不是磁盘实际占用空间。

```powershell
Get-ChildItem -LiteralPath .\reports -File | Select-Object Name,Length,FullName
```

管道将文件对象传给 Select-Object，后者选出指定属性。FullName 能帮助你区分不同目录中的同名文件。文件名含方括号时，使用 LiteralPath 可避免通配符解释。

CMD 中可使用 `dir /b`（简洁名称列表）、`dir /s`（递归枚举）、`dir /a`（包括隐藏和系统属性的项目）。在 PowerShell 中 dir 通常是 Get-ChildItem 的别名，不应直接套用 CMD 的斜杠参数。

**练习：** 按 Task 正文创建带方括号文件名的 `draft[1].txt` 并枚举 reports（-Filter/-File/Select-Object），解释为什么只记录 Name 可能导致错误判断。

## Task 4：文件扩展名与真实内容

打开“文件资源管理器 → 查看 → 显示 → 文件扩展名”（Windows 11）。旧版本界面可能在“文件夹选项 → 查看”中提供“隐藏已知文件类型的扩展名”。

```powershell
Set-Content -LiteralPath .\reports\invoice.pdf.txt -Value 'plain text'
Get-Item -LiteralPath .\reports\invoice.pdf.txt | Select-Object Name,Extension,Length
Rename-Item -LiteralPath .\reports\invoice.pdf.txt -NewName invoice.pdf
Get-Content -LiteralPath .\reports\invoice.pdf
Format-Hex -LiteralPath .\reports\invoice.pdf
```

- `-NewName`：同一目录内的新名称，不用于指定另一个目录。
- `Format-Hex`：以十六进制显示文件字节，便于检查内容特征。

扩展名从 .txt 变成 .pdf 后，文件内容仍然是普通文本。改名不是格式转换。真正的 PDF 通常包含 `%PDF-` 文件头，但单凭文件头也不能证明整个文件有效或安全。

Windows 的文件关联决定双击时通常使用哪个程序打开文件；扩展名、图标和文件内部格式是不同层次的信息。不要为了识别未知文件而直接运行它。

**练习：** 对比隐藏扩展名前后的显示，记录完整名称和实际扩展名。说明为什么不能仅凭图标判断文件类型。

## Task 5：隐藏、系统和只读属性

```powershell
Set-Content -LiteralPath .\reports\hidden.txt -Value 'visible to inspection'
attrib +h .\reports\hidden.txt
Get-ChildItem -LiteralPath .\reports
Get-ChildItem -LiteralPath .\reports -Force
Get-Item -LiteralPath .\reports\hidden.txt -Force | Select-Object Name,Attributes
Get-Content -LiteralPath .\reports\hidden.txt
```

- `attrib +h`：设置 Hidden 属性；`-h` 清除它。
- `+s` / `-s`：设置或清除 System 属性。
- `+r` / `-r`：设置或清除 ReadOnly 属性。
- `Get-ChildItem -Force`：让枚举包含默认隐藏的项目；它不会绕过访问控制。

在资源管理器中选择“查看 → 显示 → 隐藏的项目”，比较显示结果。系统保护文件还可能受文件夹选项中的独立显示设置影响。

隐藏文件仍然存在，知道准确路径时通常可以直接读取，前提是权限允许。隐藏属性不是保密措施。只读属性也不是 DACL：它影响部分写入操作，但不等于对所有用户撤销写入权限。

```powershell
attrib +r .\reports\hidden.txt
attrib .\reports\hidden.txt
attrib -r -h .\reports\hidden.txt
```

**练习：** 在不修改文件属性的情况下找到一个隐藏文件，并说明 Force 为什么不代表管理员权限。

## Task 6：时间戳与文件元数据

```powershell
Get-Item -LiteralPath .\reports\note.txt | Select-Object FullName,CreationTime,LastWriteTime,LastAccessTime,Length,Attributes
Add-Content -LiteralPath .\reports\note.txt -Value 'second line'
Get-Item -LiteralPath .\reports\note.txt | Select-Object CreationTime,LastWriteTime,LastAccessTime,Length
```

CreationTime 表示文件系统记录的创建时间；LastWriteTime 表示最后写入时间；LastAccessTime 表示记录的最后访问时间。访问时间更新可能被禁用、延迟或合并，不能假定每次读取都会立即改变它。

复制文件通常会创建新的目标文件对象，而同卷移动通常保留原对象；具体时间戳行为取决于操作、工具及文件系统。不要将单个时间戳直接解释为某人执行某个操作的证据。

```powershell
Copy-Item -LiteralPath .\reports\note.txt -Destination .\reports\copy.txt
Get-Item -LiteralPath .\reports\note.txt,.\reports\copy.txt | Select-Object Name,CreationTime,LastWriteTime,Length
Get-FileHash -LiteralPath .\reports\note.txt,.\reports\copy.txt -Algorithm SHA256
```

- `-Destination`：目标路径。
- `-Algorithm SHA256`：指定哈希算法。

哈希相同支持两个文件的默认数据流内容一致，但不说明 ACL、时间戳或备用数据流相同。

**练习：** 比较复制前后的元数据与哈希，分别说明哪些结论可以得到，哪些不能得到。

## Task 7：NTFS 备用数据流

NTFS 文件可以包含多个数据流。通常读取的是未命名的默认数据流；命名数据流可以保存额外信息。资源管理器的普通文件大小显示不应被当作所有数据流的清单。

```powershell
Set-Content -LiteralPath .\reports\streams.txt -Value 'main content'
Set-Content -LiteralPath .\reports\streams.txt -Stream training -Value 'extra metadata'
Get-Item -LiteralPath .\reports\streams.txt -Stream *
Get-Content -LiteralPath .\reports\streams.txt
Get-Content -LiteralPath .\reports\streams.txt -Stream training
```

- `-Stream training`：指定名为 training 的数据流。
- `-Stream *`：枚举数据流。

预期会看到默认流 `:$DATA` 和命名流 training。默认读取不会自动返回 training 的内容。在 CMD 中，`dir /r` 可以显示备用数据流。

Windows 下载文件时可能附加 Zone.Identifier 流，用于记录来源区域等信息；是否存在取决于下载程序、文件系统和策略。没有该流并不能证明文件来源可信。本实验仅使用无害文本，不执行任何流中的内容。

```powershell
Remove-Item -LiteralPath .\reports\streams.txt -Stream training
Get-Item -LiteralPath .\reports\streams.txt -Stream *
```

**练习：** 删除命名流后确认默认内容仍存在，解释为什么这不同于删除整个文件。

## Task 8：硬链接、目录联接和快捷方式

一个 NTFS 文件可以拥有多个硬链接名称。硬链接不是复制品，而是指向同一文件记录的不同目录项。普通文件硬链接必须位于同一卷；目录联接则是另一类重解析点。

```powershell
Set-Content -LiteralPath .\reports\original.txt -Value 'original'
New-Item -ItemType HardLink -Path .\reports\alias.txt -Target .\reports\original.txt
Add-Content -LiteralPath .\reports\alias.txt -Value 'changed through alias'
Get-Content -LiteralPath .\reports\original.txt
fsutil hardlink list C:\WinLab\Filesystem\reports\original.txt
```

- `-ItemType HardLink`：创建硬链接。
- `-Target`：已有目标文件。
- `fsutil hardlink list`：列出文件的硬链接名称；如果环境要求额外权限，由管理员演示，不要提升学生账户权限。

预期 original.txt 可以读到通过 alias.txt 添加的内容。先完成本 Task 检查（检查要求 alias.txt 还在），之后再删除 alias.txt 验证 original.txt 仍然存在。只有最后一个硬链接被移除且相关打开句柄释放后，文件才可被最终回收。

```powershell
New-Item -ItemType Directory -Path .\archive
New-Item -ItemType Junction -Path .\archive-view -Target C:\WinLab\Filesystem\archive
Get-Item -LiteralPath .\archive-view | Select-Object FullName,Attributes,LinkType,Target
```

目录联接通过重解析点将路径引向目标目录。符号链接也属于重解析点，但创建条件及目标范围不同，本课不要求创建符号链接。资源管理器中的 .lnk 快捷方式则是由 Shell 解释的文件，不等同于文件系统链接。

递归检查目录时，应注意 ReparsePoint 属性，避免将链接指向的其他位置误认为当前目录的普通子树。不要对未知链接执行递归删除。

**练习：** 比较复制文件和硬链接的写入行为，并解释为什么两个名称不一定代表两个独立文件。

## Task 9：认识常见系统目录

在资源管理器中浏览（只读）C:\Windows、C:\Program Files、C:\ProgramData 和当前用户目录。不同目录具有不同用途和默认权限，不能仅根据名称判断可写性。

```powershell
$env:SystemRoot
$env:ProgramFiles
$env:ProgramData
$env:USERPROFILE
$env:TEMP
[Environment]::GetFolderPath('ApplicationData')
[Environment]::GetFolderPath('LocalApplicationData')
```

环境变量提供当前进程所见的路径值，可能因用户、系统配置及进程架构而不同。ApplicationData 通常对应 AppData\Roaming，LocalApplicationData 通常对应 AppData\Local。不要假定所有用户配置文件都位于固定路径，也不要将环境变量本身当作权限证明。

64 位 Windows 中，System32 通常保存原生 64 位系统组件，SysWOW64 通常保存 32 位组件。32 位进程可能受到 WOW64 文件系统重定向影响，因此两个进程使用相同路径字符串时，不一定访问相同位置。

**练习：** 把当前用户的配置文件目录和临时目录写入提交文件 T9 行，并解释为什么其他用户的路径不能直接从自己的 USERPROFILE 推断。

## Task 10：独立文件系统调查

管理员预先在 `C:\WinLab\Filesystem\review` 中准备普通文本、双扩展名文件、隐藏文件、带无害命名流的文件，以及同卷硬链接对。不要向学生提前公布文件名。所有文件均为教学数据，不包含真实凭据或可执行载荷。

请使用本课工具完成调查，不打开未知程序，不修改文件属性，不删除文件。提交记录写入 `C:\WinLab\Filesystem\review\investigation.txt`：逐项完整路径、扩展名、属性、默认流大小、命名流（如有）、SHA256，以及能够证明硬链接关系的证据；验收逐项核对文件名、隐藏属性、流名与哈希。对无法读取的项目记录错误，不把读取失败写成文件不存在。

验收重点：能找到默认界面未显示的文件；能区分名称、内容和文件身份；能说明哈希和时间戳证据的局限；能解释链接为何影响目录调查。最后用自己的话回答：为什么 `Get-ChildItem -Force` 不是权限提升？

---

## 教学实施附录（不展示给学员）

### 初始状态

WS01 为 64 位 Windows 11 教学模型，labadmin 为普通用户，实验目录可写。每次重置恢复目录、当前用户、环境变量、文件属性、数据流及链接关系。Task 10 的调查数据独立预置。

### 模拟能力与验收

| 能力 | 状态断言 |
|---|---|
| 卷与路径 | 区分卷、驱动器号、绝对/相对路径、CMD 驱动器当前目录、UNC；不将路径字符串直接当作文件身份 |
| 文件枚举 | 默认隐藏属性过滤、Force、File、Filter、Recurse、LiteralPath；GUI 与终端读取同一状态 |
| 文件内容 | 改名保留字节；复制创建独立文件对象；哈希从实际默认流计算 |
| 元数据 | 属性与 ACL 独立；写入更新合理的时间字段；访问时间策略明确 |
| 数据流 | 默认流和命名流分别存储；删除命名流不删除文件；流枚举与读取一致 |
| 硬链接 | 多目录项共享文件记录、内容及安全描述符；删除一个名称不影响其余名称 |
| 重解析点 | Junction 保存目标并解析；递归策略明确，防止循环；快捷方式不是透明文件系统链接 |
| 安全边界 | Force 不绕过 ACL；普通用户不得借教学命令修改系统目录 |

验收必须读取真实模拟状态，而不是匹配学员输入过的命令。负向测试至少包含：错误路径、方括号字面路径、隐藏文件默认不可见、访问拒绝与不存在区分、硬链接与复制行为差异、删除命名流后默认流仍可读。尚未实现的行为应明确标注，不生成假成功输出。

本教案依据 Windows 通常行为设计，未进行真实 Windows 或 WinLab E2E 验证；具体版本的命令支持、权限及界面名称需在接入前核验。
