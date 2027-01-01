import { LabPackageSpecSchema, type CheckRule, type LabPackageSpec } from '../schema';
import { LAB03_DOC_SECTIONS, LAB03_CHEATSHEET_SECTIONS } from '../generated/lab03Doc';

/**
 * Lab 03：Windows 文件系统 (docs/labs/WinLab-Lab03.md).
 * Single standalone WS01 (Windows 11 Pro) in WORKGROUP, signed in as local
 * labadmin (preset admin; built-in Administrator stays disabled), with
 * preset ordinary local users alice and bob. The experiment directory
 * C:\WinLab\Filesystem and the Task 10 review fixture are seeded by
 * js/model/fs.js when the machine file system is first created (the host
 * cannot merge into the guest-owned os.fs tree at provision time); a lab
 * reset re-provisions the machine and restores them. Observation tasks
 * (1 and 9) submit concrete values in lab03-answers.txt; the rest
 * check the real os.fs state plus the file-operation audit through
 * the machine.filesystemLab custom handler. No task is check:none.
 */
const machineId = 'ws-01';

function filesystemLab(mode: string, label: string): CheckRule {
  return {
    type: 'custom', capability: 'filesystem', handler: 'machine.filesystemLab',
    parameters: { machineId, mode },
    label
  };
}

export const WINDOWS_FILESYSTEM_LAB: LabPackageSpec = LabPackageSpecSchema.parse({
  schemaVersion: 1,
  id: 'windows-filesystem',
  title: 'Lab 03：Windows 文件系统',
  summary: '在独立工作站上认识 Windows 文件系统：卷与路径解析、目录枚举与通配符、扩展名与真实内容、文件属性、时间戳与哈希、NTFS 备用数据流、硬链接与目录联接，最后独立调查一个预置目录。',
  difficulty: 'beginner',
  estimatedMinutes: 90,
  capabilities: ['local-sam', 'filesystem'],
  topology: {
    segments: [{ id: 'seg-lan-01', name: 'Default LAN', cidr: '192.168.10.0/24', gateway: '192.168.10.1' }],
    machines: [{
      id: machineId, displayName: 'WS01', kind: 'windows-workstation',
      osProfileId: 'windows-11-workstation', osProfileVersion: 'winlab-1', roleBadge: 'Workstation',
      nics: [{ name: 'Ethernet', segmentId: 'seg-lan-01', ip: '192.168.10.10', prefixLength: 24, dns: [] }],
      initialPower: 'running'
    }]
  },
  credentials: [
    { machine: 'WS01', username: 'labadmin', password: 'Password123!', administrator: true, note: '预置本地管理员帐户' },
    { machine: 'WS01', username: 'alice', password: 'WinLab2026!', note: '预置普通本地用户' },
    { machine: 'WS01', username: 'bob', password: 'WinLab2026!', note: '预置普通本地用户' }
  ],
  setup: {
    steps: [{
      action: 'machine.setIdentity', machineId,
      parameters: { computerName: 'WS01', adminPassword: 'Password123!', skipOobe: true }
    }]
  },
  tasks: [
    {
      id: 'volume-and-drive-letter', title: 'Task 1：认识卷、驱动器号和文件系统', targetMachine: machineId,
      docHtml: LAB03_DOC_SECTIONS['Task 1：认识卷、驱动器号和文件系统'],
      cheatsheetHtml: LAB03_CHEATSHEET_SECTIONS['Task 1：认识卷、驱动器号和文件系统'],
      body: '打开文件资源管理器的“此电脑”，右键 C: 查看属性中的“文件系统”；再打开 PowerShell 执行 Get-Volume -DriveLetter C 和 Get-PSDrive -PSProvider FileSystem，观察 FileSystem、DriveLetter、SizeRemaining。驱动器号是 Windows 为卷等对象提供的访问名称，不是物理磁盘的编号：一块磁盘可以包含多个卷，卷也不一定拥有驱动器号。NTFS 支持安全描述符、备用数据流和硬链接，FAT32 并不提供同样的 NTFS 权限机制。找出 C: 的文件系统类型，写入提交文件 C:\\Users\\labadmin\\lab03-answers.txt 的 T1 行，并说明为什么仅凭驱动器号不能判断它对应哪块物理磁盘。实验目录为 C:\\WinLab\\Filesystem，后续练习只在该目录进行，不要修改系统目录。',
      code: 'Get-Volume -DriveLetter C\nGet-PSDrive -PSProvider FileSystem\necho T1 C: <文件系统类型> >> C:\\Users\\labadmin\\lab03-answers.txt',
      check: filesystemLab('volume-filesystem', '提交文件 T1 行记录 C: 文件系统为 NTFS')
    },
    {
      id: 'current-directory-and-paths', title: 'Task 2：当前目录与路径解析', targetMachine: machineId,
      docHtml: LAB03_DOC_SECTIONS['Task 2：当前目录与路径解析'],
      cheatsheetHtml: LAB03_CHEATSHEET_SECTIONS['Task 2：当前目录与路径解析'],
      body: '在 PowerShell 中用 Get-Location 查看当前工作位置，切换到实验目录 C:\\WinLab\\Filesystem，在其中创建 reports 目录并写入 note.txt（内容 training note），再切换进 reports 用相对路径读取同一个文件。-LiteralPath 按字面解释路径，不把方括号等字符当作通配符；. 表示当前位置，.. 表示上一级目录。注意 CMD 中 C:\\reports 是从根目录开始的路径，C:reports 是相对于 C: 当前目录的路径；UNC 路径形如 \\\\FILE01\\Public\\note.txt，本课不要求连接远程共享。',
      code: "Set-Location -LiteralPath C:\\WinLab\\Filesystem\nNew-Item -ItemType Directory -Path reports\nSet-Content -LiteralPath .\\reports\\note.txt -Value 'training note'\nGet-Content -LiteralPath .\\reports\\note.txt\nSet-Location -LiteralPath .\\reports\nGet-Content -LiteralPath .\\note.txt",
      check: filesystemLab('reports-note', 'reports\\note.txt 已创建且内容包含 training note')
    },
    {
      id: 'enumeration-and-wildcards', title: 'Task 3：目录枚举与通配符', targetMachine: machineId,
      docHtml: LAB03_DOC_SECTIONS['Task 3：目录枚举与通配符'],
      cheatsheetHtml: LAB03_CHEATSHEET_SECTIONS['Task 3：目录枚举与通配符'],
      body: '回到 C:\\WinLab\\Filesystem，用 -LiteralPath 创建文件名带方括号的 reports\\draft[1].txt（内容 draft），再枚举 reports：Get-ChildItem 返回对象而非屏幕文本，默认表格的 Mode、LastWriteTime、Length、Name 是选定的显示字段，Length 是字节长度而非磁盘实际占用。-Filter 把筛选条件交给提供程序，-File 只返回文件。用管道把文件对象传给 Select-Object 查看 Name、Length、FullName；文件名含方括号时用 LiteralPath 避免通配符解释。CMD 的 dir /b、dir /s、dir /a 与 PowerShell 中作为 Get-ChildItem 别名的 dir 参数不能混用。',
      code: "Set-Location C:\\WinLab\\Filesystem\nSet-Content -LiteralPath '.\\reports\\draft[1].txt' -Value 'draft'\nGet-ChildItem -LiteralPath .\\reports\nGet-ChildItem -LiteralPath .\\reports -Filter '*.txt' -File\nGet-Content -LiteralPath '.\\reports\\draft[1].txt'\nGet-ChildItem -LiteralPath .\\reports -File | Select-Object Name,Length,FullName",
      check: filesystemLab('draft-literal', 'reports\\draft[1].txt 已按字面路径创建')
    },
    {
      id: 'extension-vs-content', title: 'Task 4：文件扩展名与真实内容', targetMachine: machineId,
      docHtml: LAB03_DOC_SECTIONS['Task 4：文件扩展名与真实内容'],
      cheatsheetHtml: LAB03_CHEATSHEET_SECTIONS['Task 4：文件扩展名与真实内容'],
      body: '在 reports 中创建双扩展名文件 invoice.pdf.txt（内容 plain text），查看它的 Name、Extension、Length，再用 Rename-Item 改名为 invoice.pdf，读取内容并用 Format-Hex 检查字节。扩展名从 .txt 变成 .pdf 后内容仍然是普通文本：改名不是格式转换。真正的 PDF 通常包含 %PDF- 文件头，但单凭文件头也不能证明整个文件有效或安全；扩展名、图标和文件内部格式是不同层次的信息，不要为了识别未知文件而直接运行它。',
      code: "Set-Location C:\\WinLab\\Filesystem\nSet-Content -LiteralPath .\\reports\\invoice.pdf.txt -Value 'plain text'\nGet-Item -LiteralPath .\\reports\\invoice.pdf.txt | Select-Object Name,Extension,Length\nRename-Item -LiteralPath .\\reports\\invoice.pdf.txt -NewName invoice.pdf\nGet-Content -LiteralPath .\\reports\\invoice.pdf\nFormat-Hex -LiteralPath .\\reports\\invoice.pdf",
      check: filesystemLab('invoice-extension', 'reports\\invoice.pdf 内容为 plain text 且 invoice.pdf.txt 已不存在')
    },
    {
      id: 'hidden-system-readonly', title: 'Task 5：隐藏、系统和只读属性', targetMachine: machineId,
      docHtml: LAB03_DOC_SECTIONS['Task 5：隐藏、系统和只读属性'],
      cheatsheetHtml: LAB03_CHEATSHEET_SECTIONS['Task 5：隐藏、系统和只读属性'],
      body: '创建 reports\\hidden.txt（内容 visible to inspection），用 attrib +h 设置隐藏属性，比较 Get-ChildItem 与 Get-ChildItem -Force 的枚举结果，再用 Get-Item -Force 查看 Attributes 并直接读取内容。-Force 让枚举包含默认隐藏的项目，不会绕过访问控制；隐藏文件仍然存在，知道准确路径时通常可以直接读取，前提是权限允许，隐藏属性不是保密措施。随后练习 attrib +r、attrib 查看、attrib -r -h 清除属性；只读属性也不是 DACL，它影响部分写入操作，不等于对所有用户撤销写入权限。',
      code: "Set-Location C:\\WinLab\\Filesystem\nSet-Content -LiteralPath .\\reports\\hidden.txt -Value 'visible to inspection'\nattrib +h .\\reports\\hidden.txt\nGet-ChildItem -LiteralPath .\\reports\nGet-ChildItem -LiteralPath .\\reports -Force\nGet-Item -LiteralPath .\\reports\\hidden.txt -Force | Select-Object Name,Attributes\nGet-Content -LiteralPath .\\reports\\hidden.txt\nattrib +r .\\reports\\hidden.txt\nattrib .\\reports\\hidden.txt\nattrib -r -h .\\reports\\hidden.txt",
      check: filesystemLab('hidden-file', 'hidden.txt 曾 +h、普通枚举不见而 -Force 可见、曾 +r、最后清除属性')
    },
    {
      id: 'timestamps-and-copy', title: 'Task 6：时间戳与文件元数据', targetMachine: machineId,
      docHtml: LAB03_DOC_SECTIONS['Task 6：时间戳与文件元数据'],
      cheatsheetHtml: LAB03_CHEATSHEET_SECTIONS['Task 6：时间戳与文件元数据'],
      body: '查看 reports\\note.txt 的 FullName、CreationTime、LastWriteTime、LastAccessTime、Length、Attributes，向它追加一行 second line 后再比较时间字段：访问时间更新可能被禁用、延迟或合并，不能假定每次读取都会立即改变它，单个时间戳也不能直接当作某人执行某操作的证据。然后把 note.txt 复制为 reports\\copy.txt，比较两者的元数据，并用 Get-FileHash -Algorithm SHA256 比较哈希：哈希相同支持默认数据流内容一致，但不说明 ACL、时间戳或备用数据流相同。',
      code: "Set-Location C:\\WinLab\\Filesystem\nGet-Item -LiteralPath .\\reports\\note.txt | Select-Object FullName,CreationTime,LastWriteTime,LastAccessTime,Length,Attributes\nAdd-Content -LiteralPath .\\reports\\note.txt -Value 'second line'\nGet-Item -LiteralPath .\\reports\\note.txt | Select-Object CreationTime,LastWriteTime,LastAccessTime,Length\nCopy-Item -LiteralPath .\\reports\\note.txt -Destination .\\reports\\copy.txt\nGet-Item -LiteralPath .\\reports\\note.txt,.\\reports\\copy.txt | Select-Object Name,CreationTime,LastWriteTime,Length\nGet-FileHash -LiteralPath .\\reports\\note.txt,.\\reports\\copy.txt -Algorithm SHA256",
      check: filesystemLab('copy-content', 'reports\\copy.txt 与 note.txt 内容一致')
    },
    {
      id: 'alternate-data-streams', title: 'Task 7：NTFS 备用数据流', targetMachine: machineId,
      docHtml: LAB03_DOC_SECTIONS['Task 7：NTFS 备用数据流'],
      cheatsheetHtml: LAB03_CHEATSHEET_SECTIONS['Task 7：NTFS 备用数据流'],
      body: '创建 reports\\streams.txt，默认流写入 main content，再用 -Stream training 写入命名流 extra metadata；用 Get-Item -Stream * 枚举数据流（预期看到默认流 :$DATA 和命名流 training），分别读取默认流与 training 流，确认默认读取不会自动返回命名流内容。CMD 中 dir /r 可以显示备用数据流。Windows 下载文件时可能附加 Zone.Identifier 流记录来源区域，没有该流并不能证明文件来源可信；本实验只用无害文本，不执行任何流中的内容。最后删除 training 命名流并再次枚举，确认默认内容仍存在——删除命名流不同于删除整个文件。',
      code: "Set-Location C:\\WinLab\\Filesystem\nSet-Content -LiteralPath .\\reports\\streams.txt -Value 'main content'\nSet-Content -LiteralPath .\\reports\\streams.txt -Stream training -Value 'extra metadata'\nGet-Item -LiteralPath .\\reports\\streams.txt -Stream *\nGet-Content -LiteralPath .\\reports\\streams.txt\nGet-Content -LiteralPath .\\reports\\streams.txt -Stream training\nRemove-Item -LiteralPath .\\reports\\streams.txt -Stream training\nGet-Item -LiteralPath .\\reports\\streams.txt -Stream *",
      check: filesystemLab('streams', 'reports\\streams.txt 默认流为 main content 且 training 命名流已删除')
    },
    {
      id: 'hardlinks-and-junctions', title: 'Task 8：硬链接、目录联接和快捷方式', targetMachine: machineId,
      docHtml: LAB03_DOC_SECTIONS['Task 8：硬链接、目录联接和快捷方式'],
      cheatsheetHtml: LAB03_CHEATSHEET_SECTIONS['Task 8：硬链接、目录联接和快捷方式'],
      body: '创建 reports\\original.txt（内容 original），为它创建硬链接 reports\\alias.txt，通过 alias.txt 追加 changed through alias，再读取 original.txt 并用 fsutil hardlink list 列出硬链接名称：硬链接不是复制品，而是同一文件记录的不同目录项，普通文件硬链接必须位于同一卷；先点检查确认硬链接状态（检查要求 alias.txt 还在），之后再删除 alias.txt 验证 original.txt 仍然存在。然后创建 archive 目录和指向它的目录联接 archive-view，查看其 FullName、Attributes、LinkType、Target。目录联接通过重解析点将路径引向目标目录；资源管理器中的 .lnk 快捷方式是由 Shell 解释的文件，不等同于文件系统链接。递归检查目录时注意 ReparsePoint 属性，不要对未知链接执行递归删除。',
      code: "Set-Location C:\\WinLab\\Filesystem\nSet-Content -LiteralPath .\\reports\\original.txt -Value 'original'\nNew-Item -ItemType HardLink -Path .\\reports\\alias.txt -Target .\\reports\\original.txt\nAdd-Content -LiteralPath .\\reports\\alias.txt -Value 'changed through alias'\nGet-Content -LiteralPath .\\reports\\original.txt\nfsutil hardlink list C:\\WinLab\\Filesystem\\reports\\original.txt\nNew-Item -ItemType Directory -Path .\\archive\nNew-Item -ItemType Junction -Path .\\archive-view -Target C:\\WinLab\\Filesystem\\archive\nGet-Item -LiteralPath .\\archive-view | Select-Object FullName,Attributes,LinkType,Target",
      check: filesystemLab('links', 'reports\\original.txt 与 alias.txt 为同一文件记录的硬链接，且 archive-view 联接指向 archive')
    },
    {
      id: 'system-directories', title: 'Task 9：认识常见系统目录', targetMachine: machineId,
      docHtml: LAB03_DOC_SECTIONS['Task 9：认识常见系统目录'],
      cheatsheetHtml: LAB03_CHEATSHEET_SECTIONS['Task 9：认识常见系统目录'],
      body: '只读浏览 C:\\Windows、C:\\Program Files、C:\\ProgramData 和当前用户目录，不同目录用途和默认权限不同，不能仅根据名称判断可写性。在 PowerShell 中查看 $env:SystemRoot、$env:ProgramFiles、$env:ProgramData、$env:USERPROFILE、$env:TEMP，以及 [Environment]::GetFolderPath(\'ApplicationData\') 与 (\'LocalApplicationData\')：环境变量是当前进程所见的路径值，可能因用户、系统配置及进程架构而不同，环境变量本身也不是权限证明。64 位 Windows 中 System32 通常保存原生 64 位组件、SysWOW64 保存 32 位组件，32 位进程可能受 WOW64 文件系统重定向影响。把当前用户的配置文件目录和临时目录写入提交文件 T9 行，并解释为什么其他用户的路径不能直接从自己的 USERPROFILE 推断。',
      code: "$env:SystemRoot\n$env:ProgramFiles\n$env:ProgramData\n$env:USERPROFILE\n$env:TEMP\n[Environment]::GetFolderPath('ApplicationData')\n[Environment]::GetFolderPath('LocalApplicationData')",
      check: filesystemLab('system-directories', '提交文件 T9 行记录用户配置文件目录与临时目录')
    },
    {
      id: 'review-investigation', title: 'Task 10：独立文件系统调查', targetMachine: machineId,
      docHtml: LAB03_DOC_SECTIONS['Task 10：独立文件系统调查'],
      cheatsheetHtml: LAB03_CHEATSHEET_SECTIONS['__lab__'],
      body: '管理员已在 C:\\WinLab\\Filesystem\\review 中预置调查数据（普通文本、双扩展名文件、隐藏文件、带无害命名流的文件、同卷硬链接对；文件名不提前公布，均为教学数据，不含真实凭据或可执行载荷）。使用本课工具完成调查：不打开未知程序，不修改文件属性，不删除文件。将调查记录写入 C:\\WinLab\\Filesystem\\review\\investigation.txt，逐项记录完整路径、扩展名、属性、默认流大小、命名流（如有）、SHA256，以及能够证明硬链接关系的证据；对无法读取的项目记录错误，不要把读取失败写成文件不存在。最后在记录中用自己的话回答：为什么 Get-ChildItem -Force 不是权限提升？验收会逐项核对记录中的文件名、隐藏属性、命名流名与 SHA256 是否与预置文件真实状态一致，并确认预置文件未被删除、改名或修改属性；只写一句结论不能通过。',
      code: "Set-Location C:\\WinLab\\Filesystem\\review\nGet-ChildItem -LiteralPath . -Force | Select-Object Name,Length,Attributes,FullName\nGet-ChildItem -LiteralPath . -Force -File | Get-FileHash -Algorithm SHA256",
      check: filesystemLab('review-investigation', '调查记录逐项引用预置文件真实名称/属性/流名/SHA256，预置文件未被修改')
    }
  ]
});
