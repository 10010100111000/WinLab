import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';
import {
  answerLine, containsAll, fileOps, findFrom, fsFileText, fsState, sameText,
  type FsNode
} from './labAudit';

export const FILESYSTEM_LAB_CHECK = 'machine.filesystemLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'volume-filesystem', 'reports-note', 'draft-literal', 'invoice-extension',
    'hidden-file', 'copy-content', 'streams', 'links', 'system-directories',
    'review-investigation'
  ])
});

const LAB_DIR = 'C:\\WinLab\\Filesystem';
const REPORTS = `${LAB_DIR}\\reports`;
const REVIEW = `${LAB_DIR}\\review`;
const ANSWERS = 'C:\\Users\\labadmin\\lab03-answers.txt';

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Lab 03 (file system) checkpoints. State is read from the real
 * os.fs tree; process facts (relative-path read, attrib +h then
 * -Force enumeration, stream created then removed, rename, copy)
 * are proven by the file-operation audit (lab.fileOps), because the
 * final snapshot of e.g. "no training stream" is identical whether
 * the stream was removed or never created. Observation tasks submit
 * concrete values in lab03-answers.txt. The Task 10 investigation
 * record must cite the seeded files' real names, attributes, stream
 * name and SHA256 values, recomputed here from the live fixture.
 */
export const checkFilesystemLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const fs = fsState(world, machineId);
  const root = fs?.drives?.C;
  if (!root) {
    item('WS01 文件系统已初始化', false,
      `先打开 WS01 桌面；${LAB_DIR} 在机器文件系统首次创建时预置。`);
    return done();
  }
  const files = fs?.files ?? {};
  const child = (node: FsNode | undefined, name: string): FsNode | undefined =>
    node?.children?.[name.toLowerCase()];
  const at = (...segments: string[]): FsNode | undefined =>
    segments.reduce<FsNode | undefined>((node, segment) => child(node, segment), root);
  const deref = (entry: FsNode | undefined): FsNode | undefined =>
    entry?.fileId ? files[entry.fileId] : entry;
  const contentOf = (entry: FsNode | undefined): string | undefined => deref(entry)?.content;
  const isFile = (entry: FsNode | undefined): boolean => !!entry && entry.type === 'file' && !!deref(entry);
  const reportsFile = (name: string) => at('WinLab', 'Filesystem', 'reports', name);
  const ops = fileOps(world, machineId);
  const answers = fsFileText(fs, ANSWERS);

  switch (mode) {
    case 'volume-filesystem': {
      const line = answerLine(answers, 'T1');
      item('提交文件记录了 C: 文件系统类型 NTFS',
        containsAll(line, ['ntfs']),
        `运行 Get-Volume -DriveLetter C，例如将“T1 C: NTFS”写入 ${ANSWERS}。`);
      return done();
    }
    case 'reports-note': {
      const note = reportsFile('note.txt');
      item(`${REPORTS}\\note.txt 存在且含“training note”`,
        isFile(note) && (contentOf(note) ?? '').includes('training note'),
        '在实验目录下创建 reports 文件夹并在其中写入 note.txt（Task 2）。');
      item('note.txt 已从 reports 内部通过相对路径读取',
        ops.some(entry => entry.action === 'read-path' && entry.ok
          && sameText(entry.detail, `${REPORTS}\\note.txt`)
          && !!entry.raw && !/^[a-z]:/i.test(entry.raw)
          && (entry.raw.toLowerCase().endsWith('note.txt'))
          && ((entry.cwd ?? '').toLowerCase().endsWith('reports')
            || !entry.raw.toLowerCase().includes('reports'))),
        'Set-Location 进入 reports，然后 Get-Content -LiteralPath .\\note.txt，'
        + '使相对路径按当前目录解析。');
      return done();
    }
    case 'draft-literal': {
      const draft = reportsFile('draft[1].txt');
      item(`${REPORTS}\\draft[1].txt 存在且内容为“draft”`,
        isFile(draft) && (contentOf(draft) ?? '').includes('draft'),
        '使用 -LiteralPath 创建内容为 draft 的 reports\\draft[1].txt（Task 3）。');
      item('reports 已枚举且枚举返回了 draft[1].txt',
        ops.some(entry => entry.action === 'list' && entry.ok
          && sameText(entry.detail, REPORTS)
          && (entry.names ?? []).some(name => sameText(name, 'draft[1].txt'))),
        '用 Get-ChildItem -LiteralPath .\\reports 枚举（及 -Filter/-File 变体）。');
      return done();
    }
    case 'invoice-extension': {
      const invoice = reportsFile('invoice.pdf');
      item(`${REPORTS}\\invoice.pdf 存在且为纯文本内容`,
        isFile(invoice) && (contentOf(invoice) ?? '').includes('plain text'),
        '创建包含“plain text”的 invoice.pdf.txt，再将其重命名为 invoice.pdf（Task 4）。');
      item('reports\\invoice.pdf.txt 已不存在', !reportsFile('invoice.pdf.txt'),
        '将 invoice.pdf.txt 重命名为 invoice.pdf；不要留下副本（Task 4）。');
      item('invoice.pdf.txt 到 invoice.pdf 的重命名已记录',
        ops.some(entry => entry.action === 'rename' && entry.ok
          && sameText(entry.from, `${REPORTS}\\invoice.pdf.txt`)
          && sameText(entry.to, 'invoice.pdf')),
        '对 invoice.pdf.txt 使用 Rename-Item；直接创建 invoice.pdf 会跳过本课要点。');
      return done();
    }
    case 'hidden-file': {
      const hidden = reportsFile('hidden.txt');
      item(`${REPORTS}\\hidden.txt 存在且含“visible to inspection”`,
        isFile(hidden) && (contentOf(hidden) ?? '').includes('visible to inspection'),
        '创建含该内容的 reports\\hidden.txt（Task 5）。');
      const setHidden = findFrom(ops, 0, entry => entry.action === 'set-attrs' && entry.ok
        && sameText(entry.detail, `${REPORTS}\\hidden.txt`) && /H/.test(entry.attrs ?? ''));
      item('hidden.txt 确实被设置了隐藏属性（attrib +h）', setHidden >= 0,
        '运行 attrib +h .\\reports\\hidden.txt。');
      const plainList = setHidden >= 0 ? findFrom(ops, setHidden + 1, entry =>
        entry.action === 'list' && entry.ok && sameText(entry.detail, REPORTS)
        && !entry.hidden
        && !(entry.names ?? []).some(name => sameText(name, 'hidden.txt'))) : -1;
      item('+h 后普通枚举不返回 hidden.txt', plainList >= 0,
        'attrib +h 后运行 Get-ChildItem -LiteralPath .\\reports，观察它不见了。');
      const forceList = setHidden >= 0 ? findFrom(ops, setHidden + 1, entry =>
        entry.action === 'list' && entry.ok && sameText(entry.detail, REPORTS)
        && !!entry.hidden
        && (entry.names ?? []).some(name => sameText(name, 'hidden.txt'))) : -1;
      item('Get-ChildItem -Force 枚举返回 hidden.txt', forceList >= 0,
        '运行 Get-ChildItem -LiteralPath .\\reports -Force，观察 hidden.txt。');
      item('已练习只读属性（attrib +r）',
        ops.some(entry => entry.action === 'set-attrs' && entry.ok
          && sameText(entry.detail, `${REPORTS}\\hidden.txt`) && /R/.test(entry.attrs ?? '')),
        '运行 attrib +r .\\reports\\hidden.txt，用 attrib 查看，然后清除两者。');
      item('最后隐藏与只读属性均已清除',
        isFile(hidden) && !/[HR]/.test(deref(hidden)?.attrs ?? ''),
        '最后运行 attrib -r -h .\\reports\\hidden.txt。');
      return done();
    }
    case 'copy-content': {
      const note = reportsFile('note.txt');
      const copy = reportsFile('copy.txt');
      item(`${REPORTS}\\copy.txt 存在且与 note.txt 内容一致`,
        isFile(copy) && isFile(note)
          && contentOf(copy) === contentOf(note) && (contentOf(note) ?? '').length > 0,
        '用 Copy-Item 将 reports\\note.txt 复制为 reports\\copy.txt（Task 6）；'
        + '之后若再编辑 note.txt 需重新复制。');
      const copiedAt = findFrom(ops, 0, entry => entry.action === 'copy' && entry.ok
        && sameText(entry.from, `${REPORTS}\\note.txt`)
        && sameText(entry.to, `${REPORTS}\\copy.txt`));
      item('copy.txt 由复制 note.txt 产生（不是另行输入）', copiedAt >= 0,
        '使用 Copy-Item -LiteralPath .\\reports\\note.txt -Destination .\\reports\\copy.txt。');
      const readAfter = (path: string) => copiedAt >= 0 && findFrom(ops, copiedAt + 1, entry =>
        (entry.action === 'read' || entry.action === 'read-path') && entry.ok
        && sameText(entry.detail, path)) >= 0;
      item('复制后两个文件都被读回（哈希比较）',
        readAfter(`${REPORTS}\\note.txt`) && readAfter(`${REPORTS}\\copy.txt`),
        '对两个文件用 Get-FileHash -Algorithm SHA256 比较。');
      return done();
    }
    case 'streams': {
      const streams = reportsFile('streams.txt');
      item(`${REPORTS}\\streams.txt 存在且默认内容为“main content”`,
        isFile(streams) && (contentOf(streams) ?? '').includes('main content'),
        "用 Set-Content -Value 'main content' 创建 reports\\streams.txt（Task 7）。");
      const wroteStream = findFrom(ops, 0, entry => entry.action === 'write-path' && entry.ok
        && sameText(entry.detail, `${REPORTS}\\streams.txt`)
        && sameText(entry.stream, 'training'));
      item('命名流“training”确实已创建', wroteStream >= 0,
        "写入：Set-Content -LiteralPath .\\reports\\streams.txt -Stream training -Value 'extra metadata'。");
      item('training 存在时已枚举数据流',
        wroteStream >= 0 && findFrom(ops, wroteStream + 1, entry =>
          entry.action === 'list-streams' && entry.ok
          && sameText(entry.detail, `${REPORTS}\\streams.txt`)
          && (entry.streams ?? []).some(name => sameText(name, 'training'))) >= 0,
        '删除前用 Get-Item -LiteralPath .\\reports\\streams.txt -Stream * 枚举。');
      item('training 流创建后已删除',
        wroteStream >= 0 && findFrom(ops, wroteStream + 1, entry =>
          entry.action === 'remove-stream' && entry.ok
          && sameText(entry.detail, `${REPORTS}\\streams.txt`)
          && sameText(entry.stream, 'training')) >= 0,
        '只删除命名流：Remove-Item -LiteralPath .\\reports\\streams.txt -Stream training。');
      item('命名流“training”已消失且默认流仍在',
        isFile(streams) && !deref(streams)?.streams?.training,
        '删除后 Get-Item -Stream * 应只显示默认流。');
      return done();
    }
    case 'links': {
      const original = reportsFile('original.txt');
      const alias = reportsFile('alias.txt');
      item('reports\\original.txt 与 reports\\alias.txt 是同一文件记录的硬链接',
        !!original?.fileId && original.fileId === alias?.fileId && !!files[original.fileId],
        '将 alias.txt 创建为硬链接：New-Item -ItemType HardLink -Path .\\reports\\alias.txt '
        + '-Target .\\reports\\original.txt（Task 8）。副本是独立文件，无法通过。'
        + '在删除 alias.txt 前检查。');
      item('通过 alias.txt 追加的内容在 original.txt 中可见',
        (contentOf(original) ?? '').includes('changed through alias')
          && ops.some(entry => entry.action === 'write-path' && entry.ok && entry.append
            && sameText(entry.detail, `${REPORTS}\\alias.txt`)),
        "通过链接追加：Add-Content -LiteralPath .\\reports\\alias.txt -Value 'changed through alias'。");
      const view = at('WinLab', 'Filesystem', 'archive-view');
      const target = (view?.junction ?? '').replace(/\\+$/, '').toLowerCase();
      item(`${LAB_DIR}\\archive-view 是指向 ${LAB_DIR}\\archive 的目录联接`,
        target === `${LAB_DIR}\\archive`.toLowerCase(),
        '创建 archive 文件夹，然后 New-Item -ItemType Junction -Path .\\archive-view '
        + '-Target C:\\WinLab\\Filesystem\\archive（Task 8）。');
      return done();
    }
    case 'system-directories': {
      const line = answerLine(answers, 'T9');
      item('提交文件记录了用户配置文件与临时目录路径',
        containsAll(line, ['c:\\users\\labadmin', 'temp']),
        `例如将“T9 USERPROFILE=C:\\Users\\labadmin TEMP=C:\\Users\\labadmin\\AppData\\Local\\Temp”写入 ${ANSWERS}。`);
      return done();
    }
    case 'review-investigation': {
      const reviewFile = (name: string) => at('WinLab', 'Filesystem', 'review', name);
      const record = fsFileText(fs, `${REVIEW}\\investigation.txt`);
      item(`${REVIEW}\\investigation.txt 存在且非空`,
        record != null && record.trim().length > 0,
        `将调查记录写入 ${REVIEW}\\investigation.txt（Task 10）。`);

      const plain = reviewFile('readme.txt');
      const doubleExt = reviewFile('statement.pdf.txt');
      const hidden = reviewFile('internal-notes.txt');
      const streamed = reviewFile('summary.txt');
      const ledger = reviewFile('ledger.txt');
      const ledgerCopy = reviewFile('ledger-copy.txt');
      const untouched = '预置审查文件被删除或更改；调查为只读——重置实验以恢复预置文件。';
      item('预置普通与双扩展名审查文件完好',
        isFile(plain) && (contentOf(plain) ?? '').includes('Review folder readme')
          && !/[HSR]/.test(deref(plain)?.attrs ?? '')
          && isFile(doubleExt) && (contentOf(doubleExt) ?? '').includes('plain text statement')
          && !/[HSR]/.test(deref(doubleExt)?.attrs ?? ''),
        untouched);
      item('预置隐藏审查文件完好且仍隐藏',
        isFile(hidden) && (contentOf(hidden) ?? '').includes('internal review notes')
          && /H/.test(deref(hidden)?.attrs ?? ''),
        untouched);
      item('预置审查文件仍带其命名流',
        isFile(streamed) && (contentOf(streamed) ?? '').includes('quarterly summary')
          && (deref(streamed)?.streams?.origin?.content ?? '').includes('seeded training data'),
        untouched);
      item('预置硬链接对仍指向同一文件记录',
        !!ledger?.fileId && ledger.fileId === ledgerCopy?.fileId && !!files[ledger.fileId]
          && (contentOf(ledger) ?? '').includes('ledger entry'),
        untouched);

      // The record must cite evidence recomputed from the live fixture:
      // every seeded file name, the hidden attribute, the stream name,
      // matching SHA256 values, and the -Force answer.
      const seeded: Array<[string, FsNode | undefined]> = [
        ['readme.txt', plain], ['statement.pdf.txt', doubleExt],
        ['internal-notes.txt', hidden], ['summary.txt', streamed],
        ['ledger.txt', ledger], ['ledger-copy.txt', ledgerCopy]
      ];
      item('记录列出了每个预置审查文件',
        containsAll(record, seeded.map(([name]) => name)),
        '列出用 Get-ChildItem -Force 找到的每个文件，包括隐藏文件。');
      const hashes = await Promise.all(seeded.map(async ([name, node]) =>
        ({ name, hash: isFile(node) ? await sha256Hex(contentOf(node) ?? '') : '' })));
      const cited = hashes.filter(({ hash }) => hash && containsAll(record, [hash]));
      item('记录引用了预置文件的匹配 SHA256 值',
        cited.length >= 4,
        '记录每个文件的 Get-FileHash -Algorithm SHA256 值；'
        + '检查器会根据实时预置文件重新计算。');
      item('记录指出了隐藏文件与命名流',
        /internal-notes\.txt[^\n]*(hidden|隐藏)/i.test(record ?? '')
          && containsAll(record, ['origin']),
        '将 internal-notes.txt 标为隐藏，并写明 summary.txt 的流（origin）。');
      item('记录回答了为何 Get-ChildItem -Force 不是权限提升',
        /force/i.test(record ?? '')
          && /(不是|并非|不会|not|does not)[^\n]{0,30}(权限|提升|elevation|privilege|access control)/i.test(record ?? ''),
        '在记录中回答：-Force 只改变枚举过滤，'
        + '它不会绕过访问控制。');
      return done();
    }
  }
};
