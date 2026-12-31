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
    item('WS01 file system is initialized', false,
      `Open the WS01 desktop first; ${LAB_DIR} is seeded when the machine file system is first created.`);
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
      item('Answers record C: file system type NTFS',
        containsAll(line, ['ntfs']),
        `Run Get-Volume -DriveLetter C and write e.g. "T1 C: NTFS" into ${ANSWERS}.`);
      return done();
    }
    case 'reports-note': {
      const note = reportsFile('note.txt');
      item(`${REPORTS}\\note.txt exists with "training note"`,
        isFile(note) && (contentOf(note) ?? '').includes('training note'),
        'Create the reports folder under the lab directory and write note.txt in it (Task 2).');
      item('note.txt was read through a relative path from inside reports',
        ops.some(entry => entry.action === 'read-path' && entry.ok
          && sameText(entry.detail, `${REPORTS}\\note.txt`)
          && !!entry.raw && !/^[a-z]:/i.test(entry.raw)
          && (entry.raw.toLowerCase().endsWith('note.txt'))
          && ((entry.cwd ?? '').toLowerCase().endsWith('reports')
            || !entry.raw.toLowerCase().includes('reports'))),
        'Set-Location into reports, then Get-Content -LiteralPath .\\note.txt '
        + 'so the relative path resolves against the current directory.');
      return done();
    }
    case 'draft-literal': {
      const draft = reportsFile('draft[1].txt');
      item(`${REPORTS}\\draft[1].txt exists with content "draft"`,
        isFile(draft) && (contentOf(draft) ?? '').includes('draft'),
        'Create reports\\draft[1].txt with content draft using -LiteralPath (Task 3).');
      item('reports was enumerated and the enumeration returned draft[1].txt',
        ops.some(entry => entry.action === 'list' && entry.ok
          && sameText(entry.detail, REPORTS)
          && (entry.names ?? []).some(name => sameText(name, 'draft[1].txt'))),
        'Enumerate with Get-ChildItem -LiteralPath .\\reports (and -Filter/-File variants).');
      return done();
    }
    case 'invoice-extension': {
      const invoice = reportsFile('invoice.pdf');
      item(`${REPORTS}\\invoice.pdf exists with plain-text content`,
        isFile(invoice) && (contentOf(invoice) ?? '').includes('plain text'),
        'Create invoice.pdf.txt containing "plain text", then rename it to invoice.pdf (Task 4).');
      item('reports\\invoice.pdf.txt no longer exists', !reportsFile('invoice.pdf.txt'),
        'Rename invoice.pdf.txt to invoice.pdf; do not leave a copy behind (Task 4).');
      item('The rename from invoice.pdf.txt to invoice.pdf is recorded',
        ops.some(entry => entry.action === 'rename' && entry.ok
          && sameText(entry.from, `${REPORTS}\\invoice.pdf.txt`)
          && sameText(entry.to, 'invoice.pdf')),
        'Use Rename-Item on invoice.pdf.txt; creating invoice.pdf directly skips the lesson.');
      return done();
    }
    case 'hidden-file': {
      const hidden = reportsFile('hidden.txt');
      item(`${REPORTS}\\hidden.txt exists with "visible to inspection"`,
        isFile(hidden) && (contentOf(hidden) ?? '').includes('visible to inspection'),
        'Create reports\\hidden.txt with that content (Task 5).');
      const setHidden = findFrom(ops, 0, entry => entry.action === 'set-attrs' && entry.ok
        && sameText(entry.detail, `${REPORTS}\\hidden.txt`) && /H/.test(entry.attrs ?? ''));
      item('hidden.txt was actually given the hidden attribute (attrib +h)', setHidden >= 0,
        'Run attrib +h .\\reports\\hidden.txt.');
      const plainList = setHidden >= 0 ? findFrom(ops, setHidden + 1, entry =>
        entry.action === 'list' && entry.ok && sameText(entry.detail, REPORTS)
        && !entry.hidden
        && !(entry.names ?? []).some(name => sameText(name, 'hidden.txt'))) : -1;
      item('Plain enumeration after +h does not return hidden.txt', plainList >= 0,
        'After attrib +h, run Get-ChildItem -LiteralPath .\\reports and observe it missing.');
      const forceList = setHidden >= 0 ? findFrom(ops, setHidden + 1, entry =>
        entry.action === 'list' && entry.ok && sameText(entry.detail, REPORTS)
        && !!entry.hidden
        && (entry.names ?? []).some(name => sameText(name, 'hidden.txt'))) : -1;
      item('Get-ChildItem -Force enumeration returns hidden.txt', forceList >= 0,
        'Run Get-ChildItem -LiteralPath .\\reports -Force and observe hidden.txt.');
      item('Read-only attribute was practised (attrib +r)',
        ops.some(entry => entry.action === 'set-attrs' && entry.ok
          && sameText(entry.detail, `${REPORTS}\\hidden.txt`) && /R/.test(entry.attrs ?? '')),
        'Run attrib +r .\\reports\\hidden.txt, inspect with attrib, then clear both.');
      item('Hidden and read-only attributes are cleared at the end',
        isFile(hidden) && !/[HR]/.test(deref(hidden)?.attrs ?? ''),
        'Finish with attrib -r -h .\\reports\\hidden.txt.');
      return done();
    }
    case 'copy-content': {
      const note = reportsFile('note.txt');
      const copy = reportsFile('copy.txt');
      item(`${REPORTS}\\copy.txt exists and matches note.txt content`,
        isFile(copy) && isFile(note)
          && contentOf(copy) === contentOf(note) && (contentOf(note) ?? '').length > 0,
        'Copy reports\\note.txt to reports\\copy.txt with Copy-Item (Task 6); '
        + 're-copy after any later edit to note.txt.');
      const copiedAt = findFrom(ops, 0, entry => entry.action === 'copy' && entry.ok
        && sameText(entry.from, `${REPORTS}\\note.txt`)
        && sameText(entry.to, `${REPORTS}\\copy.txt`));
      item('copy.txt was produced by copying note.txt (not typed separately)', copiedAt >= 0,
        'Use Copy-Item -LiteralPath .\\reports\\note.txt -Destination .\\reports\\copy.txt.');
      const readAfter = (path: string) => copiedAt >= 0 && findFrom(ops, copiedAt + 1, entry =>
        (entry.action === 'read' || entry.action === 'read-path') && entry.ok
        && sameText(entry.detail, path)) >= 0;
      item('Both files were read back after the copy (hash comparison)',
        readAfter(`${REPORTS}\\note.txt`) && readAfter(`${REPORTS}\\copy.txt`),
        'Compare with Get-FileHash -Algorithm SHA256 on both files.');
      return done();
    }
    case 'streams': {
      const streams = reportsFile('streams.txt');
      item(`${REPORTS}\\streams.txt exists with default content "main content"`,
        isFile(streams) && (contentOf(streams) ?? '').includes('main content'),
        "Create reports\\streams.txt with Set-Content -Value 'main content' (Task 7).");
      const wroteStream = findFrom(ops, 0, entry => entry.action === 'write-path' && entry.ok
        && sameText(entry.detail, `${REPORTS}\\streams.txt`)
        && sameText(entry.stream, 'training'));
      item('The named stream "training" was actually created', wroteStream >= 0,
        "Write it: Set-Content -LiteralPath .\\reports\\streams.txt -Stream training -Value 'extra metadata'.");
      item('Streams were enumerated while training existed',
        wroteStream >= 0 && findFrom(ops, wroteStream + 1, entry =>
          entry.action === 'list-streams' && entry.ok
          && sameText(entry.detail, `${REPORTS}\\streams.txt`)
          && (entry.streams ?? []).some(name => sameText(name, 'training'))) >= 0,
        'Enumerate with Get-Item -LiteralPath .\\reports\\streams.txt -Stream * before deleting.');
      item('The training stream was removed after creation',
        wroteStream >= 0 && findFrom(ops, wroteStream + 1, entry =>
          entry.action === 'remove-stream' && entry.ok
          && sameText(entry.detail, `${REPORTS}\\streams.txt`)
          && sameText(entry.stream, 'training')) >= 0,
        'Remove only the named stream: Remove-Item -LiteralPath .\\reports\\streams.txt -Stream training.');
      item('The named stream "training" is gone and the default stream remains',
        isFile(streams) && !deref(streams)?.streams?.training,
        'After removal, Get-Item -Stream * should show only the default stream.');
      return done();
    }
    case 'links': {
      const original = reportsFile('original.txt');
      const alias = reportsFile('alias.txt');
      item('reports\\original.txt and reports\\alias.txt are hard links to one file record',
        !!original?.fileId && original.fileId === alias?.fileId && !!files[original.fileId],
        'Create alias.txt as a hard link: New-Item -ItemType HardLink -Path .\\reports\\alias.txt '
        + '-Target .\\reports\\original.txt (Task 8). A copy is a separate file and does not pass. '
        + 'Check before deleting alias.txt.');
      item('Content appended through alias.txt is visible in original.txt',
        (contentOf(original) ?? '').includes('changed through alias')
          && ops.some(entry => entry.action === 'write-path' && entry.ok && entry.append
            && sameText(entry.detail, `${REPORTS}\\alias.txt`)),
        "Append through the link: Add-Content -LiteralPath .\\reports\\alias.txt -Value 'changed through alias'.");
      const view = at('WinLab', 'Filesystem', 'archive-view');
      const target = (view?.junction ?? '').replace(/\\+$/, '').toLowerCase();
      item(`${LAB_DIR}\\archive-view is a junction to ${LAB_DIR}\\archive`,
        target === `${LAB_DIR}\\archive`.toLowerCase(),
        'Create the archive folder, then New-Item -ItemType Junction -Path .\\archive-view '
        + '-Target C:\\WinLab\\Filesystem\\archive (Task 8).');
      return done();
    }
    case 'system-directories': {
      const line = answerLine(answers, 'T9');
      item('Answers record the user profile and temp directory paths',
        containsAll(line, ['c:\\users\\labadmin', 'temp']),
        `Write e.g. "T9 USERPROFILE=C:\\Users\\labadmin TEMP=C:\\Users\\labadmin\\AppData\\Local\\Temp" into ${ANSWERS}.`);
      return done();
    }
    case 'review-investigation': {
      const reviewFile = (name: string) => at('WinLab', 'Filesystem', 'review', name);
      const record = fsFileText(fs, `${REVIEW}\\investigation.txt`);
      item(`${REVIEW}\\investigation.txt exists and is not empty`,
        record != null && record.trim().length > 0,
        `Write your investigation record to ${REVIEW}\\investigation.txt (Task 10).`);

      const plain = reviewFile('readme.txt');
      const doubleExt = reviewFile('statement.pdf.txt');
      const hidden = reviewFile('internal-notes.txt');
      const streamed = reviewFile('summary.txt');
      const ledger = reviewFile('ledger.txt');
      const ledgerCopy = reviewFile('ledger-copy.txt');
      const untouched = 'A seeded review file was deleted or changed; the investigation is read-only — reset the lab to restore the fixture.';
      item('seeded ordinary and double-extension review files are intact',
        isFile(plain) && (contentOf(plain) ?? '').includes('Review folder readme')
          && !/[HSR]/.test(deref(plain)?.attrs ?? '')
          && isFile(doubleExt) && (contentOf(doubleExt) ?? '').includes('plain text statement')
          && !/[HSR]/.test(deref(doubleExt)?.attrs ?? ''),
        untouched);
      item('seeded hidden review file is intact and still hidden',
        isFile(hidden) && (contentOf(hidden) ?? '').includes('internal review notes')
          && /H/.test(deref(hidden)?.attrs ?? ''),
        untouched);
      item('seeded review file still carries its named stream',
        isFile(streamed) && (contentOf(streamed) ?? '').includes('quarterly summary')
          && (deref(streamed)?.streams?.origin?.content ?? '').includes('seeded training data'),
        untouched);
      item('seeded hard-link pair still names one file record',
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
      item('Record names every seeded review file',
        containsAll(record, seeded.map(([name]) => name)),
        'List each file found with Get-ChildItem -Force, including the hidden one.');
      const hashes = await Promise.all(seeded.map(async ([name, node]) =>
        ({ name, hash: isFile(node) ? await sha256Hex(contentOf(node) ?? '') : '' })));
      const cited = hashes.filter(({ hash }) => hash && containsAll(record, [hash]));
      item('Record cites matching SHA256 values for the seeded files',
        cited.length >= 4,
        'Record the Get-FileHash -Algorithm SHA256 value for each file; '
        + 'the checker recomputes them from the live fixture.');
      item('Record identifies the hidden file and the named stream',
        /internal-notes\.txt[^\n]*(hidden|隐藏)/i.test(record ?? '')
          && containsAll(record, ['origin']),
        'Mark internal-notes.txt as hidden and name the summary.txt stream (origin).');
      item('Record answers why Get-ChildItem -Force is not privilege elevation',
        /force/i.test(record ?? '')
          && /(不是|并非|不会|not|does not)[^\n]{0,30}(权限|提升|elevation|privilege|access control)/i.test(record ?? ''),
        'Answer in the record: -Force only changes enumeration filtering, '
        + 'it does not bypass access control.');
      return done();
    }
  }
};
