import { z } from 'zod';
import type { CustomCheckHandler } from '../plugins/PluginRegistry';

export const FILESYSTEM_LAB_CHECK = 'machine.filesystemLab';

const parametersSchema = z.object({
  machineId: z.string().min(1),
  mode: z.enum([
    'reports-note', 'draft-literal', 'invoice-extension', 'hidden-file',
    'copy-content', 'streams', 'links', 'review-investigation'
  ])
});

/** The os.fs extension state written by js/model/fs.js: a node tree per drive
 *  letter (children keyed by lowercase name) plus the shared file-record
 *  table. A hard link's directory entry carries only { type, name, fileId };
 *  content/attrs/streams live on files[fileId]. A junction entry carries the
 *  absolute target path in `junction` and has no children of its own. Named
 *  streams live in `streams` (lowercase name -> { name, content }); the
 *  unnamed default stream is `content`. */
interface FsNode {
  type: string;
  name: string;
  children?: Record<string, FsNode>;
  content?: string;
  attrs?: string;
  fileId?: string;
  junction?: string;
  streams?: Record<string, { name: string; content: string }>;
}
interface FsState {
  drives?: Record<string, FsNode>;
  files?: Record<string, FsNode>;
}

const LAB_DIR = 'C:\\WinLab\\Filesystem';
const REPORTS = `${LAB_DIR}\\reports`;
const REVIEW = `${LAB_DIR}\\review`;

/**
 * Lab 03 (Windows file system) checkpoints. Reads the real os.fs tree on
 * WS01 — file contents, attributes, named streams, hard-link fileIds and
 * junction targets — never command history or output text. The Task 10
 * review fixture is seeded by js/model/fs.js (labId-gated); its file names
 * are not disclosed to the learner, so failure details name only the
 * category that changed, not the file.
 */
export const checkFilesystemLab: CustomCheckHandler = async (input, { world }) => {
  const { machineId, mode } = parametersSchema.parse(input);
  const items: Array<{ label: string; passed: boolean; detail?: string }> = [];
  const item = (label: string, passed: boolean, detail?: string) => {
    items.push({ label, passed, detail: passed ? undefined : detail });
  };
  const done = () => ({ passed: items.every(entry => entry.passed), items });

  const fs = world?.getMachine(machineId)?.getExtensionState<FsState>('os.fs');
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
  /** The data-bearing node behind a directory entry (shared record for a hard link). */
  const deref = (entry: FsNode | undefined): FsNode | undefined =>
    entry?.fileId ? files[entry.fileId] : entry;
  const contentOf = (entry: FsNode | undefined): string | undefined => deref(entry)?.content;
  const isFile = (entry: FsNode | undefined): boolean => !!entry && entry.type === 'file' && !!deref(entry);
  const reportsFile = (name: string) => at('WinLab', 'Filesystem', 'reports', name);

  switch (mode) {
    case 'reports-note': {
      const note = reportsFile('note.txt');
      item(`${REPORTS}\\note.txt exists`, isFile(note),
        `Create the reports folder under ${LAB_DIR} and write note.txt in it (Task 2).`);
      if (isFile(note)) {
        item('note.txt content contains "training note"',
          (contentOf(note) ?? '').includes('training note'),
          'Write the text "training note" into reports\\note.txt with Set-Content.');
      }
      return done();
    }
    case 'draft-literal': {
      item(`${REPORTS}\\draft[1].txt exists`, isFile(reportsFile('draft[1].txt')),
        'Create reports\\draft[1].txt using -LiteralPath so the brackets are not treated as a wildcard (Task 3).');
      return done();
    }
    case 'invoice-extension': {
      const invoice = reportsFile('invoice.pdf');
      item(`${REPORTS}\\invoice.pdf exists with plain-text content`,
        isFile(invoice) && (contentOf(invoice) ?? '').includes('plain text'),
        'Create invoice.pdf.txt containing "plain text", then rename it to invoice.pdf (Task 4).');
      item('reports\\invoice.pdf.txt no longer exists', !reportsFile('invoice.pdf.txt'),
        'Rename invoice.pdf.txt to invoice.pdf; do not leave a copy behind (Task 4).');
      return done();
    }
    case 'hidden-file': {
      // The lesson ends by clearing +r/+h, so attributes are not checked here.
      const hidden = reportsFile('hidden.txt');
      item(`${REPORTS}\\hidden.txt exists`, isFile(hidden),
        'Create reports\\hidden.txt and practise attrib +h / Get-ChildItem -Force on it (Task 5).');
      if (isFile(hidden)) {
        item('hidden.txt content contains "visible to inspection"',
          (contentOf(hidden) ?? '').includes('visible to inspection'),
          'Write the text "visible to inspection" into reports\\hidden.txt.');
      }
      return done();
    }
    case 'copy-content': {
      const note = reportsFile('note.txt');
      const copy = reportsFile('copy.txt');
      item(`${REPORTS}\\copy.txt exists`, isFile(copy),
        'Copy reports\\note.txt to reports\\copy.txt with Copy-Item (Task 6).');
      if (isFile(copy)) {
        item('copy.txt default-stream content matches note.txt',
          isFile(note) && contentOf(copy) === contentOf(note) && (contentOf(note) ?? '').length > 0,
          'copy.txt must hold the same content as note.txt; re-copy it after any later edit to note.txt.');
      }
      return done();
    }
    case 'streams': {
      const streams = reportsFile('streams.txt');
      item(`${REPORTS}\\streams.txt exists with default content "main content"`,
        isFile(streams) && (contentOf(streams) ?? '').includes('main content'),
        'Create reports\\streams.txt with Set-Content -Value \'main content\' (Task 7).');
      if (isFile(streams)) {
        item('the named stream "training" has been removed',
          !deref(streams)?.streams?.training,
          'Remove only the named stream: Remove-Item -LiteralPath .\\reports\\streams.txt -Stream training.');
      }
      return done();
    }
    case 'links': {
      const original = reportsFile('original.txt');
      const alias = reportsFile('alias.txt');
      item('reports\\original.txt and reports\\alias.txt are hard links to one file record',
        !!original?.fileId && original.fileId === alias?.fileId && !!files[original.fileId],
        'Create alias.txt as a hard link: New-Item -ItemType HardLink -Path .\\reports\\alias.txt -Target .\\reports\\original.txt (Task 8). A copy is a separate file and does not pass.');
      const view = at('WinLab', 'Filesystem', 'archive-view');
      const target = (view?.junction ?? '').replace(/\\+$/, '').toLowerCase();
      item(`${LAB_DIR}\\archive-view is a junction to ${LAB_DIR}\\archive`,
        target === `${LAB_DIR}\\archive`.toLowerCase(),
        'Create the archive folder, then New-Item -ItemType Junction -Path .\\archive-view -Target C:\\WinLab\\Filesystem\\archive (Task 8).');
      return done();
    }
    case 'review-investigation': {
      const reviewFile = (name: string) => at('WinLab', 'Filesystem', 'review', name);
      const record = reviewFile('investigation.txt');
      item(`${REVIEW}\\investigation.txt exists and is not empty`,
        isFile(record) && (contentOf(record) ?? '').trim().length > 0,
        `Write your investigation record to ${REVIEW}\\investigation.txt (Task 10).`);

      // Seeded fixture (js/model/fs.js seedFilesystemLab): verify it was
      // investigated, not deleted, edited or re-attributed. Names stay
      // undisclosed; details name only the category.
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
      return done();
    }
  }
};
