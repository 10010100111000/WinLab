import { describe, expect, it } from 'vitest';
import { buildLabRecordFromSpec } from '../provisioning/LabProvisioner';
import { WINDOWS_FILESYSTEM_LAB } from '../../labs/presets/windows-filesystem';
import { evaluateCheckRule } from './LabEvaluator';
import { LabWorld } from '../world/LabWorld';
import { hostPlugins } from '../plugins/PluginRegistry';
import { registerBuiltinPlugins } from '../plugins/builtinPlugins';

registerBuiltinPlugins(hostPlugins);

type Node = Record<string, unknown> & { children?: Record<string, Node> };
const dir = (name: string, children: Record<string, Node> = {}): Node => ({ type: 'dir', name, children });
const file = (name: string, content: string, extra: Node = {}): Node =>
  ({ type: 'file', name, content, attrs: 'A', ...extra });

/** The Task 10 fixture exactly as js/model/fs.js seedFilesystemLab writes it. */
function reviewFixture(): { review: Node; files: Record<string, Node> } {
  const summary = file('summary.txt', 'quarterly summary\r\n');
  summary.streams = { origin: { name: 'origin', content: 'seeded training data\r\n' } };
  return {
    review: dir('review', {
      'readme.txt': file('readme.txt', 'Review folder readme.\r\n'),
      'statement.pdf.txt': file('statement.pdf.txt', 'plain text statement\r\n'),
      'internal-notes.txt': file('internal-notes.txt', 'internal review notes\r\n', { attrs: 'HA' }),
      'summary.txt': summary,
      'ledger.txt': { type: 'file', name: 'ledger.txt', fileId: 'lab03-review-ledger' },
      'ledger-copy.txt': { type: 'file', name: 'ledger-copy.txt', fileId: 'lab03-review-ledger' }
    }),
    files: {
      'lab03-review-ledger': { type: 'file', content: 'ledger entry\r\n', attrs: 'A', links: 2 }
    }
  };
}

function setup() {
  const lab = buildLabRecordFromSpec(WINDOWS_FILESYSTEM_LAB);
  const world = new LabWorld({ id: 'filesystem-lab-check' });
  const machine = world.createMachine({ id: 'ws-01', kind: 'windows-workstation', osProfileId: 'windows-11-workstation', computerName: 'WS01' });
  const setFs = (filesystem: Node, files: Record<string, Node> = {},
    opts: { answers?: string | null; ops?: Array<Record<string, unknown>> } = {}) => {
    const labadminChildren: Record<string, Node> = {};
    if (opts.answers != null) {
      labadminChildren['lab03-answers.txt'] = file('lab03-answers.txt', opts.answers);
    }
    machine.setExtensionState('os.fs', {
      drives: { C: dir('', {
        winlab: dir('WinLab', { filesystem }),
        users: dir('Users', { labadmin: dir('labadmin', labadminChildren) })
      }) },
      files
    });
    machine.setVolatile('lab.fileOps', { audit: opts.ops ?? [] });
  };
  const task = (id: string) => WINDOWS_FILESYSTEM_LAB.tasks.find(candidate => candidate.id === id)!;
  const run = (id: string) => evaluateCheckRule(task(id).check, { lab, world, capabilities: ['local-sam', 'filesystem'] });
  return { setFs, run };
}

/** Seeded review fixture only — the state before the learner does anything. */
function seededState() {
  const { review, files } = reviewFixture();
  return { filesystem: dir('Filesystem', { review }), files };
}

/** Every task completed as the lesson prescribes. */
function completedState() {
  const { review, files } = reviewFixture();
  // SHA256 of each seeded file's exact content (CRLF included), as
  // Get-FileHash in the guest would report; the checker recomputes.
  review.children!['investigation.txt'] = file('investigation.txt', [
    'readme.txt SHA256 64aa8a0eab6becf2aa042fa470efd74cde86d50022c60718f19cecbabaa12768',
    'statement.pdf.txt SHA256 f1f24c4ef731c113e9b0f85dc0e84682da00bfb00fd9944cee33f18a57f9b9c1',
    'internal-notes.txt hidden SHA256 f922c7da40a89a2e9ec1925b9a7f4691fbe8bf3d9f3d4d57bafbc44e2133892a',
    'summary.txt stream origin SHA256 c690ebc848ab7ef0fc0e92f872591a2be505120e122e381a80646ef27db14070',
    'ledger.txt SHA256 e615a6723c8184f8085cec9dcdcb02813ad358b1b08ac35bee75a5a1c982a0f2',
    'ledger-copy.txt SHA256 e615a6723c8184f8085cec9dcdcb02813ad358b1b08ac35bee75a5a1c982a0f2',
    'Get-ChildItem -Force only changes enumeration filtering; it does not bypass access control.'
  ].join('\r\n'));
  const reports = dir('reports', {
    'note.txt': file('note.txt', 'training note\r\nsecond line\r\n'),
    'draft[1].txt': file('draft[1].txt', 'draft\r\n'),
    'invoice.pdf': file('invoice.pdf', 'plain text\r\n'),
    'hidden.txt': file('hidden.txt', 'visible to inspection\r\n'),
    'copy.txt': file('copy.txt', 'training note\r\nsecond line\r\n'),
    'streams.txt': file('streams.txt', 'main content\r\n'),
    'original.txt': { type: 'file', name: 'original.txt', fileId: 'orig-1' },
    'alias.txt': { type: 'file', name: 'alias.txt', fileId: 'orig-1' }
  });
  files['orig-1'] = {
    type: 'file', content: 'original\r\nchanged through alias\r\n', attrs: 'A', links: 2
  };
  const filesystem = dir('Filesystem', {
    reports,
    review,
    archive: dir('archive'),
    'archive-view': {
      type: 'dir', name: 'archive-view', junction: 'C:\\WinLab\\Filesystem\\archive'
    }
  });
  return { filesystem, files };
}

const REPORTS = 'C:\\WinLab\\Filesystem\\reports';
const ANSWERS = 'T1 C: NTFS\r\n'
  + 'T9 USERPROFILE=C:\\Users\\labadmin TEMP=C:\\Users\\labadmin\\AppData\\Local\\Temp\r\n';
/** The file-operation audit the real lesson sequence produces. */
const COMPLETED_OPS: Array<Record<string, unknown>> = [
  { action: 'read-path', detail: `${REPORTS}\\note.txt`, ok: true, raw: '.\\note.txt', cwd: REPORTS },
  { action: 'list', detail: REPORTS, ok: true, hidden: false, names: ['note.txt', 'draft[1].txt'] },
  { action: 'rename', detail: `${REPORTS}\\invoice.pdf`, ok: true, from: `${REPORTS}\\invoice.pdf.txt`, to: 'invoice.pdf' },
  { action: 'set-attrs', detail: `${REPORTS}\\hidden.txt`, ok: true, attrs: 'HA' },
  { action: 'list', detail: REPORTS, ok: true, hidden: false, names: ['note.txt', 'draft[1].txt'] },
  { action: 'list', detail: REPORTS, ok: true, hidden: true, names: ['note.txt', 'hidden.txt'] },
  { action: 'set-attrs', detail: `${REPORTS}\\hidden.txt`, ok: true, attrs: 'HRA' },
  { action: 'set-attrs', detail: `${REPORTS}\\hidden.txt`, ok: true, attrs: 'A' },
  { action: 'copy', detail: `${REPORTS}\\copy.txt`, ok: true, from: `${REPORTS}\\note.txt`, to: `${REPORTS}\\copy.txt` },
  { action: 'read', detail: `${REPORTS}\\note.txt`, ok: true },
  { action: 'read', detail: `${REPORTS}\\copy.txt`, ok: true },
  { action: 'write-path', detail: `${REPORTS}\\streams.txt`, ok: true, stream: 'training' },
  { action: 'list-streams', detail: `${REPORTS}\\streams.txt`, ok: true, streams: ['training', ':$DATA'] },
  { action: 'remove-stream', detail: `${REPORTS}\\streams.txt`, ok: true, stream: 'training' },
  { action: 'write-path', detail: `${REPORTS}\\alias.txt`, ok: true, append: true }
];

const CHECKED_TASKS = [
  'current-directory-and-paths', 'enumeration-and-wildcards', 'extension-vs-content',
  'hidden-system-readonly', 'timestamps-and-copy', 'alternate-data-streams',
  'hardlinks-and-junctions', 'review-investigation'
];

describe('filesystem lab check (Lab 03)', () => {
  it('observation tasks need recorded answers; state checks fail on the fresh seed', async () => {
    const { setFs, run } = setup();
    expect((await run('volume-and-drive-letter')).passed).toBe(false);
    expect((await run('system-directories')).passed).toBe(false);
    // No os.fs yet (desktop never opened): checks fail, they do not throw.
    for (const id of CHECKED_TASKS) expect((await run(id)).passed, id).toBe(false);

    const seeded = seededState();
    setFs(seeded.filesystem, seeded.files);
    for (const id of CHECKED_TASKS) expect((await run(id)).passed, id).toBe(false);
  });

  it('all checks pass once the lesson work is done', async () => {
    const { setFs, run } = setup();
    const done = completedState();
    setFs(done.filesystem, done.files, { answers: ANSWERS, ops: COMPLETED_OPS });
    for (const id of ['volume-and-drive-letter', 'system-directories', ...CHECKED_TASKS]) {
      const result = await run(id);
      expect(result.passed, `${id}: ${JSON.stringify(result.items)}`).toBe(true);
    }
  });

  it('final state alone does not pass: process evidence is required', async () => {
    const { setFs, run } = setup();
    const done = completedState();
    // Same final tree, but no operation audit: stream never created,
    // hidden never set, invoice created directly, copy typed by hand.
    setFs(done.filesystem, done.files, { answers: ANSWERS, ops: [] });
    for (const id of ['current-directory-and-paths', 'enumeration-and-wildcards',
      'extension-vs-content', 'hidden-system-readonly', 'timestamps-and-copy',
      'alternate-data-streams', 'hardlinks-and-junctions']) {
      expect((await run(id)).passed, id).toBe(false);
    }
    // One-line investigation record without cited evidence fails.
    const thin = completedState();
    thin.filesystem.children!.review.children!['investigation.txt'] =
      file('investigation.txt', 'looked at the review folder, all fine.\r\n');
    setFs(thin.filesystem, thin.files, { answers: ANSWERS, ops: COMPLETED_OPS });
    expect((await run('review-investigation')).passed).toBe(false);
  });

  it('rejects near-misses: leftover double extension, undeleted stream, copy instead of hard link, stale copy', async () => {
    const { setFs, run } = setup();
    const state = completedState();
    const reports = state.filesystem.children!.reports;
    reports.children!['invoice.pdf.txt'] = file('invoice.pdf.txt', 'plain text\r\n');
    reports.children!['streams.txt'].streams = { training: { name: 'training', content: 'extra metadata\r\n' } };
    reports.children!['alias.txt'] = file('alias.txt', 'original\r\nchanged through alias\r\n');
    reports.children!['copy.txt'] = file('copy.txt', 'training note\r\n');
    setFs(state.filesystem, state.files, { answers: ANSWERS, ops: COMPLETED_OPS });
    expect((await run('extension-vs-content')).passed).toBe(false);
    expect((await run('alternate-data-streams')).passed).toBe(false);
    expect((await run('hardlinks-and-junctions')).passed).toBe(false);
    expect((await run('timestamps-and-copy')).passed).toBe(false);
  });

  it('review check fails when the seeded fixture is tampered with, even with a record', async () => {
    const { setFs, run } = setup();

    const unhidden = completedState();
    unhidden.filesystem.children!.review.children!['internal-notes.txt'].attrs = 'A';
    setFs(unhidden.filesystem, unhidden.files, { answers: ANSWERS, ops: COMPLETED_OPS });
    expect((await run('review-investigation')).passed).toBe(false);

    const streamGone = completedState();
    delete streamGone.filesystem.children!.review.children!['summary.txt'].streams;
    setFs(streamGone.filesystem, streamGone.files, { answers: ANSWERS, ops: COMPLETED_OPS });
    expect((await run('review-investigation')).passed).toBe(false);

    const deleted = completedState();
    delete deleted.filesystem.children!.review.children!['ledger-copy.txt'];
    setFs(deleted.filesystem, deleted.files, { answers: ANSWERS, ops: COMPLETED_OPS });
    expect((await run('review-investigation')).passed).toBe(false);

    const emptyRecord = completedState();
    emptyRecord.filesystem.children!.review.children!['investigation.txt'] =
      file('investigation.txt', '  \r\n');
    setFs(emptyRecord.filesystem, emptyRecord.files, { answers: ANSWERS, ops: COMPLETED_OPS });
    expect((await run('review-investigation')).passed).toBe(false);
  });
});
