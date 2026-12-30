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
  const setFs = (filesystem: Node, files: Record<string, Node> = {}) => machine.setExtensionState('os.fs', {
    drives: { C: dir('', { winlab: dir('WinLab', { filesystem }) }) },
    files
  });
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
  review.children!['investigation.txt'] = file('investigation.txt', 'readme.txt ... Force is not elevation.\r\n');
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

const CHECKED_TASKS = [
  'current-directory-and-paths', 'enumeration-and-wildcards', 'extension-vs-content',
  'hidden-system-readonly', 'timestamps-and-copy', 'alternate-data-streams',
  'hardlinks-and-junctions', 'review-investigation'
];

describe('filesystem lab check (Lab 03)', () => {
  it('observation tasks pass without state; state checks fail on the fresh seed', async () => {
    const { setFs, run } = setup();
    expect((await run('volume-and-drive-letter')).passed).toBe(true);
    expect((await run('system-directories')).passed).toBe(true);
    // No os.fs yet (desktop never opened): checks fail, they do not throw.
    for (const id of CHECKED_TASKS) expect((await run(id)).passed, id).toBe(false);

    const seeded = seededState();
    setFs(seeded.filesystem, seeded.files);
    for (const id of CHECKED_TASKS) expect((await run(id)).passed, id).toBe(false);
  });

  it('all checks pass once the lesson work is done', async () => {
    const { setFs, run } = setup();
    const done = completedState();
    setFs(done.filesystem, done.files);
    for (const id of CHECKED_TASKS) {
      const result = await run(id);
      expect(result.passed, `${id}: ${JSON.stringify(result.items)}`).toBe(true);
    }
  });

  it('rejects near-misses: leftover double extension, undeleted stream, copy instead of hard link, stale copy', async () => {
    const { setFs, run } = setup();
    const state = completedState();
    const reports = state.filesystem.children!.reports;
    reports.children!['invoice.pdf.txt'] = file('invoice.pdf.txt', 'plain text\r\n');
    reports.children!['streams.txt'].streams = { training: { name: 'training', content: 'extra metadata\r\n' } };
    reports.children!['alias.txt'] = file('alias.txt', 'original\r\nchanged through alias\r\n');
    reports.children!['copy.txt'] = file('copy.txt', 'training note\r\n');
    setFs(state.filesystem, state.files);
    expect((await run('extension-vs-content')).passed).toBe(false);
    expect((await run('alternate-data-streams')).passed).toBe(false);
    expect((await run('hardlinks-and-junctions')).passed).toBe(false);
    expect((await run('timestamps-and-copy')).passed).toBe(false);
  });

  it('review check fails when the seeded fixture is tampered with, even with a record', async () => {
    const { setFs, run } = setup();

    const unhidden = completedState();
    unhidden.filesystem.children!.review.children!['internal-notes.txt'].attrs = 'A';
    setFs(unhidden.filesystem, unhidden.files);
    expect((await run('review-investigation')).passed).toBe(false);

    const streamGone = completedState();
    delete streamGone.filesystem.children!.review.children!['summary.txt'].streams;
    setFs(streamGone.filesystem, streamGone.files);
    expect((await run('review-investigation')).passed).toBe(false);

    const deleted = completedState();
    delete deleted.filesystem.children!.review.children!['ledger-copy.txt'];
    setFs(deleted.filesystem, deleted.files);
    expect((await run('review-investigation')).passed).toBe(false);

    const emptyRecord = completedState();
    emptyRecord.filesystem.children!.review.children!['investigation.txt'] =
      file('investigation.txt', '  \r\n');
    setFs(emptyRecord.filesystem, emptyRecord.files);
    expect((await run('review-investigation')).passed).toBe(false);
  });
});
