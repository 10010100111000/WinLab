import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { makeSecStub } from './srm-host-stub.mjs';

/* Lab 03 (file system) mechanisms: volumes/drives, LiteralPath, attributes, timestamps, Format-Hex,
 * Get-FileHash, NTFS alternate data streams, hard links, directory junctions, environment folders,
 * and the CMD dir/attrib/fsutil surface. Everything runs against the real fs.js state through the
 * real PowerShell and CMD engines, the way the lab does. */

const here = path.dirname(fileURLToPath(import.meta.url));
const SCRIPTS = ['js/core/util.js', 'js/plugins/filesystem-fixtures.js',
  'js/model/fs.js', 'js/model/storage.js', 'js/term/console.js',
  'js/term/ps-parser.js', 'js/term/ps-runtime.js', 'js/term/ps-format.js', 'js/term/natives.js',
  'js/term/cmd.js', 'js/term/ps-cmdlets-core.js', 'js/term/ps-cmdlets-net.js'];

function loadWorld(savedFs, labId) {
  const domains = {};
  const WS = {
    context: labId ? { labId } : undefined,
    store: {
      init(key, fn) { const d = {}; fn(d); domains[key] = d[key]; },
      machineDomain: key => domains[key],
      changed() {}, on() {}, off() {}
    },
    sys: { name: 'WS01', instant: () => new Date(), now: () => new Date(), view: () => ({ installDate: '2026-01-01T00:00:00.000Z', domain: null, build: '26100' }),
      isDC: () => false, on() {}, netbiosDomain: () => 'WS01' },
    session: { loggedIn: true, user: 'Administrator', principalName: 'Administrator',
      principalSid: 'S-1-5-21-1-2-3-500',
      tokenSids: ['S-1-1-0', 'S-1-5-32-544', 'S-1-5-32-545', 'S-1-5-11', 'S-1-5-4', 'S-1-2-1', 'S-1-5-21-1-2-3-500'],
      uac: { currentToken: { principalSid: 'S-1-5-21-1-2-3-500',
        tokenSids: ['S-1-1-0', 'S-1-5-32-544', 'S-1-5-32-545', 'S-1-5-11', 'S-1-5-4', 'S-1-2-1', 'S-1-5-21-1-2-3-500'],
        denyOnlySids: [], integrityLevel: 'High', integrityRid: 12288, isElevated: true,
        privileges: [{ name: 'SeChangeNotifyPrivilege', enabled: true }] } } },
    sec: makeSecStub(),
    features: { on() {}, isInstalled: () => false, install() {} },
    net: { isLocalHost: h => /^(ws01|localhost)$/i.test(h), resolve: async () => ({ ok: false }) },
    sam: { users: () => [], groups: () => [] },
    registry: null, gpo: null, svc: null,
    apps: { get: () => null, launch() {}, notImplemented() {} }
  };
  const sandbox = { window: { WS }, console, Blob, TextEncoder, TextDecoder, structuredClone,
    setTimeout, clearTimeout, setInterval, clearInterval, btoa, atob, URL };
  sandbox.window.window = sandbox.window;
  vm.createContext(sandbox);
  for (const f of SCRIPTS) vm.runInContext(fs.readFileSync(path.join(here, '..', f), 'utf8'), sandbox, { filename: f });
  if (savedFs) domains.fs = savedFs;
  const con = new WS.term.TextConsole({ cols: 200 });
  const ps = new WS.ps.Session({ console: con, cwd: 'C:\\Users\\Administrator' });
  const cmdCon = new WS.term.TextConsole({ cols: 200 });
  const cmd = new WS.term.CmdSession({ console: cmdCon, cwd: 'C:\\Users\\Administrator' });
  return {
    WS, domains,
    async ps(line) { con.clear(); await ps.execute(line); return con.text(); },
    async cmd(line) { cmdCon.clear(); await cmd.execute(line); return cmdCon.text(); }
  };
}

test('Lab 03: volume, drives, paths, LiteralPath, extension, Format-Hex', async () => {
  const w = loadWorld();
  assert.match(await w.ps('Get-Volume -DriveLetter C'), /NTFS/);
  const drives = await w.ps('Get-PSDrive -PSProvider FileSystem');
  assert.match(drives, /FileSystem\s+C:\\/);
  assert.doesNotMatch(drives, /Environment/);
  assert.match(await w.ps('Get-PSDrive -Name C'), /C:\\/);
  assert.match(await w.ps('Get-PSDrive -PSProvider Bogus'), /Cannot find a provider/);

  await w.ps('New-Item -ItemType Directory -Path C:\\WinLab\\Filesystem\\reports -Force | Out-Null');
  await w.ps('Set-Location -LiteralPath C:\\WinLab\\Filesystem');
  assert.match(await w.ps('Get-Location'), /C:\\WinLab\\Filesystem/);
  await w.ps("Set-Content -LiteralPath .\\reports\\note.txt -Value 'training note'");
  assert.match(await w.ps('Get-Content -LiteralPath .\\reports\\note.txt'), /training note/);
  await w.ps('Set-Location -LiteralPath .\\reports');
  assert.match(await w.ps('Get-Content -LiteralPath .\\note.txt'), /training note/);
  await w.ps('Set-Location C:\\WinLab\\Filesystem');

  // Brackets are literal with -LiteralPath, a character class with -Path.
  await w.ps("Set-Content -LiteralPath '.\\reports\\draft[1].txt' -Value 'draft'");
  assert.equal(w.WS.fs.readFile('C:\\WinLab\\Filesystem\\reports\\draft[1].txt'), 'draft\r\n');
  assert.match(await w.ps('Get-ChildItem -LiteralPath .\\reports -Filter \'*.txt\' -File | Select-Object Name'), /draft\[1\]\.txt/);
  assert.match(await w.ps("Get-Content -Path '.\\reports\\draft[1].txt'"), /Cannot find path/);
  assert.match(await w.ps("Get-Content -LiteralPath '.\\reports\\draft[1].txt'"), /draft/);

  await w.ps("Set-Content -LiteralPath .\\reports\\invoice.pdf.txt -Value 'plain text'");
  assert.match(await w.ps('Get-Item -LiteralPath .\\reports\\invoice.pdf.txt | Select-Object Name,Extension,Length'),
    /invoice\.pdf\.txt\s+\.txt\s+12/);
  await w.ps('Rename-Item -LiteralPath .\\reports\\invoice.pdf.txt -NewName invoice.pdf');
  const hex = await w.ps('Format-Hex -LiteralPath .\\reports\\invoice.pdf');
  assert.match(hex, /Path: C:\\WinLab\\Filesystem\\reports\\invoice\.pdf/);
  assert.match(hex, /00000000\s+70 6C 61 69 6E 20 74 65 78 74 0D 0A\s+plain text\.\./);
  assert.match(await w.ps('Format-Hex -LiteralPath .\\reports\\invoice.pdf | Select-Object HexBytes'), /70 6C 61 69 6E/);
});

test('Lab 03: attributes, timestamps, copy and real hashes', async () => {
  const w = loadWorld();
  await w.ps('New-Item -ItemType Directory -Path C:\\WinLab\\Filesystem\\reports -Force | Out-Null; Set-Location C:\\WinLab\\Filesystem');
  await w.ps("Set-Content -LiteralPath .\\reports\\hidden.txt -Value 'visible to inspection'");
  await w.ps('attrib +h .\\reports\\hidden.txt');
  assert.doesNotMatch(await w.ps('Get-ChildItem -LiteralPath .\\reports | Select-Object Name'), /hidden\.txt/);
  assert.match(await w.ps('Get-ChildItem -LiteralPath .\\reports -Force | Select-Object Name,Attributes'), /hidden\.txt\s+Hidden, Archive/);
  assert.match(await w.ps('Get-Item -LiteralPath .\\reports\\hidden.txt -Force | Select-Object Name,Attributes'), /Hidden, Archive/);
  assert.match(await w.ps('Get-Content -LiteralPath .\\reports\\hidden.txt'), /visible to inspection/);
  await w.ps('attrib +r .\\reports\\hidden.txt');
  assert.match(await w.ps('attrib .\\reports\\hidden.txt'), /A\s+HR\s+C:\\WinLab\\Filesystem\\reports\\hidden\.txt/);
  // Read-only blocks writes and plain Remove-Item; clearing it restores both.
  assert.match(await w.ps("Set-Content -LiteralPath .\\reports\\hidden.txt -Value 'nope'"), /denied/);
  assert.match(await w.ps('Remove-Item -LiteralPath .\\reports\\hidden.txt'), /hidden, system, or read only/);
  await w.ps('attrib -r -h .\\reports\\hidden.txt');
  assert.equal(w.WS.fs.stat('C:\\WinLab\\Filesystem\\reports\\hidden.txt').attrs, 'A');

  await w.ps("Set-Content -LiteralPath .\\reports\\note.txt -Value 'training note'");
  const before = w.WS.fs.stat('C:\\WinLab\\Filesystem\\reports\\note.txt');
  await w.ps("Add-Content -LiteralPath .\\reports\\note.txt -Value 'second line'");
  const after = w.WS.fs.stat('C:\\WinLab\\Filesystem\\reports\\note.txt');
  assert.equal(after.created, before.created);
  assert.ok(after.size > before.size);
  assert.match(await w.ps('Get-Item -LiteralPath .\\reports\\note.txt | Select-Object CreationTime,LastWriteTime,LastAccessTime,Length,Attributes'), /Archive/);

  await w.ps('Copy-Item -LiteralPath .\\reports\\note.txt -Destination .\\reports\\copy.txt');
  const hashes = await w.ps('Get-FileHash -LiteralPath .\\reports\\note.txt,.\\reports\\copy.txt -Algorithm SHA256');
  const found = hashes.match(/[0-9A-F]{64}/g);
  assert.equal(found.length, 2);
  assert.equal(found[0], found[1]);

  // Known-answer vectors over the exact bytes written.
  await w.ps("Set-Content -LiteralPath .\\reports\\abc.txt -Value 'abc' -NoNewline");
  assert.match(await w.ps('Get-FileHash -LiteralPath .\\reports\\abc.txt -Algorithm SHA256'),
    /BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD/);
  assert.match(await w.ps('Get-FileHash -LiteralPath .\\reports\\abc.txt -Algorithm MD5'), /900150983CD24FB0D6963F7D28E17F72/);
  assert.match(await w.ps('Get-FileHash -LiteralPath .\\reports\\abc.txt -Algorithm SHA1'), /A9993E364706816ABA3E25717850C26C9CD0D89D/);
  assert.match(await w.ps('Get-FileHash -LiteralPath .\\reports\\abc.txt -Algorithm SHA512'),
    /DDAF35A193617ABACC417349AE20413112E6FA4E89A97EA20A9EEEE64B55D39A2192992A274FC1A836BA3C23A3FEEBBD454D4423643CE80E2A9AC94FA54CA49F/);
  assert.match(await w.ps('Get-FileHash -LiteralPath .\\reports\\abc.txt -Algorithm SHA384'),
    /CB00753F45A35E8BB5A03D699AC65007272C32AB0EDED1631A8B605A43FF5BED8086072BA1E7CC2358BAECA134C825A7/);
  // A seeded stand-in binary hashes its real seeded bytes: stable across
  // reads, identical for a copy, different for another binary, MZ header.
  const cmdHash = (await w.ps('Get-FileHash -LiteralPath C:\\Windows\\System32\\cmd.exe')).match(/[0-9A-F]{64}/)[0];
  assert.equal((await w.ps('Get-FileHash -LiteralPath C:\\Windows\\System32\\cmd.exe')).match(/[0-9A-F]{64}/)[0], cmdHash);
  await w.ps('Copy-Item -LiteralPath C:\\Windows\\System32\\cmd.exe -Destination .\\reports\\cmd-copy.exe');
  assert.equal((await w.ps('Get-FileHash -LiteralPath .\\reports\\cmd-copy.exe')).match(/[0-9A-F]{64}/)[0], cmdHash);
  assert.notEqual((await w.ps('Get-FileHash -LiteralPath C:\\Windows\\System32\\notepad.exe')).match(/[0-9A-F]{64}/)[0], cmdHash);
  assert.equal(w.WS.fs.readBytes('C:\\Windows\\System32\\cmd.exe').length, w.WS.fs.stat('C:\\Windows\\System32\\cmd.exe').size);
  assert.match(await w.ps('Format-Hex -LiteralPath C:\\Windows\\System32\\cmd.exe | Select-Object -First 1'), /4D 5A/);
});

test('Lab 03: alternate data streams', async () => {
  const w = loadWorld();
  await w.ps('New-Item -ItemType Directory -Path C:\\WinLab\\Filesystem\\reports -Force | Out-Null; Set-Location C:\\WinLab\\Filesystem');
  await w.ps("Set-Content -LiteralPath .\\reports\\streams.txt -Value 'main content'");
  await w.ps("Set-Content -LiteralPath .\\reports\\streams.txt -Stream training -Value 'extra metadata'");
  const list = await w.ps('Get-Item -LiteralPath .\\reports\\streams.txt -Stream *');
  assert.match(list, /:\$DATA\s+14/);
  assert.match(list, /training\s+16/);
  assert.match(await w.ps('Get-Content -LiteralPath .\\reports\\streams.txt'), /main content/);
  assert.doesNotMatch(await w.ps('Get-Content -LiteralPath .\\reports\\streams.txt'), /extra metadata/);
  assert.match(await w.ps('Get-Content -LiteralPath .\\reports\\streams.txt -Stream training'), /extra metadata/);
  // Length counts the default stream only.
  assert.equal(w.WS.fs.stat('C:\\WinLab\\Filesystem\\reports\\streams.txt').size, 14);
  assert.match(await w.cmd('dir /r C:\\WinLab\\Filesystem\\reports\\streams.txt'), /streams\.txt:training:\$DATA/);
  // Path stream syntax works too.
  assert.match(await w.cmd('type C:\\WinLab\\Filesystem\\reports\\streams.txt:training'), /extra metadata/);

  await w.ps('Remove-Item -LiteralPath .\\reports\\streams.txt -Stream training');
  const after = await w.ps('Get-Item -LiteralPath .\\reports\\streams.txt -Stream *');
  assert.match(after, /:\$DATA/);
  assert.doesNotMatch(after, /training/);
  assert.match(await w.ps('Get-Content -LiteralPath .\\reports\\streams.txt'), /main content/);
  assert.match(await w.ps('Get-Content -LiteralPath .\\reports\\streams.txt -Stream training'), /Could not find stream/);
});

test('Lab 03: hard links share one file record; junctions resolve without looping', async () => {
  const w = loadWorld();
  await w.ps('New-Item -ItemType Directory -Path C:\\WinLab\\Filesystem\\reports -Force | Out-Null; Set-Location C:\\WinLab\\Filesystem');
  await w.ps("Set-Content -LiteralPath .\\reports\\original.txt -Value 'original'");
  assert.match(await w.ps('New-Item -ItemType HardLink -Path .\\reports\\alias.txt -Target .\\reports\\original.txt | Select-Object Name,LinkType'),
    /alias\.txt\s+HardLink/);
  await w.ps("Add-Content -LiteralPath .\\reports\\alias.txt -Value 'changed through alias'");
  assert.match(await w.ps('Get-Content -LiteralPath .\\reports\\original.txt'), /changed through alias/);
  const listed = await w.ps('fsutil hardlink list C:\\WinLab\\Filesystem\\reports\\original.txt');
  assert.match(listed, /reports\\alias\.txt/);
  assert.match(listed, /reports\\original\.txt/);
  // Symmetric from either name; a single-link file lists itself.
  assert.equal(await w.ps('fsutil hardlink list C:\\WinLab\\Filesystem\\reports\\alias.txt'), listed);
  await w.ps("Set-Content -LiteralPath .\\reports\\single.txt -Value 'one'");
  assert.match(await w.ps('fsutil hardlink list C:\\WinLab\\Filesystem\\reports\\single.txt'),
    /C:\\WinLab\\Filesystem\\reports\\single\.txt/);
  // Attributes and streams are on the shared record, visible through either name.
  await w.ps("Set-Content -LiteralPath .\\reports\\alias.txt -Stream training -Value 'via alias'");
  assert.match(await w.ps('Get-Content -LiteralPath .\\reports\\original.txt -Stream training'), /via alias/);
  // A copy is independent.
  await w.ps('Copy-Item -LiteralPath .\\reports\\alias.txt -Destination .\\reports\\copy.txt');
  await w.ps("Add-Content -LiteralPath .\\reports\\copy.txt -Value 'copy only'");
  assert.doesNotMatch(await w.ps('Get-Content -LiteralPath .\\reports\\original.txt'), /copy only/);
  // Deleting one name keeps the file; deleting the last name drops the record.
  await w.ps('Remove-Item -LiteralPath .\\reports\\alias.txt');
  assert.match(await w.ps('Get-Content -LiteralPath .\\reports\\original.txt'), /changed through alias/);
  const fileId = Object.keys(w.domains.fs.files)[0];
  assert.ok(fileId);
  await w.ps('Remove-Item -LiteralPath .\\reports\\original.txt');
  assert.equal(w.domains.fs.files[fileId], undefined);

  // Hard links cannot cross volumes; junctions can.
  w.WS.fs.createDrive('E');
  await w.ps("Set-Content -LiteralPath .\\reports\\v.txt -Value 'v'");
  assert.match(await w.ps('New-Item -ItemType HardLink -Path E:\\v-link.txt -Target .\\reports\\v.txt'), /different disk drive/);

  await w.ps('New-Item -ItemType Directory -Path .\\archive | Out-Null');
  await w.ps("Set-Content -LiteralPath .\\archive\\inside.txt -Value 'in archive'");
  await w.ps('New-Item -ItemType Junction -Path .\\archive-view -Target C:\\WinLab\\Filesystem\\archive | Out-Null');
  assert.match(await w.ps('Get-Item -LiteralPath .\\archive-view | Select-Object FullName,Attributes,LinkType,Target'),
    /Directory, ReparsePoint\s+Junction\s+\{C:\\WinLab\\Filesystem\\archive\}/);
  assert.match(await w.ps('Get-Content -LiteralPath .\\archive-view\\inside.txt'), /in archive/);
  await w.ps("Set-Content -LiteralPath .\\archive-view\\through.txt -Value 'through junction'");
  assert.equal(w.WS.fs.readFile('C:\\WinLab\\Filesystem\\archive\\through.txt'), 'through junction\r\n');
  // A junction loop does not trap recursion, and removing the junction leaves the target.
  await w.ps('New-Item -ItemType Junction -Path .\\loop -Target C:\\WinLab\\Filesystem | Out-Null');
  const recurse = await w.ps('Get-ChildItem -LiteralPath C:\\WinLab\\Filesystem -Recurse | Select-Object FullName');
  assert.equal((recurse.match(/inside\.txt/g) || []).length, 1);
  await w.ps('Remove-Item -LiteralPath .\\archive-view');
  assert.equal(w.WS.fs.exists('C:\\WinLab\\Filesystem\\archive\\inside.txt'), true);
  assert.equal(w.WS.fs.exists('C:\\WinLab\\Filesystem\\archive-view'), false);
});

test('Lab 03: environment folders and CMD dir switches', async () => {
  const w = loadWorld();
  assert.match(await w.ps('$env:SystemRoot'), /C:\\Windows/);
  assert.match(await w.ps('$env:ProgramFiles'), /C:\\Program Files/);
  assert.match(await w.ps('$env:USERPROFILE'), /C:\\Users\\Administrator/);
  assert.match(await w.ps("[Environment]::GetFolderPath('ApplicationData')"), /AppData\\Roaming/);
  assert.match(await w.ps("[Environment]::GetFolderPath('LocalApplicationData')"), /AppData\\Local/);
  assert.match(await w.ps("[Environment]::GetFolderPath('Bogus')"), /Cannot convert value/);

  await w.cmd('mkdir C:\\WinLab\\Filesystem\\reports');
  await w.cmd('echo hello> C:\\WinLab\\Filesystem\\reports\\note.txt');
  await w.cmd('attrib +h C:\\WinLab\\Filesystem\\reports\\note.txt');
  assert.doesNotMatch(await w.cmd('dir /b C:\\WinLab\\Filesystem\\reports'), /note\.txt/);
  assert.match(await w.cmd('dir /b /a C:\\WinLab\\Filesystem\\reports'), /note\.txt/);
  assert.match(await w.cmd('dir /a:h C:\\WinLab\\Filesystem\\reports'), /note\.txt/);
  await w.cmd('attrib -h C:\\WinLab\\Filesystem\\reports\\note.txt');
  const recursive = await w.cmd('dir /b /s C:\\WinLab\\Filesystem');
  assert.match(recursive, /C:\\WinLab\\Filesystem\\reports\\note\.txt/);
  assert.match(await w.cmd('dir /s C:\\WinLab\\Filesystem'), /Total Files Listed/);
});

test('Lab 03: hard link and stream state survives a JSON round-trip', async () => {
  const w = loadWorld();
  await w.ps('New-Item -ItemType Directory -Path C:\\WinLab\\Filesystem\\reports -Force | Out-Null; Set-Location C:\\WinLab\\Filesystem');
  await w.ps("Set-Content -LiteralPath .\\reports\\original.txt -Value 'original'");
  await w.ps('New-Item -ItemType HardLink -Path .\\reports\\alias.txt -Target .\\reports\\original.txt | Out-Null');
  await w.ps("Set-Content -LiteralPath .\\reports\\original.txt -Stream training -Value 'meta'");
  await w.ps('New-Item -ItemType Junction -Path .\\reports-view -Target C:\\WinLab\\Filesystem\\reports | Out-Null');

  const restored = loadWorld(JSON.parse(JSON.stringify(w.domains.fs)));
  await restored.ps('Set-Location C:\\WinLab\\Filesystem');
  await restored.ps("Add-Content -LiteralPath .\\reports\\alias.txt -Value 'after restore'");
  assert.match(await restored.ps('Get-Content -LiteralPath .\\reports\\original.txt'), /after restore/);
  assert.match(await restored.ps('Get-Content -LiteralPath .\\reports\\original.txt -Stream training'), /meta/);
  assert.match(await restored.ps('Get-Content -LiteralPath .\\reports-view\\original.txt'), /after restore/);
  assert.match(await restored.ps('fsutil hardlink list C:\\WinLab\\Filesystem\\reports\\alias.txt'), /original\.txt/);
});

test('Lab 03: review fixture is seeded only for the windows-filesystem lab', async () => {
  // Other labs (and no lab context) get the plain default tree.
  const plain = loadWorld();
  assert.equal(plain.WS.fs.exists('C:\\WinLab\\Filesystem'), false);
  const other = loadWorld(null, 'windows-sid');
  assert.equal(other.WS.fs.exists('C:\\WinLab\\Filesystem'), false);

  const w = loadWorld(null, 'windows-filesystem');
  const review = 'C:\\WinLab\\Filesystem\\review';
  assert.equal(w.WS.fs.isDir(review), true);
  // Default enumeration hides the hidden fixture file; -Force reveals it.
  const listed = await w.ps(`Get-ChildItem -LiteralPath ${review} | Select-Object Name`);
  assert.match(listed, /readme\.txt/);
  assert.match(listed, /statement\.pdf\.txt/);
  assert.doesNotMatch(listed, /internal-notes\.txt/);
  const forced = await w.ps(`Get-ChildItem -LiteralPath ${review} -Force | Select-Object Name,Attributes`);
  assert.match(forced, /internal-notes\.txt\s+Hidden, Archive/);
  // Explorer contract: fs.list hides H/S by default, { hidden: true } returns them flagged,
  // so View > Show > Hidden items can reveal H-only files while H+S stays hidden.
  assert.equal(w.WS.fs.list(review).some(x => x.name === 'internal-notes.txt'), false);
  const notes = w.WS.fs.list(review, null, { hidden: true }).find(x => x.name === 'internal-notes.txt');
  assert.equal(notes.hidden, true);
  assert.equal(notes.system, false);
  // Named stream and hard-link pair are real state, readable through the lesson tools.
  assert.match(await w.ps(`Get-Item -LiteralPath ${review}\\summary.txt -Stream *`), /origin/);
  assert.match(await w.ps(`Get-Content -LiteralPath ${review}\\summary.txt -Stream origin`), /seeded training data/);
  const links = await w.ps(`fsutil hardlink list ${review}\\ledger.txt`);
  assert.match(links, /ledger\.txt/);
  assert.match(links, /ledger-copy\.txt/);
  assert.equal(w.WS.fs.readFile(`${review}\\ledger-copy.txt`), 'ledger entry\r\n');
  // The preset's Task 10 starter commands run against the fixture.
  assert.match(await w.ps(`Set-Location ${review}; Get-ChildItem -LiteralPath . -Force -File | Get-FileHash -Algorithm SHA256`), /[0-9A-F]{64}/);
  // A fresh machine (lab reset) re-seeds the fixture.
  const reset = loadWorld(null, 'windows-filesystem');
  assert.equal(reset.WS.fs.exists(`${review}\\internal-notes.txt`), true);
});

test('Lab 03: preset account profile folder matches USERPROFILE', async () => {
  const w = loadWorld();
  assert.equal(w.WS.fs.exists('C:\\Users\\labadmin'), false);
  assert.equal(w.WS.fs.ensureProfile('labadmin'), 'C:\\Users\\labadmin');
  assert.equal(w.WS.fs.isDir('C:\\Users\\labadmin\\Desktop'), true);
  assert.equal(w.WS.fs.isDir('C:\\Users\\labadmin\\AppData\\Roaming'), true);
  // Idempotent, and files in the profile survive a repeat sign-in.
  w.WS.fs.writeFile('C:\\Users\\labadmin\\note.txt', 'keep');
  w.WS.fs.ensureProfile('labadmin');
  assert.equal(w.WS.fs.readFile('C:\\Users\\labadmin\\note.txt'), 'keep');
});
