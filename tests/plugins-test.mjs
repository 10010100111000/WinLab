import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function runScript(relPath, sandbox) {
  const code = fs.readFileSync(path.join(root, relPath), 'utf8');
  vm.runInContext(code, sandbox, { filename: relPath });
}

function createSandbox() {
  const sandbox = {
    console,
    setTimeout,
    clearTimeout,
    window: null,
    document: {
      createElement: tag => ({ tag, children: [], appendChild(c) { this.children.push(c); } })
    }
  };
  sandbox.window = sandbox;
  sandbox.WS = {
    util: {
      h: (tag, attrs, ...children) => ({ tag, attrs, children })
    },
    ui: {
      form: {
        row: (label, val) => ({ kind: 'row', label, val }),
        value: text => ({ kind: 'value', text }),
        sep: () => ({ kind: 'sep' })
      }
    },
    sys: { name: 'DC01' },
    session: {
      loggedIn: true,
      principalName: 'Administrator',
      domainNetbiosName: 'CONTOSO'
    }
  };
  return vm.createContext(sandbox);
}

// 1. Test WS.plugins capability gating, cmdlet/native queueing, and slot resolution
{
  const ctx = createSandbox();
  runScript('js/core/plugins.js', ctx);
  runScript('js/plugins/security-acl-tab.js', ctx);

  // Standalone mode (configure not called -> all capabilities enabled)
  const aducTabsAll = ctx.WS.plugins.resolveSlotTabs('aduc.object.properties', {
    object: { name: 'alice', sid: 'S-1-5-21-1-1001', type: 'user' },
    ad: { dn: () => 'CN=alice,DC=contoso,DC=local' }
  });
  assert.equal(aducTabsAll.length, 1);
  assert.equal(aducTabsAll[0].label, 'Security');
  assert.ok(aducTabsAll[0].render());

  const fsTabsAll = ctx.WS.plugins.resolveSlotTabs('fs.item.properties', {
    path: 'C:\\Shares\\Finance',
    stat: { name: 'Finance', type: 'dir', readOnly: false },
    isDir: true
  });
  assert.equal(fsTabsAll.length, 1);
  assert.equal(fsTabsAll[0].label, 'Security');

  // Hosted capability gating: only 'ad' enabled -> ADUC Security tab present, NTFS tab hidden
  ctx.WS.plugins.configure(['ad', 'dns']);
  assert.equal(ctx.WS.plugins.hasCapability('ad'), true);
  assert.equal(ctx.WS.plugins.hasCapability('ntfs-acl'), false);

  const aducTabsGated = ctx.WS.plugins.resolveSlotTabs('aduc.object.properties', {
    object: { name: 'alice', sid: 'S-1-5-21-1-1001', type: 'user' }
  });
  assert.equal(aducTabsGated.length, 1);

  const fsTabsGated = ctx.WS.plugins.resolveSlotTabs('fs.item.properties', {
    path: 'C:\\Shares\\Finance',
    stat: { name: 'Finance', type: 'dir', readOnly: false },
    isDir: true
  });
  assert.equal(fsTabsGated.length, 0);

  // Queued cmdlet & native registration flushes cleanly once WS.ps / WS.term appear
  const registeredCmdlets = [];
  const registeredNatives = [];
  ctx.WS.plugins.registerCmdlet({ name: 'Get-DomainObjectAcl', capability: 'ad', run: () => {} });
  ctx.WS.plugins.registerCmdlet({ name: 'Get-HyperVOnly', capability: 'hyperv', run: () => {} });
  ctx.WS.plugins.registerNative('icacls', () => 0, { capability: 'ad' });

  ctx.WS.ps = { cmdlet: def => registeredCmdlets.push(def.name) };
  ctx.WS.term = { defineNative: name => registeredNatives.push(name) };
  ctx.WS.plugins.flushQueuedCmdlets();
  ctx.WS.plugins.flushQueuedNatives();

  assert.deepEqual(registeredCmdlets, ['Get-DomainObjectAcl']);
  assert.deepEqual(registeredNatives, ['icacls']);
}

console.log('plugins-test.mjs: all assertions passed');
