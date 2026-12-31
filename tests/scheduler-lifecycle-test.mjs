import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

test('Schedule consumes machine time only while running and never starts on query', () => {
  let time = new Date(2026, 0, 1, 8, 55);
  let running = false;
  let tick, change;
  const controller = new AbortController();
  const machine = {
    powerState: 'running',
    clock: { onAdvance(listener) { tick = listener; return () => { tick = null; }; } },
    events: { on(topic, listener) {
      assert.equal(topic, 'services:changed');
      change = listener;
      return () => { change = null; };
    } }
  };
  const domains = {};
  const WS = {
    context: { signal: controller.signal },
    kvm: { machine: () => machine },
    sys: { instant: () => new Date(time), now: date => new Date(date || time) },
    svc: { isRunning: name => name === 'Schedule' && running },
    store: { init: (_, fn) => fn(domains), machineDomain: key => domains[key], changed() {} },
    fs: { exists: () => false }
  };
  const scope = vm.createContext({ window: { WS }, structuredClone, setInterval: () => 1, clearInterval() {} });
  for (const file of ['plugins/task-fixtures', 'model/scheduled-tasks']) {
    vm.runInContext(readFileSync(new URL('../js/' + file + '.js', import.meta.url), 'utf8'), scope);
  }
  WS.tasks.initialize();
  const task = {
    name: 'Report', path: '\\', principal: { userId: 'SYSTEM', logonType: 'ServiceAccount' },
    settings: { enabled: true }, triggers: [{ type: 'Daily', enabled: true, at: '09:00' }],
    actions: [{ execute: 'missing.exe' }], runtime: { instances: [] }
  };
  domains.scheduledTasks.tasks['\\report'] = task;
  assert.equal(WS.tasks.list().length, 1);
  assert.equal(WS.tasks.run('\\', 'Report').code, 'ServiceNotRunning');
  time.setHours(9, 5);
  tick();
  running = true;
  change({ serviceName: 'Schedule' });
  tick();
  assert.equal(task.runtime.instances.length, 0);
  time.setDate(2);
  tick();
  tick();
  assert.equal(task.runtime.instances.length, 1);
  assert.equal(task.runtime.lastRunTime, time.toISOString());
  assert.equal(task.runtime.lastTaskResult, 0x80070002);
  controller.abort();
  assert.equal(tick, null);
  assert.equal(change, null);
});
