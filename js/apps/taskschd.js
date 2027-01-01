/* Task Scheduler (taskschd.msc): folder tree on the left, task list in
 * the middle with General/Triggers/Actions/Conditions/Settings/History
 * detail tabs below, and the Actions pane on the right (Create Task,
 * Run, End, Disable/Enable, Delete, Properties). Everything goes
 * through WS.tasks, so the GUI, schtasks.exe and the ScheduledTasks
 * cmdlets share one definition state and one DACL check. */
(function () {
  'use strict';
  const WS = window.WS, h = WS.h;
  const ICON = WS.icons.task || WS.icons.gear;
  const T = () => WS.tasks;
  const fmt = iso => {
    if (!iso) return '';
    const d = WS.sys.now(new Date(iso));
    const locale = WS.i18n && WS.i18n.lang() === 'zh' ? 'zh-CN' : 'en-US';
    return d.toLocaleDateString(locale) + ' ' + d.toLocaleTimeString(locale);
  };

  function launch() {
    const win = WS.wm.create({ app: 'taskschd', title: 'Task Scheduler', icon: ICON, width: 1080, height: 640 });
    let folder = '\\WinLab\\';
    let selected = null; // full path
    let tab = 'General';
    const tree = h('div.ts-tree');
    const list = h('div.ts-list');
    const detail = h('div.ts-detail');
    const actions = h('div.ts-actions');
    const status = h('div.ts-status');

    const err = m => WS.ui.msgbox({ title: 'Task Scheduler', icon: 'error', message: m });
    const current = () => {
      if (!selected) return null;
      const s = T().splitFull(selected);
      return T().get(s.path, s.name);
    };

    function renderTree() {
      const rows = [h('div.ts-node.ts-root', 'Task Scheduler (Local)'),
        h('div.ts-node', { style: { paddingLeft: '18px' } }, 'Task Scheduler Library')];
      for (const f of T().folders()) {
        if (f === '\\') continue;
        const depth = f.split('\\').filter(Boolean).length;
        const row = h('div.ts-node' + (f === folder ? '.sel' : ''),
          { style: { paddingLeft: (18 + depth * 16) + 'px' } }, f.split('\\').filter(Boolean).pop());
        row.addEventListener('click', () => { folder = f; selected = null; refresh(); });
        rows.push(row);
      }
      tree.replaceChildren(...rows);
    }
    function renderList() {
      const tasks = T().list(folder);
      if (!tasks.some(t => t.path + t.name === selected))
        selected = tasks.length ? tasks[0].path + tasks[0].name : null;
      const rows = [h('div.ts-row.ts-head',
        h('span.ts-c-name', 'Name'), h('span.ts-c-state', 'Status'),
        h('span.ts-c-trig', 'Triggers'), h('span.ts-c-next', 'Next Run Time'),
        h('span.ts-c-last', 'Last Run Time'), h('span.ts-c-result', 'Last Run Result'),
        h('span.ts-c-author', 'Author'))];
      for (const t of tasks) {
        const nameCell = h('span.ts-c-name', { 'data-i18n-exclude': '' });
        nameCell.textContent = t.name;
        const authorCell = h('span.ts-c-author', { 'data-i18n-exclude': '' });
        authorCell.textContent = t.author;
        const row = h('div.ts-row' + (t.path + t.name === selected ? '.sel' : ''),
          nameCell, h('span.ts-c-state', t.state),
          h('span.ts-c-trig', t.triggers.map(tr => `Daily ${tr.at}${tr.enabled ? '' : ' (disabled)'}`).join('; ')),
          h('span.ts-c-next', fmt(t.nextRunTime)), h('span.ts-c-last', fmt(t.lastRunTime)),
          h('span.ts-c-result', t.lastRunTime ? '0x' + (t.lastTaskResult >>> 0).toString(16) : ''),
          authorCell);
        row.addEventListener('click', () => { selected = t.path + t.name; refresh(); });
        row.addEventListener('dblclick', () => properties());
        row.addEventListener('contextmenu', e => {
          e.preventDefault(); selected = t.path + t.name; refresh();
          WS.ui.contextMenu(e.clientX, e.clientY, taskMenu());
        });
        rows.push(row);
      }
      list.replaceChildren(...rows);
      status.textContent = ''; status.appendChild(h('span', folder + '  ' + tasks.length + ' task(s)'));
    }
    function renderDetail() {
      const t = current();
      const tabs = ['General', 'Triggers', 'Actions', 'Conditions', 'Settings', 'History'];
      const bar = h('div.ts-tabs', ...tabs.map(name => {
        const b = h('button.ts-tab' + (name === tab ? '.sel' : ''), name);
        b.addEventListener('click', () => { tab = name; renderDetail(); });
        return b;
      }));
      const body = h('div.ts-tabbody');
      if (!t) body.appendChild(h('div', 'Select a task.'));
      else if (tab === 'General') {
        body.append(
          h('div', h('b', 'Name: '), t.path + t.name),
          h('div', h('b', 'Author: '), t.author),
          h('div', h('b', 'Description: '), t.description || ''),
          h('div', h('b', 'Security options: '),
            `Run as ${t.principal.userId}, LogonType ${t.principal.logonType}, RunLevel ${t.principal.runLevel}`),
          h('div', t.principal.logonType === 'Interactive'
            ? 'Run only when user is logged on' : 'Run whether user is logged on or not'),
          h('div', h('b', 'State: '), t.state));
      } else if (tab === 'Triggers') {
        for (const tr of t.triggers)
          body.appendChild(h('div', `Daily at ${tr.at} — ${tr.enabled ? 'Enabled' : 'Disabled'}`));
        if (!t.triggers.length) body.appendChild(h('div', 'No triggers.'));
      } else if (tab === 'Actions') {
        for (const a of t.actions)
          body.appendChild(h('div', `Start a program: ${a.execute} ${a.arguments} (Start in: ${a.workingDirectory})`));
      } else if (tab === 'Conditions') {
        body.appendChild(h('div', 'No idle, power or network conditions are set for this task.'));
      } else if (tab === 'Settings') {
        body.append(
          h('div', `Allow task to be run on demand: ${t.settings.allowDemandStart ? 'Yes' : 'No'}`),
          h('div', `If the task is already running, then the following rule applies: ${t.settings.multipleInstances}`),
          h('div', `Enabled: ${t.settings.enabled ? 'Yes' : 'No'}`));
      } else {
        const events = (WS.evt ? WS.evt.list('Microsoft-Windows-TaskScheduler/Operational') : [])
          .filter(e => e.message.includes(t.path + t.name) || e.message.includes('"' + t.name + '"'));
        if (!events.length) body.appendChild(h('div', 'No history. The Operational log must be enabled and the task must have run.'));
        for (const e of events.slice(0, 30))
          body.appendChild(h('div.ts-hist', `${fmt(e.time)}  ${e.id}  ${e.message}`));
      }
      detail.replaceChildren(bar, body);
    }
    function act(fn) {
      const t = current();
      if (!t) return;
      const r = fn(t);
      if (r && !r.ok) err(r.error);
      refresh();
    }
    function taskMenu() {
      const t = current();
      return [
        { label: '&Run', disabled: !t || t.state === 'Running', action: () => act(x => T().run(x.path, x.name, { source: 'gui' })) },
        { label: '&End', disabled: !t || t.state !== 'Running', action: () => act(x => T().stop(x.path, x.name)) },
        { label: t && t.settings.enabled ? '&Disable' : 'Ena&ble',
          action: () => act(x => T().setEnabled(x.path, x.name, !x.settings.enabled)) },
        { label: 'De&lete', action: () => removeTask() },
        { separator: true },
        { label: '&Properties', action: () => properties() }
      ];
    }
    async function removeTask() {
      const t = current();
      if (!t) return;
      const ans = await WS.ui.msgbox({
        title: 'Task Scheduler', icon: 'question',
        message: `Do you want to delete this task?\n${t.path + t.name}`,
        buttons: ['Yes', 'No']
      });
      if (ans === 'Yes') act(x => T().remove(x.path, x.name));
    }
    function renderActions() {
      const t = current();
      const btn = (label, fn, cls) => {
        const b = h('button.ts-act' + (cls ? '.' + cls : ''), label);
        b.addEventListener('click', fn);
        return b;
      };
      actions.replaceChildren(
        h('div.ts-act-head', 'Actions'),
        btn('Create Task...', () => properties(true), 'ts-create'),
        btn('Run', () => act(x => T().run(x.path, x.name, { source: 'gui' })), 'ts-run'),
        btn('End', () => act(x => T().stop(x.path, x.name)), 'ts-end'),
        btn(t && t.settings.enabled ? 'Disable' : 'Enable',
          () => act(x => T().setEnabled(x.path, x.name, !x.settings.enabled)), 'ts-toggle'),
        btn('Delete', () => removeTask(), 'ts-delete'),
        btn('Properties', () => properties(), 'ts-props'),
        btn('Refresh', () => refresh(), 'ts-refresh'));
    }
    function refresh() { renderTree(); renderList(); renderDetail(); renderActions(); }

    /* Create / Properties: one form over the same definition. */
    async function properties(create) {
      const t = create ? null : current();
      if (!create && !t) return;
      const field = (label, value, cls) => {
        const input = h('input.ts-field' + (cls ? '.' + cls : ''), { value: value || '', spellcheck: false });
        return { row: h('label.ts-formrow', h('span', label), input), input };
      };
      const name = field('Name:', t ? t.name : '', 'ts-f-name');
      const user = field('Run as user:', t ? t.principal.userId
        : 'WS01\\' + (WS.session ? WS.session.user : 'labadmin'), 'ts-f-user');
      const highest = h('input', { type: 'checkbox', class: 'ts-f-highest' });
      highest.checked = t ? t.principal.runLevel === 'Highest' : false;
      const triggerAt = field('Daily trigger at (HH:MM):', t && t.triggers[0] ? t.triggers[0].at : '09:00', 'ts-f-at');
      const triggerOn = h('input', { type: 'checkbox', class: 'ts-f-trigon' });
      triggerOn.checked = t && t.triggers[0] ? t.triggers[0].enabled : true;
      const execute = field('Program/script:', t ? t.actions[0].execute : 'C:\\Windows\\System32\\cmd.exe', 'ts-f-exe');
      const args = field('Add arguments:', t ? t.actions[0].arguments : '', 'ts-f-args');
      const workdir = field('Start in:', t ? t.actions[0].workingDirectory : '', 'ts-f-dir');
      const enabled = h('input', { type: 'checkbox', class: 'ts-f-enabled' });
      enabled.checked = t ? t.settings.enabled : true;
      const multi = h('select.ts-field.ts-f-multi');
      for (const [value, label] of [['IgnoreNew', 'Do not start a new instance'],
        ['Queue', 'Queue a new instance'], ['StopExisting', 'Stop the existing instance']]) {
        const opt = h('option', { value }, label);
        if ((t ? t.settings.multipleInstances : 'IgnoreNew') === value) opt.selected = true;
        multi.appendChild(opt);
      }
      multi.value = t ? t.settings.multipleInstances : 'IgnoreNew';
      const content = h('div.ts-form',
        name.row, user.row,
        h('label.ts-formrow', highest, h('span', 'Run with highest privileges')),
        triggerAt.row,
        h('label.ts-formrow', triggerOn, h('span', 'Trigger enabled')),
        execute.row, args.row, workdir.row,
        h('label.ts-formrow', h('span', 'If the task is already running:'), multi),
        h('label.ts-formrow', enabled, h('span', 'Task enabled')));
      const ans = await WS.ui.dialog({
        title: create ? 'Create Task' : t.name + ' Properties', width: 560,
        content, buttons: [{ label: 'OK', primary: true }, { label: 'Cancel', cancel: true }]
      });
      if (ans !== 'OK') return;
      const def = {
        name: name.input.value.trim(),
        path: t ? t.path : folder,
        principal: {
          userId: user.input.value.trim(),
          logonType: /system/i.test(user.input.value) ? 'ServiceAccount' : 'Interactive',
          runLevel: highest.checked ? 'Highest' : 'Limited'
        },
        triggers: [{ type: 'Daily', at: triggerAt.input.value.trim() || '09:00', enabled: triggerOn.checked }],
        actions: [{
          execute: execute.input.value.trim(),
          arguments: args.input.value, workingDirectory: workdir.input.value.trim()
        }],
        settings: {
          enabled: enabled.checked, allowDemandStart: true,
          multipleInstances: multi.value
        }
      };
      const r = create ? T().register(def) : T().update(t.path, t.name, def);
      if (!r.ok) { err(r.error); return; }
      selected = def.path + def.name;
      refresh();
    }

    const bar = WS.ui.menuBar([
      { label: '&Action', items: () => [
        { label: 'Create &Task...', action: () => properties(true) },
        { separator: true },
        ...taskMenu()] },
      { label: '&View', items: () => [{ label: '&Refresh', shortcut: 'F5', action: refresh }] },
      { label: '&Help', items: () => [{ label: '&About Task Scheduler', action: () =>
        WS.ui.msgbox({ title: 'About Task Scheduler', icon: 'info',
          message: 'Microsoft Windows\nTask Scheduler',
          detail: 'WinLab training simulator - not affiliated with Microsoft.' }) }] }
    ]);
    win.body.appendChild(h('div.ts', bar.el,
      h('div.ts-main', tree, h('div.ts-center', list, detail), actions), status));
    refresh();
    const timer = setInterval(() => {
      if (!document.body.contains(win.body)) { clearInterval(timer); return; }
      renderList(); renderDetail(); renderActions();
    }, 2000);
    win.taskschd = { refresh, select: full => { selected = full; refresh(); } };
    return win;
  }

  WS.apps.register({ id: 'taskschd', name: 'Task Scheduler', icon: ICON, launch,
    keywords: ['taskschd', 'task scheduler', 'scheduled tasks', '计划任务'] });
})();
