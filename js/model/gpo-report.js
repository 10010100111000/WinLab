/* Group Policy reports: the HTML that GPMC's Settings tab, Save Report..., Get-GPOReport and gpresult /h produce,
 * and the XML of Get-GPOReport -ReportType Xml. Adds to WS.gpo:
 *   reportBody(gpo) / reportHtml(gpo)         a GPO's settings report (body fragment / standalone document)
 *   rsopBody(rs, o) / rsopHtml(rs, o)          a Group Policy Results / Modeling report for WS.gpo.rsop() output
 *   reportXml(gpo), rsopXml(rs)                XML reports
 *   settingRows(gpo | settings, side)          [{ category, def, value, gpoName }] grouped as the reports list them
 * Sections toggle with elements marked data-gprep-toggle (the console wires the clicks; saved files carry a small script). */
(function () {
  'use strict';
  const WS = window.WS, U = WS.util, G = WS.gpo, CAT = WS.gpoCatalog;
  const esc = s => U.esc(s == null ? '' : String(s));
  const when = d => `${U.fmtDate(new Date(d))} ${U.fmtTime(new Date(d), true)}`;

  const CSS = `.gprep{font:12px "Segoe UI",Tahoma,sans-serif;color:#000;background:#fff;padding:8px 12px 24px}
.gprep .gp-title{font-size:20px;font-weight:600;margin:4px 0 2px}.gprep .gp-sub{color:#555;margin-bottom:10px;display:flex;justify-content:space-between}
.gprep .gp-sec{margin:6px 0 0}.gprep .gp-h{display:flex;justify-content:space-between;align-items:center;padding:3px 6px;font-weight:600;cursor:pointer;user-select:none}
.gprep .gp-h1{background:#4169a8;color:#fff;font-size:13px}.gprep .gp-h2{background:#c5d4ea;color:#000}.gprep .gp-h3{background:#e5ebf5;color:#000;font-weight:600}
.gprep .gp-h4{color:#000;font-weight:600;padding-left:2px;border-bottom:1px solid #d8d8d8;cursor:pointer}.gprep .gp-tog{font-weight:normal;font-size:11px;text-decoration:underline;color:inherit}
.gprep .gp-body{padding:4px 0 6px 14px}.gprep .gp-sec.closed>.gp-body{display:none}
.gprep table{border-collapse:collapse;margin:3px 0 8px;min-width:420px}.gprep th{text-align:left;font-weight:600;padding:2px 14px 2px 4px;border-bottom:1px solid #c8c8c8;white-space:nowrap}
.gprep td{padding:2px 14px 2px 4px;vertical-align:top}.gprep .gp-kv td:first-child{color:#333;white-space:nowrap;width:180px}.gprep .gp-none{color:#555;padding:2px 4px}
.gprep .gp-opts{margin:2px 0 6px 18px}.gprep .gp-note{color:#555}`;

  const sec = (level, title, body, o = {}) => `<div class="gp-sec${o.closed ? ' closed' : ''}"><div class="gp-h gp-h${level}" data-gprep-toggle="1"><span>${esc(title)}</span><span class="gp-tog">${o.closed ? 'show' : 'hide'}</span></div><div class="gp-body">${body}</div></div>`;
  const kv = rows => `<table class="gp-kv">${rows.map(([k, v]) => `<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`).join('')}</table>`;
  const table = (cols, rows) => `<table><tr>${cols.map(c => `<th>${esc(c)}</th>`).join('')}</tr>${rows.map(r => `<tr>${r.map(c => `<td>${esc(c)}</td>`).join('')}</tr>`).join('')}</table>`;

  /** Rows for a side, from a GPO or from RSoP settings ({ key: { value, gpoName } }). */
  function settingRows(src, side) {
    const out = [];
    const isRsop = !src.id && !src.computer;
    const entries = isRsop ? Object.entries(src) : Object.entries(src[side] || {});
    for (const [k, raw] of entries) {
      const def = G.definition(side, k);
      if (!def) continue;
      const value = isRsop ? raw.value : raw;
      out.push({ key: k, def, value, gpoName: isRsop ? raw.gpoName : src.name, category: def.kind === 'service' ? 'System Services' : CAT.category(def) });
    }
    const order = new Map(CAT.settings.map((s, i) => [s.side + ':' + s.key, i]));
    return out.sort((a, b) => (order.has(side + ':' + a.key) ? order.get(side + ':' + a.key) : 1e6) - (order.has(side + ':' + b.key) ? order.get(side + ':' + b.key) : 1e6) || a.def.name.localeCompare(b.def.name));
  }
  /** "Windows Settings > Security Settings > ..." and "Administrative Templates" blocks for one side. */
  function settingsBlocks(rows, extraReg, withGpo) {
    const sec4 = (title, body) => sec(4, title, body);
    const secRows = rows.filter(r => r.def.group === 'security'), adm = rows.filter(r => r.def.kind === 'policy');
    const cols = withGpo ? ['Policy', 'Setting', 'Winning GPO'] : ['Policy', 'Setting'];
    let html = '';
    if (secRows.length) {
      const byCat = groupBy(secRows, r => r.category);
      let inner = '';
      for (const [cat, list] of byCat) {
        if (cat === 'System Services') inner += sec4(cat, table(withGpo ? ['Service Name', 'Startup Mode', 'Winning GPO'] : ['Service Name', 'Startup Mode'], list.map(r => [r.def.service, r.value, ...(withGpo ? [r.gpoName] : [])])));
        else inner += sec4(cat, table(cols, list.map(r => [r.def.name, G.display(r.def, r.value), ...(withGpo ? [r.gpoName] : [])])));
      }
      html += sec(3, 'Windows Settings', sec(3, 'Security Settings', inner));
    }
    if (adm.length || (extraReg && extraReg.length)) {
      let inner = adm.length ? '<div class="gp-note">Policy definitions (ADMX files) retrieved from the local computer.</div>' : '';
      for (const [cat, list] of groupBy(adm, r => r.category)) {
        const body = list.map(r => {
          const opts = r.value.state === 'Enabled' ? r.def.options.map(op => {
            const v = r.value.options[op.id];
            const shown = op.type === 'check' ? (v ? 'Enabled' : 'Disabled') : op.type === 'select' ? ((op.choices.find(c => c.value === v) || {}).label || v) : op.type === 'list' ? (v || []).join('; ') : v;
            return `<tr><td>${esc(op.label.replace(/:$/, ''))}</td><td>${esc(shown)}</td></tr>`;
          }).join('') : '';
          return `<table><tr><th>Policy</th><th>Setting</th><th>Comment</th>${withGpo ? '<th>Winning GPO</th>' : ''}</tr><tr><td>${esc(r.def.name)}</td><td>${esc(r.value.state)}</td><td>${esc(r.value.comment || '')}</td>${withGpo ? `<td>${esc(r.gpoName)}</td>` : ''}</tr></table>${opts ? `<table class="gp-opts gp-kv">${opts}</table>` : ''}`;
        }).join('');
        inner += sec(4, cat, body);
      }
      if (extraReg && extraReg.length) inner += sec(4, 'Extra Registry Settings', '<div class="gp-note">Display names for some settings cannot be found. You might be able to resolve this issue by updating the .ADM files used by Group Policy Management.</div>' + table(withGpo ? ['Setting', 'Value', 'Winning GPO'] : ['Setting', 'Value'], extraReg.map(e => [`${e.key}\\${e.value}`, e.data, ...(withGpo ? [e.gpoName] : [])])));
      html += sec(3, 'Administrative Templates', inner);
    }
    return html ? sec(2, 'Policies', html) : NONE;
  }
  /** Preferences > Windows Settings > Drive Maps, as GPMC lists preference items (one block per item). */
  const NONE = '<div class="gp-none">No settings defined.</div>';
  function groupBy(items, key) {
    const groups = new Map();
    for (const item of items) {
      const name = key(item);
      if (!groups.has(name)) groups.set(name, []);
      groups.get(name).push(item);
    }
    return groups;
  }
  const wrap = (title, body) => `<!DOCTYPE html>\r\n<html><head><meta charset="utf-8"><title>${esc(title)}</title><style>${CSS}</style></head><body style="margin:0">${body}<script>document.addEventListener('click',function(e){var h=e.target.closest('[data-gprep-toggle]');if(h){var s=h.parentNode;s.classList.toggle('closed');h.querySelector('.gp-tog').textContent=s.classList.contains('closed')?'show':'hide';}var a=e.target.closest('[data-gprep-all]');if(a){var c=a.textContent==='hide all';document.querySelectorAll('.gp-sec').forEach(function(x){x.classList.toggle('closed',c);x.querySelector('.gp-tog').textContent=c?'show':'hide';});a.textContent=c?'show all':'hide all';}});</script></body></html>\r\n`;

  /* ---------------------------------------------------------------- GPO report */
  function rsopBody(rs, o = {}) {
    {
      return '<div class="gprep">' + ['computer', 'user'].map(side => {
        const report = rs[side];
        if (!report) return sec(1, side, '<p>No Group Policy processing has completed.</p>');
        return sec(1, side, kv([['Last applied', when(report.time)]])
          + sec(2, 'Applied GPOs', table(['Name', 'Scope', 'Application order', 'Link order', 'Enforced'],
            report.applied.map(entry => [entry.name, entry.somPath, entry.applicationOrder, entry.linkOrder, entry.enforced ? 'Yes' : 'No'])))
          + sec(2, 'Filtered GPOs', table(['Name', 'Scope', 'Reason'],
            report.filtered.map(entry => [entry.name, entry.somPath, entry.reason])))
          + sec(2, 'Settings', settingsBlocks(settingRows(report.settings, side), report.registry, true)));
      }).join('') + '</div>';
    }
  }
  const xesc = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  function rsopXml(rs) {
    const side = (s, tag) => {
      const r = rs[s]; if (!r) return '';
      return `  <${tag}>\r\n    <Name>${xesc(r.target ? r.target.name : WS.sys.name)}</Name>\r\n` +
        r.applied.map(e => `    <GPO><Name>${xesc(e.name)}</Name><Path><Identifier xmlns="http://www.microsoft.com/GroupPolicy/Types">${e.local ? 'LocalGPO' : e.id}</Identifier></Path><IsValid>true</IsValid><FilterAllowed>true</FilterAllowed><AccessDenied>false</AccessDenied><Link><SOMPath>${xesc(e.somPath)}</SOMPath></Link></GPO>\r\n`).join('') +
        r.filtered.map(e => `    <GPO><Name>${xesc(e.name)}</Name><FilterAllowed>false</FilterAllowed><Reason>${xesc(e.reason)}</Reason></GPO>\r\n`).join('') +
        `  </${tag}>\r\n`;
    };
    return `<?xml version="1.0" encoding="utf-16"?>\r\n<Rsop xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns="http://www.microsoft.com/GroupPolicy/Rsop">\r\n  <ReadTime>${new Date().toISOString()}</ReadTime>\r\n  <DataType>LoggedOnUser</DataType>\r\n${side('computer', 'ComputerResults')}${side('user', 'UserResults')}</Rsop>\r\n`;
  }

  Object.assign(G, {
    reportCss: CSS,
    rsopBody, rsopHtml: (rs, o = {}) => wrap(o.title || 'Group Policy Results', rsopBody(rs, o)), rsopXml, settingRows
  });
})();
