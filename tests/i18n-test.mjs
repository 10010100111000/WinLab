import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const i18nSource = fs.readFileSync(path.join(here, '../js/core/i18n.js'), 'utf8');
const utilSource = fs.readFileSync(path.join(here, '../js/core/util.js'), 'utf8');

class TextNode {
  constructor(value) { this.nodeType = 3; this.nodeValue = value; this.parentNode = null; }
  get isConnected() { let n = this; while (n.parentNode) n = n.parentNode; return !!n.isRoot; }
}

class Element {
  constructor(tag) {
    this.nodeType = 1;
    this.tagName = String(tag).toUpperCase();
    this.childNodes = [];
    this.parentNode = null;
    this.attrs = {};
    this.dataset = {};
    this.style = {};
    this.title = '';
    this.placeholder = '';
    const classes = new Set();
    this.classList = {
      add: (...cs) => cs.forEach(c => classes.add(c)),
      remove: (...cs) => cs.forEach(c => classes.delete(c)),
      contains: c => classes.has(c),
      toggle: (c, force) => { if (force) classes.add(c); else classes.delete(c); }
    };
    this._classes = classes;
  }
  get isConnected() { let n = this; while (n.parentNode) n = n.parentNode; return !!n.isRoot; }
  get children() { return this.childNodes.filter(n => n.nodeType === 1); }
  appendChild(node) { node.parentNode = this; this.childNodes.push(node); return node; }
  removeChild(node) {
    this.childNodes = this.childNodes.filter(n => n !== node);
    node.parentNode = null;
    return node;
  }
  get firstChild() { return this.childNodes[0] || null; }
  setAttribute(k, v) {
    this.attrs[k] = String(v);
    if (k === 'class') String(v).split(/\s+/).filter(Boolean).forEach(c => this._classes.add(c));
  }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  addEventListener() {}
  set textContent(v) {
    this.childNodes = [];
    if (v !== '') this.appendChild(new TextNode(String(v)));
  }
  get textContent() {
    return this.childNodes.map(n => n.nodeType === 3 ? n.nodeValue : n.textContent).join('');
  }
  set innerHTML(v) {
    this.childNodes = [];
    if (v) this.appendChild(new Element('svg'));
  }
  get innerHTML() { return ''; }
  querySelectorAll(selector) {
    const out = [];
    const match = el => {
      if (selector.startsWith('.')) return el._classes.has(selector.slice(1));
      const m = selector.match(/^\[([\w-]+)\]$/);
      if (m) return el.getAttribute(m[1]) != null;
      return el.tagName === selector.toUpperCase();
    };
    const walk = node => {
      for (const child of node.childNodes) {
        if (child.nodeType === 1) {
          if (match(child)) out.push(child);
          walk(child);
        }
      }
    };
    walk(this);
    return out;
  }
}

function createGuest(initialLang) {
  const store = new Map(initialLang ? [['winlab.guest.lang', initialLang]] : []);
  const documentElement = new Element('html');
  documentElement.isRoot = true;
  const body = new Element('body');
  documentElement.appendChild(body);
  const document = {
    documentElement,
    body,
    createElement: tag => new Element(tag),
    createElementNS: (ns, tag) => new Element(tag),
    createTextNode: v => new TextNode(String(v)),
    querySelectorAll: sel => documentElement.querySelectorAll(sel)
  };
  // refreshDom(document) walks scope.childNodes; give document a root node.
  document.childNodes = [documentElement];
  const window = {};
  const sandbox = {
    window,
    document,
    localStorage: {
      getItem: k => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => store.set(k, String(v))
    },
    Node: Element,
    console
  };
  window.WS = {};
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(i18nSource, sandbox);
  vm.runInContext(utilSource, sandbox);
  return { WS: window.WS, document, body, h: window.WS.h };
}

test('language switch re-renders icon+label taskbar search in place', () => {
  const { WS, body, h } = createGuest('zh');
  const search = h('div.tb-search', { html: '<svg></svg>' }, 'Search');
  body.appendChild(search);
  assert.equal(search.textContent, '搜索');

  WS.i18n.setLang('en');
  assert.equal(search.textContent, 'Search');
  assert.equal(search.children.length, 1, 'icon element preserved, no reload/rebuild');

  WS.i18n.setLang('zh');
  assert.equal(search.textContent, '搜索');
});

test('switch re-renders bound titles, placeholders and multi-child labels', () => {
  const { WS, body, h } = createGuest('en');
  const btn = h('button', { title: 'Refresh' }, h('span', 'Server Manager'), ' ', h('span', 'Dashboard'));
  const input = h('input', { placeholder: 'Search' });
  body.appendChild(btn);
  body.appendChild(input);

  WS.i18n.setLang('zh');
  assert.equal(btn.title, '刷新');
  assert.equal(btn.textContent, '服务器管理器 仪表板');
  assert.equal(input.placeholder, '搜索');

  WS.i18n.setLang('en');
  assert.equal(btn.title, 'Refresh');
  assert.equal(btn.textContent, 'Server Manager Dashboard');
  assert.equal(input.placeholder, 'Search');
});

test('switch translates unbound rendered text and composite window titles', () => {
  const { WS, body, h } = createGuest('zh');
  const title = h('div.win-title');
  title.textContent = '服务器管理器 · 仪表板';
  const direct = h('div');
  direct.textContent = '本地服务器';
  body.appendChild(title);
  body.appendChild(direct);

  WS.i18n.setLang('en');
  assert.equal(title.textContent, 'Server Manager · Dashboard');
  assert.equal(direct.textContent, 'Local Server');

  WS.i18n.setLang('zh');
  assert.equal(title.textContent, '服务器管理器 · 仪表板');
  assert.equal(direct.textContent, '本地服务器');
});

test('switch leaves terminal output and editable content untouched', () => {
  const { WS, body, h } = createGuest('zh');
  const term = h('div.term-out');
  term.textContent = '正在运行';
  const note = h('textarea');
  note.textContent = '搜索';
  body.appendChild(term);
  body.appendChild(note);

  WS.i18n.setLang('en');
  assert.equal(term.textContent, '正在运行');
  assert.equal(note.textContent, '搜索');
});

test('tray indicator and html lang follow the switch', () => {
  const { WS, body, document, h } = createGuest('zh');
  const tray = h('div.tray-item.tray-lang', '中');
  body.appendChild(tray);

  WS.i18n.toggle();
  assert.equal(tray.textContent, 'EN');
  assert.equal(document.documentElement.lang, 'en');

  WS.i18n.toggle();
  assert.equal(tray.textContent, '中');
  assert.equal(document.documentElement.lang, 'zh-CN');
});
