const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.join(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'i18n.js'), 'utf8');
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');

test('switching locale re-renders the active button-based sidebar screen', async () => {
  assert.match(html, /<aside class="sidebar">/);
  assert.match(html, /<button class="nav active" data-view="dashboard"/);

  const values = new Map();
  let activeClickCount = 0;
  let usedSelector = '';
  const toggle = {
    textContent: 'ՀԱ',
    title: 'Հայերեն',
    addEventListener() {}
  };
  const activeButton = { click() { activeClickCount += 1; } };
  const document = {
    documentElement: { lang: 'en' },
    getElementById(id) { return id === 'langToggle' ? toggle : null; },
    querySelector(selector) {
      usedSelector = selector;
      return selector.includes('.sidebar .nav.active') ? activeButton : null;
    }
  };
  const window = {
    localStorage: {
      getItem(key) { return values.get(key) ?? null; },
      setItem(key, value) { values.set(key, value); }
    },
    AWEUI: { apiBase() { return 'http://127.0.0.1:41800'; } }
  };
  const fetch = async (url, options) => {
    assert.match(url, /\/api\/i18n\/messages\?locale=hy$/);
    assert.equal(options.headers.Accept, 'application/json');
    return { ok: true, json: async () => ({ messages: { home: 'Գլխավոր' } }) };
  };

  vm.runInNewContext(source, { window, document, fetch, Promise, Object, String, encodeURIComponent });
  await window.AWEI18N.setLocale('hy');

  assert.equal(document.documentElement.lang, 'hy');
  assert.equal(toggle.textContent, 'EN');
  assert.equal(values.get('awenet.locale'), 'hy');
  assert.match(usedSelector, /\.sidebar \.nav\.active/);
  assert.equal(activeClickCount, 1);
  assert.equal(window.AWEI18N.t('home'), 'Գլխավոր');
});

test('AWE file URL handling is guarded before reading the regex capture', () => {
  const app = fs.readFileSync(path.join(root, 'app.js'), 'utf8');
  const marker = 'const awe=input.match(/^awe:\\/\\/fid-([0-9a-f]{64})$/i);';
  const start = app.indexOf(marker);
  assert.notEqual(start, -1, 'AWE file URL matcher must exist');
  const end = app.indexOf('if(input.startsWith("awe://"))', start);
  assert.ok(end > start, 'AWE file URL branch must end before generic AWE URL handling');
  assert.match(app.slice(start, end), /if\\s*\\(awe\\)\\s*\\{\\s*try\\s*\\{/);
});
