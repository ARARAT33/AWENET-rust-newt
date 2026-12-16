// UI <-> backend endpoint contract checker.
//
// Fails if any /api/... endpoint referenced by apps/awe-desktop/ui/*.js is
// not routed by the node backend:
//   - apps/awe-node/src/main.rs       string-literal match-arm routes and
//                                     `path.starts_with("/api/.../")` guards
//   - apps/awe-node/src/economy_api.rs segment-tuple routes such as
//                                     ("GET", ["api", "i18n", "messages"])
//                                     where a bare identifier segment (id)
//                                     is a path parameter.
//
// UI references ending in "/" (string concatenation or a template literal
// such as `/api/founder/store/orders/${id}/resolve`) are prefix references:
// they are satisfied by any backend route pattern under that prefix.
//
// On top of the path check, every statically recognisable UI request call
// is checked for HTTP method agreement and full path shape (including the
// suffix after a dynamic segment, e.g. post("/api/founder/submissions/"
// + id + "/approve")):
//   - get(path)                       -> GET    (helper in founder.js etc.)
//   - post(path, body)                -> POST   (helper in founder.js etc.)
//   - api(path) / api(path, {method}) -> method option, else GET (fetch
//                                        default; helper in app.js)
//   - fetch(base + path, {method})    -> method option, else GET
// A backend match arm without a `method == "..."` guard accepts any
// method, so it satisfies every UI method. Delegation arms in main.rs
// (`path.starts_with("/api/founder")`, `path == "/api/onecoin/price"`)
// are not routes: the economy_api segment tuples decide what is served,
// including its method.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const uiDir = path.join(__dirname, '..');
const nodeSrc = path.join(uiDir, '..', '..', 'awe-node', 'src');

// --- extraction -----------------------------------------------------------

function extractUiReferences(source, file) {
  const refs = [];
  // String literals (single, double, template) containing an /api/ path.
  const literal = /(['"`])((?:\\.|(?!\1)[^\\])*)\1/g;
  let m;
  while ((m = literal.exec(source)) !== null) {
    const text = m[2];
    const at = text.indexOf('/api/');
    if (at < 0) continue;
    // A literal that merely mentions a path in prose (e.g. a diagnostics
    // panel printing "GET /api/status") is not a request; request paths
    // start the literal.
    if (at !== 0) continue;
    let p = text.split('${')[0].split('?')[0];
    if (!/^\/api\/[A-Za-z0-9_./-]*$/.test(p)) continue;
    refs.push({ file, path: p, prefix: p.endsWith('/') });
  }
  return refs;
}

// Split the argument list starting at the '(' at openIdx into top-level
// argument strings, honouring nested (), [], {}, string and template
// literals. Returns null if the list never closes.
function splitCallArgs(source, openIdx) {
  const args = [];
  const stack = [];
  let quote = null;
  let start = openIdx + 1;
  for (let i = openIdx + 1; i < source.length; i++) {
    const c = source[i];
    if (quote) {
      if (c === '\\') i++;
      else if (quote === '`' && c === '$' && source[i + 1] === '{') {
        stack.push('${');
        quote = null;
        i++;
      } else if (c === quote) quote = null;
      continue;
    }
    if (c === "'" || c === '"' || c === '`') quote = c;
    else if (c === '(' || c === '[' || c === '{') stack.push(c);
    else if (c === ')' || c === ']' || c === '}') {
      if (stack.length === 0) {
        if (c !== ')') return null;
        args.push(source.slice(start, i));
        return args;
      }
      if (stack.pop() === '${') quote = '`';
    } else if (c === ',' && stack.length === 0) {
      args.push(source.slice(start, i));
      start = i + 1;
    }
  }
  return null;
}

// Split an expression on top-level '+' (string concatenation), honouring
// nested brackets and literals, so a parenthesised conditional query
// suffix stays a single part.
function splitTopLevelPlus(expr) {
  const parts = [];
  const stack = [];
  let quote = null;
  let start = 0;
  for (let i = 0; i < expr.length; i++) {
    const c = expr[i];
    if (quote) {
      if (c === '\\') i++;
      else if (quote === '`' && c === '$' && expr[i + 1] === '{') {
        stack.push('${');
        quote = null;
        i++;
      } else if (c === quote) quote = null;
      continue;
    }
    if (c === "'" || c === '"' || c === '`') quote = c;
    else if (c === '(' || c === '[' || c === '{') stack.push(c);
    else if (c === ')' || c === ']' || c === '}') {
      if (stack.pop() === '${') quote = '`';
    } else if (c === '+' && stack.length === 0
      && expr[i + 1] !== '+' && expr[i + 1] !== '=' && expr[i - 1] !== '+') {
      parts.push(expr.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(expr.slice(start));
  return parts;
}

// If a concatenation part is exactly one string/template literal, return
// its text with template interpolations replaced by \0; else null.
function literalText(part) {
  const m = part.trim().match(/^(['"`])((?:\\.|(?!\1)[\s\S])*)\1$/);
  if (!m) return null;
  return m[2].replace(/\$\{[^}]*\}/g, '\0');
}

// Reconstruct the path shape of a request-path expression such as
//   "/api/founder/submissions/" + id + "/approve"
//   "/api/awenetwork/tasks" + (q() ? "?" + q() : "")
//   apiBase() + '/api/i18n/messages?locale=' + encodeURIComponent(code)
// Dynamic values become '*' segments; anything from the '?' query marker
// on is dropped. Returns null when no literal starting with /api/ exists.
function shapeFromPathExpression(expr) {
  const parts = splitTopLevelPlus(expr);
  const first = parts.findIndex((part) => {
    const text = literalText(part);
    return text !== null && text.startsWith('/api/');
  });
  if (first < 0) return null;
  let template = '';
  for (const part of parts.slice(first)) {
    const text = literalText(part);
    if (text === null) {
      // A dynamic part carrying a "?" literal is a conditional query
      // suffix, not a path segment.
      if (/(['"`])\?/.test(part)) break;
      template += '\0';
      continue;
    }
    const queryAt = text.indexOf('?');
    if (queryAt >= 0) {
      template += text.slice(0, queryAt);
      break;
    }
    template += text;
  }
  const segments = template.split('/').filter(Boolean)
    .map((seg) => (seg.includes('\0') ? '*' : seg));
  return {
    path: template.replace(/\0/g, '*'),
    segments,
    prefix: template.endsWith('/')
  };
}

// Every statically recognisable UI request call, with its HTTP method
// (null only when the method option is a non-literal expression) and
// full path shape.
function extractUiCalls(source, file) {
  const calls = [];
  const callSite = /\b(get|post|api|fetch)\s*\(/g;
  let m;
  while ((m = callSite.exec(source)) !== null) {
    // Not a helper call: obj.get(...), or the `function api(...)`
    // declaration itself.
    if (source[m.index - 1] === '.') continue;
    if (/function\s*$/.test(source.slice(Math.max(0, m.index - 12), m.index))) continue;
    const args = splitCallArgs(source, m.index + m[0].length - 1);
    if (!args || args.length === 0) continue;
    const shape = shapeFromPathExpression(args[0]);
    if (!shape) continue;
    let method;
    if (m[1] === 'get') method = 'GET';
    else if (m[1] === 'post') method = 'POST';
    else {
      const options = args.slice(1).join(',');
      const literal = options.match(/\bmethod\s*:\s*(['"`])([A-Za-z]+)\1/);
      if (literal) method = literal[2].toUpperCase();
      else if (/\bmethod\s*:/.test(options)) method = null; // dynamic
      else method = 'GET'; // fetch default
    }
    calls.push({ file, call: m[1], method, ...shape });
  }
  return calls;
}

function extractMainRoutes(source) {
  const routes = [];
  // Exact match arms, optionally several paths sharing one guard:
  //   "/api/status" =>, "/api/x" | "/api/y" if method == "GET" =>
  // An arm without a method guard accepts any method (method: null).
  const arm = /((?:"\/api\/[A-Za-z0-9_./-]*"\s*\|\s*)*"\/api\/[A-Za-z0-9_./-]*")\s*(?:if\s+([^\n]*?))?\s*=>/g;
  let m;
  while ((m = arm.exec(source)) !== null) {
    // `path == "/api/onecoin/price" =>` is a delegation to economy_api,
    // and `path != "/api/sites/publish" =>` is an exclusion inside a
    // prefix guard; neither is itself a route.
    const before = source.slice(Math.max(0, m.index - 16), m.index);
    if (/[=!]=\s*$/.test(before)) continue;
    const guard = (m[2] || '').match(/method\s*==\s*"(GET|POST|PUT|DELETE|PATCH)"/);
    const method = guard ? guard[1] : null;
    for (const lit of m[1].matchAll(/"(\/api\/[A-Za-z0-9_./-]*)"/g)) {
      routes.push({
        pattern: lit[1].split('/').filter(Boolean),
        prefix: false,
        method,
        from: 'main.rs'
      });
    }
  }
  // Prefix guards: _ if path.starts_with("/api/users/") && method == "GET" =>
  // (Delegation prefixes without a trailing slash, e.g.
  // path.starts_with("/api/founder"), are deliberately not routes: the
  // economy_api segment tuples decide what is actually served.)
  const guardRe = /path\.starts_with\("(\/api\/[A-Za-z0-9_./-]*\/)"\)([^\n]*?)=>/g;
  while ((m = guardRe.exec(source)) !== null) {
    const guard = m[2].match(/method\s*==\s*"(GET|POST|PUT|DELETE|PATCH)"/);
    routes.push({
      pattern: m[1].split('/').filter(Boolean),
      prefix: true,
      method: guard ? guard[1] : null,
      from: 'main.rs'
    });
  }
  return routes;
}

function extractEconomyRoutes(source) {
  const routes = [];
  const tuple = /\("(GET|POST|PUT|DELETE|PATCH)",\s*\[([^\]]*)\]\)/g;
  let m;
  while ((m = tuple.exec(source)) !== null) {
    const pattern = m[2].split(',').map((seg) => {
      const s = seg.trim();
      const quoted = s.match(/^"([^"]*)"$/);
      return quoted ? quoted[1] : '*'; // bare identifier = path parameter
    }).filter(Boolean);
    if (pattern[0] === 'api') {
      routes.push({ pattern, prefix: false, method: m[1], from: 'economy_api.rs' });
    }
  }
  return routes;
}

// --- matching -------------------------------------------------------------

function segmentsMatch(pattern, segments) {
  return pattern.every((seg, i) => seg === '*' || segments[i] === '*' || seg === segments[i]);
}

function isRouted(ref, routes, { ignoreMethod = false } = {}) {
  const segments = ref.segments || ref.path.split('/').filter(Boolean);
  return routes.some((route) => {
    if (!ignoreMethod && ref.method && route.method && route.method !== ref.method) {
      return false;
    }
    if (ref.segments) {
      // Full shape from a request call: exact segment count (dynamic '*'
      // segments match a backend parameter or literal), except that a
      // backend prefix guard serves everything below its prefix.
      if (route.prefix) {
        return segments.length > route.pattern.length
          && segmentsMatch(route.pattern, segments.slice(0, route.pattern.length));
      }
      return route.pattern.length === segments.length
        && segmentsMatch(route.pattern, segments);
    }
    if (ref.prefix) {
      // UI builds /prefix/<id>/... : need a backend pattern below the prefix.
      return route.pattern.length > segments.length
        && segmentsMatch(route.pattern.slice(0, segments.length), segments);
    }
    if (route.prefix) {
      return segments.length > route.pattern.length
        && segmentsMatch(route.pattern, segments.slice(0, route.pattern.length));
    }
    return route.pattern.length === segments.length
      && segmentsMatch(route.pattern, segments);
  });
}

function findUnrouted(uiSources, mainSource, economySource) {
  const routes = [...extractMainRoutes(mainSource), ...extractEconomyRoutes(economySource)];
  const unrouted = [];
  for (const { file, source } of uiSources) {
    for (const ref of extractUiReferences(source, file)) {
      if (!isRouted(ref, routes)) unrouted.push(ref);
    }
  }
  return { routes, unrouted };
}

// Method + full-shape violations for every recognisable UI request call.
// kind 'method': the path is routed, but not for the UI's HTTP method.
// kind 'unrouted': no backend pattern matches the path shape at all
// (covers a mistyped suffix after a dynamic segment).
function findContractViolations(uiSources, mainSource, economySource) {
  const routes = [...extractMainRoutes(mainSource), ...extractEconomyRoutes(economySource)];
  const calls = uiSources.flatMap(({ file, source }) => extractUiCalls(source, file));
  const violations = [];
  for (const call of calls) {
    if (isRouted(call, routes)) continue;
    if (isRouted(call, routes, { ignoreMethod: true })) {
      const segments = call.segments;
      const allowed = [...new Set(routes
        .filter((route) => isRouted(call, [route], { ignoreMethod: true }))
        .map((route) => route.method || 'ANY'))];
      violations.push({ ...call, segments, kind: 'method', allowed });
    } else {
      violations.push({ ...call, kind: 'unrouted', allowed: [] });
    }
  }
  return { routes, calls, violations };
}

// --- unit tests for the checker itself ------------------------------------

test('extracts exact, query, concatenated-prefix and template-prefix UI refs', () => {
  const refs = extractUiReferences([
    'api("/api/status");',
    'api("/api/storage/get?file_id=" + id);',
    'post("/api/founder/submissions/" + id + "/approve", {});',
    'post(`/api/founder/store/orders/${id}/resolve`, {});',
    "fetch(base + '/api/i18n/messages?locale=' + code);",
    'panel("<div>$ GET /api/status</div>");' // prose mention, not a request
  ].join('\n'), 'synthetic.js');
  assert.deepEqual(refs.map((r) => [r.path, r.prefix]), [
    ['/api/status', false],
    ['/api/storage/get', false],
    ['/api/founder/submissions/', true],
    ['/api/founder/store/orders/', true],
    ['/api/i18n/messages', false]
  ]);
});

test('main.rs delegation prefixes do not count as routes', () => {
  const main = [
    '"/api/status" => ok(),',
    '_ if path.starts_with("/api/users/") && method == "GET" => ok(),',
    '_ if path.starts_with("/api/founder") || path == "/api/onecoin/price" => delegate()'
  ].join('\n');
  const routes = extractMainRoutes(main);
  assert.equal(isRouted({ path: '/api/status', prefix: false }, routes), true);
  assert.equal(isRouted({ path: '/api/users/alice', prefix: false }, routes), true);
  assert.equal(isRouted({ path: '/api/founder/overview', prefix: false }, routes), false);
  // Delegated to economy_api: only its segment tuple (with method) counts.
  assert.equal(isRouted({ path: '/api/onecoin/price', prefix: false }, routes), false);
  const economy = extractEconomyRoutes('("GET", ["api", "onecoin", "price"]) => {}');
  assert.equal(isRouted({ path: '/api/onecoin/price', prefix: false }, economy), true);
});

test('economy segment tuples match with path parameters', () => {
  const routes = extractEconomyRoutes(
    '("POST", ["api", "founder", "submissions", id, "approve"]) => {}'
  );
  assert.equal(isRouted({ path: '/api/founder/submissions/', prefix: true }, routes), true);
  assert.equal(isRouted({ path: '/api/founder/suggestions/', prefix: true }, routes), false);
});

test('extracts method and full path shape from UI request calls', () => {
  const calls = extractUiCalls([
    'get("/api/founder/overview");',
    'post("/api/founder/submissions/" + id + "/approve", {});',
    'post(`/api/founder/store/orders/${id}/resolve`, {});',
    'api("/api/status");',
    'api("/api/connect?address=" + encodeURIComponent(a), {method:"POST"});',
    'get("/api/awenetwork/tasks" + (q() ? "?" + q() : ""));',
    "fetch(apiBase() + '/api/i18n/messages?locale=' + code, {headers:{}});",
    'const get = async p => fetch(base() + p);', // helper definition, no /api
    'navigator.credentials.get({publicKey:{}});' // not the helper
  ].join('\n'), 'synthetic.js');
  assert.deepEqual(calls.map((c) => [c.method, c.path]), [
    ['GET', '/api/founder/overview'],
    ['POST', '/api/founder/submissions/*/approve'],
    ['POST', '/api/founder/store/orders/*/resolve'],
    ['GET', '/api/status'],
    ['POST', '/api/connect'],
    ['GET', '/api/awenetwork/tasks'],
    ['GET', '/api/i18n/messages']
  ]);
});

test('method mismatch and mistyped suffix are contract violations', () => {
  const main = [
    '"/api/status" if method == "GET" => ok(),',
    '"/api/health" => ok(),', // unguarded: any method
    '"/api/network/control" | "/api/network/topology" if method == "GET" => ok(),',
    '"/api/storage/put" if method == "POST" => ok()'
  ].join('\n');
  const economy = '("POST", ["api", "founder", "submissions", id, "approve"]) => {}';
  const ui = [{
    file: 'synthetic.js',
    source: [
      'get("/api/status");', // ok
      'post("/api/status", {});', // method mismatch: GET only
      'post("/api/health", {});', // ok: unguarded arm
      'get("/api/network/topology");', // ok: shared multi-path arm
      'post("/api/founder/submissions/" + id + "/approve", {});', // ok
      'get("/api/founder/submissions/" + id + "/approve");', // method mismatch
      'post("/api/founder/submissions/" + id + "/approv", {});' // bad suffix
    ].join('\n')
  }];
  const { violations } = findContractViolations(ui, main, economy);
  assert.deepEqual(violations.map((v) => [v.method, v.path, v.kind, v.allowed]), [
    ['POST', '/api/status', 'method', ['GET']],
    ['GET', '/api/founder/submissions/*/approve', 'method', ['POST']],
    ['POST', '/api/founder/submissions/*/approv', 'unrouted', []]
  ]);
});

// --- the contract over the real tree ---------------------------------------

function realTree() {
  const uiSources = fs.readdirSync(uiDir)
    .filter((name) => name.endsWith('.js'))
    .map((name) => ({ file: name, source: fs.readFileSync(path.join(uiDir, name), 'utf8') }));
  assert.ok(uiSources.length > 0, 'UI sources must exist');
  return {
    uiSources,
    mainSource: fs.readFileSync(path.join(nodeSrc, 'main.rs'), 'utf8'),
    economySource: fs.readFileSync(path.join(nodeSrc, 'economy_api.rs'), 'utf8')
  };
}

test('every UI /api endpoint is routed by the node backend', () => {
  const { uiSources, mainSource, economySource } = realTree();
  const { routes, unrouted } = findUnrouted(uiSources, mainSource, economySource);
  assert.ok(routes.length > 0, 'backend routes must be found');

  const refs = uiSources.flatMap(({ file, source }) => extractUiReferences(source, file));
  assert.ok(refs.length > 0, 'UI endpoint references must be found');

  assert.deepEqual(
    unrouted.map((r) => `${r.file}: ${r.path}${r.prefix ? ' (prefix)' : ''}`),
    [],
    'UI references endpoints the backend does not route'
  );
});

test('every UI request call agrees with the backend on method and path shape', () => {
  const { uiSources, mainSource, economySource } = realTree();
  const { calls, violations } = findContractViolations(uiSources, mainSource, economySource);

  // Extraction must not be vacuous: both methods occur in the real UI,
  // and every recognised call has a statically known method.
  assert.ok(calls.some((c) => c.method === 'GET'), 'GET calls must be found');
  assert.ok(calls.some((c) => c.method === 'POST'), 'POST calls must be found');
  assert.deepEqual(
    calls.filter((c) => !c.method).map((c) => `${c.file}: ${c.path}`),
    [],
    'UI request calls with a non-literal method need a conscious contract update'
  );

  assert.deepEqual(
    violations.map((v) => (v.kind === 'method'
      ? `${v.file}: ${v.method} ${v.path} (backend allows ${v.allowed.join(', ')})`
      : `${v.file}: ${v.method} ${v.path} (no backend route for this shape)`)),
    [],
    'UI request calls disagree with backend routes'
  );
});
