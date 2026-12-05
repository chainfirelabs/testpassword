const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
function element() {
  return {children: [], value: 'plaintext', classList: {toggle() {}}, addEventListener() {},
    append(...children) {this.children.push(...children);},
    appendChild(child) {this.children.push(child);}, textContent: ''};
}
const elements = new Map();
const context = vm.createContext({document: {
  getElementById(id) {if (!elements.has(id)) elements.set(id, element()); return elements.get(id);},
  createElement: element,
}});
vm.runInContext(fs.readFileSync('src/api/static/app.js', 'utf8'), context);
const good = {format: 'sha1', hash: 'A'.repeat(40), pwned: false, count: 0, data_loaded: true, data_complete: true};
assert(context.validResult(good, 'sha1'));
for (const change of [{count: '<script>'}, {pwned: 'false'}, {data_complete: undefined}, {hash: 'bad'}, {count: -1}]) {
  assert(!context.validResult({...good, ...change}, 'sha1'));
}
assert.equal(context.resultCard(good).children[0].children[1].textContent, 'NOT PWNED');
assert.equal(context.resultCard({...good, data_complete: false}).children[0].children[1].textContent, 'INCONCLUSIVE');
assert.equal(context.resultCard({...good, pwned: true, count: 1, data_complete: false}).children[0].children[1].textContent, 'PWNED');
context.renderResults({}, ['sha1']);
assert.match(elements.get('results').children[0].textContent, /INCONCLUSIVE/);

// Only formats with data on the server are offered and requested.
(async () => {
  const mode = elements.get('mode');
  const removed = [];
  mode.options = ['plaintext', 'sha1', 'ntlm'].map((value) => ({value, remove() { removed.push(value); }}));
  mode.value = 'ntlm';
  context.setAvailable(['sha1']);
  assert.deepEqual(removed, ['ntlm']);
  assert.equal(mode.value, 'plaintext');
  assert.equal(elements.get('check-btn').disabled, false);

  const requests = [];
  context.AbortSignal = {timeout() { return undefined; }};
  context.fetch = async (url, options) => {
    requests.push({url, body: JSON.parse(options.body)});
    return {ok: true, json: async () => ({results: {sha1: good}})};
  };
  elements.get('value').value = 'hunter2';
  elements.get('results').children = []; // the fake element ignores innerHTML = ''
  await context.onCheck({preventDefault() {}});
  assert.equal(requests[0].url, '/check');
  assert.deepEqual(requests[0].body.formats, ['sha1']);
  assert.equal(elements.get('results').children.length, 1);
  assert.equal(elements.get('results').children[0].children[0].children[0].textContent, 'sha1');

  context.setAvailable([]);
  assert.equal(elements.get('check-btn').disabled, true);
  assert.equal(elements.get('value').disabled, true);
  assert.match(elements.get('status').textContent, /No breach data/);
  console.log('Web result validation, inconclusive rendering and format availability passed');
})().catch((err) => { console.error(err); process.exit(1); });
