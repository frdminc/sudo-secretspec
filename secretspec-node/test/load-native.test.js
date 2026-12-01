'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

test('reports both addon load failures and still accepts a working platform package', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secretspec-loader-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.copyFileSync(path.join(__dirname, '..', 'index.js'), path.join(dir, 'index.js'));
  const addon = path.join(dir, 'secretspec.node');
  fs.writeFileSync(addon, 'invalid test binary');

  const probe = (script) => spawnSync(process.execPath, [
    '--no-global-search-paths', '-e', script,
  ], { cwd: dir, encoding: 'utf8' });
  // Resolve both loads from the same file. Windows can spell a temp path
  // differently in the parent, and native error messages may span lines.
  const failed = probe(`
    const load = require('node:module').createRequire(require.resolve('./index.js'));
    function loadError(modulePath) {
      try { load(modulePath); } catch (error) { return error.message; }
      throw new Error('Expected load to fail: ' + modulePath);
    }
    console.log(JSON.stringify([loadError('./secretspec.node'), loadError('./index.js')]));
  `);
  assert.equal(failed.status, 0, failed.stderr);
  const [nativeError, sdkError] = JSON.parse(failed.stdout);
  assert.ok(nativeError && sdkError.includes(nativeError), sdkError);
  const missing = /Cannot find module '(secretspec-[\w-]+)'/.exec(sdkError);
  assert.ok(missing, sdkError);

  const fallback = path.join(dir, 'node_modules', missing[1]);
  fs.mkdirSync(fallback, { recursive: true });
  fs.writeFileSync(path.join(fallback, 'index.js'), 'exports.abiVersion = () => "fixture";');
  const loaded = probe('console.log(require("./index.js").abiVersion())');
  assert.equal(loaded.status, 0, loaded.stderr);
  assert.equal(loaded.stdout.trim(), 'fixture');
});
