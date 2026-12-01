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

  const probe = () => spawnSync(process.execPath, [
    '--no-global-search-paths', '-e', 'console.log(require("./index.js").abiVersion())',
  ], { cwd: dir, encoding: 'utf8' });
  const failed = probe();
  assert.equal(failed.status, 1);
  // Native loader messages differ across Windows, macOS and Linux.
  assert.throws(() => require(addon), (error) => failed.stderr.includes(error.message));
  const missing = /Cannot find module '(secretspec-[\w-]+)'/.exec(failed.stderr);
  assert.ok(missing, failed.stderr);

  const fallback = path.join(dir, 'node_modules', missing[1]);
  fs.mkdirSync(fallback, { recursive: true });
  fs.writeFileSync(path.join(fallback, 'index.js'), 'exports.abiVersion = () => "fixture";');
  const loaded = probe();
  assert.equal(loaded.status, 0, loaded.stderr);
  assert.equal(loaded.stdout.trim(), 'fixture');
});
