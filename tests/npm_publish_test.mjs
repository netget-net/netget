import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const publisher = fileURLToPath(new URL('../scripts/npm/release-packages.mjs', import.meta.url));
const preparer = fileURLToPath(new URL('../scripts/npm/prepare-packages.mjs', import.meta.url));
const template = fileURLToPath(new URL('../npm/netget/', import.meta.url));
const scratch = fileURLToPath(new URL('../tmp/', import.meta.url));
const manifest = JSON.parse(fs.readFileSync(new URL('../npm/netget/package.json', import.meta.url), 'utf8'));
const launcher = manifest.name;
const names = [...Object.keys(manifest.optionalDependencies).sort(), launcher];
const version = '8.9.10';

const fakeNpm = `#!/usr/bin/env node
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const { devNull } = require('node:os');
const path = require('node:path');
const stateFile = process.env.NETGET_NPM_TEST_STATE;
const state = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
const [command, target, ...args] = process.argv.slice(2);
if (command === 'view') {
  assert.deepEqual(args, ['name', 'version', 'dist.integrity', '--json', '--prefer-online',
    '--registry', 'https://registry.npmjs.org', '--userconfig', devNull]);
  assert.equal(process.env.NODE_AUTH_TOKEN, undefined);
  const [name, version] = target.split('@').slice(1);
  if (state.lookupError === target) {
    console.log(JSON.stringify({ error: state.error }));
    process.exit(1);
  }
  if (!Object.hasOwn(state.integrities, target)) {
    console.log(JSON.stringify({ error: { code: 'E404', summary: 'No match found for version ' + version } }));
    process.exit(1);
  }
  console.log(JSON.stringify({ name: '@' + name, version, 'dist.integrity': state.integrities[target] }));
} else if (command === 'publish') {
  assert.deepEqual(args, ['--provenance', '--access', 'public', '--registry', 'https://registry.npmjs.org']);
  assert.equal(process.env.NODE_AUTH_TOKEN, 'fake-publish-token');
  const bytes = fs.readFileSync(target);
  const spec = bytes.toString();
  assert.equal(path.basename(target), spec.slice(1).replace('/', '-').replace('@', '-') + '.tgz');
  assert.equal(state.integrities[spec], undefined, 'npm does not accept an already published version');
  state.integrities[spec] = 'sha512-' + createHash('sha512').update(bytes).digest('base64');
  state.published.push(spec);
  fs.writeFileSync(stateFile, JSON.stringify(state));
  if (state.interruptAfter === spec) process.exit(1);
} else {
  throw new Error('unexpected npm command ' + command);
}
`;

function scratchDirectory(t, prefix) {
  fs.mkdirSync(scratch, { recursive: true });
  const root = fs.mkdtempSync(path.join(scratch, prefix));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function fixture(t, initial = {}) {
  const root = scratchDirectory(t, 'npm-publish-test-');
  const bin = path.join(root, 'bin');
  const stateFile = path.join(root, 'state.json');
  fs.mkdirSync(bin);
  fs.writeFileSync(path.join(bin, 'npm'), fakeNpm, { mode: 0o755 });
  fs.writeFileSync(stateFile, JSON.stringify({ integrities: {}, published: [], ...initial }));
  for (const name of names) {
    const filename = `${name.slice(1).replace('/', '-')}-${version}.tgz`;
    fs.writeFileSync(path.join(root, filename), `${name}@${version}`);
  }
  return {
    run() {
      return spawnSync(process.execPath, [publisher, 'publish', version, root], {
        encoding: 'utf8',
        env: {
          ...process.env,
          PATH: [bin, process.env.PATH].join(path.delimiter),
          NODE_AUTH_TOKEN: 'fake-publish-token',
          NETGET_NPM_TEST_STATE: stateFile,
        },
      });
    },
    published() {
      return JSON.parse(fs.readFileSync(stateFile, 'utf8')).published;
    },
  };
}

const expected = names.map(name => `${name}@${version}`);

test('offline npm pack archives the generated launcher and every platform payload', t => {
  const root = scratchDirectory(t, 'npm-pack-test-');
  const localPreparer = path.join(root, 'scripts', 'npm', 'prepare-packages.mjs');
  fs.mkdirSync(path.dirname(localPreparer), { recursive: true });
  fs.copyFileSync(preparer, localPreparer);
  fs.cpSync(template, path.join(root, 'npm', 'netget'), { recursive: true });

  const binaries = path.join(root, 'binaries');
  const tarballs = path.join(root, 'tarballs');
  const payloads = new Map();
  for (const name of names.slice(0, -1)) {
    const platform = name.slice('@smotana/netget-'.length);
    const binary = platform.startsWith('win32') ? 'netget.exe' : 'netget';
    const directory = path.join(binaries, platform);
    const contents = Buffer.from(`binary fixture for ${platform}\n`);
    fs.mkdirSync(directory, { recursive: true });
    fs.writeFileSync(path.join(directory, binary), contents);
    payloads.set(name, { binary, contents });
  }

  function run(command, args, options = {}) {
    const result = spawnSync(command, args, options);
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr?.toString());
    return result.stdout;
  }

  run(process.execPath, [localPreparer, version, '--binaries', binaries]);
  run(process.execPath, [publisher, 'pack', version, path.join(root, 'dist', 'npm'), tarballs], {
    env: {
      ...process.env,
      NODE_AUTH_TOKEN: '',
      npm_config_offline: 'true',
      npm_config_cache: path.join(root, 'npm-cache'),
      npm_config_userconfig: path.join(root, 'user.npmrc'),
      npm_config_globalconfig: path.join(root, 'global.npmrc'),
    },
  });
  assert.equal(fs.readdirSync(tarballs).length, names.length);

  for (const name of names) {
    const archive = path.join(tarballs, `${name.slice(1).replace('/', '-')}-${version}.tgz`);
    const extract = file => run('tar', ['-xOzf', archive, `package/${file}`]);
    const pkg = JSON.parse(extract('package.json'));
    assert.equal(pkg.name, name);
    assert.equal(pkg.version, version);
    if (name === launcher) {
      assert.deepEqual(pkg.optionalDependencies, Object.fromEntries([...payloads.keys()].map(
        dependency => [dependency, version],
      )));
      assert.deepEqual(extract(pkg.bin.netget), fs.readFileSync(path.join(template, manifest.bin.netget)));
    } else {
      const { binary, contents } = payloads.get(name);
      assert.deepEqual(extract(`bin/${binary}`), contents);
    }
  }
});

test('first publication uses every archived tarball with the launcher last', t => {
  const registry = fixture(t);
  const result = registry.run();
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(registry.published(), expected);
});

test('retry skips an already uploaded tarball only when its integrity matches', t => {
  const registry = fixture(t, { interruptAfter: expected[0] });
  const interrupted = registry.run();
  assert.equal(interrupted.status, 1, interrupted.stderr);
  assert.deepEqual(registry.published(), [expected[0]]);

  const resumed = registry.run();
  assert.equal(resumed.status, 0, resumed.stderr);
  assert.match(resumed.stdout, /Already published with matching integrity/);
  assert.deepEqual(registry.published(), expected);
});

test('the explicit public registry response for an absent package permits its first publish', t => {
  const registry = fixture(t, {
    lookupError: expected[0],
    error: {
      code: 'E404',
      summary: `Not Found - GET https://registry.npmjs.org/${names[0].replace('/', '%2f')} - Not found`,
    },
  });
  const result = registry.run();
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(registry.published(), expected);
});

test('different bytes at an exact version stop publication before any writes', t => {
  const different = createHash('sha512').update('different tarball bytes').digest('base64');
  const registry = fixture(t, { integrities: { [`${launcher}@${version}`]: `sha512-${different}` } });
  const result = registry.run();
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stderr, /Registry integrity mismatch/);
  assert.deepEqual(registry.published(), []);
});

test('an exact version without integrity metadata blocks publication', t => {
  const registry = fixture(t, { integrities: { [`${launcher}@${version}`]: null } });
  const result = registry.run();
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stderr, /missing the exact version or dist\.integrity/);
  assert.deepEqual(registry.published(), []);
});

test('authorization, transport and ambiguous registry 404s block publication', t => {
  for (const error of [
    { code: 'E401', summary: 'Unable to authenticate' },
    { code: 'ECONNRESET', summary: 'socket hang up' },
    { code: 'E404', summary: 'Not Found' },
    { code: 'E404', summary: 'Not Found - GET https://registry.npmjs.org/@smotana%2fother - Not found' },
  ]) {
    const registry = fixture(t, { lookupError: expected.at(-1), error });
    const result = registry.run();
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, /Looking up .* failed/);
    assert.deepEqual(registry.published(), []);
  }
});
