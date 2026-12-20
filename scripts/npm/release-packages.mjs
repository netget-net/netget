#!/usr/bin/env node

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { mkdir, readFile } from 'node:fs/promises';
import { devNull } from 'node:os';
import path from 'node:path';

const REGISTRY = 'https://registry.npmjs.org';

function npm(args, options = {}) {
  const result = spawnSync('npm', args, { encoding: 'utf8', ...options });
  if (result.error) throw result.error;
  return result;
}

function requireSuccess(result, operation) {
  if (result.status !== 0) {
    const detail = result.stderr?.trim() || result.stdout?.trim();
    throw new Error(`${operation} failed (${result.signal ?? result.status})${detail ? `: ${detail}` : ''}`);
  }
}

async function pack(packages, version, directory, output) {
  const launcher = packages.at(-1);
  const manifest = JSON.parse(await readFile(path.join(directory, launcher.directory, 'package.json'), 'utf8'));
  const deps = manifest.optionalDependencies ?? {};
  const platforms = packages.slice(0, -1);
  if (Object.keys(deps).length !== platforms.length || platforms.some(({ name }) => deps[name] !== version)) {
    throw new Error(`The launcher must depend on every platform package at ${version}`);
  }

  await mkdir(output, { recursive: true });
  for (const pkg of packages) {
    const result = npm(['pack', '.', '--offline', '--ignore-scripts', '--json', '--pack-destination', output], {
      cwd: path.join(directory, pkg.directory),
    });
    requireSuccess(result, `Packing ${pkg.name}`);
    const [packed] = JSON.parse(result.stdout);
    if (packed?.name !== pkg.name || packed.version !== version || packed.filename !== pkg.filename) {
      throw new Error(`Unexpected npm pack result for ${pkg.name}@${version}`);
    }
    console.log(`Packed ${pkg.filename}`);
  }
}

async function archiveIntegrity(file) {
  const hash = createHash('sha512');
  for await (const chunk of createReadStream(file)) hash.update(chunk);
  return `sha512-${hash.digest('base64')}`;
}

function registryIntegrity(name, version) {
  const spec = `${name}@${version}`;
  // These are public packages. The publishing token is only needed for npm publish.
  const env = { ...process.env };
  delete env.NODE_AUTH_TOKEN;
  const result = npm([
    'view', spec, 'name', 'version', 'dist.integrity', '--json', '--prefer-online',
    '--registry', REGISTRY, '--userconfig', devNull,
  ], { env });
  let metadata;
  try {
    metadata = JSON.parse(result.stdout);
  } catch {
    requireSuccess(result, `Looking up ${spec}`);
    throw new Error(`Invalid registry JSON for ${spec}`);
  }
  if (result.status !== 0 && metadata?.error?.code === 'E404') {
    // Accept npm's exact missing-version response or the public registry's missing-package
    // response for this package URL. Other 404s and malformed metadata block publication.
    const missingPackage = `Not Found - GET ${REGISTRY}/${name.replace('/', '%2f')} - Not found`;
    if (metadata.error.summary === `No match found for version ${version}` || metadata.error.summary === missingPackage) {
      return null;
    }
  }
  requireSuccess(result, `Looking up ${spec}`);
  const integrity = metadata?.['dist.integrity'];
  if (metadata?.name !== name || metadata.version !== version || typeof integrity !== 'string' || !integrity) {
    throw new Error(`Registry metadata for ${spec} is missing the exact version or dist.integrity`);
  }
  return integrity;
}

async function publish(packages, version, directory) {
  const pending = [];
  for (const { name, filename } of packages) {
    const archive = path.join(directory, filename);
    const expected = await archiveIntegrity(archive);
    const actual = registryIntegrity(name, version);
    if (actual === null) {
      pending.push(archive);
    } else if (actual !== expected) {
      throw new Error(`Registry integrity mismatch for ${name}@${version}: expected ${expected}, found ${actual}`);
    } else {
      console.log(`Already published with matching integrity: ${name}@${version}`);
    }
  }

  for (const archive of pending) {
    const result = npm(['publish', archive, '--provenance', '--access', 'public', '--registry', REGISTRY], {
      stdio: 'inherit',
    });
    requireSuccess(result, `Publishing ${path.basename(archive)}`);
  }
}

const [mode, version, directory, output, ...extra] = process.argv.slice(2);
if (!version || !/^\d+\.\d+\.\d+(-[\w.]+)?$/.test(version) || !directory || extra.length
    || !((mode === 'pack' && output) || (mode === 'publish' && !output))) {
  console.error('Usage: release-packages.mjs pack <version> <package-directory> <tarball-directory>');
  console.error('       release-packages.mjs publish <version> <tarball-directory>');
  process.exit(2);
}

try {
  const template = JSON.parse(await readFile(new URL('../../npm/netget/package.json', import.meta.url), 'utf8'));
  const packages = [...Object.keys(template.optionalDependencies).sort(), template.name].map(name => ({
    name,
    directory: name.split('/').at(-1),
    filename: `${name.slice(1).replace('/', '-')}-${version}.tgz`,
  }));
  if (mode === 'pack') {
    await pack(packages, version, path.resolve(directory), path.resolve(output));
  } else {
    await publish(packages, version, path.resolve(directory));
  }
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
