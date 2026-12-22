#!/usr/bin/env node
// Check the actual downloaded release against the registry and its manifest.
// Only use registry keys for filenames. Never follow paths supplied by a manifest.
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { gunzipSync } = require('node:zlib');
const { createHash } = require('node:crypto');
const { loadRegistry, datasetsFor, validateHeaders, readHeader, countDataRows } = require('./cms-archive');

function verify(dir, source, key) {
  const configs = datasetsFor(loadRegistry(), source);
  assert(configs.length && /^\d{4}-\d{2}-\d{2}$/.test(key), 'Unknown source or date');
  const manifest = JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
  assert.equal(manifest.source, source);
  assert.equal(manifest.releaseKey, key);
  assert.equal(manifest.status, 'complete');
  assert.equal(manifest.datasetCount, configs.length);
  assert.equal(manifest.expectedDatasetCount, configs.length);
  assert.deepEqual(Object.keys(manifest.files).sort(), configs.map(c => c.logicalKey).sort());
  for (const cfg of configs) {
    const name = cfg.logicalKey;
    const meta = manifest.files[name];
    assert.equal(meta.logicalKey, name);
    assert.equal(meta.source, source);
    if (cfg.datasetId) assert.equal(meta.datasetId, cfg.datasetId);
    else assert.match(meta.title, new RegExp(cfg.titlePattern));
    const gz = fs.readFileSync(path.join(dir, name + '.csv.gz'));
    assert.equal(gz.length, meta.gzipBytes, name + ' compressed length');
    const raw = gunzipSync(gz, { maxOutputLength: 256 * 1024 * 1024 });
    assert.equal(raw.length, meta.rawBytes, name + ' raw length');
    assert.equal(createHash('sha256').update(raw).digest('hex'), meta.sha256Raw, name + ' checksum');
    const text = raw.toString('utf8');
    const headers = readHeader(text);
    assert.deepEqual(headers, meta.headers);
    assert(validateHeaders(cfg, headers).ok, name + ' schema mismatch');
    assert(meta.rowCount > 0 && countDataRows(text) === meta.rowCount, name + ' row count');
  }
  return configs.length;
}

if (require.main === module) {
  const [dir, source, key] = process.argv.slice(2);
  console.log('Verified', verify(dir, source, key), 'datasets for', source, key);
}
module.exports = { verify };
