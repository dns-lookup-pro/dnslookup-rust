#!/usr/bin/env node
// Sanity-checks spec/vectors/: every file parses, declares version 1, and has
// stable unique ids. Run it after editing any vector file or generator.

import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = join(dirname(fileURLToPath(import.meta.url)), '..', 'vectors');
const EXPECTED = ['domains.json', 'errors.json', 'helpers.json', 'ip.json', 'propagation.json', 'resolvers.json', 'values.json', 'wire.json'];

let failures = 0;
const fail = (msg) => { console.error(`  FAIL ${msg}`); failures++; };

const found = readdirSync(DIR).filter((f) => f.endsWith('.json')).sort();
for (const missing of EXPECTED.filter((f) => !found.includes(f))) fail(`${missing} is missing`);
for (const extra of found.filter((f) => !EXPECTED.includes(f))) fail(`${extra} is not listed in SPEC.md §9`);

/** Every array of objects carrying an `id` is a case list, wherever it is nested. */
function collectIds(node, path, out) {
  if (Array.isArray(node)) {
    if (node.length && node.every((e) => e && typeof e === 'object' && typeof e.id === 'string')) {
      out.push([path, node.map((e) => e.id)]);
      return;
    }
    node.forEach((e, i) => collectIds(e, `${path}[${i}]`, out));
    return;
  }
  if (node && typeof node === 'object') {
    for (const [k, v] of Object.entries(node)) collectIds(v, `${path}.${k}`, out);
  }
}

let total = 0;
for (const file of found) {
  let doc;
  try {
    doc = JSON.parse(readFileSync(join(DIR, file), 'utf8'));
  } catch (e) {
    fail(`${file} does not parse: ${e.message}`);
    continue;
  }
  if (doc.version !== 1) fail(`${file} declares version ${doc.version}, expected 1`);
  if (typeof doc.description !== 'string' || !doc.description) fail(`${file} has no description`);

  const lists = [];
  collectIds(doc, file, lists);
  if (!lists.length) fail(`${file} contains no case list`);
  for (const [path, ids] of lists) {
    const dupes = ids.filter((id, i) => ids.indexOf(id) !== i);
    if (dupes.length) fail(`${path} has duplicate ids: ${[...new Set(dupes)].join(', ')}`);
    total += ids.length;
    console.log(`  ${String(ids.length).padStart(3)} ${path}`);
  }
}

console.log(failures ? `\n${failures} problem(s)` : `\nOK — ${total} cases across ${found.length} files`);
process.exit(failures ? 1 : 0);
