// Supply-chain rules for .github/workflows. Run: node --test scripts/workflow-pins.test.mjs
// - Every remote action is pinned to a full 40-hex commit SHA (tags are mutable).
// - release.yml (contents: write + id-token: write) does not keep the token in .git/config.
// - release.yml does not run actions that fetch tools from a moving branch at run time;
//   syft is installed from a fixed version with a fixed sha256, like GoReleaser.
// - Dependabot watches the github-actions ecosystem so the pins get update PRs.
// - `go run` / `go install` in a workflow name a fixed tool version (vX.Y.Z), never @latest
//   or a branch, so CI does not run whatever upstream released since the last change.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const workflowDir = join(root, '.github', 'workflows');
const workflowFiles = readdirSync(workflowDir).filter((f) => /\.ya?ml$/.test(f)).sort();
const read = (f) => readFileSync(join(workflowDir, f), 'utf8');
const usesLine = /^(\s*)(?:-\s+)?uses:\s*["']?([^\s"'#]+)["']?/;

function usesEntries(text) {
  const out = [];
  text.split(/\r?\n/).forEach((line, i) => {
    const m = line.match(usesLine);
    if (m) out.push({ ref: m[2], line: i + 1 });
  });
  return out;
}

// Returns the lines of the step that contains line index i (0-based).
function stepLines(lines, i) {
  let start = i;
  while (start >= 0 && !/^\s*-\s/.test(lines[start])) start--;
  const indent = lines[start].match(/^(\s*)-/)[1].length;
  let end = start + 1;
  while (end < lines.length) {
    const l = lines[end];
    if (l.trim() !== '') {
      const ind = l.match(/^(\s*)/)[1].length;
      if (ind < indent || (ind === indent && /^\s*-\s/.test(l))) break;
      if (ind <= indent && !/^\s*-\s/.test(l)) break;
    }
    end++;
  }
  return lines.slice(start, end);
}

test('workflow files exist', () => {
  assert.ok(workflowFiles.includes('release.yml'), 'release.yml is missing');
});

for (const file of workflowFiles) {
  test(`${file}: every remote action is pinned to a full commit SHA`, () => {
    const bad = usesEntries(read(file))
      .filter(({ ref }) => !ref.startsWith('./') && !ref.startsWith('docker://'))
      .filter(({ ref }) => !/^[\w.-]+\/[\w.-]+(?:\/[\w./-]+)?@[0-9a-f]{40}$/.test(ref))
      .map(({ ref, line }) => `${file}:${line} ${ref}`);
    assert.deepEqual(bad, [], 'actions must be pinned by commit SHA');
  });
}

// Returns every package@version argument of `go run` / `go install` (comment lines skipped).
function goToolRefs(text) {
  const out = [];
  text.split(/\r?\n/).forEach((line, i) => {
    if (/^\s*#/.test(line)) return;
    const m = line.match(/\bgo\s+(?:run|install)\s+(.*)$/);
    if (!m) return;
    for (const arg of m[1].split(/\s+/)) {
      const at = arg.lastIndexOf('@');
      if (at > 0 && !arg.startsWith('-')) out.push({ ref: arg, version: arg.slice(at + 1), line: i + 1 });
    }
  });
  return out;
}

const fixedGoVersion = /^v\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$/;

test('goToolRefs finds go run / go install versions, including @latest', () => {
  const sample = [
    '      - run: go run golang.org/x/vuln/cmd/govulncheck@latest ./...',
    '        run: go install example.com/tool/cmd/tool@v1.2.3',
    '        run: go run ./cmd/local -flag=a@b',
    '        # go run example.com/commented@latest',
  ].join('\n');
  assert.deepEqual(
    goToolRefs(sample).map(({ ref, version, line }) => [ref, version, line]),
    [
      ['golang.org/x/vuln/cmd/govulncheck@latest', 'latest', 1],
      ['example.com/tool/cmd/tool@v1.2.3', 'v1.2.3', 2],
    ],
  );
  assert.equal(fixedGoVersion.test('latest'), false);
  assert.equal(fixedGoVersion.test('master'), false);
  assert.equal(fixedGoVersion.test('v2.30.0'), true);
});

for (const file of workflowFiles) {
  test(`${file}: go run / go install name a fixed version, not @latest`, () => {
    const bad = goToolRefs(read(file))
      .filter(({ version }) => !fixedGoVersion.test(version))
      .map(({ ref, line }) => `${file}:${line} ${ref}`);
    assert.deepEqual(bad, [], 'go run / go install in workflows must name a vX.Y.Z version');
  });
}

test('release.yml: checkout does not persist the token in .git/config', () => {
  const lines = read('release.yml').split(/\r?\n/);
  const idx = lines.map((l, i) => [l, i]).filter(([l]) => /uses:\s*actions\/checkout@/.test(l)).map(([, i]) => i);
  assert.ok(idx.length > 0, 'release.yml has no checkout step');
  for (const i of idx) {
    const step = stepLines(lines, i).join('\n');
    assert.match(step, /^\s*persist-credentials:\s*false\s*$/m, `checkout at line ${i + 1} must set persist-credentials: false`);
  }
});

test('release.yml: syft comes from a fixed version and sha256, not a run-time install script', () => {
  const text = read('release.yml');
  assert.doesNotMatch(text, /anchore\/sbom-action/, 'download-syft fetches install.sh from a moving branch at run time');
  assert.match(text, /^\s*version=v\d+\.\d+\.\d+\s*$/m);
  assert.match(text, /syft_\$\{version#v\}_linux_amd64\.tar\.gz|syft_[0-9.]+_linux_amd64\.tar\.gz/);
  assert.match(text, /expected_sha256=[0-9a-f]{64}\b/, 'syft archive needs a fixed sha256');
});

test('dependabot watches github-actions', () => {
  const p = join(root, '.github', 'dependabot.yml');
  assert.ok(existsSync(p), '.github/dependabot.yml is missing');
  const text = readFileSync(p, 'utf8');
  assert.match(text, /^version:\s*2\s*$/m);
  assert.match(text, /package-ecosystem:\s*["']?github-actions["']?/);
});
