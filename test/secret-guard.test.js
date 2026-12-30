'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const guard = require('../secret-guard.js');

const cfg = guard.makeConfig();
const BIN = path.join(__dirname, '..', 'secret-guard.js');

/* --------------------------------------------------------------------------
 * findSecret (PostToolUse detection)
 * ------------------------------------------------------------------------ */

test('findSecret flags common secret shapes', () => {
  const cases = [
    ['DB_PASSWORD: "AbC123xyz9"', 'secret assignment (DB_PASSWORD)'],
    ['DB_PASSWORD=s3cr3tValue99', 'secret assignment (DB_PASSWORD)'],
    ['DATABASE_URL: "postgresql://postgres:AbC123xyz9@db:5432/app"', 'credential in URL'],
    ['password: "Xk9#mP2!qR7"', 'secret assignment (password)'],
    ['api_key: "sk-proj-abcdefghijklmnopqrstuvwxyz0123"', 'OpenAI/Anthropic key'],
    ['AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE', 'AWS access key id'],
    ['token: ghp_abcdefghijklmnopqrstuvwxyz0123456789', 'GitHub token'],
    ['Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123', 'Bearer token'],
    ['eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop', 'JWT'],
    ['Authorization: Basic dXNlcjpwYXNzd29yZA==', 'Basic auth header'],
    ['-----BEGIN OPENSSH PRIVATE KEY-----', 'private key'],
    ['const key = process.env.X || "AbC123xyz9AbC123xyz9";', 'hardcoded fallback secret'],
  ];
  for (const [line, expected] of cases) {
    assert.equal(guard.findSecret(line, cfg), expected, line);
  }
});

test('findSecret ignores placeholders, references and ordinary output', () => {
  const safe = [
    'password: "<RDS_PASSWORD>"',
    'DB_PASSWORD: "/prod/DB_PASSWORD"',
    'password: process.env.DB_PASS',
    'secretName: my-app-tls',
    'secretKeyRef:',
    'GITHUB_TOKEN: "/general/GITHUB_TOKEN"',
    'password: "GENERATED-PASSWORD"',
    'password: "sifre_buraya"',
    'DB_PASSWORD=sifre_buraya',
    'kubectl get pods -> 3/3 Running',
    'Ready 1/1 Running 0 5m',
    'value: "acme-web-assets"',
    '// password: "comment line is ignored"',
  ];
  for (const line of safe) {
    assert.equal(guard.findSecret(line, cfg), null, line);
  }
});

test('findSecret understands YAML env name/value pairs', () => {
  const leaked = 'env:\n  - name: DB_PASSWORD\n    value: "AbC123xyz9"\n';
  assert.equal(guard.findSecret(leaked, cfg), 'secret env value (DB_PASSWORD)');

  const reference = [
    'env:',
    '  - name: DB_PASSWORD',
    '    valueFrom:',
    '      secretKeyRef:',
    '        name: app-secret',
    '        key: DB_PASSWORD',
  ].join('\n');
  assert.equal(guard.findSecret(reference, cfg), null);

  const pathValue = 'env:\n  - name: SMTP_PASSWORD\n    value: "/prod/SMTP_PASSWORD"\n';
  assert.equal(guard.findSecret(pathValue, cfg), null);
});

test('findSecretsInText returns line numbers without values', () => {
  const text = ['line one', 'DB_PASSWORD: "AbC123xyz9"', 'line three'].join('\n');
  const hits = guard.findSecretsInText(text, cfg);
  assert.equal(hits.length, 1);
  assert.equal(hits[0].line, 2);
  assert.equal(hits[0].type, 'secret assignment (DB_PASSWORD)');
  assert.ok(!JSON.stringify(hits).includes('AbC123xyz9'));
});

test('config allowLinePatterns skips matching lines', () => {
  const custom = guard.makeConfig({ allowLinePatterns: ['fixture-[a-z]+'] });
  assert.equal(guard.findSecret('password: "AbC123xyz9" # fixture-line', custom), null);
  assert.equal(guard.findSecret('password: "AbC123xyz9"', custom), 'secret assignment (password)');
});

test('config extraSecretPatterns adds custom patterns', () => {
  const custom = guard.makeConfig({ extraSecretPatterns: ['INTERNAL-[0-9]{8}'] });
  assert.equal(guard.findSecret('ref INTERNAL-12345678', custom), 'custom secret pattern');
});

/* --------------------------------------------------------------------------
 * isSecretPath
 * ------------------------------------------------------------------------ */

test('isSecretPath flags secret-bearing files', () => {
  const secret = [
    '.env',
    '/srv/app/.env.production',
    '/home/u/.kube/config',
    '/home/u/.aws/credentials',
    '/home/u/.ssh/id_rsa',
    '/home/u/.ssh/id_ed25519',
    '/srv/app/cookies.txt',
    '/srv/app/secret.txt',
    '/srv/app/config/credentials.json',
    '/home/u/.dsh/.credentials.yaml',
    '/srv/tf/terraform.tfstate',
    '/srv/app/certs/server.key',
    '/srv/app/certs/ca.pem',
    '/srv/app/secrets/db.yaml',
  ];
  for (const p of secret) {
    assert.equal(guard.isSecretPath(p, '/', cfg), true, p);
  }
});

test('isSecretPath allows templates, charts and ordinary files', () => {
  const safe = [
    '.env.example',
    '/srv/app/.env.sample',
    '/srv/app/.env.template',
    '/srv/app/values.yaml',
    '/srv/chart/templates/secret.yaml',
    '/srv/app/config/services.php',
    '/srv/app/README.md',
    '/home/u/.ssh/id_rsa.pub',
    '/srv/app/secrets/README.md',
  ];
  for (const p of safe) {
    assert.equal(guard.isSecretPath(p, '/', cfg), false, p);
  }
});

test('isSecretPath resolves paths relative to cwd and honors allowPaths', () => {
  assert.equal(guard.isSecretPath('config/.env', '/repo', cfg), true);
  const custom = guard.makeConfig({ allowPaths: ['/repo/fixtures/'] });
  assert.equal(guard.isSecretPath('/repo/fixtures/.env', '/', custom), false);
});

/* --------------------------------------------------------------------------
 * checkBashCommand
 * ------------------------------------------------------------------------ */

test('checkBashCommand blocks secret-reading commands', () => {
  const blocked = [
    'kubectl -n prod get secret db -o yaml',
    'kubectl get secrets -A -o json',
    'kubectl describe secret db -n prod',
    'kubectl get secret db -o jsonpath={.data.password}',
    'kubectl config view --raw',
    'kubectl exec db-0 -n prod -- env',
    'kubectl exec db-0 -n prod -- printenv',
    'aws ssm get-parameter --name /x --with-decryption',
    'aws --profile prod --region eu-west-1 ssm get-parameters-by-path --path /x --with-decryption',
    'aws secretsmanager get-secret-value --secret-id x',
    'aws ecr get-login-password --region eu-west-1',
    'aws configure get aws_secret_access_key',
    'aws configure export-credentials',
    'aws sts get-session-token',
    'aws kms decrypt --ciphertext-blob fileb://x',
    'helm get values my-release',
    'helm get manifest my-release',
    'helm template chart -f values.yaml',
    'printenv',
    'cat .env',
    'cat ~/.aws/credentials',
    'cat ~/.kube/config',
    'base64 ~/.ssh/id_rsa',
  ];
  for (const cmd of blocked) {
    assert.notEqual(guard.checkBashCommand(cmd, cfg), null, cmd);
  }
});

test('checkBashCommand allows ordinary commands', () => {
  const allowed = [
    'kubectl get pods -n prod',
    'kubectl logs deploy/api -n prod',
    'kubectl exec db-0 -n prod -- ls -la',
    'aws ssm get-parameter --name /x --query Parameter.Value',
    'aws secretsmanager list-secrets',
    'aws kms list-keys',
    'helm list -A',
    'helm status my-release',
    'cat .env.example',
    'env FOO=bar npm test',
    'npm test',
    'git status',
  ];
  for (const cmd of allowed) {
    assert.equal(guard.checkBashCommand(cmd, cfg), null, cmd);
  }
});

/* --------------------------------------------------------------------------
 * preCheck / postCheck
 * ------------------------------------------------------------------------ */

test('preCheck denies secret file reads and secret commands', () => {
  const read = guard.preCheck({ tool_name: 'read', tool_input: { file_path: '/repo/.env' }, cwd: '/repo' }, cfg);
  assert.ok(read && read.reason.includes('Secret file access blocked'));
  assert.equal(read.target, '.env');

  const bash = guard.preCheck(
    { tool_name: 'bash', tool_input: { command: 'kubectl get secret db -o yaml' }, cwd: '/repo' },
    cfg,
  );
  assert.ok(bash && bash.reason.includes('kubectl secret read'));
  assert.equal(bash.target, 'kubectl');

  const patch = guard.preCheck(
    { tool_name: 'apply_patch', tool_input: { patch: '*** Begin Patch\n*** Update File: .env\n+FOO=1\n*** End Patch' }, cwd: '/repo' },
    cfg,
  );
  assert.ok(patch && patch.reason.includes('Secret file access blocked'));
});

test('preCheck allows normal tool calls', () => {
  assert.equal(guard.preCheck({ tool_name: 'read', tool_input: { file_path: '/repo/README.md' }, cwd: '/repo' }, cfg), null);
  assert.equal(guard.preCheck({ tool_name: 'bash', tool_input: { command: 'kubectl get pods' }, cwd: '/repo' }, cfg), null);
  assert.equal(guard.preCheck({ tool_name: 'bash', tool_input: { command: 'cat .env.example' }, cwd: '/repo' }, cfg), null);
});

test('postCheck blocks secret-bearing output and allows clean output', () => {
  const leaked = guard.postCheck(
    { tool_name: 'read', tool_response: 'DB_PASSWORD: "AbC123xyz9"' },
    cfg,
  );
  assert.ok(leaked);
  assert.ok(leaked.reason.includes('secret assignment (DB_PASSWORD)'));
  assert.ok(!leaked.reason.includes('AbC123xyz9'), 'the secret value must never be echoed back');

  const clean = guard.postCheck({ tool_name: 'read', tool_response: 'Ready 1/1 Running' }, cfg);
  assert.equal(clean, null);
});

/* --------------------------------------------------------------------------
 * Hook CLI output
 * ------------------------------------------------------------------------ */

test('CLI pre denies with a PreToolUse deny decision', () => {
  const payload = JSON.stringify({ tool_name: 'bash', tool_input: { command: 'printenv' }, cwd: '/repo' });
  const res = spawnSync(process.execPath, [BIN, 'pre'], { input: payload, encoding: 'utf8' });
  assert.equal(res.status, 0);
  const out = JSON.parse(res.stdout);
  assert.equal(out.hookSpecificOutput.hookEventName, 'PreToolUse');
  assert.equal(out.hookSpecificOutput.permissionDecision, 'deny');
  assert.ok(out.hookSpecificOutput.permissionDecisionReason.includes('env dump'));
});

test('CLI post blocks with a PostToolUse decision', () => {
  const payload = JSON.stringify({ tool_name: 'read', tool_response: 'password: "AbC123xyz9"' });
  const res = spawnSync(process.execPath, [BIN, 'post'], { input: payload, encoding: 'utf8' });
  assert.equal(res.status, 0);
  const out = JSON.parse(res.stdout);
  assert.equal(out.decision, 'block');
  assert.ok(out.reason.includes('secret assignment'));
});

test('CLI stays silent for allowed calls', () => {
  const payload = JSON.stringify({ tool_name: 'bash', tool_input: { command: 'ls -la' }, cwd: '/repo' });
  const res = spawnSync(process.execPath, [BIN, 'pre'], { input: payload, encoding: 'utf8' });
  assert.equal(res.status, 0);
  assert.equal(res.stdout, '');
});

test('CLI check reports findings with exit code 1', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secret-guard-'));
  try {
    const file = path.join(dir, 'sample.txt');
    fs.writeFileSync(file, ['ok line', 'DB_PASSWORD: "AbC123xyz9"', 'ok line'].join('\n'));
    const res = spawnSync(process.execPath, [BIN, 'check', file], { encoding: 'utf8' });
    assert.equal(res.status, 1);
    assert.match(res.stdout, new RegExp(`${path.basename(file)}:2: secret assignment \\(DB_PASSWORD\\)`));
    assert.ok(!res.stdout.includes('AbC123xyz9'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI check exits 0 for clean files', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secret-guard-'));
  try {
    const file = path.join(dir, 'clean.md');
    fs.writeFileSync(file, 'nothing to see here\npassword: "<placeholder>"\n');
    const res = spawnSync(process.execPath, [BIN, 'check', file], { encoding: 'utf8' });
    assert.equal(res.status, 0);
    assert.equal(res.stdout, '');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('audit log writes metadata only', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'secret-guard-'));
  try {
    const log = path.join(dir, 'audit.jsonl');
    const payload = JSON.stringify({ tool_name: 'bash', tool_input: { command: 'printenv' }, cwd: '/repo' });
    const res = spawnSync(process.execPath, [BIN, 'pre'], {
      input: payload,
      encoding: 'utf8',
      env: { ...process.env, SECRET_GUARD_LOG: log },
    });
    assert.equal(res.status, 0);
    const lines = fs.readFileSync(log, 'utf8').trim().split('\n');
    assert.equal(lines.length, 1);
    const entry = JSON.parse(lines[0]);
    assert.equal(entry.mode, 'pre');
    assert.equal(entry.tool, 'bash');
    assert.equal(entry.target, 'printenv');
    assert.ok(entry.ts);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
