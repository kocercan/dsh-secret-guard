# dsh-secret-guard

[![test](https://github.com/kocercan/dsh-secret-guard/actions/workflows/test.yml/badge.svg)](https://github.com/kocercan/dsh-secret-guard/actions/workflows/test.yml)

Hook-based secret guard for coding agents. It keeps `~/.aws/credentials`, `.env` files, Kubernetes secrets and other credentials out of the model's hands — both by **blocking access before the tool runs** and by **withholding secret-bearing tool output before it reaches the model**.

Zero dependencies, single Node.js file. Works as a command hook for:

- **DeepSeek Harness (`dsh`)** via the `@deepseek-ai/dsh-hooks-claude-code` bridge
- **Claude Code** (same `hooks` JSON format)

> This is a second line of defense, not a substitute for least-privilege IAM/RBAC. See [Limitations](#limitations).

---

## How it works

```
model calls a tool
        │
        ▼
 PreToolUse hook ──► secret-guard.js pre
        │            • file tool targeting a secret path?      → deny
        │            • shell command reading secrets?           → deny
        │            • otherwise                               → allow (silent)
        ▼
   tool executes
        │
        ▼
 PostToolUse hook ──► secret-guard.js post
                     • output looks like it contains a secret? → block (output withheld)
                     • otherwise                                → pass (silent)
```

The guard never prints, stores or logs secret **values**. Findings are reported by type only (e.g. `secret assignment (DB_PASSWORD)`), because the emitted hook message becomes part of the model's context.

### PreToolUse — what gets denied

**Secret files** (path checks apply to `read`/`edit`/`write`/`apply_patch`/`glob`/`grep` and any tool argument named `path`, `file`, `target`, …):

- `.env`, `.env.*` (templates `.example`/`.sample`/`.template`/`.dist` are allowed)
- `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.ppk`, `*.ovpn`, `*.kubeconfig`
- `id_rsa*`, `id_ed25519*` (public `.pub` allowed), `~/.ssh/id_*`
- `~/.kube/config`, `~/.aws/credentials`, `~/.docker/config.json`, `~/.dsh/.credentials.yaml`
- `credentials.*`, `.credentials.yaml`, `.netrc`, `.pgpass`, `.npmrc`, `cookies.txt`, `secret.txt`, `.htpasswd`
- `*.tfstate`, `.secrets/`, `secrets/*` (chart `templates/secret*.yaml` and README files are allowed)

**Shell commands:**

| Blocked | Label |
|---|---|
| `kubectl get/describe/edit secret…`, `kubectl … secret -o yaml/json` | kubectl secret read |
| `kubectl config view` | kubeconfig view |
| `kubectl exec … -- env` / `printenv` | kubectl exec env |
| `aws ssm get-parameter… --with-decryption` | SSM decrypt |
| `aws secretsmanager get-secret-value` | Secrets Manager read |
| `aws ecr get-login-password` | ECR login token |
| `aws configure get/export-credentials`, `aws sts get-session-token`, `aws kms decrypt` | AWS credential command |
| `helm get all/values/manifest/hooks/metadata`, `helm template` | helm secret render |
| `printenv`, `env` | env dump |
| `git show/log -p/diff` on `.env`, `secret*`, `credential*` | git secret history |
| any command argument resolving to a secret path (`cat ~/.aws/credentials`, `base64 ~/.ssh/id_rsa`, …) | secret file access |

`kubectl get pods`, `kubectl logs`, `kubectl exec -- ls`, `helm list`, `aws ssm get-parameter` without decryption, `cat .env.example`, etc. stay allowed.

### PostToolUse — what gets blocked

If any tool output (file read, command output, HTTP body, …) matches a secret pattern, the result is replaced with a short denial message and the original output never enters the model context. Detection is line-based:

| Type | Example shape |
|---|---|
| `secret assignment (KEY)` | `DB_PASSWORD: "…"`, `API_KEY=…`, `export TOKEN=…` (values that look random and are not placeholders/`$ENV`/`process.env.X`/SSM-style `/prod/KEY` paths) |
| `secret env value (KEY)` | YAML pairs: `- name: DB_PASSWORD` followed by `value: "…"` (literal, not `valueFrom.secretKeyRef`) |
| `credential in URL` | `postgresql://user:password@host/db`, `https://user:pass@host` |
| `private key` | `-----BEGIN … PRIVATE KEY-----` |
| `AWS access key id` | `AKIA…` / `ASIA…` |
| `GitHub token` | `ghp_…`, `gho_…`, `github_pat_…` |
| `GitLab token` | `glpat-…` |
| `Slack token` | `xoxb-…` |
| `Stripe key` | `sk_live_…`, `rk_test_…` |
| `OpenAI/Anthropic key` | `sk-…`, `sk-proj-…`, `sk-ant-…` |
| `Google API key` | `AIza…` |
| `HuggingFace token` | `hf_…` |
| `npm token` | `npm_…` |
| `PyPI token` | `pypi-…` |
| `SendGrid key` | `SG.…` |
| `Twilio API key` | `SK` + 32 hex |
| `DigitalOcean token` | `dop_v1_…` |
| `Discord webhook` | `discord.com/api/webhooks/…` |
| `JWT` | `eyJ….eyJ….…` |
| `Bearer token` / `Basic auth header` | `Authorization: Bearer …` / `Basic …` |
| `hardcoded fallback secret` | `process.env.X \|\| "literal"` / `?? 'literal'` |

False positives are reduced by skipping comments, placeholders (`<…>`, `GENERATED-PASSWORD`, `sifre_buraya`, …), env-var references, property access, SSM-style paths and `secretName:`/`secretKeyRef:` lines.

---

## Install

### DeepSeek Harness (`dsh`)

```sh
git clone https://github.com/kocercan/dsh-secret-guard.git
cd dsh-secret-guard
./install.sh            # default profile: web
# ./install.sh headless # or any other profile name you use
```

`install.sh`:

1. copies `secret-guard.js` and `hooks.json` to `~/.dsh/` (node path resolved to an absolute path),
2. installs the hook bridge into the profile: `dsh plugin --profile <name> add @deepseek-ai/dsh-hooks-claude-code` (requires `pnpm` on `PATH`),
3. appends an `insert` entry (`hooks-secret-guard`) to `~/.dsh/profiles/<name>/cordis.patch.yml` if it is not already there.

Restart dsh after installing. Verify with:

```sh
echo '{"tool_name":"bash","tool_input":{"command":"printenv"},"cwd":"."}' \
  | node ~/.dsh/secret-guard.js pre
# → {"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny",…}}
```

Run `./install.sh` once per profile you use (`web`, `headless`, …).

### Claude Code

```sh
mkdir -p ~/.claude/hooks
cp secret-guard.js ~/.claude/hooks/secret-guard.js
```

Merge `examples/claude-settings.json` into `~/.claude/settings.json` (the `hooks` key with `PreToolUse` and `PostToolUse` entries). That file uses `node "$HOME/.claude/hooks/secret-guard.js" pre|post`.

---

## Configuration

Optional. Create `~/.dsh/secret-guard.config.json` (or point `SECRET_GUARD_CONFIG` at any file):

```json
{
  "extraDenyPaths": ["terraform\\.tfvars$", "/opt/vault/"],
  "allowPaths": ["/repo/test/fixtures/"],
  "extraSecretPatterns": ["ACME-[A-Z0-9]{24}"],
  "allowLinePatterns": ["// secret-guard-ignore"],
  "extraDeniedCommands": ["vault\\s+read"],
  "logFile": "~/.dsh/secret-guard-audit.jsonl"
}
```

| Key | Default | Meaning |
|---|---|---|
| `disabled` | `false` | Turn every check off |
| `preToolUse` | `true` | Enable PreToolUse checks |
| `postToolUse` | `true` | Enable PostToolUse output checks |
| `extraDenyPaths` | `[]` | Extra path deny regexes (matched against the resolved absolute path) |
| `allowPaths` | `[]` | Path allow regexes, evaluated before all deny rules |
| `extraSecretPatterns` | `[]` | Extra per-line regexes; a match reports `custom secret pattern` |
| `allowLinePatterns` | `[]` | Lines matching one of these are skipped (suppression comments) |
| `extraDeniedCommands` | `[]` | Extra shell command deny regexes |
| `logFile` | `null` | Audit log path (JSONL) |

Environment variables:

| Variable | Effect |
|---|---|
| `SECRET_GUARD_CONFIG` | Path to the JSON config |
| `SECRET_GUARD_LOG` | Audit log path (JSONL, metadata only: timestamp, mode, tool, reason, target basename) |
| `SECRET_GUARD_DISABLE=1` | All hooks become no-ops |

An example config with common additions (Terraform variables, Vault CLI, suppression comment) lives in [`examples/secret-guard.config.json`](examples/secret-guard.config.json).

---

## CLI

```sh
secret-guard.js pre                  # PreToolUse hook (payload JSON on stdin)
secret-guard.js post                 # PostToolUse hook (payload JSON on stdin)
secret-guard.js check <path>...      # scan files/directories; prints path:line: type
secret-guard.js --version
secret-guard.js --help
```

`check` is handy as a pre-commit or CI step and never prints values:

```sh
$ node secret-guard.js check ./config
./config/app.env:2: secret assignment (DB_PASSWORD)
secret-guard: scanned 12 file(s), 1 finding(s)
$ echo $?
1
```

Skips `.git`, `node_modules`, `vendor`, `.venv`, `dist`, `build`, `.next`, `coverage` and files larger than 2 MiB.

---

## Limitations

Hook checks are heuristic. They stop the common ways secrets leak into an agent session, but they are not a sandbox:

- **Regex, not execution analysis.** A bespoke script that reads secrets through an SDK and prints them in an unusual format can pass PreToolUse. PostToolUse still inspects its output for known patterns.
- **Shell parsing is shallow.** Commands wrapped in odd quoting, aliases from an interactive shell profile, or secrets read indirectly through tools with non-standard argument names may slip through.
- **Plain SSM reads are allowed.** `aws ssm get-parameter` without `--with-decryption` is not blocked so routine config lookups keep working. Use `SecureString` parameters for secrets and deny `ssm:GetParameter*` to the agent identity in IAM.
- **ConfigMaps and arbitrary files are not blocked.** Only the listed path shapes are denied.
- **Env-var and placeholder heuristics can miss weak passwords.** Values without digits, uppercase or symbols are treated as words, not secrets.
- **Log files are metadata only.** The audit log never contains secret values, but it does contain the reason and the target basename.

**Defense in depth is still recommended:** give the agent identity an IAM role/RBAC user without `ssm:GetParameter*`/`secretsmanager:GetSecretValue`, and keep secrets in AWS SSM Parameter Store (`SecureString`) + External Secrets rather than in repo files.

---

## Development

```sh
node --test
```

Tests cover pattern detection, path rules, command rules, hook payloads, CLI output and the audit log. CI runs them on Node 20, 22 and 24.

## License

MIT © [kocercan](https://github.com/kocercan)
