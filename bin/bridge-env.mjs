#!/usr/bin/env node
/**
 * bridgeENV — the env-var contract layer for the artificialBRIDGE estate.
 *
 * Zero dependencies. Node >= 18. Works on Windows PowerShell, macOS, Linux, CI.
 *
 * Commands
 *   scan    Derive env.contract.json from the code that actually reads env vars.
 *   check   Fail fast if the current environment does not satisfy the contract.
 *   diff    Compare the contract against what a deploy target actually has set.
 *   sync    Push values from the canonical store to a deploy target (hands-off).
 *   audit   Find credential-shaped literals sitting in plaintext in the repo.
 *   doctor  scan-drift + check + audit in one, for a pre-deploy sanity pass.
 *
 * Design rules:
 *   - NEVER prints a secret value. Values are masked everywhere, always.
 *   - Shells out to railway/vercel/aws CLIs so it inherits existing auth.
 *   - Exit code 1 on any unmet contract, so CI blocks the merge, not the deploy.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const CONTRACT = 'env.contract.json';
const VERSION = '1.0.0';

/* ------------------------------------------------------------------ utils */

const C = process.stdout.isTTY
  ? { r: '\x1b[31m', g: '\x1b[32m', y: '\x1b[33m', d: '\x1b[2m', b: '\x1b[1m', x: '\x1b[0m' }
  : { r: '', g: '', y: '', d: '', b: '', x: '' };

const log = (...a) => console.log(...a);
const die = (msg) => { console.error(`${C.r}bridge-env: ${msg}${C.x}`); process.exit(1); };

/** Mask a value for display. Never emit plaintext secrets to stdout or logs. */
function mask(v) {
  if (v === undefined || v === null) return '(unset)';
  const s = String(v);
  if (s.length === 0) return '(empty)';
  if (s.length <= 8) return '*'.repeat(s.length);
  return `${s.slice(0, 3)}${'*'.repeat(Math.min(12, s.length - 6))}${s.slice(-3)} ${C.d}(len ${s.length})${C.x}`;
}

function sh(cmd, args, opts = {}) {
  try {
    return execFileSync(cmd, args, {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], shell: process.platform === 'win32', ...opts,
    }).trim();
  } catch (e) {
    const err = new Error(`\`${cmd} ${args.join(' ')}\` failed: ${(e.stderr || e.message || '').toString().trim()}`);
    err.cliFailure = true;
    throw err;
  }
}

function readContract(dir = process.cwd()) {
  const p = path.join(dir, CONTRACT);
  if (!fs.existsSync(p)) die(`no ${CONTRACT} here. Run \`bridge-env scan\` first.`);
  return { path: p, contract: JSON.parse(fs.readFileSync(p, 'utf8')) };
}

/* ----------------------------------------------------------------- walker */

const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', '.next', 'out', 'coverage', 'vendor',
  '.venv', 'venv', '__pycache__', '.turbo', '.cache', 'target', '.terraform',
]);
const CODE_EXT = new Set([
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.py', '.go', '.rb', '.rs',
  '.sh', '.bash', '.ps1', '.yml', '.yaml', '.json', '.toml', '.tf', '.env',
  '.example', '.sample', '.dockerfile', '.tpl',
]);

function* walk(dir, root = dir) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name)) continue;
      yield* walk(full, root);
    } else if (e.isFile()) {
      const base = e.name.toLowerCase();
      const ext = path.extname(base);
      const interesting =
        CODE_EXT.has(ext) || base.startsWith('.env') || base === 'dockerfile' || base === 'makefile' || base === 'procfile';
      if (!interesting) continue;
      let stat; try { stat = fs.statSync(full); } catch { continue; }
      if (stat.size > 2_000_000) continue; // skip lockfiles / bundles
      yield path.relative(root, full).split(path.sep).join('/');
    }
  }
}

/* ---------------------------------------------------------------- scanner */

// Every way a var actually gets read, across the languages in the estate.
const REF_PATTERNS = [
  /process\.env\.([A-Z_][A-Z0-9_]*)/g,
  /process\.env\[\s*['"`]([A-Z_][A-Z0-9_]*)['"`]\s*\]/g,
  /import\.meta\.env\.([A-Z_][A-Z0-9_]*)/g,
  /Deno\.env\.get\(\s*['"`]([A-Z_][A-Z0-9_]*)['"`]\s*\)/g,
  /os\.environ\[\s*['"`]([A-Z_][A-Z0-9_]*)['"`]\s*\]/g,
  /os\.environ\.get\(\s*['"`]([A-Z_][A-Z0-9_]*)['"`]/g,
  /os\.getenv\(\s*['"`]([A-Z_][A-Z0-9_]*)['"`]/g,
  /System\.getenv\(\s*"([A-Z_][A-Z0-9_]*)"/g,
  /ENV\[\s*['"]([A-Z_][A-Z0-9_]*)['"]\s*\]/g,
];
// Interpolation forms in compose/CI/infra files — noisier, so only in config files.
const INTERP_PATTERN = /\$\{([A-Z_][A-Z0-9_]{2,})\}/g;
const CONFIG_FILE = /(docker-compose|compose|railway|vercel|fly|render|\.github\/workflows\/|Dockerfile|\.tf$|\.env)/i;

const SECRET_NAME =
  /(KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD|CREDENTIAL|PRIVATE|SIGNING|SALT|CERT|DSN|CONNECTION_STRING|DATABASE_URL|_URI$|AUTH|SESSION|COOKIE|WEBHOOK|_PAT$|BEARER)/;

// Deliberately narrow: GITHUB_PAT is a real secret, GITHUB_SHA is not. Over-broad
// matching here silently drops vars from the contract, which is the bug we're fixing.
const PLATFORM_PROVIDED = new RegExp(
  '^(NODE_ENV|PORT|HOME|PATH|PWD|CI|TZ|LANG|HOSTNAME|TMPDIR|USER|SHELL'
  + '|VERCEL(_(ENV|URL|REGION|GIT_.*|BRANCH_URL|PROJECT_.*|DEPLOYMENT_.*))?'
  + '|RAILWAY_(ENVIRONMENT.*|PROJECT_.*|SERVICE_.*|PUBLIC_DOMAIN|PRIVATE_DOMAIN|STATIC_URL|GIT_.*|REPLICA_.*|DEPLOYMENT_.*|VOLUME_.*|RUN_.*)'
  + '|GITHUB_(ACTION|ACTIONS|ACTOR|API_URL|BASE_REF|ENV|EVENT_NAME|EVENT_PATH|GRAPHQL_URL|HEAD_REF|JOB|OUTPUT|PATH|REF|REF_NAME|REF_TYPE|REPOSITORY|REPOSITORY_OWNER|RUN_ID|RUN_NUMBER|RUN_ATTEMPT|SERVER_URL|SHA|STEP_SUMMARY|WORKFLOW|WORKSPACE|TOKEN)'
  + '|RUNNER_(OS|ARCH|NAME|TEMP|TOOL_CACHE)'
  + '|NPM_CONFIG_.*)$'
);

function scanRepo(root) {
  const found = new Map(); // NAME -> { refs:Set, sites, fallbacks }
  const files = [...walk(root)];
  for (const rel of files) {
    let text;
    try { text = fs.readFileSync(path.join(root, rel), 'utf8'); } catch { continue; }
    const lines = text.split(/\r?\n/);

    const record = (name, lineNo, hasFallback = false) => {
      if (!found.has(name)) found.set(name, { refs: new Set(), sites: 0, fallbacks: 0 });
      const f = found.get(name);
      f.refs.add(`${rel}:${lineNo}`);
      f.sites++;
      if (hasFallback) f.fallbacks++;
    };

    lines.forEach((line, i) => {
      for (const re of REF_PATTERNS) {
        re.lastIndex = 0;
        let m;
        while ((m = re.exec(line))) {
          // `process.env.X || 'default'`, `?? 'default'`, or getenv("X", "default")
          // means the code already has a safe default — that var is optional, not required.
          const after = line.slice(m.index + m[0].length);
          const fallback = /^\s*(\|\||\?\?)/.test(after) || /^\s*,/.test(after);
          record(m[1], i + 1, fallback);
        }
      }
      if (CONFIG_FILE.test(rel)) {
        INTERP_PATTERN.lastIndex = 0;
        let m;
        while ((m = INTERP_PATTERN.exec(line))) record(m[1], i + 1);
      }
      // .env / .env.example — names only. Values are never read into the contract.
      if (/(^|\/)\.env(\.|$)/.test(rel)) {
        const m = line.match(/^\s*(?:export\s+)?([A-Z_][A-Z0-9_]*)\s*=/);
        if (m) record(m[1], i + 1);
      }
    });
  }
  return { found, fileCount: files.length };
}

function cmdScan(args) {
  const root = process.cwd();
  const { found, fileCount } = scanRepo(root);

  const existing = fs.existsSync(path.join(root, CONTRACT))
    ? JSON.parse(fs.readFileSync(path.join(root, CONTRACT), 'utf8'))
    : null;
  // A re-scan must never rename the app out from under the contract.
  const app = argVal(args, '--app') || existing?.app || path.basename(root);
  const prior = new Map((existing?.vars || []).map((v) => [v.name, v]));

  const vars = [...found.entries()]
    .filter(([name]) => !PLATFORM_PROVIDED.test(name))
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, info]) => {
      const p = prior.get(name) || {};
      // Every read site has a default → the app runs without it → optional.
      const alwaysDefaulted = info.sites > 0 && info.fallbacks === info.sites;
      return {
        name,
        // Human-owned fields survive a re-scan; machine-owned fields are rewritten.
        required: p.required ?? (alwaysDefaulted ? [] : ['production']),
        secret: p.secret ?? SECRET_NAME.test(name),
        description: p.description ?? '',
        example: p.example ?? '',
        refs: [...info.refs].sort().slice(0, 8),
      };
    });

  const removed = [...prior.keys()].filter((n) => !found.has(n));

  const contract = {
    $schema: './env.contract.schema.json',
    version: 1,
    app,
    generatedBy: `bridge-env ${VERSION}`,
    generatedAt: new Date().toISOString(),
    environments: existing?.environments ?? ['development', 'preview', 'production'],
    source: existing?.source ?? { kind: 'aws-sm', ref: `bridge/${app}/production` },
    targets: existing?.targets ?? [],
    vars,
  };

  const next = JSON.stringify(contract, null, 2) + '\n';
  const added = vars.filter((v) => !prior.has(v.name)).map((v) => v.name);

  // --check is the CI mode: report drift, change nothing, fail the PR.
  if (args.includes('--check')) {
    const current = existing ? JSON.stringify(existing, null, 2) + '\n' : '';
    const drifted = normalize(current) !== normalize(next);
    if (added.length) log(`${C.r}+ undeclared${C.x} ${added.join(', ')} ${C.d}(read in code, absent from ${CONTRACT})${C.x}`);
    if (removed.length) log(`${C.y}- orphaned${C.x}   ${removed.join(', ')} ${C.d}(declared, never read)${C.x}`);
    if (drifted) { log(`\n${C.r}${CONTRACT} is stale. Run \`bridge-env scan\` and commit the result.${C.x}`); return 1; }
    log(`${C.g}${CONTRACT} matches the code (${vars.length} vars, ${fileCount} files).${C.x}`);
    return 0;
  }

  fs.writeFileSync(path.join(root, CONTRACT), next);
  log(`${C.b}scanned${C.x} ${fileCount} files → ${C.b}${vars.length}${C.x} declared vars`);
  if (added.length) log(`${C.g}+ new${C.x}     ${added.join(', ')}`);
  if (removed.length) log(`${C.y}- orphaned${C.x} ${removed.join(', ')} ${C.d}(no longer read anywhere — dropped)${C.x}`);
  log(`${C.d}wrote ${CONTRACT} — set required/secret/description by hand; re-scan preserves them.${C.x}`);
  return 0;
}

/* ------------------------------------------------------------------ check */

function requiredFor(v, env) {
  return Array.isArray(v.required) ? v.required.includes(env) : Boolean(v.required);
}

function cmdCheck(args) {
  const { contract } = readContract();
  const env = argVal(args, '--env') || process.env.BRIDGE_ENV || process.env.NODE_ENV || 'production';
  const strict = args.includes('--strict');

  const missing = [], empty = [], present = [];
  for (const v of contract.vars) {
    const val = process.env[v.name];
    if (val === undefined) { (requiredFor(v, env) ? missing : present).push(v); if (!requiredFor(v, env)) continue; }
    else if (val.trim() === '') { (requiredFor(v, env) ? empty : present).push(v); }
    else present.push(v);
  }
  const hardMissing = missing.filter((v) => requiredFor(v, env));
  const hardEmpty = empty.filter((v) => requiredFor(v, env));

  log(`${C.b}${contract.app}${C.x} @ ${C.b}${env}${C.x} — ${contract.vars.length} declared`);
  for (const v of contract.vars) {
    const val = process.env[v.name];
    const req = requiredFor(v, env);
    const ok = val !== undefined && val.trim() !== '';
    const sym = ok ? `${C.g}✓${C.x}` : req ? `${C.r}✗${C.x}` : `${C.d}·${C.x}`;
    const shown = v.secret ? (ok ? mask(val) : '(unset)') : (ok ? val : '(unset)');
    log(`  ${sym} ${v.name.padEnd(28)} ${shown}${req ? '' : ` ${C.d}optional${C.x}`}`);
  }

  if (hardMissing.length || hardEmpty.length) {
    log('');
    for (const v of [...hardMissing, ...hardEmpty]) {
      log(`${C.r}MISSING${C.x} ${C.b}${v.name}${C.x}${v.description ? ` — ${v.description}` : ''}`);
      if (v.refs?.length) log(`        ${C.d}read at ${v.refs.slice(0, 3).join(', ')}${C.x}`);
    }
    log(`\n${C.r}${hardMissing.length + hardEmpty.length} required var(s) unmet for "${env}".${C.x}`);
    log(`${C.d}fix: bridge-env sync --target <platform>   (or set them in ${contract.source?.ref || 'the canonical store'})${C.x}`);
    return 1;
  }
  if (strict) {
    const undeclared = Object.keys(process.env)
      .filter((k) => !PLATFORM_PROVIDED.test(k) && !contract.vars.some((v) => v.name === k) && /^[A-Z][A-Z0-9_]{3,}$/.test(k));
    if (undeclared.length) { log(`\n${C.y}undeclared in environment:${C.x} ${undeclared.join(', ')}`); return 1; }
  }
  log(`\n${C.g}contract satisfied for "${env}".${C.x}`);
  return 0;
}

/* ----------------------------------------------------------- target adapters */

const targets = {
  railway: {
    read({ service, environment }) {
      const a = ['variables', '--json'];
      if (service) a.push('--service', service);
      if (environment) a.push('--environment', environment);
      const out = sh('railway', a);
      return Object.keys(JSON.parse(out));
    },
    write({ service, environment }, name, value) {
      const a = ['variables', '--set', `${name}=${value}`, '--skip-deploys'];
      if (service) a.push('--service', service);
      if (environment) a.push('--environment', environment);
      sh('railway', a);
    },
    hint: 'railway login && railway link',
  },
  vercel: {
    read({ environment = 'production' }) {
      const out = sh('vercel', ['env', 'ls', environment]);
      return out.split(/\r?\n/)
        .map((l) => (l.match(/^\s*([A-Z_][A-Z0-9_]*)\s/) || [])[1])
        .filter(Boolean);
    },
    write({ environment = 'production' }, name, value) {
      execFileSync('vercel', ['env', 'add', name, environment, '--force'], {
        input: value + '\n', stdio: ['pipe', 'ignore', 'pipe'], shell: process.platform === 'win32',
      });
    },
    hint: 'vercel login && vercel link',
  },
};

/* ----------------------------------------------------------- source adapters */

const sources = {
  'aws-sm': {
    load({ ref }) {
      const out = sh('aws', ['secretsmanager', 'get-secret-value', '--secret-id', ref, '--query', 'SecretString', '--output', 'text']);
      return JSON.parse(out);
    },
    hint: `aws secretsmanager create-secret --name <ref> --secret-string '{"KEY":"value"}'`,
  },
  doppler: {
    load({ project, config }) {
      const a = ['secrets', 'download', '--no-file', '--format', 'json'];
      if (project) a.push('--project', project);
      if (config) a.push('--config', config);
      return JSON.parse(sh('doppler', a));
    },
    hint: 'doppler login && doppler setup',
  },
  'env-file': {
    load({ ref }) {
      const p = path.resolve(ref || '.env');
      if (!fs.existsSync(p)) die(`source file not found: ${p}`);
      const out = {};
      for (const line of fs.readFileSync(p, 'utf8').split(/\r?\n/)) {
        const m = line.match(/^\s*(?:export\s+)?([A-Z_][A-Z0-9_]*)\s*=\s*(.*)$/);
        if (!m) continue;
        out[m[1]] = m[2].replace(/^(['"])(.*)\1\s*$/, '$2').trim();
      }
      return out;
    },
    hint: 'point --source-ref at a local .env (never commit it)',
  },
};

function resolveTarget(contract, name, args) {
  const explicit = contract.targets?.find((t) => t.platform === name);
  return {
    platform: name,
    service: argVal(args, '--service') || explicit?.service,
    environment: argVal(args, '--target-env') || explicit?.environment || 'production',
  };
}

/* ------------------------------------------------------------------- diff */

function cmdDiff(args) {
  const { contract } = readContract();
  const name = argVal(args, '--target') || contract.targets?.[0]?.platform;
  if (!name) die('no target. Use --target railway|vercel or add one to env.contract.json.');
  const adapter = targets[name] || die(`unknown target "${name}". Known: ${Object.keys(targets).join(', ')}`);
  const cfg = resolveTarget(contract, name, args);

  let remote;
  try { remote = adapter.read(cfg); }
  catch (e) { log(`${C.r}${e.message}${C.x}\n${C.d}hint: ${adapter.hint}${C.x}`); return 2; }

  const env = argVal(args, '--env') || cfg.environment;
  const declared = contract.vars.filter((v) => requiredFor(v, env)).map((v) => v.name);
  const missing = declared.filter((n) => !remote.includes(n));
  const extra = remote.filter((n) => !PLATFORM_PROVIDED.test(n) && !contract.vars.some((v) => v.name === n));

  log(`${C.b}${contract.app}${C.x} → ${C.b}${name}${C.x}/${cfg.environment} — ${remote.length} set remotely, ${declared.length} required`);
  for (const n of missing) log(`  ${C.r}✗ missing on target${C.x}  ${n}`);
  for (const n of extra) log(`  ${C.y}? set but undeclared${C.x} ${n} ${C.d}(dead var, or scan gap)${C.x}`);
  if (!missing.length && !extra.length) { log(`\n${C.g}no drift.${C.x}`); return 0; }
  if (missing.length) { log(`\n${C.r}${missing.length} required var(s) not set on ${name}.${C.x} ${C.d}fix: bridge-env sync --target ${name}${C.x}`); return 1; }
  return 0;
}

/* ------------------------------------------------------------------- sync */

function cmdSync(args) {
  const { contract } = readContract();
  const name = argVal(args, '--target') || contract.targets?.[0]?.platform;
  if (!name) die('no target. Use --target railway|vercel.');
  const adapter = targets[name] || die(`unknown target "${name}"`);
  const cfg = resolveTarget(contract, name, args);
  const dry = args.includes('--dry-run');

  const srcKind = argVal(args, '--source') || contract.source?.kind || 'aws-sm';
  const source = sources[srcKind] || die(`unknown source "${srcKind}". Known: ${Object.keys(sources).join(', ')}`);
  const srcCfg = { ...contract.source, ref: argVal(args, '--source-ref') || contract.source?.ref };

  let values;
  try { values = source.load(srcCfg); }
  catch (e) { log(`${C.r}${e.message}${C.x}\n${C.d}hint: ${source.hint}${C.x}`); return 2; }

  let remote = [];
  try { remote = adapter.read(cfg); } catch { /* first sync — target may be empty */ }

  const env = argVal(args, '--env') || cfg.environment;
  const wanted = contract.vars.filter((v) => requiredFor(v, env) || values[v.name] !== undefined);

  const gaps = wanted.filter((v) => requiredFor(v, env) && values[v.name] === undefined);
  if (gaps.length) {
    log(`${C.r}canonical store is missing ${gaps.length} required var(s):${C.x}`);
    for (const v of gaps) log(`  ${C.r}✗${C.x} ${v.name}${v.description ? ` — ${v.description}` : ''}`);
    log(`${C.d}add them to ${srcCfg.ref} (${srcKind}), then re-run. Nothing was written.${C.x}`);
    return 1;
  }

  let wrote = 0, skipped = 0;
  for (const v of wanted) {
    const val = values[v.name];
    if (val === undefined) continue;
    const already = remote.includes(v.name);
    if (already && !args.includes('--force')) { skipped++; log(`  ${C.d}· already set${C.x}   ${v.name}`); continue; }
    if (dry) { log(`  ${C.y}~ would set${C.x}    ${v.name} = ${mask(val)}`); wrote++; continue; }
    try { adapter.write(cfg, v.name, val); wrote++; log(`  ${C.g}✓ set${C.x}          ${v.name} = ${mask(val)}`); }
    catch (e) { log(`  ${C.r}✗ failed${C.x}       ${v.name} — ${e.message}`); return 1; }
  }
  log(`\n${dry ? 'would write' : 'wrote'} ${wrote}, skipped ${skipped} (already set) → ${name}/${cfg.environment}`);
  writeEvent({ event: 'env_sync', app: contract.app, target: name, environment: cfg.environment, source: srcKind, wrote, skipped, dryRun: dry });
  return 0;
}

/* ------------------------------------------------------------------ audit */

// Credential shapes worth stopping a build over. Prefixed tokens only — low false-positive.
const CRED_SHAPES = [
  [/gh[pousr]_[A-Za-z0-9]{16,}/, 'GitHub token'],
  [/github_pat_[A-Za-z0-9_]{20,}/, 'GitHub fine-grained PAT'],
  [/vc[pk]_[A-Za-z0-9]{20,}/, 'Vercel token'],
  [/sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}/, 'LLM API key'],
  [/AKIA[0-9A-Z]{16}/, 'AWS access key id'],
  [/xox[baprs]-[A-Za-z0-9-]{10,}/, 'Slack token'],
  [/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/, 'private key'],
  [/postgres(?:ql)?:\/\/[^\s:@'"]+:[^\s@'"]+@/, 'Postgres URL with inline password'],
  [/mongodb(?:\+srv)?:\/\/[^\s:@'"]+:[^\s@'"]+@/, 'MongoDB URL with inline password'],
];

function cmdAudit(args) {
  const root = process.cwd();
  const findings = [];
  const gitignored = fs.existsSync('.gitignore') ? fs.readFileSync('.gitignore', 'utf8') : '';

  for (const rel of walk(root)) {
    let text; try { text = fs.readFileSync(path.join(root, rel), 'utf8'); } catch { continue; }
    text.split(/\r?\n/).forEach((line, i) => {
      if (/example|sample|placeholder|redact|xxxx|<your/i.test(line)) return;
      for (const [re, label] of CRED_SHAPES) {
        const m = line.match(re);
        if (m) findings.push({ file: rel, line: i + 1, kind: label, fingerprint: mask(m[0]) });
      }
    });
    if (/(^|\/)\.env$/.test(rel) && !/\.env\b/.test(gitignored)) {
      findings.push({ file: rel, line: 0, kind: '.env present and not gitignored', fingerprint: '-' });
    }
  }

  for (const f of findings) log(`  ${C.r}!${C.x} ${f.file}:${f.line}  ${C.b}${f.kind}${C.x}  ${f.fingerprint}`);
  const evidence = {
    control: ['SOC2 CC6.1', 'SOC2 CC6.6', 'HIPAA 164.312(a)(2)(i)'],
    app: fs.existsSync(CONTRACT) ? JSON.parse(fs.readFileSync(CONTRACT, 'utf8')).app : path.basename(root),
    scannedAt: new Date().toISOString(),
    findingCount: findings.length,
    findings,
  };
  if (args.includes('--evidence')) {
    fs.mkdirSync('data/evidence', { recursive: true });
    const out = `data/evidence/secret-audit-${Date.now()}.json`;
    fs.writeFileSync(out, JSON.stringify(evidence, null, 2) + '\n');
    log(`${C.d}evidence → ${out}${C.x}`);
  }
  if (findings.length) { log(`\n${C.r}${findings.length} plaintext credential finding(s). Rotate, then move to the canonical store.${C.x}`); return 1; }
  log(`${C.g}no plaintext credentials found.${C.x}`);
  return 0;
}

/* ----------------------------------------------------------------- doctor */

function cmdDoctor(args) {
  let rc = 0;
  log(`${C.b}── contract drift ─────────────────────────────${C.x}`);
  const before = fs.existsSync(CONTRACT) ? fs.readFileSync(CONTRACT, 'utf8') : '';
  cmdScan(args);
  const after = fs.readFileSync(CONTRACT, 'utf8');
  if (before && normalize(before) !== normalize(after)) {
    log(`${C.y}contract was stale — code reads vars the contract did not declare. Commit the regenerated ${CONTRACT}.${C.x}`);
    rc = 1;
  }
  log(`\n${C.b}── environment ────────────────────────────────${C.x}`);
  rc = cmdCheck(args) || rc;
  log(`\n${C.b}── secret sprawl ──────────────────────────────${C.x}`);
  rc = cmdAudit(args) || rc;
  return rc;
}

const normalize = (s) => s.replace(/"generatedAt":\s*"[^"]*"/, '').replace(/\s+/g, ' ');

/* ------------------------------------------------------------------ events */

function writeEvent(obj) {
  try {
    fs.mkdirSync('data/bridge_events', { recursive: true });
    fs.appendFileSync('data/bridge_events/env.jsonl', JSON.stringify({ ts: new Date().toISOString(), ...obj }) + '\n');
  } catch { /* event capture is best-effort; never fail a deploy over it */ }
}

/* -------------------------------------------------------------------- cli */

function argVal(args, flag) {
  const i = args.indexOf(flag);
  return i >= 0 ? args[i + 1] : undefined;
}

const HELP = `bridgeENV ${VERSION} — env-var contracts for repos and deploys

  bridge-env scan   [--app NAME]                 derive ${CONTRACT} from code
  bridge-env check  [--env production] [--strict] fail if the env is unmet   (CI gate)
  bridge-env diff   --target railway|vercel       contract vs. what's live on the target
  bridge-env sync   --target railway|vercel       push canonical values to the target
                    [--source aws-sm|doppler|env-file] [--source-ref REF]
                    [--dry-run] [--force]
  bridge-env audit  [--evidence]                  find plaintext credentials in the repo
  bridge-env doctor                               scan-drift + check + audit

Exit 0 clean · 1 contract unmet · 2 tool/auth problem. Values are never printed.`;

const [, , cmd, ...rest] = process.argv;
const table = { scan: cmdScan, check: cmdCheck, diff: cmdDiff, sync: cmdSync, audit: cmdAudit, doctor: cmdDoctor };
if (!cmd || cmd === '-h' || cmd === '--help') { log(HELP); process.exit(0); }
if (cmd === '-v' || cmd === '--version') { log(VERSION); process.exit(0); }
if (!table[cmd]) { console.error(`unknown command "${cmd}"\n\n${HELP}`); process.exit(2); }
process.exit(table[cmd](rest) || 0);
