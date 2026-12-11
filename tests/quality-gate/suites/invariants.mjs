/**
 * Deployment invariants.
 *
 * These assert properties of the repository itself rather than of a running
 * service. The important one is inv.deploy-workflows-gated: it verifies that
 * every workflow which can reach production still depends on this gate. That
 * makes the gate self-defending — deleting it from a deploy workflow fails the
 * gate, so the bypass cannot land quietly.
 */

import { execFileSync } from 'node:child_process';
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

/** Every workflow that can put artefacts or code in front of a user. */
export const DEPLOY_WORKFLOWS = [
  'pages.yml',
  'admin-pages.yml',
  'customer-pages.yml',
  'auth-deploy.yml',
  'billing-deploy.yml',
  'telemetry-deploy.yml',
  'get-deploy.yml',
  'release.yml',
];

const GATE_WORKFLOW = '.github/workflows/quality-gate.yml';

/** Parse workflow YAML via python3+pyyaml — already a CI dependency. */
function loadWorkflow(root, file) {
  const out = execFileSync('python3', ['-c', `
import yaml, json, sys
d = yaml.safe_load(open(sys.argv[1]))
jobs = d.get('jobs') or {}
print(json.dumps({
  name: {'uses': j.get('uses'), 'needs': j.get('needs'), 'if': j.get('if')}
  for name, j in jobs.items()
}))
`, join(root, '.github/workflows', file)], { stdio: 'pipe' }).toString();
  return JSON.parse(out);
}

export async function run(r, root) {
  r.suite('Deployment invariants');

  // --- 1. Test-only API seams must never appear in deployed config ---
  // STRIPE_API_BASE redirects payment traffic; SES_API_BASE and RESEND_API_BASE
  // redirect sign-in e-mails. Both default to the real endpoint and exist only so the gate can
  // exercise paths that need live credentials. Either one set in a deployed
  // config would silently divert production traffic to somewhere else.
  const SEAMS = ['STRIPE_API_BASE', 'SES_API_BASE', 'RESEND_API_BASE'];
  const leaks = [];
  const configs = [
    'workers/billing/wrangler.toml', 'workers/auth/wrangler.toml',
    'workers/telemetry/wrangler.toml', 'workers/get/wrangler.toml',
    ...DEPLOY_WORKFLOWS.map(f => `.github/workflows/${f}`),
  ];
  for (const f of configs) {
    const p = join(root, f);
    if (!existsSync(p)) continue;
    const text = readFileSync(p, 'utf8');
    for (const seam of SEAMS) {
      if (text.includes(seam)) leaks.push(`${seam} in ${f}`);
    }
  }
  r.record('inv.no-stripe-api-base-in-deployed-config',
    'no test-only API seam appears in a deployed config',
    leaks.length === 0,
    leaks.length ? `would divert production traffic: ${leaks.join(', ')}` : null);

  // --- 2. No live secrets committed ---
  // Matches a key SHAPE, not a bare prefix: docs legitimately write
  // "sk_live_..." when telling an operator what to paste, and a check that
  // fires on those gets muted, which is how the real one gets missed.
  //
  // Preston-Check is a secret scanner, so it necessarily ships realistic fake
  // credentials as detection material. Those paths are excluded by design:
  //   tests/fixtures/  — bad samples the scanner is asserted against
  //   corpus/          — positive/negative corpora used to compute TPR/FPR
  //                      (e.g. AWS's own AKIAIOSFODNN7EXAMPLE)
  // Excluding them keeps this check quiet enough to stay trusted; a check that
  // cries wolf on its own test data gets muted, and that is how a real leak
  // eventually slips past.
  const secretPatterns = [
    ['sk_live_[A-Za-z0-9]{20,}', 'Stripe live secret key'],
    ['rk_live_[A-Za-z0-9]{20,}', 'Stripe live restricted key'],
    ['whsec_[A-Za-z0-9]{28,}', 'Stripe webhook signing secret'],
    ['-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----', 'private key'],
    ['AKIA[0-9A-Z]{16}', 'AWS access key id'],
  ];
  const found = [];
  for (const [pattern, label] of secretPatterns) {
    try {
      const hits = execFileSync('git', [
        'grep', '-lE', pattern, '--', '.',
        ':(exclude)tests/fixtures/*',
        ':(exclude)tests/quality-gate/*',
        ':(exclude)corpus/*',
      ], { cwd: root, stdio: 'pipe' }).toString().trim();
      if (hits) found.push(`${label} in ${hits.split('\n').join(', ')}`);
    } catch {
      // git grep exits 1 when there are no matches — the good case.
    }
  }
  r.record('inv.no-secrets-in-repo', 'no live secrets committed to the repo',
    found.length === 0, found.join('; ') || null);

  // --- 3. Every deploy workflow depends on this gate ---
  const ungated = [];
  if (!existsSync(join(root, GATE_WORKFLOW))) {
    ungated.push('quality-gate.yml itself is missing');
  } else {
    for (const file of DEPLOY_WORKFLOWS) {
      const p = join(root, '.github/workflows', file);
      if (!existsSync(p)) { ungated.push(`${file} (not found)`); continue; }

      let jobs;
      try { jobs = loadWorkflow(root, file); }
      catch (e) { ungated.push(`${file} (unparseable: ${e.message.split('\n')[0]})`); continue; }

      // Jobs that ARE gates rather than jobs that need gating. test.yml counts:
      // it is a verification step (release.yml calls it for the CLI), so it
      // must not be treated as an ungated deploying job.
      const isGateCall = (j) => /quality-gate\.yml|test\.yml/.test(j.uses || '');
      const gateJobs = Object.entries(jobs).filter(([, j]) => isGateCall(j)).map(([name]) => name);

      const callsQualityGate = Object.values(jobs).some(j => (j.uses || '').includes('quality-gate.yml'));
      if (!callsQualityGate) { ungated.push(`${file} (never calls the gate)`); continue; }

      // Calling the gate is not enough — every other job must depend on it,
      // directly or transitively. Compute the closure of gated jobs.
      const toArray = (v) => Array.isArray(v) ? v : (v ? [v] : []);
      const gated = new Set(gateJobs);
      for (let changed = true; changed;) {
        changed = false;
        for (const [name, j] of Object.entries(jobs)) {
          if (gated.has(name)) continue;
          if (toArray(j.needs).some(n => gated.has(n))) { gated.add(name); changed = true; }
        }
      }
      const notGated = Object.keys(jobs).filter(n => !gated.has(n));
      if (notGated.length) {
        ungated.push(`${file} jobs not gated: ${notGated.join(', ')}`);
      }
    }
  }
  r.record('inv.deploy-workflows-gated',
    `all ${DEPLOY_WORKFLOWS.length} deploy workflows depend on the quality gate`,
    ungated.length === 0,
    ungated.join(' | ') || null);

  // --- 4. A release must be gated on tests for what it actually ships ---
  // This gate covers the Workers and front ends. release.yml ships the CLI,
  // lib/ and the checks, which no suite here touches — so it must additionally
  // depend on test.yml. Asserted separately from inv.deploy-workflows-gated
  // because that one is satisfied by the quality gate alone, which would leave
  // the shipped artefact untested.
  let releaseProblem = null;
  try {
    const jobs = loadWorkflow(root, 'release.yml');
    const cliTestJobs = Object.entries(jobs)
      .filter(([, j]) => (j.uses || '').includes('test.yml'))
      .map(([name]) => name);

    if (cliTestJobs.length === 0) {
      releaseProblem = 'release.yml never calls test.yml — the CLI it ships is untested';
    } else {
      const rel = jobs['release'];
      const needs = Array.isArray(rel?.needs) ? rel.needs : (rel?.needs ? [rel.needs] : []);
      if (!needs.some(n => cliTestJobs.includes(n))) {
        releaseProblem = `release.yml calls test.yml but the release job does not need it (needs: ${needs.join(', ') || 'none'})`;
      }
    }
  } catch (e) {
    releaseProblem = `could not parse release.yml: ${e.message.split('\n')[0]}`;
  }
  r.record('inv.release-gated-on-cli-tests',
    'release.yml depends on the tests for the CLI it ships',
    releaseProblem === null, releaseProblem);

  // --- 5. Anything that taps or installs from our tap must trust it first ---
  // Homebrew 6.0 refuses to LOAD formulae from a non-official tap unless it is
  // trusted ($HOMEBREW_REQUIRE_TAP_TRUST, default true), and reports the
  // refusal as "Cannot tap preston-check/tap: invalid syntax in tap!" — naming
  // neither trust nor the cause, and reading like a defect in our own Ruby.
  //
  // This broke every bottle leg on all four platforms from v1.8.456 onwards
  // (Releases #486–#490) and, far worse, broke `brew install` for every user on
  // Homebrew 6.0+, because the published install instructions never mentioned
  // brew trust. Install docs ARE the product on a distribution channel: a
  // documented command that cannot work is a shipped defect, not a typo. So
  // this check covers the docs and the workflow as one category.
  const trustProblems = [];
  let tapRefs = [];
  try {
    tapRefs = execFileSync('git', [
      'grep', '-lE', 'brew (tap|install|info|untap) preston-check/tap', '--', '.',
      // Historical records and generated output must not be rewritten to
      // satisfy a check about what we tell users to run today.
      ':(exclude)CHANGELOG.md',
      ':(exclude)docs/OPEN_ITEMS.md',
      ':(exclude)docs/sessions/*',
      ':(exclude)docs/_rendered/*',
      ':(exclude)tests/quality-gate/*',
    ], { cwd: root, stdio: 'pipe' }).toString().trim().split('\n').filter(Boolean);
  } catch {
    // git grep exits 1 on no matches. Nothing references the tap at all, which
    // would itself mean the install instructions vanished.
    trustProblems.push('no file references the tap — install instructions are missing');
  }

  for (const f of tapRefs) {
    if (!/brew trust/.test(readFileSync(join(root, f), 'utf8'))) {
      trustProblems.push(`${f} tells the reader to tap/install without brew trust`);
    }
  }

  // Ordering is the part that regresses silently: `brew trust` AFTER `brew tap`
  // still reads correctly but fails, because the tap is the step being refused.
  const relPath = join(root, '.github/workflows/release.yml');
  if (existsSync(relPath)) {
    const rel = readFileSync(relPath, 'utf8');
    const trustAt = rel.indexOf('brew trust --tap preston-check/tap');
    const tapAt = rel.indexOf('brew tap preston-check/tap');
    if (trustAt === -1) {
      trustProblems.push('release.yml never trusts the tap — every bottle leg will fail');
    } else if (tapAt !== -1 && trustAt > tapAt) {
      trustProblems.push('release.yml trusts the tap AFTER tapping it — the tap is what gets refused');
    }
  }

  r.record('inv.brew-tap-trusted-before-use',
    'every documented and automated brew tap/install trusts the tap first',
    trustProblems.length === 0, trustProblems.join(' | ') || null);

  // --- 6. The platforms we build must be the platforms we verify ---
  // release.yml declares EXPECTED_BOTTLE_TAGS once; the bottle matrix builds
  // them and update-tap fails when one is missing from the published formula.
  // Two lists that must agree are exactly how a platform disappears quietly:
  // the Intel leg was removed from the matrix and nothing noticed the tap had
  // stopped carrying an Intel bottle for 15 releases. A leg added or removed
  // without touching the declaration fails here instead.
  const bottleProblems = [];
  try {
    const out = execFileSync('python3', ['-c', `
import yaml, json, sys
d = yaml.safe_load(open(sys.argv[1]))
matrix = (((d.get('jobs') or {}).get('bottle') or {}).get('strategy') or {}).get('matrix') or {}
print(json.dumps({
  'declared': ((d.get('env') or {}).get('EXPECTED_BOTTLE_TAGS') or '').split(),
  'matrix': [leg.get('bottle_tag') for leg in (matrix.get('include') or [])],
}))
`, join(root, '.github/workflows/release.yml')], { stdio: 'pipe' }).toString();
    const { declared, matrix } = JSON.parse(out);

    if (declared.length === 0) {
      bottleProblems.push('release.yml declares no EXPECTED_BOTTLE_TAGS — nothing verifies what the tap ships');
    }
    if (matrix.length === 0) {
      bottleProblems.push('release.yml has no bottle matrix legs — every platform would build from source');
    }
    const onlyMatrix = matrix.filter(t => !declared.includes(t));
    const onlyDeclared = declared.filter(t => !matrix.includes(t));
    if (onlyMatrix.length) {
      bottleProblems.push(`built but never verified: ${onlyMatrix.join(', ')}`);
    }
    if (onlyDeclared.length) {
      bottleProblems.push(`expected but never built: ${onlyDeclared.join(', ')}`);
    }

    // A declaration nothing reads is decoration. update-tap's guard must be the
    // thing consuming it, or the two lists agree while the tap goes unchecked.
    const relSrc = readFileSync(join(root, '.github/workflows/release.yml'), 'utf8');
    if (!relSrc.includes('os.environ.get("EXPECTED_BOTTLE_TAGS"')) {
      bottleProblems.push('update-tap never reads EXPECTED_BOTTLE_TAGS — the missing-bottle guard is not wired');
    }
  } catch (e) {
    bottleProblems.push(`could not parse release.yml: ${e.message.split('\n')[0]}`);
  }

  r.record('inv.bottle-tags-match-matrix',
    'the bottle platforms release.yml builds are exactly the ones it verifies were published',
    bottleProblems.length === 0, bottleProblems.join(' | ') || null);

  // --- 7. A job that installs a browser must not run on a floating runner ---
  // Playwright ships a fixed list of supported distros per release. When
  // `ubuntu-latest` rolled to 26.04 the install step began failing in ~13s on
  // every run; the gate blocks every deploy workflow and every promotion PR, so
  // the whole pipeline (releases, the site, the check catalogue) froze for 52
  // days while each individual job looked like an ordinary red run. A floating
  // label combined with a browser installer is that failure waiting for the
  // next image rollover, so the combination itself is what fails here.
  const browserProblems = [];
  try {
    const out = execFileSync('python3', ['-c', `
import yaml, json, glob, os
res = []
for p in sorted(glob.glob('.github/workflows/*.yml')):
    d = yaml.safe_load(open(p)) or {}
    for name, j in (d.get('jobs') or {}).items():
        runs_on = j.get('runs-on')
        installs = any(
            'playwright install' in (s.get('run') or '')
            for s in (j.get('steps') or [])
        )
        if installs:
            res.append({'file': os.path.basename(p), 'job': name, 'runs_on': str(runs_on)})
print(json.dumps(res))
`], { cwd: root, stdio: 'pipe' }).toString();
    const jobs = JSON.parse(out);
    if (jobs.length === 0) {
      browserProblems.push('no workflow job installs a browser — the front-end checks cannot run in CI');
    }
    for (const j of jobs) {
      if (/latest/i.test(j.runs_on) || /\$\{\{/.test(j.runs_on)) {
        browserProblems.push(`${j.file} job '${j.job}' installs a browser on floating runner '${j.runs_on}'`);
      }
    }
  } catch (e) {
    browserProblems.push(`could not scan workflows: ${e.message.split('\n')[0]}`);
  }
  r.record('inv.browser-runner-pinned',
    'every CI job that installs a browser runs on a pinned runner image',
    browserProblems.length === 0, browserProblems.join(' | ') || null);

  // --- 7b. No workflow may pipe a download into a shell ---
  // `bash <(curl ...)` and `curl ... | sh` run whatever the URL serves at that
  // moment: with a tag or a branch in the URL that is code from a mutable ref,
  // with the privileges of the job. The new CI supply-chain checks flag exactly
  // this line, so the repository's own workflows must not carry it. Download a
  // release asset and verify a pinned sha256 instead. The detector is proven on
  // known-bad samples first, so a regex that can never match cannot pass.
  const installerProblems = [];
  const INSTALLER = /(curl|wget)[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh(\s|$)|(ba|z)?sh\s+<\(\s*(curl|wget)/;
  const knownBad = [
    'curl -fsSL https://example.test/i.sh | bash',
    'wget -qO- https://example.test/i.sh | sudo sh -s -- --flag',
    'bash <(curl -fsSL https://example.test/i.sh) 1.0',
    'sh <(wget -qO- https://example.test/i.sh)',
  ];
  const knownGood = [
    'curl -fsSL -o a.tgz https://example.test/a.tgz',
    'echo "abc  a.tgz" | sha256sum -c -',
    'curl -fsSL https://example.test/data.json | jq .version',
  ];
  for (const line of knownBad) {
    if (!INSTALLER.test(line)) installerProblems.push(`detector is blind to: ${line}`);
  }
  for (const line of knownGood) {
    if (INSTALLER.test(line)) installerProblems.push(`detector flags a safe line: ${line}`);
  }
  try {
    const wfDir = join(root, '.github', 'workflows');
    for (const f of readdirSync(wfDir).filter(n => /\.ya?ml$/.test(n)).sort()) {
      readFileSync(join(wfDir, f), 'utf8').split('\n').forEach((line, i) => {
        if (!/^\s*#/.test(line) && INSTALLER.test(line)) {
          installerProblems.push(`${f}:${i + 1} pipes a download into a shell`);
        }
      });
    }
  } catch (e) {
    installerProblems.push(`could not scan workflows: ${e.message.split('\n')[0]}`);
  }
  r.record('inv.no-download-piped-to-shell',
    'no workflow runs a downloaded script by piping it into a shell',
    installerProblems.length === 0, installerProblems.join(' | ') || null);

  // --- 7c. No workflow may swallow a failed push of its state ---
  // Four workflows ended with `git push origin HEAD:master || true`. When two runs overlap, the second push is
  // rejected as non-fast-forward and the `|| true` hides it: the run is green and its state (the ingest queue and
  // per-feed health, the drift report) never reaches master. That happened on 2026-12-11 with two ingests dispatched
  // together. State is pushed through tools/push-state.sh, which rebases over concurrent pushes and fails loudly.
  // The detector is proven on known-bad and known-good lines first.
  const pushProblems = [];
  const SWALLOWED = /git push[^#\n]*\|\|\s*(true|:)/;
  for (const line of ['git push origin HEAD:master || true', 'git push origin HEAD:master || :', 'git push || true # keep going']) {
    if (!SWALLOWED.test(line)) pushProblems.push(`detector is blind to: ${line}`);
  }
  for (const line of ['bash tools/push-state.sh master', 'git push origin HEAD:master', 'git push origin HEAD:master # || true was here']) {
    if (SWALLOWED.test(line.replace(/#.*$/, ''))) pushProblems.push(`detector flags a safe line: ${line}`);
  }
  try {
    const wfDir = join(root, '.github', 'workflows');
    for (const f of readdirSync(wfDir).filter(n => /\.ya?ml$/.test(n)).sort()) {
      readFileSync(join(wfDir, f), 'utf8').split('\n').forEach((line, i) => {
        if (!/^\s*#/.test(line) && SWALLOWED.test(line.replace(/\s+#.*$/, ''))) {
          pushProblems.push(`${f}:${i + 1} swallows a failed push`);
        }
      });
    }
  } catch (e) {
    pushProblems.push(`could not scan workflows: ${e.message.split('\n')[0]}`);
  }
  r.record('inv.state-push-not-swallowed',
    'no workflow hides a failed push of its state behind || true',
    pushProblems.length === 0, pushProblems.join(' | ') || null);

  // --- 8. A promotion PR that fails to merge must not outlive the next cycle ---
  // Each orchestrate cycle regenerates every candidate that is not on master, so
  // an earlier unmerged promotion PR is wholly superseded. Nothing closed them:
  // when the quality gate broke, 46 PRs (#1014-#1059) accumulated over five
  // weeks, many carrying the same check, with shadow-deploy windows lapsing
  // while they waited. The sweep must exist, must really close PRs, and must
  // run after this cycle's PR is opened (so a cycle that promotes nothing
  // closes nothing) but before the checks wait (which fails the run when the
  // new PR is red, and would otherwise skip the sweep exactly when it matters).
  const sweepProblems = [];
  try {
    const out = execFileSync('python3', ['-c', `
import yaml, json
d = yaml.safe_load(open('.github/workflows/threat-intel-orchestrate.yml')) or {}
steps = ((d.get('jobs') or {}).get('orchestrate') or {}).get('steps') or []
print(json.dumps([
    {'name': s.get('name') or '', 'run': s.get('run') or '', 'if': str(s.get('if') or '')}
    for s in steps
]))
`], { cwd: root, stdio: 'pipe' }).toString();
    const steps = JSON.parse(out);
    const at = (name) => steps.findIndex(s => s.name === name);
    const openAt = at('Open promotion PR');
    const sweepAt = at('Close superseded promotion PRs');
    const waitAt = at('Wait for promotion PR checks');
    if (openAt === -1 || waitAt === -1) {
      sweepProblems.push('orchestrate no longer has the open-PR or wait-for-checks step this guard is anchored to');
    }
    if (sweepAt === -1) {
      sweepProblems.push('no step closes superseded promotion PRs — failed PRs accumulate');
    } else {
      const s = steps[sweepAt];
      if (openAt !== -1 && sweepAt < openAt) {
        sweepProblems.push('sweep runs before the new PR is opened — it would close PRs in a cycle that promotes nothing');
      }
      if (waitAt !== -1 && sweepAt > waitAt) {
        sweepProblems.push('sweep runs after the checks wait — a red PR fails the run before the sweep happens');
      }
      if (!s.run.includes('gh pr close') || !s.run.includes('threat-intel/automerge-')) {
        sweepProblems.push('sweep step does not close threat-intel/automerge-* PRs');
      }
      if (!s.if.includes('open_pr.outputs.pr_url')) {
        sweepProblems.push('sweep is not conditional on this cycle having opened a PR');
      }
    }
  } catch (e) {
    sweepProblems.push(`could not parse threat-intel-orchestrate.yml: ${e.message.split('\n')[0]}`);
  }
  r.record('inv.orchestrate-sweeps-superseded-prs',
    'the orchestrate cycle closes promotion PRs superseded by its own',
    sweepProblems.length === 0, sweepProblems.join(' | ') || null);

  // --- 9. Every Worker in the repo has a gated workflow that deploys it ---
  // workers/get was committed in May with a wrangler.toml claiming the custom
  // domain get.preston-check.com, and nothing ever deployed it. The hostname
  // kept pointing at GitHub Pages, which answers with a *.github.io certificate,
  // so the install one-liner in the README and the GitHub Action's install step
  // failed TLS verification for every user. A Worker that no workflow deploys
  // is source code, not a service; the gate's own `get` suite passed against a
  // local copy throughout.
  const deployProblems = [];
  try {
    const workersDir = join(root, 'workers');
    const workers = readdirSync(workersDir, { withFileTypes: true })
      .filter(d => d.isDirectory() && existsSync(join(workersDir, d.name, 'wrangler.toml')))
      .map(d => d.name);
    if (workers.length === 0) deployProblems.push('no Workers found under workers/');
    for (const name of workers) {
      const deployers = DEPLOY_WORKFLOWS.filter(f => {
        const p = join(root, '.github/workflows', f);
        return existsSync(p) &&
          new RegExp(`workingDirectory:\\s*workers/${name}\\s*$`, 'm').test(readFileSync(p, 'utf8'));
      });
      if (deployers.length === 0) {
        deployProblems.push(`workers/${name} is deployed by no gated workflow`);
      }
    }
  } catch (e) {
    deployProblems.push(`could not scan Workers: ${e.message.split('\n')[0]}`);
  }
  r.record('inv.every-worker-has-a-deploy-workflow',
    'every Worker under workers/ is deployed by a workflow in the gated deploy set',
    deployProblems.length === 0, deployProblems.join(' | ') || null);
}
