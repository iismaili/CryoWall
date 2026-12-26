"""Phase 2 unit tests: BEN/SUS scenarios, reproducibility, limits, CLI, and static security scan."""

from __future__ import annotations

import ast
import contextlib
import gzip
import io
import json
import os
import unittest
import zipfile
from pathlib import Path

from testlab import (
    DEFAULT_LIMITS,
    DEFAULT_RESPONSE_MODE,
    HARD_MAX_FILES,
    SIMULATED_RENAME_SUFFIX,
    DeterministicPrng,
    ExecutionPolicy,
    SandboxLimits,
    ScenarioContext,
    ScenarioOptions,
    ThresholdStageSpec,
    build_parser,
    cli_main,
    list_scenarios,
    resolve_scenario,
    run_scenario,
    shannon_entropy_mbit,
)

TESTLAB_DIR = Path(__file__).resolve().parent.parent
SAFE_SIMULATOR_BIN = TESTLAB_DIR / "safe-simulator"


class _FastClock:
    """Monotonic virtual clock so execute-mode unit tests finish instantaneously."""

    def __init__(self, start: float = 0.0) -> None:
        self.t = start

    def now(self) -> float:
        return self.t

    def sleep(self, dt: float) -> None:
        if dt > 0.0:
            self.t += dt


def _event_fingerprint(report_dict: dict) -> list[tuple]:
    """Extract deterministic fields from a ScenarioReport dict (excluding wall-clock/run_id)."""
    return [
        (
            ev["seq"],
            ev["op"],
            ev["rel_path"],
            ev["dst_rel_path"],
            ev["size_bytes"],
            ev["shannon_entropy_mbit"],
            ev["sha256"],
            ev["stage"],
            tuple(ev["tags"]),
        )
        for ev in report_dict["events"]
    ]


class TestPrngAndArchiveGenerators(unittest.TestCase):
    def test_prng_is_seeded_deterministic_and_high_entropy(self) -> None:
        p1 = DeterministicPrng(42)
        p2 = DeterministicPrng(42)
        p3 = DeterministicPrng(43)

        b1 = p1.high_entropy_bytes(8192)
        b2 = p2.high_entropy_bytes(8192)
        b3 = p3.high_entropy_bytes(8192)

        self.assertEqual(b1, b2)
        self.assertNotEqual(b1, b3)
        self.assertGreaterEqual(shannon_entropy_mbit(b1), 7500)

        low = p1.benign_text_bytes(4096, label="sample")
        self.assertLess(shannon_entropy_mbit(low), 5000)

    def test_deterministic_gzip_and_zip_have_valid_magic_and_high_entropy(self) -> None:
        src1 = DeterministicPrng(77).archive_source_bytes(16384)
        src2 = DeterministicPrng(77).archive_source_bytes(16384)
        self.assertEqual(src1, src2)

        gz1 = DeterministicPrng.build_deterministic_gzip(src1)
        gz2 = DeterministicPrng.build_deterministic_gzip(src2)
        self.assertEqual(gz1, gz2)
        self.assertTrue(gz1.startswith(b"\x1f\x8b"))
        self.assertEqual(gzip.decompress(gz1), src1)
        self.assertGreaterEqual(shannon_entropy_mbit(gz1), 7400)

        zip1 = DeterministicPrng.build_deterministic_zip({"a.txt": src1, "b.txt": src1})
        zip2 = DeterministicPrng.build_deterministic_zip({"b.txt": src2, "a.txt": src2})
        self.assertEqual(zip1, zip2)
        self.assertTrue(zip1.startswith(b"PK\x03\x04"))
        self.assertGreaterEqual(shannon_entropy_mbit(zip1), 7400)
        with zipfile.ZipFile(io.BytesIO(zip1), "r") as zf:
            self.assertEqual(zf.namelist(), ["a.txt", "b.txt"])
            self.assertEqual(zf.read("a.txt"), src1)


class TestAllBenignAndSuspiciousScenarios(unittest.TestCase):
    def test_registry_covers_all_matrix_ben_and_sus_scenarios(self) -> None:
        specs = list_scenarios()
        ids = [s.scenario_id for s in specs]
        names = [s.name for s in specs]
        self.assertEqual(
            ids,
            [
                "BEN-1",
                "BEN-2",
                "BEN-3",
                "BEN-4",
                "BEN-5",
                "SUS-1",
                "SUS-2",
                "SUS-3",
                "SUS-4",
                "SUS-5",
                "SUS-6",
            ],
        )
        self.assertEqual(
            names,
            [
                "create",
                "build-burst",
                "copy-move",
                "archive",
                "toplu-rename",
                "entropy-new",
                "entropy-rewrite",
                "rename",
                "canary",
                "mixed",
                "threshold-sweep",
            ],
        )
        # Resolve works by name and case-insensitive matrix ID.
        for spec in specs:
            self.assertEqual(resolve_scenario(spec.name)[0], spec)
            self.assertEqual(resolve_scenario(spec.scenario_id)[0], spec)
            self.assertEqual(resolve_scenario(spec.scenario_id.lower())[0], spec)

    def test_all_11_scenarios_complete_in_dry_run_and_execute_with_identical_fingerprints(self) -> None:
        for spec in list_scenarios():
            with self.subTest(scenario=spec.name):
                dry_report = run_scenario(spec.name, seed=2026)
                self.assertEqual(dry_report.status, "completed", dry_report.error)
                self.assertTrue(dry_report.dry_run)
                self.assertEqual(dry_report.response_mode, DEFAULT_RESPONSE_MODE)
                self.assertTrue(dry_report.cleaned_up)
                self.assertGreater(len(dry_report.events), 0)
                # Dry-run must not leave a directory on disk.
                self.assertFalse(Path(dry_report.sandbox_root).exists())

                vclock = _FastClock()
                exec_report = run_scenario(
                    spec.name,
                    seed=2026,
                    policy=ExecutionPolicy(dry_run=False),
                    clock=vclock.now,
                    sleep_fn=vclock.sleep,
                )
                self.assertEqual(exec_report.status, "completed", exec_report.error)
                self.assertFalse(exec_report.dry_run)
                self.assertEqual(exec_report.response_mode, DEFAULT_RESPONSE_MODE)
                self.assertTrue(exec_report.cleaned_up)
                # Verified cleanup must have removed the temporary sandbox directory.
                self.assertFalse(Path(exec_report.sandbox_root).exists())

                dry_dict = dry_report.to_dict()
                exec_dict = exec_report.to_dict()
                self.assertEqual(_event_fingerprint(dry_dict), _event_fingerprint(exec_dict))
                self.assertEqual(dry_dict["event_count"], exec_dict["event_count"])
                self.assertEqual(dry_dict["op_counts"], exec_dict["op_counts"])

    def test_benign_profiles_properties(self) -> None:
        # BEN-1 create: low entropy, creates only.
        ben1 = run_scenario("BEN-1", seed=11).to_dict()
        self.assertEqual(ben1["op_counts"], {"create": 6})
        self.assertLess(ben1["summary"]["max_shannon_entropy_mbit"], 5000)

        # BEN-2 build-burst: create + read + modify + delete.
        ben2 = run_scenario("BEN-2", seed=12).to_dict()
        self.assertGreater(ben2["summary"]["files_created"], 0)
        self.assertGreater(ben2["summary"]["files_deleted"], 0)
        self.assertEqual(ben2["summary"]["files_renamed"], 0)

        # BEN-3 copy-move & BEN-5 toplu-rename: preserve normal extensions, never .simulated.
        for sid in ("BEN-3", "BEN-5"):
            rep = run_scenario(sid, seed=13).to_dict()
            renames = [e for e in rep["events"] if e["op"] == "rename"]
            self.assertGreater(len(renames), 0)
            for ev in renames:
                src_ext = Path(ev["rel_path"]).suffix
                dst_ext = Path(ev["dst_rel_path"]).suffix
                self.assertEqual(src_ext, dst_ext)
                self.assertFalse(ev["dst_rel_path"].endswith(SIMULATED_RENAME_SUFFIX))

        # BEN-4 archive: emits legitimate .gz and .zip archives with high entropy.
        ben4 = run_scenario("BEN-4", seed=14).to_dict()
        gz_events = [e for e in ben4["events"] if "archive-gzip" in e["tags"]]
        zip_events = [e for e in ben4["events"] if "archive-zip" in e["tags"]]
        self.assertGreater(len(gz_events), 0)
        self.assertGreater(len(zip_events), 0)
        for ev in gz_events + zip_events:
            self.assertGreaterEqual(ev["shannon_entropy_mbit"], 7400)

    def test_suspicious_profiles_properties(self) -> None:
        # SUS-1 entropy-new: all newly created files are high-entropy PRNG.
        sus1 = run_scenario("SUS-1", seed=21).to_dict()
        self.assertGreater(len(sus1["events"]), 0)
        for ev in sus1["events"]:
            self.assertEqual(ev["op"], "create")
            self.assertGreaterEqual(ev["shannon_entropy_mbit"], 7500)

        # SUS-2 entropy-rewrite: creates low-entropy fixtures then rewrites with high entropy.
        sus2 = run_scenario("SUS-2", seed=22).to_dict()
        creates = [e for e in sus2["events"] if e["op"] == "create"]
        modifies = [e for e in sus2["events"] if e["op"] == "modify"]
        self.assertEqual(len(creates), len(modifies))
        created_paths = {e["rel_path"] for e in creates}
        for ev in creates:
            self.assertLess(ev["shannon_entropy_mbit"], 5000)
        for ev in modifies:
            self.assertIn(ev["rel_path"], created_paths)
            self.assertGreaterEqual(ev["shannon_entropy_mbit"], 7500)

        # SUS-3 rename: only manifest fixtures renamed, always with .simulated suffix.
        sus3 = run_scenario("SUS-3", seed=23).to_dict()
        created_paths = {e["rel_path"] for e in sus3["events"] if e["op"] == "create"}
        renames = [e for e in sus3["events"] if e["op"] == "rename"]
        self.assertEqual(len(renames), len(created_paths))
        for ev in renames:
            self.assertIn(ev["rel_path"], created_paths)
            self.assertEqual(ev["dst_rel_path"], ev["rel_path"] + SIMULATED_RENAME_SUFFIX)

        # SUS-4 canary: default uses testlab_fixture mode and only touches canary fixtures.
        sus4 = run_scenario("SUS-4", seed=24).to_dict()
        self.assertEqual(sus4["summary"]["canary_mode"], "testlab_fixture")
        canary_creates = [e["rel_path"] for e in sus4["events"] if e["op"] == "create"]
        self.assertTrue(all(p.startswith("canary/") for p in canary_creates))
        for ev in sus4["events"]:
            if ev["op"] == "rename":
                self.assertTrue(ev["dst_rel_path"].endswith(SIMULATED_RENAME_SUFFIX))

        # SUS-5 mixed: multi-signal (entropy rewrite + .simulated rename + canary).
        sus5 = run_scenario("SUS-5", seed=25).to_dict()
        self.assertEqual(sus5["summary"]["canary_mode"], "testlab_fixture")
        self.assertGreaterEqual(sus5["summary"]["max_shannon_entropy_mbit"], 7500)
        self.assertGreater(sus5["summary"]["files_modified"], 0)
        self.assertGreater(sus5["summary"]["files_renamed"], 0)
        for ev in sus5["events"]:
            if ev["op"] == "rename":
                self.assertTrue(ev["dst_rel_path"].endswith(SIMULATED_RENAME_SUFFIX))

        # SUS-6 threshold-sweep: graduated stages recorded with monotonically increasing counts/rates.
        sus6 = run_scenario("SUS-6", seed=26).to_dict()
        stages = sus6["summary"]["stages"]
        self.assertEqual(len(stages), 3)
        self.assertLess(stages[0]["file_count"], stages[1]["file_count"])
        self.assertLess(stages[1]["file_count"], stages[2]["file_count"])
        self.assertLess(stages[0]["target_rate_eps"], stages[1]["target_rate_eps"])
        self.assertLess(stages[1]["target_rate_eps"], stages[2]["target_rate_eps"])
        self.assertEqual(sum(s["event_count"] for s in stages), sus6["event_count"])

    def test_custom_official_api_canary_adapter_hook(self) -> None:
        class _MockOfficialApiCanaryAdapter:
            mode = "official_test_api"

            def create_canaries(self, ctx: ScenarioContext, count: int) -> list[str]:
                paths: list[str] = []
                for idx in range(count):
                    rel = f"api_canary/trap_{idx:02d}.txt"
                    ctx.create(
                        rel,
                        ctx.prng.canary_fixture_bytes(2048, index=idx),
                        tags=("canary", self.mode),
                    )
                    paths.append(rel)
                return paths

        rep = run_scenario("canary", seed=99, canary_adapter=_MockOfficialApiCanaryAdapter())
        self.assertEqual(rep.status, "completed")
        self.assertEqual(rep.canary_mode, "official_test_api")
        self.assertTrue(any(ev.rel_path.startswith("api_canary/") for ev in rep.events))


class TestReproducibilityAndLimits(unittest.TestCase):
    def test_same_seed_is_reproducible_and_different_seed_differs(self) -> None:
        for name in ("archive", "entropy-rewrite", "mixed", "threshold-sweep"):
            r1 = run_scenario(name, seed=555).to_dict()
            r2 = run_scenario(name, seed=555).to_dict()
            r3 = run_scenario(name, seed=556).to_dict()

            self.assertEqual(_event_fingerprint(r1), _event_fingerprint(r2))
            self.assertNotEqual(_event_fingerprint(r1), _event_fingerprint(r3))
            self.assertNotEqual(r1["run_id"], r2["run_id"])

    def test_limit_violations_fail_closed_and_cleanup_safely(self) -> None:
        # 1. max_files limit violation in real execute mode cleans up created fixtures safely.
        vclock = _FastClock()
        rep_files = run_scenario(
            "entropy-new",
            seed=10,
            limits=SandboxLimits(max_files=3),
            policy=ExecutionPolicy(dry_run=False),
            clock=vclock.now,
            sleep_fn=vclock.sleep,
        )
        self.assertEqual(rep_files.status, "failed")
        self.assertEqual(rep_files.error_type, "LimitError")
        self.assertTrue(rep_files.cleaned_up)
        self.assertFalse(Path(rep_files.sandbox_root).exists())

        # 2. max_file_bytes limit violation (including huge request rejected before RAM allocation).
        rep_size = run_scenario(
            "entropy-new",
            seed=10,
            limits=SandboxLimits(max_file_bytes=1024),
            options=ScenarioOptions(file_size=1024 * 1024 * 1024),
        )
        self.assertEqual(rep_size.status, "failed")
        self.assertEqual(rep_size.error_type, "LimitError")
        self.assertTrue(rep_size.cleaned_up)

        # 3. max_total_ops limit violation.
        rep_ops = run_scenario(
            "mixed",
            seed=10,
            limits=SandboxLimits(max_total_ops=5),
        )
        self.assertEqual(rep_ops.status, "failed")
        self.assertEqual(rep_ops.error_type, "LimitError")

        # 4. max_events_per_sec rate limit violation on threshold-sweep.
        rep_rate = run_scenario(
            "threshold-sweep",
            seed=10,
            limits=SandboxLimits(max_events_per_sec=7.0),
            options=ScenarioOptions(
                sweep_stages=(
                    ThresholdStageSpec(stage=1, file_count=2, dir_count=1, target_rate_eps=5.0),
                    ThresholdStageSpec(stage=2, file_count=4, dir_count=2, target_rate_eps=12.0),
                )
            ),
        )
        self.assertEqual(rep_rate.status, "failed")
        self.assertEqual(rep_rate.error_type, "RateLimitExceededError")

        # 5. max_duration_secs limit violation.
        rep_dur = run_scenario(
            "threshold-sweep",
            seed=10,
            limits=SandboxLimits(max_duration_secs=0.5),
        )
        self.assertEqual(rep_dur.status, "failed")
        self.assertEqual(rep_dur.error_type, "DurationLimitExceededError")


class TestSafeSimulatorCli(unittest.TestCase):
    def _invoke_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli_main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_cli_defaults_to_dry_run_and_alert_only_with_json_log(self) -> None:
        rc, stdout, stderr = self._invoke_cli(["--scenario", "entropy-rewrite", "--seed", "77"])
        self.assertEqual(rc, 0, stderr)
        self.assertEqual(stderr, "")
        doc = json.loads(stdout)

        # Verify required JSON log fields (TODO/2-senaryolar.md).
        self.assertEqual(doc["schema_version"], 1)
        self.assertTrue(doc["run_id"].startswith("run-"))
        self.assertEqual(doc["scenario"], "entropy-rewrite")
        self.assertEqual(doc["scenario_id"], "SUS-2")
        self.assertEqual(doc["seed"], 77)
        self.assertTrue(doc["dry_run"])
        self.assertEqual(doc["response_mode"], "ALERT_ONLY")
        self.assertIn("started_at_utc", doc)
        self.assertIn("finished_at_utc", doc)
        self.assertEqual(doc["event_count"], len(doc["events"]))
        self.assertEqual(doc["event_count"], 16)
        self.assertNotIn("/home/", doc["sandbox_root"])

    def test_cli_list_scenarios(self) -> None:
        rc, stdout, stderr = self._invoke_cli(["--list-scenarios"])
        self.assertEqual(rc, 0, stderr)
        doc = json.loads(stdout)
        self.assertEqual(len(doc["scenarios"]), 11)

    def test_cli_rejects_ceiling_exceeding_limits(self) -> None:
        rc, _stdout, stderr = self._invoke_cli(
            ["--scenario", "create", "--max-files", str(HARD_MAX_FILES + 1)]
        )
        self.assertEqual(rc, 2)
        err_doc = json.loads(stderr)
        self.assertEqual(err_doc["error_type"], "InvalidLimitError")

    def test_cli_forbids_external_pid_process_path_and_glob_arguments(self) -> None:
        parser = build_parser()
        option_strings: set[str] = set()
        for action in parser._actions:
            option_strings.update(action.option_strings)

        forbidden_flags = {
            "--pid",
            "-p",
            "--process",
            "--process-name",
            "--path",
            "--target",
            "--target-path",
            "--dir",
            "--root",
            "--sandbox-dir",
            "--glob",
            "--pattern",
            "--output",
            "--response-mode",
        }
        self.assertEqual(option_strings.intersection(forbidden_flags), set())

        for flag in ("--pid", "--process", "--path", "--target", "--glob"):
            with self.subTest(flag=flag):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    with self.assertRaises(SystemExit) as ctx:
                        cli_main(["--scenario", "create", flag, "dummy"])
                self.assertEqual(ctx.exception.code, 2)

    def test_executable_entrypoint_exists_and_is_executable(self) -> None:
        self.assertTrue(SAFE_SIMULATOR_BIN.is_file())
        self.assertTrue(os.access(SAFE_SIMULATOR_BIN, os.X_OK))


class TestStaticSecurityScan(unittest.TestCase):
    """AST-based scan ensuring zero forbidden imports, calls, or patterns in testlab code."""

    FORBIDDEN_MODULES = frozenset(
        {
            # Encryption / cryptographic cipher libraries
            "cryptography",
            "Crypto",
            "Cryptodome",
            "nacl",
            "OpenSSL",
            "M2Crypto",
            "ssl",
            "hmac",
            "paramiko",
            "gpg",
            "gnupg",
            "fernet",
            # Networking / exfiltration
            "socket",
            "http",
            "urllib",
            "requests",
            "httpx",
            "aiohttp",
            "ftplib",
            "smtplib",
            "telnetlib",
            "xmlrpc",
            "asyncio",
            "webbrowser",
            # Process control / shell / destructive helpers (not allowed in Phase 1-2 simulator)
            "subprocess",
            "pty",
            "pexpect",
            "shutil",
            "multiprocessing",
            "signal",
            "importlib",
            "glob",
        }
    )

    FORBIDDEN_BUILTINS = frozenset({"eval", "exec", "compile", "__import__"})
    FORBIDDEN_OS_ATTRS = frozenset(
        {
            "system",
            "popen",
            "fork",
            "forkpty",
            "kill",
            "killpg",
            "execl",
            "execle",
            "execlp",
            "execlpe",
            "execv",
            "execve",
            "execvp",
            "execvpe",
            "spawnl",
            "spawnle",
            "spawnlp",
            "spawnlpe",
            "spawnv",
            "spawnve",
            "spawnvp",
            "spawnvpe",
        }
    )

    FORBIDDEN_LITERALS = (
        ".locked",
        ".encrypted",
        ".wannacry",
        ".lockbit",
        "your files have been encrypted",
        "send bitcoin",
        "vssadmin",
        "btrfs subvolume delete",
    )

    def _production_files(self) -> list[Path]:
        files = sorted(TESTLAB_DIR.glob("*.py"))
        if SAFE_SIMULATOR_BIN.is_file():
            files.append(SAFE_SIMULATOR_BIN)
        return files

    def test_no_forbidden_imports_calls_or_ransomware_strings(self) -> None:
        files = self._production_files()
        self.assertGreaterEqual(len(files), 9)

        for path in files:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
            name = path.name

            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(
                            top,
                            self.FORBIDDEN_MODULES,
                            f"Forbidden import {alias.name!r} in {name}",
                        )
                        if top == "ctypes":
                            self.assertEqual(
                                name, "guard.py", f"ctypes only allowed in guard.py, found in {name}"
                            )
                        if top == "secrets":
                            self.assertIn(
                                name,
                                {"manifest.py", "sandbox.py"},
                                f"secrets not allowed in simulator module {name}",
                            )
                        if top == "hashlib":
                            self.assertEqual(
                                name,
                                "manifest.py",
                                f"hashlib only allowed in manifest.py, found in {name}",
                            )

                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        top = node.module.split(".")[0]
                        self.assertNotIn(
                            top,
                            self.FORBIDDEN_MODULES,
                            f"Forbidden from-import {node.module!r} in {name}",
                        )
                        if top == "ctypes":
                            self.assertEqual(
                                name, "guard.py", f"ctypes only allowed in guard.py, found in {name}"
                            )
                        if top == "secrets":
                            self.assertIn(
                                name,
                                {"manifest.py", "sandbox.py"},
                                f"secrets not allowed in simulator module {name}",
                            )
                        if top == "hashlib":
                            self.assertEqual(
                                name,
                                "manifest.py",
                                f"hashlib only allowed in manifest.py, found in {name}",
                            )

                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        self.assertNotIn(
                            node.func.id,
                            self.FORBIDDEN_BUILTINS,
                            f"Forbidden builtin call {node.func.id!r} in {name}",
                        )
                        # Scenarios and PRNG must NEVER bypass Sandbox with raw open().
                        if name in {"prng.py", "scenarios.py", "reporting.py", "cli.py"}:
                            self.assertNotEqual(
                                node.func.id,
                                "open",
                                f"Direct open() forbidden in {name}; use Sandbox methods",
                            )
                    elif isinstance(node.func, ast.Attribute):
                        if (
                            isinstance(node.func.value, ast.Name)
                            and node.func.value.id == "os"
                        ):
                            self.assertNotIn(
                                node.func.attr,
                                self.FORBIDDEN_OS_ATTRS,
                                f"Forbidden os.{node.func.attr} in {name}",
                            )

                elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                    lowered = node.value.lower()
                    for forbidden in self.FORBIDDEN_LITERALS:
                        self.assertNotIn(
                            forbidden,
                            lowered,
                            f"Forbidden string literal {forbidden!r} in {name}",
                        )

    def test_scenarios_module_does_not_import_os_or_pathlib(self) -> None:
        """Ensure scenarios.py performs ALL filesystem actions exclusively through Sandbox."""
        tree = ast.parse((TESTLAB_DIR / "scenarios.py").read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertNotIn("os", imported)
        self.assertNotIn("pathlib", imported)


if __name__ == "__main__":
    unittest.main()
