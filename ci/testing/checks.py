"""Unified runners for host validation, mutation, extension, GDB API, and fuzzing."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .cache import CACHE, ROOT, host_id, initialize
from .matrix import GROUPS, matrix_build_only
from .reports import report_dir, summarize_steps, write_summary
from .runner import (
    build,
    cache_lock,
    clear_stale_venv,
    command,
    ensure_uv,
    environment,
    environment_id,
    preflight,
    register_tools,
    run,
)

_VALE_PATTERNS: tuple[str, ...] = ("*.md", "*.py", "*.ts", "*.c", "*.h", "*.S")
_FUZZ_CONTAINER_PYTHON = Path("/opt/fuzz-venv/bin/python")
_CACHED_ELF_CORE_TESTS: tuple[str, ...] = (
    "tests/unit/core/test_oracle_decoders.py",
    "tests/unit/core/test_oracle_unwind_tables.py",
)
_CACHED_ELF_RTOS_TESTS: dict[str, tuple[str, ...]] = {
    "freertos": (
        "tests/unit/freertos/test_riscv_scheduler_switch.py",
        "tests/unit/freertos/test_riscv_trap_unwind.py",
        "tests/unit/freertos/test_scheduler_switch.py",
        "tests/unit/freertos/test_scheduler_switch_ports.py",
    ),
    "rtthread": (
        "tests/unit/rtthread/test_riscv_scheduler_switch.py",
        "tests/unit/rtthread/test_riscv_trap_unwind.py",
        "tests/unit/rtthread/test_scheduler_switch.py",
        "tests/unit/rtthread/test_stack_frame_profile.py",
    ),
}
DISTRO_GDB_MATRIX: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "GDB 13 (Debian bookworm / Py 3.11)",
        "docker.io/library/debian:bookworm-slim",
        ("--expected-major", "13"),
    ),
    (
        "GDB 15 (Ubuntu 24.04 / Py 3.12)",
        "docker.io/library/ubuntu:24.04",
        ("--expected-major", "15"),
    ),
    (
        "GDB 16 (Debian trixie / Py 3.13)",
        "docker.io/library/debian:trixie-slim",
        ("--expected-major", "16"),
    ),
    (
        "GDB latest (Debian sid)",
        "docker.io/library/debian:sid-slim",
        ("--min-major", "16"),
    ),
)


def _venv_python(venv_dir: Path) -> str:
    candidate = venv_dir / "bin" / "python"
    return str(candidate) if candidate.is_file() else sys.executable


def _python_tag(python_bin: str | None) -> str:
    """Return a stable directory/report suffix for the requested Python runtime."""
    if not python_bin:
        return f"py{sys.version_info.major}{sys.version_info.minor}"
    cleaned = Path(python_bin).name.lower().removeprefix("python")
    digits = "".join(ch for ch in cleaned if ch.isalnum())
    return f"py{digits}" if digits else "pycustom"


def _sync_uv_env(
    env: dict[str, str],
    *,
    groups: Sequence[str],
    venv_suffix: str = "",
    python_bin: str | None = None,
) -> tuple[str, dict[str, str], Path]:
    """Ensure ``uv`` and synchronize an isolated cached virtual environment."""
    uv_bin = ensure_uv(env)
    py_suffix = f"-{_python_tag(python_bin)}" if python_bin else ""
    env_name = f"{environment_id()}{py_suffix}{venv_suffix}"
    venv_dir = CACHE.resolve() / "env" / host_id() / env_name
    scoped = dict(env)
    scoped["UV_PROJECT_ENVIRONMENT"] = str(venv_dir)
    sync_args = [uv_bin, "sync", "--locked"]
    for group in groups:
        sync_args += ["--group", group]
    sync_args += ["--python", python_bin or sys.executable]
    with cache_lock(f"env/{host_id()}/{env_name}", wait=True):
        clear_stale_venv(venv_dir)
        command(sync_args, env=scoped)
    return uv_bin, scoped, venv_dir


def _tracked_vale_files() -> list[str]:
    raw = subprocess.check_output(
        ["git", "ls-files", "-z", *_VALE_PATTERNS],
        cwd=ROOT,
    )
    return [
        os.fsdecode(item)
        for item in raw.split(b"\0")
        if item and (ROOT / os.fsdecode(item)).is_file()
    ]


def run_validate(
    *,
    scope: str = "all",
    skip_hooks: bool = False,
    python_bin: str | None = None,
    rtos: str = "all",
) -> None:
    """Run host validation scopes (``static``, ``unit``, ``docs``, ``cached-elfs``, or ``all``)."""
    if rtos != "all" and scope != "cached-elfs":
        raise ValueError("--rtos is only valid with --scope cached-elfs")
    initialize(prompt=True)
    py_tag = _python_tag(python_bin)
    run_label = (
        f"{scope}-{rtos}-{py_tag}" if scope == "cached-elfs" else f"{scope}-{py_tag}"
    )
    run_dir = report_dir("validate", run_label)
    started = time.monotonic()
    steps: list[tuple[str, bool, float]] = []
    artifacts: dict[str, str] = {}
    base_env = environment()
    passed = False
    error_detail = ""

    def _step(
        name: str,
        args: list[str],
        *,
        env: dict[str, str],
        log_name: str | None = None,
    ) -> None:
        t0 = time.monotonic()
        ok = False
        try:
            log_path = run_dir / log_name if log_name else None
            command(args, env=env, log=log_path)
            if log_path is not None:
                artifacts[name] = str(log_path)
            ok = True
        finally:
            steps.append((name, ok, time.monotonic() - t0))

    try:
        scopes = ("static", "unit", "docs") if scope == "all" else (scope,)
        dev_env: dict[str, str] | None = None
        uv_bin: str | None = None
        dev_venv: Path | None = None

        if "static" in scopes or "unit" in scopes or "cached-elfs" in scopes:
            uv_bin, dev_env, dev_venv = _sync_uv_env(
                base_env, groups=("dev",), python_bin=python_bin
            )

        if "static" in scopes:
            assert uv_bin is not None and dev_env is not None and dev_venv is not None
            _step(
                "ruff-check",
                [uv_bin, "run", "--no-sync", "ruff", "check", "."],
                env=dev_env,
            )
            _step(
                "ruff-format",
                [uv_bin, "run", "--no-sync", "ruff", "format", "--check", "."],
                env=dev_env,
            )
            _step(
                "pyright",
                [
                    uv_bin,
                    "run",
                    "--no-sync",
                    "pyright",
                    "--pythonpath",
                    _venv_python(dev_venv),
                ],
                env=dev_env,
            )
            _step(
                "docs-gate",
                [_venv_python(dev_venv), str(ROOT / "ci/checks/docs_gate.py")],
                env=dev_env,
            )
            _step(
                "vale-sync", [uv_bin, "run", "--no-sync", "vale", "sync"], env=dev_env
            )
            vale_files = _tracked_vale_files()
            if vale_files:
                _step(
                    "vale",
                    [uv_bin, "run", "--no-sync", "vale", *vale_files],
                    env=dev_env,
                )
            if not skip_hooks:
                hook_env = dict(dev_env)
                hook_env["SKIP"] = "ruff,ruff-format,pyright,vale,docs-gate"
                _step(
                    "pre-commit",
                    [uv_bin, "run", "--no-sync", "pre-commit", "run", "--all-files"],
                    env=hook_env,
                )

        if "unit" in scopes:
            assert uv_bin is not None and dev_env is not None
            cov_json = run_dir / "coverage.json"
            cov_lcov = run_dir / "coverage.lcov"
            junit_xml = run_dir / "junit.xml"
            artifacts["coverage_json"] = str(cov_json)
            artifacts["coverage_lcov"] = str(cov_lcov)
            artifacts["junit_xml"] = str(junit_xml)
            _step(
                "pytest-unit",
                [
                    uv_bin,
                    "run",
                    "--no-sync",
                    "pytest",
                    "tests/unit",
                    "-v",
                    "--cov",
                    "--cov-report=term-missing",
                    f"--cov-report=json:{cov_json}",
                    f"--cov-report=lcov:{cov_lcov}",
                    f"--junitxml={junit_xml}",
                ],
                env=dev_env,
                log_name="pytest-unit.log",
            )
            if cov_lcov.is_file():
                latest_lcov = CACHE / "reports" / "validate" / "coverage.lcov"
                latest_lcov.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(cov_lcov, latest_lcov)
            _step(
                "coverage-gate",
                [
                    uv_bin,
                    "run",
                    "--no-sync",
                    "python3",
                    str(ROOT / "ci/checks/coverage_gate.py"),
                    "--coverage-json",
                    str(cov_json),
                ],
                env=dev_env,
            )

        if "cached-elfs" in scopes:
            assert uv_bin is not None and dev_env is not None
            selected_rtos = ("freertos", "rtthread") if rtos == "all" else (rtos,)
            for name in selected_rtos:
                fixture_dir = CACHE / "fixtures" / name
                if not any(fixture_dir.glob("**/*.elf")):
                    raise ValueError(
                        f"no cached {name} firmware ELFs under {fixture_dir}"
                    )
            targets = [
                *_CACHED_ELF_CORE_TESTS,
                *(p for name in selected_rtos for p in _CACHED_ELF_RTOS_TESTS[name]),
            ]
            junit_xml = run_dir / "junit.xml"
            artifacts["junit_xml"] = str(junit_xml)
            _step(
                f"pytest-cached-elfs-{rtos}",
                [
                    uv_bin,
                    "run",
                    "--no-sync",
                    "pytest",
                    *targets,
                    "-v",
                    f"--junitxml={junit_xml}",
                ],
                env=dev_env,
                log_name=f"pytest-cached-elfs-{rtos}.log",
            )

        if "docs" in scopes:
            docs_uv, docs_env, docs_venv = _sync_uv_env(
                base_env,
                groups=("docs",),
                venv_suffix="-docs",
                python_bin=python_bin,
            )
            _step(
                "gen-docs-check",
                [
                    _venv_python(docs_venv),
                    str(ROOT / "ci/scripts/gen_docs.py"),
                    "--check",
                ],
                env=docs_env,
            )
            _step(
                "zensical-en",
                [
                    docs_uv,
                    "run",
                    "--no-sync",
                    "--group",
                    "docs",
                    "zensical",
                    "build",
                    "-f",
                    "zensical.toml",
                ],
                env=docs_env,
            )
            _step(
                "zensical-zh",
                [
                    docs_uv,
                    "run",
                    "--no-sync",
                    "--group",
                    "docs",
                    "zensical",
                    "build",
                    "-f",
                    "zensical.zh.toml",
                ],
                env=docs_env,
            )

        passed = True
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        error_detail = str(exc)
        raise
    finally:
        write_summary(
            "validate",
            {
                "passed": passed,
                "mode": scope,
                "python": python_bin
                or f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
                "duration_s": round(time.monotonic() - started, 3),
                "steps": summarize_steps(steps),
                "artifacts": artifacts,
                "detail": scope if passed else f"{scope}: {error_detail}",
            },
            run_dir=run_dir,
        )


def resolve_mutation_base(base: str) -> str:
    """Resolve ``auto`` git base ref for incremental PR mutation runs."""
    if base != "auto":
        return base
    target_sha = os.environ.get("CNB_PULL_REQUEST_TARGET_SHA", "").strip()
    if target_sha:
        check = subprocess.run(
            ["git", "cat-file", "-e", f"{target_sha}^{{commit}}"],
            cwd=ROOT,
            capture_output=True,
            check=False,
        )
        if check.returncode == 0:
            return target_sha
        fetch = subprocess.run(
            ["git", "fetch", "--no-tags", "--depth=1", "origin", target_sha],
            cwd=ROOT,
            check=False,
        )
        if fetch.returncode == 0:
            return "FETCH_HEAD"
    target_branch = os.environ.get("CNB_BRANCH", "").strip() or "main"
    remote_ref = f"origin/{target_branch}"
    check_remote = subprocess.run(
        ["git", "rev-parse", "--verify", remote_ref],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )
    if check_remote.returncode == 0:
        return remote_ref
    subprocess.run(
        ["git", "fetch", "--no-tags", "--depth=1", "origin", target_branch],
        cwd=ROOT,
        check=True,
    )
    return "FETCH_HEAD"


def run_mutation(
    *,
    modules: Sequence[str] | None = None,
    changed: bool = False,
    base: str = "origin/main",
    run_all: bool = False,
    threshold: float | None = None,
    show_survivors: bool = False,
    only_covered: bool = False,
    keep_scratch: bool = False,
) -> None:
    """Execute Tier 1 ``mutmut`` gate inside an isolated cached environment."""
    initialize(prompt=True)
    mode_label = "all" if run_all else ("changed" if changed else "module")
    run_dir = report_dir("mutation", mode_label)
    report_json = run_dir / "mutation_report.json"
    log_path = run_dir / "mutation.log"
    started = time.monotonic()
    passed = False
    error_detail = ""

    try:
        base_env = environment()
        base_env["PYTHONUNBUFFERED"] = "1"
        uv_bin, mut_env, _venv = _sync_uv_env(
            base_env,
            groups=("dev", "mutation"),
            venv_suffix="-mutation",
        )
        args = [
            uv_bin,
            "run",
            "--no-sync",
            "--group",
            "mutation",
            "python3",
            str(ROOT / "ci/checks/mutation_gate.py"),
            "--json-out",
            str(report_json),
        ]
        if run_all:
            args.append("--all")
        elif changed:
            resolved_base = resolve_mutation_base(base)
            args += ["--changed", "--base", resolved_base]
        else:
            for mod in modules or ():
                args += ["--module", mod]
        if threshold is not None:
            args += ["--threshold", str(threshold)]
        if show_survivors:
            args.append("--show-survivors")
        if only_covered:
            args.append("--only-covered")
        if keep_scratch:
            args.append("--keep-scratch")
        command(args, env=mut_env, log=log_path)
        passed = True
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        error_detail = str(exc)
        raise
    finally:
        write_summary(
            "mutation",
            {
                "passed": passed,
                "mode": mode_label,
                "duration_s": round(time.monotonic() - started, 3),
                "artifacts": {
                    "report_json": str(report_json),
                    "log": str(log_path),
                },
                "detail": mode_label if passed else f"{mode_label}: {error_detail}",
            },
            run_dir=run_dir,
        )


def run_extension(*, package: bool = False, no_install: bool = False) -> None:
    """Run VS Code extension vendor, schema, type-check, test, and VSIX steps."""
    initialize(prompt=True)
    run_dir = report_dir("extension", "package" if package else "test")
    started = time.monotonic()
    steps: list[tuple[str, bool, float]] = []
    vscode_dir = ROOT / "vscode"
    env = environment()
    passed = False
    error_detail = ""

    def _step(name: str, args: list[str], *, log_name: str | None = None) -> None:
        t0 = time.monotonic()
        ok = False
        try:
            command(
                args,
                env=env,
                log=run_dir / log_name if log_name else None,
                cwd=vscode_dir,
            )
            ok = True
        finally:
            steps.append((name, ok, time.monotonic() - t0))

    try:
        if not no_install:
            _step("npm-ci", ["npm", "ci", "--no-audit", "--no-fund"])
        _step("vendor", ["npm", "run", "vendor"])
        _step(
            "check-vendored-schema",
            [sys.executable, "scripts/check-vendored-schema.py", "."],
        )
        _step(
            "git-check-ignore",
            ["git", "check-ignore", "-q", "resources/gdr/VERSION"],
        )
        _step("check-types", ["npm", "run", "check-types"])
        _step("test", ["npm", "test"], log_name="extension-test.log")
        if package:
            _step("build", ["npm", "run", "build"])
            _step(
                "vsce-package",
                [
                    "npx",
                    "vsce",
                    "package",
                    "--no-dependencies",
                    "--out",
                    "gdb-rtos-views.vsix",
                ],
            )
        passed = True
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        error_detail = str(exc)
        raise
    finally:
        artifacts: dict[str, str] = {}
        if (run_dir / "extension-test.log").is_file():
            artifacts["log"] = str(run_dir / "extension-test.log")
        vsix = vscode_dir / "gdb-rtos-views.vsix"
        if package and vsix.is_file():
            artifacts["vsix"] = str(vsix)
        write_summary(
            "extension",
            {
                "passed": passed,
                "mode": "package" if package else "test",
                "duration_s": round(time.monotonic() - started, 3),
                "steps": summarize_steps(steps),
                "artifacts": artifacts,
                "detail": "extension" if passed else f"extension: {error_detail}",
            },
            run_dir=run_dir,
        )


def run_compat_gdb(
    action: str,
    *,
    gdb: str | None = None,
    expected_major: int | None = None,
    min_major: int | None = None,
    no_imports: bool = False,
    prefix: Path = Path("/opt/gdb-latest"),
    skip_build: bool = False,
    no_build: bool = False,
    no_start: bool = False,
) -> None:
    """Run GDB Python API checks and GDB 12 / latest closed-loop compatibility."""
    initialize(prompt=True)
    run_dir = report_dir("compat-gdb", action)
    started = time.monotonic()
    steps: list[tuple[str, bool, float]] = []
    env = environment()
    passed = False
    error_detail = ""

    def _run_api(
        name: str,
        *,
        gdb_bin: str,
        exp_major: int | None = None,
        min_maj: int | None = None,
    ) -> None:
        t0 = time.monotonic()
        ok = False
        args = [
            sys.executable,
            str(ROOT / "ci/checks/gdb_api.py"),
            "--gdb",
            gdb_bin,
        ]
        if exp_major is not None:
            args += ["--expected-major", str(exp_major)]
        if min_maj is not None:
            args += ["--min-major", str(min_maj)]
        if no_imports:
            args.append("--no-imports")
        try:
            command(args, env=env, log=run_dir / f"{name}.log")
            ok = True
        finally:
            steps.append((name, ok, time.monotonic() - t0))

    def _run_group(
        group: str, *, compatibility: bool, gdb_override: str | None
    ) -> None:
        t0 = time.monotonic()
        ok = False
        try:
            register_tools()
            lanes = GROUPS[group]
            preflight(
                [lane for lane in lanes if not matrix_build_only(lane)],
                compatibility=compatibility,
                gdb=gdb_override,
            )
            for lane in lanes:
                if matrix_build_only(lane):
                    build(lane)
                else:
                    run(
                        lane,
                        [],
                        compatibility=compatibility,
                        check_tools=False,
                        gdb=gdb_override,
                    )
            ok = True
        finally:
            steps.append((f"matrix-{group}", ok, time.monotonic() - t0))

    try:
        if action == "api":
            _run_api(
                "gdb-api",
                gdb_bin=gdb or "gdb-multiarch",
                exp_major=expected_major,
                min_maj=min_major,
            )
        elif action == "gdb12":
            _run_api(
                "gdb12-api",
                gdb_bin=gdb or "gdb-multiarch",
                exp_major=expected_major if expected_major is not None else 12,
                min_maj=min_major,
            )
            _run_group("gdb12", compatibility=True, gdb_override=gdb)
        elif action == "latest":
            gdb_bin = gdb or str(prefix / "bin" / "gdb-multiarch")
            if not skip_build:
                t0 = time.monotonic()
                ok = False
                try:
                    command(
                        [
                            sys.executable,
                            str(ROOT / "ci/scripts/build_latest_gdb.py"),
                            "--prefix",
                            str(prefix),
                        ],
                        env=env,
                        log=run_dir / "build-latest-gdb.log",
                    )
                    ok = True
                finally:
                    steps.append(("build-latest-gdb", ok, time.monotonic() - t0))
            _run_api(
                "gdb-latest-api",
                gdb_bin=gdb_bin,
                exp_major=expected_major,
                min_maj=min_major if min_major is not None else 16,
            )
            _run_group("gdb-latest", compatibility=False, gdb_override=gdb_bin)
        elif action == "all-distros":
            from .containers import container_command, run_stock_image

            t0 = time.monotonic()
            ok = False
            try:
                container_command(
                    "run",
                    "gdb12",
                    "linux/amd64",
                    no_build,
                    ["compat-gdb", "gdb12"],
                    no_start=no_start,
                )
                ok = True
            finally:
                steps.append(("gdb12-container", ok, time.monotonic() - t0))

            for label, image, api_flags in DISTRO_GDB_MATRIX:
                t1 = time.monotonic()
                ok_d = False
                try:
                    run_stock_image(
                        image,
                        ["bash", "ci/scripts/gdb-api-apt.sh", *api_flags],
                        selected_platform="linux/amd64",
                        no_build=no_build,
                        no_start=no_start,
                    )
                    ok_d = True
                finally:
                    steps.append((label, ok_d, time.monotonic() - t1))
        else:
            raise ValueError(f"unsupported compat-gdb action: {action}")
        passed = True
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        error_detail = str(exc)
        raise
    finally:
        write_summary(
            "compat-gdb",
            {
                "passed": passed,
                "mode": action,
                "duration_s": round(time.monotonic() - started, 3),
                "steps": summarize_steps(steps),
                "detail": action if passed else f"{action}: {error_detail}",
            },
            run_dir=run_dir,
        )


def _has_flag(args: Sequence[str], flag: str) -> bool:
    return any(arg == flag or arg.startswith(flag + "=") for arg in args)


def run_fuzz(mode: str, extra_args: Sequence[str]) -> None:
    """Dispatch differential unwind fuzzing and Unicorn checks via ``tests/fuzz/run.py``."""
    initialize(prompt=True)
    run_dir = report_dir("fuzz", mode)
    started = time.monotonic()
    fuzz_script = ROOT / "tests" / "fuzz" / "run.py"
    forwarded = list(extra_args)
    if mode != "afl-worker" and not _has_flag(forwarded, "--cache-dir"):
        forwarded = ["--cache-dir", str(CACHE / "fuzz"), *forwarded]
    env = environment()
    passed = False
    error_detail = ""

    try:
        if _FUZZ_CONTAINER_PYTHON.is_file():
            cmd = [
                str(_FUZZ_CONTAINER_PYTHON),
                str(fuzz_script),
                "--mode",
                mode,
                *forwarded,
            ]
            run_env = dict(os.environ)
            run_env.setdefault("PYTHONUNBUFFERED", "1")
        else:
            if mode in {"campaign", "afl-worker"} and shutil.which("afl-fuzz") is None:
                raise ValueError(
                    "afl-fuzz is not installed on this host; run: "
                    f"python3 ci/test.py container run --profile fuzz -- fuzz {mode}"
                )
            groups: tuple[str, ...] = (
                ("dev", "fuzz-smoke")
                if mode in {"smoke", "init-slice", "switch-step"}
                else ("dev",)
            )
            suffix = "-fuzz-smoke" if "fuzz-smoke" in groups else ""
            uv_bin, run_env, _venv = _sync_uv_env(
                env, groups=groups, venv_suffix=suffix
            )
            cmd = [
                uv_bin,
                "run",
                "--no-sync",
                *(["--group", "fuzz-smoke"] if "fuzz-smoke" in groups else []),
                "python",
                str(fuzz_script),
                "--mode",
                mode,
                *forwarded,
            ]

        log_path = None if mode == "afl-worker" else (run_dir / f"fuzz-{mode}.log")
        command(cmd, env=run_env, log=log_path)
        passed = True
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        error_detail = str(exc)
        raise
    finally:
        if mode != "afl-worker":
            fuzz_cache = CACHE / "fuzz"
            artifacts: dict[str, str] = {}
            for key, rel in (
                ("telemetry", "telemetry.json"),
                ("campaign_report", "campaign_report.json"),
                ("smoke_report", "smoke_report.json"),
                ("init_slice_report", "init_slice_report.json"),
                ("switch_step_report", "switch_step_report.json"),
                ("corpus_summary", "corpus/summary.json"),
            ):
                candidate = fuzz_cache / rel
                if candidate.is_file():
                    artifacts[key] = str(candidate)
            log_file = run_dir / f"fuzz-{mode}.log"
            if log_file.is_file():
                artifacts["log"] = str(log_file)
            write_summary(
                "fuzz",
                {
                    "passed": passed,
                    "mode": mode,
                    "duration_s": round(time.monotonic() - started, 3),
                    "artifacts": artifacts,
                    "detail": mode if passed else f"{mode}: {error_detail}",
                },
                run_dir=run_dir,
            )


def list_check_modes() -> dict[str, Any]:
    """Expose supported check sub-modes for discovery."""
    return {
        "validate_scopes": ("all", "static", "unit", "docs"),
        "compat_gdb_actions": ("api", "gdb12", "latest", "all-distros"),
        "fuzz_modes": (
            "corpus",
            "smoke",
            "campaign",
            "replay",
            "init-slice",
            "switch-step",
            "afl-worker",
        ),
    }
