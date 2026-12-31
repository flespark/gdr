"""Single-source CI pipeline catalog and Agent change-impact verification planner."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .cache import ROOT
from .checks import run_compat_gdb, run_extension, run_fuzz, run_mutation, run_validate
from .containers import container_command
from .matrix import GROUPS, matrix_build_only
from .runner import build, preflight, register_tools, run

_TIER_MANIFEST_REL = Path("tests/coverage_mutation_tiers.json")


@dataclass(frozen=True)
class PipelineStage:
    """One executable stage inside a CI verification pipeline."""

    name: str
    profile: str
    command: tuple[str, ...]
    platform: str | None = None


@dataclass(frozen=True)
class PipelineSpec:
    """Authoritative verification pipeline mirroring `.cnb.yml`."""

    name: str
    description: str
    stages: tuple[PipelineStage, ...]
    bundle_scope: str


PIPELINES: dict[str, PipelineSpec] = {
    "validate": PipelineSpec(
        name="validate",
        description="Static lint/types/docs/Vale/hooks, unit coverage (Py 3.14 & 3.10), and Zensical docs build",
        bundle_scope="validate",
        stages=(
            PipelineStage(
                "static-py314",
                "qemu",
                ("validate", "--scope", "static", "--python", "3.14"),
            ),
            PipelineStage(
                "unit-py314",
                "qemu",
                ("validate", "--scope", "unit", "--python", "3.14"),
            ),
            PipelineStage(
                "docs-py314",
                "qemu",
                ("validate", "--scope", "docs", "--python", "3.14"),
            ),
            PipelineStage(
                "unit-py310",
                "qemu",
                ("validate", "--scope", "unit", "--python", "3.10"),
            ),
        ),
    ),
    "mutation-pr": PipelineSpec(
        name="mutation-pr",
        description="Incremental Tier 1 mutmut mutation gate for modified modules",
        bundle_scope="mutation",
        stages=(
            PipelineStage(
                "mutation-changed",
                "validate",
                ("mutation", "--changed", "--base", "auto"),
            ),
        ),
    ),
    "mutation-tier1": PipelineSpec(
        name="mutation-tier1",
        description="Full Tier 1 mutmut sweep across all pure logic modules",
        bundle_scope="mutation",
        stages=(PipelineStage("mutation-all", "validate", ("mutation", "--all")),),
    ),
    "extension": PipelineSpec(
        name="extension",
        description="VS Code extension vendor, schema handshake, type-check, tests, and VSIX package",
        bundle_scope="extension",
        stages=(PipelineStage("extension", "extension", ("extension", "--package")),),
    ),
    "compat-gdb": PipelineSpec(
        name="compat-gdb",
        description="GDB 12/13/15/16/latest API checks and GDB 12 / Python 3.10 Cortex-A9 closed-loop",
        bundle_scope="compat-gdb",
        stages=(
            PipelineStage(
                "compat-gdb-all",
                "gdb12",
                ("compat-gdb", "all-distros"),
                platform="linux/amd64",
            ),
        ),
    ),
    "compat-gdb-latest": PipelineSpec(
        name="compat-gdb-latest",
        description="Build latest stable upstream GNU GDB, verify API, and run Cortex-A9 closed-loop",
        bundle_scope="compat-gdb-latest",
        stages=(
            PipelineStage(
                "compat-gdb-latest",
                "gdb-latest",
                ("compat-gdb", "latest"),
                platform="linux/amd64",
            ),
        ),
    ),
    "bare-eh-frame": PipelineSpec(
        name="bare-eh-frame",
        description="RTOS-independent RV64 .eh_frame/.eh_frame_hdr CFI closed-loop suite",
        bundle_scope="bare-eh-frame",
        stages=(PipelineStage("bare", "qemu", ("matrix", "bare")),),
    ),
    "rtthread": PipelineSpec(
        name="rtthread",
        description="RT-Thread closed-loop matrix (ARM Cortex-M, Cortex-A9, RISC-V, and opt lanes)",
        bundle_scope="rtthread",
        stages=(
            PipelineStage(
                "rtthread-arm-ports", "qemu", ("matrix", "rtthread-arm-ports")
            ),
            PipelineStage("rtthread-a9", "qemu", ("matrix", "rtthread-a9")),
            PipelineStage("rtthread-riscv", "qemu", ("matrix", "rtthread-riscv")),
            PipelineStage("rtthread-opt", "qemu", ("matrix", "rtthread-opt")),
            PipelineStage(
                "rtthread-cached-elfs",
                "qemu",
                ("validate", "--scope", "cached-elfs", "--rtos", "rtthread"),
            ),
        ),
    ),
    "freertos": PipelineSpec(
        name="freertos",
        description="FreeRTOS closed-loop matrix (snapshot, config, version, ARM/RISC-V ports, and opt lanes)",
        bundle_scope="freertos",
        stages=(
            PipelineStage("freertos-snapshot", "qemu", ("matrix", "freertos-snapshot")),
            PipelineStage("freertos-config", "qemu", ("matrix", "freertos-config")),
            PipelineStage(
                "freertos-arm-version", "qemu", ("matrix", "freertos-arm-version")
            ),
            PipelineStage("freertos-arm-m0", "qemu", ("matrix", "freertos-arm-m0")),
            PipelineStage("freertos-arm-m4", "qemu", ("matrix", "freertos-arm-m4")),
            PipelineStage("freertos-arm-m33", "qemu", ("matrix", "freertos-arm-m33")),
            PipelineStage(
                "freertos-arm-smp-mpu", "qemu", ("matrix", "freertos-arm-smp-mpu")
            ),
            PipelineStage("freertos-rv32", "qemu", ("matrix", "freertos-rv32")),
            PipelineStage("freertos-rv64", "qemu", ("matrix", "freertos-rv64")),
            PipelineStage("freertos-opt", "qemu", ("matrix", "freertos-opt")),
            PipelineStage(
                "freertos-cached-elfs",
                "qemu",
                ("validate", "--scope", "cached-elfs", "--rtos", "freertos"),
            ),
        ),
    ),
    "fuzz-unwind": PipelineSpec(
        name="fuzz-unwind",
        description="Differential angr + AFL++ unicornafl unwind fuzzing (smoke + campaign)",
        bundle_scope="fuzz-unwind",
        stages=(
            PipelineStage("fuzz-smoke", "fuzz", ("fuzz", "smoke", "--jobs", "auto")),
            PipelineStage(
                "fuzz-campaign",
                "fuzz",
                ("fuzz", "campaign", "--jobs", "auto", "--duration", "300"),
            ),
        ),
    ),
}
PIPELINE_NAMES: tuple[str, ...] = tuple(PIPELINES)
DEFAULT_ALL_PIPELINES: tuple[str, ...] = (
    "validate",
    "mutation-pr",
    "extension",
    "compat-gdb",
    "bare-eh-frame",
    "rtthread",
    "freertos",
    "fuzz-unwind",
)


def _run_host_stage(stage: PipelineStage) -> None:
    cmd = stage.command
    head = cmd[0]
    if head == "validate":
        scope = cmd[cmd.index("--scope") + 1] if "--scope" in cmd else "all"
        rtos = cmd[cmd.index("--rtos") + 1] if "--rtos" in cmd else "all"
        run_validate(scope=scope, rtos=rtos)
        return
    if head == "mutation":
        if "--all" in cmd:
            run_mutation(run_all=True)
        else:
            base = cmd[cmd.index("--base") + 1] if "--base" in cmd else "auto"
            run_mutation(changed=True, base=base)
        return
    if head == "extension":
        run_extension(package="--package" in cmd)
        return
    if head == "compat-gdb":
        action = cmd[1] if len(cmd) > 1 else "api"
        run_compat_gdb("gdb12" if action == "all-distros" else action)
        return
    if head == "fuzz":
        run_fuzz(cmd[1], list(cmd[2:]))
        return
    if head == "matrix":
        group = cmd[1]
        register_tools()
        lanes = GROUPS[group]
        preflight([lane for lane in lanes if not matrix_build_only(lane)])
        for lane in lanes:
            if matrix_build_only(lane):
                build(lane)
            else:
                run(lane, [], check_tools=False)
        return
    raise ValueError(f"unsupported stage command: {cmd!r}")


def run_pipeline(
    target: str,
    *,
    mode: str = "container",
    no_build: bool = False,
    no_start: bool = False,
) -> None:
    """Run one named CI pipeline or ``all`` locally in containers or on host."""
    names = DEFAULT_ALL_PIPELINES if target == "all" else (target,)
    for name in names:
        spec = PIPELINES.get(name)
        if spec is None:
            raise ValueError(
                f"unknown CI pipeline: {name!r}; expected one of {', '.join(PIPELINE_NAMES)}, all"
            )
        print(f"[gdr-ci] === pipeline: {spec.name} ({mode}) ===", flush=True)
        for stage in spec.stages:
            if mode == "host":
                _run_host_stage(stage)
                continue
            if stage.command[:2] == ("compat-gdb", "all-distros"):
                run_compat_gdb("all-distros", no_build=no_build, no_start=no_start)
                continue
            container_command(
                "run",
                stage.profile,
                stage.platform,
                no_build,
                list(stage.command),
                no_start=no_start,
            )


def detect_changed_files(base: str = "origin/main") -> list[str]:
    """Return sorted repo-relative modified/untracked files against *base*."""
    changed: set[str] = set()
    for spec in (f"{base}...HEAD", base, "HEAD"):
        proc = subprocess.run(
            ["git", "diff", "--name-only", "--diff-filter=ACMR", spec],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            changed.update(
                line.strip().replace("\\", "/")
                for line in proc.stdout.splitlines()
                if line.strip()
            )
            break
    status = subprocess.run(
        ["git", "status", "--porcelain=v1"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if status.returncode == 0:
        for line in status.stdout.splitlines():
            if len(line) < 4:
                continue
            path_text = line[3:].strip()
            if " -> " in path_text:
                path_text = path_text.split(" -> ", 1)[1]
            if path_text and not path_text.startswith("ci/.cache/"):
                changed.add(path_text.replace("\\", "/"))
    return sorted(changed)


def _load_tier_manifest() -> tuple[dict[str, list[str]], set[str]]:
    manifest_path = ROOT / _TIER_MANIFEST_REL
    if not manifest_path.is_file():
        return {}, set()
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    tier1 = {
        mod: list(entry.get("tests", ()))
        for mod, entry in data.get("tier1", {}).items()
        if isinstance(entry, dict)
    }
    tier2 = set(data.get("tier2", {}).keys())
    return tier1, tier2


def _add_unique(items: list[str], value: str) -> None:
    if value not in items:
        items.append(value)


def _is_unwind_or_decoder_path(path: str) -> bool:
    return (
        "/backtrace/" in path
        or path.startswith("src/core/insn_")
        or path in {"src/core/elf.py", "src/core/stack_frame_parser.py"}
        or path.endswith(("/stackpc.py", "/stack_frame_profile.py"))
    )


def _normalize_relpath(raw: str) -> str:
    cleaned = raw.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _dedupe_unit_targets(targets: Sequence[str]) -> list[str]:
    dirs = [t.rstrip("/") for t in targets if not t.endswith(".py")]
    result: list[str] = []
    for target in targets:
        if target.endswith(".py") and any(target.startswith(d + "/") for d in dirs):
            continue
        _add_unique(result, target)
    return result


def recommend_plan(files: Sequence[str], *, base: str | None = None) -> dict[str, Any]:
    """Compute a minimal, deterministic verification plan from changed repo paths."""
    normalized = sorted({_normalize_relpath(f) for f in files if _normalize_relpath(f)})
    tier1, tier2 = _load_tier_manifest()

    unit_tests: list[str] = []
    mutation_modules: list[str] = []
    commands: list[str] = []
    pipelines: list[str] = []
    reasons: list[str] = []

    need_static = False
    need_unit_full = False
    need_docs = False
    need_extension = False
    need_compat_gdb = False
    need_fuzz_smoke = False
    need_fuzz_rtos = False
    matrix_groups: list[str] = []

    for path in normalized:
        if path.startswith("src/"):
            need_static = True
            need_unit_full = True
            if path in tier1:
                _add_unique(mutation_modules, path)
                for test_file in tier1[path]:
                    _add_unique(unit_tests, test_file)
            elif path in tier2:
                stem = Path(path).stem
                pkg = Path(path).parts[1] if len(Path(path).parts) > 2 else "core"
                candidate = f"tests/unit/{pkg}/test_{stem}.py"
                if (ROOT / candidate).is_file():
                    _add_unique(unit_tests, candidate)
            if _is_unwind_or_decoder_path(path):
                need_fuzz_smoke = True
                need_fuzz_rtos = True
                _add_unique(matrix_groups, "opt")
                if any(tok in path for tok in ("cfi", "elf", "riscv", "expr")):
                    _add_unique(matrix_groups, "bare")
            if path.startswith("src/rtthread/"):
                _add_unique(matrix_groups, "rtthread-ports")
            elif path.startswith("src/freertos/"):
                _add_unique(matrix_groups, "freertos-ports")
            elif path.startswith("src/core/") or path == "src/gdr.py":
                _add_unique(matrix_groups, "smoke")
                need_compat_gdb = True
            if path.endswith(("commands.py", "help.py", "gdr.py")):
                need_docs = True
            if path.endswith(("api.py", "adapter.py", "presentation.py")):
                need_extension = True
        elif path.startswith("tests/unit/"):
            need_static = True
            if Path(path).name.startswith("test_") and path.endswith(".py"):
                _add_unique(unit_tests, path)
            need_unit_full = True
        elif path.startswith("tests/fuzz/"):
            need_static = True
            _add_unique(unit_tests, "tests/unit/fuzz")
            need_fuzz_smoke = True
        elif path.startswith("tests/integration/"):
            need_static = True
            if path.startswith("tests/integration/rtthread/"):
                _add_unique(matrix_groups, "rtthread-ports")
            elif path.startswith("tests/integration/freertos/"):
                _add_unique(matrix_groups, "freertos-ports")
            elif path.startswith("tests/integration/bare/"):
                _add_unique(matrix_groups, "bare")
            else:
                _add_unique(matrix_groups, "smoke")
        elif path.startswith("tests/support/") or path == str(_TIER_MANIFEST_REL):
            need_static = True
            need_unit_full = True
            if path.startswith("tests/support/"):
                _add_unique(matrix_groups, "smoke")
        elif path.startswith("vscode/"):
            need_static = True
            need_extension = True
        elif path.startswith("docs/") or path in {
            "README.md",
            "README.zh-CN.md",
            "AGENTS.md",
            "CHANGELOG.md",
            "zensical.toml",
            "zensical.zh.toml",
        }:
            need_static = True
            need_docs = True
        elif path.startswith("ci/fixture/"):
            need_static = True
            if path.startswith("ci/fixture/rtthread/"):
                _add_unique(matrix_groups, "rtthread")
            elif path.startswith("ci/fixture/freertos/"):
                _add_unique(matrix_groups, "freertos")
            elif path.startswith("ci/fixture/bare/"):
                _add_unique(matrix_groups, "bare")
        elif path.startswith("ci/") or path in {
            ".cnb.yml",
            ".github/workflows/ci.yml",
            "pyproject.toml",
            "uv.lock",
        }:
            need_static = True
            _add_unique(unit_tests, "tests/unit/ci")
            need_unit_full = True
            if path in {"ci/checks/gdb_api.py", "ci/containers/Dockerfile.gdb12"}:
                need_compat_gdb = True

    unit_tests = _dedupe_unit_targets(unit_tests)
    if unit_tests:
        _add_unique(commands, "uv run pytest " + " ".join(unit_tests))
    if need_static:
        _add_unique(commands, "python3 ci/test.py validate --scope static")
        _add_unique(pipelines, "validate")
    if need_unit_full:
        _add_unique(commands, "python3 ci/test.py validate --scope unit")
        _add_unique(pipelines, "validate")
    if need_docs:
        _add_unique(commands, "python3 ci/test.py validate --scope docs")
        _add_unique(pipelines, "validate")
    if mutation_modules:
        mod_flags = " ".join(f"--module {m}" for m in mutation_modules)
        _add_unique(commands, f"python3 ci/test.py mutation {mod_flags}")
        _add_unique(pipelines, "mutation-pr")
        reasons.append(
            f"{len(mutation_modules)} Tier 1 module(s) require mutation gating"
        )
    if need_extension:
        _add_unique(commands, "python3 ci/test.py extension --package")
        _add_unique(pipelines, "extension")
    if need_compat_gdb:
        _add_unique(commands, "python3 ci/test.py compat-gdb api")
        _add_unique(pipelines, "compat-gdb")
    if need_fuzz_smoke:
        if need_fuzz_rtos:
            _add_unique(
                commands,
                "python3 ci/test.py fuzz smoke --no-angr --include-init-slice --include-switch-step",
            )
        else:
            _add_unique(commands, "python3 ci/test.py fuzz smoke --no-angr")
        _add_unique(pipelines, "fuzz-unwind")
    for group in matrix_groups:
        _add_unique(commands, f"python3 ci/test.py matrix {group}")
        if group.startswith("rtthread"):
            _add_unique(pipelines, "rtthread")
        elif group.startswith("freertos"):
            _add_unique(pipelines, "freertos")
        elif group == "bare":
            _add_unique(pipelines, "bare-eh-frame")
        else:
            _add_unique(pipelines, "rtthread")
            _add_unique(pipelines, "freertos")

    return {
        "version": 1,
        "base": base,
        "changed_files": normalized,
        "unit_tests": unit_tests,
        "mutation_modules": mutation_modules,
        "matrix_groups": matrix_groups,
        "pipelines": pipelines,
        "commands": commands,
        "reasons": reasons,
    }


def format_plan_text(plan: dict[str, Any]) -> str:
    """Render :func:`recommend_plan` output for human and Agent terminals."""
    changed = plan["changed_files"]
    if not changed:
        return "No changed files detected; no verification commands required."
    lines = [f"Changed files ({len(changed)}):"]
    lines.extend(f"  - {item}" for item in changed[:20])
    if len(changed) > 20:
        lines.append(f"  ... ({len(changed) - 20} more)")
    if plan["pipelines"]:
        lines.append("Affected CI pipelines: " + ", ".join(plan["pipelines"]))
    lines.append("Recommended verification commands (fast -> full):")
    lines.extend(f"  {cmd}" for cmd in plan["commands"])
    return "\n".join(lines)
