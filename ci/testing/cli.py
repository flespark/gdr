"""Unified public CLI: cache, validation, mutation, extension, fuzz, QEMU, CI."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from .cache import CACHE, initialize
from .containers import PROFILE_NAMES
from .matrix import (
    GROUPS,
    OPT_LEVELS,
    SUPPORTED,
    apply_matrix_overrides,
    matrix_build_only,
    select,
)
from .pipelines import (
    PIPELINE_NAMES,
    PIPELINES,
    detect_changed_files,
    format_plan_text,
    recommend_plan,
    run_pipeline,
)
from .reports import bundle_scope, collect_status, format_status_text


def parser() -> argparse.ArgumentParser:
    """Describe public commands without creating caches or probing tools."""
    root = argparse.ArgumentParser(
        description="GDR unified verification CLI: one cache, one entry point.",
        epilog=(
            "Examples: list; validate; mutation --changed; extension --package; "
            "fuzz smoke --no-angr; run freertos mps2-an385 11.1.0 full --opt Os; "
            "ci validate; plan --changed. Use COMMAND --help for details."
        ),
    )
    commands = root.add_subparsers(dest="command", required=True)

    cache_cmd = commands.add_parser("cache", help="initialize or inspect ci/.cache")
    cache_cmd.add_argument("action", choices=("init", "path"))
    cache_cmd.add_argument(
        "--directory", type=Path, help="link an absent ci/.cache to this directory"
    )

    commands.add_parser(
        "setup", help="register installed tools in the platform-specific cache"
    )

    listing = commands.add_parser(
        "list", help="list supported firmware coordinates without running tools"
    )
    listing.add_argument("group", choices=GROUPS, nargs="?", default="all")
    listing.add_argument(
        "--json", action="store_true", dest="as_json", help="emit JSON lane metadata"
    )

    for name in ("doctor", "build", "run"):
        cmd = commands.add_parser(
            name,
            help={
                "doctor": "verify tools for one lane",
                "build": "prepare one firmware cache cell",
                "run": "build if necessary, then run pytest",
            }[name],
        )
        cmd.add_argument("rtos", choices=("rtthread", "freertos", "bare"))
        cmd.add_argument("target")
        cmd.add_argument("version")
        cmd.add_argument("variant", nargs="?")
        cmd.add_argument(
            "--opt",
            default=None,
            help=f"orthogonal GCC optimization level ({', '.join(OPT_LEVELS)})",
        )
        cmd.add_argument(
            "--toolchain",
            default=None,
            help="override cross-compiler directory (bin dir or toolchain root)",
        )
        cmd.add_argument(
            "--rebuild", action="store_true", help="ignore the firmware manifest"
        )
        cmd.add_argument(
            "--gdb12",
            action="store_true",
            help="require GDB 12 and embedded Python 3.10",
        )
        cmd.add_argument(
            "--gdb",
            default=None,
            help="override the GDB executable used by doctor and pytest",
        )

    matrix_cmd = commands.add_parser(
        "matrix", help="run a named matrix using the same lane runner"
    )
    matrix_cmd.add_argument("group", choices=GROUPS)
    matrix_cmd.add_argument(
        "--opt",
        default=None,
        help=f"override GCC optimization level for live lanes ({', '.join(OPT_LEVELS)})",
    )
    matrix_cmd.add_argument(
        "--toolchain",
        default=None,
        help="override cross-compiler directory for every lane in the group",
    )
    matrix_cmd.add_argument("--rebuild", action="store_true")
    matrix_cmd.add_argument("--gdb12", action="store_true")
    matrix_cmd.add_argument(
        "--gdb",
        default=None,
        help="override the GDB executable used by doctor and pytest",
    )

    container_cmd = commands.add_parser(
        "container", help="manage cache-owned Podman environments"
    )
    container_cmd.add_argument("action", choices=("init", "build", "run", "stop"))
    container_cmd.add_argument("--profile", choices=PROFILE_NAMES, default="qemu")
    container_cmd.add_argument("--platform", choices=("linux/amd64", "linux/arm64"))
    container_cmd.add_argument(
        "--no-build", action="store_true", help="require an existing image"
    )
    container_cmd.add_argument(
        "--no-start",
        action="store_true",
        help="do not start or heal the CI Podman machine for build/run",
    )

    validate_cmd = commands.add_parser(
        "validate",
        help="run static checks (ruff/pyright/docs/Vale/hooks), unit coverage, and Zensical docs",
    )
    validate_cmd.add_argument(
        "--scope",
        choices=("all", "static", "unit", "docs", "cached-elfs"),
        default="all",
        help="subset of host validation to execute (default: all)",
    )
    validate_cmd.add_argument(
        "--rtos",
        choices=("all", "rtthread", "freertos"),
        default="all",
        help="RTOS fixture family for --scope cached-elfs (default: all)",
    )
    validate_cmd.add_argument(
        "--skip-hooks",
        action="store_true",
        help="skip pre-commit repository hooks during static validation",
    )
    validate_cmd.add_argument(
        "--python",
        default=None,
        help="override Python interpreter used to synchronize the uv environment",
    )

    mutation_cmd = commands.add_parser(
        "mutation", help="run isolated Tier 1 mutmut mutation testing"
    )
    mut_mode = mutation_cmd.add_mutually_exclusive_group(required=True)
    mut_mode.add_argument(
        "--module",
        action="append",
        dest="modules",
        default=None,
        help="Tier 1 module path to mutate (repeatable)",
    )
    mut_mode.add_argument(
        "--changed",
        action="store_true",
        help="mutate Tier 1 modules changed against --base",
    )
    mut_mode.add_argument(
        "--all",
        action="store_true",
        dest="run_all",
        help="mutate all Tier 1 modules in tests/coverage_mutation_tiers.json",
    )
    mutation_cmd.add_argument(
        "--base",
        default="origin/main",
        help="base git ref for --changed (or 'auto' for CNB PR resolution)",
    )
    mutation_cmd.add_argument("--threshold", type=float, default=None)
    mutation_cmd.add_argument("--show-survivors", action="store_true")
    mutation_cmd.add_argument("--only-covered", action="store_true")
    mutation_cmd.add_argument("--keep-scratch", action="store_true")

    ext_cmd = commands.add_parser(
        "extension", help="vendor, type-check, test, and optionally package vscode/"
    )
    ext_cmd.add_argument(
        "--package", action="store_true", help="build and package gdb-rtos-views.vsix"
    )
    ext_cmd.add_argument(
        "--no-install",
        action="store_true",
        help="skip npm ci (reuse existing vscode/node_modules)",
    )

    compat_cmd = commands.add_parser(
        "compat-gdb",
        help="run GDB Python API checks and GDB 12 / latest closed-loop baselines",
    )
    compat_cmd.add_argument(
        "action",
        choices=("api", "gdb12", "latest", "all-distros"),
        nargs="?",
        default="api",
    )
    compat_cmd.add_argument("--gdb", default=None)
    compat_cmd.add_argument("--expected-major", type=int, default=None)
    compat_cmd.add_argument("--min-major", type=int, default=None)
    compat_cmd.add_argument("--no-imports", action="store_true")
    compat_cmd.add_argument("--prefix", type=Path, default=Path("/opt/gdb-latest"))
    compat_cmd.add_argument("--skip-build", action="store_true")
    compat_cmd.add_argument("--no-build", action="store_true")
    compat_cmd.add_argument("--no-start", action="store_true")

    fuzz_cmd = commands.add_parser(
        "fuzz",
        help="run differential unwind fuzzing and Unicorn init-slice/switch-step checks",
    )
    fuzz_cmd.add_argument(
        "mode",
        choices=(
            "corpus",
            "smoke",
            "campaign",
            "replay",
            "init-slice",
            "switch-step",
            "afl-worker",
        ),
    )

    ci_cmd = commands.add_parser(
        "ci", help="execute complete .cnb.yml verification pipelines locally"
    )
    ci_cmd.add_argument(
        "pipeline",
        choices=(*PIPELINE_NAMES, "all"),
        nargs="?",
        default=None,
    )
    ci_cmd.add_argument(
        "--list", action="store_true", dest="list_pipelines", help="list CI pipelines"
    )
    ci_cmd.add_argument(
        "--json", action="store_true", dest="as_json", help="emit JSON with --list"
    )
    ci_cmd.add_argument(
        "--host",
        action="store_true",
        help="run directly on the host instead of inside Podman containers",
    )
    ci_cmd.add_argument("--no-build", action="store_true")
    ci_cmd.add_argument("--no-start", action="store_true")

    plan_cmd = commands.add_parser(
        "plan", help="compute minimal regression commands for changed files"
    )
    plan_cmd.add_argument(
        "--changed",
        action="store_true",
        help="inspect git diff and working tree changes",
    )
    plan_cmd.add_argument(
        "--base", default="origin/main", help="base git ref for --changed"
    )
    plan_cmd.add_argument(
        "--files",
        nargs="+",
        default=None,
        help="explicit repository-relative file paths to plan for",
    )
    plan_cmd.add_argument(
        "--json", action="store_true", dest="as_json", help="emit machine-readable JSON"
    )

    status_cmd = commands.add_parser(
        "status", help="inspect ci/.cache readiness and latest verification reports"
    )
    status_cmd.add_argument(
        "--json", action="store_true", dest="as_json", help="emit machine-readable JSON"
    )

    bundle_cmd = commands.add_parser(
        "bundle", help="archive verification logs and reports into a .tar.gz bundle"
    )
    bundle_cmd.add_argument(
        "scope",
        help="report scope or pipeline name (e.g. validate, mutation, fuzz, rtthread, all)",
    )
    bundle_cmd.add_argument(
        "--output",
        type=Path,
        required=True,
        help="destination .tar.gz archive path",
    )

    return root


def _dispatch_fuzz(argv_tail: list[str], forwarded: list[str]) -> int:
    from .checks import run_fuzz

    mode = argv_tail[0]
    run_fuzz(mode, [*argv_tail[1:], *forwarded])
    return 0


def main(argv: list[str] | None = None) -> int:
    """Dispatch CLI commands, forwarding arguments after an explicit ``--``."""
    args = list(sys.argv[1:] if argv is None else argv)
    forwarded: list[str] = []
    if "--" in args:
        split = args.index("--")
        args, forwarded = args[:split], args[split + 1 :]
    cli = parser()
    # NOTE: `fuzz <mode>` forwards runner flags directly without requiring `--`.
    if (
        len(args) >= 2
        and args[0] == "fuzz"
        and not args[1].startswith("-")
        and not any(h in args[:2] for h in ("-h", "--help"))
    ):
        cli.parse_args(args[:2])
        try:
            return _dispatch_fuzz(args[1:], forwarded)
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            print(f"[gdr-ci] FAILED: {exc}", file=sys.stderr)
            return 1
        except KeyboardInterrupt:
            return 130
    options = cli.parse_args(args)
    if forwarded and options.command not in ("run", "matrix", "container", "fuzz"):
        cli.error("only run, matrix, container run, and fuzz accept arguments after --")
    try:
        if options.command == "cache":
            if options.action == "init":
                initialize(options.directory, prompt=options.directory is None)
            elif options.directory:
                cli.error("cache path does not accept --directory")
            print(f"{CACHE} -> {CACHE.resolve()}")
            return 0
        if options.command == "list":
            lanes = SUPPORTED if options.group == "all" else GROUPS[options.group]
            if options.as_json:
                print(
                    json.dumps(
                        [
                            {
                                "key": lane.key,
                                "rtos": lane.rtos,
                                "target": lane.target,
                                "version": lane.version,
                                "variant": lane.variant,
                                "opt": lane.opt,
                                "architecture": lane.architecture,
                            }
                            for lane in lanes
                        ],
                        indent=2,
                    )
                )
            else:
                for lane in lanes:
                    print(lane.key)
            return 0
        if options.command == "status":
            status = collect_status()
            if options.as_json:
                print(json.dumps(status, indent=2))
            else:
                print(format_status_text(status))
            return 0
        if options.command == "plan":
            changed_files = (
                list(options.files)
                if options.files is not None
                else detect_changed_files(options.base)
            )
            plan = recommend_plan(
                changed_files,
                base=None if options.files is not None else options.base,
            )
            if options.as_json:
                print(json.dumps(plan, indent=2))
            else:
                print(format_plan_text(plan))
            return 0
        if options.command == "bundle":
            archive_path, included = bundle_scope(options.scope, options.output)
            print(
                f"[gdr-ci] bundled {len(included)} item(s) for {options.scope} -> {archive_path}"
            )
            return 0
        if options.command == "ci":
            if options.list_pipelines or options.pipeline is None:
                payload = [
                    {
                        "name": spec.name,
                        "description": spec.description,
                        "stages": [
                            {
                                "name": st.name,
                                "profile": st.profile,
                                "command": list(st.command),
                            }
                            for st in spec.stages
                        ],
                    }
                    for spec in PIPELINES.values()
                ]
                if options.as_json:
                    print(json.dumps(payload, indent=2))
                else:
                    for spec in PIPELINES.values():
                        print(f"{spec.name:18s} {spec.description}")
                return 0
            run_pipeline(
                options.pipeline,
                mode="host" if options.host else "container",
                no_build=options.no_build,
                no_start=options.no_start,
            )
            return 0
        if options.command == "container":
            from .containers import container_command

            if forwarded and options.action != "run":
                cli.error("only container run accepts a forwarded command")
            container_command(
                options.action,
                options.profile,
                options.platform,
                options.no_build,
                forwarded,
                no_start=options.no_start,
            )
            return 0
        if options.command == "validate":
            from .checks import run_validate

            run_validate(
                scope=options.scope,
                skip_hooks=options.skip_hooks,
                python_bin=options.python,
                rtos=options.rtos,
            )
            return 0
        if options.command == "mutation":
            from .checks import run_mutation

            run_mutation(
                modules=options.modules,
                changed=options.changed,
                base=options.base,
                run_all=options.run_all,
                threshold=options.threshold,
                show_survivors=options.show_survivors,
                only_covered=options.only_covered,
                keep_scratch=options.keep_scratch,
            )
            return 0
        if options.command == "extension":
            from .checks import run_extension

            run_extension(package=options.package, no_install=options.no_install)
            return 0
        if options.command == "compat-gdb":
            from .checks import run_compat_gdb

            run_compat_gdb(
                options.action,
                gdb=options.gdb,
                expected_major=options.expected_major,
                min_major=options.min_major,
                no_imports=options.no_imports,
                prefix=options.prefix,
                skip_build=options.skip_build,
                no_build=options.no_build,
                no_start=options.no_start,
            )
            return 0
        if options.command == "fuzz":
            return _dispatch_fuzz([options.mode], forwarded)

        from .runner import build, doctor, preflight, register_tools, run

        if options.command == "setup":
            register_tools()
            return 0
        lanes = (
            apply_matrix_overrides(
                GROUPS[options.group],
                opt=options.opt,
                toolchain=options.toolchain,
            )
            if options.command == "matrix"
            else (
                select(
                    options.rtos,
                    options.target,
                    options.version,
                    options.variant,
                    opt=options.opt,
                    toolchain=options.toolchain,
                ),
            )
        )
        initialize(prompt=True)
        register_tools()
        compatibility = options.gdb12 or getattr(options, "group", None) == "gdb12"
        gdb_kw = {"gdb": options.gdb} if getattr(options, "gdb", None) else {}
        if options.command == "matrix":
            preflight(
                [lane for lane in lanes if forwarded or not matrix_build_only(lane)],
                compatibility=compatibility,
                **gdb_kw,
            )
        for lane in lanes:
            if options.command == "doctor":
                doctor(lane, compatibility=options.gdb12, **gdb_kw)
            elif options.command == "build" or (
                options.command == "matrix"
                and not forwarded
                and matrix_build_only(lane)
            ):
                build(lane, rebuild=options.rebuild)
            else:
                run(
                    lane,
                    forwarded,
                    rebuild=options.rebuild,
                    compatibility=compatibility,
                    check_tools=options.command != "matrix",
                    **gdb_kw,
                )
        return 0
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"[gdr-ci] FAILED: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
