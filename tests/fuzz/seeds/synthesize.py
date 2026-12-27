"""Offline angr seed synthesizer with bounded budgets, fallback, and caching."""

from __future__ import annotations

import contextlib
import hashlib
import importlib
import json
import logging
import time
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from core.elf import EM_ARM, EM_RISCV, ElfImage, cpu_of
from core.insn_thumb import decode_thumb
from tests.fuzz.shadow_stack import StaticControlFlowTable

INPUT_BUF_ADDR = 0x30000000
DEFAULT_MAX_INPUT_BYTES = 64
DEFAULT_MAX_STEPS_PER_TARGET = 256
DEFAULT_TIMEOUT_PER_TARGET = 2.0
DEFAULT_LOOP_BOUND = 8

SiteKind = Literal[
    "prologue",
    "shrink_wrap",
    "vfp_spill",
    "epilogue",
    "cold_split",
    "save_restore",
]


_ANGR_NOISY_LOGGERS: tuple[str, ...] = (
    "angr",
    "cle",
    "pyvex",
    "claripy",
    "archinfo",
)


def _silence_angr_loggers() -> None:
    for name in _ANGR_NOISY_LOGGERS:
        logging.getLogger(name).setLevel(logging.ERROR)


def _try_import_angr() -> Any | None:
    try:
        module = importlib.import_module("angr")
    except ImportError:
        return None
    _silence_angr_loggers()
    return module


def _try_import_claripy() -> Any | None:
    try:
        return importlib.import_module("claripy")
    except ImportError:
        return None


@dataclass(frozen=True)
class DiscoveredSite:
    """One interesting unwind verification stop site inside a corpus ELF."""

    pc: int
    kind: SiteKind
    symbol: str


@dataclass(frozen=True)
class SynthesisConfig:
    """Per-target symbolic exploration budgets and seed bounds."""

    max_input_bytes: int = DEFAULT_MAX_INPUT_BYTES
    max_steps_per_target: int = DEFAULT_MAX_STEPS_PER_TARGET
    timeout_per_target: float = DEFAULT_TIMEOUT_PER_TARGET
    loop_bound: int = DEFAULT_LOOP_BOUND
    max_targets: int = 24
    use_angr: bool = True


@dataclass(frozen=True)
class SynthesisSummary:
    """Result metadata from synthesizing or loading cached seeds for one ELF."""

    cell_id: str
    fingerprint: str
    output_dir: Path
    sites_path: Path
    seed_paths: tuple[Path, ...]
    site_count: int
    skipped_sites: int
    skip_reasons: dict[str, int]
    angr_used: bool
    cache_hit: bool


def deterministic_fallback_seeds() -> tuple[bytes, ...]:
    """Return deterministic seed vectors covering all corpus dispatch paths."""
    seeds: list[bytes] = [
        b"",
        b"\x00",
        # Selector 0: shrink-wrap fast path & slow path
        bytes([0, 0x00, 0x11, 0x22, 0x33]),
        bytes([0, 0x10, 0x11, 0x22, 0x33]),
        # Selector 0: tail-call chain
        bytes([0, 0x01, 0x23, 0x45, 0x67]),
        # Selector 0: mutual recursion (shallow, mid, and > MAX_FRAMES=64)
        bytes([0, 0x02, 4, 0x55]),
        bytes([0, 0x02, 24, 0xAA]),
        bytes([0, 0x02, 68, 0xFF]),
        # Selector 0: -msave-restore multi-register spill
        bytes([0, 0x03, 0x12, 0x34, 0x56, 0x78]),
        # Selector 1: Arm VFP d8-d15 spills, VLA alignment, switch & cold split
        bytes([1, 0x00, 0x11, 0x22]),
        bytes([1, 0x05, 0x33, 0x44]),
        bytes([1, 0x09, 0x55, 0x66]),
        bytes([1, 0x0F, 0x77, 0x88]),
        bytes([1, 0xED, 0x99, 0xAA]),
        # Selector 2: LTO static clones
        bytes([2, 0x00, 0x10, 0x20]),
        bytes([2, 0x01, 0x30, 0x40]),
        # Selector 3: pure RTOS algorithmic slices
        bytes([3, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06]),
        bytes([3, 0x02, 0x10, 0x20, 0x30, 0x40]),
        # Selector 4: assembly scalar + non-scalar leaf helpers
        bytes([4, 0x2A]),
    ]
    return tuple(seeds)


def discover_sites_static(elf: ElfImage) -> tuple[DiscoveredSite, ...]:
    """Discover prologue, shrink-wrapped, VFP spill, cold, and epilogue PCs statically."""
    sites: list[DiscoveredSite] = []
    seen: set[tuple[int, SiteKind]] = set()

    def _add(pc: int, kind: SiteKind, symbol: str) -> None:
        key = (pc, kind)
        if key not in seen:
            seen.add(key)
            sites.append(DiscoveredSite(pc=pc, kind=kind, symbol=symbol))

    ignored = {"abort", "memcpy", "memset", "fuzz_root_sentinel"}
    cfg = StaticControlFlowTable.from_elf(elf)
    is_arm = elf.machine == EM_ARM
    cpu = cpu_of(elf)

    for sym in elf.symbols:
        if sym.name in ignored or sym.size == 0:
            continue
        if ".cold" in sym.name or "unlikely" in sym.name:
            _add(sym.start, "cold_split", sym.name)
        else:
            _add(sym.start, "prologue", sym.name)

        if is_arm and (sym.thumb or cpu.isa != "armv7-a"):
            addr = sym.start
            saw_early_return = False
            while addr + 2 <= sym.end:
                insn = decode_thumb(elf, addr, sym.end)
                if isinstance(insn, str):
                    addr += 2
                    continue
                if insn.mnemonic == "vstmdb":
                    _add(addr, "vfp_spill", sym.name)
                if insn.mnemonic == "bx" and insn.operands.get("rm") == 14:
                    saw_early_return = True
                elif saw_early_return and insn.mnemonic in ("push", "stmdb", "sub_sp"):
                    _add(addr, "shrink_wrap", sym.name)
                    saw_early_return = False
                addr += insn.size

    for pc, site in sorted(cfg.sites.items()):
        owner = cfg.enclosing_function(pc) or "<unknown>"
        if owner in ignored:
            continue
        if site.kind == "return":
            _add(pc, "epilogue", owner)
        elif elf.machine == EM_RISCV and site.kind == "call" and site.link_reg == 5:
            _add(pc, "save_restore", owner)

    return tuple(sites)


def _discover_sites_angr(
    elf_path: Path,
    elf: ElfImage,
    angr_mod: Any,
    entry_pc: int,
) -> tuple[DiscoveredSite, ...]:
    """Augment static sites using ``angr.CFGFast`` block discovery."""
    sites = list(discover_sites_static(elf))
    seen = {(s.pc, s.kind) for s in sites}
    try:
        project = angr_mod.Project(str(elf_path), auto_load_libs=False)
        cfg = project.analyses.CFGFast(
            start_at_entry=False,
            function_starts=[
                entry_pc
                | (1 if elf.machine == EM_ARM and cpu_of(elf).isa != "armv7-a" else 0)
            ],
        )
        for func in cfg.kb.functions.values():
            norm = func.addr & ~1 if elf.machine == EM_ARM else func.addr
            if not elf.is_code(norm):
                continue
            name = func.name or f"sub_{norm:#x}"
            if (norm, "prologue") not in seen and (norm, "cold_split") not in seen:
                seen.add((norm, "prologue"))
                sites.append(DiscoveredSite(pc=norm, kind="prologue", symbol=name))
    except Exception:
        pass
    return tuple(sites)


def _solve_targets_with_angr(
    elf_path: Path,
    elf: ElfImage,
    sites: Sequence[DiscoveredSite],
    config: SynthesisConfig,
    angr_mod: Any,
    claripy_mod: Any,
) -> tuple[list[bytes], int, dict[str, int]]:
    """Run bounded symbolic exploration toward *sites* using ``angr.SimulationManager``."""
    try:
        project = angr_mod.Project(str(elf_path), auto_load_libs=False)
    except Exception:
        return [], len(sites), {"project-error": len(sites)}
    is_thumb = elf.machine == EM_ARM and cpu_of(elf).isa != "armv7-a"
    entry_pc = elf.symbol_address("fuzz_entry")
    stack_high = elf.symbol_address("__stack_high") or 0x20010000
    root_pc = elf.symbol_address("fuzz_root_sentinel") or 0
    if entry_pc is None:
        return [], len(sites), {"missing-entry": len(sites)}

    start_addr = entry_pc | (1 if is_thumb else 0)
    targets = [
        site
        for site in sites
        if site.kind
        in ("shrink_wrap", "vfp_spill", "cold_split", "save_restore", "epilogue")
    ][: config.max_targets]

    solved: list[bytes] = []
    skipped = 0
    skip_reasons: dict[str, int] = {}

    def _skip(reason: str) -> None:
        nonlocal skipped
        skipped += 1
        skip_reasons[reason] = skip_reasons.get(reason, 0) + 1

    angr_options = getattr(angr_mod, "options", None)
    add_options: set[Any] = set()
    if angr_options is not None:
        for opt_name in (
            "ZERO_FILL_UNCONSTRAINED_MEMORY",
            "ZERO_FILL_UNCONSTRAINED_REGISTERS",
        ):
            opt_val = getattr(angr_options, opt_name, None)
            if opt_val is not None:
                add_options.add(opt_val)

    for site in targets:
        target_addr = site.pc | (1 if is_thumb else 0)
        sym_input = claripy_mod.BVS("fuzz_input", config.max_input_bytes * 8)
        state = (
            project.factory.blank_state(addr=start_addr, add_options=add_options)
            if add_options
            else project.factory.blank_state(addr=start_addr)
        )
        state.memory.store(INPUT_BUF_ADDR, sym_input)
        if elf.machine == EM_ARM:
            state.regs.sp = stack_high
            state.regs.lr = root_pc | (1 if is_thumb else 0)
            state.regs.r0 = INPUT_BUF_ADDR
            state.regs.r1 = config.max_input_bytes
        else:
            state.regs.sp = stack_high
            state.regs.ra = root_pc
            state.regs.a0 = INPUT_BUF_ADDR
            state.regs.a1 = config.max_input_bytes

        simgr = project.factory.simulation_manager(state)
        dfs = getattr(angr_mod.exploration_techniques, "DFS", None)
        if dfs is not None:
            simgr.use_technique(dfs())
        loop_seer = getattr(angr_mod.exploration_techniques, "LoopSeer", None)
        if loop_seer is not None:
            with contextlib.suppress(Exception):
                simgr.use_technique(loop_seer(bound=config.loop_bound))

        deadline = time.monotonic() + config.timeout_per_target
        found_state: Any = None
        timed_out = False
        errored = False
        steps = 0
        while simgr.active and steps < config.max_steps_per_target:
            if time.monotonic() >= deadline:
                timed_out = True
                break
            try:
                simgr.step()
            except Exception:
                errored = True
                break
            steps += 1
            for active in simgr.active:
                norm_active = active.addr & ~1 if is_thumb else active.addr
                if norm_active == site.pc or active.addr == target_addr:
                    found_state = active
                    break
            if found_state is not None:
                break

        if found_state is not None:
            try:
                concrete = found_state.solver.eval(sym_input, cast_to=bytes)
                solved.append(bytes(concrete))
            except Exception:
                _skip("solver-error")
        elif errored:
            _skip("solver-error")
        elif timed_out:
            _skip("timeout")
        elif steps >= config.max_steps_per_target:
            _skip("step-budget")
        else:
            _skip("unsat")

    return solved, skipped, skip_reasons


def compute_elf_fingerprint(elf_path: Path, config: SynthesisConfig) -> str:
    """Compute a deterministic fingerprint from ELF bytes and synthesis config."""
    hasher = hashlib.sha256()
    hasher.update(elf_path.read_bytes())
    hasher.update(json.dumps(asdict(config), sort_keys=True).encode("utf-8"))
    return hasher.hexdigest()


def synthesize_seeds(
    elf_path: Path,
    output_dir: Path,
    *,
    cell_id: str | None = None,
    config: SynthesisConfig | None = None,
) -> SynthesisSummary:
    """Synthesize deduplicated seeds and ``sites.json`` for *elf_path* with caching."""
    cfg = config or SynthesisConfig()
    cell_name = cell_id or elf_path.stem
    elf = ElfImage.from_path(elf_path)
    if elf is None:
        raise ValueError(f"invalid ELF image: {elf_path}")

    fingerprint = compute_elf_fingerprint(elf_path, cfg)
    output_dir.mkdir(parents=True, exist_ok=True)
    fp_path = output_dir / ".fingerprint.json"
    sites_path = output_dir / "sites.json"

    if fp_path.is_file() and sites_path.is_file():
        try:
            cached = json.loads(fp_path.read_text())
            if cached.get("fingerprint") == fingerprint:
                seed_paths = tuple(
                    output_dir / name for name in cached.get("seed_files", ())
                )
                if seed_paths and all(path.is_file() for path in seed_paths):
                    return SynthesisSummary(
                        cell_id=cell_name,
                        fingerprint=fingerprint,
                        output_dir=output_dir,
                        sites_path=sites_path,
                        seed_paths=seed_paths,
                        site_count=int(cached.get("site_count", 0)),
                        skipped_sites=int(cached.get("skipped_sites", 0)),
                        skip_reasons=dict(cached.get("skip_reasons", {})),
                        angr_used=bool(cached.get("angr_used", False)),
                        cache_hit=True,
                    )
        except (OSError, ValueError, TypeError):
            pass

    entry_pc = elf.symbol_address("fuzz_entry") or 0
    angr_mod = _try_import_angr() if cfg.use_angr else None
    claripy_mod = (
        (_try_import_claripy() or getattr(angr_mod, "claripy", None))
        if cfg.use_angr and angr_mod is not None
        else None
    )
    angr_used = angr_mod is not None and claripy_mod is not None

    if angr_used and entry_pc:
        sites = _discover_sites_angr(elf_path, elf, angr_mod, entry_pc)
        solved_seeds, skipped_sites, skip_reasons = _solve_targets_with_angr(
            elf_path, elf, sites, cfg, angr_mod, claripy_mod
        )
    else:
        sites = discover_sites_static(elf)
        solved_seeds = []
        skipped_sites = 0
        skip_reasons = {}

    raw_seeds = [*solved_seeds, *deterministic_fallback_seeds()]
    unique_by_hash: dict[str, bytes] = {}
    for seed in raw_seeds:
        bounded = seed[: cfg.max_input_bytes]
        digest = hashlib.sha256(bounded).hexdigest()
        unique_by_hash.setdefault(digest, bounded)

    for old_seed in output_dir.glob("seed_*.bin"):
        old_seed.unlink()

    seed_paths_list: list[Path] = []
    seed_files: list[str] = []
    for digest, payload in sorted(unique_by_hash.items()):
        filename = f"seed_{digest[:16]}.bin"
        seed_path = output_dir / filename
        seed_path.write_bytes(payload)
        seed_paths_list.append(seed_path)
        seed_files.append(filename)

    sites_payload = {
        "cell_id": cell_name,
        "fingerprint": fingerprint,
        "angr_used": angr_used,
        "skipped_sites": skipped_sites,
        "skip_reasons": skip_reasons,
        "sites": [asdict(site) for site in sites],
    }
    sites_path.write_text(json.dumps(sites_payload, indent=2) + "\n")

    fp_payload = {
        "cell_id": cell_name,
        "fingerprint": fingerprint,
        "angr_used": angr_used,
        "site_count": len(sites),
        "skipped_sites": skipped_sites,
        "skip_reasons": skip_reasons,
        "seed_files": seed_files,
    }
    fp_path.write_text(json.dumps(fp_payload, indent=2) + "\n")

    return SynthesisSummary(
        cell_id=cell_name,
        fingerprint=fingerprint,
        output_dir=output_dir,
        sites_path=sites_path,
        seed_paths=tuple(seed_paths_list),
        site_count=len(sites),
        skipped_sites=skipped_sites,
        skip_reasons=skip_reasons,
        angr_used=angr_used,
        cache_hit=False,
    )
