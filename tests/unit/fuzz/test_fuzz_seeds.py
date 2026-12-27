"""Host-only unit tests for offline seed synthesis, caching, fallback, and budgets."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.fuzz.corpus import build
from tests.fuzz.seeds import synthesize


def _toolchains_available() -> bool:
    try:
        build.resolve_toolchain("arm")
        build.resolve_toolchain("riscv")
        return True
    except build.CorpusBuildError:
        return False


def test_synthesize_fallback_dedup_and_fingerprint_cache(tmp_path: Path):
    if not _toolchains_available():
        pytest.skip("xPack cross toolchains unavailable on host")

    cell = next(
        item for item in build.default_matrix() if item.cell_id == "armv7em-fpu-Os"
    )
    manifest_path = build.build_corpus(tmp_path / "corpus", (cell,))
    artifact = build.load_manifest(manifest_path)[0]
    elf_path = manifest_path.parent / artifact.elf_relpath
    seed_dir = tmp_path / "seeds" / cell.cell_id

    cfg = synthesize.SynthesisConfig(use_angr=False)
    first = synthesize.synthesize_seeds(
        elf_path, seed_dir, cell_id=cell.cell_id, config=cfg
    )
    assert first.cache_hit is False
    assert first.angr_used is False
    assert first.site_count > 0
    assert first.sites_path.is_file()
    assert len(first.seed_paths) == len(synthesize.deterministic_fallback_seeds())

    sites_doc = json.loads(first.sites_path.read_text())
    kinds = {entry["kind"] for entry in sites_doc["sites"]}
    assert "prologue" in kinds
    assert "epilogue" in kinds
    assert "vfp_spill" in kinds

    hashes = [hashlib.sha256(p.read_bytes()).hexdigest() for p in first.seed_paths]
    assert len(hashes) == len(set(hashes))

    second = synthesize.synthesize_seeds(
        elf_path, seed_dir, cell_id=cell.cell_id, config=cfg
    )
    assert second.cache_hit is True
    assert second.seed_paths == first.seed_paths


def test_synthesize_respects_step_and_time_budgets_with_mocked_angr(
    monkeypatch, tmp_path: Path
):
    if not _toolchains_available():
        pytest.skip("xPack cross toolchains unavailable on host")

    cell = next(
        item
        for item in build.default_matrix()
        if item.cell_id == "rv32-ilp32-Os-saverestore"
    )
    manifest_path = build.build_corpus(tmp_path / "corpus", (cell,))
    artifact = build.load_manifest(manifest_path)[0]
    elf_path = manifest_path.parent / artifact.elf_relpath

    class _FakeSolver:
        def eval(self, _sym, cast_to=bytes):
            return cast_to(b"\x00\x03\xaa\xbb" + b"\x00" * 60)

    class _FakeRegs:
        sp = 0
        lr = 0
        ra = 0
        r0 = 0
        r1 = 0
        a0 = 0
        a1 = 0

    class _FakeMemory:
        def store(self, _addr, _val):
            pass

    class _FakeState:
        def __init__(self, addr: int) -> None:
            self.addr = addr
            self.regs = _FakeRegs()
            self.memory = _FakeMemory()
            self.solver = _FakeSolver()

    step_counter = {"n": 0}

    class _FakeSimgr:
        def __init__(self, state: _FakeState) -> None:
            self.active = [state]

        def use_technique(self, _tech) -> None:
            pass

        def step(self) -> None:
            step_counter["n"] += 1
            self.active[0].addr = 0xDEAD0000 + step_counter["n"] * 4

    class _FakeProject:
        def __init__(self, _path: str, auto_load_libs: bool = False) -> None:
            del auto_load_libs
            self.analyses = SimpleNamespace(
                CFGFast=lambda **_kw: SimpleNamespace(kb=SimpleNamespace(functions={}))
            )
            self.factory = SimpleNamespace(
                blank_state=lambda addr: _FakeState(addr),
                simulation_manager=lambda state: _FakeSimgr(state),
            )

    fake_angr = SimpleNamespace(
        Project=_FakeProject,
        exploration_techniques=SimpleNamespace(
            DFS=lambda: object(),
            LoopSeer=lambda bound=8: ("loop", bound),
        ),
    )
    fake_claripy = SimpleNamespace(BVS=lambda name, bits: (name, bits))

    monkeypatch.setattr(synthesize, "_try_import_angr", lambda: fake_angr)
    monkeypatch.setattr(synthesize, "_try_import_claripy", lambda: fake_claripy)

    cfg = synthesize.SynthesisConfig(
        use_angr=True,
        max_steps_per_target=3,
        timeout_per_target=1.0,
        max_targets=4,
    )
    summary = synthesize.synthesize_seeds(
        elf_path, tmp_path / "seeds", cell_id=cell.cell_id, config=cfg
    )
    assert summary.angr_used is True
    assert summary.skipped_sites == 4
    assert summary.skip_reasons == {"step-budget": 4}
    assert step_counter["n"] == 12


def test_synthesize_solves_target_and_deduplicates_with_mocked_angr(
    monkeypatch, tmp_path: Path
):
    if not _toolchains_available():
        pytest.skip("xPack cross toolchains unavailable on host")

    cell = next(
        item
        for item in build.default_matrix()
        if item.cell_id == "armv7m-thumb2-Os-shrinkwrap"
    )
    manifest_path = build.build_corpus(tmp_path / "corpus", (cell,))
    artifact = build.load_manifest(manifest_path)[0]
    elf_path = manifest_path.parent / artifact.elf_relpath

    from core.elf import ElfImage

    elf = ElfImage.from_path(elf_path)
    assert elf is not None
    sites = synthesize.discover_sites_static(elf)
    targets = [
        s
        for s in sites
        if s.kind
        in ("shrink_wrap", "vfp_spill", "cold_split", "save_restore", "epilogue")
    ]
    assert targets
    first_target = targets[0].pc

    class _FakeSolver:
        def eval(self, _sym, cast_to=bytes):
            return cast_to(b"\x01\x02\x03\x04")

    class _FakeState:
        def __init__(self, addr: int) -> None:
            self.addr = addr
            self.regs = SimpleNamespace(sp=0, lr=0, ra=0, r0=0, r1=0, a0=0, a1=0)
            self.memory = SimpleNamespace(store=lambda _a, _v: None)
            self.solver = _FakeSolver()

    class _FakeSimgr:
        def __init__(self, state: _FakeState) -> None:
            self.active = [state]

        def use_technique(self, _tech) -> None:
            pass

        def step(self) -> None:
            self.active[0].addr = first_target | 1

    fake_angr = SimpleNamespace(
        Project=lambda _path, **_kw: SimpleNamespace(
            analyses=SimpleNamespace(
                CFGFast=lambda **_kw: SimpleNamespace(kb=SimpleNamespace(functions={}))
            ),
            factory=SimpleNamespace(
                blank_state=lambda addr: _FakeState(addr),
                simulation_manager=lambda state: _FakeSimgr(state),
            ),
        ),
        exploration_techniques=SimpleNamespace(DFS=lambda: object(), LoopSeer=None),
    )
    fake_claripy = SimpleNamespace(BVS=lambda name, bits: (name, bits))

    monkeypatch.setattr(synthesize, "_try_import_angr", lambda: fake_angr)
    monkeypatch.setattr(synthesize, "_try_import_claripy", lambda: fake_claripy)

    summary = synthesize.synthesize_seeds(
        elf_path,
        tmp_path / "seeds",
        config=synthesize.SynthesisConfig(use_angr=True, max_targets=1),
    )
    assert summary.angr_used is True
    assert summary.skipped_sites == 0
    solved_digest = hashlib.sha256(b"\x01\x02\x03\x04").hexdigest()[:16]
    assert (tmp_path / "seeds" / f"seed_{solved_digest}.bin").is_file()


def test_synthesize_falls_back_to_angr_bundled_claripy(monkeypatch, tmp_path: Path):
    if not _toolchains_available():
        pytest.skip("xPack cross toolchains unavailable on host")

    cell = next(
        item
        for item in build.default_matrix()
        if item.cell_id == "armv7m-thumb2-Os-shrinkwrap"
    )
    manifest_path = build.build_corpus(tmp_path / "corpus", (cell,))
    artifact = build.load_manifest(manifest_path)[0]
    elf_path = manifest_path.parent / artifact.elf_relpath

    from core.elf import ElfImage

    elf = ElfImage.from_path(elf_path)
    assert elf is not None
    first_target = next(
        s.pc
        for s in synthesize.discover_sites_static(elf)
        if s.kind
        in ("shrink_wrap", "vfp_spill", "cold_split", "save_restore", "epilogue")
    )

    class _Solver:
        def eval(self, _sym, cast_to=bytes):
            return cast_to(b"\x10\x20\x30\x40")

    class _State:
        def __init__(self, addr: int) -> None:
            self.addr = addr
            self.regs = SimpleNamespace(sp=0, lr=0, ra=0, r0=0, r1=0, a0=0, a1=0)
            self.memory = SimpleNamespace(store=lambda _a, _v: None)
            self.solver = _Solver()

    class _Simgr:
        def __init__(self, state: _State) -> None:
            self.active = [state]

        def use_technique(self, _tech) -> None:
            pass

        def step(self) -> None:
            self.active[0].addr = first_target | 1

    fake_angr = SimpleNamespace(
        claripy=SimpleNamespace(BVS=lambda name, bits: (name, bits)),
        options=SimpleNamespace(
            ZERO_FILL_UNCONSTRAINED_MEMORY="ZERO_MEM",
            ZERO_FILL_UNCONSTRAINED_REGISTERS="ZERO_REG",
        ),
        Project=lambda _path, **_kw: SimpleNamespace(
            analyses=SimpleNamespace(
                CFGFast=lambda **_kw: SimpleNamespace(kb=SimpleNamespace(functions={}))
            ),
            factory=SimpleNamespace(
                blank_state=lambda addr, **_kw: _State(addr),
                simulation_manager=lambda state: _Simgr(state),
            ),
        ),
        exploration_techniques=SimpleNamespace(DFS=lambda: object(), LoopSeer=None),
    )

    monkeypatch.setattr(synthesize, "_try_import_angr", lambda: fake_angr)
    monkeypatch.setattr(synthesize, "_try_import_claripy", lambda: None)

    summary = synthesize.synthesize_seeds(
        elf_path,
        tmp_path / "seeds",
        config=synthesize.SynthesisConfig(use_angr=True, max_targets=1),
    )
    assert summary.angr_used is True
    assert summary.skipped_sites == 0
    solved_digest = hashlib.sha256(b"\x10\x20\x30\x40").hexdigest()[:16]
    assert (tmp_path / "seeds" / f"seed_{solved_digest}.bin").is_file()


def test_try_import_angr_silences_noisy_loggers(monkeypatch):
    import logging

    for name in synthesize._ANGR_NOISY_LOGGERS:
        logging.getLogger(name).setLevel(logging.WARNING)
    sentinel = object()
    monkeypatch.setattr(synthesize.importlib, "import_module", lambda _name: sentinel)
    assert synthesize._try_import_angr() is sentinel
    for name in synthesize._ANGR_NOISY_LOGGERS:
        assert logging.getLogger(name).level == logging.ERROR
