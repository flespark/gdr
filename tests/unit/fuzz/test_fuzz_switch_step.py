"""Host and Unicorn checks of scheduler-switch tracing and invariants."""

from __future__ import annotations

import importlib.util
import json
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

from core.backtrace.unwind import SeedFrame, UnwindMetadata
from core.backtrace.unwind_cfi import CfaRule, CfiRow, CfiTable, RegisterRule
from core.elf import EM_ARM, EM_RISCV, SHF_EXECINSTR, ElfImage, ElfSection
from freertos.backtrace.arm_scheduler_switch import SchedulerProfile
from freertos.backtrace.riscv_scheduler_switch import (
    RiscvSchedulerProfile,
    RiscvSchedulerStage,
)
from tests.fuzz import switch_step
from tests.fuzz.corpus.rtos_slices.build import Rtos
from tests.fuzz.slice_init import DEFAULT_FIXTURES_DIR, PAGE_SIZE, InitSliceTarget
from tests.fuzz.switch_step import (
    StackBounds,
    SwitchScenario,
    SwitchScenarioTrace,
    SwitchStepSnapshot,
    SwitchTask,
)
from tests.unit.core.oracle_support import SectionSpec, build_elf

_ARM = "armv7-m"
_RISCV = "riscv32"
_TRAP = "freertos_risc_v_trap_handler"
_SWITCH = "vTaskSwitchContext"


def _target(
    rtos: Rtos = "freertos", isa: str = _ARM, *, fpu: bool = False
) -> InitSliceTarget:
    arm = isa.startswith("arm")
    board = "mps2-an385" if arm else "rv32" if rtos == "rtthread" else "qemu-virt-rv32"
    return InitSliceTarget(
        target_id=f"fixture/{rtos}/{board}/test/full",
        source_kind="fixture",
        elf_path=Path(rtos + ".elf"),
        rtos=rtos,
        target=board,
        isa=isa,
        arch="arm" if arm else "riscv",
        variant="full",
        opt_flag=None,
        init_symbol="rt_hw_stack_init"
        if rtos == "rtthread"
        else "pxPortInitialiseStack",
        arg_convention=(),
        expected_fill_byte=0x23 if rtos == "rtthread" else 0xA5,
        fpu=fpu,
        macros={},
    )


def test_discover_switch_fixtures_filters_ports_and_variants(tmp_path: Path) -> None:
    supported = {
        "rtthread/microbit/4.0.5/rtthread.elf",
        "rtthread/mps2-an385/4.0.5/rtthread.elf",
        "rtthread/mps2-an505/4.0.5/fpu/rtthread.elf",
        "rtthread/rv32/4.0.5/rtthread.elf",
        "rtthread/rv64/4.0.5/rtthread.elf",
        "freertos/microbit/11.3.1/full/freertos.elf",
        "freertos/mps2-an385/11.3.1/full/freertos.elf",
        "freertos/qemu-virt-rv32/11.3.1/base/freertos.elf",
        "freertos/qemu-virt-rv64/11.3.1/rv64/freertos.elf",
        *(
            f"freertos/mps2-an386/11.3.1/{variant}/freertos.elf"
            for variant in ("soft", "softfp", "fpu", "sched", "fault")
        ),
        *(
            f"freertos/mps2-an505/11.3.1/{variant}/freertos.elf"
            for variant in ("full", "fpu", "sched", "fault")
        ),
    }
    excluded = {
        "rtthread/cortex-a9/4.0.5/rtthread.elf",
        "rtthread/mps2-an386/4.0.5/fpu/rtthread.elf",
        "freertos/mps2-an386/11.3.1/full/freertos.elf",
        "freertos/mps2-an505/11.3.1/softfp/freertos.elf",
        "freertos/mps2-an505/11.3.1/mpu/freertos.elf",
        "freertos/mps2-an505/11.3.1/smp/freertos.elf",
        "freertos/mps2-an505/11.3.1/snapshot/freertos.elf",
        "freertos/mps2-an505/11.2.0/full/freertos.elf",
        "freertos/mps2-an521/11.3.1/mpu/freertos.elf",
        "freertos/mps2-an521/11.3.1/smp/freertos.elf",
        "freertos/mps2-an521/11.3.1/snapshot/freertos.elf",
        "bare/eh-frame/unwind.elf",
    }
    for relative in sorted(supported | excluded):
        elf = tmp_path / relative
        elf.parent.mkdir(parents=True, exist_ok=True)
        macros = b"configENABLE_MPU 1\x00" if "11.2.0" in relative else b""
        elf.write_bytes(
            build_elf(
                is_64=False,
                endian="little",
                machine=EM_ARM,
                sections=(SectionSpec(".debug_str", 0, macros),),
            )
        )
    targets = switch_step.discover_switch_fixtures(tmp_path)
    assert {t.elf_path.relative_to(tmp_path).as_posix() for t in targets} == supported


@pytest.mark.parametrize(
    "rtos,isa,fpu,expected",
    [
        (
            "rtthread",
            "armv6-m",
            False,
            (("cooperative", "basic"), ("switch-to", "initial")),
        ),
        (
            "rtthread",
            "armv8-m.mainline",
            True,
            (
                ("cooperative", "basic"),
                ("switch-to", "initial"),
                ("cooperative-fpu", "extended"),
            ),
        ),
        ("freertos", _ARM, False, (("pendsv", "basic"), ("svc", "initial"))),
        (
            "freertos",
            "armv7e-m",
            True,
            (("pendsv", "basic"), ("svc", "initial"), ("pendsv-fpu", "extended")),
        ),
        (
            "rtthread",
            "riscv64",
            False,
            (
                ("cooperative", "basic"),
                ("timer-irq", "basic"),
                ("switch-to", "initial"),
            ),
        ),
        (
            "freertos",
            _RISCV,
            False,
            (("ecall", "basic"), ("timer-irq", "basic"), ("start-first", "initial")),
        ),
    ],
)
def test_switch_scenarios_matrix(rtos, isa, fpu, expected):
    scenarios = switch_step.switch_scenarios(_target(rtos, isa, fpu=fpu))
    assert tuple((s.name, s.frame) for s in scenarios) == expected


def _elf(isa: str) -> ElfImage:
    arm = isa.startswith("arm")
    insn = b"\x00\xbf" if arm else b"\x13\x00\x00\x00"
    return ElfImage(
        pointer_size=4,
        endian="little",
        machine=EM_ARM if arm else EM_RISCV,
        sections=(ElfSection(".text", 0x1000, insn * 0x400, SHF_EXECINSTR, 1),),
        symbols=(),
    )


def test_switch_step_snapshot_reads_mapped_pages():
    page = 0x20000000
    ram = {page: b"a" * PAGE_SIZE, page + PAGE_SIZE: b"b" * PAGE_SIZE}
    step = SwitchStepSnapshot(0x1000, 2, None, {}, {}, {}, (0, 0), ram, _elf(_ARM))
    assert step.read(page + 7, 4) == b"aaaa"
    assert step.read(page + PAGE_SIZE - 2, 5) == b"aabbb"
    assert step.read(page, 0) is None
    assert step.read(page - 1, 2) is None
    assert step.read(page + 2 * PAGE_SIZE - 1, 2) is None


def _trace(
    isa: str,
    points: Sequence[tuple[int, str]],
    monkeypatch: pytest.MonkeyPatch,
    *,
    scenario: SwitchScenario,
) -> SwitchScenarioTrace:
    elf = _elf(isa)
    arm = isa == _ARM
    sp_reg, return_reg = (13, 14) if arm else (2, 1)
    tasks: list[SwitchTask] = []
    ram: dict[int, bytes] = {}
    rows = []
    for index in range(2):
        low = 0x20000000 + index * PAGE_SIZE
        pc = 0x1600 + index * 0x20
        root = pc + 0x10
        tcb = 0x20004000 + index * 0x100
        seed = SeedFrame(
            pc=pc, sp=low, regs={sp_reg: low}, source="saved", root_pc=root
        )
        tasks.append(
            SwitchTask(
                StackBounds(low, low + PAGE_SIZE), tcb, tcb, low, pc, seed, (pc, root)
            )
        )
        ram[low] = (root | int(arm)).to_bytes(4, "little") + bytes(PAGE_SIZE - 4)
        rows.append(
            (
                pc,
                pc + 4,
                CfiRow(CfaRule(sp_reg, 4), {return_reg: RegisterRule("offset", -4)}),
            )
        )
    metadata = UnwindMetadata(
        elf=elf,
        arch="arm" if arm else "riscv",
        cfi_tables=(
            CfiTable.from_rows(rows, return_register=return_reg, address_size=4),
        ),
        ehabi=None,
        return_register=return_reg,
        frame_pointer_register=7 if arm else 8,
    )
    monkeypatch.setattr(UnwindMetadata, "from_elf", Mock(return_value=metadata))

    def stage_seed(oracle, _step, stage, index, *, active):
        del active
        if stage.name == "start-first-svc-pending":
            return "scheduler-first-start-pending"
        return (oracle.trace.task_a, oracle.trace.task_b)[index].seed

    monkeypatch.setattr(switch_step._SwitchOracle, "seed", stage_seed)
    task_a, task_b = tasks
    steps = tuple(
        SwitchStepSnapshot(
            pc,
            2 if arm else 4,
            symbol,
            {},
            {},
            {},
            (task_a.saved_top, task_b.saved_top),
            ram,
            elf,
        )
        for pc, symbol in points
    )
    return SwitchScenarioTrace(
        _target(isa=isa),
        scenario,
        task_a,
        task_b,
        StackBounds(0x20002000, 0x20003000),
        steps,
        task_b.entry,
        {},
        {},
    )


def _arm_profile() -> SchedulerProfile:
    return SchedulerProfile(
        profile_id="test/arm",
        fingerprint="test",
        pendsv_start=0x1000,
        pendsv_end=0x1020,
        svc_start=0x1100,
        svc_end=0x1120,
        start_first_start=0x1200,
        start_first_end=0x1220,
        switch_start=0x1300,
        switch_end=0x1320,
        pendsv_entry=0x1000,
        pendsv_save_pending=0x1002,
        pendsv_save_written=0x1004,
        pendsv_writeback=0x1006,
        pendsv_switch_call=0x1008,
        pendsv_after_switch=0x100A,
        pendsv_select=0x100C,
        pendsv_saved_sp=0x100E,
        pendsv_restored_pending_psp=0x1010,
        pendsv_psp_written=0x1012,
        pendsv_exception_return=0x1014,
        svc_entry=0x1100,
        svc_saved_sp=0x1102,
        svc_restored_pending_psp=0x1104,
        svc_psp_written=0x1106,
        svc_exception_return=0x1108,
        start_first_svc=0x1200,
        switch_entry=0x1300,
        switch_update=0x1302,
        switch_after_update=0x1304,
        switch_return=0x100A,
        px_current_tcb=0x20005000,
    )


def _riscv_trace(
    monkeypatch: pytest.MonkeyPatch, owners: tuple[str, ...] = ("old", "new")
) -> SwitchScenarioTrace:
    points = [(0x1000 + index * 4, _TRAP) for index in range(len(owners))]
    profile = Mock(spec=RiscvSchedulerProfile)
    profile.stages = {
        pc: RiscvSchedulerStage("trap-stage", owner, "saved-tcb", pc, symbol, "")
        for (pc, symbol), owner in zip(points, owners, strict=True)
    }
    profile.trap_start, profile.trap_end = 0x1000, 0x1040
    profile.start_first_start, profile.start_first_end = 0x1100, 0x1140
    profile.switch_start, profile.switch_end = 0x1200, 0x1240
    profile.all_switch_spans = ((0x1200, 0x1240),)
    profile.in_switch_span = lambda pc: 0x1200 <= pc < 0x1240
    profile.switch_update_pc = 0x1204
    profile.switch_shared_pcs = frozenset()
    monkeypatch.setattr(
        switch_step, "_build_scheduler_profile", lambda *_: (profile, "ok")
    )
    return _trace(_RISCV, points, monkeypatch, scenario=SwitchScenario("ecall"))


@pytest.mark.parametrize(
    "isa,pc,symbol,reason",
    [
        (_ARM, 0x1306, _SWITCH, f"scheduler-stage-ambiguous:{_SWITCH}"),
        (_RISCV, 0x1008, _TRAP, f"scheduler-stage-ambiguous:{_TRAP}"),
        (_RISCV, 0x1040, _TRAP, "scheduler-stage-unclassified"),
    ],
)
def test_verified_symbols_reject_unclassified_steps(
    monkeypatch, isa, pc, symbol, reason
):
    if isa == _ARM:
        monkeypatch.setattr(
            switch_step, "_build_scheduler_profile", lambda *_: (_arm_profile(), "ok")
        )
        trace = _trace(
            _ARM, [(pc, symbol)], monkeypatch, scenario=SwitchScenario("pendsv")
        )
    else:
        trace = _riscv_trace(monkeypatch)
        step = replace(trace.steps[0], pc=pc)
        trace = replace(trace, steps=(*trace.steps, step))
    result = switch_step.check_switch_trace(trace)
    assert not result.passed and result.refused_span_steps == 0
    defect = next(d for d in result.defects if d.pc == pc)
    assert (
        defect.invariant,
        defect.symbol,
        defect.seed_reason,
        defect.instruction,
    ) == (
        "classification",
        symbol,
        reason,
        "nop" if isa == _ARM else "addi 0 0 0",
    )


@pytest.mark.parametrize(
    "task_index,invariant,task_name",
    [(0, "active-stack", "A"), (1, "inactive-stack", "B")],
)
def test_corrupted_caller_violates_stack_invariant(
    monkeypatch, task_index, invariant, task_name
):
    trace = _riscv_trace(monkeypatch)
    baseline = switch_step.check_switch_trace(trace)
    assert baseline.passed and baseline.defects == () and baseline.transitions == 1
    task = (trace.task_a, trace.task_b)[task_index]
    page = task.stack.low
    first, second = trace.steps
    wrong_caller = task.expected_stack[-1] + 4
    ram = {**first.ram, page: wrong_caller.to_bytes(4, "little") + first.ram[page][4:]}
    trace = replace(trace, steps=(replace(first, ram=ram), second))
    result = switch_step.check_switch_trace(trace)
    assert not result.passed
    (defect,) = result.defects
    assert (defect.pc, defect.invariant, defect.task) == (
        first.pc,
        invariant,
        task_name,
    )
    assert defect.expected_stack == task.expected_stack
    assert defect.actual_stack[:2] == (task.entry, wrong_caller)


def test_switch_ownership_cannot_revert(monkeypatch):
    trace = _riscv_trace(monkeypatch, ("old", "new", "old"))
    result = switch_step.check_switch_trace(trace)
    assert not result.passed and result.transitions == 1
    (defect,) = result.defects
    assert (defect.pc, defect.invariant, defect.seed_reason) == (
        trace.steps[-1].pc,
        "ownership",
        "scheduler-owner-reverted",
    )


def test_arm_refusals_are_counted_and_checkpoints_stay_required(monkeypatch):
    profile = _arm_profile()
    monkeypatch.setattr(
        switch_step, "_build_scheduler_profile", lambda *_: (profile, "ok")
    )
    points = [
        (0x1200, profile.start_first_symbol),
        (0x1202, profile.start_first_symbol),
        *((pc, profile.svc_symbol) for pc in range(0x1100, 0x110A, 2)),
    ]
    first = _trace(_ARM, points, monkeypatch, scenario=SwitchScenario("svc", "initial"))
    result = switch_step.check_switch_trace(first)
    assert (
        result.passed and result.verified_checkpoints == 6 and result.transitions == 0
    )
    assert result.refused_span_steps == 2
    assert result.refused_reasons == {
        "scheduler-first-start-pending": 1,
        f"scheduler-stage-ambiguous:{profile.start_first_symbol}": 1,
    }

    points = [
        *((pc, "PendSV_Handler") for pc in range(0x1000, 0x100A, 2)),
        *((pc, _SWITCH) for pc in range(0x1300, 0x1306, 2)),
        *((pc, "PendSV_Handler") for pc in range(0x100A, 0x1018, 2)),
    ]
    switch = _trace(_ARM, points, monkeypatch, scenario=SwitchScenario("pendsv"))
    result = switch_step.check_switch_trace(switch)
    assert (
        result.passed and result.verified_checkpoints == 14 and result.transitions == 1
    )
    assert result.refused_span_steps == 1
    assert result.refused_reasons == {"scheduler-stage-ambiguous:PendSV_Handler": 1}

    incomplete = replace(switch, steps=switch.steps[1:])
    result = switch_step.check_switch_trace(incomplete)
    assert not result.passed and result.verified_checkpoints == 13
    (defect,) = result.defects
    assert (defect.invariant, defect.pc, defect.stage, defect.seed_reason) == (
        "classification",
        profile.pendsv_entry,
        "pendsv-entry",
        "scheduler-checkpoint-unvisited",
    )


@pytest.mark.parametrize("failure", [None, "defect", "execution", "fixture"])
def test_switch_step_cli_json_and_failure(monkeypatch, tmp_path, capsys, failure):
    trace = _riscv_trace(
        monkeypatch, ("old", "new", "old") if failure == "defect" else ("old", "new")
    )
    target = replace(trace.target, elf_path=tmp_path / "freertos.elf")
    trace = replace(trace, target=target)
    other = replace(target, elf_path=tmp_path / "other.elf")
    monkeypatch.setattr(
        switch_step, "discover_switch_fixtures", lambda _: (other, target)
    )
    fixture = object()
    load = Mock(
        return_value=fixture,
        side_effect=RuntimeError("invalid fixture") if failure == "fixture" else None,
    )
    execute = Mock(
        return_value=trace,
        side_effect=RuntimeError("failed to resume")
        if failure == "execution"
        else None,
    )
    monkeypatch.setattr(switch_step, "_load_fixture", load)
    monkeypatch.setattr(switch_step, "_execute_switch", execute)

    status = switch_step.main(
        [
            "--fixtures-dir",
            str(tmp_path),
            "--target",
            target.target,
            "--rtos",
            target.rtos,
            "--elf",
            str(target.elf_path),
            "--scenario",
            "ecall",
            "--json",
        ]
    )
    assert status == int(failure is not None)
    load.assert_called_once_with(target)
    report = json.loads(capsys.readouterr().out)
    assert report["failed"] == int(failure is not None)
    assert report["passed"] == int(failure is None)
    assert report["defects"] == int(failure == "defect")
    if failure in ("execution", "fixture"):
        assert report["emulation_errors"] == 1 and report["traces"] == []
        assert report["errors"][0]["elf"] == str(target.elf_path)
        assert report["errors"][0]["error"] == (
            "invalid fixture" if failure == "fixture" else "failed to resume"
        )
    else:
        execute.assert_called_once_with(target, fixture, SwitchScenario("ecall"))
        (item,) = report["traces"]
        assert item["passed"] == (failure is None)
        if failure == "defect":
            assert item["defects"][0]["seed_reason"] == "scheduler-owner-reverted"


def test_switch_step_cli_errors_when_no_fixture_matches(tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        switch_step.main(["--fixtures-dir", str(tmp_path), "--json"])
    assert exc.value.code == 2
    assert "no cached switch-step scenarios" in capsys.readouterr().err


@pytest.mark.skipif(
    importlib.util.find_spec("unicorn") is None, reason="requires the fuzz-smoke group"
)
@pytest.mark.parametrize(
    "board,name", [("microbit", "pendsv"), ("qemu-virt-rv32", "ecall")]
)
def test_unicorn_switch_smoke(board: str, name: str) -> None:
    target = next(
        (
            t
            for t in switch_step.discover_switch_fixtures(DEFAULT_FIXTURES_DIR)
            if t.rtos == "freertos" and t.target == board
        ),
        None,
    )
    if target is None:
        pytest.skip(f"no cached FreeRTOS {board} fixture")
    trace = switch_step.run_switch_scenario(target, SwitchScenario(name))
    result = switch_step.check_switch_trace(trace)
    assert result.passed and result.defects == () and result.transitions == 1
    assert trace.resumed_pc == trace.task_b.expected_stack[0]

    handler = "PendSV_Handler" if board == "microbit" else _TRAP
    index, step = next(
        (index, step)
        for index, step in enumerate(trace.steps)
        if step.symbol == handler
    )
    mutated = replace(step, task_tops=(step.task_tops[0], trace.task_b.stack.high))
    steps = (*trace.steps[:index], mutated, *trace.steps[index + 1 :])
    result = switch_step.check_switch_trace(replace(trace, steps=steps))
    assert not result.passed
    assert any(
        d.pc == step.pc and d.invariant == "inactive-stack" for d in result.defects
    )
