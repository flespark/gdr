"""Bounded DWARF call-frame expression evaluation (pure module).

The evaluator is shared by the CFI parser's consumers and has no GDB import.
Register-location descriptions (``DW_OP_reg*``/``DW_OP_regx``) are rejected
instead of being treated as integer values. ``DW_OP_stack_value`` is accepted
only as the final operation of a ``DW_CFA_val_expression`` result; address and
CFA contexts reject it rather than dereferencing an implicit location.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Literal

from ..elf import (
    Endian,
    Reader,
    _read_sleb,
    read_uleb128,
)
from .unwind_types import (
    MAX_CFI_EXPRESSION_BYTES,
    MAX_CFI_EXPRESSION_READ_BYTES,
    MAX_CFI_EXPRESSION_READS,
    MAX_CFI_EXPRESSION_STACK,
    MAX_CFI_EXPRESSION_STEPS,
)

ExpressionPurpose = Literal["cfa", "address", "value"]

# ---------------------------------------------------------------------------
# Stop reasons returned instead of a value
# ---------------------------------------------------------------------------

_INVALID_ADDRESS_SIZE = "cfi-expression-address-size"
_EXPRESSION_TOO_LONG = "cfi-expression-too-long"
_UNSUPPORTED = "cfi-expression-unsupported"
_FORBIDDEN = "cfi-expression-forbidden"
_REGISTER_LOCATION = "cfi-expression-register-location"
_TRUNCATED = "cfi-expression-truncated"
_STACK_VALUE_NOT_TERMINAL = "cfi-expression-stack-value-not-terminal"
_STACK_VALUE_LOCATION = "cfi-expression-stack-value-location"
_STACK_LIMIT = "cfi-expression-stack-limit"
_STACK_UNDERFLOW = "cfi-expression-stack-underflow"
_STEP_LIMIT = "cfi-expression-step-limit"
_READ_ERROR = "cfi-expression-read-error"
_READ_LIMIT = "cfi-expression-read-limit"
_REGISTER_UNSUPPORTED = "cfi-expression-register-unsupported"
_REGISTER_MISSING = "cfi-expression-register-missing"
_DIVIDE_BY_ZERO = "cfi-expression-divide-by-zero"
_OVERFLOW = "cfi-expression-overflow"
_INVALID_SHIFT = "cfi-expression-invalid-shift"
_BRANCH_INVALID = "cfi-expression-branch-invalid"
_INVALID_RESULT = "cfi-expression-invalid-result"

_FORBIDDEN_CFI_EXPRESSION_OPCODES = frozenset(
    {
        0x97,
        0x98,
        0x99,
        0x9A,
        0x9C,
        0xA1,
        0xA2,
        0xA4,
        0xA5,
        0xA6,
        0xA8,
        0xA9,
    }
)

_CONST_OPERAND_SIZES = {
    0x08: 1,
    0x09: 1,
    0x0A: 2,
    0x0B: 2,
    0x0C: 4,
    0x0D: 4,
    0x0E: 8,
    0x0F: 8,
}

_SIGNED_CONST_OPCODES = frozenset({0x09, 0x0B, 0x0D, 0x0F})

_OPERANDLESS_OPCODES = frozenset({0x06, 0x96, 0x9F})


def _instruction_end(data: bytes, index: int, *, address_size: int) -> int | str:
    """Return one instruction boundary after *index*, or a stop reason.

    This is a linear decoder for boundary validation, not an executor. It uses
    the same supported/forbidden classification as execution and rejects an
    unknown operator instead of treating its following bytes as instructions.
    """
    opcode = data[index]
    cursor = index + 1
    if opcode in _FORBIDDEN_CFI_EXPRESSION_OPCODES:
        return _FORBIDDEN
    if 0x50 <= opcode <= 0x6F or opcode == 0x90:
        return _REGISTER_LOCATION
    if 0x70 <= opcode <= 0x8F:
        decoded = _read_sleb(data, cursor, len(data))
        return _TRUNCATED if decoded is None else decoded[1]
    if opcode == 0x03:
        end = cursor + address_size
        return end if end <= len(data) else _TRUNCATED
    if opcode == 0x15:
        end = cursor + 1
        return end if end <= len(data) else _TRUNCATED
    const_size = _CONST_OPERAND_SIZES.get(opcode)
    if const_size is not None:
        end = cursor + const_size
        return end if end <= len(data) else _TRUNCATED
    if opcode in (0x10, 0x23):
        decoded = read_uleb128(data, cursor, len(data))
        return _TRUNCATED if decoded is None else decoded[1]
    if opcode == 0x11:
        decoded = _read_sleb(data, cursor, len(data))
        return _TRUNCATED if decoded is None else decoded[1]
    if opcode == 0x92:
        decoded = read_uleb128(data, cursor, len(data))
        if decoded is None:
            return _TRUNCATED
        decoded = _read_sleb(data, decoded[1], len(data))
        return _TRUNCATED if decoded is None else decoded[1]
    if opcode in (0x28, 0x2F):
        end = cursor + 2
        return end if end <= len(data) else _TRUNCATED
    if opcode == 0x94:
        end = cursor + 1
        return end if end <= len(data) else _TRUNCATED
    if (
        0x30 <= opcode <= 0x4F
        or 0x12 <= opcode <= 0x17
        or 0x19 <= opcode <= 0x22
        or 0x24 <= opcode <= 0x27
        or 0x29 <= opcode <= 0x2E
        or opcode in _OPERANDLESS_OPCODES
    ):
        return cursor
    return _UNSUPPORTED


def _expression_boundaries(expression: bytes, *, address_size: int) -> set[int] | str:
    """Return every linear instruction start and the expression end.

    ``DW_OP_stack_value`` must be the final bytecode operation; a non-final
    occurrence rejects the expression instead of exposing bytes after it.
    """
    boundaries = {0}
    index = 0
    while index < len(expression):
        next_index = _instruction_end(expression, index, address_size=address_size)
        if isinstance(next_index, str):
            return next_index
        if expression[index] == 0x9F and next_index != len(expression):
            return _STACK_VALUE_NOT_TERMINAL
        boundaries.add(next_index)
        index = next_index
    boundaries.add(len(expression))
    return boundaries


def evaluate_cfi_expression(
    expression: bytes,
    *,
    registers: Mapping[int, int],
    initial_stack: tuple[int, ...] = (),
    read: Reader | None,
    address_size: int,
    endian: Endian,
    purpose: ExpressionPurpose = "value",
    stack_low: int | None = None,
    stack_high: int | None = None,
    max_steps: int | None = None,
    max_stack: int | None = None,
    max_reads: int | None = None,
    max_read_bytes: int | None = None,
    register_limit: int | None = None,
    register_failure: Callable[[int], str] | None = None,
) -> int | str:
    """Evaluate one bounded call-frame expression to its top stack value.

    The evaluator implements the integer subset of DWARF 5 section 2.5.1:
    literals and constants, ``breg``/``bregx`` register reads, stack shuffles,
    integer arithmetic and bit operations, signed comparisons, ``DW_OP_deref``
    and ``DW_OP_deref_size``, ``DW_OP_bra``/``DW_OP_skip`` and ``DW_OP_nop``.
    Values carry no explicit type, so generic arithmetic is unsigned modulo the
    target address width; ``DW_OP_div`` is the signed exception and
    ``DW_OP_mod`` uses unsigned operands. ``DW_OP_addr`` is an expression-local
    address constant, not a target read. CFA-relative rules pass the current CFA
    as ``initial_stack``; a CFA expression passes none, matching
    ``DW_CFA_def_cfa_expression``.

    ``DW_OP_reg*`` and ``DW_OP_regx`` are register location descriptions and
    are rejected; reading a register value requires ``breg``/``bregx``.
    ``DW_OP_stack_value`` is accepted only as the final operation for
    ``purpose="value"`` (a ``DW_CFA_val_expression`` result); address and CFA
    contexts reject it so a driver cannot dereference an implicit location as
    an address. A non-final ``DW_OP_stack_value`` rejects the expression.

    Branch targets must equal a linear instruction boundary or the expression
    end; a conditional branch target is validated whether or not its condition
    is taken. Arithmetic is modulo the target address width; signed operations
    use two's-complement interpretation of that width. Every target read is
    bounded by the expression budgets, the optional stack span and the target
    address space. Expression bytecode, stack, step, read-count and read-byte
    budgets are independent of the driver's ``MAX_FRAME_READ``. A failed
    evaluation returns a ``cfi-expression-*`` reason instead of a value.

    Args:
        expression: Raw expression bytes from a CFI block operand.
        registers: DWARF register numbers mapped to available integer values.
        initial_stack: Values pushed before execution (the current CFA for
            ``DW_CFA_expression`` and ``DW_CFA_val_expression``).
        read: Bounded target-memory reader; required only for dereferences.
        address_size: Target address width in bytes (4 or 8).
        endian: Target byte order.
        purpose: ``cfa``/``address`` for location results, or ``value`` for a
            ``DW_CFA_val_expression`` direct value.
        stack_low: Lowest readable byte, or ``None`` when unknown.
        stack_high: One past the highest readable byte, or ``None``.
        max_steps: Instruction budget; defaults to the module constant.
        max_stack: Evaluation-stack limit; defaults to the module constant.
        max_reads: Dereference count budget; defaults to the module constant.
        max_read_bytes: Total dereference byte budget; defaults to the module
            constant.
        register_limit: Exclusive upper bound for architectural register
            numbers, or ``None`` when the caller has no table width.
        register_failure: Optional source-specific reason for a missing
            register, preserving an earlier invalidation cause.

    Returns:
        The top stack value after execution, or a ``cfi-expression-*`` stop
        reason.
    """
    if address_size not in (4, 8):
        return _INVALID_ADDRESS_SIZE
    if len(expression) > MAX_CFI_EXPRESSION_BYTES:
        return _EXPRESSION_TOO_LONG
    boundaries = _expression_boundaries(expression, address_size=address_size)
    if isinstance(boundaries, str):
        return boundaries
    step_limit = MAX_CFI_EXPRESSION_STEPS if max_steps is None else max_steps
    stack_limit = MAX_CFI_EXPRESSION_STACK if max_stack is None else max_stack
    read_limit = MAX_CFI_EXPRESSION_READS if max_reads is None else max_reads
    byte_limit = (
        MAX_CFI_EXPRESSION_READ_BYTES if max_read_bytes is None else max_read_bytes
    )
    width = address_size * 8
    mask = (1 << width) - 1
    address_limit = 1 << width
    stack = [value & mask for value in initial_stack]
    index = 0
    steps = 0
    reads = 0
    read_bytes = 0

    # NOTE: the boundary scan above already rejected truncated, forbidden,
    # register-location and unknown encodings, so operand decoding cannot fail,
    # every operandless/arithmetic opcode has a handler below, and the final
    # fallthrough of the dispatch chain is ``DW_OP_stack_value``.
    def push(value: int) -> None:
        stack.append(value & mask)

    def pop() -> int | None:
        return stack.pop() if stack else None

    def pop_two() -> tuple[int, int] | None:
        if len(stack) < 2:
            return None
        top = stack.pop()
        second = stack.pop()
        return second, top

    def signed(value: int) -> int:
        return value - (1 << width) if value & (1 << (width - 1)) else value

    def take(size: int) -> bytes:
        nonlocal index
        raw = expression[index : index + size]
        index += size
        return raw

    def take_uint(size: int) -> int:
        return int.from_bytes(take(size), endian)

    def take_sint(size: int) -> int:
        return int.from_bytes(take(size), endian, signed=True)

    def take_uleb() -> int:
        nonlocal index
        decoded = read_uleb128(expression, index, len(expression))
        assert decoded is not None
        index = decoded[1]
        return decoded[0]

    def take_sleb() -> int:
        nonlocal index
        decoded = _read_sleb(expression, index, len(expression))
        assert decoded is not None
        index = decoded[1]
        return decoded[0]

    def register_value(register: int) -> int | str:
        if register_limit is not None and not 0 <= register < register_limit:
            return _REGISTER_UNSUPPORTED
        value = registers.get(register)
        if value is None:
            if register_failure is not None:
                return register_failure(register)
            return _REGISTER_MISSING
        return value & mask

    def read_at(address: int, size: int) -> int | str:
        nonlocal reads, read_bytes
        if read is None or address <= 0:
            return _READ_ERROR
        if size > address_limit - address:
            return _READ_ERROR
        if stack_low is not None and address < stack_low:
            return _READ_ERROR
        if stack_high is not None and address + size > stack_high:
            return _READ_ERROR
        if reads >= read_limit or read_bytes + size > byte_limit:
            return _READ_LIMIT
        reads += 1
        read_bytes += size
        raw = read(address, size)
        if raw is None or len(raw) != size:
            return _READ_ERROR
        return int.from_bytes(raw, endian)

    while index < len(expression):
        if len(stack) > stack_limit:
            return _STACK_LIMIT
        steps += 1
        if steps > step_limit:
            return _STEP_LIMIT
        opcode = expression[index]
        index += 1
        if 0x30 <= opcode <= 0x4F:
            push(opcode - 0x30)
            continue
        if 0x70 <= opcode <= 0x8F:
            offset = take_sleb()
            value = register_value(opcode - 0x70)
            if isinstance(value, str):
                return value
            push(value + offset)
            continue
        if opcode == 0x03:
            push(take_uint(address_size))
            continue
        if opcode == 0x06:
            address = pop()
            if address is None:
                return _STACK_UNDERFLOW
            value = read_at(address, address_size)
            if isinstance(value, str):
                return value
            push(value)
            continue
        const_size = _CONST_OPERAND_SIZES.get(opcode)
        if const_size is not None:
            if opcode in _SIGNED_CONST_OPCODES:
                push(take_sint(const_size))
            else:
                push(take_uint(const_size))
            continue
        if opcode == 0x10:
            push(take_uleb())
            continue
        if opcode == 0x11:
            push(take_sleb())
            continue
        if opcode == 0x12:
            if not stack:
                return _STACK_UNDERFLOW
            push(stack[-1])
            continue
        if opcode == 0x13:
            if pop() is None:
                return _STACK_UNDERFLOW
            continue
        if opcode == 0x14:
            if len(stack) < 2:
                return _STACK_UNDERFLOW
            push(stack[-2])
            continue
        if opcode == 0x15:
            position = take_uint(1)
            if position >= len(stack):
                return _STACK_UNDERFLOW
            push(stack[-1 - position])
            continue
        if opcode == 0x16:
            if len(stack) < 2:
                return _STACK_UNDERFLOW
            stack[-1], stack[-2] = stack[-2], stack[-1]
            continue
        if opcode == 0x17:
            if len(stack) < 3:
                return _STACK_UNDERFLOW
            stack[-3:] = (stack[-1], stack[-3], stack[-2])
            continue
        if opcode == 0x19:
            value = pop()
            if value is None:
                return _STACK_UNDERFLOW
            value = signed(value)
            if value == -(1 << (width - 1)):
                return _OVERFLOW
            push(abs(value))
            continue
        if opcode in (0x1A, 0x1C, 0x1E, 0x21, 0x22, 0x27):
            operands = pop_two()
            if operands is None:
                return _STACK_UNDERFLOW
            left, right = operands
            push(
                {
                    0x1A: left & right,
                    0x1C: left - right,
                    0x1E: left * right,
                    0x21: left | right,
                    0x22: left + right,
                    0x27: left ^ right,
                }[opcode]
            )
            continue
        if opcode in (0x1B, 0x1D):
            operands = pop_two()
            if operands is None:
                return _STACK_UNDERFLOW
            left, right = operands
            if right == 0:
                return _DIVIDE_BY_ZERO
            if opcode == 0x1B:
                numerator = signed(left)
                denominator = signed(right)
                value = abs(numerator) // abs(denominator)
                if (numerator < 0) != (denominator < 0):
                    value = -value
            else:
                value = left % right
            push(value)
            continue
        if opcode == 0x1F:
            value = pop()
            if value is None:
                return _STACK_UNDERFLOW
            push(-signed(value))
            continue
        if opcode == 0x20:
            value = pop()
            if value is None:
                return _STACK_UNDERFLOW
            push(~value)
            continue
        if opcode == 0x23:
            addend = take_uleb()
            value = pop()
            if value is None:
                return _STACK_UNDERFLOW
            push(value + addend)
            continue
        if opcode in (0x24, 0x25, 0x26):
            operands = pop_two()
            if operands is None:
                return _STACK_UNDERFLOW
            value, shift = operands
            if shift >= width:
                return _INVALID_SHIFT
            push(
                {
                    0x24: value << shift,
                    0x25: value >> shift,
                    0x26: signed(value) >> shift,
                }[opcode]
            )
            continue
        if opcode in (0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E):
            operands = pop_two()
            if operands is None:
                return _STACK_UNDERFLOW
            left, right = operands
            push(
                1
                if {
                    0x29: left == right,
                    0x2A: signed(left) >= signed(right),
                    0x2B: signed(left) > signed(right),
                    0x2C: signed(left) <= signed(right),
                    0x2D: signed(left) < signed(right),
                    0x2E: left != right,
                }[opcode]
                else 0
            )
            continue
        if opcode in (0x28, 0x2F):
            offset = take_sint(2)
            target = index + offset
            if target not in boundaries:
                return _BRANCH_INVALID
            if opcode == 0x28:
                condition = pop()
                if condition is None:
                    return _STACK_UNDERFLOW
                if condition == 0:
                    continue
            index = target
            continue
        if opcode == 0x92:
            register = take_uleb()
            offset = take_sleb()
            value = register_value(register)
            if isinstance(value, str):
                return value
            push(value + offset)
            continue
        if opcode == 0x94:
            size = take_uint(1)
            if size not in (1, 2, 4, 8) or size > address_size:
                return _UNSUPPORTED
            address = pop()
            if address is None:
                return _STACK_UNDERFLOW
            value = read_at(address, size)
            if isinstance(value, str):
                return value
            push(value)
            continue
        if opcode == 0x96:
            continue
        if purpose != "value":
            return _STACK_VALUE_LOCATION
        break
    if len(stack) > stack_limit:
        return _STACK_LIMIT
    if not stack:
        return _INVALID_RESULT
    return stack[-1]
