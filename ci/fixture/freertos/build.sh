#!/usr/bin/env bash
# Build a FreeRTOS QEMU fixture directly from FreeRTOS-Kernel.
#
# Usage:
#   build.sh [options] (internal builder; public entry: python3 ci/test.py)
#
# Options:
#   --repo URL              FreeRTOS-Kernel git URL
#   --tag TAG               kernel tag (e.g. V11.1.0)
#   --kernel-dir DIR        local FreeRTOS-Kernel checkout
#   --target BOARD          board name (default: mps2-an385)
#   --variant NAME          fixture config variant (default: base)
#   --opt-level FLAG        GCC optimization flag (default: -Og)
#   --version VER           kernel version used as the cache coordinate
#                           (default: derived from --tag, e.g. V10.5.1 -> 10.5.1)
#   --build-dir DIR         object and map output directory
#   --out-elf PATH          destination ELF
#   --out-bin PATH          destination BIN
#   --cache-dir DIR         fixture cache directory receiving freertos.{elf,bin}
#                           (default: ci/.cache/fixtures/freertos/<target>/<version>/<variant>)
#   --no-cache-install      build only, do not copy into the fixture cache
#   --toolchain-path DIR    directory containing arm-none-eabi-* binaries
#
# ``--variant snapshot`` builds the static snapshot instead: a file-only
# Cortex-M33 ELF pair from profiles/config/snapshot/ for the data-corruption
# negatives a healthy kernel cannot produce. It compiles against kernel
# headers only (no kernel sources, port or board) and never boots QEMU, so
# --out-bin is unused on this variant.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/lib.sh"
DEFAULT_REPO="https://github.com/FreeRTOS/FreeRTOS-Kernel.git"
DEFAULT_TAG="V11.1.0"
DEFAULT_KERNEL_DIR=""
DEFAULT_TARGET="mps2-an385"
DEFAULT_VARIANT="base"
DEFAULT_BUILD_DIR=""
TOOLCHAIN_PREFIX="arm-none-eabi-"
# NOTE: the RISC-V lane compiles with the riscv-none-elf- toolchain; the
# prefix is resolved after --target is parsed (setup_toolchain runs in main).
toolchain_prefix_for() {
    case "$TARGET" in
    qemu-virt-rv64 | qemu-virt-rv32) echo "riscv-none-elf-" ;;
    *) echo "$TOOLCHAIN_PREFIX" ;;
    esac
}

# V10.5.1 / V10.3.1-kernel-only -> 10.5.1 / 10.3.1
version_from_tag() {
    local tag="${1#V}"
    echo "${tag%-kernel-only}"
}

prepare_kernel() {
    [[ -n "$KERNEL_DIR" && -d "$KERNEL_DIR/.git" ]] ||
        die "--kernel-dir must name a prepared tag checkout; use python3 ci/test.py build"
    local expected actual dirty
    expected="$(git -C "$KERNEL_DIR" rev-parse "refs/tags/$TAG^{commit}")"
    actual="$(git -C "$KERNEL_DIR" rev-parse HEAD)"
    dirty="$(git -C "$KERNEL_DIR" status --porcelain)"
    [[ "$actual" == "$expected" && -z "$dirty" ]] ||
        die "kernel source must be clean and at $TAG; the builder never modifies it"
}

board_flags() {
    case "$TARGET" in
    mps2-an385)
        echo "-mcpu=cortex-m3 -mthumb"
        ;;
    mps2-an386)
        echo "-mcpu=cortex-m4 -mthumb"
        ;;
    microbit)
        echo "-mcpu=cortex-m0 -mthumb"
        ;;
    mps2-an521)
        case "$CONFIG_VARIANT" in
        smp-fpu) echo "-mcpu=cortex-m33 -mthumb -mfloat-abi=softfp -mfpu=fpv5-sp-d16" ;;
        *) echo "-mcpu=cortex-m33 -mthumb -mfloat-abi=soft" ;;
        esac
        ;;
    mps2-an505)
        case "$CONFIG_VARIANT" in
        fpu | mpu-fpu) echo "-mcpu=cortex-m33 -mthumb -mfloat-abi=hard -mfpu=fpv5-sp-d16" ;;
        softfp) echo "-mcpu=cortex-m33 -mthumb -mfloat-abi=softfp -mfpu=fpv5-sp-d16" ;;
        *) echo "-mcpu=cortex-m33 -mthumb -mfloat-abi=soft" ;;
        esac
        ;;
    qemu-virt-rv32)
        case "$CONFIG_VARIANT" in
        rv32-fpu)
            # NOTE: ilp32f exercises F=4 FPU save/restore (flw/fsw plus
            # compressed c.flwsp/c.fswsp) in portContext.h's 132-byte block.
            echo "-march=rv32imafc_zicsr -mabi=ilp32f -mcmodel=medany"
            ;;
        *)
            # NOTE: RV32 uses the same integer-only RISC-V port with 4-byte words.
            echo "-march=rv32imac_zicsr -mabi=ilp32 -mcmodel=medany"
            ;;
        esac
        ;;
    qemu-virt-rv64)
        case "$CONFIG_VARIANT" in
        rv64-fpu)
            # NOTE: lp64d exercises F=8 FPU save/restore (fld/fsd plus
            # compressed c.fldsp/c.fsdsp) in portContext.h's 264-byte block.
            echo "-march=rv64imafdc_zicsr -mabi=lp64d -mcmodel=medany"
            ;;
        *)
            # NOTE: integer-only rv64imac keeps portContext.h's FPU sections out
            # (configENABLE_FPU 0); medany makes every RAM address reachable from
            # the 0x80000000 load base.  The explicit _zicsr suffix is required by
            # the xPack 15.2 assembler, which splits the I extension and rejects
            # CSR opcodes (port.c/portASM.S use csrr/csrs heavily) under plain
            # rv64imac.
            echo "-march=rv64imac_zicsr -mabi=lp64 -mcmodel=medany"
            ;;
        esac
        ;;
    *)
        die "unsupported kernel-direct target: $TARGET"
        ;;
    esac
}

compile_fixture() {
    local cc="$TOOLCHAIN_PATH/$(toolchain_prefix_for)gcc"
    local objcopy="$TOOLCHAIN_PATH/$(toolchain_prefix_for)objcopy"
    local config_dir="$SCRIPT_DIR/profiles/config/$CONFIG_VARIANT"
    local board_dir="$SCRIPT_DIR/profiles/board/$TARGET"
    local heap
    local -a cflags sources cpu_flags
    local port_dir

    [[ -d "$config_dir" ]] || die "unknown variant: $VARIANT ($config_dir)"
    [[ -d "$board_dir" ]] || die "unknown board: $TARGET ($board_dir)"
    heap="$(heap_source "$KERNEL_DIR")"
    read -r -a cpu_flags <<<"$(board_flags)"

    case "$TARGET" in
    mps2-an385) port_dir="$KERNEL_DIR/portable/GCC/ARM_CM3" ;;
    mps2-an386)
        if [[ "$CONFIG_VARIANT" == "soft" ]]; then
            port_dir="$KERNEL_DIR/portable/GCC/ARM_CM3"
        else
            port_dir="$KERNEL_DIR/portable/GCC/ARM_CM4F"
        fi
        ;;
    microbit) port_dir="$KERNEL_DIR/portable/GCC/ARM_CM0" ;;
    mps2-an521 | mps2-an505) port_dir="$KERNEL_DIR/portable/GCC/ARM_CM33_NTZ/non_secure" ;;
    qemu-virt-rv64 | qemu-virt-rv32) port_dir="$KERNEL_DIR/portable/GCC/RISC-V" ;;
    esac

    local -a port_sources=()
    case "$TARGET" in
    microbit)
        port_sources+=("$port_dir/portasm.c")
        ;;
    mps2-an505)
        port_sources+=("$port_dir/portasm.c")
        if [[ "$CONFIG_VARIANT" == "mpu-fpu" ]]; then
            port_sources+=(
                "$KERNEL_DIR/portable/Common/mpu_wrappers_v2.c"
                "$port_dir/mpu_wrappers_v2_asm.c"
            )
        fi
        ;;
    mps2-an521)
        # NOTE: the CM33_NTZ port keeps context switching and the SVC/
        # PendSV handler in portasm.c -- ARM_CM3 has only port.c, so the
        # kernel-direct lane used to compile exactly one port file.  Omitting
        # portasm.c fails only at link time (missing SVC_Handler /
        # PendSV_Handler / vRestoreContextOfFirstTask), which reads like a
        # wrong-port error.  cpu1_start.c is this board's secondary-core
        # bootstrap and lives alongside the other board sources.
        port_sources+=("$port_dir/portasm.c" "$board_dir/cpu1_start.c")
        if [[ "$CONFIG_VARIANT" == "mpu" ]]; then
            # NOTE: the MPU wrappers v2 (portable/Common/mpu_wrappers_v2.c
            # + this port's mpu_wrappers_v2_asm.c) implement the SVC gate;
            # without them a configENABLE_MPU build fails to link on the
            # MPU_xQueueGenericCreate / MPU_GetFreeIndexInKernelObjectPool
            # references from port.c.
            port_sources+=(
                "$KERNEL_DIR/portable/Common/mpu_wrappers_v2.c"
                "$port_dir/mpu_wrappers_v2_asm.c"
            )
        fi
        ;;
    qemu-virt-rv64 | qemu-virt-rv32)
        # NOTE: the RISC-V port keeps the context switch and M-mode trap
        # handler in portASM.S (port.c alone would link but never switch
        # tasks).  Board-specific extensions and portasmHANDLE_INTERRUPT
        # live in each board profile's freertos_risc_v_chip_specific_extensions.h
        # on -I"$board_dir" across V10.3.x through V11.x.
        port_sources+=("$port_dir/portASM.S")
        ;;
    esac

    mkdir -p "$BUILD_DIR" "$(dirname "$OUT_ELF")" "$(dirname "$OUT_BIN")"
    echo "[gdr-ci] FreeRTOS-Kernel: $REPO@$TAG ($(git -C "$KERNEL_DIR" rev-parse HEAD))"
    echo "[gdr-ci] target: $TARGET variant: $VARIANT optimization: $OPT_FLAG"
    echo "[gdr-ci] compiler: $($cc --version | head -1)"

    cflags=(
        "${cpu_flags[@]}"
        "$OPT_FLAG" -g3 -ffunction-sections -fdata-sections -fno-lto
        -Wall -Wextra -Werror -std=c11
        -I"$config_dir"
        -I"$SCRIPT_DIR/profiles/config"
        -I"$board_dir"
        -I"$SCRIPT_DIR/profiles/common"
        -I"$KERNEL_DIR/include"
        -I"$port_dir"
    )
    # The AN386 CM4F port uses hard-float (fpu) or softfp, while the soft
    # variant compiles the integer-only ARM_CM3 port with soft float ABI.
    if [[ "$TARGET" == "mps2-an386" ]]; then
        case "$CONFIG_VARIANT" in
        soft) cflags+=(-mfloat-abi=soft) ;;
        softfp) cflags+=(-mfloat-abi=softfp -mfpu=fpv4-sp-d16) ;;
        *) cflags+=(-mfloat-abi=hard -mfpu=fpv4-sp-d16) ;;
        esac
    fi
    # NOTE: portASM.S includes portContext.h directly without FreeRTOSConfig.h,
    # so the assembler only sees configENABLE_FPU through the command line;
    # without this the V11.3.1 FPU save/restore blocks vanish silently.
    if [[ "$TARGET" == "qemu-virt-rv32" && "$CONFIG_VARIANT" == "rv32-fpu" ]] ||
        [[ "$TARGET" == "qemu-virt-rv64" && "$CONFIG_VARIANT" == "rv64-fpu" ]]; then
        cflags+=(-DconfigENABLE_FPU=1)
    fi
    # The M3/M33/M0 lanes carry real EHABI tables so the fallback and
    # compact personalities are exercised against compiler output, not
    # only synthetic unit vectors. RISC-V lanes keep theirs as well: their
    # board linker scripts retain `.eh_frame` with KEEP so --gc-sections
    # does not discard it as an orphan.
    cflags+=(-funwind-tables)
    local -a link_flags=(-Wl,--gc-sections -Wl,--undefined=gdr_freertos_version_num)
    if [[ "$TARGET" == "mps2-an385" && "$CONFIG_VARIANT" == "full" ]]; then
        # NOTE: merged entries hide function-start evidence from the EHABI
        # fixture; preserve it independently from CFI.
        link_flags+=(-Wl,--no-merge-exidx-entries)
    fi
    if [[ "$CONFIG_VARIANT" == "mpu" || "$CONFIG_VARIANT" == "mpu-fpu" ]]; then
        # NOTE: upstream portable/Common/mpu_wrappers_v2.c and the CM33
        # mpu_wrappers_v2_asm.c are not -Werror-clean (unused parameters in
        # the wrapper thunks that only mirror their FreeRTOS.h prototypes);
        # the -Werror flag is ours, so the suppression is scoped to the
        # variant that links those files.
        cflags+=(-Wno-unused-parameter)
    fi
    # NOTE: set -u treats "${port_sources[@]}" on an empty array as an
    # unbound-variable error on older bash, so gate the expansion on length.
    if [[ ${#port_sources[@]} -gt 0 ]]; then
        sources=(
            "$SCRIPT_DIR/profiles/main.c"
            "$board_dir/system_init.c"
            "$SCRIPT_DIR/profiles/common/syscalls.c"
            "$SCRIPT_DIR/profiles/common/runtime_timer.c"
            "$board_dir/startup.s"
            "$KERNEL_DIR/tasks.c" "$KERNEL_DIR/queue.c" "$KERNEL_DIR/list.c"
            "$KERNEL_DIR/timers.c" "$KERNEL_DIR/event_groups.c"
            "$KERNEL_DIR/stream_buffer.c"
            "$port_dir/port.c"
            "${port_sources[@]}"
        )
    else
        sources=(
            "$SCRIPT_DIR/profiles/main.c"
            "$board_dir/system_init.c"
            "$SCRIPT_DIR/profiles/common/syscalls.c"
            "$SCRIPT_DIR/profiles/common/runtime_timer.c"
            "$board_dir/startup.s"
            "$KERNEL_DIR/tasks.c" "$KERNEL_DIR/queue.c" "$KERNEL_DIR/list.c"
            "$KERNEL_DIR/timers.c" "$KERNEL_DIR/event_groups.c"
            "$KERNEL_DIR/stream_buffer.c"
            "$port_dir/port.c"
        )
    fi
    if [[ -n "$heap" ]]; then
        sources+=("$heap")
    fi
    if [[ ("$TARGET" == "mps2-an385" || "$TARGET" == "microbit") && "$CONFIG_VARIANT" == "full" ]] ||
       [[ ("$TARGET" == "mps2-an505") && ("$CONFIG_VARIANT" == "full" || "$CONFIG_VARIANT" == "fpu" || "$CONFIG_VARIANT" == "softfp" || "$CONFIG_VARIANT" == "mpu-fpu") ]] ||
       [[ "$TARGET" == "mps2-an521" && ("$CONFIG_VARIANT" == "smp" || "$CONFIG_VARIANT" == "smp-fpu" || "$CONFIG_VARIANT" == "mpu") ]] ||
       [[ "$TARGET" == "mps2-an386" && ("$CONFIG_VARIANT" == "fpu" || "$CONFIG_VARIANT" == "soft" || "$CONFIG_VARIANT" == "softfp") ]]; then
        sources+=("$board_dir/irq.c" "$board_dir/sched.c" "$board_dir/fault.c")
    elif [[ "$TARGET" == "qemu-virt-rv32" || "$TARGET" == "qemu-virt-rv64" ]]; then
        sources+=("$board_dir/fault.c")
    fi

    # NOTE: --specs=nano.specs/nosys.specs are ARM multilib specs; the
    # RISC-V toolchain carries its own nano/nosys variants, so gate the
    # specs flags per target.  The empty-array expansion must also be gated
    # (set -u on bash 3.2 errors on an empty "${specs_flags[@]}").
    local -a specs_flags=()
    if [[ "$TARGET" == "qemu-virt-rv64" || "$TARGET" == "qemu-virt-rv32" ]]; then
        specs_flags=(--specs=nano.specs --specs=nosys.specs)
    fi

    if [[ ${#specs_flags[@]} -gt 0 ]]; then
        "$cc" "${cflags[@]}" "${sources[@]}" \
            -T"$board_dir/linker.ld" \
            "${link_flags[@]}" \
            -Wl,-Map,"$BUILD_DIR/freertos.map" \
            -nostartfiles -o "$OUT_ELF" "${specs_flags[@]}"
    else
        "$cc" "${cflags[@]}" "${sources[@]}" \
            -T"$board_dir/linker.ld" \
            "${link_flags[@]}" \
            -Wl,-Map,"$BUILD_DIR/freertos.map" \
            -nostartfiles -o "$OUT_ELF"
    fi
    "$objcopy" -O binary "$OUT_ELF" "$OUT_BIN"
    echo "[gdr-ci] built ELF: $OUT_ELF"
    echo "[gdr-ci] built BIN: $OUT_BIN"
}

# NOTE: the static snapshot is the negative-testing variant — a single
# hand-written TU whose .data holds corrupt scheduler structures a healthy
# kernel cannot produce. It needs only kernel *headers* (no kernel sources,
# no port, no board), compiles freestanding with the portmacro.h/linker.ld
# that ship inside the variant directory, and produces two ELFs: the main
# snapshot plus the heap-only allocated-bit negative.
compile_snapshot() {
    local cc="$TOOLCHAIN_PATH/$(toolchain_prefix_for)gcc"
    local config_dir="$SCRIPT_DIR/profiles/config/$VARIANT"
    local heap_elf
    [[ -d "$config_dir" ]] || die "unknown variant: $VARIANT ($config_dir)"
    heap_elf="${OUT_ELF%.elf}_heap.elf"
    mkdir -p "$(dirname "$OUT_ELF")"
    echo "[gdr-ci] FreeRTOS-Kernel: $REPO@$TAG ($(git -C "$KERNEL_DIR" rev-parse HEAD))"
    echo "[gdr-ci] target: $TARGET variant: $VARIANT (static snapshot, no QEMU)"
    echo "[gdr-ci] compiler: $($cc --version | head -1)"
    local -a snap_flags=(
        -mcpu=cortex-m33 -mthumb -Og -g3 -std=c11
        -Wall -Wextra -Werror -ffunction-sections -fdata-sections -fno-lto
        -I"$config_dir" -I"$KERNEL_DIR/include"
    )
    "$cc" "${snap_flags[@]}" "$config_dir/snapshot.c" \
        -T"$config_dir/linker.ld" -nostdlib -nostartfiles \
        -Wl,--gc-sections -o "$OUT_ELF"
    "$cc" "${snap_flags[@]}" "$config_dir/snapshot_heap.c" \
        -T"$config_dir/linker.ld" -nostdlib -nostartfiles \
        -Wl,--gc-sections -o "$heap_elf"
    echo "[gdr-ci] built ELF: $OUT_ELF"
    echo "[gdr-ci] built ELF: $heap_elf"
}

# The snapshot installs its own artifact pair (no BIN/MAP: QEMU never boots
# it) instead of install_to_cache.
install_snapshot() {
    [[ "$CACHE_INSTALL" == 1 ]] || return 0
    local heap_elf="${OUT_ELF%.elf}_heap.elf"
    mkdir -p "$CACHE_DIR"
    [[ "$OUT_ELF" == "$CACHE_DIR/freertos.elf" ]] ||
        cp -f "$OUT_ELF" "$CACHE_DIR/freertos.elf"
    [[ "$heap_elf" == "$CACHE_DIR/snapshot_heap.elf" ]] ||
        cp -f "$heap_elf" "$CACHE_DIR/snapshot_heap.elf"
    echo "[gdr-ci] cached snapshot: $CACHE_DIR/freertos.elf + snapshot_heap.elf"
}

# Mirror the artifacts into the shared fixture cache.

parse_args() {
    local -a leftover=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
        --repo)
            REPO="$2"
            shift 2
            ;;
        --tag)
            TAG="$2"
            shift 2
            ;;
        --kernel-dir)
            KERNEL_DIR="$2"
            shift 2
            ;;
        --target)
            TARGET="$2"
            shift 2
            ;;
        --variant)
            VARIANT="$2"
            shift 2
            ;;
        --opt-level)
            OPT_FLAG="$2"
            shift 2
            ;;
        --version)
            VERSION="$2"
            shift 2
            ;;
        --build-dir)
            BUILD_DIR="$2"
            shift 2
            ;;
        --out-elf)
            OUT_ELF="$2"
            shift 2
            ;;
        --out-bin)
            OUT_BIN="$2"
            shift 2
            ;;
        --cache-dir)
            CACHE_DIR="$2"
            shift 2
            ;;
        --no-cache-install)
            CACHE_INSTALL=0
            shift
            ;;
        --toolchain-path)
            TOOLCHAIN_PATH="$2"
            shift 2
            ;;
        -h | --help)
            usage_from_header 28
            exit 0
            ;;
        *)
            leftover+=("$1")
            shift
            ;;
        esac
    done
    if [[ ${#leftover[@]} -ne 0 ]]; then
        die "unknown argument: ${leftover[*]}"
    fi
}

validate_opt_flag() {
    CONFIG_VARIANT="$VARIANT"
    case "$OPT_FLAG" in
    -O0 | -Og | -O2 | -O3 | -Os | -Ofast) ;;
    O0 | Og | O2 | O3 | Os | Ofast) OPT_FLAG="-$OPT_FLAG" ;;
    *) die "unsupported --opt-level: $OPT_FLAG (expected -O0|-Og|-O2|-O3|-Os|-Ofast)" ;;
    esac
}

main() {
    REPO="$DEFAULT_REPO"
    TAG="$DEFAULT_TAG"
    KERNEL_DIR="$DEFAULT_KERNEL_DIR"
    TARGET="$DEFAULT_TARGET"
    VARIANT="$DEFAULT_VARIANT"
    OPT_FLAG="-Og"
    VERSION=""
    BUILD_DIR="$DEFAULT_BUILD_DIR"
    OUT_ELF=""
    OUT_BIN=""
    CACHE_DIR=""
    # shellcheck disable=SC2034 # read by the sourced install_to_cache()
    CACHE_INSTALL=1
    TOOLCHAIN_PATH=""

    parse_args "$@"
    validate_opt_flag
    [[ -n "$BUILD_DIR" ]] || die "--build-dir is required; use python3 ci/test.py build"
    OUT_ELF="${OUT_ELF:-$BUILD_DIR/freertos.elf}"
    OUT_BIN="${OUT_BIN:-$BUILD_DIR/freertos.bin}"
    VERSION="${VERSION:-$(version_from_tag "$TAG")}"
    CACHE_ROOT="$(fixture_cache_root)"
    if [[ -z "$CACHE_DIR" ]]; then
        CACHE_DIR="$CACHE_ROOT/$TARGET/$VERSION/$VARIANT"
        if [[ "$OPT_FLAG" != "-Og" ]]; then
            CACHE_DIR="$CACHE_DIR/opt-${OPT_FLAG#-}"
        fi
    fi
    setup_toolchain "$(toolchain_prefix_for)"
    prepare_kernel
    if [[ "$VARIANT" == "snapshot" ]]; then
        compile_snapshot
        install_snapshot
    else
        compile_fixture
        install_to_cache
    fi
}

main "$@"
