ENTRY(fuzz_entry)

MEMORY
{
    ROM (rx)  : ORIGIN = 0x08000000, LENGTH = 2M
    RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 256K
}

SECTIONS
{
    .text :
    {
        KEEP(*(.text.fuzz_root_sentinel))
        *(.text*)
        *(.rodata*)
    } > ROM

    .ARM.extab :
    {
        *(.ARM.extab* .gnu.linkonce.armextab.*)
    } > ROM

    .ARM.exidx :
    {
        __exidx_start = .;
        *(.ARM.exidx* .gnu.linkonce.armexidx.*)
        __exidx_end = .;
    } > ROM

    .eh_frame : ALIGN(4)
    {
        KEEP(*(.eh_frame))
    } > ROM

    .stack (NOLOAD) : ALIGN(16)
    {
        __stack_low = .;
        . += 65536;
        __stack_high = .;
    } > RAM

    .data : ALIGN(8)
    {
        __data_start__ = .;
        *(.data*)
        __data_end__ = .;
    } > RAM

    .bss (NOLOAD) : ALIGN(8)
    {
        __bss_start__ = .;
        *(.bss*)
        *(COMMON)
        __bss_end__ = .;
    } > RAM
}
