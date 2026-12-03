ENTRY(fuzz_entry)

MEMORY
{
    ROM (rx)  : ORIGIN = 0x80000000, LENGTH = 2M
    RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 256K
}

SECTIONS
{
    .text :
    {
        KEEP(*(.text.fuzz_root_sentinel))
        *(.text*)
    } > ROM

    .rodata : ALIGN(8)
    {
        *(.rodata* .srodata*)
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
        PROVIDE(__global_pointer$ = . + 0x800);
        __data_start__ = .;
        *(.data* .sdata*)
        __data_end__ = .;
    } > RAM

    .bss (NOLOAD) : ALIGN(8)
    {
        __bss_start__ = .;
        *(.bss* .sbss*)
        *(COMMON)
        __bss_end__ = .;
    } > RAM
}
