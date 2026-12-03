ENTRY(fuzz_entry)

MEMORY
{
    ROM (rx)  : ORIGIN = 0x80000000, LENGTH = 2M
    RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 256K
}

PHDRS
{
    rom PT_LOAD FLAGS(5);
    ram PT_LOAD FLAGS(6);
    eh_frame PT_GNU_EH_FRAME FLAGS(4);
}

SECTIONS
{
    .text :
    {
        KEEP(*(.text.fuzz_root_sentinel))
        *(.text*)
    } > ROM :rom

    .rodata : ALIGN(8)
    {
        *(.rodata* .srodata*)
    } > ROM :rom

    .eh_frame : ALIGN(4)
    {
        KEEP(*(.eh_frame))
    } > ROM :rom

    .eh_frame_hdr : ALIGN(4)
    {
        KEEP(*(.eh_frame_hdr))
    } > ROM :rom :eh_frame

    .stack (NOLOAD) : ALIGN(16)
    {
        __stack_low = .;
        . += 65536;
        __stack_high = .;
    } > RAM :NONE

    .data : ALIGN(8)
    {
        PROVIDE(__global_pointer$ = . + 0x800);
        __data_start__ = .;
        *(.data* .sdata*)
        __data_end__ = .;
    } > RAM :ram

    .bss (NOLOAD) : ALIGN(8)
    {
        __bss_start__ = .;
        *(.bss* .sbss*)
        *(COMMON)
        __bss_end__ = .;
    } > RAM :ram
}
