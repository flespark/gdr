/* Minimal SystemInit for mps2-an521 (the runtime counter lives in
 * fixture/common/runtime_timer.c).  QEMU powers up the core ready to run, and
 * cross-core MHU0 doorbell setup happens in cpu1_start.c. */
void SystemInit(void)
{
}
