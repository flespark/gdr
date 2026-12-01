# 快速上手

本教程带你完成环境确认、下载 GDR 并在 GDB 会话中首次初始化 RTOS 支持。

## 前置条件

1. **启用 Python 3.10+ 的 GDB** — 检查 GDB 实际使用的 Python 解释器版本：

   ```bash
   gdb --nx --quiet --batch -ex 'python import sys; print(sys.version)'
   ```

   受支持配置要求 GDB 内置 Python 3.10 及以上版本。
   - **ARM / RISC-V**：可从 [xPack Dev Tools](https://github.com/xpack-dev-tools/) 获取预编译工具链（使用带 Python 支持的 `-py3` 版本，例如 `arm-none-eabi-gdb-py3`）。
   - **其他目标平台**：从源码构建 GDB 时启用 `./configure --target="<target-triple>" --enable-targets=all --with-python`。
   - 更多工具链安装方式可参考 [Installing GDB for ARM | Interrupt](https://interrupt.memfault.com/blog/installing-gdb#summary-of-strategies)。

2. **保留调试信息的 ELF 文件** — 确保 GDB 加载的是未 strip 的 `.elf` 文件（保留 ELF 符号以及 DWARF 类型与宏信息；烧录固件时可另行使用 `.bin`/`.hex`）。如需使用版本验证与栈回溯，请按 [栈回溯指南](guides/backtrace.md#固件编译与配置要求) 开启 `-g3 -gdwarf-4` 与 `-funwind-tables`。

## 下载 GDR

从 [GitHub Releases](https://github.com/flespark/gdr/releases/latest)（国内镜像：[CNB Releases](https://cnb.cool/flespark-2026/gdr/-/releases)）下载统一归档包（内置 RT-Thread 与 FreeRTOS 两个 RTOS 适配器）。

macOS / Linux（`.tar.gz`）：

```bash
curl -LO https://github.com/flespark/gdr/releases/latest/download/gdr-latest.tar.gz
tar -xzf gdr-latest.tar.gz
cd gdr
```

Windows PowerShell（`.zip`）：

```powershell
Invoke-WebRequest https://github.com/flespark/gdr/releases/latest/download/gdr-latest.zip -OutFile gdr-latest.zip
Expand-Archive -Path .\gdr-latest.zip -DestinationPath .
Set-Location .\gdr
```

## 加载与初始化

在 GDB 中连接并暂停目标后，先加载 `gdr.py`，再使用 `gdr init <rtos> <version>` 初始化对应的 RTOS 适配器：

```gdb
(gdb) source /path/to/gdr/gdr.py
[gdr] GDR loaded. Run `gdr init <rtos> <version>` to initialise support.
(gdb) gdr init rtt 4.0.5
[gdr] setting up RT-Thread v4.0.5...
[gdr]   config: smp: enable, cores: 2, heap: small_mem, semaphore: enable, mutex: enable, event: enable, mailbox: enable, messagequeue: enable, mempool: enable, timer-soft: enable, memtrace: enable
[gdr]   layout: 11 structs, 2 list hooks
[gdr] rtthread commands registered (alias: rtt)
[gdr] RT-Thread support ready. Type 'rtt help' for commands.
```

初始化命令参数说明：

- `<rtos>`：支持 `rtthread`（缩写 `rtt`）或 `freertos`（缩写 `frt`）。
- `<version>`：指定精确的内核版本号（例如 `4.0.5`、`11.1.0`），或传入 `auto` 以采用 `gdr probe` 的唯一精确探测结果。
- 可在确认版本前运行 `gdr probe` 查看目标符号证据。该命令报告候选 RTOS 与置信度，不注册 RTOS 适配器。
- 如需在不重启 GDB 的情况下切换 RTOS 适配器或版本，可添加 `--force`（或先运行 `gdr reset`）。
- 非交互脚本启动 GDB 时，可通过环境变量 `GDR_RTOS` 与 `GDR_VERSION` 在 `source gdr.py` 阶段自动完成初始化。

## 首次查看系统状态

初始化完成后，可使用 `<rtos> system` 与 `<rtos> tasks`（RT-Thread 亦可用 `rtt threads`）检查当前停机快照：

```gdb
(gdb) rtt system
   Current task: main
    Task number: 24
     Tick count: 103
Scheduler state: Unlocked
          Ready: 17
        Suspend: 6
        Running: 1
          mutex: 6
      semaphore: 8
          timer: 25
 Heap allocator: small_mem
      Heap used: 16108 B
     Heap total: 7630516 B
    Heap status: good
(gdb) rtt tasks
Name          State    Prio  BasePrio  PC                      SP          Stack  Used  HighWater  Entry                      CPU  Bind  Addr
------------  -------  ----  --------  ----------------------  ----------  -----  ----  ---------  -------------------------  ---  ----  ----------
locker        Ready    20    20        <locker_entry>          0x600a1498  1024   76    76         <locker_entry>             N/A  N/A   0x600a40e4
tcpip         Suspend  10    10        <rt_schedule+584>       0x600b9f40  1024   660   716        <tcpip_thread>             N/A  N/A   0x600b9d18
main *        Running  10    10        <main+2556>             0x600b9b80  2048   212   752        <main_thread_entry>        0    N/A   0x600b9398
```

FreeRTOS 会话的初始化与查看方式对称：

```gdb
(gdb) gdr init frt 11.1.0
(gdb) frt system
(gdb) frt tasks
```

## 下一步

- 阅读 [日常调试工作流](guides/workflow.md)，了解对象引用解析、pretty-printer、便利函数、停机观察与 JSON API。
- 阅读 [栈回溯指南](guides/backtrace.md)，配置固件编译参数并回溯任务与异常调用栈。
- 阅读 [诊断与堆分析](guides/diagnostics.md)，执行一致性检查与堆占用可视化。
- 若使用 VS Code 调试嵌入式目标，请参阅 [VS Code 扩展指南](guides/vscode.md)。
- 查阅完整自动生成命令文档：[GDR 根命令](reference/generated/gdr.md)、[RT-Thread (`rtt`)](reference/generated/rtthread.md)、[FreeRTOS (`frt`)](reference/generated/freertos.md)。
