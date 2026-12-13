# QNX OS 8.0 porting notes

These notes cover the three changes that matter most when you move an eBPF VM to QNX OS 8.0:

1. Executable memory and W^X.
2. AArch64 instruction cache maintenance on the Raspberry Pi 5 (BCM2712).
3. CPU containment without adaptive partitioning (APS).

Items marked `[VERIFY ON TARGET]` need a check on real QNX 8.0 hardware.

## 1. Executable memory and W^X

W^X means that a page is writable or executable, but never both.

### Interpreter mode

`QNXBPF_MODE_INTERPRETER` is mode 0 in `include/qnxbpf_abi.h`.
The interpreter reads bytecode as data.
It needs no executable mapping and no extra ability.
Use this mode unless measurements show that you need the JIT.

### JIT mode

`QNXBPF_MODE_JIT` makes native code at run time.
The process needs the `PROCMGR_AID_PROT_EXEC` ability to make that memory executable.
Use this sequence:

1. Map anonymous memory with `PROT_READ | PROT_WRITE`.
2. Write the native code.
3. Change the mapping to `PROT_READ | PROT_EXEC` with `mprotect()`.
4. Synchronize the instruction cache.
5. Publish the function pointer.

```c
#include <string.h>
#include <sys/mman.h>

/* Returns executable memory, or NULL on failure with errno set. */
static void *install_native_code(const void *code, size_t code_size, size_t mapping_size)
{
    void *memory = mmap(NULL, mapping_size, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANON, -1, 0);
    if (memory == MAP_FAILED) {
        return NULL;
    }
    memcpy(memory, code, code_size);

    if (mprotect(memory, mapping_size, PROT_READ | PROT_EXEC) == -1
        || msync(memory, mapping_size, MS_SYNC | MS_INVALIDATE_ICACHE) == -1) {
        munmap(memory, mapping_size);
        return NULL;
    }
    return memory;
}
```

`mapping_size` is `code_size`, rounded up to the page size.
The caller must make sure that `code_size` is not zero.

Follow these rules:

- Never map a page with `PROT_WRITE | PROT_EXEC`.
- Do not give the daemon the separate ability for writable and executable memory.
- Give `prot_exec` to the `qnx-bpfd_t` type only if you enable the JIT.
- If the mapping fails, report the error or use the interpreter. Do not relax W^X.
- To replace a program, make a new mapping. Do not write to a live mapping.

In the security policy, the JIT rule is one line:

```text
allow qnx-bpfd_t self:ability { prot_exec };
```

A process that loads shared libraries with `dlopen()` can also need this ability.
`[VERIFY ON TARGET]` Examine denials with `secpolmonitor` in both modes.

## 2. AArch64 instruction cache on BCM2712

The Raspberry Pi 5 has four Cortex-A76 cores.
AArch64 does not guarantee that instruction fetch sees new data writes without cache maintenance.
New code can be in the data cache while the core fetches old bytes.

x86_64 hides this error, because its hardware keeps the instruction cache coherent.
Thus a JIT that passes all tests on QEMU x86_64 can fail on the Raspberry Pi 5.
Always test the JIT on aarch64le hardware.

### Use the QNX interface

```c
msync(memory, mapping_size, MS_SYNC | MS_INVALIDATE_ICACHE);
```

`MS_INVALIDATE_ICACHE` is a QNX extension for code that a program writes at run time.
Check the return value.
Call it after the last write, and before any thread gets the function pointer.

The architecture needs these operations for new code:

1. Clean the data cache to the point of unification (`DC CVAU`).
2. Wait with `DSB ISH`.
3. Invalidate the instruction cache (`IC IVAU`).
4. Wait with `DSB ISH`.
5. Synchronize the core that runs the code (`ISB`).

Do not put these instructions in the VM when `msync()` does the work.

### Publish to other cores

`ISB` affects only the core that runs it.
Another core can already run a worker thread.

- Install code at a new address. Never patch code that a worker can run.
- Publish the pointer with a release store, and read it with an acquire load.
- Free the old mapping only after all workers stop using it.

`[VERIFY ON TARGET]` Load, run and replace programs in a loop on two cores.

## 3. SCHED_SPORADIC replaces APS

QNX OS 8.0 discontinued the adaptive partitioning scheduler.
`SCHED_APS` and its partition commands are not available.
Do not port code that uses them.

APS gave a CPU share to a group of threads.
QNX 8.0 gives you controls for each thread:

| Need | QNX 8.0 primitive |
|---|---|
| Limit time at high priority | `SCHED_SPORADIC` |
| Keep work off a control core | `ThreadCtl(_NTO_TCTL_RUNMASK)` |
| Run the critical loop first | `SCHED_FIFO` at a higher priority |
| Prevent priority inversion in message passing | Priority inheritance on channels |
| Measure the CPU time of a thread | `CLOCK_THREAD_CPUTIME_ID` |

### Configure a budget

| `struct sched_param` field | ABI source | Meaning |
|---|---|---|
| `sched_priority` | `high_prio` | Priority while budget remains |
| `sched_ss_low_priority` | `low_prio` | Priority after the budget is used |
| `sched_ss_init_budget` | `budget_ms` | Execution time at high priority |
| `sched_ss_repl_period` | `period_ms` | Time until the kernel returns used budget |
| `sched_ss_max_repl` | Not in the ABI | Maximum number of pending replenishments |

Reject a request if one of these conditions is true:

- The budget is zero.
- The budget is larger than the period.
- The low priority is not below the high priority.

Convert milliseconds to both `tv_sec` and `tv_nsec`.
A `tv_nsec` value of 1000000000 or more is not valid.

### Know the differences from APS

- The budget is for one thread. Ten threads with 2 ms each can use 20 ms.
- A thread with no budget continues at its low priority. It does not stop.
- The kernel guarantees no minimum CPU share. Higher priorities still win.
- Budget on a shared core bounds the delay. It does not remove the delay.
- A server thread can inherit the priority of its client. Do not assume that its sporadic budget limits that work.

`[VERIFY ON TARGET]` Measure the server case, with and without `_NTO_CHF_FIXED_PRIORITY` on the channel.

### Recommended configuration

1. Run the control loop with `SCHED_FIFO` on its own core.
2. Use `RUNMASK` to keep eBPF work off that core.
3. Give busy eBPF threads a sporadic budget.
4. Set the low priority below all critical threads.

`RUNMASK` does not isolate shared memory bandwidth or shared cache.
It also does not keep other system threads off the control core.

## 4. Other points to check

### Cycle counts

Convert `ClockCycles()` with `SYSPAGE_ENTRY(qtime)->cycles_per_sec`.
On AArch64, the count comes from the generic timer and not from the CPU clock.
One short filter run can be near the timer resolution, or below it.
Measure a batch of runs, then divide.

### Large devctl messages

The QNX `devctl()` command macros store the data size in 14 bits.
The largest size is 16383 bytes.
`qnxbpf_load_req_t` is 33128 bytes, so `DCMD_QNXBPF_LOAD` does not fit.
The extra size bits change the direction bits of the command.
The host fallback macros in the ABI header do not encode the size, so host tests cannot find this problem.

`[VERIFY ON TARGET]` Test `devctlv()` with explicit IOVs, or send the program with `write()` in parts.
The ABI owner must select the solution, because the header is frozen.

The default receive buffer of a resource manager is also smaller than this request.
Read the rest of the message with `resmgr_msgget()` and check the returned size.

## References

- [QNX SDP 8.0 documentation](https://www.qnx.com/developers/docs/8.0/)
- [Codelab](../codelab/index.html), Steps 5 to 7
