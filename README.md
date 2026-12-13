# qnx-bpf

**Deterministic, microkernel-isolated eBPF for QNX OS 8.0.**

qnx-bpf runs verified eBPF filters in a QNX user process.
The filters inspect, change or block device I/O.
They never run in the kernel.

[Interactive codelab](codelab/index.html) | [Porting notes](docs/QNX-PORTING-NOTES.md) | [ABI contract](include/qnxbpf_abi.h) | [MIT license](LICENSE)

## Why a microkernel

Linux runs eBPF programs at ring 0.
A verifier or JIT defect there can reach kernel memory.
On a vehicle, a robot or a medical device, that is a large failure domain.

QNX drivers are user processes, and clients reach them with messages.
qnx-bpf uses that property: it becomes the process that answers the message.

| Property | eBPF in the Linux kernel | qnx-bpf on QNX OS 8.0 |
|---|---|---|
| Execution domain | Kernel address space | `qnx-bpfd` user process |
| Reach of a VM defect | Kernel memory | One process and its abilities |
| Effect of a crash | Possible system failure | Mediated path stops until restart |
| Execution bound | Verifier limits | Verifier limits, thread budget and core mask |
| Privilege control | Capabilities and LSM | `secpol` types and abilities |
| Cost | Function call in the kernel | At least one more message pass and context switch |

The last row is the trade-off.
We accept a measured latency cost to get fault isolation.

## Architecture

```text
   +------------------+        /dev/sensor0        +--------------------------+
   |  Client process  | <------------------------> |  qnx-bpfd                |
   |  (no raw access) |         MsgSendv           |  type: qnx-bpfd_t        |
   +------------------+                            |                          |
            X                                      |  1. static verifier      |
            X  direct connection                   |  2. eBPF VM              |
            X  denied by secpol                    |  3. PASS / DROP /        |
            X                                      |     MODIFY / INJECT_ERR  |
            v                                      +------------+-------------+
   +------------------+      /dev/priv/sensor0       ^   |      |
   |  Sensor driver   | <----------------------------+---+      | one writer,
   |  (user process)  |                              |          | sequence counter
   +------------------+                              |          v
                                                     |   /dev/shmem/qnxbpf_maps
   +------------------+      /dev/qnx-bpf            |          |
   |  CLI             | -----------------------------+          v
   +------------------+         devctl                    QNX-BPF Studio

  ============================ user space ====================================
   procnto microkernel: messages, SCHED_FIFO, SCHED_SPORADIC, RUNMASK, secpol
```

1. The driver serves raw data on the private path `/dev/priv/sensor0`.
2. `secpol` permits only `qnx-bpfd_t` to connect to the driver.
3. `qnx-bpfd` serves the public path `/dev/sensor0`.
4. For each read, the daemon gets raw data, runs the filter and applies the action.
5. The daemon writes counters to shared memory. Readers never block it.

## Project status

This branch contains the ABI, the toolchain files and the documentation.
The root `CMakeLists.txt` adds each component when its directory is present.

| Component | Location | Status |
|---|---|---|
| Shared ABI | `include/qnxbpf_abi.h` | In this branch |
| QNX 8.0 toolchains | `toolchain/` | In this branch |
| Codelab and reference code | `codelab/index.html` | In this branch, not yet run on a QNX 8.0 target |
| Porting notes | `docs/QNX-PORTING-NOTES.md` | In this branch |
| Verifier and eBPF VM | `src/vm/` | `[PENDING MERGE]` |
| `qnx-bpfd` resource manager | `src/bpfd/` | `[PENDING MERGE]` |
| Demo driver and workloads | `src/demo_targets/` | `[PENDING MERGE]` |
| CLI, eBPF programs and Studio | `[PATH AFTER MERGE]` | `[PENDING MERGE]` |

## QNX 8.0 Evidence Map

This table maps each QNX 8.0 primitive to code that a reviewer can open.

- **Reference code** names a function that is in this branch.
- **Product source** names the production file and function. Fill each `[FILE:FUNCTION AFTER MERGE]` slot before submission.

| QNX 8.0 primitive | Why we use it | Reference code | Product source |
|---|---|---|---|
| `resmgr_attach()`, `dispatch_*()` | Own `/dev/sensor0` and `/dev/qnx-bpf` | `codelab/index.html`, Step 5, `mediator.c`: `main()` | `src/bpfd/` `[FILE:FUNCTION AFTER MERGE]` |
| `resmgr_attach()` on a private path | Serve `/dev/priv/sensor0` | `codelab/index.html`, Step 5, `sensor.c`: `main()` | `src/demo_targets/` `[FILE:FUNCTION AFTER MERGE]` |
| `iofunc_func_init()`, `iofunc_attr_init()` | Supply standard POSIX behavior | `codelab/index.html`, Step 5, `mediator.c`: `main()` | `src/bpfd/` `[FILE:FUNCTION AFTER MERGE]` |
| `iofunc_read_verify()`, `MsgReply()` | Validate and answer a mediated read | `codelab/index.html`, Step 5, `mediator.c`: `mediate_sensor_read()` | `src/bpfd/` `[FILE:FUNCTION AFTER MERGE]` |
| `iofunc_devctl_default()`, `devctl()` codes | Control the daemon | `codelab/index.html`, Step 5, `mediator.c`: `handle_control_devctl()`; codes in `include/qnxbpf_abi.h` | `src/bpfd/` `[FILE:FUNCTION AFTER MERGE]` |
| `MsgSendv()`, `MsgReceivev()` | Carry I/O between processes | Used through `read()` and `dispatch_block()` in Step 5 | `[FILE:FUNCTION AFTER MERGE]` |
| `secpol`, `secpolcompile`, `secpolpush` | Make mediation mandatory | `codelab/index.html`, Step 6, `qnx-bpf.secpol` | `[FILE AFTER MERGE]` |
| `SCHED_SPORADIC` | Bound the time at high priority | `codelab/index.html`, Step 7, `rt_isolation.c`: `set_sporadic_budget()` | `[FILE:FUNCTION AFTER MERGE]` |
| `SCHED_FIFO` | Run the control loop first | `codelab/index.html`, Step 7, `rt_isolation.c`: `set_fifo_priority()` | `[FILE:FUNCTION AFTER MERGE]` |
| Channel priority inheritance | Prevent priority inversion | Default channel behavior; limits in `docs/QNX-PORTING-NOTES.md`, section 3 | `[FILE:FUNCTION AFTER MERGE]` |
| `ThreadCtl(_NTO_TCTL_RUNMASK)` | Keep eBPF work off the control core | `codelab/index.html`, Step 7, `rt_isolation.c`: `pin_this_thread()` | `[FILE:FUNCTION AFTER MERGE]` |
| `CLOCK_THREAD_CPUTIME_ID` | Measure the CPU time of the probe | `codelab/index.html`, Step 7, `rt_isolation.c`: `run_busy_probe()` | `[FILE:FUNCTION AFTER MERGE]` |
| `ClockCycles()`, `SYSPAGE_ENTRY(qtime)` | Time short operations | `codelab/index.html`, Step 5: `mediate_sensor_read()`; Step 7: `run_busy_probe()` | `[FILE:FUNCTION AFTER MERGE]` |
| `shm_open()`, `/dev/shmem` | Publish telemetry without a lock | `codelab/index.html`, Step 8, `telemetry.c`: `publish_demo_counters()`, `copy_stable_snapshot()` | `src/bpfd/` `[FILE:FUNCTION AFTER MERGE]` |
| `PROCMGR_AID_PROT_EXEC`, `mprotect()` | Keep W^X in JIT mode | `docs/QNX-PORTING-NOTES.md`, section 1: `install_native_code()` | `src/vm/` `[FILE:FUNCTION AFTER MERGE]` |
| `msync(MS_INVALIDATE_ICACHE)` | Make new AArch64 code visible | `docs/QNX-PORTING-NOTES.md`, section 1: `install_native_code()` | `src/vm/` `[FILE:FUNCTION AFTER MERGE]` |
| `qcc`, aarch64le and x86_64 | Build for both targets | `toolchain/qnx-aarch64le.cmake`, `toolchain/qnx-x86_64.cmake` | The same files |

To find the product source locations after the merge, run:

```sh
grep -rnE 'resmgr_attach|iofunc_|MsgSendv|MsgReceivev|SCHED_SPORADIC|SCHED_FIFO|RUNMASK|THREAD_CPUTIME|ClockCycles|shm_open|PROT_EXEC|INVALIDATE_ICACHE' src tests
```

qnx-bpf does not use the adaptive partitioning scheduler.
QNX OS 8.0 discontinued it.

## Build

### Requirements

| Item | Version |
|---|---|
| QNX Software Development Platform | SDP 8.0, exact build: `[MEASURED ON TARGET]` (from `uname -a`) |
| QNX compiler | `qcc` from SDP 8.0 |
| Policy compiler | `secpolcompile` from SDP 8.0 |
| eBPF compiler | LLVM `clang` with the `bpf` target |
| CMake | 3.16 or later |
| Targets | QEMU x86_64, and Raspberry Pi 5 aarch64le |

Get a QNX Everywhere non-commercial license from [qnx.com/getqnx](https://www.qnx.com/getqnx).
Apple clang does not include the `bpf` target.

Prepare the shell:

```sh
source ~/qnx800/qnxsdp-env.sh
qcc -V 2>&1 | grep -E 'gcc_nto(x86_64|aarch64le)'
clang --print-targets | grep bpf
command -v secpolcompile
```

### QEMU x86_64

```sh
cmake -S . -B build-x86_64 -DCMAKE_TOOLCHAIN_FILE=toolchain/qnx-x86_64.cmake
cmake --build build-x86_64
```

### Raspberry Pi 5 aarch64le

```sh
cmake -S . -B build-aarch64le -DCMAKE_TOOLCHAIN_FILE=toolchain/qnx-aarch64le.cmake
cmake --build build-aarch64le
```

Until the `src/` directories merge, these commands configure the project but build no binaries.

### eBPF filter

One object file works on both targets.

```sh
clang -target bpf -mcpu=v2 -O2 -ffreestanding -Wall -Iinclude \
  -c <filter>.bpf.c -o <filter>.bpf.o
```

### Security policy

```sh
secpolcompile -o build-x86_64/secpol.bin <policy>.secpol
```

Put the compiled policy in the target image.
The boot script loads it with `secpolpush` before the servers start.

## Run

1. Start a target. Codelab Step 2 gives the commands for QEMU and Raspberry Pi 5.
2. Copy the binaries to the target with `scp`.
3. Load the policy at boot with `secpolpush`.
4. Start the sensor driver with `on -T <driver-type>`.
5. Start the daemon with `on -T qnx-bpfd_t`.
6. Load and attach a filter with the CLI: `[COMMAND AFTER MERGE]`.
7. Start QNX-BPF Studio: `[COMMAND AFTER MERGE]`.

You can do the full flow now with the reference code in the [codelab](codelab/index.html).
Open the file in a browser. It needs no server and no network.

### Prove that there is no bypass

Run a client as a type that is not `qnx-bpfd_t`:

- A read of `/dev/sensor0` must succeed, with filtered data.
- A read of `/dev/priv/sensor0` must fail, also for root.

```text
[MEASURED ON TARGET] client output for /dev/sensor0
[MEASURED ON TARGET] client output and errno for /dev/priv/sensor0
```

## Benchmarks

**There are no results yet.**
Each marked cell waits for a run on a real QNX 8.0 target.
We do not publish estimates.

### Method

- Use `ClockCycles()`, and convert with `SYSPAGE_ENTRY(qtime)->cycles_per_sec`.
- On AArch64, the counter is slower than the CPU clock. Time batches for short operations.
- Report p50, p99 and maximum values, and the number of samples.
- Do not use QEMU data for real-time claims. The host scheduler adds jitter.
- Record the test conditions with each result.

| Test condition | QEMU x86_64 | Raspberry Pi 5 |
|---|---|---|
| `uname -a` | [MEASURED ON TARGET] | [MEASURED ON TARGET] |
| `cycles_per_sec` | [MEASURED ON TARGET] | [MEASURED ON TARGET] |
| Git commit and compiler flags | [MEASURED ON TARGET] | [MEASURED ON TARGET] |
| Date and sample count | [MEASURED ON TARGET] | [MEASURED ON TARGET] |

### Mediation cost on Raspberry Pi 5

| Case | p50 | p99 | Maximum |
|---|---|---|---|
| Direct read of the driver, no policy | [MEASURED ON TARGET] | [MEASURED ON TARGET] | [MEASURED ON TARGET] |
| Mediated read, no filter | [MEASURED ON TARGET] | [MEASURED ON TARGET] | [MEASURED ON TARGET] |
| Mediated read, interpreter | [MEASURED ON TARGET] | [MEASURED ON TARGET] | [MEASURED ON TARGET] |
| Mediated read, JIT | [MEASURED ON TARGET] | [MEASURED ON TARGET] | [MEASURED ON TARGET] |

### Control loop jitter on Raspberry Pi 5

The control loop has a period of 1 ms.
Codelab Step 7 contains the test program.

| Case | Deadline misses | p50 | p99 | Maximum |
|---|---|---|---|---|
| No probe | [MEASURED ON TARGET] | [MEASURED ON TARGET] | [MEASURED ON TARGET] | [MEASURED ON TARGET] |
| `SCHED_FIFO` probe, same core | [MEASURED ON TARGET] | [MEASURED ON TARGET] | [MEASURED ON TARGET] | [MEASURED ON TARGET] |
| `SCHED_SPORADIC` probe, same core | [MEASURED ON TARGET] | [MEASURED ON TARGET] | [MEASURED ON TARGET] | [MEASURED ON TARGET] |
| `SCHED_SPORADIC` probe, other core | [MEASURED ON TARGET] | [MEASURED ON TARGET] | [MEASURED ON TARGET] | [MEASURED ON TARGET] |

## Limits

- qnx-bpf mediates only the paths that it serves. It does not trace the kernel.
- A defect in `qnx-bpfd` can stop the mediated path or return bad data. A product needs a watchdog and a safe state.
- A benchmark shows observed behavior. It does not prove a worst-case execution time.
- `RUNMASK` does not isolate shared memory bandwidth or shared cache.
- `DCMD_QNXBPF_LOAD` is larger than the QNX `devctl()` size field. Refer to the [porting notes](docs/QNX-PORTING-NOTES.md#large-devctl-messages).

## License

[MIT](LICENSE)
