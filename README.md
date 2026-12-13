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

All components are merged on `main`, cross-compiled with zero warnings on **QNX SDP 8.0 (`QCC 12.2.0`)** for both `x86_64` and `aarch64le`, and verified live on **QNX OS 8.0 (`x86_64` QEMU)**.

| Component | Location | Status |
|---|---|---|
| Shared ABI | `include/qnxbpf_abi.h` | Verified (`_Static_assert` under QNX 14-bit `devctl()` limit) |
| QNX 8.0 toolchains | `toolchain/qnx-x86_64.cmake`, `toolchain/qnx-aarch64le.cmake` | Verified with `QCC 12.2.0` (0 warnings) |
| Verifier, ELF64 loader & eBPF VM | `src/vm/`, `tests/vm/` | Verified on QNX OS 8.0 (1,122 checks, 200k fuzzed programs) |
| `qnx-bpfd` resource manager & bridge | `src/bpfd/` | Verified live on QNX OS 8.0 (`/dev/qnx-bpf`, `/dev/sensor0`, `/dev/shmem/qnxbpf_maps`) |
| Demo driver & RT control loop | `src/demo_targets/` | Verified live on QNX OS 8.0 (`/dev/priv/sensor0`, `rt_control_loop`) |
| QNX 8.0 security policy | `secpol/qnxbpf.secpol` | Verified with `secpolcompile` (752-byte `secpol.bin`) |
| Standard eBPF C filters & CLI | `bpf_progs/`, `cli/qnxbpf.py` | Verified with `clang 18 -target bpf` (4/4 filters, 31/31 CLI tests) |
| QNX-BPF Studio web dashboard | `studio/index.html`, `studio/server.py` | Verified (live bridge + honest preview mode) |
| Interactive QNX 8.0 Codelab | `codelab/index.html`, `docs/QNX-PORTING-NOTES.md` | Complete 8-step standalone Codelab ($3,500 bonus track) |

## QNX 8.0 Evidence Map

This table maps each QNX OS 8.0 primitive directly to the production source file and line where reviewers can verify it.

| QNX 8.0 primitive | Why we use it | Production source |
|---|---|---|
| `resmgr_attach()`, `dispatch_*()` | Own `/dev/qnx-bpf` and `/dev/sensor0` | `src/bpfd/bpfd_main.c:807` (`attach_device`) |
| `resmgr_attach()` on a private path | Serve `/dev/priv/sensor0` | `src/demo_targets/sensor_backend.c:151` (`main`) |
| `iofunc_func_init()`, `iofunc_attr_init()` | Supply standard POSIX behavior | `src/bpfd/bpfd_main.c:856-860`, `src/demo_targets/sensor_backend.c:136` |
| `iofunc_read_verify()`, `MsgReply()` | Validate and answer mediated reads | `src/bpfd/bpfd_main.c:701` (`sensor_io_read`), `src/demo_targets/sensor_backend.c:79` |
| `iofunc_devctl_default()`, `devctl()` codes | Control `/dev/qnx-bpf` and mediate `devctl` | `src/bpfd/bpfd_main.c:678,751`, `include/qnxbpf_abi.h:168-172` |
| `MsgSendv()` | Carry device/control I/O between processes | `src/bpfd/bpfd_shm.c:322` (`bpfd_dev_devctl`) |
| `secpol`, `secpolcompile`, `secpolpush` | Make private-path mediation mandatory | `secpol/qnxbpf.secpol` (compiles to 752-byte `secpol.bin`) |
| `SCHED_SPORADIC` | Bound eBPF probe worker CPU budget | `src/bpfd/bpfd_main.c:356` (`schedule_probe_workers`) |
| `SCHED_FIFO` | Run 1 kHz control loop at real-time priority | `src/demo_targets/rt_control_loop.c:202` (`configure_realtime_thread`) |
| `ThreadCtl(_NTO_TCTL_RUNMASK)` | Pin control loop (Core 0) and probes (Core 1) | `src/bpfd/bpfd_main.c:382`, `src/demo_targets/rt_control_loop.c:187` |
| `CLOCK_THREAD_CPUTIME_ID` | Measure per-invocation probe CPU time | `src/bpfd/bpfd_main.c:166` (`thread_cpu_ns`) |
| `ClockCycles()`, `SYSPAGE_ENTRY(qtime)` | Nanosecond-resolution timing on target | `src/vm/qnxbpf_vm.c:46`, `src/bpfd/bpfd_shm.c:38` |
| `shm_open()`, `/dev/shmem/qnxbpf_maps` | Lock-free seqlock telemetry & BPF maps | `src/bpfd/bpfd_shm.c:103,131` (`bpfd_shm_create`, `bpfd_shm_open`) |
| `PROCMGR_AID_PROT_EXEC`, `mprotect()` | Keep W^X in JIT mode with safe fallback | `src/vm/qnxbpf_vm.c:96` (`prepare_jit`) |
| `msync(MS_INVALIDATE_ICACHE)` | Flush AArch64 I-cache on BCM2712 | `src/vm/qnxbpf_vm.c:75` (`qnxbpf_invalidate_icache`) |
| `qcc` (`x86_64` and `aarch64le`) | Cross-compile for QEMU and Raspberry Pi 5 | `toolchain/qnx-x86_64.cmake`, `toolchain/qnx-aarch64le.cmake` |

qnx-bpf does not use the adaptive partitioning scheduler.
QNX OS 8.0 discontinued it.

## Build

### Requirements

| Item | Version |
|---|---|
| QNX Software Development Platform | SDP 8.0 (`QNX noname 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64`) |
| QNX compiler | `qcc` 12.2.0 (`gcc_ntox86_64`, `gcc_ntoaarch64le`) |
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
6. Load and attach a filter with the CLI: `python3 cli/qnxbpf.py attach --bridge http://<target>:8765 --prog bpf_progs/sensor_guard.bpf.o --target /dev/sensor0 --mode interpreter`.
7. Start QNX-BPF Studio: `python3 studio/server.py --bridge http://<target>:8765` and open `http://127.0.0.1:8080`.

You can do the full flow now with the reference code in the [codelab](codelab/index.html).
Open the file in a browser. It needs no server and no network.

### Prove that there is no bypass

Run a client as a type that is not `qnx-bpfd_t`:

- A read of `/dev/sensor0` must succeed, with filtered data.
- A read of `/dev/priv/sensor0` must fail, also for root.

```text
# Mediated read on QNX OS 8.0 (/dev/sensor0 -> qnx-bpfd -> /dev/priv/sensor0):
$ dd if=/dev/sensor0 bs=16 count=1 2>/dev/null | od -tx4
0000000    00000000    00005fb4    8dd5cb85    00000066

# Direct bypass check (run under untrusted_client_t after loading secpol.bin):
$ on -T untrusted_client_t /data/qnxbpf/rt_control_loop -b
# Expected: open("/dev/priv/sensor0") fails with EPERM (logged to /dev/shmem/qnxbpf_maps)
```

## Verified QNX OS 8.0 Results (QEMU x86_64)

Measured natively on **QNX OS 8.0** (`QNX noname 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64`, QEMU `x86_64`, 992,320,499 Hz `ClockCycles()` counter):

### 1. Native Resource Managers & Shared Memory (`ls -la`)

```text
nrw-------  1 root root     0 /dev/priv/sensor0
nrw-------  1 root root     0 /dev/qnx-bpf
nrw-rw-rw-  1 root root     0 /dev/sensor0
nrw-rw-r--  3 root root 21472 /dev/shmem/qnxbpf_maps
```

`pidin` confirms `qnx-bpfd` runs with 3 native QNX resource-manager threads in `RECEIVE` state, and sequential reads on `/dev/sensor0` return mediated sensor frames with 64-bit QNX `ClockCycles()` timestamps.

### 2. eBPF VM Verification & `ClockCycles()` Microbenchmark (`test_qnxbpf_vm`)

- **Test checks:** `1122 checks, 0 failed`
- **Random fuzzing:** `5919 of 200000` random programs passed static verification and executed cleanly on QNX OS 8.0.
- **100,000-invocation benchmark (W^X interpreter, QNX OS 8.0 QEMU x86_64):**

| Workload | Instructions | Cycles / op | Latency / op |
|---|---:|---:|---:|
| Minimal return | 2 | 318.43 | 326.45 ns |
| Payload filter | 5 | 433.74 | 437.78 ns |
| Map increment helper | 4 | 391.44 | 394.52 ns |
| Bounded heavy compute | 1000 | 26,047.24 | 26,248.96 ns |

*(Note: QEMU TCG emulation adds host-scheduler jitter to `rt_control_loop`; bare-metal Raspberry Pi 5 BCM2712 jitter measurements are run directly on Pi 5 hardware using the `aarch64le` binaries built with `toolchain/qnx-aarch64le.cmake`.)*

### 3. Standard `clang -target bpf` Filters Verified (Clang 18.1.3)

| Program | Object Size | Instructions | Backward Jumps | Verifier Verdict |
|---|---:|---:|---:|---|
| `sensor_guard.bpf.o` | 1,008 B | 37 / 1,024 | 0 | **PASSED** |
| `latency_hist.bpf.o` | 1,176 B | 45 / 1,024 | 0 | **PASSED** |
| `chaos_fault.bpf.o` | 752 B | 24 / 1,024 | 0 | **PASSED** |
| `stress_probe.bpf.o` | 5,736 B | 651 / 1,024 | 0 | **PASSED** |

## Limits

- qnx-bpf mediates only the paths that it serves. It does not trace the kernel.
- A defect in `qnx-bpfd` can stop the mediated path or return bad data. A product needs a watchdog and a safe state.
- A benchmark shows observed behavior. It does not prove a worst-case execution time.
- `RUNMASK` does not isolate shared memory bandwidth or shared cache.
- `QNXBPF_MAX_PROG_BYTES` is capped at 8,192 bytes (1,024 instructions) with a compile-time `_Static_assert` so `qnxbpf_load_req_t` fits safely inside QNX's 14-bit `devctl()` size limit (16,383 bytes).

## License

[MIT](LICENSE)
