# qnx-bpf

**Userspace eBPF & live kernel tracer for QNX OS 8.0.**

Standard `clang -O2 -target bpf` C probes, verified and run in user space, with zero microkernel changes.

[Live Replay Studio](https://qnx-bpf.bettersandeep.com/studio/) | [Interactive 3D / Text Codelab](https://qnx-bpf.bettersandeep.com/) | [Raw Evidence](evidence/) | [MIT License](LICENSE)

## For Judges: 1-Minute / 3-Minute Verification

| Time | Check | What you see | Link |
|---|---|---|---|
| 1 min | Replay real QNX 8.0 runs in the browser (zero install) | 5 recorded scenes. Scene 5 is the live kernel trace and `.kev` flight recorder | [Live Replay Studio](https://qnx-bpf.bettersandeep.com/studio/) |
| 1 min | Try the Codelab | 3D Factory view, or the 8-step Text Codelab | [Interactive 3D / Text Codelab](https://qnx-bpf.bettersandeep.com/) |
| 3 min | Live kernel tracing | `qnx-bpf-trace`: 6,839 live events (continuation slots skipped). `.kev` dump decoded by stock `traceprinter`: 1,892 lines, `rc=0` | [qnx800-live-trace.txt](evidence/qnx800-live-trace.txt) |
| 3 min | Stock driver overlay | `qnx-bpfd -O -p /dev/random` (`_RESMGR_FLAG_BEFORE`): 64 real bytes, 4 / 4 calls through the probe | [qnx800-stock-driver.txt](evidence/qnx800-stock-driver.txt) |
| 3 min | `secpol` and VM suite | `on -T untrusted_client_t`: `EPERM` on `/dev/priv/sensor0`. 1,168 / 1,168 checks, +6.22 us VM delta | [qnx800-qemu-verification.txt](evidence/qnx800-qemu-verification.txt) |
| 3 min | CPU budget | `pidin` `50f` / `8s` / `10r`. `tracelogger`: control loop on CPU 0, probes on CPU 1 | [qnx800-tracelogger.txt](evidence/qnx800-tracelogger.txt) |
| Build | Build and boot | 7 / 7 BPF probes, `QCC 12.2.0` with 0 warnings (`x86_64`, `aarch64le`) | [scripts/qnx8-qemu-demo.sh](scripts/qnx8-qemu-demo.sh) |

**Limits:** interpreter only (no JIT), no Ed25519 signing, no custom DSL, and all runtime proof is QNX 8.0 on QEMU TCG, not a Raspberry Pi 5. See [Limits & Next Work](#limits--next-work).

## What it does

1. **Live kernel tracing (`qnx-bpf-trace`).** It reads the live `procnto` trace buffers with `TraceEvent()` and runs verified probes on Core 1 under `SCHED_SPORADIC`. It writes counts to `/dev/shmem/qnxbpf_maps`, and on a trigger it dumps a `.kev` file that stock `traceprinter` reads.
2. **`/dev/*` mediation (`qnx-bpfd`).** It mounts in front of an unmodified stock driver (`-O`, `_RESMGR_FLAG_BEFORE`, verified on `/dev/random`). Or it serves a private-path driver (`/dev/priv/sensor0`) that QNX `secpol` closes to all other types (`EPERM` on bypass).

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

### Why eBPF Instead of a Plain C Filter?

On QNX OS 8.0 QEMU, a mediated `/dev/sensor0` IPC hop adds `69.49 us/read`, while executing a verified 36-instruction eBPF filter (`sensor_guard.bpf.o`) adds only **`+6.22 us/read`** (< 9% of the IPC hop).
In exchange, engineers can hot-swap `clang -O2 -target bpf` filters, fault injectors, and live kernel-trace flight-recorder triggers on a running QNX target with zero driver recompilation, zero reboot, and bounded static termination guarantees.

## Architecture

```text
   +------------------+        /dev/sensor0        +--------------------------+
   |  Client process  | <------------------------> |  qnx-bpfd                |
   |  (no raw access) |         MsgSendv           |  type: qnx_bpfd_t        |
   +------------------+                            |                          |
            X                                      |  1. static verifier      |
            X  direct connection                   |  2. eBPF VM              |
            X  denied by secpol                    |  3. PASS / DROP /        |
            X                                      |     MODIFY / INJECT_ERR  |
            v                                      +------------+-------------+
   +------------------+      /dev/priv/sensor0       ^   |      |
   |  Sensor driver   | <----------------------------+---+      | seqlock shared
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
2. `secpol` permits only `qnx_bpfd_t` to connect to the driver.
3. `qnx-bpfd` serves the public path `/dev/sensor0`.
4. For each read, the daemon gets raw data, runs the filter and applies the action.
5. The daemon writes counters to shared memory. Readers never block it.

## Project status

All components are merged on `main`, cross-compiled with zero warnings on **QNX SDP 8.0 (`QCC 12.2.0`)** for both `x86_64` and `aarch64le`, and verified live on **QNX OS 8.0 (`x86_64` QEMU)**.

| Component | Location | Status |
|---|---|---|
| Shared ABI | `include/qnxbpf_abi.h` | Verified (`_Static_assert` under QNX 14-bit `devctl()` limit) |
| QNX 8.0 toolchains | `toolchain/qnx-x86_64.cmake`, `toolchain/qnx-aarch64le.cmake` | Verified with `QCC 12.2.0` (0 warnings) |
| Verifier, ELF64 loader & eBPF VM | `src/vm/`, `tests/vm/` | Verified on QNX OS 8.0 (1,168 checks, 200k fuzzed programs, ASan/UBSan clean) |
| `qnx-bpfd` resource manager & bridge | `src/bpfd/` | Verified live on QNX OS 8.0 (`/dev/qnx-bpf`, `/dev/sensor0`, `/dev/shmem/qnxbpf_maps`) |
| Demo driver & RT control loop | `src/demo_targets/` | Verified live on QNX OS 8.0 (`/dev/priv/sensor0`, `rt_control_loop`) |
| QNX 8.0 security policy | `secpol/qnxbpf.secpol` | Verified live on QNX OS 8.0 (`secpolpush` + real kernel `EPERM` on `/dev/priv/sensor0`) |
| Live kernel trace consumer | `src/bpfd/trace_consumer.c` | Verified live on QNX OS 8.0 (6,839 events, `.kev` decoded by stock `traceprinter`) |
| Standard eBPF C probes & CLI | `bpf_progs/`, `cli/qnxbpf.py` | Verified with `clang 18 -target bpf` (7/7 probes, 32/32 CLI tests, 9/9 E2E tests with 0 TSan races) |
| QNX-BPF Studio web dashboard | `studio/index.html`, `studio/server.py` | Verified (live bridge + honest preview mode) |
| Interactive QNX 8.0 Codelab | `codelab/index.html`, `docs/QNX-PORTING-NOTES.md` | Complete 8-step standalone QNX 8.0 Codelab (`https://qnx-bpf.bettersandeep.com/`) |

## QNX 8.0 Evidence Map

This table maps each QNX OS 8.0 primitive directly to the production source file and line where reviewers can verify it.

| QNX 8.0 primitive | Why we use it | Production source |
|---|---|---|
| `resmgr_attach()`, `dispatch_*()` | Own `/dev/qnx-bpf` and `/dev/sensor0` | `src/bpfd/bpfd_main.c` (`mount_device`) |
| `resmgr_attach()` + `_NTO_CHF_FIXED_PRIORITY` | Serve `/dev/priv/sensor0` without priority inheritance leaks | `src/demo_targets/sensor_backend.c` (`serve_sensor`) |
| `iofunc_func_init()`, `iofunc_attr_init()` | Supply standard POSIX behavior | `src/bpfd/bpfd_main.c`, `src/demo_targets/sensor_backend.c` |
| `iofunc_read_verify()`, `MsgReply()` | Validate and answer mediated reads | `src/bpfd/bpfd_main.c` (`sensor_io_read`), `src/demo_targets/sensor_backend.c` |
| `iofunc_devctl_default()`, `devctl()` codes | Control `/dev/qnx-bpf` and mediate `devctl` | `src/bpfd/bpfd_main.c` (`control_io_devctl`), `include/qnxbpf_abi.h` |
| `MsgSendv()` | Carry device/control I/O between processes | `src/bpfd/bpfd_shm.c` (`bpfd_dev_devctl`) |
| `secpol`, `secpolcompile`, `secpolpush` | Make private-path mediation mandatory | `secpol/qnxbpf.secpol` (verified live on QNX 8.0 with `EPERM`) |
| `SCHED_SPORADIC` | Bound eBPF probe worker CPU budget | `src/bpfd/bpfd_main.c` (`schedule_probe_workers`) |
| `SCHED_FIFO` | Run 1 kHz control loop at real-time priority | `src/demo_targets/rt_control_loop.c` (`become_real_time`) |
| `ThreadCtl(_NTO_TCTL_RUNMASK)` | Pin control loop (Core 0) and probes (Core 1) | `src/bpfd/bpfd_main.c`, `src/demo_targets/rt_control_loop.c` |
| `CLOCK_THREAD_CPUTIME_ID` | Measure per-invocation probe CPU time | `src/bpfd/bpfd_main.c` (`thread_cpu_ns`) |
| `ClockCycles()`, `SYSPAGE_ENTRY(qtime)` | Nanosecond-resolution timing on target | `src/vm/qnxbpf_vm.c`, `src/bpfd/bpfd_shm.c` |
| `shm_open()`, `/dev/shmem/qnxbpf_maps` | Lock-free seqlock telemetry & BPF maps | `src/bpfd/bpfd_shm.c` (`bpfd_shm_create`, `bpfd_shm_open`) |
| `msync(MS_INVALIDATE_ICACHE)` | Reserved W^X I-cache flush helper (interpreter active by default) | `src/vm/qnxbpf_vm.c` (`flush_instruction_cache`) |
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
5. Start the daemon with `on -T qnx_bpfd_t`.
6. Load and attach a filter with the CLI: `python3 cli/qnxbpf.py attach --bridge http://<target>:8765 --prog bpf_progs/sensor_guard.bpf.o --target /dev/sensor0 --mode interpreter`.
7. Start QNX-BPF Studio: `python3 studio/server.py --bridge http://<target>:8765` and open `http://127.0.0.1:8080`.

You can do the full flow now with the reference code in the [codelab](codelab/index.html).
Open the file in a browser. It needs no server and no network.

### Prove that there is no bypass

Run a client as a type that is not `qnx_bpfd_t`:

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
nrw-r--r--  3 root root 21472 /dev/shmem/qnxbpf_maps
```

Full verbatim QNX OS 8.0 console logs are committed in [evidence/qnx800-qemu-verification.txt](evidence/qnx800-qemu-verification.txt).

### 2. eBPF VM Verification, Direct vs Mediated Latency, and Live `secpol` (`x86_64` QEMU)

- **VM + Verifier suite (`test_qnxbpf_vm` on QNX OS 8.0):** `1168 checks, 0 failed`; `5,919 of 200,000` random 12-instruction programs passed verification and ran cleanly (the rest were rejected by the verifier).
- **Direct vs Mediated IPC latency (500 reads on QNX OS 8.0 QEMU):**
  - Direct `/dev/priv/sensor0`: **64.25 us/read**
  - Mediated `/dev/sensor0` (no eBPF): **133.74 us/read** (`+69.49 us` IPC hop under QEMU TCG)
  - Mediated `/dev/sensor0` (`sensor_guard.bpf.o`, 36 insns): **139.96 us/read** (**`+6.22 us` eBPF VM delta**)
- **Live `sensor_guard` write filtering on QNX OS 8.0:** safe frame (`msg_id=0x100, value=500`) returned `8` bytes (`map[0]` incremented); unsafe frame (`msg_id=0x900, value=9999`) returned `-1` (`errno=13`, `map[1]` incremented).
- **Live `secpol` enforcement (`secpolpush /proc/boot/secpol.bin`, `rc=0`):** `on -T untrusted_client_t -u 1000:1000 rt_control_loop -b` returned `Operation not permitted` (`EPERM`) on `/dev/priv/sensor0`, while `dd if=/dev/sensor0` succeeded (`16 bytes copied`).
- **Host CI verification (Ubuntu 24.04 Docker simulation):** 1,168/1,168 VM checks (Release + ASan/UBSan), 32/32 CLI tests, and 9/9 multi-process E2E tests pass under ThreadSanitizer with **0 data races**.

*(Honest hardware note: `aarch64le` binaries cross-compile cleanly with `QCC 12.2.0` and 0 warnings, but have not been run on physical Raspberry Pi 5 hardware. Under QEMU TCG emulation, host timer jitter adds ~1.7-3.7 ms to 1 ms virtual ticks; QEMU proves functional `SCHED_SPORADIC` + `RUNMASK` + mode-reset + 31,251 live BPF calls, while sub-100 us hard-RT jitter isolation requires bare-metal QNX 8.0 hardware.)*

### 3. Standard `clang -target bpf` Probes Verified (Clang 18.1.3)

| Program | Runs in | Object Size | Instructions | Backward Jumps | Verifier Verdict |
|---|---|---:|---:|---:|---|
| `sensor_guard.bpf.o` | `qnx-bpfd` | 944 B | 36 / 1,024 | 0 | **PASSED** |
| `latency_hist.bpf.o` | `qnx-bpfd` | 1,176 B | 45 / 1,024 | 0 | **PASSED** |
| `chaos_fault.bpf.o` | `qnx-bpfd` | 752 B | 24 / 1,024 | 0 | **PASSED** |
| `stress_probe.bpf.o` | `qnx-bpfd` | 5,736 B | 651 / 1,024 | 0 | **PASSED** |
| `ipc_trace_hist.bpf.o` | `qnx-bpf-trace` | - | 24 / 1,024 | 0 | **PASSED** |
| `ipc_reply_hist.bpf.o` | `qnx-bpf-trace` | - | 55 / 1,024 | 0 | **PASSED** |
| `flight_trigger.bpf.o` | `qnx-bpf-trace` | - | 29 / 1,024 | 0 | **PASSED** |

## Limits & Next Work

- **No native JIT emitter yet:** runs strictly in W^X-safe interpreter mode (no `PROT_WRITE | PROT_EXEC`). Adding an AArch64/x86_64 JIT backend with W^X `mprotect` + `msync(MS_INVALIDATE_ICACHE)` is planned next work.
- **No cryptographic policy signing yet:** Ed25519 signature verification of `.bpf.o` objects before load is planned next work.
- **No custom DSL:** probes are C files. There is no `bpftrace`-style one-line language yet.
- **QEMU TCG vs. bare-metal hardware:** `aarch64le` binaries cross-compile with `QCC 12.2.0` and 0 warnings, while runtime proofs were captured on QNX OS 8.0 `x86_64` QEMU (TCG adds ~1.7-3.7 ms host timer jitter; bare-metal Raspberry Pi 5 hardware is needed for sub-100 us hard-RT jitter claims).
- `qnx-bpfd` mediates only the paths that it serves; live kernel-wide visibility comes from `qnx-bpf-trace` via QNX 8.0 `TraceEvent()`.
- `QNXBPF_MAX_PROG_BYTES` is capped at 8,192 bytes (1,024 instructions) with a compile-time `_Static_assert` so `qnxbpf_load_req_t` fits safely inside QNX's 14-bit `devctl()` size limit (16,383 bytes).

## License

[MIT](LICENSE)
