id: qnx-userspace-ebpf
title: Building Deterministic, Microkernel-Isolated eBPF on QNX OS 8.0
summary: Build, verify, and deploy a microkernel-isolated userspace eBPF runtime on QNX OS 8.0 with secpol mandatory mediation, SCHED_SPORADIC isolation, and lock-free /dev/shmem telemetry.
categories: Security, Real-Time
tags: intermediate
platforms: QEMU, Raspberry Pi 5
published: 2026-12-15
status: published
authors: Sandeep Singh

# Building Deterministic, Microkernel-Isolated eBPF on QNX OS 8.0

## Overview
Duration: 5

Linux runs eBPF programs inside ring-0 kernel space because its drivers, filesystems, and network stack live in a monolithic kernel.
On a hard real-time microkernel like QNX OS 8.0, device drivers already run as isolated user-space processes called resource managers.
Every client reaches a driver through kernel-mediated message passing (`MsgSendv` and `MsgReceive`).

In this codelab, you use that microkernel architecture to run verified `clang -target bpf` filters in user space without touching the QNX kernel.
Even if an eBPF filter or VM encounters a fault, the QNX microkernel and your 1 kHz real-time control loop keep running untouched.

![Linux Ring-0 eBPF vs QNX OS 8.0 Microkernel-Isolated Userspace eBPF](01-microkernel-ebpf-architecture.svg)

### What you will learn
- How to design a shared C11 ABI that respects QNX's 14-bit `devctl()` size limit using `_Static_assert` and `MsgSendv()`.
- How to compile standalone C eBPF filters with `clang -O2 -target bpf` and enforce a deterministic 1,024-instruction, forward-jump-only static verifier.
- How to build a mediating QNX resource manager (`resmgr_attach`, `iofunc_*`, `ChannelCreate(_NTO_CHF_FIXED_PRIORITY)`) that proxies any `/dev/*` device path.
- How to enforce mandatory zero-bypass mediation using QNX 8.0 `secpol` (`secpolcompile`, `secpolpush`, `on -T`), returning kernel `EPERM` on direct bypass attempts.
- How to isolate eBPF probe CPU usage on QNX OS 8.0 using `SCHED_SPORADIC` and `ThreadCtl(_NTO_TCTL_RUNMASK)` (replacing discontinued `SCHED_APS`).
- How to stream lock-free telemetry over `/dev/shmem` using a sequence counter and verify CPU core pinning with `tracelogger` and `traceprinter`.

<aside class="positive">
<strong>Try it in your browser first:</strong> You can explore the interactive web edition of this codelab (including live Verifier and secpol sandboxes) at <a href="https://qnx-bpf.bettersandeep.com/">qnx-bpf.bettersandeep.com</a>, or inspect 4 real QNX OS 8.0 recorded captures in the <a href="https://qnx-bpf.bettersandeep.com/studio/">Live Verified Replay Studio</a>.
</aside>

## Prerequisites and Toolchain Setup
Duration: 15

### What you need
- **QNX Software Development Platform (SDP) 8.0** (free non-commercial license via [QNX Everywhere](https://qnx.software/en/developers/get-started/qnx-everywhere)), providing `qcc` 12.2.0, `secpolcompile`, `mkqnximage`, `tracelogger`, and `traceprinter`.
- **LLVM Clang with the `bpf` backend** (Clang 16+ on Linux or Homebrew LLVM on macOS).
- **CMake 3.16+**, **Python 3.9+**, and **QEMU `x86_64`** (or a **Raspberry Pi 5** for `aarch64le`).

<aside class="negative">
<strong>Apple Clang warning:</strong> macOS system <code>clang</code> does not include the <code>bpf</code> backend.
Install LLVM via <code>brew install llvm</code> or build inside an Ubuntu 24.04 container with <code>clang-18</code>.
</aside>

### Verify your host shell
Source your QNX SDP 8.0 environment and verify every required tool:

```bash
source ~/qnx800/qnxsdp-env.sh
qcc -V 2>&1 | grep -E 'gcc_nto(x86_64|aarch64le)'
clang --print-targets | grep bpf
command -v secpolcompile mkqnximage
```

### Clone and cross-compile for QNX OS 8.0
Clone the repository and cross-compile all 7 C11 targets with zero warnings:

```bash
git clone https://github.com/bettersandeep/qnx-bpf.git
cd qnx-bpf

# Target 1: QNX OS 8.0 x86_64 (QEMU)
cmake -S . -B build-x86_64 \
  -DCMAKE_TOOLCHAIN_FILE=toolchain/qnx-x86_64.cmake \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build-x86_64 -j4

# Target 2: QNX OS 8.0 aarch64le (Raspberry Pi 5)
cmake -S . -B build-aarch64le \
  -DCMAKE_TOOLCHAIN_FILE=toolchain/qnx-aarch64le.cmake \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build-aarch64le -j4
```

Verify the produced QNX binaries:

```bash
ls -lh build-x86_64/src/bpfd/qnx-bpfd \
       build-x86_64/src/bpfd/qnxbpf-bridge \
       build-x86_64/src/demo_targets/sensor_backend \
       build-x86_64/src/demo_targets/rt_control_loop \
       build-x86_64/tests/vm/test_qnxbpf_vm
```

Expected output (built with `QCC 12.2.0`):

```text
-rwxr-xr-x 1 root root 52K build-x86_64/src/bpfd/qnx-bpfd
-rwxr-xr-x 1 root root 43K build-x86_64/src/bpfd/qnxbpf-bridge
-rwxr-xr-x 1 root root 20K build-x86_64/src/demo_targets/sensor_backend
-rwxr-xr-x 1 root root 24K build-x86_64/src/demo_targets/rt_control_loop
-rwxr-xr-x 1 root root 63K build-x86_64/tests/vm/test_qnxbpf_vm
```

## Designing the QNX 14-Bit devctl() ABI and Bounded Verifier
Duration: 20

### Respecting QNX's 14-bit `devctl()` size limit
On QNX OS 8.0, standard `_DCMD_*` macros encode the argument size in 14 bits (maximum **16,383 bytes**).
If a control struct exceeds 16,383 bytes, the overflow bits silently corrupt the direction bits (`_POSIX_DEVDIR_TO` / `_POSIX_DEVDIR_FROM`) of the command code.

To prevent silent ABI corruption, `include/qnxbpf_abi.h` caps programs at **8,192 bytes (1,024 instructions)** and enforces the limit at compile time:

```c
#define QNXBPF_MAX_INSNS       1024U
#define QNXBPF_MAX_PROG_BYTES  (QNXBPF_MAX_INSNS * 8U)

_Static_assert(sizeof(qnxbpf_load_req_t) < 16384U,
               "qnxbpf_load_req_t must fit QNX 14-bit devctl size field");
```

On the transport side, `bpfd_dev_devctl()` in `src/bpfd/bpfd_shm.c` uses `MsgSendv()` with explicit IOVs, and `qnx-bpfd` reads the full client payload with `resmgr_msgread()`.

### Bounded static verification rules
Linux's in-kernel eBPF verifier is tens of thousands of lines of C.
Because `qnx-bpfd` runs in an isolated user-space process, we keep the verifier small, auditable, and strictly deterministic (`src/vm/qnxbpf_verifier.c`):

1. **Program length:** 1 to 1,024 instructions (multiple of 8 bytes, no truncated `LD_IMM64`).
2. **Forward-only control flow:** Every jump target must stay in bounds and jump strictly forward (`target > pc`).
   Because backward jumps are forbidden, a program of `N` instructions executes at most `N` steps.
3. **Register safety:** Only registers `R0..R10` are valid, and `R10` (the 512-byte stack frame pointer) is strictly read-only.
4. **Helper allowlist:** Only 6 O(1) helpers (`1:clock_cycles`, `2:map_inc`, `3:map_update`, `4:map_lookup`, `5:log_event`, `6:get_pid`) are permitted.
5. **No unresolved relocations:** Standalone ELF64 `.bpf.o` objects only; `EXIT` must be the final instruction.
6. **Runtime memory isolation:** Every load and store checks bounds against the 512-byte zeroed stack or `qnxbpf_ctx_t`, and read-only context header fields (`magic..timestamp_cycles`) fault with `EFAULT` if written.

<aside class="positive">
<strong>W^X security by default:</strong> <code>qnx-bpfd</code> runs strictly in W^X-safe interpreter mode (no <code>PROT_WRITE | PROT_EXEC</code> memory pages and no <code>prot_exec</code> secpol ability required).
</aside>

### Run the VM and verifier test suite on QNX OS 8.0
On your QNX 8.0 QEMU target (or host build), run `test_qnxbpf_vm`:

```bash
/data/qnxbpf/test_qnxbpf_vm
```

Verbatim verified output on `QNX noname 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64`:

```text
random programs: 5919 of 200000 passed the verifier and ran
benchmark: 100000 invocations, cycle counter at 992474822 Hz (not the CPU clock)
  minimal                        2 insns     581.40 cycles/op     597.16 ns/op
  payload filter                 5 insns    1029.03 cycles/op    1037.26 ns/op
  map increment                  4 insns     871.77 cycles/op     878.49 ns/op
  1000 instructions            1000 insns  105795.31 cycles/op  106597.60 ns/op
1168 checks, 0 failed
```

## Writing and Cross-Compiling a `clang -target bpf` Filter
Duration: 15

One compiled `.bpf.o` ELF object runs identically on both QNX `x86_64` and QNX `aarch64le` because both targets are little-endian and execute inside the same bytecode VM.

### Inspect `bpf_progs/sensor_guard.bpf.c`
This filter mediates `/dev/sensor0`: reads pass and increment `map[0]`, safe 8-byte sensor writes (`msg_id <= 0x700`, `-1500 <= value <= 1500`) pass, and out-of-range writes are dropped and logged to the event ring:

```c
#include "qnxbpf_helpers.h"

#define MAX_MSG_ID  0x700U
#define MAX_VALUE   1500
#define MIN_VALUE   (-1500)

uint64_t sensor_guard(struct qnxbpf_ctx *ctx)
{
    struct qnxbpf_sensor_frame frame;

    if (ctx->payload_len != sizeof(frame)) {
        if (ctx->op != QNXBPF_OP_WRITE) {
            goto pass;
        }
        qnxbpf_map_inc(QNXBPF_MAP_DROPPED, 1);
        qnxbpf_log_event(QNXBPF_ACTION_DROP, 0, ctx->payload_len);
        return QNXBPF_ACTION_DROP;
    }

    __builtin_memcpy(&frame, ctx->payload, sizeof(frame));

    if (frame.msg_id > MAX_MSG_ID || frame.value > MAX_VALUE || frame.value < MIN_VALUE) {
        qnxbpf_map_inc(QNXBPF_MAP_DROPPED, 1);
        qnxbpf_log_event(QNXBPF_ACTION_DROP, frame.msg_id, (uint64_t)frame.value);
        return QNXBPF_ACTION_DROP;
    }

pass:
    qnxbpf_map_inc(QNXBPF_MAP_PASSED, 1);
    return QNXBPF_ACTION_PASS;
}
```

### Compile, verify, and disassemble with `cli/qnxbpf.py`
Use the `bpftool`-style CLI to compile, verify, and inspect the generated bytecode:

```bash
python3 cli/qnxbpf.py compile bpf_progs/sensor_guard.bpf.c -o /tmp/sensor_guard.bpf.o
python3 cli/qnxbpf.py verify /tmp/sensor_guard.bpf.o
python3 cli/qnxbpf.py dump /tmp/sensor_guard.bpf.o | head -n 12
```

Notice the single `pass:` label at the end of `sensor_guard`: keeping a single exit path prevents `clang -O2` from tail-merging two identical `PASS` blocks with a backward jump.

## Building the Mediating Resource Manager
Duration: 25

### Private-path mediation architecture
A naive proxy overlays `/dev/sensor0` with `_RESMGR_FLAG_BEFORE`, which misses clients that already hold an open file descriptor or connect directly to the driver's channel.
Instead, `qnx-bpf` uses **private-path mediation**:

1. The backend driver (`sensor_backend`) mounts at a private path (`/dev/priv/sensor0`).
2. `qnx-bpfd` mounts the control device (`/dev/qnx-bpf`, mode `0600`) and the public mediated path (`/dev/sensor0`, mode `0666`).
3. You can mediate **any** QNX `/dev/*` device path with zero C changes using CLI flags:

```bash
# Default mediation (/dev/sensor0 -> /dev/priv/sensor0)
/data/qnxbpf/qnx-bpfd &

# Arbitrary device mediation (example: CAN bus controller)
/data/qnxbpf/qnx-bpfd -p /dev/can0 -b /dev/priv/can0 &
```

### Why `_NTO_CHF_FIXED_PRIORITY` is critical on both servers
By default, QNX resource managers inherit the priority of the calling client thread via priority inheritance.
If a high-priority client sends a message to `qnx-bpfd` or `sensor_backend`, the server thread could inherit that priority and defeat your `SCHED_SPORADIC` isolation budget.

Both `qnx-bpfd` (`src/bpfd/bpfd_main.c`) and `sensor_backend` (`src/demo_targets/sensor_backend.c`) disable client priority inheritance on their data channels:

```c
int chid = ChannelCreate(_NTO_CHF_FIXED_PRIORITY);
if (chid == -1) {
    return errno;
}
dispatch_t *dispatch = dispatch_create_channel(chid, 0);
```

### Measure direct vs. mediated IPC latency on QNX OS 8.0
On QNX OS 8.0 (`x86_64` QEMU), 500 consecutive reads measure the exact mediation cost and eBPF VM delta (`evidence/qnx800-qemu-verification.txt`):

| Path | Condition | Average Latency (QEMU x86_64 TCG) | Delta |
|---|---|---:|---:|
| `/dev/priv/sensor0` | Direct driver read | 64.25 us/read | baseline |
| `/dev/sensor0` | Mediated (no eBPF attached) | 133.74 us/read | +69.49 us (IPC hop) |
| `/dev/sensor0` | Mediated + `sensor_guard` (36 insns) | 139.96 us/read | **+6.22 us (eBPF VM)** |

Sending one safe 8-byte write (`msg_id=0x100, value=500`) and one unsafe write (`msg_id=0x900, value=9999`) to `/dev/sensor0` with `sensor_guard` attached yields:

```text
write safe   (msg_id=0x100 value=500): ret=8 errno=0 (No error)
write unsafe (msg_id=0x900 value=9999): ret=-1 errno=13 (Permission denied)
```

## Enforcing Zero Bypass with QNX 8.0 `secpol`
Duration: 25

Without a security policy, any root process that knows `/dev/priv/sensor0` can open it directly and bypass your eBPF filters.
QNX OS 8.0 `secpol` enforces default-deny access control on **channel connections** inside the microkernel.

![QNX OS 8.0 secpol Mandatory Mediation Boundary](02-secpol-mediation-boundary.svg)

### Inspect `secpol/qnxbpf.secpol`
Notice two strict QNX `secpol` syntax rules: type identifiers use underscores (never hyphens), and `allow_attach` takes a brace-enclosed path list:

```text
type sensor_drv_t;
type qnx_bpfd_t;
type qnxbpf_bridge_t;
type rt_ctrl_t;
type untrusted_client_t;

allow sensor_drv_t self:ability { pathspace public_channel };
allow_attach sensor_drv_t { /dev/priv/sensor0 };

# No prot_exec ability needed: W^X interpreter runs without RWX pages.
allow qnx_bpfd_t self:ability { pathspace public_channel };
allow_attach qnx_bpfd_t { /dev/qnx-bpf /dev/sensor0 };

# The ONLY channel connect rule to sensor_drv_t.
allow qnx_bpfd_t sensor_drv_t:channel connect;

allow qnxbpf_bridge_t qnx_bpfd_t:channel connect;
allow rt_ctrl_t self:ability { mem_lock };
allow rt_ctrl_t qnx_bpfd_t:channel connect;
allow untrusted_client_t qnx_bpfd_t:channel connect;
```

### Compile and enforce live on QNX OS 8.0
Compile the policy on your host with `secpolcompile`:

```bash
secpolcompile -o build-x86_64/secpol.bin secpol/qnxbpf.secpol
```

On the QNX OS 8.0 target, activate the policy with `secpolpush`, launch each server with `on -T`, and run the bypass test as `untrusted_client_t`:

```bash
/data/qnxbpf/secpolpush /proc/boot/secpol.bin
on -T sensor_drv_t /data/qnxbpf/sensor_backend &
on -T qnx_bpfd_t   /data/qnxbpf/qnx-bpfd &

# 1. Direct bypass attempt -> blocked in the QNX kernel with EPERM:
on -T untrusted_client_t -u 1000:1000 /data/qnxbpf/rt_control_loop -b

# 2. Mediated path -> succeeds through qnx_bpfd_t:
on -T untrusted_client_t -u 1000:1000 dd if=/dev/sensor0 bs=16 count=1

# 3. Control device -> blocked by mode 0600 with EACCES:
on -T untrusted_client_t -u 1000:1000 cat /dev/qnx-bpf
```

Verbatim verified output from real QNX OS 8.0 (`evidence/qnx800-qemu-verification.txt`):

```text
# /data/qnxbpf/secpolpush /proc/boot/secpol.bin; echo rc=$?
rc=0

# on -T untrusted_client_t -u 1000:1000 /data/qnxbpf/rt_control_loop -b; echo rc=$?
PASS: secpol denied direct open of /dev/priv/sensor0: Operation not permitted
rc=0

# on -T untrusted_client_t -u 1000:1000 dd if=/dev/sensor0 bs=16 count=1
16 bytes (16 B) copied

# on -T untrusted_client_t -u 1000:1000 cat /dev/qnx-bpf; echo rc=$?
cat: /dev/qnx-bpf: Permission denied
rc=1
```

<aside class="positive">
<strong>Why EPERM vs. EACCES matters:</strong> <code>EACCES</code> on <code>/dev/qnx-bpf</code> comes from POSIX file permissions (mode <code>0600</code>), which root can bypass.
<code>EPERM</code> on <code>/dev/priv/sensor0</code> comes from QNX <code>secpol</code> inside the microkernel, which blocks even root processes of the wrong type.
</aside>

## Proving Real-Time Isolation with `SCHED_SPORADIC`, `RUNMASK`, and `tracelogger`
Duration: 25

<aside class="negative">
<strong>QNX OS 8.0 scheduling change:</strong> QNX OS 8.0 discontinued the Adaptive Partitioning Scheduler (<code>SCHED_APS</code>).
Do not write <code>SCHED_APS</code> code for QNX 8.0; use native <code>SCHED_SPORADIC</code>, <code>SCHED_FIFO</code>, <code>ThreadCtl(_NTO_TCTL_RUNMASK)</code>, and <code>_NTO_CHF_FIXED_PRIORITY</code> instead.
</aside>

![QNX OS 8.0 Hard Real-Time Isolation with SCHED_SPORADIC and RUNMASK](03-sched-sporadic-isolation.svg)

### Configure isolation live from the host CLI
Attach the 651-instruction `stress_probe.bpf.o`, enable `SCHED_SPORADIC` (15 ms budget per 100 ms period, Core 1 affinity), and inspect live telemetry:

```bash
python3 cli/qnxbpf.py compile bpf_progs/stress_probe.bpf.c -o /tmp/stress_probe.bpf.o
python3 cli/qnxbpf.py attach --bridge http://127.0.0.1:8765 --prog /tmp/stress_probe.bpf.o
python3 cli/qnxbpf.py sporadic --bridge http://127.0.0.1:8765 --enable --budget-ms 15 --period-ms 100
python3 cli/qnxbpf.py status --bridge http://127.0.0.1:8765
```

### Verify kernel scheduling with `pidin` and `tracelogger`
On the QNX OS 8.0 target (`-smp 2`), inspect thread policies with `pidin` and record a 1-second kernel trace with `tracelogger`:

```bash
pidin -F "%a %b %N %p %H %c" | grep -E "pid|sensor_backend|qnx-bpfd|rt_control_loop|qnxbpf-bridge"
tracelogger -n 1 -s 1 -f /tmp/qnxbpf.kev
traceprinter -f /tmp/qnxbpf.kev | grep THRUNNING | head -n 30
```

Verbatim verified output from real QNX OS 8.0 (`evidence/qnx800-tracelogger.txt`):

```text
     pid tid name               prio ExtSched                     code
  380930   1 sensor_backend      10r                             1016K
  393232   1 qnx-bpfd            10r                             1040K
  393232   2 qnx-bpfd             8s                             1040K
  393232   3 qnx-bpfd             8s                             1040K
  405522   1 rt_control_loop     50f                             1020K
```

And the matching QNX Neutrino 2.8.0 `traceprinter` kernel events:

```text
=== rt_control_loop (tid:1 = 1 kHz FIFO-50 loop pinned to CPU:00) ===
t:0x5957730de CPU:00 THREAD :THRUNNING pid:405522 tid:1
t:0x595b8a319 CPU:00 THREAD :THRUNNING pid:405522 tid:1

=== qnx-bpfd workers (tid:2 & tid:3 pinned to CPU:01, SCHED_SPORADIC 8s) ===
t:0x595862ada CPU:01 THREAD :THRUNNING pid:393232 tid:3
t:0x595b2b6a9 CPU:01 THREAD :THRUNNING pid:393232 tid:2

=== sensor_backend (fixed priority 10r, CPU:01) ===
t:0x595c5d367 CPU:01 THREAD :THRUNNING pid:380930 tid:1
```

Notice all three proofs in one capture:
1. `rt_control_loop` tid 1 runs at **`50f`** (`SCHED_FIFO`) exclusively on **`CPU:00`**.
2. `qnx-bpfd` worker tids 2 and 3 drop to **`8s`** (`SCHED_SPORADIC` low priority) on **`CPU:01`** when their 15 ms / 100 ms budget exhausts.
3. `sensor_backend` stays fixed at **`10r`** (`_NTO_CHF_FIXED_PRIORITY`) on **`CPU:01`**.

<aside class="negative">
<strong>Honest QEMU TCG caveat:</strong> Software-emulated QEMU TCG adds ~1.7 to 3.7 ms of host-timer jitter to a 1 ms virtual tick.
QEMU verifies live <code>SCHED_SPORADIC</code>, <code>RUNMASK</code> core separation, <code>rt_control_loop</code> stats reset, and 31,251 live BPF calls without crashes; deploy the cross-compiled <code>aarch64le</code> binaries on bare-metal Raspberry Pi 5 hardware for sub-100 us hard-RT jitter measurements.
</aside>

## Lock-Free `/dev/shmem` Telemetry, Studio, and Troubleshooting
Duration: 15

### Lock-free seqlock shared memory (`/dev/shmem/qnxbpf_maps`)
The real-time control loop must never block waiting on an HTTP dashboard.
`src/bpfd/bpfd_shm.c` maps a 21,472-byte `qnxbpf_shm_state_t` struct in `/dev/shmem/qnxbpf_maps` protected by an atomic sequence counter (`seq`):
- Writers increment `seq` to an odd number before writing and to an even number after writing.
- Readers (`qnxbpf-bridge`) copy a consistent snapshot without ever taking a lock that blocks `rt_control_loop`.
- `rt_control_loop` uses `bpfd_shm_try_write_lock()` and skips publishing on contention so it never misses a tick.

Launch the bridge on QNX and Studio on your host:

```bash
# On QNX OS 8.0 target:
/data/qnxbpf/qnxbpf-bridge -l 0.0.0.0 -p 8765 &

# On host:
python3 studio/server.py --port 8080 --bridge http://<TARGET_IP>:8765
# Open http://localhost:8080
```

Or boot the entire QNX 8.0 QEMU stack in one command using `scripts/qnx8-qemu-demo.sh`.

### Zero-reboot fault injection (`chaos_fault.bpf.c`)
Another high-value use of `qnx-bpf` is testing recovery paths (such as QNX High Availability Manager watchdogs) without rebuilding a driver.
`bpf_progs/chaos_fault.bpf.c` injects `EIO` (`errno=5`) on every 5th write or `devctl` using the atomic return value of `qnxbpf_map_inc()`:

```c
#include "qnxbpf_helpers.h"

#define FAULT_INTERVAL  5U
#define FAULT_ERRNO     5 /* EIO */

uint64_t chaos_fault(struct qnxbpf_ctx *ctx)
{
    if (ctx->op != QNXBPF_OP_WRITE && ctx->op != QNXBPF_OP_DEVCTL) {
        return QNXBPF_ACTION_PASS;
    }
    uint64_t count = qnxbpf_map_inc(QNXBPF_MAP_FAULT_COUNT, 1);
    if (count % FAULT_INTERVAL != 0) {
        return QNXBPF_ACTION_PASS;
    }
    ctx->inject_errno = FAULT_ERRNO;
    qnxbpf_log_event(QNXBPF_ACTION_INJECT_ERR, FAULT_ERRNO, count);
    return QNXBPF_ACTION_INJECT_ERR;
}
```

Compile, probe target features, and hot-attach `chaos_fault`:

```bash
python3 cli/qnxbpf.py feature --bridge http://127.0.0.1:8765
python3 cli/qnxbpf.py compile bpf_progs/chaos_fault.bpf.c -o /tmp/chaos_fault.bpf.o
python3 cli/qnxbpf.py attach --bridge http://127.0.0.1:8765 --prog /tmp/chaos_fault.bpf.o
```

### Troubleshooting: 3 Real Errors and How to Fix Them

1. **`secpolcompile` rejects your policy with a syntax error on type names:**
   - *Cause:* QNX `secpol` does not allow hyphens in type identifiers (for example `qnx-bpfd_t`) and requires braces around `allow_attach` paths.
   - *Fix:* Use underscores (`qnx_bpfd_t`) and brace lists (`allow_attach qnx_bpfd_t { /dev/sensor0 /dev/qnx-bpf };`).

2. **Verifier rejects a loop-free C filter with `backward jump (offset -N)`:**
   - *Cause:* `clang -O2` tail-merged two identical `return QNXBPF_ACTION_PASS;` blocks by emitting a backward jump from the bottom block to the top block.
   - *Fix:* Consolidate identical exits into a single `pass:` label at the bottom of the function so every branch jumps strictly forward.

3. **`DCMD_QNXBPF_LOAD` fails with `EBADMSG` or silent corruption on QNX:**
   - *Cause:* The struct passed to `devctl()` exceeded 16,383 bytes (14-bit size field overflow).
   - *Fix:* Keep `sizeof(qnxbpf_load_req_t) < 16384U` (enforced via `_Static_assert`), send with `MsgSendv()`, and read the full payload with `resmgr_msgread()`.

### Next steps
- **Interactive Web Codelab (with live Linux vs. QNX crash simulator & Lab Plant):** [https://qnx-bpf.bettersandeep.com/](https://qnx-bpf.bettersandeep.com/)
- **Hosted Verified QNX 8.0 Replay Studio (zero install):** [https://qnx-bpf.bettersandeep.com/studio/](https://qnx-bpf.bettersandeep.com/studio/)
- **Full MIT-licensed source & raw QNX 8.0 logs:** [https://github.com/bettersandeep/qnx-bpf](https://github.com/bettersandeep/qnx-bpf)
