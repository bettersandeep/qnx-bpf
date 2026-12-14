summary: Building Deterministic, Microkernel-Isolated eBPF on QNX OS 8.0
id: qnx-userspace-ebpf
categories: QNX, Security, Real-Time
tags: qnx8, ebpf, secpol, resource-manager, sched-sporadic
status: Published
authors: Sandeep Singh

# Building Deterministic, Microkernel-Isolated eBPF on QNX OS 8.0

## Overview
Duration: 5

Linux runs eBPF programs inside ring-0 kernel space.
On a hard real-time microkernel like QNX OS 8.0, device drivers already run as isolated user-space resource managers communicating via message passing.

In this codelab, you will build and run **qnx-bpf**: a verified, W^X-safe userspace eBPF runtime on QNX OS 8.0 that mediates device I/O without kernel modifications.

### What you will learn
- How to cross-compile standard C eBPF filters with `clang -O2 -target bpf` and verify them with a bounded static verifier (max 1,024 instructions, forward jumps only, 6 allowlisted helpers).
- How to mediate any QNX `/dev/*` device path using `resmgr_attach()` and `_NTO_CHF_FIXED_PRIORITY` channels.
- How to make mediation mandatory with QNX 8.0 `secpol` (`secpolcompile` + `secpolpush`), blocking direct driver access in the kernel with `EPERM`.
- How to bound eBPF probe CPU usage using QNX 8.0 `SCHED_SPORADIC` and `ThreadCtl(_NTO_TCTL_RUNMASK)` (QNX 8.0 discontinued `SCHED_APS`).
- How to stream lock-free `/dev/shmem` telemetry to a host CLI (`bpftool`-style) and browser dashboard.

Interactive web edition: [https://qnx-bpf.bettersandeep.com/](https://qnx-bpf.bettersandeep.com/)

## Prerequisites & Setup
Duration: 10

You need:
- QNX Software Development Platform (SDP) 8.0 (`QCC 12.2.0`, `secpolcompile`, `mkqnximage`)
- LLVM `clang` with the `bpf` target (`clang --print-targets | grep bpf`)
- CMake 3.16+, Python 3.9+, and QEMU `x86_64` (or Raspberry Pi 5 for `aarch64le`)

Clone the repository and verify your toolchain:

```bash
source ~/qnx800/qnxsdp-env.sh
git clone https://github.com/bettersandeep/qnx-bpf.git
cd qnx-bpf
qcc -V 2>&1 | grep -E 'gcc_nto(x86_64|aarch64le)'
clang --print-targets | grep bpf
command -v secpolcompile
```

Cross-compile for QNX OS 8.0 `x86_64` (QEMU) or `aarch64le` (Raspberry Pi 5):

```bash
cmake -S . -B build-x86_64 -DCMAKE_TOOLCHAIN_FILE=toolchain/qnx-x86_64.cmake
cmake --build build-x86_64
```

## Write and Cross-Compile a `clang -target bpf` Filter
Duration: 15

`qnx-bpf` filters include `bpf_progs/qnxbpf_helpers.h` and receive `struct qnxbpf_ctx *ctx`.
Here is `bpf_progs/sensor_guard.bpf.c`, which drops out-of-range 8-byte sensor frames:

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

Compile, verify, and disassemble the filter:

```bash
python3 cli/qnxbpf.py compile bpf_progs/sensor_guard.bpf.c -o /tmp/sensor_guard.bpf.o
python3 cli/qnxbpf.py verify /tmp/sensor_guard.bpf.o
python3 cli/qnxbpf.py dump /tmp/sensor_guard.bpf.o
```

## Mediate a QNX 8.0 Device with Zero Bypass (`secpol`)
Duration: 20

Private-path mediation mounts the raw driver on `/dev/priv/sensor0` (`sensor_drv_t`) and mounts `qnx-bpfd` on `/dev/sensor0` (`qnx_bpfd_t`).
You can also mediate any other QNX device path with `qnx-bpfd -p /dev/can0 -b /dev/priv/can0`.

Compile the security policy (`secpol/qnxbpf.secpol`):

```bash
secpolcompile -o build-x86_64/secpol.bin secpol/qnxbpf.secpol
```

On the QNX OS 8.0 target, activate the policy and launch each process with its type:

```bash
secpolpush /proc/boot/secpol.bin
on -T sensor_drv_t /data/qnxbpf/sensor_backend &
on -T qnx_bpfd_t   /data/qnxbpf/qnx-bpfd &
```

Verify that an untrusted client cannot bypass mediation:

```bash
# Direct access fails in the QNX 8.0 kernel with EPERM:
on -T untrusted_client_t -u 1000:1000 /data/qnxbpf/rt_control_loop -b
# Output: PASS: secpol denied direct open of /dev/priv/sensor0: Operation not permitted

# Mediated access succeeds through qnx-bpfd:
on -T untrusted_client_t -u 1000:1000 dd if=/dev/sensor0 bs=16 count=1
# Output: 16 bytes (16 B) copied
```

## Isolate eBPF Probes with `SCHED_SPORADIC` and `RUNMASK`
Duration: 15

QNX OS 8.0 discontinued `SCHED_APS`.
`qnx-bpfd` uses three native QNX 8.0 real-time primitives instead:
1. `ChannelCreate(_NTO_CHF_FIXED_PRIORITY)` on both `qnx-bpfd` and `sensor_backend` so high-priority clients do not defeat probe priority limits via priority inheritance.
2. `ThreadCtl(_NTO_TCTL_RUNMASK)` to pin `rt_control_loop` (`SCHED_FIFO`, priority 50) to Core 0 and probe workers to Core 1.
3. `SCHED_SPORADIC` to cap probe CPU budget (for example 15 ms per 100 ms period).

Attach `sensor_guard.bpf.o`, enable `SCHED_SPORADIC`, and inspect live telemetry from the host:

```bash
python3 cli/qnxbpf.py attach --bridge http://127.0.0.1:8765 --prog /tmp/sensor_guard.bpf.o
python3 cli/qnxbpf.py sporadic --bridge http://127.0.0.1:8765 --enable --budget-ms 15 --period-ms 100
python3 cli/qnxbpf.py status --bridge http://127.0.0.1:8765
```

## Verified Measurements & Next Steps
Duration: 5

Full verbatim QNX OS 8.0 (`x86_64` QEMU) console logs are in `evidence/qnx800-qemu-verification.txt`:
- Direct `/dev/priv/sensor0` read: `64.25 us/read`
- Mediated `/dev/sensor0` read (no BPF): `133.74 us/read`
- Mediated `/dev/sensor0` read (`sensor_guard`, 36 insns): `139.96 us/read` (`+6.22 us` BPF VM delta)
- Live VM + Verifier suite on QNX 8.0: `1,168 / 1,168` checks passed (`0 failed`)

Explore the live Verified QNX 8.0 Replay Studio in your browser: [https://qnx-bpf.bettersandeep.com/studio/](https://qnx-bpf.bettersandeep.com/studio/).
