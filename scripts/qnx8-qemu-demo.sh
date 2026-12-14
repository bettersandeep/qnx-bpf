#!/usr/bin/env bash
# 1-command QNX OS 8.0 (x86_64 QEMU) build, secpol compile, and boot helper.
# Requires QNX SDP 8.0 sourced in the shell (source ~/qnx800/qnxsdp-env.sh)
# and qemu-system-x86_64 + clang (with bpf target) installed.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="${QNXBPF_QNX_BUILD:-$REPO_ROOT/build-qnx-x86_64}"
IMG_DIR="${QNXBPF_IMG_DIR:-/tmp/qnx8-qemu-img}"

if [[ -z "${QNX_TARGET:-}" ]]; then
    echo "error: source your QNX SDP 8.0 environment first (source ~/qnx800/qnxsdp-env.sh)" >&2
    exit 1
fi

echo "[1/4] Cross-compiling qnx-bpf for QNX OS 8.0 x86_64..."
cmake -S "$REPO_ROOT" -B "$BUILD_DIR" \
    -DCMAKE_TOOLCHAIN_FILE="$REPO_ROOT/toolchain/qnx-x86_64.cmake" \
    -DCMAKE_BUILD_TYPE=Release
cmake --build "$BUILD_DIR" -j4

echo "[2/4] Compiling eBPF C filters (clang -O2 -target bpf)..."
make -C "$REPO_ROOT/bpf_progs"

echo "[3/4] Compiling QNX 8.0 secpol policy..."
secpolcompile -o "$BUILD_DIR/secpol.bin" "$REPO_ROOT/secpol/qnxbpf.secpol"

echo "[4/4] Preparing QNX 8.0 QEMU image in $IMG_DIR..."
mkdir -p "$IMG_DIR/local/snippets"
cat > "$IMG_DIR/local/snippets/data_files.custom" <<EOF
/data/qnxbpf/sensor_backend=$BUILD_DIR/src/demo_targets/sensor_backend
/data/qnxbpf/qnx-bpfd=$BUILD_DIR/src/bpfd/qnx-bpfd
/data/qnxbpf/rt_control_loop=$BUILD_DIR/src/demo_targets/rt_control_loop
/data/qnxbpf/qnxbpf-bridge=$BUILD_DIR/src/bpfd/qnxbpf-bridge
/data/qnxbpf/test_qnxbpf_vm=$BUILD_DIR/tests/vm/test_qnxbpf_vm
/data/qnxbpf/secpol.bin=$BUILD_DIR/secpol.bin
EOF

(cd "$IMG_DIR" && mkqnximage --type=qemu --arch=x86_64 --build --noprompt)

echo "Booting QNX OS 8.0 QEMU (forwarding host 127.0.0.1:8765 -> target :8765)..."
echo "Inside QNX, run:"
echo "  /data/qnxbpf/sensor_backend &"
echo "  /data/qnxbpf/qnx-bpfd &"
echo "  /data/qnxbpf/rt_control_loop &"
echo "  /data/qnxbpf/qnxbpf-bridge -l 0.0.0.0 -p 8765 &"
exec qemu-system-x86_64 \
    -m 1024 -smp 2 -cpu max -nographic \
    -kernel "$IMG_DIR/output/ifs.bin" \
    -drive "file=$IMG_DIR/output/disk-qemu.vmdk,if=ide,format=vmdk" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:8765-:8765" \
    -device virtio-net-pci,netdev=net0 \
    -device virtio-rng-pci
