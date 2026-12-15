import * as THREE from "three";
import { OrbitControls } from "three/addons/controls/OrbitControls.js";

/*
 * QNX-BPF 3D Smart Factory:
 * Architectural Three.js visualization of microkernel-isolated eBPF on QNX OS 8.0.
 * Features conveyor belts with rolling crates, an overhead laser QC gantry,
 * an articulated 1 kHz robot arm, a secpol laser-pylon fence, and a glass Control Room.
 */

const BUILDINGS = {
  procnto: {
    name: "Factory Power Core (procnto Microkernel)",
    role: "QNX OS 8.0 Microkernel (Kernel 2.8.0)",
    step: 1,
    pos: [0, 0, 0],
    cam: [16, 13.5, 17],
    file: "QNX OS 8.0 procnto (MsgSend / MsgReceive / MsgReply)",
    metric: "0 untrusted QC bytecode instructions in ring 0",
    summary: "Unlike Linux, where eBPF runs inside the kernel, QNX keeps its microkernel tiny. Every station lives in its own isolated user-space process connected only by message passing.",
  },
  client: {
    name: "Assembly Line Feed",
    role: "Client: untrusted_client_t (uid 1000)",
    step: 6,
    pos: [-10, 0, 3],
    cam: [-15, 10, 13],
    file: "src/demo_targets/rt_control_loop.c (-b bypass test)",
    metric: "Direct shortcut blocked in kernel with EPERM",
    summary: "Produces parts (sensor frames) and sends them down the conveyor belt toward the Packing Bay. Every part must pass through the eBPF QC Gate first.",
  },
  bpfd: {
    name: "eBPF QC Inspection Gate (Core 1)",
    role: "qnx-bpfd (qnx_bpfd_t) | SCHED_SPORADIC 8s",
    step: 3,
    pos: [-0.5, 0, 6.2],
    cam: [-0.5, 10.5, 17.5],
    file: "src/bpfd/bpfd_main.c + bpf_progs/sensor_guard.bpf.c",
    metric: "1,168/1,168 VM checks | +6.22 us QC check | 31,251 live calls",
    summary: "An overhead eBPF inspection gantry serving /dev/sensor0 (or any /dev/* via -p/-b). Hot-loads clang -target bpf rules to catch defective parts without stopping or rebooting the factory.",
  },
  driver: {
    name: "Packing Bay (/dev/priv/sensor0)",
    role: "Driver: sensor_drv_t | Fixed Prio 10r",
    step: 5,
    pos: [9.8, 0, 3],
    cam: [16.5, 10, 12],
    file: "src/demo_targets/sensor_backend.c (_NTO_CHF_FIXED_PRIORITY)",
    metric: "Direct read: 64.25 us | Fixed prio 10r (no prio leak)",
    summary: "Walled off by the QNX secpol laser fence. Only qnx_bpfd_t has a channel-connect rule. Any station trying to skip QC is stopped in the kernel with EPERM.",
  },
  brakes: {
    name: "Fast Safety Robot Arm (Core 0)",
    role: "1,000 moves/sec | rt_control_loop (SCHED_FIFO 50f)",
    step: 7,
    pos: [-1.5, 0, -8.5],
    cam: [7, 10.5, -17.5],
    file: "src/demo_targets/rt_control_loop.c (RUNMASK Core 0)",
    metric: "Verified on CPU:00 at prio 50f via QNX tracelogger",
    summary: "A precision robotic arm that checks its position 1,000 times every second. QNX gives it its own dedicated CPU core (Core 0) so busy QC inspection on Core 1 never slows it down.",
  },
  shmem: {
    name: "Control Room Alert Tower",
    role: "/dev/shmem/qnxbpf_maps | qnxbpf_bridge_t",
    step: 8,
    pos: [8.5, 0, -6.8],
    cam: [16.5, 10.5, -13.5],
    file: "src/bpfd/bpfd_shm.c + src/bpfd/qnxbpf_bridge.c",
    metric: "21,472-byte lock-free seqlock SHM | 0 TSan races",
    summary: "Receives live QC pass/reject counters, defective part alerts, and secpol breach alarms via lock-free shared memory without ever blocking the factory floor.",
  },
};

const STORY_ACTS = [
  {
    title: "What You Are Looking At (QNX OS 8.0 + eBPF)",
    text: "eBPF lets you load tiny inspection programs into a live system without rebooting. On Linux, eBPF runs inside the kernel (one bug can crash everything). Here on QNX OS 8.0, eBPF runs as a safe user-space QC Gate inspecting parts on a live factory conveyor.",
    focus: "procnto",
  },
  {
    title: "Step 1: Catching Defective Parts Without Stopping the Line",
    text: "A faulty sensor puts a defective amber crate (value=9999) on the belt. Our hot-loaded sensor_guard.bpf.o filter scans it under the laser gantry in +6.22 us, kicks it off the belt (errno=13), and alerts the Control Room - zero driver rebuild or reboot.",
    focus: "bpfd",
  },
  {
    title: "Step 2: Stopping Uninspected Shortcuts (QNX secpol)",
    text: "What if a buggy app tries to skip QC and dump crates directly into the Packing Bay (/dev/priv/sensor0)? QNX secpol's laser fence blocks it in the kernel with EPERM and flashes an alarm.",
    focus: "driver",
  },
  {
    title: "Step 3: Keeping the Robot Arm Fast Under Heavy QC Traffic",
    text: "When 31,251 heavy QC inspections flood Core 1, QNX puts a CPU speed limit (SCHED_SPORADIC) on the QC workers and keeps the Safety Robot Arm on its own core (Core 0). The arm never slows down.",
    focus: "brakes",
  },
  {
    title: "Step 4: Live Fault Drills & Control Room Alerts",
    text: "Attach chaos_fault.bpf.o to simulate EIO jams and test recovery live while /dev/shmem streams every alert to QNX-BPF Studio. Click Text Codelab above to build and run the real C code on QNX 8.0.",
    focus: "shmem",
  },
];

const THEMES = {
  day: {
    sky: 0xd9e6f2,
    fog: 0xd9e6f2,
    ground: 0xc5d4e2,
    slab: 0xe6ecf1,
    ambient: 0xffffff,
    ambientInt: 0.72,
    sunColor: 0xfff1d6,
    sunInt: 1.35,
    gridA: 0x94a3b8,
    gridB: 0xcbd5e1,
  },
  night: {
    sky: 0x0a101d,
    fog: 0x0a101d,
    ground: 0x070c16,
    slab: 0x111a2c,
    ambient: 0x93c5fd,
    ambientInt: 0.42,
    sunColor: 0x60a5fa,
    sunInt: 0.95,
    gridA: 0x1e3a5f,
    gridB: 0x142236,
  },
};

export function initQnxCity(container, callbacks) {
  const canvas = document.createElement("canvas");
  canvas.style.width = "100%";
  canvas.style.height = "100%";
  canvas.style.display = "block";
  container.appendChild(canvas);

  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, powerPreference: "high-performance" });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = THREE.PCFSoftShadowMap;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.06;

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(36, 1, 0.5, 170);
  camera.position.set(17, 14.5, 20);

  const controls = new OrbitControls(camera, canvas);
  controls.enableDamping = true;
  controls.dampingFactor = 0.07;
  controls.maxPolarAngle = Math.PI / 2.18;
  controls.minDistance = 9;
  controls.maxDistance = 44;
  controls.target.set(0, 1.3, 0.5);

  const ambientLight = new THREE.AmbientLight(0xffffff, 0.72);
  scene.add(ambientLight);

  const sunLight = new THREE.DirectionalLight(0xfff1d6, 1.35);
  sunLight.position.set(20, 30, 16);
  sunLight.castShadow = true;
  sunLight.shadow.mapSize.set(2048, 2048);
  sunLight.shadow.camera.near = 2;
  sunLight.shadow.camera.far = 75;
  const d = 23;
  sunLight.shadow.camera.left = -d;
  sunLight.shadow.camera.right = d;
  sunLight.shadow.camera.top = d;
  sunLight.shadow.camera.bottom = -d;
  sunLight.shadow.bias = -0.0005;
  scene.add(sunLight);

  const rimLight = new THREE.DirectionalLight(0x38bdf8, 0.42);
  rimLight.position.set(-18, 12, -16);
  scene.add(rimLight);

  /* Shared Materials */
  const matConcrete = new THREE.MeshStandardMaterial({ color: 0xe2e8f0, roughness: 0.75, metalness: 0.06 });
  const matSteel = new THREE.MeshStandardMaterial({ color: 0x475569, roughness: 0.45, metalness: 0.6 });
  const matDarkMetal = new THREE.MeshStandardMaterial({ color: 0x1e293b, roughness: 0.5, metalness: 0.65 });
  const matGlass = new THREE.MeshPhysicalMaterial({ color: 0x38bdf8, roughness: 0.12, metalness: 0.15, transparent: true, opacity: 0.52 });
  const matSafetyOrange = new THREE.MeshStandardMaterial({ color: 0xf97316, roughness: 0.45, metalness: 0.25 });
  const matTeal = new THREE.MeshStandardMaterial({ color: 0x0f766e, roughness: 0.42, metalness: 0.3 });

  /* Ground & Raised Factory Floor Island */
  const groundMat = new THREE.MeshStandardMaterial({ color: 0xc5d4e2, roughness: 0.92 });
  const ground = new THREE.Mesh(new THREE.PlaneGeometry(160, 160), groundMat);
  ground.rotation.x = -Math.PI / 2;
  ground.position.y = -0.8;
  ground.receiveShadow = true;
  scene.add(ground);

  const slabMat = new THREE.MeshStandardMaterial({ color: 0xe6ecf1, roughness: 0.72, metalness: 0.08 });
  const slab = new THREE.Mesh(new THREE.BoxGeometry(30, 0.8, 26), slabMat);
  slab.position.y = -0.4;
  slab.receiveShadow = true;
  slab.castShadow = true;
  scene.add(slab);

  const slabTrim = new THREE.Mesh(new THREE.BoxGeometry(30.3, 0.16, 26.3), matDarkMetal);
  slabTrim.position.y = -0.72;
  scene.add(slabTrim);

  let gridHelper = new THREE.GridHelper(28, 28, 0x94a3b8, 0xcbd5e1);
  gridHelper.position.y = 0.01;
  scene.add(gridHelper);

  /* Core 0 (North) and Core 1 (South) Floor Zone Pads */
  const core0Pad = new THREE.Mesh(
    new THREE.BoxGeometry(10, 0.07, 7.2),
    new THREE.MeshStandardMaterial({ color: 0x10b981, transparent: true, opacity: 0.2 })
  );
  core0Pad.position.set(-1.5, 0.035, -8.5);
  scene.add(core0Pad);

  const core1Pad = new THREE.Mesh(
    new THREE.BoxGeometry(11.5, 0.07, 6.8),
    new THREE.MeshStandardMaterial({ color: 0x0ea5e9, transparent: true, opacity: 0.16 })
  );
  core1Pad.position.set(-0.5, 0.035, 6.2);
  scene.add(core1Pad);

  /* Raised Conveyor Belt Builder (with metallic side rails & legs) */
  function buildConveyor(x1, z1, x2, z2) {
    const dx = x2 - x1;
    const dz = z2 - z1;
    const len = Math.hypot(dx, dz);
    const group = new THREE.Group();
    group.position.set((x1 + x2) / 2, 0, (z1 + z2) / 2);
    group.rotation.y = -Math.atan2(dz, dx);

    const belt = new THREE.Mesh(new THREE.BoxGeometry(len, 0.16, 1.35), matDarkMetal);
    belt.position.y = 0.48;
    belt.receiveShadow = true;
    belt.castShadow = true;
    group.add(belt);

    for (const side of [-0.72, 0.72]) {
      const rail = new THREE.Mesh(new THREE.BoxGeometry(len, 0.24, 0.1), matSteel);
      rail.position.set(0, 0.56, side);
      rail.castShadow = true;
      group.add(rail);
    }
    const legCount = Math.max(2, Math.floor(len / 3.2));
    for (let i = 0; i <= legCount; i++) {
      const lx = -len / 2 + (i / legCount) * len;
      for (const side of [-0.62, 0.62]) {
        const leg = new THREE.Mesh(new THREE.BoxGeometry(0.12, 0.48, 0.12), matSteel);
        leg.position.set(lx, 0.24, side);
        group.add(leg);
      }
    }
    scene.add(group);
  }
  buildConveyor(-8.2, 3.0, -2.5, 6.2);  // Assembly Line -> QC Gate
  buildConveyor(1.5, 6.2, 7.6, 3.0);    // QC Gate -> Packing Bay

  /* Glowing Microkernel IPC Bus Conduits on the floor */
  const conduitMat = new THREE.MeshStandardMaterial({ color: 0x0ea5e9, emissive: 0x0284c7, emissiveIntensity: 0.45 });
  function buildConduit(x1, z1, x2, z2) {
    const dx = x2 - x1;
    const dz = z2 - z1;
    const len = Math.hypot(dx, dz);
    const mesh = new THREE.Mesh(new THREE.BoxGeometry(len, 0.08, 0.22), conduitMat);
    mesh.position.set((x1 + x2) / 2, 0.05, (z1 + z2) / 2);
    mesh.rotation.y = -Math.atan2(dz, dx);
    scene.add(mesh);
  }
  buildConduit(0, 0, -0.5, 6.2);
  buildConduit(0, 0, -1.5, -8.5);
  buildConduit(0, 0, 8.5, -6.8);
  buildConduit(-0.5, 6.2, 8.5, -6.8);

  /* Clickable Building Registry & Crisp Floating Labels */
  const pickables = [];
  function tagBuilding(group, key) {
    group.traverse((obj) => {
      if (obj.isMesh) {
        obj.castShadow = true;
        obj.receiveShadow = true;
        obj.userData.buildingKey = key;
        pickables.push(obj);
      }
    });
    scene.add(group);
  }

  function makeLabelSprite(title, subtitle, accentHex) {
    const c = document.createElement("canvas");
    c.width = 440;
    c.height = 108;
    const ctx = c.getContext("2d");
    ctx.fillStyle = "rgba(15, 23, 42, 0.88)";
    ctx.beginPath();
    ctx.roundRect(6, 6, 428, 96, 12);
    ctx.fill();
    ctx.strokeStyle = accentHex;
    ctx.lineWidth = 3.5;
    ctx.stroke();
    ctx.fillStyle = "#f8fafc";
    ctx.font = "600 26px -apple-system, BlinkMacSystemFont, sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(title, 220, 46);
    ctx.fillStyle = accentHex;
    ctx.font = "600 20px ui-monospace, Menlo, monospace";
    ctx.fillText(subtitle, 220, 80);
    const tex = new THREE.CanvasTexture(c);
    tex.colorSpace = THREE.SRGBColorSpace;
    const spr = new THREE.Sprite(new THREE.SpriteMaterial({ map: tex, transparent: true, depthTest: false }));
    spr.scale.set(4.5, 1.1, 1);
    return spr;
  }

  /* =========================================================
   * 1. Factory Power Core (procnto Microkernel - Center)
   * ========================================================= */
  const procntoGroup = new THREE.Group();
  const pPlinth = new THREE.Mesh(new THREE.CylinderGeometry(2.6, 2.9, 0.55, 8), matConcrete);
  pPlinth.position.y = 0.275;
  procntoGroup.add(pPlinth);
  const pCore = new THREE.Mesh(new THREE.CylinderGeometry(1.45, 1.7, 2.4, 8), matGlass);
  pCore.position.y = 1.65;
  procntoGroup.add(pCore);
  const pInner = new THREE.Mesh(
    new THREE.CylinderGeometry(0.85, 0.85, 2.2, 8),
    new THREE.MeshStandardMaterial({ color: 0x0ea5e9, emissive: 0x0284c7, emissiveIntensity: 0.7 })
  );
  pInner.position.y = 1.65;
  procntoGroup.add(pInner);
  for (let i = 0; i < 4; i++) {
    const fin = new THREE.Mesh(new THREE.BoxGeometry(3.6, 1.9, 0.2), matSteel);
    fin.position.y = 1.45;
    fin.rotation.y = (i * Math.PI) / 4;
    procntoGroup.add(fin);
  }
  const pCrown = new THREE.Mesh(
    new THREE.TorusGeometry(1.55, 0.12, 10, 32),
    new THREE.MeshStandardMaterial({ color: 0x38bdf8, emissive: 0x38bdf8, emissiveIntensity: 0.75 })
  );
  pCrown.rotation.x = Math.PI / 2;
  pCrown.position.y = 3.0;
  procntoGroup.add(pCrown);
  const pLbl = makeLabelSprite("Factory Power Core", "QNX 8.0 procnto", "#38bdf8");
  pLbl.position.set(0, 4.7, 0);
  procntoGroup.add(pLbl);
  tagBuilding(procntoGroup, "procnto");

  /* =========================================================
   * 2. Assembly Line Feed (West - Industrial Sawtooth Hall)
   * ========================================================= */
  const clientGroup = new THREE.Group();
  clientGroup.position.set(-10, 0, 3);
  const cHall = new THREE.Mesh(new THREE.BoxGeometry(4.0, 2.8, 4.2), matConcrete);
  cHall.position.y = 1.4;
  clientGroup.add(cHall);
  const cStripe = new THREE.Mesh(new THREE.BoxGeometry(4.08, 0.28, 4.28), matSafetyOrange);
  cStripe.position.y = 2.45;
  clientGroup.add(cStripe);
  /* Sawtooth industrial roof bays */
  for (let z = -1.2; z <= 1.2; z += 1.2) {
    const prism = new THREE.Mesh(new THREE.ConeGeometry(0.95, 3.8, 3), matSteel);
    prism.rotation.z = Math.PI / 2;
    prism.position.set(0, 3.25, z);
    clientGroup.add(prism);
  }
  /* Loading bay opening facing conveyor */
  const cBay = new THREE.Mesh(new THREE.BoxGeometry(0.3, 1.5, 1.8), matDarkMetal);
  cBay.position.set(1.92, 0.8, 0);
  clientGroup.add(cBay);
  const cLbl = makeLabelSprite("Assembly Line Feed", "untrusted_client_t", "#fbbf24");
  cLbl.position.set(0, 5.1, 0);
  clientGroup.add(cLbl);
  tagBuilding(clientGroup, "client");

  /* =========================================================
   * 3. eBPF QC Inspection Gate (Core 1 - Laser Gantry + Chute)
   * ========================================================= */
  const bpfdGroup = new THREE.Group();
  bpfdGroup.position.set(-0.5, 0, 6.2);
  /* Two heavy gantry pillars straddling the conveyor */
  for (const sz of [-1.65, 1.65]) {
    const pillar = new THREE.Mesh(new THREE.BoxGeometry(1.5, 3.4, 0.9), matTeal);
    pillar.position.set(0, 1.7, sz);
    bpfdGroup.add(pillar);
    /* Blinking server LED strip */
    const led = new THREE.Mesh(
      new THREE.BoxGeometry(0.16, 2.2, 0.16),
      new THREE.MeshStandardMaterial({ color: 0x2dd4bf, emissive: 0x14b8a6, emissiveIntensity: 0.9 })
    );
    led.position.set(0.75, 1.7, sz);
    bpfdGroup.add(led);
  }
  /* Overhead QC Scanner Bridge */
  const bridge = new THREE.Mesh(new THREE.BoxGeometry(2.4, 0.9, 4.4), matDarkMetal);
  bridge.position.y = 3.55;
  bpfdGroup.add(bridge);
  const bridgeCap = new THREE.Mesh(new THREE.BoxGeometry(2.5, 0.18, 4.5), matTeal);
  bridgeCap.position.y = 4.05;
  bpfdGroup.add(bridgeCap);
  /* Sweeping translucent laser scan curtain */
  const laserCurtainMat = new THREE.MeshBasicMaterial({
    color: 0x10b981,
    transparent: true,
    opacity: 0.28,
    side: THREE.DoubleSide,
  });
  const laserCurtain = new THREE.Mesh(new THREE.PlaneGeometry(2.5, 2.6), laserCurtainMat);
  laserCurtain.rotation.y = Math.PI / 2;
  laserCurtain.position.set(0, 1.85, 0);
  bpfdGroup.add(laserCurtain);
  /* Reject Chute (angled ramp where defective parts get kicked out) */
  const chute = new THREE.Mesh(new THREE.BoxGeometry(1.1, 0.14, 2.4), matSafetyOrange);
  chute.position.set(0, 0.42, 2.75);
  chute.rotation.x = 0.24;
  bpfdGroup.add(chute);
  /* Live SCHED_SPORADIC 3D Budget Pillar */
  const budgetMat = new THREE.MeshStandardMaterial({ color: 0x22d3ee, emissive: 0x06b6d4, emissiveIntensity: 0.6 });
  const budgetBar = new THREE.Mesh(new THREE.BoxGeometry(0.55, 2.6, 0.55), budgetMat);
  budgetBar.position.set(-2.3, 1.3, 1.5);
  bpfdGroup.add(budgetBar);
  const bLbl = makeLabelSprite("eBPF QC Gate (Core 1)", "qnx-bpfd | Verifier + VM", "#2dd4bf");
  bLbl.position.set(0, 5.5, 0);
  bpfdGroup.add(bLbl);
  tagBuilding(bpfdGroup, "bpfd");

  /* =========================================================
   * 4. Packing Bay + QNX secpol Laser-Pylon Safety Fence (East)
   * ========================================================= */
  const driverGroup = new THREE.Group();
  driverGroup.position.set(9.8, 0, 3);
  const pBay = new THREE.Mesh(new THREE.BoxGeometry(3.4, 2.6, 3.8), matConcrete);
  pBay.position.y = 1.3;
  driverGroup.add(pBay);
  const pRoof = new THREE.Mesh(new THREE.BoxGeometry(3.6, 0.3, 4.0), matDarkMetal);
  pRoof.position.y = 2.75;
  driverGroup.add(pRoof);
  /* Stacked crates inside loading dock */
  for (let i = 0; i < 3; i++) {
    const stack = new THREE.Mesh(new THREE.BoxGeometry(0.65, 0.65, 0.65), matSafetyOrange);
    stack.position.set(-1.95, 0.325 + i * 0.66, -1.1);
    driverGroup.add(stack);
  }
  /* Hexagonal secpol Laser Safety Fence (6 pylons + glowing shield rails) */
  const fenceMat = new THREE.MeshBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.55 });
  const fenceRadius = 3.35;
  for (let i = 0; i < 6; i++) {
    const a1 = (i / 6) * Math.PI * 2;
    const a2 = ((i + 1) / 6) * Math.PI * 2;
    const x1 = Math.cos(a1) * fenceRadius, z1 = Math.sin(a1) * fenceRadius;
    const x2 = Math.cos(a2) * fenceRadius, z2 = Math.sin(a2) * fenceRadius;
    const pylon = new THREE.Mesh(new THREE.CylinderGeometry(0.14, 0.18, 2.2, 8), matDarkMetal);
    pylon.position.set(x1, 1.1, z1);
    driverGroup.add(pylon);
    const tip = new THREE.Mesh(new THREE.SphereGeometry(0.18, 10, 10), fenceMat);
    tip.position.set(x1, 2.25, z1);
    driverGroup.add(tip);
    /* Energy laser bars between pylons */
    const segLen = Math.hypot(x2 - x1, z2 - z1);
    for (const ry of [0.85, 1.65]) {
      const rail = new THREE.Mesh(new THREE.BoxGeometry(segLen, 0.08, 0.08), fenceMat);
      rail.position.set((x1 + x2) / 2, ry, (z1 + z2) / 2);
      rail.rotation.y = -Math.atan2(z2 - z1, x2 - x1);
      driverGroup.add(rail);
    }
  }
  const dLbl = makeLabelSprite("Packing Bay (/dev/priv)", "secpol Fence | prio 10r", "#38bdf8");
  dLbl.position.set(0, 4.7, 0);
  driverGroup.add(dLbl);
  tagBuilding(driverGroup, "driver");

  /* =========================================================
   * 5. 1 kHz Safety Robot Arm (Core 0 - Articulated Industrial Arm)
   * ========================================================= */
  const brakeGroup = new THREE.Group();
  brakeGroup.position.set(-1.5, 0, -8.5);
  const rPedestal = new THREE.Mesh(new THREE.CylinderGeometry(1.5, 1.9, 0.9, 12), matDarkMetal);
  rPedestal.position.y = 0.45;
  brakeGroup.add(rPedestal);

  const armTurret = new THREE.Group();
  armTurret.position.y = 0.95;
  const turretBody = new THREE.Mesh(new THREE.CylinderGeometry(0.95, 1.1, 0.9, 10), matSafetyOrange);
  turretBody.position.y = 0.45;
  armTurret.add(turretBody);

  const lowerBoom = new THREE.Mesh(new THREE.BoxGeometry(0.55, 2.8, 0.55), matSafetyOrange);
  lowerBoom.position.set(0, 1.9, 0.35);
  lowerBoom.rotation.x = 0.25;
  armTurret.add(lowerBoom);

  const elbow = new THREE.Mesh(new THREE.CylinderGeometry(0.42, 0.42, 0.85, 12), matDarkMetal);
  elbow.rotation.z = Math.PI / 2;
  elbow.position.set(0, 3.25, 0.72);
  armTurret.add(elbow);

  const upperBoom = new THREE.Mesh(new THREE.BoxGeometry(0.42, 0.42, 2.6), matConcrete);
  upperBoom.position.set(0, 3.35, 1.95);
  armTurret.add(upperBoom);

  const wrist = new THREE.Mesh(new THREE.BoxGeometry(0.65, 0.55, 0.45), matDarkMetal);
  wrist.position.set(0, 3.2, 3.3);
  armTurret.add(wrist);

  const brakeBeaconMat = new THREE.MeshStandardMaterial({ color: 0x10b981, emissive: 0x10b981, emissiveIntensity: 0.9 });
  const brakeBeacon = new THREE.Mesh(new THREE.SphereGeometry(0.32, 12, 12), brakeBeaconMat);
  brakeBeacon.position.set(0, 3.85, 0.72);
  armTurret.add(brakeBeacon);
  brakeGroup.add(armTurret);

  const pulseRingMat = new THREE.MeshBasicMaterial({ color: 0x10b981, transparent: true, opacity: 0.7, side: THREE.DoubleSide });
  const pulseRing = new THREE.Mesh(new THREE.RingGeometry(2.0, 2.35, 32), pulseRingMat);
  pulseRing.rotation.x = -Math.PI / 2;
  pulseRing.position.y = 0.12;
  brakeGroup.add(pulseRing);
  const rLbl = makeLabelSprite("Safety Robot Arm (Core 0)", "1,000 checks/sec | Priority 50", "#34d399");
  rLbl.position.set(0, 5.6, 0);
  brakeGroup.add(rLbl);
  tagBuilding(brakeGroup, "brakes");

  /* =========================================================
   * 6. Control Room Alert Tower (/dev/shmem - Elevated Glass Room)
   * ========================================================= */
  const shmemGroup = new THREE.Group();
  shmemGroup.position.set(8.5, 0, -6.8);
  const sBase = new THREE.Mesh(new THREE.BoxGeometry(2.8, 1.8, 2.8), matConcrete);
  sBase.position.y = 0.9;
  shmemGroup.add(sBase);
  const sGlass = new THREE.Mesh(new THREE.BoxGeometry(3.2, 1.4, 3.2), matGlass);
  sGlass.position.y = 2.5;
  shmemGroup.add(sGlass);
  const sRoof = new THREE.Mesh(new THREE.BoxGeometry(3.5, 0.25, 3.5), matDarkMetal);
  sRoof.position.y = 3.32;
  shmemGroup.add(sRoof);
  const alertBeaconMat = new THREE.MeshStandardMaterial({ color: 0x8b5cf6, emissive: 0x8b5cf6, emissiveIntensity: 0.75 });
  const alertBeacon = new THREE.Mesh(new THREE.CylinderGeometry(0.28, 0.28, 0.55, 12), alertBeaconMat);
  alertBeacon.position.y = 3.72;
  shmemGroup.add(alertBeacon);
  const sLbl = makeLabelSprite("Control Room Alerts", "/dev/shmem -> Studio", "#a78bfa");
  sLbl.position.set(0, 5.3, 0);
  shmemGroup.add(sLbl);
  tagBuilding(shmemGroup, "shmem");

  /* Animated 3D Crates / Parts (instead of plain spheres!) */
  const packets = [];
  const crateGeo = new THREE.BoxGeometry(0.58, 0.48, 0.58);

  function spawnCrate(waypoints, colorHex, speed, onEnd) {
    const mat = new THREE.MeshStandardMaterial({ color: colorHex, emissive: colorHex, emissiveIntensity: 0.35, roughness: 0.35 });
    const mesh = new THREE.Mesh(crateGeo, mat);
    mesh.position.copy(waypoints[0]);
    mesh.castShadow = true;
    scene.add(mesh);
    packets.push({ mesh, waypoints, seg: 0, t: 0, speed, onEnd });
  }

  /* Shockwave rings */
  const waves = [];
  function spawnShockwave(x, y, z, colorHex) {
    const mat = new THREE.MeshBasicMaterial({ color: colorHex, transparent: true, opacity: 0.85, side: THREE.DoubleSide });
    const mesh = new THREE.Mesh(new THREE.RingGeometry(0.45, 0.9, 24), mat);
    mesh.rotation.x = -Math.PI / 2;
    mesh.position.set(x, y, z);
    scene.add(mesh);
    waves.push({ mesh, age: 0 });
  }

  /* Live Factory State */
  const state = {
    theme: "day",
    sporadicOn: true,
    stressOn: false,
    linuxPanic: false,
    actIndex: 0,
    stats: { passed: 501, dropped: 1, eperm: 2, eio: 0 },
  };

  let camTargetGoal = null;
  let camPosGoal = null;

  function flyToBuilding(key) {
    const b = BUILDINGS[key];
    if (!b) { return; }
    camTargetGoal = new THREE.Vector3(b.pos[0], 1.5, b.pos[2]);
    camPosGoal = new THREE.Vector3(b.cam[0], b.cam[1], b.cam[2]);
    if (callbacks.onSelectBuilding) { callbacks.onSelectBuilding(key, b); }
  }

  function applyTheme(mode) {
    state.theme = mode === "night" ? "night" : "day";
    const t = THEMES[state.theme];
    scene.background = new THREE.Color(t.sky);
    scene.fog = new THREE.FogExp2(t.fog, 0.013);
    groundMat.color.setHex(t.ground);
    slabMat.color.setHex(t.slab);
    ambientLight.color.setHex(t.ambient);
    ambientLight.intensity = t.ambientInt;
    sunLight.color.setHex(t.sunColor);
    sunLight.intensity = t.sunInt;
    scene.remove(gridHelper);
    gridHelper = new THREE.GridHelper(28, 28, t.gridA, t.gridB);
    gridHelper.position.y = 0.01;
    scene.add(gridHelper);
  }
  applyTheme("day");

  function emitLog(msg, tone) {
    if (callbacks.onLog) { callbacks.onLog(msg, tone || "ok", state.stats); }
  }

  function flashAlertBeacon(colorHex) {
    alertBeaconMat.color.setHex(colorHex);
    alertBeaconMat.emissive.setHex(colorHex);
    setTimeout(() => {
      alertBeaconMat.color.setHex(0x8b5cf6);
      alertBeaconMat.emissive.setHex(0x8b5cf6);
    }, 900);
  }

  /* Public Factory Actions */
  function triggerSafeFrame() {
    if (state.linuxPanic) { emitLog("Linux kernel panicked! Click Restore QNX 8.0 first.", "err"); return; }
    spawnCrate(
      [new THREE.Vector3(-8.2, 0.85, 3.0), new THREE.Vector3(-0.5, 0.85, 6.2), new THREE.Vector3(7.6, 0.85, 3.0)],
      0x10b981, 1.9,
      () => {
        state.stats.passed += 1;
        emitLog("Good part (0x100, val=500): PASSED eBPF QC Gate (+6.22 us) -> Packing Bay!", "ok");
      }
    );
  }

  function triggerUnsafeSpike() {
    if (state.linuxPanic) { emitLog("Linux kernel panicked! Click Restore QNX 8.0 first.", "err"); return; }
    spawnCrate(
      [new THREE.Vector3(-8.2, 0.85, 3.0), new THREE.Vector3(-0.5, 0.85, 6.2)],
      0xf59e0b, 2.0,
      () => {
        state.stats.dropped += 1;
        laserCurtainMat.color.setHex(0xf59e0b);
        setTimeout(() => laserCurtainMat.color.setHex(0x10b981), 500);
        spawnShockwave(-0.5, 0.25, 6.2, 0xf59e0b);
        /* Kick defective crate down the orange Reject Chute! */
        spawnCrate([new THREE.Vector3(-0.5, 0.85, 6.2), new THREE.Vector3(-0.5, 0.35, 9.6)], 0xf59e0b, 2.8);
        /* Fire live alert beam to Control Room */
        spawnCrate([new THREE.Vector3(-0.5, 3.6, 6.2), new THREE.Vector3(8.5, 3.6, -6.8)], 0xf59e0b, 3.0, () => flashAlertBeacon(0xf59e0b));
        emitLog("QC ALERT! Defective part (0x900, val=9999) rejected down chute (errno=13) -> Control Room alerted!", "warn");
      }
    );
  }

  function triggerBypassAttack() {
    if (state.linuxPanic) { emitLog("Linux kernel panicked! Click Restore QNX 8.0 first.", "err"); return; }
    spawnCrate(
      [new THREE.Vector3(-8.2, 0.85, 3.0), new THREE.Vector3(6.2, 0.85, 3.0)],
      0xef4444, 2.6,
      () => {
        state.stats.eperm += 1;
        fenceMat.color.setHex(0xef4444);
        fenceMat.opacity = 0.95;
        setTimeout(() => { fenceMat.color.setHex(0x38bdf8); fenceMat.opacity = 0.55; }, 550);
        spawnShockwave(6.4, 0.25, 3.0, 0xef4444);
        spawnCrate([new THREE.Vector3(6.2, 0.85, 3.0), new THREE.Vector3(-7.5, 0.85, 3.0)], 0xef4444, 3.2);
        flashAlertBeacon(0xef4444);
        emitLog("SECURITY ALERT (EPERM): Station tried to skip QC -> Blocked by QNX secpol Safety Fence!", "err");
      }
    );
  }

  function triggerChaosEio() {
    if (state.linuxPanic) { emitLog("Linux kernel panicked! Click Restore QNX 8.0 first.", "err"); return; }
    spawnCrate(
      [new THREE.Vector3(-8.2, 0.85, 3.0), new THREE.Vector3(-0.5, 0.85, 6.2)],
      0xa855f7, 2.2,
      () => {
        state.stats.eio += 1;
        spawnShockwave(-0.5, 0.25, 6.2, 0xa855f7);
        flashAlertBeacon(0xa855f7);
        emitLog("FAULT DRILL: chaos_fault.bpf.o injected EIO (errno=5) to test jam recovery with zero driver edits!", "warn");
      }
    );
  }

  function toggleStress() {
    state.stressOn = !state.stressOn;
    emitLog(
      state.stressOn
        ? "QC Flood ACTIVE on Core 1 (31,251 stress_probe calls). " +
          (state.sporadicOn ? "SCHED_SPORADIC (15ms/100ms) caps QC workers at 8s - Core 0 Safety Arm stays steady!" : "WARNING: SCHED_SPORADIC OFF!")
        : "QC Flood stopped.",
      state.stressOn && !state.sporadicOn ? "err" : "ok"
    );
    return state.stressOn;
  }

  function toggleSporadic() {
    state.sporadicOn = !state.sporadicOn;
    emitLog(
      state.sporadicOn
        ? "SCHED_SPORADIC ON (15ms/100ms) + RUNMASK Core 1 + fixed-prio 10r Packing Bay. Safety Arm protected!"
        : "SCHED_SPORADIC OFF: heavy QC flood competes for CPU.",
      state.sporadicOn ? "ok" : "warn"
    );
    return state.sporadicOn;
  }

  function toggleLinuxPanic() {
    state.linuxPanic = !state.linuxPanic;
    if (state.linuxPanic) {
      scene.background = new THREE.Color(0x20080a);
      scene.fog = new THREE.FogExp2(0x20080a, 0.02);
      brakeBeaconMat.color.setHex(0xef4444);
      brakeBeaconMat.emissive.setHex(0xef4444);
      pulseRingMat.color.setHex(0xef4444);
      emitLog("LINUX RING-0 COMPARISON: QC bug caused KERNEL PANIC! Factory & 1 kHz Safety Arm blacked out.", "err");
    } else {
      applyTheme(state.theme);
      brakeBeaconMat.color.setHex(0x10b981);
      brakeBeaconMat.emissive.setHex(0x10b981);
      pulseRingMat.color.setHex(0x10b981);
      emitLog("Restored QNX OS 8.0 Factory: QC isolated in user space, 1 kHz Safety Arm running!", "ok");
    }
    return state.linuxPanic;
  }

  function setAct(index) {
    state.actIndex = (index + STORY_ACTS.length) % STORY_ACTS.length;
    const act = STORY_ACTS[state.actIndex];
    flyToBuilding(act.focus);
    if (state.actIndex === 1) { triggerUnsafeSpike(); }
    if (state.actIndex === 2) { triggerBypassAttack(); }
    if (state.actIndex === 3 && !state.stressOn) { state.stressOn = true; }
    if (state.actIndex === 4) { triggerChaosEio(); }
    return { index: state.actIndex, total: STORY_ACTS.length, ...act };
  }

  /* Raycasting */
  const raycaster = new THREE.Raycaster();
  const pointer = new THREE.Vector2();
  let downPos = { x: 0, y: 0 };

  canvas.addEventListener("pointerdown", (e) => { downPos = { x: e.clientX, y: e.clientY }; });
  canvas.addEventListener("pointerup", (e) => {
    if (Math.hypot(e.clientX - downPos.x, e.clientY - downPos.y) > 6) { return; }
    const rect = canvas.getBoundingClientRect();
    pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
    pointer.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
    raycaster.setFromCamera(pointer, camera);
    const hits = raycaster.intersectObjects(pickables, false);
    if (hits.length > 0) {
      flyToBuilding(hits[0].object.userData.buildingKey);
    }
  });

  function resize() {
    const w = container.clientWidth || window.innerWidth;
    const h = container.clientHeight || 560;
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    renderer.setSize(w, h, false);
  }
  window.addEventListener("resize", resize);
  resize();

  let lastTime = performance.now();
  let ambientTimer = 0;
  let stressTimer = 0;
  let pulsePhase = 0;
  let armPhase = 0;
  let rafId = 0;

  function animate(now) {
    rafId = requestAnimationFrame(animate);
    const dt = Math.min(0.05, (now - lastTime) / 1000);
    lastTime = now;

    if (camTargetGoal && camPosGoal) {
      controls.target.lerp(camTargetGoal, dt * 4.0);
      camera.position.lerp(camPosGoal, dt * 3.4);
      if (camera.position.distanceTo(camPosGoal) < 0.2) {
        camTargetGoal = null;
        camPosGoal = null;
      }
    }
    controls.update();

    if (!state.linuxPanic) {
      const armSpeed = state.stressOn && !state.sporadicOn ? 0.8 : 2.6;
      armPhase += dt * armSpeed;
      armTurret.rotation.y = Math.sin(armPhase) * 0.95;
      pulsePhase = (pulsePhase + dt * 1.4) % 1;
      const s = 1 + pulsePhase * 1.8;
      pulseRing.scale.set(s, s, 1);
      pulseRingMat.opacity = (1 - pulsePhase) * 0.75;
      pCrown.rotation.z += dt * 0.65;
    } else {
      pulseRingMat.opacity = 0.2;
    }

    const targetScaleY = state.stressOn ? (state.sporadicOn ? 0.34 : 1.18) : 0.85;
    budgetBar.scale.y += (targetScaleY - budgetBar.scale.y) * dt * 4;
    budgetBar.position.y = budgetBar.scale.y * 1.3;
    budgetMat.color.setHex(state.stressOn ? (state.sporadicOn ? 0xf59e0b : 0xef4444) : 0x22d3ee);

    if (!state.linuxPanic) {
      ambientTimer += dt;
      if (ambientTimer > 2.3) {
        ambientTimer = 0;
        spawnCrate(
          [new THREE.Vector3(-8.2, 0.85, 3.0), new THREE.Vector3(-0.5, 0.85, 6.2), new THREE.Vector3(7.6, 0.85, 3.0)],
          0x10b981, 1.7
        );
      }
      if (state.stressOn) {
        stressTimer += dt;
        const interval = state.sporadicOn ? 0.26 : 0.09;
        if (stressTimer > interval) {
          stressTimer = 0;
          spawnCrate(
            [new THREE.Vector3(-8.2, 0.85, 3.0), new THREE.Vector3(-0.5, 0.85, 6.2)],
            state.sporadicOn ? 0xf59e0b : 0xef4444, 3.0
          );
        }
      }
    }

    for (let i = packets.length - 1; i >= 0; i--) {
      const p = packets[i];
      p.t += dt * p.speed;
      if (p.t >= 1) {
        p.t = 0;
        p.seg += 1;
        if (p.seg >= p.waypoints.length - 1) {
          scene.remove(p.mesh);
          p.mesh.material.dispose();
          packets.splice(i, 1);
          if (p.onEnd) { p.onEnd(); }
          continue;
        }
      }
      p.mesh.position.lerpVectors(p.waypoints[p.seg], p.waypoints[p.seg + 1], p.t);
    }

    for (let i = waves.length - 1; i >= 0; i--) {
      const w = waves[i];
      w.age += dt * 2.2;
      const sc = 1 + w.age * 4.2;
      w.mesh.scale.set(sc, sc, 1);
      w.mesh.material.opacity = Math.max(0, 0.85 * (1 - w.age));
      if (w.age >= 1) {
        scene.remove(w.mesh);
        w.mesh.geometry.dispose();
        w.mesh.material.dispose();
        waves.splice(i, 1);
      }
    }

    renderer.render(scene, camera);
  }
  rafId = requestAnimationFrame(animate);

  return {
    applyTheme,
    resize,
    triggerSafeFrame,
    triggerUnsafeSpike,
    triggerBypassAttack,
    triggerChaosEio,
    toggleStress,
    toggleSporadic,
    toggleLinuxPanic,
    setAct,
    flyToBuilding,
    getState: () => state,
    destroy: () => { cancelAnimationFrame(rafId); renderer.dispose(); },
  };
}
