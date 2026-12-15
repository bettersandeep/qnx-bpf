import * as THREE from "https://cdn.jsdelivr.net/npm/three@0.170.0/build/three.module.js";
import { OrbitControls } from "https://cdn.jsdelivr.net/npm/three@0.170.0/examples/jsm/controls/OrbitControls.js";

/*
 * The 1-Millisecond City (QNX-BPF 3D):
 * Interactive isometric Three.js visualization of microkernel-isolated eBPF on QNX OS 8.0.
 * Maps 1:1 to real verified QNX 8.0 binaries, secpol types, and QEMU/tracelogger evidence.
 */

const BUILDINGS = {
  procnto: {
    name: "City Hall: procnto Microkernel",
    role: "QNX OS 8.0 Microkernel (Kernel 2.8.0)",
    step: 1,
    pos: [0, 0, 0],
    cam: [15, 13, 15],
    file: "QNX OS 8.0 procnto (MsgSend / MsgReceive / MsgReply)",
    metric: "0 untrusted bytecode instructions in ring 0",
    summary: "Unlike Linux, QNX keeps City Hall tiny. Every driver and eBPF runtime runs in its own isolated user-space district connected only by microkernel message passing.",
  },
  client: {
    name: "Untrusted App Tower",
    role: "secpol type: untrusted_client_t (uid 1000)",
    step: 6,
    pos: [-9.5, 0, 2.5],
    cam: [-14, 10, 12],
    file: "src/demo_targets/rt_control_loop.c (-b bypass test)",
    metric: "Blocked on /dev/priv/sensor0 with kernel EPERM",
    summary: "A normal or compromised application. It is allowed to connect only to /dev/sensor0. Any direct shortcut to /dev/priv/sensor0 hits the secpol dome.",
  },
  bpfd: {
    name: "qnx-bpfd Customs Fortress (Core 1)",
    role: "secpol type: qnx_bpfd_t | SCHED_SPORADIC 8s",
    step: 3,
    pos: [-1.5, 0, 6.2],
    cam: [-2, 11, 17],
    file: "src/bpfd/bpfd_main.c + src/vm/qnxbpf_vm.c",
    metric: "1,168/1,168 VM checks | +6.22 us BPF delta | 31,251 live calls",
    summary: "Mounts /dev/sensor0 (or any /dev/* via -p/-b). Runs the bounded static verifier (<=1,024 insns, forward jumps only) and W^X interpreter with SCHED_SPORADIC CPU caps.",
  },
  driver: {
    name: "Sensor Driver Vault (/dev/priv/sensor0)",
    role: "secpol type: sensor_drv_t | Fixed Prio 10r",
    step: 5,
    pos: [9.2, 0, 2.5],
    cam: [16, 10, 11],
    file: "src/demo_targets/sensor_backend.c (_NTO_CHF_FIXED_PRIORITY)",
    metric: "Direct read: 64.25 us | Fixed prio 10r (no prio leak)",
    summary: "Surrounded by the QNX secpol Dome. Only qnx_bpfd_t has a channel-connect rule. _NTO_CHF_FIXED_PRIORITY prevents high-priority probe workers from boosting the driver.",
  },
  brakes: {
    name: "1 kHz Brake & Steering Tower (Core 0)",
    role: "secpol type: rt_ctrl_t | SCHED_FIFO 50f",
    step: 7,
    pos: [0, 0, -9.2],
    cam: [8, 11, -18],
    file: "src/demo_targets/rt_control_loop.c (RUNMASK Core 0)",
    metric: "Verified on CPU:00 at prio 50f via QNX tracelogger",
    summary: "Cruising at 110 km/h, this 1 kHz real-time loop cannot reboot or miss a beat. RUNMASK pins it to Core 0 while SCHED_SPORADIC caps eBPF probes on Core 1.",
  },
  shmem: {
    name: "/dev/shmem Telemetry Spire",
    role: "secpol type: qnxbpf_bridge_t | Seqlock SHM",
    step: 8,
    pos: [7.8, 0, -6.5],
    cam: [16, 10, -13],
    file: "src/bpfd/bpfd_shm.c + src/bpfd/qnxbpf_bridge.c",
    metric: "21,472-byte /dev/shmem/qnxbpf_maps | 0 TSan data races",
    summary: "Lock-free seqlock shared memory streams live BPF map counters, jitter histograms, and secpol audit events to QNX-BPF Studio and the bpftool-style CLI.",
  },
};

const STORY_ACTS = [
  {
    title: "Act 1 of 5 - The 1-Millisecond City (110 km/h)",
    text: "An autonomous car is cruising at 110 km/h. Its 1 kHz Brake Tower (North, Core 0, 50f) must pulse every 1 ms. Unlike Linux, QNX keeps City Hall (procnto) tiny and isolates eBPF in user space.",
    focus: "procnto",
  },
  {
    title: "Act 2 of 5 - Crisis 1: Phantom Sensor Spike (0x900)",
    text: "A glitching sensor screams value=9999 into /dev/sensor0. You cannot reboot a moving car. Hot-attach sensor_guard.bpf.o in qnx-bpfd to drop bad frames in +6.22 us with zero driver rebuild.",
    focus: "bpfd",
  },
  {
    title: "Act 3 of 5 - Crisis 2: Compromised App Bypass",
    text: "A hijacked app (untrusted_client_t) tries to skip qnx-bpfd and open /dev/priv/sensor0 directly. Watch it slam into the QNX secpol Dome and bounce back with kernel EPERM.",
    focus: "driver",
  },
  {
    title: "Act 4 of 5 - Crisis 3: Runaway Probe Flood (31,251 Calls)",
    text: "A heavy stress_probe floods Core 1. QNX SCHED_SPORADIC (15ms/100ms) throttles workers to 8s, RUNMASK isolates Core 0, and _NTO_CHF_FIXED_PRIORITY keeps the driver at 10r. The Brake Tower stays steady.",
    focus: "brakes",
  },
  {
    title: "Act 5 of 5 - Live Glass-Box Telemetry & Chaos Drill",
    text: "Inject EIO faults with chaos_fault.bpf.o to test brake recovery live, while /dev/shmem streams zero-lock telemetry to Studio. Click any building or switch to the 8-Step Text Codelab to build it yourself.",
    focus: "shmem",
  },
];

const THEMES = {
  day: {
    sky: 0xdbe7f2,
    fog: 0xdbe7f2,
    ground: 0xc9d7e3,
    slab: 0xe9eef2,
    road: 0x334155,
    ambient: 0xffffff,
    ambientInt: 0.78,
    sunColor: 0xfff3dc,
    sunInt: 1.25,
    gridA: 0x94a3b8,
    gridB: 0xcbd5e1,
  },
  night: {
    sky: 0x0b1220,
    fog: 0x0b1220,
    ground: 0x090f1a,
    slab: 0x131d2e,
    road: 0x1e293b,
    ambient: 0x93c5fd,
    ambientInt: 0.45,
    sunColor: 0x60a5fa,
    sunInt: 0.9,
    gridA: 0x1e3a5f,
    gridB: 0x162438,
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
  renderer.toneMappingExposure = 1.08;

  const scene = new THREE.Scene();
  const camera = new THREE.PerspectiveCamera(38, 1, 0.5, 160);
  camera.position.set(17, 15, 19);

  const controls = new OrbitControls(camera, canvas);
  controls.enableDamping = true;
  controls.dampingFactor = 0.07;
  controls.maxPolarAngle = Math.PI / 2.15;
  controls.minDistance = 9;
  controls.maxDistance = 42;
  controls.target.set(0, 1.2, 0);

  const ambientLight = new THREE.AmbientLight(0xffffff, 0.75);
  scene.add(ambientLight);

  const sunLight = new THREE.DirectionalLight(0xfff3dc, 1.25);
  sunLight.position.set(18, 28, 14);
  sunLight.castShadow = true;
  sunLight.shadow.mapSize.set(2048, 2048);
  sunLight.shadow.camera.near = 2;
  sunLight.shadow.camera.far = 70;
  const d = 22;
  sunLight.shadow.camera.left = -d;
  sunLight.shadow.camera.right = d;
  sunLight.shadow.camera.top = d;
  sunLight.shadow.camera.bottom = -d;
  sunLight.shadow.bias = -0.0005;
  scene.add(sunLight);

  const rimLight = new THREE.DirectionalLight(0x38bdf8, 0.45);
  rimLight.position.set(-16, 12, -16);
  scene.add(rimLight);

  /* Ground & QNX Microkernel Circuit Island */
  const groundMat = new THREE.MeshStandardMaterial({ color: 0xc9d7e3, roughness: 0.92 });
  const ground = new THREE.Mesh(new THREE.PlaneGeometry(140, 140), groundMat);
  ground.rotation.x = -Math.PI / 2;
  ground.position.y = -0.65;
  ground.receiveShadow = true;
  scene.add(ground);

  const slabMat = new THREE.MeshStandardMaterial({ color: 0xe9eef2, roughness: 0.72, metalness: 0.08 });
  const slab = new THREE.Mesh(new THREE.BoxGeometry(28, 0.7, 26), slabMat);
  slab.position.y = -0.35;
  slab.receiveShadow = true;
  slab.castShadow = true;
  scene.add(slab);

  /* Core 0 (North) and Core 1 (South) subtle district pads */
  const core0Pad = new THREE.Mesh(
    new THREE.BoxGeometry(10.5, 0.08, 7.6),
    new THREE.MeshStandardMaterial({ color: 0x10b981, transparent: true, opacity: 0.18 })
  );
  core0Pad.position.set(0, 0.03, -9.2);
  scene.add(core0Pad);

  const core1Pad = new THREE.Mesh(
    new THREE.BoxGeometry(11.5, 0.08, 7.2),
    new THREE.MeshStandardMaterial({ color: 0x0ea5e9, transparent: true, opacity: 0.16 })
  );
  core1Pad.position.set(-1.5, 0.03, 6.2);
  scene.add(core1Pad);

  let gridHelper = new THREE.GridHelper(26, 26, 0x94a3b8, 0xcbd5e1);
  gridHelper.position.y = 0.01;
  scene.add(gridHelper);

  /* Helper to make road segments */
  const roadMat = new THREE.MeshStandardMaterial({ color: 0x334155, roughness: 0.85 });
  function addRoad(x1, z1, x2, z2, width = 1.15) {
    const dx = x2 - x1;
    const dz = z2 - z1;
    const len = Math.hypot(dx, dz);
    const mesh = new THREE.Mesh(new THREE.BoxGeometry(len, 0.08, width), roadMat);
    mesh.position.set((x1 + x2) / 2, 0.04, (z1 + z2) / 2);
    mesh.rotation.y = -Math.atan2(dz, dx);
    mesh.receiveShadow = true;
    scene.add(mesh);
  }
  addRoad(-9.5, 2.5, -1.5, 6.2);   // Client -> qnx-bpfd
  addRoad(-1.5, 6.2, 9.2, 2.5);    // qnx-bpfd -> Sensor Vault (authorized secpol tunnel)
  addRoad(-1.5, 6.2, 0, 0);        // qnx-bpfd -> procnto
  addRoad(0, 0, 0, -9.2);          // procnto -> 1 kHz Brake Tower
  addRoad(0, 0, 7.8, -6.5);        // procnto -> /dev/shmem Spire
  addRoad(-1.5, 6.2, 7.8, -6.5, 0.55); // qnx-bpfd -> /dev/shmem

  /* Clickable building registry */
  const pickables = [];
  const buildingGroups = {};

  function tagBuilding(group, key) {
    group.traverse((obj) => {
      if (obj.isMesh) {
        obj.castShadow = true;
        obj.receiveShadow = true;
        obj.userData.buildingKey = key;
        pickables.push(obj);
      }
    });
    buildingGroups[key] = group;
    scene.add(group);
  }

  function makeLabelSprite(title, subtitle, accentHex) {
    const c = document.createElement("canvas");
    c.width = 420;
    c.height = 112;
    const ctx = c.getContext("2d");
    ctx.fillStyle = "rgba(15, 23, 42, 0.86)";
    ctx.beginPath();
    ctx.roundRect(8, 8, 404, 96, 14);
    ctx.fill();
    ctx.strokeStyle = accentHex;
    ctx.lineWidth = 4;
    ctx.stroke();
    ctx.fillStyle = "#f8fafc";
    ctx.font = "600 28px -apple-system, BlinkMacSystemFont, sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(title, 210, 48);
    ctx.fillStyle = accentHex;
    ctx.font = "600 21px ui-monospace, Menlo, monospace";
    ctx.fillText(subtitle, 210, 82);
    const tex = new THREE.CanvasTexture(c);
    tex.colorSpace = THREE.SRGBColorSpace;
    const mat = new THREE.SpriteMaterial({ map: tex, transparent: true, depthTest: false });
    const spr = new THREE.Sprite(mat);
    spr.scale.set(4.6, 1.22, 1);
    return spr;
  }

  /* 1. procnto Microkernel City Hall (Center) */
  const procntoGroup = new THREE.Group();
  procntoGroup.position.set(0, 0, 0);
  const hallBase = new THREE.Mesh(
    new THREE.CylinderGeometry(2.5, 2.8, 1.3, 8),
    new THREE.MeshStandardMaterial({ color: 0xf8fafc, roughness: 0.45, metalness: 0.15 })
  );
  hallBase.position.y = 0.65;
  procntoGroup.add(hallBase);
  const hallCore = new THREE.Mesh(
    new THREE.CylinderGeometry(1.55, 1.85, 2.2, 8),
    new THREE.MeshStandardMaterial({ color: 0x0284c7, roughness: 0.25, metalness: 0.45, emissive: 0x0369a1, emissiveIntensity: 0.25 })
  );
  hallCore.position.y = 2.1;
  procntoGroup.add(hallCore);
  const hallCrown = new THREE.Mesh(
    new THREE.TorusGeometry(1.7, 0.14, 12, 32),
    new THREE.MeshStandardMaterial({ color: 0x38bdf8, emissive: 0x0ea5e9, emissiveIntensity: 0.6 })
  );
  hallCrown.rotation.x = Math.PI / 2;
  hallCrown.position.y = 3.25;
  procntoGroup.add(hallCrown);
  const procntoLbl = makeLabelSprite("procnto Microkernel", "QNX 8.0 City Hall", "#38bdf8");
  procntoLbl.position.set(0, 4.9, 0);
  procntoGroup.add(procntoLbl);
  tagBuilding(procntoGroup, "procnto");

  /* 2. Untrusted Client Tower (West) */
  const clientGroup = new THREE.Group();
  clientGroup.position.set(-9.5, 0, 2.5);
  const cTower = new THREE.Mesh(
    new THREE.BoxGeometry(2.8, 3.6, 2.8),
    new THREE.MeshStandardMaterial({ color: 0x64748b, roughness: 0.6, metalness: 0.2 })
  );
  cTower.position.y = 1.8;
  clientGroup.add(cTower);
  const cRoof = new THREE.Mesh(
    new THREE.BoxGeometry(2.2, 0.4, 2.2),
    new THREE.MeshStandardMaterial({ color: 0xf59e0b, emissive: 0xd97706, emissiveIntensity: 0.3 })
  );
  cRoof.position.y = 3.8;
  clientGroup.add(cRoof);
  const clientLbl = makeLabelSprite("Untrusted Client", "untrusted_client_t", "#fbbf24");
  clientLbl.position.set(0, 5.2, 0);
  clientGroup.add(clientLbl);
  tagBuilding(clientGroup, "client");

  /* 3. qnx-bpfd Customs Fortress (Core 1) */
  const bpfdGroup = new THREE.Group();
  bpfdGroup.position.set(-1.5, 0, 6.2);
  const bpfdBody = new THREE.Mesh(
    new THREE.BoxGeometry(4.4, 2.6, 3.4),
    new THREE.MeshStandardMaterial({ color: 0x0f766e, roughness: 0.4, metalness: 0.25 })
  );
  bpfdBody.position.y = 1.3;
  bpfdGroup.add(bpfdBody);
  /* Static Verifier Gate Arch */
  const gateMat = new THREE.MeshStandardMaterial({ color: 0x10b981, emissive: 0x10b981, emissiveIntensity: 0.55 });
  const gateTop = new THREE.Mesh(new THREE.BoxGeometry(4.8, 0.35, 0.45), gateMat);
  gateTop.position.set(0, 3.1, 0);
  bpfdGroup.add(gateTop);
  /* Live SCHED_SPORADIC 3D Budget Pillar */
  const budgetMat = new THREE.MeshStandardMaterial({ color: 0x22d3ee, emissive: 0x06b6d4, emissiveIntensity: 0.5 });
  const budgetBar = new THREE.Mesh(new THREE.BoxGeometry(0.6, 2.4, 0.6), budgetMat);
  budgetBar.position.set(2.8, 1.2, 0);
  bpfdGroup.add(budgetBar);
  const bpfdLbl = makeLabelSprite("qnx-bpfd (Core 1)", "Verifier + W^X eBPF VM", "#2dd4bf");
  bpfdLbl.position.set(0, 4.9, 0);
  bpfdGroup.add(bpfdLbl);
  tagBuilding(bpfdGroup, "bpfd");

  /* 4. Sensor Driver Vault + Translucent secpol Dome (East) */
  const driverGroup = new THREE.Group();
  driverGroup.position.set(9.2, 0, 2.5);
  const vault = new THREE.Mesh(
    new THREE.BoxGeometry(2.8, 2.6, 2.8),
    new THREE.MeshStandardMaterial({ color: 0x1e293b, roughness: 0.45, metalness: 0.5 })
  );
  vault.position.y = 1.3;
  driverGroup.add(vault);
  const secpolDomeMat = new THREE.MeshPhysicalMaterial({
    color: 0x38bdf8,
    emissive: 0x0284c7,
    emissiveIntensity: 0.22,
    transparent: true,
    opacity: 0.24,
    roughness: 0.15,
    metalness: 0.1,
    wireframe: false,
  });
  const secpolDome = new THREE.Mesh(new THREE.SphereGeometry(2.9, 24, 16, 0, Math.PI * 2, 0, Math.PI / 2), secpolDomeMat);
  secpolDome.position.y = 0.05;
  driverGroup.add(secpolDome);
  const secpolWire = new THREE.Mesh(
    new THREE.SphereGeometry(2.94, 14, 10, 0, Math.PI * 2, 0, Math.PI / 2),
    new THREE.MeshBasicMaterial({ color: 0x38bdf8, wireframe: true, transparent: true, opacity: 0.35 })
  );
  secpolWire.position.y = 0.05;
  driverGroup.add(secpolWire);
  const driverLbl = makeLabelSprite("/dev/priv/sensor0", "secpol Dome | prio 10r", "#38bdf8");
  driverLbl.position.set(0, 4.5, 0);
  driverGroup.add(driverLbl);
  tagBuilding(driverGroup, "driver");

  /* 5. 1 kHz Brake & Steering Tower (Core 0, North) */
  const brakeGroup = new THREE.Group();
  brakeGroup.position.set(0, 0, -9.2);
  const brakeTower = new THREE.Mesh(
    new THREE.CylinderGeometry(1.4, 1.9, 5.2, 12),
    new THREE.MeshStandardMaterial({ color: 0xf8fafc, roughness: 0.35, metalness: 0.2 })
  );
  brakeTower.position.y = 2.6;
  brakeGroup.add(brakeTower);
  const brakeBeaconMat = new THREE.MeshStandardMaterial({ color: 0x10b981, emissive: 0x10b981, emissiveIntensity: 0.85 });
  const brakeBeacon = new THREE.Mesh(new THREE.SphereGeometry(0.65, 16, 16), brakeBeaconMat);
  brakeBeacon.position.y = 5.6;
  brakeGroup.add(brakeBeacon);
  const pulseRingMat = new THREE.MeshBasicMaterial({ color: 0x10b981, transparent: true, opacity: 0.7, side: THREE.DoubleSide });
  const pulseRing = new THREE.Mesh(new THREE.RingGeometry(1.7, 2.05, 32), pulseRingMat);
  pulseRing.rotation.x = -Math.PI / 2;
  pulseRing.position.y = 0.14;
  brakeGroup.add(pulseRing);
  const brakeLbl = makeLabelSprite("1 kHz Brake Loop (Core 0)", "SCHED_FIFO 50f | 110 km/h", "#34d399");
  brakeLbl.position.set(0, 7.2, 0);
  brakeGroup.add(brakeLbl);
  tagBuilding(brakeGroup, "brakes");

  /* 6. /dev/shmem Telemetry Spire (South-East) */
  const shmemGroup = new THREE.Group();
  shmemGroup.position.set(7.8, 0, -6.5);
  const shmemBase = new THREE.Mesh(
    new THREE.BoxGeometry(2.6, 2.2, 2.6),
    new THREE.MeshStandardMaterial({ color: 0x4f46e5, roughness: 0.4, metalness: 0.3 })
  );
  shmemBase.position.y = 1.1;
  shmemGroup.add(shmemBase);
  const spire = new THREE.Mesh(
    new THREE.CylinderGeometry(0.12, 0.28, 2.8, 8),
    new THREE.MeshStandardMaterial({ color: 0xa78bfa, emissive: 0x8b5cf6, emissiveIntensity: 0.6 })
  );
  spire.position.y = 3.5;
  shmemGroup.add(spire);
  const shmemLbl = makeLabelSprite("/dev/shmem Telemetry", "Seqlock -> Studio & CLI", "#a78bfa");
  shmemLbl.position.set(0, 5.7, 0);
  shmemGroup.add(shmemLbl);
  tagBuilding(shmemGroup, "shmem");

  /* Animated Packets */
  const packets = [];
  const packetGeo = new THREE.SphereGeometry(0.32, 12, 12);

  function spawnPacket(waypoints, colorHex, speed, onEnd) {
    const mat = new THREE.MeshStandardMaterial({ color: colorHex, emissive: colorHex, emissiveIntensity: 0.9 });
    const mesh = new THREE.Mesh(packetGeo, mat);
    mesh.position.copy(waypoints[0]);
    mesh.castShadow = true;
    scene.add(mesh);
    packets.push({ mesh, waypoints, seg: 0, t: 0, speed, onEnd });
  }

  /* Shockwave helper (for secpol EPERM or sensor_guard DROP) */
  const waves = [];
  function spawnShockwave(x, y, z, colorHex) {
    const mat = new THREE.MeshBasicMaterial({ color: colorHex, transparent: true, opacity: 0.85, side: THREE.DoubleSide });
    const mesh = new THREE.Mesh(new THREE.RingGeometry(0.4, 0.85, 24), mat);
    mesh.rotation.x = -Math.PI / 2;
    mesh.position.set(x, y, z);
    scene.add(mesh);
    waves.push({ mesh, age: 0 });
  }

  /* Live Simulation State */
  const state = {
    theme: "day",
    sensorGuardOn: true,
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
    scene.fog = new THREE.FogExp2(t.fog, 0.014);
    groundMat.color.setHex(t.ground);
    slabMat.color.setHex(t.slab);
    roadMat.color.setHex(t.road);
    ambientLight.color.setHex(t.ambient);
    ambientLight.intensity = t.ambientInt;
    sunLight.color.setHex(t.sunColor);
    sunLight.intensity = t.sunInt;
    scene.remove(gridHelper);
    gridHelper = new THREE.GridHelper(26, 26, t.gridA, t.gridB);
    gridHelper.position.y = 0.01;
    scene.add(gridHelper);
  }
  applyTheme("day");

  function emitLog(msg, tone) {
    if (callbacks.onLog) { callbacks.onLog(msg, tone || "ok", state.stats); }
  }

  /* Public Crisis Actions */
  function triggerSafeFrame() {
    if (state.linuxPanic) { emitLog("Linux kernel panicked! Click Restore QNX 8.0 first.", "err"); return; }
    spawnPacket(
      [new THREE.Vector3(-9.5, 0.5, 2.5), new THREE.Vector3(-1.5, 0.5, 6.2), new THREE.Vector3(9.2, 0.5, 2.5)],
      0x10b981, 2.1,
      () => {
        state.stats.passed += 1;
        spawnPacket([new THREE.Vector3(-1.5, 0.8, 6.2), new THREE.Vector3(7.8, 1.4, -6.5)], 0x38bdf8, 2.8);
        emitLog("Safe frame (0x100, val=500): PASSED sensor_guard (+6.22 us) -> /dev/priv/sensor0 (16B).", "ok");
      }
    );
  }

  function triggerUnsafeSpike() {
    if (state.linuxPanic) { emitLog("Linux kernel panicked! Click Restore QNX 8.0 first.", "err"); return; }
    if (state.sensorGuardOn) {
      spawnPacket(
        [new THREE.Vector3(-9.5, 0.5, 2.5), new THREE.Vector3(-1.5, 0.7, 6.2)],
        0xf59e0b, 2.2,
        () => {
          state.stats.dropped += 1;
          spawnShockwave(-1.5, 0.2, 6.2, 0xf59e0b);
          spawnPacket([new THREE.Vector3(-1.5, 0.9, 6.2), new THREE.Vector3(7.8, 1.4, -6.5)], 0xf59e0b, 2.8);
          emitLog("Phantom spike (0x900, val=9999): DROPPED inside qnx-bpfd (errno=13). Driver untouched!", "warn");
        }
      );
    } else {
      spawnPacket(
        [new THREE.Vector3(-9.5, 0.5, 2.5), new THREE.Vector3(-1.5, 0.5, 6.2), new THREE.Vector3(9.2, 0.5, 2.5)],
        0xef4444, 2.4,
        () => {
          spawnShockwave(9.2, 0.2, 2.5, 0xef4444);
          emitLog("sensor_guard OFF: unsafe 0x900 spike reached /dev/priv/sensor0!", "err");
        }
      );
    }
  }

  function triggerBypassAttack() {
    if (state.linuxPanic) { emitLog("Linux kernel panicked! Click Restore QNX 8.0 first.", "err"); return; }
    spawnPacket(
      [new THREE.Vector3(-9.5, 0.6, 2.5), new THREE.Vector3(6.2, 0.6, 2.5)],
      0xef4444, 2.8,
      () => {
        state.stats.eperm += 1;
        secpolDomeMat.color.setHex(0xef4444);
        secpolDomeMat.opacity = 0.52;
        setTimeout(() => { secpolDomeMat.color.setHex(0x38bdf8); secpolDomeMat.opacity = 0.24; }, 450);
        spawnShockwave(6.3, 0.25, 2.5, 0xef4444);
        spawnPacket([new THREE.Vector3(6.2, 0.6, 2.5), new THREE.Vector3(-8.5, 0.6, 2.5)], 0xef4444, 3.2);
        emitLog("SECPOL EPERM: untrusted_client_t -> /dev/priv/sensor0 blocked in QNX kernel (Operation not permitted)!", "err");
      }
    );
  }

  function triggerChaosEio() {
    if (state.linuxPanic) { emitLog("Linux kernel panicked! Click Restore QNX 8.0 first.", "err"); return; }
    spawnPacket(
      [new THREE.Vector3(-9.5, 0.5, 2.5), new THREE.Vector3(-1.5, 0.7, 6.2)],
      0xa855f7, 2.3,
      () => {
        state.stats.eio += 1;
        spawnShockwave(-1.5, 0.2, 6.2, 0xa855f7);
        spawnPacket([new THREE.Vector3(-1.5, 0.7, 6.2), new THREE.Vector3(-9.5, 0.7, 2.5)], 0xa855f7, 2.6);
        emitLog("chaos_fault.bpf.o injected EIO (errno=5) on 5th write - live failover tested with zero driver edits!", "warn");
      }
    );
  }

  function toggleStress() {
    state.stressOn = !state.stressOn;
    emitLog(
      state.stressOn
        ? "Stress flood ACTIVE on Core 1 (stress_probe 651 insns). " +
          (state.sporadicOn ? "SCHED_SPORADIC (15ms/100ms) throttling workers to 8s - Core 0 50f Brake Loop stays green!" : "WARNING: SCHED_SPORADIC OFF!")
        : "Stress flood stopped.",
      state.stressOn && !state.sporadicOn ? "err" : "ok"
    );
    return state.stressOn;
  }

  function toggleSporadic() {
    state.sporadicOn = !state.sporadicOn;
    emitLog(
      state.sporadicOn
        ? "SCHED_SPORADIC ON (15ms/100ms) + RUNMASK Core 1 + fixed-prio 10r driver. Core 0 Brake Tower protected!"
        : "SCHED_SPORADIC OFF: probe workers compete aggressively on CPU.",
      state.sporadicOn ? "ok" : "warn"
    );
    return state.sporadicOn;
  }

  function toggleLinuxPanic() {
    state.linuxPanic = !state.linuxPanic;
    if (state.linuxPanic) {
      scene.background = new THREE.Color(0x22080a);
      scene.fog = new THREE.FogExp2(0x22080a, 0.022);
      brakeBeaconMat.color.setHex(0xef4444);
      brakeBeaconMat.emissive.setHex(0xef4444);
      pulseRingMat.color.setHex(0xef4444);
      emitLog("LINUX RING-0 COMPARISON: eBPF bug triggered KERNEL PANIC! 1 kHz Brake Tower flatlined at 110 km/h.", "err");
    } else {
      applyTheme(state.theme);
      brakeBeaconMat.color.setHex(0x10b981);
      brakeBeaconMat.emissive.setHex(0x10b981);
      pulseRingMat.color.setHex(0x10b981);
      emitLog("Restored QNX OS 8.0 Microkernel: eBPF isolated in qnx-bpfd user space, 1 kHz Brake Tower healthy!", "ok");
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

  /* Raycasting for building clicks */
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

  /* Resize observer */
  function resize() {
    const w = container.clientWidth || window.innerWidth;
    const h = container.clientHeight || 560;
    camera.aspect = w / h;
    camera.updateProjectionMatrix();
    renderer.setSize(w, h, false);
  }
  window.addEventListener("resize", resize);
  resize();

  /* Main animation loop */
  let lastTime = performance.now();
  let ambientTimer = 0;
  let stressTimer = 0;
  let pulsePhase = 0;
  let rafId = 0;

  function animate(now) {
    rafId = requestAnimationFrame(animate);
    const dt = Math.min(0.05, (now - lastTime) / 1000);
    lastTime = now;

    /* Smooth camera fly-to */
    if (camTargetGoal && camPosGoal) {
      controls.target.lerp(camTargetGoal, dt * 4.2);
      camera.position.lerp(camPosGoal, dt * 3.6);
      if (camera.position.distanceTo(camPosGoal) < 0.2) {
        camTargetGoal = null;
        camPosGoal = null;
      }
    }
    controls.update();

    /* 1 kHz Brake Tower pulse ring */
    if (!state.linuxPanic) {
      pulsePhase = (pulsePhase + dt * (state.stressOn && !state.sporadicOn ? 0.5 : 1.45)) % 1;
      const s = 1 + pulsePhase * 2.2;
      pulseRing.scale.set(s, s, 1);
      pulseRingMat.opacity = (1 - pulsePhase) * 0.75;
      hallCrown.rotation.z += dt * 0.6;
    } else {
      pulseRingMat.opacity = 0.2;
    }

    /* SCHED_SPORADIC 3D budget bar visualization */
    const targetScaleY = state.stressOn ? (state.sporadicOn ? 0.32 : 1.15) : 0.85;
    budgetBar.scale.y += (targetScaleY - budgetBar.scale.y) * dt * 4;
    budgetBar.position.y = budgetBar.scale.y * 1.2;
    budgetMat.color.setHex(state.stressOn ? (state.sporadicOn ? 0xf59e0b : 0xef4444) : 0x22d3ee);

    /* Ambient live background packets */
    if (!state.linuxPanic) {
      ambientTimer += dt;
      if (ambientTimer > 2.2) {
        ambientTimer = 0;
        spawnPacket(
          [new THREE.Vector3(-9.5, 0.45, 2.5), new THREE.Vector3(-1.5, 0.45, 6.2), new THREE.Vector3(9.2, 0.45, 2.5)],
          0x10b981, 1.8
        );
      }
      if (state.stressOn) {
        stressTimer += dt;
        const interval = state.sporadicOn ? 0.24 : 0.08;
        if (stressTimer > interval) {
          stressTimer = 0;
          spawnPacket(
            [new THREE.Vector3(-9.5, 0.45, 2.5), new THREE.Vector3(-1.5, 0.45, 6.2)],
            state.sporadicOn ? 0xf59e0b : 0xef4444, 3.4
          );
        }
      }
    }

    /* Advance packets */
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

    /* Advance shockwaves */
    for (let i = waves.length - 1; i >= 0; i--) {
      const w = waves[i];
      w.age += dt * 2.2;
      const sc = 1 + w.age * 4.5;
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
