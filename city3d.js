import * as THREE from "three";
import { OrbitControls } from "three/addons/controls/OrbitControls.js";
import { RoomEnvironment } from "three/addons/environments/RoomEnvironment.js";

/*
 * QNX-BPF 3D Smart Factory.
 * An isometric diorama of microkernel-isolated eBPF on QNX OS 8.0.
 * All textures are painted at run time on HTML5 canvases, so the page loads no image files.
 */

const BUILDINGS = {
  procnto: {
    name: "Factory Power Core (procnto Microkernel)",
    label: "QNX 8.0 Microkernel (IPC)",
    labelY: 5.5,
    dot: "#0ea5e9",
    role: "QNX OS 8.0 Microkernel (Kernel 2.8.0)",
    plain: "The tiny QNX core. It only passes messages between stations and runs no factory code itself.",
    step: 1,
    pos: [0, 0, -0.5],
    file: "QNX OS 8.0 procnto (MsgSend / MsgReceive / MsgReply)",
    metric: "0 untrusted QC bytecode instructions in ring 0",
    summary: "Unlike Linux, where eBPF runs inside the kernel, QNX keeps its microkernel tiny. Every station lives in its own isolated user-space process connected only by message passing.",
  },
  client: {
    name: "Assembly Line Feed",
    label: "Client App (untrusted_client_t)",
    labelY: 4.8,
    dot: "#64748b",
    role: "Client: untrusted_client_t (uid 1000)",
    plain: "Makes parts and puts them on the conveyor. It is not allowed to skip the QC gate.",
    step: 6,
    pos: [-10.5, 0, 5],
    file: "src/demo_targets/rt_control_loop.c (-b bypass test)",
    metric: "Direct shortcut blocked in kernel with EPERM",
    summary: "Produces parts (sensor frames) and sends them down the conveyor belt toward the Packing Bay. Every part must pass through the eBPF QC Gate first.",
  },
  bpfd: {
    name: "eBPF QC Inspection Gate (Core 1)",
    label: "qnx-bpfd (/dev/sensor0 eBPF)",
    labelY: 5.4,
    dot: "#0f766e",
    role: "qnx-bpfd (qnx_bpfd_t) | SCHED_SPORADIC 8s",
    plain: "Scans every part with hot-loaded eBPF rules and kicks bad parts into the scrap bin.",
    step: 3,
    pos: [0, 0, 6],
    file: "src/bpfd/bpfd_main.c + bpf_progs/sensor_guard.bpf.c",
    metric: "1,168/1,168 VM checks | +6.22 us QC check | 31,251 live calls",
    summary: "An overhead eBPF inspection gantry serving /dev/sensor0 (or any /dev/* via -p/-b). Hot-loads clang -target bpf rules to catch defective parts without stopping or rebooting the factory.",
  },
  driver: {
    name: "Packing Bay (/dev/priv/sensor0)",
    label: "Driver (/dev/priv/sensor0 + secpol)",
    labelY: 5.2,
    dot: "#2563eb",
    role: "Driver: sensor_drv_t | Fixed Prio 10r",
    plain: "Accepts only inspected parts. The security fence stops every station that tries to skip QC.",
    step: 5,
    pos: [10.5, 0, 5],
    file: "src/demo_targets/sensor_backend.c (_NTO_CHF_FIXED_PRIORITY)",
    metric: "Direct read: 64.25 us | Fixed prio 10r (no prio leak)",
    summary: "Walled off by the QNX secpol laser fence. Only qnx_bpfd_t has a channel-connect rule. Any station trying to skip QC is stopped in the kernel with EPERM.",
  },
  brakes: {
    name: "Fast Safety Robot Arm (Core 0)",
    label: "1 kHz Control Loop (Core 0, SCHED_FIFO)",
    labelY: 5.0,
    dot: "#d97706",
    role: "1,000 moves/sec | rt_control_loop (SCHED_FIFO 50f)",
    plain: "A safety-critical robot arm on its own CPU core. Heavy QC traffic never slows it down.",
    step: 7,
    pos: [-6.5, 0, -7.5],
    file: "src/demo_targets/rt_control_loop.c (RUNMASK Core 0)",
    metric: "Verified on CPU:00 at prio 50f via QNX tracelogger",
    summary: "A precision robotic arm that checks its position 1,000 times every second. QNX gives it its own dedicated CPU core (Core 0) so busy QC inspection on Core 1 never slows it down.",
  },
  shmem: {
    name: "Control Room Alert Tower",
    label: "qnx-bpf-trace (Core 1, .kev Tracer)",
    labelY: 6.4,
    dot: "#16a34a",
    role: "/dev/shmem/qnxbpf_maps | qnxbpf_bridge_t",
    plain: "Shows live pass, reject and alarm counts without ever slowing the factory floor.",
    step: 8,
    pos: [8, 0, -7.5],
    file: "src/bpfd/bpfd_shm.c + src/bpfd/qnxbpf_bridge.c",
    metric: "21,472-byte lock-free seqlock SHM | 0 TSan races",
    summary: "Receives live QC pass/reject counters, defective part alerts, and secpol breach alarms via lock-free shared memory without ever blocking the factory floor.",
  },
};

const STORY_ACTS = [
  {
    title: "1/5 - eBPF in user space",
    text: "Parts move from Assembly through a user-space QC gate to Packing. On QNX 8.0, inspection code stays out of the kernel.",
    focus: "procnto",
  },
  {
    title: "2/5 - Drop bad parts live",
    text: "sensor_guard.bpf.o scans each crate in +6.22 us and kicks out-of-range frames (9999) down the reject chute with no reboot.",
    focus: "bpfd",
  },
  {
    title: "3/5 - No bypass around QC",
    text: "A client that tries to open /dev/priv/sensor0 directly hits the QNX secpol fence and fails in the kernel with EPERM.",
    focus: "driver",
  },
  {
    title: "4/5 - Protect the robot arm",
    text: "SCHED_SPORADIC caps busy QC workers on Core 1 while RUNMASK keeps the 1,000 Hz robot arm running uninterrupted on Core 0.",
    focus: "brakes",
  },
  {
    title: "5/5 - Fault drills and shared memory",
    text: "chaos_fault.bpf.o injects EIO without editing the driver, while /dev/shmem streams counters lock-free to Studio.",
    focus: "shmem",
  },
];

const THEMES = {
  day: {
    background: 0xf3e3c8,
    water: 0x7fb7c2,
    hemiSky: 0xfff7e8,
    hemiGround: 0x8ea3b8,
    hemiIntensity: 1.2,
    sunColor: 0xffd39b,
    sunIntensity: 2.7,
    sunPos: [22, 20, 9],
    envIntensity: 0.6,
    windowGlow: 0,
    lampGlow: 0.2,
    lampPool: 0,
    conduitGlow: 0.6,
    exposure: 1.0,
  },
  night: {
    background: 0x070c18,
    water: 0x10223a,
    hemiSky: 0x5a6f9e,
    hemiGround: 0x0b1222,
    hemiIntensity: 0.55,
    sunColor: 0x9fb7ff,
    sunIntensity: 0.6,
    sunPos: [-16, 26, 12],
    envIntensity: 0.16,
    windowGlow: 1.7,
    lampGlow: 3.2,
    lampPool: 0.62,
    conduitGlow: 1.8,
    exposure: 1.05,
  },
};

/* World layout constants shared by the models and the part flows. */
const BELT_Z = 6;
const BELT_TOP = 1.0;
const CRATE_Y = BELT_TOP + 0.27;
const BELT_START_X = -7.5;
const BELT_END_X = 8.65;
const BYPASS_Z = 3.6;
const ALERT_BEACON_WORLD = new THREE.Vector3(9.95, 6.55, -5.55);

const ISLAND_W = 32;
const ISLAND_D = 28;
const GROUND_PX_PER_UNIT = 64;

const LAWNS = [
  [-13.6, -11.6, -10.2, 0.8],
  [-2.8, -11.6, 4.6, -5.0],
  [11.0, -11.6, 13.6, -1.2],
  [-13.6, 8.6, -5.0, 11.6],
  [-3.8, 9.0, -1.4, 11.6],
  [2.2, 9.2, 6.4, 11.6],
];

function createSeededRandom(seed) {
  let s = seed >>> 0;
  return function nextRandom() {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function makeCanvas(width, height) {
  const c = document.createElement("canvas");
  c.width = width;
  c.height = height;
  return c;
}

export function initQnxCity(container, callbacks) {
  const canvas = document.createElement("canvas");
  canvas.style.width = "100%";
  canvas.style.height = "100%";
  canvas.style.display = "block";
  canvas.style.touchAction = "none";
  container.appendChild(canvas);

  const renderer = new THREE.WebGLRenderer({ canvas, antialias: true, powerPreference: "high-performance" });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = THREE.PCFSoftShadowMap;
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.0;
  const maxAnisotropy = renderer.capabilities.getMaxAnisotropy();

  const scene = new THREE.Scene();

  /* Soft studio reflections so glass and metal read as real materials. */
  const pmrem = new THREE.PMREMGenerator(renderer);
  const roomEnvironment = new RoomEnvironment();
  scene.environment = pmrem.fromScene(roomEnvironment, 0.04).texture;
  roomEnvironment.dispose();
  pmrem.dispose();

  /* True isometric orthographic camera: the view direction is (1, 1, 1). */
  const camera = new THREE.OrthographicCamera(-20, 20, 15, -15, 0.1, 500);
  const isoDirection = new THREE.Vector3(1, 1, 1).normalize();
  camera.position.copy(isoDirection).multiplyScalar(100).add(new THREE.Vector3(0, 0.5, 0.5));

  const controls = new OrbitControls(camera, canvas);
  controls.target.set(0, 0.5, 0.5);
  controls.enableDamping = true;
  controls.dampingFactor = 0.08;
  controls.screenSpacePanning = true;
  controls.minZoom = 0.7;
  controls.maxZoom = 4.5;
  controls.minPolarAngle = 0.35;
  controls.maxPolarAngle = Math.PI / 2.35;
  controls.update();

  const hemiLight = new THREE.HemisphereLight(0xfff7e8, 0x8ea3b8, 1.2);
  scene.add(hemiLight);

  const sunLight = new THREE.DirectionalLight(0xffd39b, 2.7);
  sunLight.position.set(22, 20, 9);
  sunLight.castShadow = true;
  sunLight.shadow.mapSize.set(2048, 2048);
  sunLight.shadow.camera.near = 1;
  sunLight.shadow.camera.far = 90;
  sunLight.shadow.camera.left = -24;
  sunLight.shadow.camera.right = 24;
  sunLight.shadow.camera.top = 24;
  sunLight.shadow.camera.bottom = -24;
  sunLight.shadow.bias = -0.0004;
  sunLight.shadow.normalBias = 0.025;
  scene.add(sunLight);
  scene.add(sunLight.target);

  const rand = createSeededRandom(8008);

  function finishTexture(canvasEl, isColor) {
    const tex = new THREE.CanvasTexture(canvasEl);
    if (isColor) {
      tex.colorSpace = THREE.SRGBColorSpace;
    }
    tex.wrapS = THREE.RepeatWrapping;
    tex.wrapT = THREE.RepeatWrapping;
    tex.anisotropy = maxAnisotropy;
    return tex;
  }

  function sprinkleNoise(ctx, width, height, count, colors, maxSize) {
    for (let i = 0; i < count; i++) {
      ctx.fillStyle = colors[Math.floor(rand() * colors.length)];
      const size = 1 + rand() * maxSize;
      ctx.fillRect(rand() * width, rand() * height, size, size);
    }
  }

  function paintConcreteTexture() {
    const c = makeCanvas(256, 256);
    const ctx = c.getContext("2d");
    ctx.fillStyle = "#e8e3d9";
    ctx.fillRect(0, 0, 256, 256);
    sprinkleNoise(ctx, 256, 256, 3200, ["rgba(170,160,145,0.22)", "rgba(255,255,255,0.35)", "rgba(140,130,118,0.18)"], 2);
    ctx.strokeStyle = "rgba(120,110,96,0.4)";
    ctx.lineWidth = 2;
    ctx.strokeRect(1, 1, 254, 254);
    ctx.beginPath();
    ctx.moveTo(0, 128);
    ctx.lineTo(256, 128);
    ctx.stroke();
    return finishTexture(c, true);
  }

  function paintMarbleTexture() {
    const c = makeCanvas(512, 512);
    const ctx = c.getContext("2d");
    ctx.fillStyle = "#f1ece3";
    ctx.fillRect(0, 0, 512, 512);
    for (let i = 0; i < 26; i++) {
      ctx.strokeStyle = `rgba(150,140,128,${0.08 + rand() * 0.16})`;
      ctx.lineWidth = 0.6 + rand() * 1.6;
      ctx.beginPath();
      let x = rand() * 512;
      let y = 0;
      ctx.moveTo(x, y);
      while (y < 512) {
        x += (rand() - 0.5) * 40;
        y += 12 + rand() * 30;
        ctx.lineTo(x, y);
      }
      ctx.stroke();
    }
    ctx.strokeStyle = "rgba(110,100,90,0.25)";
    ctx.lineWidth = 2;
    for (let p = 0; p <= 512; p += 128) {
      ctx.beginPath();
      ctx.moveTo(p, 0);
      ctx.lineTo(p, 512);
      ctx.moveTo(0, p);
      ctx.lineTo(512, p);
      ctx.stroke();
    }
    return finishTexture(c, true);
  }

  function paintCorrugatedTexture() {
    const c = makeCanvas(128, 128);
    const ctx = c.getContext("2d");
    const ribs = 8;
    const band = 128 / ribs;
    for (let i = 0; i < ribs; i++) {
      const g = ctx.createLinearGradient(0, i * band, 0, (i + 1) * band);
      g.addColorStop(0, "#c6ccd2");
      g.addColorStop(0.45, "#f2f4f6");
      g.addColorStop(0.55, "#aab2ba");
      g.addColorStop(1, "#8a939c");
      ctx.fillStyle = g;
      ctx.fillRect(0, i * band, 128, band);
    }
    return finishTexture(c, true);
  }

  function paintDoorSlatTexture() {
    const c = makeCanvas(128, 128);
    const ctx = c.getContext("2d");
    ctx.fillStyle = "#c3c9cf";
    ctx.fillRect(0, 0, 128, 128);
    for (let y = 0; y < 128; y += 10) {
      ctx.fillStyle = "#8d959d";
      ctx.fillRect(0, y, 128, 2);
      ctx.fillStyle = "#e3e7ea";
      ctx.fillRect(0, y + 2, 128, 2);
    }
    return finishTexture(c, true);
  }

  function paintHazardStripeTexture() {
    const c = makeCanvas(256, 64);
    const ctx = c.getContext("2d");
    ctx.fillStyle = "#1f2328";
    ctx.fillRect(0, 0, 256, 64);
    ctx.fillStyle = "#f5c518";
    for (let x = -64; x < 320; x += 48) {
      ctx.beginPath();
      ctx.moveTo(x, 64);
      ctx.lineTo(x + 24, 64);
      ctx.lineTo(x + 88, 0);
      ctx.lineTo(x + 64, 0);
      ctx.closePath();
      ctx.fill();
    }
    return finishTexture(c, true);
  }

  function paintHazardPadTexture() {
    const size = 512;
    const border = 52;
    const c = makeCanvas(size, size);
    const ctx = c.getContext("2d");
    ctx.fillStyle = "#1f2328";
    ctx.fillRect(0, 0, size, size);
    ctx.fillStyle = "#f5c518";
    for (let x = -size; x < size * 2; x += 56) {
      ctx.beginPath();
      ctx.moveTo(x, size);
      ctx.lineTo(x + 28, size);
      ctx.lineTo(x + 28 + size, 0);
      ctx.lineTo(x + size, 0);
      ctx.closePath();
      ctx.fill();
    }
    ctx.fillStyle = "#4a4f56";
    ctx.fillRect(border, border, size - border * 2, size - border * 2);
    ctx.strokeStyle = "rgba(255,255,255,0.12)";
    ctx.lineWidth = 3;
    for (let y = border + 14; y < size - border; y += 22) {
      for (let x = border + 14 + ((y / 22) % 2) * 11; x < size - border - 8; x += 22) {
        ctx.beginPath();
        ctx.moveTo(x - 5, y + 3);
        ctx.lineTo(x + 5, y - 3);
        ctx.stroke();
      }
    }
    ctx.strokeStyle = "#f8fafc";
    ctx.lineWidth = 4;
    ctx.strokeRect(border + 6, border + 6, size - border * 2 - 12, size - border * 2 - 12);
    return finishTexture(c, true);
  }

  function paintCrateTexture() {
    const c = makeCanvas(128, 128);
    const ctx = c.getContext("2d");
    ctx.fillStyle = "#f4f1ea";
    ctx.fillRect(0, 0, 128, 128);
    ctx.fillStyle = "#cfc8bb";
    for (let y = 30; y < 128; y += 32) {
      ctx.fillRect(0, y, 128, 3);
    }
    ctx.strokeStyle = "#b5ac9c";
    ctx.lineWidth = 12;
    ctx.strokeRect(6, 6, 116, 116);
    ctx.lineWidth = 10;
    ctx.beginPath();
    ctx.moveTo(12, 116);
    ctx.lineTo(116, 12);
    ctx.stroke();
    ctx.fillStyle = "#8f8676";
    for (const [x, y] of [[10, 10], [118, 10], [10, 118], [118, 118]]) {
      ctx.fillRect(x - 3, y - 3, 6, 6);
    }
    return finishTexture(c, true);
  }

  function paintScreenTexture(variant) {
    const c = makeCanvas(256, 160);
    const ctx = c.getContext("2d");
    ctx.fillStyle = "#06121f";
    ctx.fillRect(0, 0, 256, 160);
    ctx.strokeStyle = "rgba(56,189,248,0.18)";
    ctx.lineWidth = 1;
    for (let x = 0; x <= 256; x += 32) {
      ctx.beginPath();
      ctx.moveTo(x, 0);
      ctx.lineTo(x, 160);
      ctx.stroke();
    }
    for (let y = 0; y <= 160; y += 32) {
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(256, y);
      ctx.stroke();
    }
    const lines = variant === 0 ? ["#34d399", "#38bdf8"] : ["#fbbf24", "#a78bfa"];
    for (const color of lines) {
      ctx.strokeStyle = color;
      ctx.lineWidth = 3;
      ctx.beginPath();
      let y = 60 + rand() * 60;
      ctx.moveTo(8, y);
      for (let x = 8; x <= 248; x += 12) {
        y = Math.max(30, Math.min(150, y + (rand() - 0.5) * 26));
        ctx.lineTo(x, y);
      }
      ctx.stroke();
    }
    ctx.fillStyle = "#e2e8f0";
    ctx.font = "bold 18px ui-monospace, Menlo, monospace";
    ctx.fillText(variant === 0 ? "QC PASS  501" : "ALERTS   3", 10, 22);
    ctx.fillStyle = variant === 0 ? "#34d399" : "#f87171";
    ctx.fillRect(220, 8, 26, 14);
    return finishTexture(c, true);
  }

  function paintWaterTexture() {
    const c = makeCanvas(512, 512);
    const ctx = c.getContext("2d");
    const g = ctx.createRadialGradient(256, 256, 30, 256, 256, 256);
    g.addColorStop(0, "#ffffff");
    g.addColorStop(0.16, "#f2f6f7");
    g.addColorStop(0.4, "#b8c4c9");
    g.addColorStop(1, "#7a8a92");
    ctx.fillStyle = g;
    ctx.fillRect(0, 0, 512, 512);
    const tex = finishTexture(c, true);
    tex.wrapS = THREE.ClampToEdgeWrapping;
    tex.wrapT = THREE.ClampToEdgeWrapping;
    return tex;
  }

  function paintLightPoolTexture() {
    const c = makeCanvas(128, 128);
    const ctx = c.getContext("2d");
    const g = ctx.createRadialGradient(64, 64, 0, 64, 64, 64);
    g.addColorStop(0, "rgba(255,206,140,1)");
    g.addColorStop(0.45, "rgba(255,180,100,0.45)");
    g.addColorStop(1, "rgba(255,160,80,0)");
    ctx.fillStyle = g;
    ctx.fillRect(0, 0, 128, 128);
    const tex = new THREE.CanvasTexture(c);
    tex.colorSpace = THREE.SRGBColorSpace;
    return tex;
  }

  /*
   * One facade tile is 4 window bays (1.2 units each) by 4 floors (1 unit each).
   * The day map shows reflective glass; the emissive map holds warm lit rooms for night.
   */
  const FACADE_STYLES = {
    office: { wall: "#efe8dc", frame: "#46505c", sill: "#d4cab8", padX: 0.12, padTop: 0.16, winH: 0.6, lit: 0.72 },
    industrial: { wall: "#ddd6c9", frame: "#55606c", sill: "#c9bfae", padX: 0.05, padTop: 0.1, winH: 0.34, lit: 0.8 },
    warehouse: { wall: "#cfd6dc", frame: "#4b5563", sill: "#b8c1c9", padX: 0.1, padTop: 0.08, winH: 0.22, lit: 0.65 },
    clerestory: { wall: "#3f4650", frame: "#2b3139", sill: "#3f4650", padX: 0.03, padTop: 0.1, winH: 0.8, lit: 0.95 },
    tower: { wall: "#e9e3d8", frame: "#3b4450", sill: "#d4cab8", padX: 0.32, padTop: 0.1, winH: 0.78, lit: 0.85 },
  };

  function paintFacadeTextures(style) {
    const size = 512;
    const cell = 128;
    const day = makeCanvas(size, size);
    const glow = makeCanvas(size, size);
    const dctx = day.getContext("2d");
    const gctx = glow.getContext("2d");
    dctx.fillStyle = style.wall;
    dctx.fillRect(0, 0, size, size);
    sprinkleNoise(dctx, size, size, 2400, ["rgba(0,0,0,0.05)", "rgba(255,255,255,0.18)"], 2);
    gctx.fillStyle = "#000000";
    gctx.fillRect(0, 0, size, size);
    for (let floor = 0; floor < 4; floor++) {
      for (let bay = 0; bay < 4; bay++) {
        const x0 = bay * cell;
        const y0 = floor * cell;
        const wx = x0 + cell * style.padX;
        const wy = y0 + cell * style.padTop;
        const ww = cell * (1 - style.padX * 2);
        const wh = cell * style.winH;
        dctx.fillStyle = style.frame;
        dctx.fillRect(wx - 4, wy - 4, ww + 8, wh + 8);
        const glass = dctx.createLinearGradient(wx, wy, wx + ww * 0.6, wy + wh);
        glass.addColorStop(0, "#d7ecf5");
        glass.addColorStop(0.45, "#86afc8");
        glass.addColorStop(1, "#3a5a74");
        dctx.fillStyle = glass;
        dctx.fillRect(wx, wy, ww, wh);
        dctx.fillStyle = "rgba(255,255,255,0.28)";
        dctx.beginPath();
        dctx.moveTo(wx + ww * 0.15, wy + wh);
        dctx.lineTo(wx + ww * 0.42, wy);
        dctx.lineTo(wx + ww * 0.56, wy);
        dctx.lineTo(wx + ww * 0.29, wy + wh);
        dctx.closePath();
        dctx.fill();
        dctx.fillStyle = style.frame;
        dctx.fillRect(wx + ww / 2 - 1.5, wy, 3, wh);
        dctx.fillStyle = style.sill;
        dctx.fillRect(x0, wy + wh + 4, cell, 6);
        if (rand() < style.lit) {
          const warm = gctx.createLinearGradient(wx, wy, wx, wy + wh);
          warm.addColorStop(0, rand() < 0.25 ? "#fff1d0" : "#ffd28a");
          warm.addColorStop(1, "#ff9b45");
          gctx.fillStyle = warm;
          gctx.fillRect(wx, wy, ww, wh);
          gctx.fillStyle = "rgba(0,0,0,0.35)";
          gctx.fillRect(wx, wy, ww, wh * rand() * 0.35);
          gctx.fillStyle = "#000000";
          gctx.fillRect(wx + ww / 2 - 1.5, wy, 3, wh);
        }
      }
    }
    return { map: finishTexture(day, true), emissiveMap: finishTexture(glow, true) };
  }

  const concreteTex = paintConcreteTexture();
  const marbleTex = paintMarbleTexture();
  const corrugatedTex = paintCorrugatedTexture();
  const doorSlatTex = paintDoorSlatTexture();
  const hazardStripeTex = paintHazardStripeTexture();
  const hazardPadTex = paintHazardPadTexture();
  const crateTex = paintCrateTexture();
  const screenTexA = paintScreenTexture(0);
  const screenTexB = paintScreenTexture(1);
  const waterTex = paintWaterTexture();
  const lightPoolTex = paintLightPoolTexture();
  const facadeTextures = {};
  for (const key of Object.keys(FACADE_STYLES)) {
    facadeTextures[key] = paintFacadeTextures(FACADE_STYLES[key]);
  }

  /* Shared materials */
  const matConcrete = new THREE.MeshStandardMaterial({ map: concreteTex, roughness: 0.82, metalness: 0.02 });
  const matMarble = new THREE.MeshStandardMaterial({ map: marbleTex, roughness: 0.35, metalness: 0.05 });
  const matWhite = new THREE.MeshStandardMaterial({ color: 0xf4f1ea, roughness: 0.55, metalness: 0.05 });
  const matSteel = new THREE.MeshStandardMaterial({ color: 0x8a96a3, roughness: 0.35, metalness: 0.75 });
  const matChrome = new THREE.MeshStandardMaterial({ color: 0xe5e9ee, roughness: 0.15, metalness: 1.0 });
  const matDarkMetal = new THREE.MeshStandardMaterial({ color: 0x2b313a, roughness: 0.5, metalness: 0.6 });
  const matRubber = new THREE.MeshStandardMaterial({ color: 0x15181c, roughness: 0.9 });
  const matGlass = new THREE.MeshPhysicalMaterial({
    color: 0xbfe3f0, roughness: 0.04, metalness: 0.1, clearcoat: 1, transparent: true, opacity: 0.3, depthWrite: false,
  });
  const matTealGlass = new THREE.MeshPhysicalMaterial({
    color: 0x5eead4, roughness: 0.08, metalness: 0.1, clearcoat: 1, transparent: true, opacity: 0.38, depthWrite: false,
  });
  const matSafetyOrange = new THREE.MeshStandardMaterial({ color: 0xf26b1d, roughness: 0.42, metalness: 0.2 });
  const matRobotYellow = new THREE.MeshStandardMaterial({ color: 0xf5b301, roughness: 0.38, metalness: 0.25 });
  const matTeal = new THREE.MeshStandardMaterial({ color: 0x0f766e, roughness: 0.4, metalness: 0.45 });
  const matWood = new THREE.MeshStandardMaterial({ color: 0xc89b62, roughness: 0.85 });
  const matCorrugated = new THREE.MeshStandardMaterial({ map: corrugatedTex, bumpMap: corrugatedTex, bumpScale: 1.5, roughness: 0.45, metalness: 0.55 });
  const matDoorSlats = new THREE.MeshStandardMaterial({ map: doorSlatTex, bumpMap: doorSlatTex, roughness: 0.55, metalness: 0.4 });
  const matHazard = new THREE.MeshStandardMaterial({ map: hazardStripeTex, roughness: 0.6 });
  const matScreenA = new THREE.MeshBasicMaterial({ map: screenTexA });
  const matScreenB = new THREE.MeshBasicMaterial({ map: screenTexB });
  const matRedLight = new THREE.MeshStandardMaterial({ color: 0xef4444, emissive: 0xef4444, emissiveIntensity: 1.2 });
  const matHeadlight = new THREE.MeshStandardMaterial({ color: 0xfff7d6, emissive: 0xfff1c2, emissiveIntensity: 0.8 });

  const coreGlowMat = new THREE.MeshStandardMaterial({ color: 0x38bdf8, emissive: 0x0ea5e9, emissiveIntensity: 1.4 });
  coreGlowMat.userData.noHover = true;
  const conduitMat = new THREE.MeshStandardMaterial({ color: 0x67e8f9, emissive: 0x06b6d4, emissiveIntensity: 0.6 });

  /* Every facade material is tracked so night mode can light its windows. */
  const windowMats = [];
  let windowGlow = 0;

  function makeFacadeMaterial(styleKey, faceWidth, faceHeight) {
    const source = facadeTextures[styleKey];
    const map = source.map.clone();
    const emissiveMap = source.emissiveMap.clone();
    map.repeat.set(faceWidth / 4.8, faceHeight / 4.0);
    emissiveMap.repeat.set(faceWidth / 4.8, faceHeight / 4.0);
    map.needsUpdate = true;
    emissiveMap.needsUpdate = true;
    const mat = new THREE.MeshStandardMaterial({
      map, emissiveMap, emissive: 0xffb469, emissiveIntensity: windowGlow, roughness: 0.42, metalness: 0.15,
    });
    windowMats.push(mat);
    return mat;
  }

  /* BoxGeometry face order: +x, -x, +y, -y, +z, -z. */
  function makeFacadeBoxMaterials(styleKey, w, h, d, roofMat) {
    const sideX = makeFacadeMaterial(styleKey, d, h);
    const sideZ = makeFacadeMaterial(styleKey, w, h);
    return [sideX, sideX, roofMat, matDarkMetal, sideZ, sideZ];
  }

  function addBox(w, h, d, mat, x, y, z, parent) {
    const mesh = new THREE.Mesh(new THREE.BoxGeometry(w, h, d), mat);
    mesh.position.set(x, y, z);
    parent.add(mesh);
    return mesh;
  }

  function addCylinder(radiusTop, radiusBottom, h, segments, mat, x, y, z, parent) {
    const mesh = new THREE.Mesh(new THREE.CylinderGeometry(radiusTop, radiusBottom, h, segments), mat);
    mesh.position.set(x, y, z);
    parent.add(mesh);
    return mesh;
  }

  /* Ground canvas: 64 px per world unit, canvas top row is world z = -14. */
  function groundPx(x) {
    return (x + ISLAND_W / 2) * GROUND_PX_PER_UNIT;
  }
  function groundPz(z) {
    return (z + ISLAND_D / 2) * GROUND_PX_PER_UNIT;
  }

  function paintGroundTexture() {
    const S = GROUND_PX_PER_UNIT;
    const c = makeCanvas(ISLAND_W * S, ISLAND_D * S);
    const ctx = c.getContext("2d");

    /* Plaza tiles with a small shade change per tile. */
    for (let i = 0; i < ISLAND_W; i++) {
      for (let j = 0; j < ISLAND_D; j++) {
        const light = 79 + rand() * 4;
        ctx.fillStyle = `hsl(36, 14%, ${light}%)`;
        ctx.fillRect(i * S, j * S, S, S);
      }
    }
    sprinkleNoise(ctx, c.width, c.height, 26000, ["rgba(120,105,85,0.12)", "rgba(255,255,255,0.22)"], 2);
    ctx.strokeStyle = "rgba(118,104,86,0.32)";
    ctx.lineWidth = 2;
    for (let i = 0; i <= ISLAND_W * 2; i++) {
      ctx.beginPath();
      ctx.moveTo(i * S / 2, 0);
      ctx.lineTo(i * S / 2, c.height);
      ctx.stroke();
    }
    for (let j = 0; j <= ISLAND_D * 2; j++) {
      ctx.beginPath();
      ctx.moveTo(0, j * S / 2);
      ctx.lineTo(c.width, j * S / 2);
      ctx.stroke();
    }

    /* Lawns with a stone curb. */
    for (const [x0, z0, x1, z1] of LAWNS) {
      const px = groundPx(x0);
      const pz = groundPz(z0);
      const pw = (x1 - x0) * S;
      const ph = (z1 - z0) * S;
      ctx.fillStyle = "#eae4d8";
      ctx.fillRect(px - 6, pz - 6, pw + 12, ph + 12);
      ctx.fillStyle = "#86a85c";
      ctx.fillRect(px, pz, pw, ph);
      ctx.save();
      ctx.beginPath();
      ctx.rect(px, pz, pw, ph);
      ctx.clip();
      for (let k = 0; k < pw * ph / 40; k++) {
        ctx.fillStyle = rand() < 0.5 ? "rgba(70,110,40,0.35)" : "rgba(170,200,110,0.35)";
        ctx.fillRect(px + rand() * pw, pz + rand() * ph, 2, 3);
      }
      ctx.restore();
    }

    /* Ring service road with curbs and a dashed center line. */
    const roadInset = 1.2;
    const roadW = 1.6 * S;
    const rx = groundPx(-ISLAND_W / 2 + roadInset);
    const rz = groundPz(-ISLAND_D / 2 + roadInset);
    const rw = (ISLAND_W - roadInset * 2) * S;
    const rh = (ISLAND_D - roadInset * 2) * S;
    ctx.strokeStyle = "#e9e3d7";
    ctx.lineWidth = roadW + 14;
    ctx.strokeRect(rx, rz, rw, rh);
    ctx.strokeStyle = "#4b5059";
    ctx.lineWidth = roadW;
    ctx.strokeRect(rx, rz, rw, rh);
    ctx.strokeStyle = "rgba(255,255,255,0.06)";
    ctx.lineWidth = roadW - 20;
    ctx.strokeRect(rx, rz, rw, rh);
    ctx.setLineDash([44, 34]);
    ctx.strokeStyle = "#f4f1e8";
    ctx.lineWidth = 5;
    ctx.strokeRect(rx, rz, rw, rh);
    ctx.setLineDash([]);

    /* Painted conveyor safety lane. */
    const laneX0 = groundPx(BELT_START_X - 0.3);
    const laneX1 = groundPx(BELT_END_X);
    ctx.fillStyle = "rgba(60,66,74,0.18)";
    ctx.fillRect(laneX0, groundPz(BELT_Z - 0.95), laneX1 - laneX0, 1.9 * S);
    ctx.fillStyle = "#f2c230";
    ctx.fillRect(laneX0, groundPz(BELT_Z - 0.95), laneX1 - laneX0, 7);
    ctx.fillRect(laneX0, groundPz(BELT_Z + 0.95) - 7, laneX1 - laneX0, 7);

    /* Dashed forklift lane where the bypass shortcut runs. */
    ctx.setLineDash([30, 24]);
    ctx.strokeStyle = "rgba(242,194,48,0.85)";
    ctx.lineWidth = 5;
    ctx.beginPath();
    ctx.moveTo(groundPx(-7), groundPz(BYPASS_Z));
    ctx.lineTo(groundPx(7), groundPz(BYPASS_Z));
    ctx.stroke();
    ctx.setLineDash([]);

    /* Keep-out line around the robot cell. */
    const robot = BUILDINGS.brakes.pos;
    ctx.strokeStyle = "#f2c230";
    ctx.lineWidth = 8;
    ctx.strokeRect(groundPx(robot[0] - 3.45), groundPz(robot[2] - 3.45), 6.9 * S, 6.9 * S);

    /* Plaza ring around the power core. */
    const core = BUILDINGS.procnto.pos;
    ctx.strokeStyle = "rgba(255,255,255,0.7)";
    ctx.lineWidth = 10;
    ctx.beginPath();
    ctx.arc(groundPx(core[0]), groundPz(core[2]), 4.05 * S, 0, Math.PI * 2);
    ctx.stroke();

    /* Van parking stalls next to the Packing Bay. */
    ctx.strokeStyle = "#f4f1e8";
    ctx.lineWidth = 5;
    for (let i = 0; i <= 2; i++) {
      const x = groundPx(10.6 + i * 1.5);
      ctx.beginPath();
      ctx.moveTo(x, groundPz(9.5));
      ctx.lineTo(x, groundPz(11.5));
      ctx.stroke();
    }
    return finishTexture(c, true);
  }

  /* Water, stepped island tiers, and the campus ground. */
  const waterMat = new THREE.MeshStandardMaterial({ map: waterTex, color: 0x7fb7c2, roughness: 0.22, metalness: 0.1 });
  const water = new THREE.Mesh(new THREE.PlaneGeometry(320, 320), waterMat);
  water.rotation.x = -Math.PI / 2;
  water.position.y = -0.9;
  water.receiveShadow = true;
  scene.add(water);

  const matSand = new THREE.MeshStandardMaterial({ color: 0xe3d2ab, roughness: 0.95 });
  const matRock = new THREE.MeshStandardMaterial({ color: 0x9a8c78, roughness: 0.95 });
  const matGrassTier = new THREE.MeshStandardMaterial({ color: 0x8fb065, roughness: 0.95 });
  const matIslandWall = new THREE.MeshStandardMaterial({ map: concreteTex, color: 0xd9d0c0, roughness: 0.9 });

  const tierSand = new THREE.Mesh(
    new THREE.BoxGeometry(ISLAND_W + 3.4, 0.6, ISLAND_D + 3.4),
    [matRock, matRock, matSand, matRock, matRock, matRock]
  );
  tierSand.position.y = -0.95;
  tierSand.receiveShadow = true;
  scene.add(tierSand);

  const tierGrass = new THREE.Mesh(
    new THREE.BoxGeometry(ISLAND_W + 1.6, 0.5, ISLAND_D + 1.6),
    [matRock, matRock, matGrassTier, matRock, matRock, matRock]
  );
  tierGrass.position.y = -0.55;
  tierGrass.receiveShadow = true;
  tierGrass.castShadow = true;
  scene.add(tierGrass);

  const islandWall = new THREE.Mesh(new THREE.BoxGeometry(ISLAND_W, 0.5, ISLAND_D), matIslandWall);
  islandWall.position.y = -0.25;
  islandWall.receiveShadow = true;
  islandWall.castShadow = true;
  scene.add(islandWall);

  const groundMat = new THREE.MeshStandardMaterial({ map: paintGroundTexture(), roughness: 0.88 });
  const ground = new THREE.Mesh(new THREE.PlaneGeometry(ISLAND_W, ISLAND_D), groundMat);
  ground.rotation.x = -Math.PI / 2;
  ground.position.y = 0.002;
  ground.receiveShadow = true;
  scene.add(ground);

  /* Clickable building registry */
  const pickables = [];
  const buildingMeshes = {};
  function tagBuilding(group, key) {
    buildingMeshes[key] = [];
    group.traverse((obj) => {
      if (!obj.isMesh) {
        return;
      }
      const mat = Array.isArray(obj.material) ? obj.material[0] : obj.material;
      obj.castShadow = !mat.transparent && !mat.isMeshBasicMaterial;
      obj.receiveShadow = true;
      obj.userData.buildingKey = key;
      pickables.push(obj);
      buildingMeshes[key].push(obj);
    });
    scene.add(group);
  }

  /* Raised roller conveyor along z = BELT_Z. */
  const conveyorGroup = new THREE.Group();
  {
    const len = BELT_END_X - BELT_START_X;
    const midX = (BELT_START_X + BELT_END_X) / 2;
    for (const side of [-0.64, 0.64]) {
      addBox(len, 0.18, 0.08, matSteel, midX, BELT_TOP - 0.06, BELT_Z + side, conveyorGroup);
      addBox(len, 0.04, 0.12, matSafetyOrange, midX, BELT_TOP + 0.05, BELT_Z + side, conveyorGroup);
    }
    const rollerSpacing = 0.22;
    const rollerCount = Math.floor(len / rollerSpacing);
    const rollers = new THREE.InstancedMesh(new THREE.CylinderGeometry(0.07, 0.07, 1.18, 12), matChrome, rollerCount);
    const rollerMatrix = new THREE.Matrix4();
    const rollerQuat = new THREE.Quaternion().setFromAxisAngle(new THREE.Vector3(1, 0, 0), Math.PI / 2);
    for (let i = 0; i < rollerCount; i++) {
      rollerMatrix.compose(
        new THREE.Vector3(BELT_START_X + 0.12 + i * rollerSpacing, BELT_TOP - 0.07, BELT_Z),
        rollerQuat,
        new THREE.Vector3(1, 1, 1)
      );
      rollers.setMatrixAt(i, rollerMatrix);
    }
    rollers.castShadow = true;
    rollers.receiveShadow = true;
    conveyorGroup.add(rollers);
    const legCount = Math.ceil(len / 1.6);
    for (let i = 0; i <= legCount; i++) {
      const lx = BELT_START_X + 0.2 + (i / legCount) * (len - 0.4);
      for (const side of [-0.56, 0.56]) {
        addBox(0.08, BELT_TOP - 0.12, 0.08, matDarkMetal, lx, (BELT_TOP - 0.12) / 2, BELT_Z + side, conveyorGroup);
        addBox(0.2, 0.03, 0.2, matDarkMetal, lx, 0.015, BELT_Z + side, conveyorGroup);
      }
      addBox(0.05, 0.05, 1.1, matDarkMetal, lx, 0.32, BELT_Z, conveyorGroup);
    }
    addBox(0.5, 0.36, 0.4, matTeal, BELT_START_X + 0.8, 0.55, BELT_Z - 0.85, conveyorGroup);
    const motorCap = addCylinder(0.14, 0.14, 0.16, 16, matDarkMetal, BELT_START_X + 0.8, 0.55, BELT_Z - 0.6, conveyorGroup);
    motorCap.rotation.x = Math.PI / 2;
    conveyorGroup.traverse((obj) => {
      if (obj.isMesh) {
        obj.castShadow = true;
        obj.receiveShadow = true;
      }
    });
    scene.add(conveyorGroup);
  }

  /* 1. Factory Power Core (procnto, center) */
  const procntoGroup = new THREE.Group();
  procntoGroup.position.set(...BUILDINGS.procnto.pos);
  const coreRings = [];
  {
    const steps = [[3.6, 0.15], [3.15, 0.15], [2.7, 0.15]];
    let y = 0;
    for (const [radius, h] of steps) {
      addCylinder(radius, radius, h, 64, matMarble, 0, y + h / 2, 0, procntoGroup);
      y += h;
    }
    const inlay = new THREE.Mesh(new THREE.RingGeometry(2.42, 2.55, 64), coreGlowMat);
    inlay.rotation.x = -Math.PI / 2;
    inlay.position.y = y + 0.004;
    procntoGroup.add(inlay);
    for (let i = 0; i < 12; i++) {
      const a = (i / 12) * Math.PI * 2;
      const spoke = addBox(0.5, 0.012, 0.06, coreGlowMat, Math.cos(a) * 2.9, 0.302, Math.sin(a) * 2.9, procntoGroup);
      spoke.rotation.y = -a;
    }
    const drumBase = y;
    addCylinder(2.16, 2.16, 0.14, 64, matDarkMetal, 0, drumBase + 0.07, 0, procntoGroup);
    const drum = new THREE.Mesh(new THREE.CylinderGeometry(2.1, 2.1, 1.1, 64, 1, true), matGlass);
    drum.position.y = drumBase + 0.69;
    procntoGroup.add(drum);
    addCylinder(2.18, 2.18, 0.1, 64, matWhite, 0, drumBase + 1.27, 0, procntoGroup);
    for (let i = 0; i < 16; i++) {
      const a = (i / 16) * Math.PI * 2;
      addBox(0.06, 1.12, 0.06, matWhite, Math.cos(a) * 2.1, drumBase + 0.7, Math.sin(a) * 2.1, procntoGroup);
    }
    const domeY = drumBase + 1.32;
    const dome = new THREE.Mesh(new THREE.SphereGeometry(2.1, 48, 24, 0, Math.PI * 2, 0, Math.PI / 2), matGlass);
    dome.position.y = domeY;
    procntoGroup.add(dome);
    for (let i = 0; i < 4; i++) {
      const rib = new THREE.Mesh(new THREE.TorusGeometry(2.1, 0.035, 6, 40, Math.PI), matWhite);
      rib.position.y = domeY;
      rib.rotation.y = (i * Math.PI) / 4;
      procntoGroup.add(rib);
    }
    addCylinder(0.32, 0.4, 0.16, 24, matWhite, 0, domeY + 2.1, 0, procntoGroup);
    addCylinder(0.03, 0.03, 0.7, 8, matSteel, 0, domeY + 2.5, 0, procntoGroup);
    const spireTip = new THREE.Mesh(new THREE.SphereGeometry(0.09, 12, 12), coreGlowMat);
    spireTip.position.y = domeY + 2.88;
    procntoGroup.add(spireTip);

    /* Microkernel core inside the atrium. */
    addCylinder(0.6, 0.75, 0.4, 32, matDarkMetal, 0, drumBase + 0.2, 0, procntoGroup);
    addCylinder(0.2, 0.2, 1.9, 24, coreGlowMat, 0, drumBase + 1.35, 0, procntoGroup);
    const coreOrb = new THREE.Mesh(new THREE.SphereGeometry(0.36, 24, 16), coreGlowMat);
    coreOrb.position.y = drumBase + 1.65;
    procntoGroup.add(coreOrb);
    const ringSizes = [0.7, 0.95, 1.2];
    for (let i = 0; i < ringSizes.length; i++) {
      const ring = new THREE.Mesh(new THREE.TorusGeometry(ringSizes[i], 0.035, 8, 64), coreGlowMat);
      ring.position.y = drumBase + 1.65;
      ring.rotation.x = Math.PI / 2 + i * 0.5;
      procntoGroup.add(ring);
      coreRings.push(ring);
    }
  }
  tagBuilding(procntoGroup, "procnto");

  /* 2. Assembly Line Feed (west): sawtooth factory hall */
  const clientGroup = new THREE.Group();
  clientGroup.position.set(...BUILDINGS.client.pos);
  {
    const W = 6;
    const D = 5.5;
    const wallH = 2.0;
    const base = 0.15;
    addBox(W + 0.4, base, D + 0.4, matConcrete, 0, base / 2, 0, clientGroup);
    addBox(W, wallH, D, makeFacadeBoxMaterials("industrial", W, wallH, D, matDarkMetal), 0, base + wallH / 2, 0, clientGroup);
    addBox(W + 0.1, 0.14, D + 0.1, matSafetyOrange, 0, base + wallH - 0.05, 0, clientGroup);

    /* Four sawtooth roof bays; the clerestory glass faces +z (toward the viewer). */
    const teeth = 4;
    const toothD = D / teeth;
    const rise = 0.9;
    const roofY = base + wallH + 0.02;
    const clerestoryMat = makeFacadeMaterial("clerestory", W, 1.2);
    for (let i = 0; i < teeth; i++) {
      const z0 = -D / 2 + i * toothD;
      const shape = new THREE.Shape();
      shape.moveTo(0, 0);
      shape.lineTo(toothD, 0);
      shape.lineTo(toothD, rise);
      shape.closePath();
      const geo = new THREE.ExtrudeGeometry(shape, { depth: W, bevelEnabled: false });
      geo.rotateY(-Math.PI / 2);
      geo.translate(W / 2, roofY, z0);
      const tooth = new THREE.Mesh(geo, [matConcrete, matCorrugated]);
      clientGroup.add(tooth);
      addBox(W - 0.2, rise - 0.12, 0.04, clerestoryMat, 0, roofY + rise / 2, z0 + toothD + 0.025, clientGroup);
      addBox(W + 0.04, 0.07, 0.1, matDarkMetal, 0, roofY + rise, z0 + toothD, clientGroup);
    }

    /* Chimney stack with red and white bands. */
    addCylinder(0.2, 0.26, 2.4, 20, matWhite, -2.4, roofY + 1.2, -2.0, clientGroup);
    for (const by of [0.9, 1.6, 2.25]) {
      addCylinder(0.235, 0.235, 0.16, 20, matRedLight, -2.4, roofY + by, -2.0, clientGroup);
    }

    /* Loading bay on the +x face where the conveyor leaves the hall. */
    const doorZ = BELT_Z - BUILDINGS.client.pos[2];
    addBox(0.05, 1.5, 1.7, matDoorSlats, W / 2 + 0.03, base + 0.75, doorZ, clientGroup);
    addBox(0.16, 0.14, 2.0, matDarkMetal, W / 2 + 0.08, base + 1.57, doorZ, clientGroup);
    for (const s of [-0.92, 0.92]) {
      addBox(0.16, 1.6, 0.12, matDarkMetal, W / 2 + 0.08, base + 0.8, doorZ + s, clientGroup);
    }
    addBox(1.7, 0.1, 2.8, matWhite, W / 2 + 0.85, base + 2.0, doorZ, clientGroup);
    addBox(1.72, 0.05, 2.82, matSafetyOrange, W / 2 + 0.85, base + 1.93, doorZ, clientGroup);
    for (const s of [-1.2, 1.2]) {
      const strut = addBox(0.05, 1.0, 0.05, matDarkMetal, W / 2 + 0.6, base + 1.62, doorZ + s, clientGroup);
      strut.rotation.z = 0.95;
    }
    addBox(0.06, 0.12, 2.4, matHazard, W / 2 + 0.03, base + 0.06, doorZ, clientGroup);

    /* Personnel door and dock bumpers on the +z face. */
    addBox(0.9, 1.3, 0.05, matDarkMetal, 1.4, base + 0.65, D / 2 + 0.03, clientGroup);
    addBox(1.2, 0.08, 0.6, matWhite, 1.4, base + 1.45, D / 2 + 0.3, clientGroup);

    /* Stacked wooden pallets beside the hall. */
    function buildPallet(x, y, z, parent) {
      for (const s of [-0.42, 0, 0.42]) {
        addBox(1.0, 0.08, 0.14, matWood, x, y + 0.04, z + s, parent);
      }
      for (let k = 0; k < 6; k++) {
        addBox(0.14, 0.03, 1.0, matWood, x - 0.42 + k * 0.168, y + 0.095, z, parent);
      }
    }
    const pallets = [[3.9, -3.1, 4], [5.15, -3.1, 2], [3.9, -1.95, 3]];
    for (const [px, pz, count] of pallets) {
      for (let k = 0; k < count; k++) {
        buildPallet(px, k * 0.11, pz, clientGroup);
      }
    }
    const crateOnPallet = addBox(0.6, 0.55, 0.6, new THREE.MeshStandardMaterial({ map: crateTex, color: 0xd8b37a, roughness: 0.7 }), 5.15, 0.22 + 0.275, -3.1, clientGroup);
    crateOnPallet.rotation.y = 0.2;
  }
  tagBuilding(clientGroup, "client");

  /* 3. eBPF QC Inspection Gate (Core 1, south) spanning the conveyor */
  const bpfdGroup = new THREE.Group();
  bpfdGroup.position.set(...BUILDINGS.bpfd.pos);
  const laserCurtainMat = new THREE.MeshBasicMaterial({
    color: 0x22e39b, transparent: true, opacity: 0.38, side: THREE.DoubleSide, blending: THREE.AdditiveBlending, depthWrite: false,
  });
  const laserPivot = new THREE.Group();
  const laserBeam = new THREE.Mesh(new THREE.PlaneGeometry(1.2, 1.6), laserCurtainMat);
  const laserLine = new THREE.Mesh(new THREE.BoxGeometry(0.05, 0.02, 1.18), laserCurtainMat);
  const diverterPivot = new THREE.Group();
  const ledMats = [];
  {
    const halfX = 1.4;
    const halfZ = 1.75;
    const topY = 3.0;
    addBox(3.4, 0.1, 4.0, matConcrete, 0, 0.05, 0, bpfdGroup);
    addBox(3.44, 0.04, 4.04, matTeal, 0, 0.1, 0, bpfdGroup);
    for (const sx of [-halfX, halfX]) {
      for (const sz of [-halfZ, halfZ]) {
        addBox(0.2, topY, 0.2, matTeal, sx, topY / 2, sz, bpfdGroup);
        addBox(0.36, 0.06, 0.36, matDarkMetal, sx, 0.13, sz, bpfdGroup);
      }
    }
    /* Glass walls on both long sides with teal mullions. */
    for (const sz of [-halfZ, halfZ]) {
      addBox(halfX * 2 - 0.2, 2.3, 0.04, matTealGlass, 0, 1.4, sz, bpfdGroup);
      for (const mx of [-0.66, 0, 0.66]) {
        addBox(0.05, 2.3, 0.07, matTeal, mx, 1.4, sz, bpfdGroup);
      }
      addBox(halfX * 2, 0.08, 0.09, matTeal, 0, 2.55, sz, bpfdGroup);
    }
    /* Structural truss gantry. */
    function addTrussAlongZ(x, z0, z1, yBottom, yTop, panels) {
      const len = z1 - z0;
      const h = yTop - yBottom;
      addBox(0.1, 0.1, len, matSteel, x, yBottom, (z0 + z1) / 2, bpfdGroup);
      addBox(0.1, 0.1, len, matSteel, x, yTop, (z0 + z1) / 2, bpfdGroup);
      const step = len / panels;
      for (let i = 0; i <= panels; i++) {
        addBox(0.06, h, 0.06, matSteel, x, (yBottom + yTop) / 2, z0 + i * step, bpfdGroup);
      }
      for (let i = 0; i < panels; i++) {
        const diag = addBox(0.05, Math.hypot(step, h), 0.05, matSteel, x, (yBottom + yTop) / 2, z0 + (i + 0.5) * step, bpfdGroup);
        diag.rotation.x = (i % 2 === 0 ? 1 : -1) * Math.atan2(step, h);
      }
    }
    addTrussAlongZ(-halfX, -halfZ - 0.1, halfZ + 0.1, topY, topY + 0.55, 6);
    addTrussAlongZ(halfX, -halfZ - 0.1, halfZ + 0.1, topY, topY + 0.55, 6);
    for (const cz of [-halfZ, -0.6, 0.6, halfZ]) {
      addBox(halfX * 2, 0.08, 0.08, matSteel, 0, topY, cz, bpfdGroup);
      addBox(halfX * 2, 0.08, 0.08, matSteel, 0, topY + 0.55, cz, bpfdGroup);
    }
    addBox(3.6, 0.06, 4.2, matTealGlass, 0, topY + 0.63, 0, bpfdGroup);

    /* Scanner head with a glowing lens and the sweeping laser fan. */
    addBox(0.8, 0.32, 1.5, matDarkMetal, 0, topY - 0.22, 0, bpfdGroup);
    addBox(0.84, 0.06, 1.54, matTeal, 0, topY - 0.04, 0, bpfdGroup);
    const lensMat = new THREE.MeshStandardMaterial({ color: 0x22e39b, emissive: 0x10b981, emissiveIntensity: 1.6 });
    lensMat.userData.noHover = true;
    addBox(0.5, 0.04, 1.3, lensMat, 0, topY - 0.4, 0, bpfdGroup);
    const scanHeight = topY - 0.42 - BELT_TOP;
    laserBeam.geometry.translate(0, -0.8, 0);
    const beamPositions = laserBeam.geometry.attributes.position;
    for (let i = 0; i < beamPositions.count; i++) {
      if (beamPositions.getY(i) > -0.01) {
        beamPositions.setX(i, beamPositions.getX(i) * 0.15);
      }
    }
    laserBeam.geometry.rotateY(Math.PI / 2);
    laserBeam.scale.y = scanHeight / 1.6;
    laserPivot.position.set(0, topY - 0.42, 0);
    laserPivot.add(laserBeam);
    bpfdGroup.add(laserPivot);
    laserLine.position.set(0, BELT_TOP + 0.01, 0);
    bpfdGroup.add(laserLine);

    /* Two Core 1 worker racks inside the pavilion. */
    const rackLedMat = new THREE.MeshStandardMaterial({ color: 0x2dd4bf, emissive: 0x14b8a6, emissiveIntensity: 1.2 });
    rackLedMat.userData.noHover = true;
    for (const rz of [-1.32, 1.32]) {
      addBox(0.55, 1.7, 0.34, matDarkMetal, -1.0, 0.97, rz, bpfdGroup);
      for (let k = 0; k < 5; k++) {
        addBox(0.04, 0.05, 0.26, rackLedMat, -0.71, 0.4 + k * 0.3, rz, bpfdGroup);
      }
    }

    /* Mechanical reject diverter arm on the north rail. */
    diverterPivot.position.set(0.85, BELT_TOP + 0.16, -0.74);
    addCylinder(0.1, 0.12, BELT_TOP + 0.3, 16, matDarkMetal, 0.85, (BELT_TOP + 0.3) / 2, -0.74, bpfdGroup);
    addBox(0.3, 0.26, 0.3, matTeal, 0.85, BELT_TOP + 0.4, -0.74, bpfdGroup);
    const paddle = new THREE.Mesh(new THREE.BoxGeometry(1.05, 0.3, 0.08), matHazard);
    paddle.position.set(-0.55, 0, 0.04);
    diverterPivot.add(paddle);
    const paddleArm = new THREE.Mesh(new THREE.BoxGeometry(0.18, 0.08, 0.16), matDarkMetal);
    paddleArm.position.set(-0.05, 0.12, 0);
    diverterPivot.add(paddleArm);
    bpfdGroup.add(diverterPivot);

    /* Orange reject chute down to the scrap bin. */
    const chuteStart = new THREE.Vector3(0, BELT_TOP - 0.03, 0.85);
    const chuteEnd = new THREE.Vector3(0, 0.6, 3.75);
    const run = chuteEnd.z - chuteStart.z;
    const drop = chuteStart.y - chuteEnd.y;
    const chuteLen = Math.hypot(run, drop);
    const chute = new THREE.Group();
    chute.position.set(0, (chuteStart.y + chuteEnd.y) / 2, (chuteStart.z + chuteEnd.z) / 2);
    chute.rotation.x = Math.atan2(drop, run);
    addBox(0.9, 0.05, chuteLen, matSafetyOrange, 0, 0, 0, chute);
    for (const s of [-0.47, 0.47]) {
      addBox(0.05, 0.28, chuteLen, matSafetyOrange, s, 0.12, 0, chute);
    }
    bpfdGroup.add(chute);
    for (const [lz, lh] of [[1.6, 0.85], [3.1, 0.62]]) {
      addBox(0.06, lh, 0.06, matDarkMetal, -0.38, lh / 2, lz, bpfdGroup);
      addBox(0.06, lh, 0.06, matDarkMetal, 0.38, lh / 2, lz, bpfdGroup);
    }
    const binZ = 4.45;
    addBox(1.5, 0.06, 1.3, matDarkMetal, 0, 0.03, binZ, bpfdGroup);
    for (const s of [-0.72, 0.72]) {
      addBox(0.06, 0.6, 1.3, matDarkMetal, s, 0.3, binZ, bpfdGroup);
    }
    for (const s of [-0.62, 0.62]) {
      addBox(1.5, 0.6, 0.06, matDarkMetal, 0, 0.3, binZ + s, bpfdGroup);
    }
    addBox(1.52, 0.14, 0.07, matHazard, 0, 0.46, binZ + 0.64, bpfdGroup);
    addBox(0.07, 0.14, 1.32, matHazard, 0.74, 0.46, binZ, bpfdGroup);
    const scrapMat = new THREE.MeshStandardMaterial({ map: crateTex, color: 0xd9822b, roughness: 0.7 });
    for (let k = 0; k < 4; k++) {
      const scrap = addBox(0.42, 0.36, 0.42, scrapMat, -0.35 + (k % 2) * 0.6, 0.26 + Math.floor(k / 2) * 0.12, binZ - 0.25 + Math.floor(k / 2) * 0.45, bpfdGroup);
      scrap.rotation.set(rand() * 0.6, rand() * 3, rand() * 0.6);
    }

    /* Segmented 10-LED CPU budget column. */
    const ledX = -1.95;
    const ledZ = 1.55;
    addBox(0.34, 2.55, 0.34, matDarkMetal, ledX, 1.28, ledZ, bpfdGroup);
    addBox(0.5, 0.08, 0.5, matTeal, ledX, 2.6, ledZ, bpfdGroup);
    for (let i = 0; i < 10; i++) {
      const mat = new THREE.MeshStandardMaterial({ color: 0x1f2937, emissive: 0x000000, roughness: 0.3 });
      mat.userData.noHover = true;
      ledMats.push(mat);
      addBox(0.4, 0.16, 0.4, mat, ledX, 0.38 + i * 0.215, ledZ, bpfdGroup);
    }
  }
  tagBuilding(bpfdGroup, "bpfd");

  /* 4. Packing Bay + QNX secpol security fence (east) */
  const driverGroup = new THREE.Group();
  driverGroup.position.set(...BUILDINGS.driver.pos);
  const fenceMat = new THREE.MeshStandardMaterial({ color: 0x38bdf8, emissive: 0x0ea5e9, emissiveIntensity: 1.5 });
  fenceMat.userData.noHover = true;
  const fenceGlowMat = new THREE.MeshBasicMaterial({
    color: 0x38bdf8, transparent: true, opacity: 0.18, side: THREE.DoubleSide, blending: THREE.AdditiveBlending, depthWrite: false,
  });
  {
    const W = 3.6;
    const D = 3.8;
    const H = 2.2;
    const base = 0.15;
    addBox(W + 0.5, base, D + 0.5, matConcrete, 0, base / 2, 0, driverGroup);
    addBox(W, H, D, makeFacadeBoxMaterials("warehouse", W, H, D, matCorrugated), 0, base + H / 2, 0, driverGroup);
    const roofTop = base + H;
    addBox(W + 0.12, 0.2, 0.12, matWhite, 0, roofTop + 0.06, D / 2, driverGroup);
    addBox(W + 0.12, 0.2, 0.12, matWhite, 0, roofTop + 0.06, -D / 2, driverGroup);
    addBox(0.12, 0.2, D + 0.12, matWhite, W / 2, roofTop + 0.06, 0, driverGroup);
    addBox(0.12, 0.2, D + 0.12, matWhite, -W / 2, roofTop + 0.06, 0, driverGroup);

    /* Recessed roll-up bay doors on the -x face, one for the conveyor. */
    const beltLocalZ = BELT_Z - BUILDINGS.driver.pos[2];
    for (const dz of [-0.95, beltLocalZ]) {
      addBox(0.04, 1.45, 1.25, matDoorSlats, -W / 2 - 0.02, base + 0.72, dz, driverGroup);
      addBox(0.2, 0.16, 1.55, matDarkMetal, -W / 2 - 0.1, base + 1.53, dz, driverGroup);
      for (const s of [-0.7, 0.7]) {
        addBox(0.2, 1.6, 0.14, matDarkMetal, -W / 2 - 0.1, base + 0.8, dz + s, driverGroup);
      }
      addBox(0.12, 0.3, 0.12, matRubber, -W / 2 - 0.14, base + 0.3, dz - 0.5, driverGroup);
      addBox(0.12, 0.3, 0.12, matRubber, -W / 2 - 0.14, base + 0.3, dz + 0.5, driverGroup);
    }
    for (const bz of [-1.75, 0.1]) {
      addCylinder(0.07, 0.07, 0.7, 12, matRobotYellow, -W / 2 - 0.55, 0.35, bz, driverGroup);
    }

    /* Rooftop HVAC units and skylights. */
    for (const [hx, hz] of [[-0.8, -0.9], [0.7, 0.8]]) {
      addBox(0.95, 0.45, 0.7, matWhite, hx, roofTop + 0.23, hz, driverGroup);
      addCylinder(0.24, 0.24, 0.06, 20, matDarkMetal, hx - 0.18, roofTop + 0.48, hz, driverGroup);
      addCylinder(0.24, 0.24, 0.06, 20, matDarkMetal, hx + 0.22, roofTop + 0.48, hz, driverGroup);
      addBox(0.2, 0.2, 0.5, matSteel, hx, roofTop + 0.12, hz + 0.55, driverGroup);
    }
    addBox(0.8, 0.12, 0.8, matGlass, 0.9, roofTop + 0.08, -1.0, driverGroup);

    /* Miniature delivery van on the parking pad. */
    const van = new THREE.Group();
    van.position.set(1.8, 0, 5.45);
    addBox(1.3, 0.85, 0.9, matWhite, -0.25, 0.62, 0, van);
    addBox(0.55, 0.6, 0.86, matWhite, 0.66, 0.5, 0, van);
    addBox(1.32, 0.1, 0.92, matTeal, -0.25, 0.55, 0, van);
    const windshield = addBox(0.05, 0.3, 0.76, matGlass, 0.95, 0.64, 0, van);
    windshield.rotation.z = -0.3;
    addBox(0.05, 0.08, 0.14, matHeadlight, 0.95, 0.38, 0.3, van);
    addBox(0.05, 0.08, 0.14, matHeadlight, 0.95, 0.38, -0.3, van);
    for (const [wx, wz] of [[-0.55, 0.45], [-0.55, -0.45], [0.55, 0.45], [0.55, -0.45]]) {
      const wheel = addCylinder(0.18, 0.18, 0.12, 16, matRubber, wx, 0.18, wz, van);
      wheel.rotation.x = Math.PI / 2;
    }
    driverGroup.add(van);

    /* Six-pylon secpol energy fence; a flat edge faces the conveyor. */
    const fenceRadius = 3.6;
    const corners = [];
    for (let i = 0; i < 6; i++) {
      const a = Math.PI / 6 + (i * Math.PI) / 3;
      corners.push([Math.cos(a) * fenceRadius, Math.sin(a) * fenceRadius]);
    }
    for (let i = 0; i < 6; i++) {
      const [x1, z1] = corners[i];
      const [x2, z2] = corners[(i + 1) % 6];
      addCylinder(0.2, 0.26, 0.2, 16, matDarkMetal, x1, 0.1, z1, driverGroup);
      addCylinder(0.09, 0.12, 2.35, 12, matDarkMetal, x1, 1.37, z1, driverGroup);
      const emitter = new THREE.Mesh(new THREE.TorusGeometry(0.15, 0.03, 8, 20), fenceMat);
      emitter.rotation.x = Math.PI / 2;
      emitter.position.set(x1, 1.8, z1);
      driverGroup.add(emitter);
      const cap = new THREE.Mesh(new THREE.SphereGeometry(0.15, 16, 12), fenceMat);
      cap.position.set(x1, 2.62, z1);
      driverGroup.add(cap);
      const segLen = Math.hypot(x2 - x1, z2 - z1);
      const angle = -Math.atan2(z2 - z1, x2 - x1);
      for (const ry of [1.55, 2.25]) {
        const rail = new THREE.Mesh(new THREE.CylinderGeometry(0.028, 0.028, segLen, 8), fenceMat);
        rail.rotation.set(0, angle, Math.PI / 2);
        rail.position.set((x1 + x2) / 2, ry, (z1 + z2) / 2);
        driverGroup.add(rail);
      }
      const panel = new THREE.Mesh(new THREE.PlaneGeometry(segLen, 0.7), fenceGlowMat);
      panel.rotation.y = angle;
      panel.position.set((x1 + x2) / 2, 1.9, (z1 + z2) / 2);
      driverGroup.add(panel);
    }
  }
  tagBuilding(driverGroup, "driver");

  /* 5. Fast Safety Robot Arm Cell (Core 0, north) */
  const brakeGroup = new THREE.Group();
  brakeGroup.position.set(...BUILDINGS.brakes.pos);
  const armTurret = new THREE.Group();
  const armShoulder = new THREE.Group();
  const armElbow = new THREE.Group();
  const armWrist = new THREE.Group();
  const fingerLeft = new THREE.Mesh(new THREE.BoxGeometry(0.06, 0.32, 0.12), matDarkMetal);
  const fingerRight = new THREE.Mesh(new THREE.BoxGeometry(0.06, 0.32, 0.12), matDarkMetal);
  const pistonRod = new THREE.Mesh(new THREE.CylinderGeometry(0.05, 0.05, 1, 10), matChrome);
  const pistonBarrel = new THREE.Mesh(new THREE.CylinderGeometry(0.1, 0.1, 1, 14), matDarkMetal);
  const pistonAnchor = new THREE.Vector3(0, 0.42, 0.72);
  const pistonBoomPoint = new THREE.Vector3(0, 0.95, 0.22);
  const brakeBeaconMat = new THREE.MeshStandardMaterial({ color: 0x10b981, emissive: 0x10b981, emissiveIntensity: 1.4 });
  brakeBeaconMat.userData.noHover = true;
  const pulseRingMat = new THREE.MeshBasicMaterial({ color: 0x10b981, transparent: true, opacity: 0.7, side: THREE.DoubleSide, depthWrite: false });
  const pulseRing = new THREE.Mesh(new THREE.RingGeometry(1.5, 1.7, 48), pulseRingMat);
  {
    addBox(6, 0.12, 6, matDarkMetal, 0, 0.06, 0, brakeGroup);
    const padTop = new THREE.Mesh(new THREE.PlaneGeometry(6, 6), new THREE.MeshStandardMaterial({ map: hazardPadTex, roughness: 0.7, metalness: 0.2 }));
    padTop.rotation.x = -Math.PI / 2;
    padTop.position.y = 0.122;
    brakeGroup.add(padTop);
    for (const sx of [-2.8, 2.8]) {
      for (const sz of [-2.8, 2.8]) {
        addCylinder(0.09, 0.09, 0.9, 12, matRobotYellow, sx, 0.57, sz, brakeGroup);
        addCylinder(0.095, 0.095, 0.12, 12, matRubber, sx, 0.75, sz, brakeGroup);
      }
    }
    /* Controller cabinet with a status screen. */
    addBox(0.7, 1.2, 0.5, matWhite, 2.3, 0.72, 2.25, brakeGroup);
    addBox(0.4, 0.28, 0.02, matScreenA, 2.3, 1.0, 2.51, brakeGroup);

    addCylinder(1.15, 1.22, 0.22, 48, matSteel, 0, 0.23, 0, brakeGroup);
    for (let i = 0; i < 10; i++) {
      const a = (i / 10) * Math.PI * 2;
      addCylinder(0.05, 0.05, 0.06, 8, matChrome, Math.cos(a) * 1.02, 0.37, Math.sin(a) * 1.02, brakeGroup);
    }
    addCylinder(0.78, 0.86, 0.4, 32, matRobotYellow, 0, 0.54, 0, brakeGroup);
    pulseRing.rotation.x = -Math.PI / 2;
    pulseRing.position.y = 0.14;
    brakeGroup.add(pulseRing);

    armTurret.position.y = 0.74;
    addCylinder(0.62, 0.68, 0.5, 32, matRobotYellow, 0, 0.25, 0, armTurret);
    addBox(0.3, 0.2, 0.3, matDarkMetal, 0, 0.42, 0.66, armTurret);
    for (const s of [-0.37, 0.37]) {
      addBox(0.14, 0.75, 0.62, matRobotYellow, s, 0.78, 0, armTurret);
    }
    const beacon = new THREE.Mesh(new THREE.SphereGeometry(0.13, 16, 12), brakeBeaconMat);
    beacon.position.set(0, 0.62, -0.5);
    armTurret.add(beacon);

    armShoulder.position.set(0, 0.88, 0);
    const shoulderJoint = addCylinder(0.29, 0.29, 0.86, 24, matDarkMetal, 0, 0, 0, armShoulder);
    shoulderJoint.rotation.z = Math.PI / 2;
    addBox(0.36, 2.0, 0.42, matRobotYellow, 0, 1.0, 0, armShoulder);
    addBox(0.38, 1.2, 0.08, matDarkMetal, 0, 1.0, -0.22, armShoulder);
    armTurret.add(armShoulder);

    armElbow.position.set(0, 2.0, 0);
    const elbowJoint = addCylinder(0.24, 0.24, 0.6, 20, matDarkMetal, 0, 0, 0, armElbow);
    elbowJoint.rotation.z = Math.PI / 2;
    addBox(0.3, 0.3, 1.7, matRobotYellow, 0, 0, 0.85, armElbow);
    const counterweight = addCylinder(0.2, 0.2, 0.36, 16, matDarkMetal, 0, 0, -0.32, armElbow);
    counterweight.rotation.x = Math.PI / 2;
    armShoulder.add(armElbow);

    armWrist.position.set(0, 0, 1.75);
    const wristJoint = addCylinder(0.15, 0.15, 0.36, 16, matDarkMetal, 0, 0, 0, armWrist);
    wristJoint.rotation.z = Math.PI / 2;
    addBox(0.42, 0.14, 0.22, matSteel, 0, -0.2, 0, armWrist);
    fingerLeft.position.set(-0.12, -0.42, 0);
    fingerRight.position.set(0.12, -0.42, 0);
    armWrist.add(fingerLeft);
    armWrist.add(fingerRight);
    armElbow.add(armWrist);

    armTurret.add(pistonBarrel);
    armTurret.add(pistonRod);
    brakeGroup.add(armTurret);

    /* Two parts bins at the arm reach. */
    for (const [bx, bz] of [[-2.2, 1.9], [1.9, -2.2]]) {
      addBox(0.8, 0.35, 0.8, matTeal, bx, 0.3, bz, brakeGroup);
      addBox(0.66, 0.05, 0.66, new THREE.MeshStandardMaterial({ map: crateTex, color: 0x86efac }), bx, 0.46, bz, brakeGroup);
    }
  }
  tagBuilding(brakeGroup, "brakes");

  /* 6. Control Room Alert Tower (/dev/shmem, north-east) */
  const shmemGroup = new THREE.Group();
  shmemGroup.position.set(...BUILDINGS.shmem.pos);
  const alertBeaconMat = new THREE.MeshStandardMaterial({ color: 0x8b5cf6, emissive: 0x8b5cf6, emissiveIntensity: 1.2 });
  alertBeaconMat.userData.noHover = true;
  const radarGroup = new THREE.Group();
  const alertBeacon = new THREE.Mesh(new THREE.CylinderGeometry(0.16, 0.16, 0.3, 20), alertBeaconMat);
  {
    addBox(3.2, 0.2, 3.2, matConcrete, 0, 0.1, 0, shmemGroup);
    const shaftH = 4.3;
    addBox(1.5, shaftH, 1.5, makeFacadeBoxMaterials("tower", 1.5, shaftH, 1.5, matDarkMetal), 0, 0.2 + shaftH / 2, 0, shmemGroup);
    addBox(0.7, 1.0, 0.04, matDarkMetal, 0, 0.7, 0.77, shmemGroup);
    addBox(1.1, 0.06, 0.5, matWhite, 0, 1.25, 0.95, shmemGroup);

    const room = new THREE.Group();
    room.position.set(0.45, 4.5, 0.45);
    addBox(3.6, 0.22, 3.6, matWhite, 0, 0, 0, room);
    addBox(3.62, 0.06, 3.62, matTeal, 0, -0.1, 0, room);
    addBox(3.4, 1.4, 3.4, matGlass, 0, 0.81, 0, room);
    for (let i = 0; i <= 4; i++) {
      const p = -1.7 + i * 0.85;
      addBox(0.05, 1.4, 0.05, matDarkMetal, p, 0.81, 1.7, room);
      addBox(0.05, 1.4, 0.05, matDarkMetal, p, 0.81, -1.7, room);
      addBox(0.05, 1.4, 0.05, matDarkMetal, 1.7, 0.81, p, room);
      addBox(0.05, 1.4, 0.05, matDarkMetal, -1.7, 0.81, p, room);
    }
    addBox(3.9, 0.2, 3.9, matWhite, 0, 1.62, 0, room);
    addBox(3.92, 0.05, 3.92, matDarkMetal, 0, 1.5, 0, room);

    /* Telemetry screens and consoles inside, facing the viewer. */
    addBox(2.4, 0.42, 0.5, matDarkMetal, 0, 0.32, -1.2, room);
    addBox(0.5, 0.42, 2.0, matDarkMetal, -1.2, 0.32, 0.1, room);
    for (const sx of [-0.8, 0, 0.8]) {
      const screen = addBox(0.7, 0.45, 0.03, sx === 0 ? matScreenB : matScreenA, sx, 0.95, -1.45, room);
      screen.rotation.x = -0.08;
    }
    for (const sz of [-0.5, 0.4]) {
      const screen = addBox(0.03, 0.45, 0.7, sz < 0 ? matScreenB : matScreenA, -1.45, 0.95, sz, room);
      screen.rotation.z = 0.08;
    }

    /* Cantilever struts under the overhang. */
    const strutX = addBox(0.1, 1.9, 0.1, matSteel, 0.85, -0.75, 0, room);
    strutX.rotation.z = -0.6;
    const strutZ = addBox(0.1, 1.9, 0.1, matSteel, 0, -0.75, 0.85, room);
    strutZ.rotation.x = 0.6;

    /* Rooftop catwalk railing. */
    const railY = 1.72;
    for (let i = 0; i <= 6; i++) {
      const p = -1.85 + i * (3.7 / 6);
      for (const [px, pz] of [[p, 1.85], [p, -1.85], [1.85, p], [-1.85, p]]) {
        addBox(0.04, 0.5, 0.04, matSteel, px, railY + 0.25, pz, room);
      }
    }
    for (const ry of [0.25, 0.5]) {
      addBox(3.74, 0.04, 0.04, matSteel, 0, railY + ry, 1.85, room);
      addBox(3.74, 0.04, 0.04, matSteel, 0, railY + ry, -1.85, room);
      addBox(0.04, 0.04, 3.74, matSteel, 1.85, railY + ry, 0, room);
      addBox(0.04, 0.04, 3.74, matSteel, -1.85, railY + ry, 0, room);
    }
    addBox(0.6, 0.3, 0.6, matDarkMetal, 0.6, railY + 0.15, -0.9, room);

    /* Rotating radar dish. */
    addCylinder(0.08, 0.12, 0.7, 12, matSteel, -1.1, railY + 0.35, -1.1, room);
    radarGroup.position.set(-1.1, railY + 0.75, -1.1);
    const dishMat = new THREE.MeshStandardMaterial({ color: 0xf1f5f9, roughness: 0.4, metalness: 0.3, side: THREE.DoubleSide });
    const dish = new THREE.Mesh(new THREE.SphereGeometry(0.55, 24, 12, 0, Math.PI * 2, 0, 0.95), dishMat);
    dish.rotation.x = -Math.PI / 2 - 0.35;
    dish.position.z = 0.3;
    radarGroup.add(dish);
    const feed = addCylinder(0.025, 0.025, 0.55, 8, matDarkMetal, 0, 0.1, -0.05, radarGroup);
    feed.rotation.x = Math.PI / 2 - 0.35;
    addBox(0.2, 0.18, 0.2, matDarkMetal, 0, 0, 0, radarGroup);
    room.add(radarGroup);

    /* Pulsing alert beacon and antenna mast. */
    addCylinder(0.05, 0.05, 0.2, 8, matSteel, 1.5, railY + 0.1, 1.5, room);
    alertBeacon.position.set(1.5, railY + 0.33, 1.5);
    room.add(alertBeacon);
    const cage = new THREE.Mesh(new THREE.TorusGeometry(0.18, 0.015, 6, 20), matSteel);
    cage.rotation.x = Math.PI / 2;
    cage.position.set(1.5, railY + 0.33, 1.5);
    room.add(cage);
    addCylinder(0.02, 0.03, 1.6, 8, matSteel, -1.5, railY + 0.8, 1.2, room);
    const antennaTip = new THREE.Mesh(new THREE.SphereGeometry(0.05, 10, 8), matRedLight);
    antennaTip.position.set(-1.5, railY + 1.62, 1.2);
    room.add(antennaTip);

    shmemGroup.add(room);
  }
  tagBuilding(shmemGroup, "shmem");

  /* Glowing message conduits from the core to every station. */
  const coreCenter = new THREE.Vector3(...BUILDINGS.procnto.pos);
  const conduitEnds = [
    new THREE.Vector3(-7.3, 0, 3.0),
    new THREE.Vector3(0, 0, 4.0),
    new THREE.Vector3(6.9, 0, 3.0),
    new THREE.Vector3(-3.5, 0, -4.5),
    new THREE.Vector3(6.4, 0, -5.9),
  ];
  const conduitRuns = [];
  for (const end of conduitEnds) {
    const dir = new THREE.Vector3().subVectors(end, coreCenter).setY(0).normalize();
    const start = coreCenter.clone().addScaledVector(dir, 3.65);
    const len = start.distanceTo(end);
    const strip = new THREE.Mesh(new THREE.BoxGeometry(len, 0.03, 0.14), conduitMat);
    strip.position.set((start.x + end.x) / 2, 0.016, (start.z + end.z) / 2);
    strip.rotation.y = -Math.atan2(end.z - start.z, end.x - start.x);
    scene.add(strip);
    conduitRuns.push([start.clone().setY(0.1), end.clone().setY(0.1)]);
  }

  /* Landscaped campus: trees, hedges, planters, street lamps. */
  const landscape = new THREE.Group();
  const trunkMat = new THREE.MeshStandardMaterial({ color: 0x8a6a4a, roughness: 0.9, flatShading: true });
  const leafMats = [0x6f9a4a, 0x5d8a3e, 0x87ad58, 0x4f7d3a].map((hex) => new THREE.MeshStandardMaterial({ color: hex, roughness: 0.85, flatShading: true }));
  const hedgeMat = new THREE.MeshStandardMaterial({ color: 0x4f7f3c, roughness: 0.9, flatShading: true });
  const coneGeo = new THREE.ConeGeometry(1, 1, 7);
  const icoGeo = new THREE.IcosahedronGeometry(1, 0);
  const trunkGeo = new THREE.CylinderGeometry(0.08, 0.12, 0.6, 6);

  function plantTree(x, z, scale, kind) {
    const tree = new THREE.Group();
    tree.position.set(x, 0, z);
    const trunk = new THREE.Mesh(trunkGeo, trunkMat);
    trunk.position.y = 0.3;
    tree.add(trunk);
    const leafMat = leafMats[Math.floor(rand() * leafMats.length)];
    if (kind === 0) {
      const layers = [[0.62, 0.8, 0.85], [0.5, 0.7, 1.3], [0.34, 0.6, 1.72]];
      for (const [r, h, y] of layers) {
        const cone = new THREE.Mesh(coneGeo, leafMat);
        cone.scale.set(r, h, r);
        cone.position.y = y;
        tree.add(cone);
      }
    } else {
      const blobs = [[0, 1.15, 0, 0.6], [0.32, 0.95, 0.1, 0.38], [-0.25, 1.0, -0.2, 0.4]];
      for (const [bx, by, bz, r] of blobs) {
        const blob = new THREE.Mesh(icoGeo, leafMat);
        blob.scale.setScalar(r);
        blob.position.set(bx, by, bz);
        blob.rotation.set(rand() * 3, rand() * 3, 0);
        tree.add(blob);
      }
    }
    tree.scale.setScalar(scale);
    tree.rotation.y = rand() * Math.PI * 2;
    landscape.add(tree);
  }

  for (const [x0, z0, x1, z1] of LAWNS) {
    const area = (x1 - x0) * (z1 - z0);
    const target = Math.max(2, Math.round(area / 5));
    const placed = [];
    let attempts = 0;
    while (placed.length < target && attempts < 200) {
      attempts += 1;
      const x = x0 + 0.6 + rand() * (x1 - x0 - 1.2);
      const z = z0 + 0.6 + rand() * (z1 - z0 - 1.2);
      let tooClose = false;
      for (const [px, pz] of placed) {
        if (Math.hypot(px - x, pz - z) < 1.3) {
          tooClose = true;
        }
      }
      if (tooClose) {
        continue;
      }
      placed.push([x, z]);
      plantTree(x, z, 0.85 + rand() * 0.5, rand() < 0.5 ? 0 : 1);
    }
    const hedgeLen = x1 - x0 - 0.4;
    addBox(hedgeLen, 0.38, 0.36, hedgeMat, (x0 + x1) / 2, 0.19, z1 - 0.25, landscape);
  }

  /* Plaza planters around the power core. */
  const flowerMats = [0xf472b6, 0xfbbf24, 0xf8fafc].map((hex) => new THREE.MeshStandardMaterial({ color: hex, roughness: 0.6 }));
  const flowerGeo = new THREE.SphereGeometry(0.07, 6, 5);
  for (const a of [0, Math.PI, -Math.PI / 2 - 0.25]) {
    const px = coreCenter.x + Math.cos(a) * 4.6;
    const pz = coreCenter.z + Math.sin(a) * 4.6;
    addBox(1.1, 0.4, 1.1, matConcrete, px, 0.2, pz, landscape);
    addBox(0.95, 0.18, 0.95, hedgeMat, px, 0.48, pz, landscape);
    for (let k = 0; k < 9; k++) {
      const flower = new THREE.Mesh(flowerGeo, flowerMats[k % 3]);
      flower.position.set(px - 0.36 + rand() * 0.72, 0.6, pz - 0.36 + rand() * 0.72);
      landscape.add(flower);
    }
  }

  /* Street lamps with glowing globes and fake light pools on the ground. */
  const lampGlobeMat = new THREE.MeshStandardMaterial({ color: 0xfff3d6, emissive: 0xffc46b, emissiveIntensity: 0.2 });
  const lampPoolMat = new THREE.MeshBasicMaterial({ map: lightPoolTex, transparent: true, opacity: 0, blending: THREE.AdditiveBlending, depthWrite: false });
  const lampPoleGeo = new THREE.CylinderGeometry(0.04, 0.06, 1.8, 8);
  const lampGlobeGeo = new THREE.SphereGeometry(0.15, 14, 10);
  const lampPoolGeo = new THREE.PlaneGeometry(2.8, 2.8);
  function placeLamp(x, z) {
    const pole = new THREE.Mesh(lampPoleGeo, matDarkMetal);
    pole.position.set(x, 0.9, z);
    landscape.add(pole);
    const globe = new THREE.Mesh(lampGlobeGeo, lampGlobeMat);
    globe.position.set(x, 1.88, z);
    landscape.add(globe);
    const pool = new THREE.Mesh(lampPoolGeo, lampPoolMat);
    pool.rotation.x = -Math.PI / 2;
    pool.position.set(x, 0.02, z);
    pool.renderOrder = 1;
    scene.add(pool);
  }
  for (let x = -12; x <= 12; x += 6) {
    placeLamp(x, -13.75);
    placeLamp(x, 13.75);
  }
  for (let z = -9; z <= 9; z += 6) {
    placeLamp(-15.75, z);
    placeLamp(15.75, z);
  }
  for (const a of [Math.PI / 2 - 0.9, Math.PI / 2 + 0.9, -Math.PI / 2 + 0.9, -Math.PI / 2 - 0.9]) {
    placeLamp(coreCenter.x + Math.cos(a) * 3.95, coreCenter.z + Math.sin(a) * 3.95);
  }

  landscape.traverse((obj) => {
    if (obj.isMesh) {
      obj.castShadow = true;
      obj.receiveShadow = true;
    }
  });
  scene.add(landscape);

  /* Moving crates, message orbs, and shockwave rings. */
  const movers = [];
  const crateGeo = new THREE.BoxGeometry(0.56, 0.54, 0.56);
  const orbGeo = new THREE.SphereGeometry(0.2, 16, 12);
  const pulseGeo = new THREE.SphereGeometry(0.09, 10, 8);

  function launchMover(mesh, points, speed, onEnd) {
    mesh.position.copy(points[0]);
    scene.add(mesh);
    movers.push({ mesh, points, seg: 0, t: 0, speed, onEnd });
  }

  function spawnCrate(points, colorHex, speed, onEnd) {
    const mat = new THREE.MeshStandardMaterial({ map: crateTex, color: colorHex, emissive: colorHex, emissiveIntensity: 0.16, roughness: 0.6 });
    const mesh = new THREE.Mesh(crateGeo, mat);
    mesh.castShadow = true;
    launchMover(mesh, points, speed, onEnd);
  }

  function spawnOrb(points, colorHex, speed, onEnd, geometry) {
    const mat = new THREE.MeshBasicMaterial({ color: colorHex });
    const mesh = new THREE.Mesh(geometry || orbGeo, mat);
    launchMover(mesh, points, speed, onEnd);
  }

  const waves = [];
  function spawnShockwave(x, y, z, colorHex) {
    const mat = new THREE.MeshBasicMaterial({ color: colorHex, transparent: true, opacity: 0.85, side: THREE.DoubleSide, depthWrite: false });
    const mesh = new THREE.Mesh(new THREE.RingGeometry(0.45, 0.9, 32), mat);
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
  let zoomGoal = null;

  function flyToBuilding(key) {
    const b = BUILDINGS[key];
    if (!b) { return; }
    camTargetGoal = new THREE.Vector3(b.pos[0], 1.2, b.pos[2]);
    zoomGoal = 1.9;
    if (callbacks.onSelectBuilding) { callbacks.onSelectBuilding(key, b); }
  }

  function paintLighting() {
    const t = THEMES[state.theme];
    let background = t.background;
    let hemiSky = t.hemiSky;
    let hemiGround = t.hemiGround;
    let sunColor = t.sunColor;
    let sunIntensity = t.sunIntensity;
    windowGlow = t.windowGlow;
    let lampGlow = t.lampGlow;
    if (state.linuxPanic) {
      background = 0x2a0a0c;
      hemiSky = 0xb04040;
      hemiGround = 0x1a0505;
      sunColor = 0xff6b6b;
      sunIntensity = 0.7;
      windowGlow = 0;
      lampGlow = 0;
    }
    scene.background = new THREE.Color(background);
    waterMat.color.setHex(state.linuxPanic ? 0x3a1216 : t.water);
    hemiLight.color.setHex(hemiSky);
    hemiLight.groundColor.setHex(hemiGround);
    hemiLight.intensity = t.hemiIntensity;
    sunLight.color.setHex(sunColor);
    sunLight.intensity = sunIntensity;
    sunLight.position.set(t.sunPos[0], t.sunPos[1], t.sunPos[2]);
    scene.environmentIntensity = t.envIntensity;
    renderer.toneMappingExposure = t.exposure;
    for (const mat of windowMats) {
      mat.emissiveIntensity = windowGlow;
    }
    lampGlobeMat.emissiveIntensity = lampGlow;
    lampPoolMat.opacity = state.linuxPanic ? 0 : t.lampPool;
    conduitMat.emissiveIntensity = t.conduitGlow;
  }

  function applyTheme(mode) {
    state.theme = mode === "night" ? "night" : "day";
    paintLighting();
  }
  applyTheme("day");

  function emitLog(msg, tone) {
    if (callbacks.onLog) { callbacks.onLog(msg, tone || "ok", state.stats); }
  }

  let beaconFlashTimer = 0;
  function flashAlertBeacon(colorHex) {
    alertBeaconMat.color.setHex(colorHex);
    alertBeaconMat.emissive.setHex(colorHex);
    clearTimeout(beaconFlashTimer);
    beaconFlashTimer = setTimeout(() => {
      alertBeaconMat.color.setHex(0x8b5cf6);
      alertBeaconMat.emissive.setHex(0x8b5cf6);
    }, 900);
  }

  let laserFlashTimer = 0;
  function flashLaser(colorHex) {
    laserCurtainMat.color.setHex(colorHex);
    clearTimeout(laserFlashTimer);
    laserFlashTimer = setTimeout(() => laserCurtainMat.color.setHex(0x22e39b), 550);
  }

  const beltStart = new THREE.Vector3(BELT_START_X, CRATE_Y, BELT_Z);
  const beltGate = new THREE.Vector3(BUILDINGS.bpfd.pos[0], CRATE_Y, BELT_Z);
  const beltEnd = new THREE.Vector3(BELT_END_X, CRATE_Y, BELT_Z);
  let diverterKick = 0;

  /* Public Factory Actions */
  function triggerSafeFrame() {
    if (state.linuxPanic) { emitLog("Linux kernel panicked! Click Restore QNX 8.0 first.", "err"); return; }
    spawnCrate([beltStart, beltGate, beltEnd], 0x22c55e, 3.6, () => {
      state.stats.passed += 1;
      emitLog("Good part (0x100, val 500) passed QC in +6.22 us.", "ok");
    });
  }

  function triggerUnsafeSpike() {
    if (state.linuxPanic) { emitLog("Linux kernel panicked! Click Restore QNX 8.0 first.", "err"); return; }
    spawnCrate([beltStart, beltGate], 0xf59e0b, 3.8, () => {
      state.stats.dropped += 1;
      flashLaser(0xf59e0b);
      diverterKick = 1;
      spawnShockwave(beltGate.x, 0.16, BELT_Z, 0xf59e0b);
      /* The diverter arm kicks the defective crate down the orange reject chute into the scrap bin. */
      const gx = beltGate.x;
      spawnCrate(
        [
          beltGate.clone(),
          new THREE.Vector3(gx, CRATE_Y - 0.02, BELT_Z + 0.9),
          new THREE.Vector3(gx, 0.88, BELT_Z + 3.7),
          new THREE.Vector3(gx, 0.42, BELT_Z + 4.4),
        ],
        0xf59e0b, 2.8
      );
      /* Fire a live alert orb to the Control Room beacon. */
      spawnOrb(
        [new THREE.Vector3(gx, 3.9, BELT_Z), new THREE.Vector3(5, 7.6, 0), ALERT_BEACON_WORLD.clone()],
        0xf59e0b, 9, () => flashAlertBeacon(0xf59e0b)
      );
      emitLog("Bad part (0x900, val 9999) rejected at QC (errno 13).", "warn");
    });
  }

  function triggerBypassAttack() {
    if (state.linuxPanic) { emitLog("Linux kernel panicked! Click Restore QNX 8.0 first.", "err"); return; }
    const fenceHit = new THREE.Vector3(7.1, 0.27, BYPASS_Z);
    spawnCrate([new THREE.Vector3(-7.0, 0.27, BYPASS_Z), fenceHit], 0xef4444, 5.5, () => {
      state.stats.eperm += 1;
      fenceMat.color.setHex(0xef4444);
      fenceMat.emissive.setHex(0xef4444);
      fenceGlowMat.color.setHex(0xef4444);
      setTimeout(() => {
        fenceMat.color.setHex(0x38bdf8);
        fenceMat.emissive.setHex(0x0ea5e9);
        fenceGlowMat.color.setHex(0x38bdf8);
      }, 650);
      spawnShockwave(fenceHit.x, 0.16, fenceHit.z, 0xef4444);
      spawnCrate([fenceHit.clone(), new THREE.Vector3(-6.5, 0.27, BYPASS_Z)], 0xef4444, 8);
      flashAlertBeacon(0xef4444);
      emitLog("Direct open of /dev/priv/sensor0 blocked by QNX secpol (EPERM).", "err");
    });
  }

  function triggerChaosEio() {
    if (state.linuxPanic) { emitLog("Linux kernel panicked! Click Restore QNX 8.0 first.", "err"); return; }
    spawnCrate([beltStart, beltGate], 0xa855f7, 3.8, () => {
      state.stats.eio += 1;
      flashLaser(0xa855f7);
      spawnShockwave(beltGate.x, 0.16, BELT_Z, 0xa855f7);
      flashAlertBeacon(0xa855f7);
      emitLog("chaos_fault returned EIO (errno 5) without touching the driver.", "warn");
    });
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
    paintLighting();
    if (state.linuxPanic) {
      brakeBeaconMat.color.setHex(0xef4444);
      brakeBeaconMat.emissive.setHex(0xef4444);
      pulseRingMat.color.setHex(0xef4444);
      emitLog("Linux kernel panic: a ring-0 filter bug stops the whole machine.", "err");
    } else {
      brakeBeaconMat.color.setHex(0x10b981);
      brakeBeaconMat.emissive.setHex(0x10b981);
      pulseRingMat.color.setHex(0x10b981);
      emitLog("QNX 8.0 restored: filter stays in user space; robot arm keeps running.", "ok");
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

  /* Hover highlight: swap in a warm-tinted copy of each material while hovered. */
  const hoverTint = new THREE.Color(0x4a3010);
  const hoverMatCache = new Map();
  const hoverSwaps = [];
  let hoveredKey = null;

  function hoverVersionOf(mat) {
    if (!mat.isMeshStandardMaterial || mat.emissiveMap || mat.userData.noHover) {
      return mat;
    }
    let tinted = hoverMatCache.get(mat);
    if (!tinted) {
      tinted = mat.clone();
      tinted.emissive = mat.emissive.clone().add(hoverTint);
      tinted.emissiveIntensity = Math.max(mat.emissiveIntensity, 1);
      hoverMatCache.set(mat, tinted);
    }
    return tinted;
  }

  function setHoveredBuilding(key) {
    if (key === hoveredKey) {
      return;
    }
    for (const swap of hoverSwaps) {
      swap.mesh.material = swap.original;
    }
    hoverSwaps.length = 0;
    hoveredKey = key;
    canvas.style.cursor = key ? "pointer" : "";
    if (!key) {
      return;
    }
    for (const mesh of buildingMeshes[key]) {
      const original = mesh.material;
      hoverSwaps.push({ mesh, original });
      if (Array.isArray(original)) {
        mesh.material = original.map(hoverVersionOf);
      } else {
        mesh.material = hoverVersionOf(original);
      }
    }
  }

  /* Floating HTML tooltip that follows the cursor. */
  const hoverTip = document.getElementById("city-hover-tip");
  let lastPointerClient = { x: 0, y: 0 };

  function showHoverTip(key) {
    if (!hoverTip) {
      return;
    }
    if (!key) {
      hoverTip.classList.remove("show");
      hoverTip.setAttribute("aria-hidden", "true");
      return;
    }
    const b = BUILDINGS[key];
    hoverTip.querySelector(".tip-name").textContent = b.name;
    hoverTip.querySelector(".tip-role").textContent = b.plain;
    hoverTip.querySelector(".tip-metric").textContent = "QNX 8.0: " + b.metric;
    hoverTip.classList.add("show");
    hoverTip.setAttribute("aria-hidden", "false");
    moveHoverTip();
  }

  function moveHoverTip() {
    if (!hoverTip || !hoveredKey) {
      return;
    }
    const stage = hoverTip.offsetParent || container;
    const rect = stage.getBoundingClientRect();
    let x = lastPointerClient.x - rect.left + 16;
    let y = lastPointerClient.y - rect.top + 18;
    if (x + hoverTip.offsetWidth > rect.width - 8) {
      x = lastPointerClient.x - rect.left - hoverTip.offsetWidth - 16;
    }
    if (y + hoverTip.offsetHeight > rect.height - 8) {
      y = lastPointerClient.y - rect.top - hoverTip.offsetHeight - 14;
    }
    hoverTip.style.transform = `translate(${Math.round(x)}px, ${Math.round(y)}px)`;
  }

  const raycaster = new THREE.Raycaster();
  const pointer = new THREE.Vector2();
  let pointerInside = false;
  let hoverDirty = false;
  let downPos = { x: 0, y: 0 };

  function pickBuildingAt(clientX, clientY) {
    const rect = canvas.getBoundingClientRect();
    pointer.x = ((clientX - rect.left) / rect.width) * 2 - 1;
    pointer.y = -((clientY - rect.top) / rect.height) * 2 + 1;
    raycaster.setFromCamera(pointer, camera);
    const hits = raycaster.intersectObjects(pickables, false);
    return hits.length > 0 ? hits[0].object.userData.buildingKey : null;
  }

  function onPointerMove(e) {
    lastPointerClient = { x: e.clientX, y: e.clientY };
    pointerInside = true;
    if (e.buttons !== 0) {
      setHoveredBuilding(null);
      showHoverTip(null);
      return;
    }
    hoverDirty = true;
    moveHoverTip();
  }
  function onPointerLeave() {
    pointerInside = false;
    setHoveredBuilding(null);
    showHoverTip(null);
  }
  function onPointerDown(e) {
    downPos = { x: e.clientX, y: e.clientY };
  }
  function onPointerUp(e) {
    if (Math.hypot(e.clientX - downPos.x, e.clientY - downPos.y) > 6) { return; }
    const key = pickBuildingAt(e.clientX, e.clientY);
    if (key) {
      flyToBuilding(key);
    }
  }
  canvas.addEventListener("pointermove", onPointerMove);
  canvas.addEventListener("pointerleave", onPointerLeave);
  canvas.addEventListener("pointerdown", onPointerDown);
  canvas.addEventListener("pointerup", onPointerUp);
  controls.addEventListener("change", () => { hoverDirty = true; });

  /* Fit the orthographic frustum so the whole island fits the viewport at zoom 1. */
  function resize() {
    const w = container.clientWidth || window.innerWidth;
    const h = container.clientHeight || 560;
    const aspect = w / h;
    const viewHeight = Math.max(27, 44 / aspect);
    camera.left = (-viewHeight * aspect) / 2;
    camera.right = (viewHeight * aspect) / 2;
    camera.top = viewHeight / 2;
    camera.bottom = -viewHeight / 2;
    camera.updateProjectionMatrix();
    renderer.setSize(w, h, false);
  }
  window.addEventListener("resize", resize);
  resize();

  const UP = new THREE.Vector3(0, 1, 0);
  const tmpBoomPoint = new THREE.Vector3();
  const tmpPistonDir = new THREE.Vector3();
  const tmpTargetDelta = new THREE.Vector3();
  const LED_OFF = new THREE.Color(0x1f2937);
  const LED_BLACK = new THREE.Color(0x000000);
  const ledColor = new THREE.Color();

  let lastTime = performance.now();
  let elapsed = 0;
  let ambientTimer = 0;
  let stressTimer = 0;
  let conduitTimer = 0;
  let conduitIndex = 0;
  let pulsePhase = 0;
  let armPhase = 0;
  let ledLevel = 3;
  let rafId = 0;

  function poseRobotArm() {
    armTurret.rotation.y = Math.sin(armPhase) * 1.15;
    armShoulder.rotation.x = 0.3 + Math.sin(armPhase * 2) * 0.2;
    armElbow.rotation.x = 0.4 + Math.sin(armPhase * 2 + 1.2) * 0.28;
    armWrist.rotation.x = -(armShoulder.rotation.x + armElbow.rotation.x);
    const grip = 0.08 + 0.05 * (1 + Math.sin(armPhase * 4));
    fingerLeft.position.x = -grip;
    fingerRight.position.x = grip;

    tmpBoomPoint.copy(pistonBoomPoint).applyEuler(armShoulder.rotation).add(armShoulder.position);
    tmpPistonDir.subVectors(tmpBoomPoint, pistonAnchor);
    const length = tmpPistonDir.length();
    tmpPistonDir.normalize();
    pistonRod.quaternion.setFromUnitVectors(UP, tmpPistonDir);
    pistonRod.scale.set(1, length, 1);
    pistonRod.position.copy(pistonAnchor).addScaledVector(tmpPistonDir, length / 2);
    pistonBarrel.quaternion.copy(pistonRod.quaternion);
    pistonBarrel.scale.set(1, 0.65, 1);
    pistonBarrel.position.copy(pistonAnchor).addScaledVector(tmpPistonDir, 0.33);
  }
  poseRobotArm();

  function updateLedColumn(dt) {
    let target = 2.6 + Math.sin(elapsed * 1.7) * 0.6;
    let hex = 0x22c55e;
    if (state.stressOn && state.sporadicOn) {
      target = 6;
      hex = 0xf59e0b;
    } else if (state.stressOn) {
      target = 10;
      hex = 0xef4444;
    }
    ledLevel += (target - ledLevel) * Math.min(1, dt * 4);
    const lit = Math.round(ledLevel);
    const overrunBlink = state.stressOn && !state.sporadicOn && Math.sin(elapsed * 18) > 0;
    ledColor.setHex(hex);
    for (let i = 0; i < ledMats.length; i++) {
      const mat = ledMats[i];
      const on = i < lit && !(overrunBlink && i >= 8);
      mat.color.copy(on ? ledColor : LED_OFF);
      mat.emissive.copy(on ? ledColor : LED_BLACK);
      mat.emissiveIntensity = on ? 1.3 : 0;
    }
  }

  function animate(now) {
    rafId = requestAnimationFrame(animate);
    const dt = Math.min(0.05, (now - lastTime) / 1000);
    lastTime = now;
    elapsed += dt;

    if (camTargetGoal) {
      tmpTargetDelta.subVectors(camTargetGoal, controls.target).multiplyScalar(Math.min(1, dt * 4));
      controls.target.add(tmpTargetDelta);
      camera.position.add(tmpTargetDelta);
      camera.zoom += (zoomGoal - camera.zoom) * Math.min(1, dt * 3.5);
      camera.updateProjectionMatrix();
      if (controls.target.distanceTo(camTargetGoal) < 0.05 && Math.abs(camera.zoom - zoomGoal) < 0.02) {
        camTargetGoal = null;
        zoomGoal = null;
      }
      hoverDirty = true;
    }
    controls.update();

    if (pointerInside && hoverDirty) {
      hoverDirty = false;
      const key = pickBuildingAt(lastPointerClient.x, lastPointerClient.y);
      if (key !== hoveredKey) {
        setHoveredBuilding(key);
        showHoverTip(key);
      }
    }

    for (let i = 0; i < coreRings.length; i++) {
      coreRings[i].rotation.z += dt * (0.6 + i * 0.35);
      coreRings[i].rotation.y += dt * (0.25 - i * 0.12);
    }
    radarGroup.rotation.y += dt * 1.4;
    alertBeacon.scale.setScalar(1 + Math.max(0, Math.sin(elapsed * 4)) * 0.18);
    alertBeaconMat.emissiveIntensity = 0.8 + Math.max(0, Math.sin(elapsed * 4)) * 1.4;
    fenceGlowMat.opacity = 0.14 + Math.sin(elapsed * 3) * 0.05;

    const sweep = Math.sin(elapsed * 2.6) * 0.42;
    laserPivot.rotation.z = sweep;
    laserBeam.scale.y = (laserPivot.position.y - BELT_TOP) / 1.6 / Math.cos(sweep);
    laserLine.position.x = Math.tan(sweep) * (laserPivot.position.y - BELT_TOP);

    if (diverterKick > 0) {
      diverterKick = Math.max(0, diverterKick - dt * 2.2);
      diverterPivot.rotation.y = Math.sin((1 - diverterKick) * Math.PI) * 1.05;
    }

    if (!state.linuxPanic) {
      const armSpeed = state.stressOn && !state.sporadicOn ? 0.8 : 2.6;
      armPhase += dt * armSpeed;
      poseRobotArm();
      pulsePhase = (pulsePhase + dt * 1.4) % 1;
      const s = 1 + pulsePhase * 1.6;
      pulseRing.scale.set(s, s, 1);
      pulseRingMat.opacity = (1 - pulsePhase) * 0.75;
    } else {
      pulseRingMat.opacity = 0.2;
    }

    updateLedColumn(dt);

    if (!state.linuxPanic) {
      ambientTimer += dt;
      if (ambientTimer > 2.3) {
        ambientTimer = 0;
        spawnCrate([beltStart, beltGate, beltEnd], 0x22c55e, 3.0);
      }
      conduitTimer += dt;
      if (conduitTimer > 0.55) {
        conduitTimer = 0;
        const [from, to] = conduitRuns[conduitIndex % conduitRuns.length];
        conduitIndex += 1;
        spawnOrb([from, to], 0x67e8f9, 4.5, null, pulseGeo);
      }
      if (state.stressOn) {
        stressTimer += dt;
        const interval = state.sporadicOn ? 0.26 : 0.09;
        if (stressTimer > interval) {
          stressTimer = 0;
          spawnCrate([beltStart, beltGate], state.sporadicOn ? 0xf59e0b : 0xef4444, state.sporadicOn ? 9 : 12);
        }
      }
    }

    for (let i = movers.length - 1; i >= 0; i--) {
      const m = movers[i];
      let a = m.points[m.seg];
      let b = m.points[m.seg + 1];
      m.t += (dt * m.speed) / Math.max(0.001, a.distanceTo(b));
      let finished = false;
      while (m.t >= 1) {
        m.t -= 1;
        m.seg += 1;
        if (m.seg >= m.points.length - 1) {
          finished = true;
          break;
        }
        a = m.points[m.seg];
        b = m.points[m.seg + 1];
      }
      if (finished) {
        scene.remove(m.mesh);
        m.mesh.material.dispose();
        movers.splice(i, 1);
        if (m.onEnd) { m.onEnd(); }
        continue;
      }
      m.mesh.position.lerpVectors(a, b, m.t);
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
    updateStationLabels();
  }

  /* Persistent SimCity-style floating station pills projected from 3D world coords. */
  const labelsLayer = document.createElement("div");
  labelsLayer.className = "city-labels-layer";
  container.appendChild(labelsLayer);
  const labelAnchor = new THREE.Vector3();
  const stationLabelNodes = Object.keys(BUILDINGS).map((key) => {
    const info = BUILDINGS[key];
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "city-station-pill";
    btn.dataset.station = key;
    const dot = document.createElement("span");
    dot.className = "pill-dot";
    dot.style.background = info.dot || "#0ea5e9";
    btn.appendChild(dot);
    btn.appendChild(document.createTextNode(info.label || info.name));
    btn.addEventListener("click", () => {
      flyToBuilding(key);
      if (opts && opts.onSelectBuilding) {
        opts.onSelectBuilding(key, info);
      }
    });
    labelsLayer.appendChild(btn);
    return { key, info, btn };
  });

  function updateStationLabels() {
    const w = container.clientWidth || 1;
    const h = container.clientHeight || 1;
    for (let i = 0; i < stationLabelNodes.length; i++) {
      const item = stationLabelNodes[i];
      const [bx, , bz] = item.info.pos;
      labelAnchor.set(bx, item.info.labelY || 5.0, bz);
      labelAnchor.project(camera);
      if (labelAnchor.z > 1) {
        item.btn.style.opacity = "0";
        item.btn.style.pointerEvents = "none";
        continue;
      }
      const x = (labelAnchor.x * 0.5 + 0.5) * w;
      const y = (-labelAnchor.y * 0.5 + 0.5) * h;
      item.btn.style.opacity = "1";
      item.btn.style.pointerEvents = "auto";
      item.btn.style.transform = `translate3d(${Math.round(x)}px, ${Math.round(y)}px, 0) translate(-50%, -100%)`;
    }
  }
  rafId = requestAnimationFrame(animate);

  function destroy() {
    cancelAnimationFrame(rafId);
    window.removeEventListener("resize", resize);
    canvas.removeEventListener("pointermove", onPointerMove);
    canvas.removeEventListener("pointerleave", onPointerLeave);
    canvas.removeEventListener("pointerdown", onPointerDown);
    canvas.removeEventListener("pointerup", onPointerUp);
    showHoverTip(null);
    if (labelsLayer.parentNode) {
      labelsLayer.parentNode.removeChild(labelsLayer);
    }
    controls.dispose();
    renderer.dispose();
  }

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
    destroy,
  };
}
