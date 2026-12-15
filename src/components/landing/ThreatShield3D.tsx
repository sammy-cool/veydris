"use client";

import React, { useEffect, useRef, useState } from "react";
import { BRAND } from "@/config/brand";

export type HeroTabId = "dast" | "sast" | "sbom";

interface EngineNode {
  id: string;
  label: string;
  tab: HeroTabId;
  xPct: number;
  yPct: number;
}

const ENGINE_NODES: EngineNode[] = [
  { id: "dast", label: "DAST", tab: "dast", xPct: 79, yPct: 14 },
  { id: "sast", label: "SAST", tab: "sast", xPct: 86, yPct: 40 },
  { id: "sbom", label: "SBOM", tab: "sbom", xPct: 84, yPct: 68 },
  { id: "waf", label: "WAF", tab: "sast", xPct: 58, yPct: 88 },
  { id: "bas", label: "BAS", tab: "sbom", xPct: 24, yPct: 81 },
];

interface Vec3 {
  x: number;
  y: number;
  z: number;
}

interface Edge {
  a: number;
  b: number;
}

// Build a real 3D geodesic sphere (subdivided icosahedron) for true 3D depth & hex/tri facets
function buildGeodesicMesh(subdivisions = 2): { vertices: Vec3[]; edges: Edge[] } {
  const t = (1 + Math.sqrt(5)) / 2;
  const rawVerts: Vec3[] = [
    { x: -1, y: t, z: 0 }, { x: 1, y: t, z: 0 }, { x: -1, y: -t, z: 0 }, { x: 1, y: -t, z: 0 },
    { x: 0, y: -1, z: t }, { x: 0, y: 1, z: t }, { x: 0, y: -1, z: -t }, { x: 0, y: 1, z: -t },
    { x: t, y: 0, z: -1 }, { x: t, y: 0, z: 1 }, { x: -t, y: 0, z: -1 }, { x: -t, y: 0, z: 1 },
  ];

  const normalize = (v: Vec3): Vec3 => {
    const len = Math.hypot(v.x, v.y, v.z) || 1;
    return { x: v.x / len, y: v.y / len, z: v.z / len };
  };

  const vertices = rawVerts.map(normalize);
  let faces: [number, number, number][] = [
    [0, 11, 5], [0, 5, 1], [0, 1, 7], [0, 7, 10], [0, 10, 11],
    [1, 5, 9], [5, 11, 4], [11, 10, 2], [10, 7, 6], [7, 1, 8],
    [3, 9, 4], [3, 4, 2], [3, 2, 6], [3, 6, 8], [3, 8, 9],
    [4, 9, 5], [2, 4, 11], [6, 2, 10], [8, 6, 7], [9, 8, 1],
  ];

  const midCache = new Map<string, number>();
  const getMid = (i1: number, i2: number): number => {
    const key = i1 < i2 ? `${i1}_${i2}` : `${i2}_${i1}`;
    const cached = midCache.get(key);
    if (cached !== undefined) return cached;
    const v1 = vertices[i1];
    const v2 = vertices[i2];
    const idx = vertices.length;
    vertices.push(normalize({ x: (v1.x + v2.x) / 2, y: (v1.y + v2.y) / 2, z: (v1.z + v2.z) / 2 }));
    midCache.set(key, idx);
    return idx;
  };

  for (let s = 0; s < subdivisions; s++) {
    const nextFaces: [number, number, number][] = [];
    for (const [a, b, c] of faces) {
      const ab = getMid(a, b);
      const bc = getMid(b, c);
      const ca = getMid(c, a);
      nextFaces.push([a, ab, ca], [b, bc, ab], [c, ca, bc], [ab, bc, ca]);
    }
    faces = nextFaces;
  }

  const edgeSet = new Set<string>();
  const edges: Edge[] = [];
  const addEdge = (a: number, b: number) => {
    const key = a < b ? `${a}_${b}` : `${b}_${a}`;
    if (!edgeSet.has(key)) {
      edgeSet.add(key);
      edges.push({ a, b });
    }
  };
  for (const [a, b, c] of faces) {
    addEdge(a, b);
    addEdge(b, c);
    addEdge(c, a);
  }

  return { vertices, edges };
}

const GEODESIC = buildGeodesicMesh(2);

function rotatePoint(v: Vec3, rx: number, ry: number): Vec3 {
  // Rotate around Y
  const cosY = Math.cos(ry);
  const sinY = Math.sin(ry);
  const x1 = v.x * cosY + v.z * sinY;
  const z1 = -v.x * sinY + v.z * cosY;

  // Rotate around X
  const cosX = Math.cos(rx);
  const sinX = Math.sin(rx);
  const y2 = v.y * cosX - z1 * sinX;
  const z2 = v.y * sinX + z1 * cosX;

  return { x: x1, y: y2, z: z2 };
}

function drawGlowingGeodesicSphere(
  ctx: CanvasRenderingContext2D,
  cx: number,
  cy: number,
  radius: number,
  rx: number,
  ry: number
) {
  // 1. Volumetric 3D sphere shading (inner dark-indigo to bright cyan/violet rim)
  const sphereGrad = ctx.createRadialGradient(cx - 22, cy - 26, 8, cx, cy, radius);
  sphereGrad.addColorStop(0, "rgba(30, 41, 102, 0.35)");
  sphereGrad.addColorStop(0.55, "rgba(79, 70, 229, 0.28)");
  sphereGrad.addColorStop(0.88, "rgba(56, 189, 248, 0.34)");
  sphereGrad.addColorStop(1, "rgba(139, 92, 246, 0.45)");
  ctx.fillStyle = sphereGrad;
  ctx.beginPath();
  ctx.arc(cx, cy, radius, 0, Math.PI * 2);
  ctx.fill();

  // 2. Project all 3D vertices with perspective
  const fov = 340;
  const projected = GEODESIC.vertices.map((v) => {
    const r = rotatePoint(v, rx, ry);
    const scale = fov / (fov - r.z * radius * 0.48);
    return {
      px: cx + r.x * radius * scale,
      py: cy + r.y * radius * scale,
      z: r.z,
    };
  });

  // 3. Draw back-facing edges dimly, then front-facing edges with neon glow
  ctx.save();
  ctx.lineWidth = 0.85;
  ctx.strokeStyle = "rgba(99, 102, 241, 0.14)";
  ctx.beginPath();
  for (const e of GEODESIC.edges) {
    const p1 = projected[e.a];
    const p2 = projected[e.b];
    if ((p1.z + p2.z) * 0.5 < 0.05) {
      ctx.moveTo(p1.px, p1.py);
      ctx.lineTo(p2.px, p2.py);
    }
  }
  ctx.stroke();

  ctx.shadowColor = "rgba(56, 189, 248, 0.75)";
  ctx.shadowBlur = 7;
  ctx.lineWidth = 1.15;
  ctx.strokeStyle = "rgba(103, 232, 249, 0.62)";
  ctx.beginPath();
  for (const e of GEODESIC.edges) {
    const p1 = projected[e.a];
    const p2 = projected[e.b];
    if ((p1.z + p2.z) * 0.5 >= 0.05) {
      ctx.moveTo(p1.px, p1.py);
      ctx.lineTo(p2.px, p2.py);
    }
  }
  ctx.stroke();

  // Glowing vertices on front hemisphere
  ctx.fillStyle = "rgba(186, 230, 253, 0.85)";
  for (const p of projected) {
    if (p.z > 0.25) {
      ctx.beginPath();
      ctx.arc(p.px, p.py, 1.3, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  // Outer crisp Fresnel rim
  ctx.shadowColor = "rgba(99, 102, 241, 0.9)";
  ctx.shadowBlur = 16;
  ctx.strokeStyle = "rgba(165, 180, 252, 0.78)";
  ctx.lineWidth = 1.8;
  ctx.beginPath();
  ctx.arc(cx, cy, radius, 0, Math.PI * 2);
  ctx.stroke();
  ctx.restore();
}

function drawShieldEmblem(ctx: CanvasRenderingContext2D, cx: number, cy: number) {
  ctx.save();
  ctx.shadowColor = "rgba(56, 189, 248, 0.9)";
  ctx.shadowBlur = 18;

  ctx.beginPath();
  ctx.moveTo(cx, cy - 36);
  ctx.lineTo(cx + 30, cy - 23);
  ctx.lineTo(cx + 30, cy + 4);
  ctx.quadraticCurveTo(cx + 30, cy + 28, cx, cy + 40);
  ctx.quadraticCurveTo(cx - 30, cy + 28, cx - 30, cy + 4);
  ctx.lineTo(cx - 30, cy - 23);
  ctx.closePath();

  const grad = ctx.createLinearGradient(cx - 30, cy - 36, cx + 30, cy + 40);
  grad.addColorStop(0, "rgba(79, 70, 229, 0.85)");
  grad.addColorStop(0.5, "rgba(59, 130, 246, 0.65)");
  grad.addColorStop(1, "rgba(34, 211, 238, 0.45)");
  ctx.fillStyle = grad;
  ctx.fill();
  ctx.strokeStyle = "#93c5fd";
  ctx.lineWidth = 2.4;
  ctx.stroke();

  // Inner bright shield bevel
  ctx.shadowBlur = 0;
  ctx.beginPath();
  ctx.moveTo(cx, cy - 24);
  ctx.lineTo(cx + 18, cy - 15);
  ctx.lineTo(cx + 18, cy + 2);
  ctx.quadraticCurveTo(cx + 18, cy + 17, cx, cy + 25);
  ctx.quadraticCurveTo(cx - 18, cy + 17, cx - 18, cy + 2);
  ctx.lineTo(cx - 18, cy - 15);
  ctx.closePath();
  ctx.strokeStyle = "rgba(224, 242, 254, 0.85)";
  ctx.lineWidth = 1.4;
  ctx.stroke();
  ctx.restore();
}

interface ThreatVector {
  startX: number;
  startY: number;
  hitX: number;
  hitY: number;
  progress: number;
  speed: number;
  label: string;
}

const INITIAL_THREATS: ThreatVector[] = [
  { startX: 44, startY: 50, hitX: 120, hitY: 112, progress: 0.92, speed: 0.011, label: "SQLi" },
  { startX: 18, startY: 118, hitX: 102, hitY: 148, progress: 0.65, speed: 0.01, label: "XSS" },
  { startX: 28, startY: 188, hitX: 108, hitY: 194, progress: 0.98, speed: 0.012, label: "SSRF" },
];

function drawThreats(
  ctx: CanvasRenderingContext2D,
  threats: ThreatVector[],
  prefersReduced: boolean
) {
  for (const t of threats) {
    if (!prefersReduced) {
      t.progress += t.speed;
      if (t.progress > 1.38) t.progress = 0.15;
    }

    const impactT = Math.min(t.progress, 1);
    const curX = t.startX + (t.hitX - t.startX) * impactT;
    const curY = t.startY + (t.hitY - t.startY) * impactT;

    ctx.save();
    ctx.shadowColor = "rgba(239, 68, 68, 0.9)";
    ctx.shadowBlur = 8;
    ctx.strokeStyle = "#f87171";
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(t.startX, t.startY);
    ctx.lineTo(curX, curY);
    ctx.stroke();

    // Sharp arrowhead
    const angle = Math.atan2(curY - t.startY, curX - t.startX);
    ctx.fillStyle = "#fca5a5";
    ctx.beginPath();
    ctx.moveTo(curX, curY);
    ctx.lineTo(curX - 7 * Math.cos(angle - 0.4), curY - 7 * Math.sin(angle - 0.4));
    ctx.lineTo(curX - 7 * Math.cos(angle + 0.4), curY - 7 * Math.sin(angle + 0.4));
    ctx.closePath();
    ctx.fill();

    ctx.shadowBlur = 0;
    ctx.font = "700 10px ui-monospace, monospace";
    ctx.fillStyle = "#fca5a5";
    ctx.fillText(t.label, t.startX, t.startY - 7);

    // Bright radial emerald deflection burst
    if (t.progress >= 0.85) {
      const alpha = Math.max(0, 1 - (t.progress - 0.85) / 0.53);
      ctx.shadowColor = "rgba(52, 211, 153, 0.95)";
      ctx.shadowBlur = 10;
      ctx.strokeStyle = `rgba(110, 231, 183, ${alpha})`;
      ctx.lineWidth = 1.6;
      for (let i = 0; i < 8; i++) {
        const a = (Math.PI * 2 * i) / 8 + t.progress * 2;
        const innerR = 3;
        const outerR = 10 + (t.progress - 0.85) * 32;
        ctx.beginPath();
        ctx.moveTo(t.hitX + Math.cos(a) * innerR, t.hitY + Math.sin(a) * innerR);
        ctx.lineTo(t.hitX + Math.cos(a) * outerR, t.hitY + Math.sin(a) * outerR);
        ctx.stroke();
      }
    }
    ctx.restore();
  }
}

export function ThreatShield3D({
  activeTab,
  onSelectTab,
}: {
  activeTab: HeroTabId;
  onSelectTab: (tab: HeroTabId) => void;
}) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const pointerRef = useRef({ rx: 0.25, ry: 0 });
  const [tiltStyle, setTiltStyle] = useState({ rx: 0, ry: 0 });

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const prefersReduced =
      typeof window !== "undefined" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    let animId = 0;
    let time = 0;
    const threats = INITIAL_THREATS.map((t) => ({ ...t }));

    const renderFrame = () => {
      const w = 390;
      const h = 340;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      if (canvas.width !== w * dpr) {
        canvas.width = w * dpr;
        canvas.height = h * dpr;
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);

      const cx = 205;
      const cy = 165;

      // Deep ambient glow behind 3D sphere
      const aura = ctx.createRadialGradient(cx, cy, 18, cx, cy, 152);
      aura.addColorStop(0, "rgba(56, 189, 248, 0.28)");
      aura.addColorStop(0.5, "rgba(99, 102, 241, 0.16)");
      aura.addColorStop(1, "rgba(2, 6, 23, 0)");
      ctx.fillStyle = aura;
      ctx.beginPath();
      ctx.arc(cx, cy, 152, 0, Math.PI * 2);
      ctx.fill();

      // Tilted 3D orbital rings
      ctx.save();
      ctx.strokeStyle = "rgba(56, 189, 248, 0.36)";
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      ctx.ellipse(cx, cy, 160, 88, -0.24, 0, Math.PI * 2);
      ctx.stroke();

      ctx.strokeStyle = "rgba(129, 140, 248, 0.28)";
      ctx.beginPath();
      ctx.ellipse(cx, cy, 146, 114, 0.22, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();

      drawGlowingGeodesicSphere(
        ctx,
        cx,
        cy,
        102,
        pointerRef.current.rx + Math.sin(time * 0.4) * 0.08,
        time * 0.32 + pointerRef.current.ry
      );
      drawShieldEmblem(ctx, cx, cy);
      drawThreats(ctx, threats, prefersReduced);

      if (!prefersReduced) {
        time += 0.016;
        animId = requestAnimationFrame(renderFrame);
      }
    };

    renderFrame();
    return () => cancelAnimationFrame(animId);
  }, []);

  const handlePointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.pointerType !== "mouse" || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const nx = (e.clientX - rect.left) / rect.width - 0.5;
    const ny = (e.clientY - rect.top) / rect.height - 0.5;
    pointerRef.current = { rx: 0.25 + ny * 0.6, ry: nx * 0.8 };
    setTiltStyle({ rx: -ny * 7, ry: nx * 7 });
  };

  const resetTilt = () => {
    pointerRef.current = { rx: 0.25, ry: 0 };
    setTiltStyle({ rx: 0, ry: 0 });
  };

  return (
    <div
      onPointerMove={handlePointerMove}
      onPointerLeave={resetTilt}
      className="relative w-full max-w-[420px] mx-auto aspect-[390/340] flex items-center justify-center select-none"
      style={{ perspective: "900px" }}
    >
      <div
        className="relative w-full h-full flex items-center justify-center transition-transform duration-200 ease-out"
        style={{
          transform: `rotateX(${tiltStyle.rx}deg) rotateY(${tiltStyle.ry}deg)`,
        }}
      >
        <canvas
          ref={canvasRef}
          aria-label={`${BRAND.name} 3D Threat Shield Animation`}
          className="w-full h-full"
        />

        {ENGINE_NODES.map((node) => {
          const isSelected = activeTab === node.tab;
          return (
            <button
              key={node.id}
              type="button"
              onClick={() => onSelectTab(node.tab)}
              aria-label={`Inspect ${node.label} engine`}
              aria-pressed={isSelected}
              style={{ left: `${node.xPct}%`, top: `${node.yPct}%`, transform: "translate(-50%, -50%)" }}
              className={`absolute min-h-[44px] sm:min-h-[36px] px-3 py-1 rounded-full text-[11px] font-mono font-semibold border transition-all backdrop-blur-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-400 ${
                isSelected
                  ? "bg-brand-600/90 text-white border-brand-400 shadow-lg shadow-brand-500/30 scale-105"
                  : "bg-navy-900/90 text-slate-200 border-navy-700 hover:border-brand-400 hover:text-white"
              }`}
            >
              {node.label}
            </button>
          );
        })}
      </div>
    </div>
  );
}
