"use client";

import React, { useEffect, useRef, useState } from "react";
import { BRAND } from "@/config/brand";

export type HeroTabId = "dast" | "sast" | "sbom";

interface EngineNode {
  id: string;
  label: string;
  tab: HeroTabId;
  angleOffset: number;
}

const ENGINE_NODES: EngineNode[] = [
  { id: "dast", label: "DAST", tab: "dast", angleOffset: 0 },
  { id: "sast", label: "SAST", tab: "sast", angleOffset: (Math.PI * 2) / 5 },
  { id: "waf", label: "WAF", tab: "sast", angleOffset: (Math.PI * 4) / 5 },
  { id: "sbom", label: "SBOM", tab: "sbom", angleOffset: (Math.PI * 6) / 5 },
  { id: "bas", label: "BAS", tab: "sbom", angleOffset: (Math.PI * 8) / 5 },
];

interface ThreatParticle {
  angle: number;
  dist: number;
  speed: number;
  deflected: boolean;
  label: string;
}

const THREAT_LABELS = ["SQLi", "XSS", "SSRF", "CVE"];

function drawHexagon(
  ctx: CanvasRenderingContext2D,
  cx: number,
  cy: number,
  radius: number,
  tiltX: number,
  tiltY: number
) {
  ctx.beginPath();
  for (let i = 0; i < 6; i++) {
    const a = (Math.PI / 3) * i - Math.PI / 6;
    const px = cx + Math.cos(a) * radius * (1 - Math.abs(tiltY) * 0.12);
    const py = cy + Math.sin(a) * radius * (1 - Math.abs(tiltX) * 0.12);
    if (i === 0) ctx.moveTo(px, py);
    else ctx.lineTo(px, py);
  }
  ctx.closePath();
}

function drawWireframeSphere(
  ctx: CanvasRenderingContext2D,
  cx: number,
  cy: number,
  radius: number,
  phase: number
) {
  ctx.save();
  ctx.strokeStyle = "rgba(56, 189, 248, 0.18)";
  ctx.lineWidth = 1;

  // Outer sphere silhouette
  ctx.beginPath();
  ctx.arc(cx, cy, radius, 0, Math.PI * 2);
  ctx.stroke();

  // Latitude rings
  for (const latFactor of [-0.55, 0, 0.55]) {
    const ry = radius * 0.22;
    const rx = Math.sqrt(Math.max(0, 1 - latFactor * latFactor)) * radius;
    ctx.beginPath();
    ctx.ellipse(cx, cy + latFactor * radius * 0.82, rx, ry, 0, 0, Math.PI * 2);
    ctx.stroke();
  }

  // Rotating longitude meridians
  for (let i = 0; i < 3; i++) {
    const angle = phase + (i * Math.PI) / 3;
    const rx = Math.max(8, Math.abs(Math.cos(angle)) * radius);
    ctx.beginPath();
    ctx.ellipse(cx, cy, rx, radius, 0, 0, Math.PI * 2);
    ctx.stroke();
  }
  ctx.restore();
}

export function ThreatShield3D({
  activeTab,
  onSelectTab,
}: {
  activeTab: HeroTabId;
  onSelectTab: (tab: HeroTabId) => void;
}) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const tiltRef = useRef({ x: 0, y: 0 });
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
    const threats: ThreatParticle[] = THREAT_LABELS.map((label, idx) => ({
      angle: (idx * Math.PI) / 2 + 0.4,
      dist: 145 + idx * 14,
      speed: 0.9 + idx * 0.12,
      deflected: false,
      label,
    }));

    const renderFrame = () => {
      const size = 340;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      if (canvas.width !== size * dpr) {
        canvas.width = size * dpr;
        canvas.height = size * dpr;
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, size, size);

      const cx = size / 2;
      const cy = size / 2;
      const tx = tiltRef.current.x;
      const ty = tiltRef.current.y;

      ctx.save();

      // Core radial aura
      const aura = ctx.createRadialGradient(cx, cy, 12, cx, cy, 130);
      aura.addColorStop(0, "rgba(79, 70, 229, 0.28)");
      aura.addColorStop(0.55, "rgba(56, 189, 248, 0.10)");
      aura.addColorStop(1, "rgba(2, 6, 23, 0)");
      ctx.fillStyle = aura;
      ctx.beginPath();
      ctx.arc(cx, cy, 130, 0, Math.PI * 2);
      ctx.fill();

      // 3D Wireframe Globe
      drawWireframeSphere(ctx, cx, cy, 94, time * 0.55);

      // Dual tilted orbital rings
      ctx.strokeStyle = "rgba(99, 102, 241, 0.34)";
      ctx.lineWidth = 1.25;
      ctx.beginPath();
      ctx.ellipse(cx, cy, 134, 114, 0.35 + time * 0.12, 0, Math.PI * 2);
      ctx.stroke();

      ctx.strokeStyle = "rgba(16, 185, 129, 0.32)";
      ctx.beginPath();
      ctx.ellipse(cx, cy, 126, 98, -0.45 - time * 0.1, 0, Math.PI * 2);
      ctx.stroke();

      // Connector beams from center to engine nodes
      ctx.strokeStyle = "rgba(129, 140, 248, 0.22)";
      ctx.setLineDash([3, 4]);
      for (const node of ENGINE_NODES) {
        const rad = node.angleOffset - Math.PI / 2;
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(cx + Math.cos(rad) * 124, cy + Math.sin(rad) * 110);
        ctx.stroke();
      }
      ctx.setLineDash([]);

      // Layered 3D wireframe hexagons
      drawHexagon(ctx, cx + ty * 6, cy + tx * 6, 58, tx, ty);
      ctx.fillStyle = "rgba(79, 70, 229, 0.18)";
      ctx.fill();
      ctx.strokeStyle = "rgba(129, 140, 248, 0.9)";
      ctx.lineWidth = 2;
      ctx.stroke();

      drawHexagon(ctx, cx + ty * 12, cy + tx * 12, 36, tx, ty);
      ctx.strokeStyle = "rgba(56, 189, 248, 0.9)";
      ctx.lineWidth = 1.5;
      ctx.stroke();

      // Deflected threat vectors
      for (const p of threats) {
        if (!prefersReduced) {
          p.dist = p.deflected ? p.dist + p.speed * 1.4 : p.dist - p.speed;
          if (!p.deflected && p.dist <= 94) {
            p.deflected = true;
            p.angle += 0.48;
          } else if (p.deflected && p.dist > 158) {
            p.deflected = false;
            p.dist = 156;
            p.angle += 1.1;
          }
        }
        const px = cx + Math.cos(p.angle) * p.dist;
        const py = cy + Math.sin(p.angle) * p.dist * 0.85;
        ctx.fillStyle = p.deflected ? "#34d399" : "#f87171";
        ctx.beginPath();
        ctx.arc(px, py, 3.2, 0, Math.PI * 2);
        ctx.fill();

        ctx.font = "600 9px ui-monospace, monospace";
        ctx.fillStyle = p.deflected ? "rgba(52,211,153,0.95)" : "rgba(248,113,113,0.95)";
        ctx.fillText(p.deflected ? "BLOCKED" : p.label, px + 6, py + 3);
      }
      ctx.restore();

      if (!prefersReduced) {
        time += 0.015;
        animId = requestAnimationFrame(renderFrame);
      }
    };

    renderFrame();
    return () => cancelAnimationFrame(animId);
  }, []);

  const handlePointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const nx = (e.clientX - rect.left) / rect.width - 0.5;
    const ny = (e.clientY - rect.top) / rect.height - 0.5;
    tiltRef.current = { x: ny * 0.8, y: nx * 0.8 };
    setTiltStyle({ rx: -ny * 10, ry: nx * 10 });
  };

  const resetTilt = () => {
    tiltRef.current = { x: 0, y: 0 };
    setTiltStyle({ rx: 0, ry: 0 });
  };

  return (
    <div
      onPointerMove={handlePointerMove}
      onPointerLeave={resetTilt}
      className="relative w-full max-w-[360px] mx-auto aspect-square flex items-center justify-center select-none"
      style={{ perspective: "900px" }}
    >
      <div
        className="relative w-full h-full flex items-center justify-center transition-transform duration-200 ease-out"
        style={{
          transform: `rotateX(${tiltStyle.rx}deg) rotateY(${tiltStyle.ry}deg)`,
        }}
      >
        <div className="absolute inset-6 rounded-full bg-brand-600/20 blur-2xl pointer-events-none" />
        <canvas
          ref={canvasRef}
          aria-label={`${BRAND.name} 3D Threat Shield Animation`}
          className="w-[300px] h-[300px] sm:w-[340px] sm:h-[340px]"
        />

        {/* Central Brand Mark */}
        <div className="absolute inset-0 flex items-center justify-center pointer-events-none">
          <div className="text-center">
            <span className="block text-[10px] font-mono uppercase tracking-widest text-cyan-300">
              DEFCON 5
            </span>
            <span className="text-sm font-bold text-white tracking-tight">{BRAND.name}</span>
          </div>
        </div>

        {/* Interactive Orbiting Engine Pills */}
        {ENGINE_NODES.map((node) => {
          const deg = (node.angleOffset * 180) / Math.PI - 90;
          const rad = (deg * Math.PI) / 180;
          const xPct = 50 + Math.cos(rad) * 39;
          const yPct = 50 + Math.sin(rad) * 35;
          const isSelected = activeTab === node.tab;
          return (
            <button
              key={node.id}
              type="button"
              onClick={() => onSelectTab(node.tab)}
              aria-label={`Inspect ${node.label} engine`}
              style={{ left: `${xPct}%`, top: `${yPct}%`, transform: "translate(-50%, -50%)" }}
              className={`absolute min-h-[34px] px-2.5 py-1 rounded-full text-[11px] font-mono font-semibold border transition-all backdrop-blur-md ${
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
