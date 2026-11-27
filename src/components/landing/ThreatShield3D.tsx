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

// Positioned cleanly on the right/outer orbit so incoming left-side threats never collide
const ENGINE_NODES: EngineNode[] = [
  { id: "dast", label: "DAST", tab: "dast", xPct: 78, yPct: 16 },
  { id: "sast", label: "SAST", tab: "sast", xPct: 91, yPct: 40 },
  { id: "sbom", label: "SBOM", tab: "sbom", xPct: 84, yPct: 68 },
  { id: "waf", label: "WAF", tab: "sast", xPct: 58, yPct: 87 },
  { id: "bas", label: "BAS", tab: "sbom", xPct: 24, yPct: 80 },
];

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
  { startX: 34, startY: 52, hitX: 112, hitY: 112, progress: 0.15, speed: 0.011, label: "SQLi" },
  { startX: 16, startY: 118, hitX: 96, hitY: 150, progress: 0.52, speed: 0.01, label: "XSS" },
  { startX: 26, startY: 192, hitX: 102, hitY: 194, progress: 0.82, speed: 0.012, label: "SSRF" },
];

function drawWireframeSphere(
  ctx: CanvasRenderingContext2D,
  cx: number,
  cy: number,
  radius: number,
  phase: number
) {
  ctx.save();
  ctx.strokeStyle = "rgba(56, 189, 248, 0.28)";
  ctx.lineWidth = 1.1;

  ctx.beginPath();
  ctx.arc(cx, cy, radius, 0, Math.PI * 2);
  ctx.stroke();

  for (const latFactor of [-0.62, -0.25, 0.25, 0.62]) {
    const ry = radius * 0.18;
    const rx = Math.sqrt(Math.max(0, 1 - latFactor * latFactor)) * radius;
    ctx.beginPath();
    ctx.ellipse(cx, cy + latFactor * radius * 0.86, rx, ry, 0, 0, Math.PI * 2);
    ctx.stroke();
  }

  for (let i = 0; i < 4; i++) {
    const angle = phase + (i * Math.PI) / 4;
    const rx = Math.max(10, Math.abs(Math.cos(angle)) * radius);
    ctx.beginPath();
    ctx.ellipse(cx, cy, rx, radius, 0, 0, Math.PI * 2);
    ctx.stroke();
  }
  ctx.restore();
}

function drawShieldEmblem(ctx: CanvasRenderingContext2D, cx: number, cy: number) {
  ctx.save();
  ctx.beginPath();
  ctx.moveTo(cx, cy - 34);
  ctx.lineTo(cx + 28, cy - 22);
  ctx.lineTo(cx + 28, cy + 4);
  ctx.quadraticCurveTo(cx + 28, cy + 26, cx, cy + 38);
  ctx.quadraticCurveTo(cx - 28, cy + 26, cx - 28, cy + 4);
  ctx.lineTo(cx - 28, cy - 22);
  ctx.closePath();

  const grad = ctx.createLinearGradient(cx - 28, cy - 34, cx + 28, cy + 38);
  grad.addColorStop(0, "rgba(99, 102, 241, 0.55)");
  grad.addColorStop(1, "rgba(56, 189, 248, 0.28)");
  ctx.fillStyle = grad;
  ctx.fill();
  ctx.strokeStyle = "rgba(129, 140, 248, 0.95)";
  ctx.lineWidth = 2.2;
  ctx.stroke();

  // Inner smaller shield line
  ctx.beginPath();
  ctx.moveTo(cx, cy - 22);
  ctx.lineTo(cx + 17, cy - 14);
  ctx.lineTo(cx + 17, cy + 2);
  ctx.quadraticCurveTo(cx + 17, cy + 16, cx, cy + 24);
  ctx.quadraticCurveTo(cx - 17, cy + 16, cx - 17, cy + 2);
  ctx.lineTo(cx - 17, cy - 14);
  ctx.closePath();
  ctx.strokeStyle = "rgba(56, 189, 248, 0.7)";
  ctx.lineWidth = 1.25;
  ctx.stroke();
  ctx.restore();
}

function drawThreats(
  ctx: CanvasRenderingContext2D,
  threats: ThreatVector[],
  prefersReduced: boolean
) {
  for (const t of threats) {
    if (!prefersReduced) {
      t.progress += t.speed;
      if (t.progress > 1.35) t.progress = 0;
    }

    const impactT = Math.min(t.progress, 1);
    const curX = t.startX + (t.hitX - t.startX) * impactT;
    const curY = t.startY + (t.hitY - t.startY) * impactT;

    // Incoming red vector trail
    ctx.save();
    ctx.strokeStyle = "rgba(248, 113, 113, 0.85)";
    ctx.lineWidth = 1.6;
    ctx.beginPath();
    ctx.moveTo(t.startX, t.startY);
    ctx.lineTo(curX, curY);
    ctx.stroke();

    ctx.font = "700 10px ui-monospace, monospace";
    ctx.fillStyle = "#fca5a5";
    ctx.fillText(t.label, t.startX, t.startY - 6);

    // Emerald impact spark burst on shield deflection
    if (t.progress >= 0.85) {
      const burstAlpha = Math.max(0, 1 - (t.progress - 0.85) / 0.5);
      ctx.fillStyle = `rgba(52, 211, 153, ${burstAlpha})`;
      for (let i = 0; i < 6; i++) {
        const a = (Math.PI * 2 * i) / 6 + t.progress * 3;
        const r = 4 + (t.progress - 0.85) * 28;
        ctx.beginPath();
        ctx.arc(t.hitX + Math.cos(a) * r, t.hitY + Math.sin(a) * r, 2, 0, Math.PI * 2);
        ctx.fill();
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
      const w = 380;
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

      // Ambient sphere aura
      const aura = ctx.createRadialGradient(cx, cy, 16, cx, cy, 136);
      aura.addColorStop(0, "rgba(79, 70, 229, 0.35)");
      aura.addColorStop(0.55, "rgba(56, 189, 248, 0.14)");
      aura.addColorStop(1, "rgba(2, 6, 23, 0)");
      ctx.fillStyle = aura;
      ctx.beginPath();
      ctx.arc(cx, cy, 136, 0, Math.PI * 2);
      ctx.fill();

      // Tilted orbital rings
      ctx.save();
      ctx.strokeStyle = "rgba(56, 189, 248, 0.32)";
      ctx.lineWidth = 1.25;
      ctx.beginPath();
      ctx.ellipse(cx, cy, 152, 92, -0.22 + time * 0.08, 0, Math.PI * 2);
      ctx.stroke();

      ctx.strokeStyle = "rgba(129, 140, 248, 0.3)";
      ctx.beginPath();
      ctx.ellipse(cx, cy, 138, 114, 0.28 - time * 0.06, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();

      drawWireframeSphere(ctx, cx, cy, 98, time * 0.55);
      drawShieldEmblem(ctx, cx, cy);
      drawThreats(ctx, threats, prefersReduced);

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
    setTiltStyle({ rx: -ny * 8, ry: nx * 8 });
  };

  const resetTilt = () => setTiltStyle({ rx: 0, ry: 0 });

  return (
    <div
      onPointerMove={handlePointerMove}
      onPointerLeave={resetTilt}
      className="relative w-full max-w-[400px] mx-auto aspect-[380/340] flex items-center justify-center select-none"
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
          className="w-full h-full"
        />

        {/* Interactive Orbiting Engine Pills */}
        {ENGINE_NODES.map((node) => {
          const isSelected = activeTab === node.tab;
          return (
            <button
              key={node.id}
              type="button"
              onClick={() => onSelectTab(node.tab)}
              aria-label={`Inspect ${node.label} engine`}
              style={{ left: `${node.xPct}%`, top: `${node.yPct}%`, transform: "translate(-50%, -50%)" }}
              className={`absolute min-h-[36px] px-3 py-1 rounded-full text-[11px] font-mono font-semibold border transition-all backdrop-blur-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand-400 ${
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
