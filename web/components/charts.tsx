"use client";
import { useEffect, useMemo, useRef, useState, type RefObject } from "react";
import { nf } from "@/lib/data";

/* Single-series charts following the dataviz method: one series hue (validated on both surfaces),
   thin marks, 4px rounded data-ends square at the baseline, 2px surface gap, hairline grid,
   per-mark hover tooltip with hit targets larger than the mark, and a table view. No legend
   (single series — the title names it). Text uses text tokens, never the series color. */

/** Draw at the real pixel width so 10px text stays 10px (a scaled viewBox shrinks it on narrow cards). */
function useWidth(ref: RefObject<HTMLDivElement | null>, remount: unknown, fallback = 640): number {
  const [w, setW] = useState(fallback);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => setW(Math.max(240, Math.round(e.contentRect.width))));
    ro.observe(el);
    return () => ro.disconnect();
  }, [ref, remount]);   // re-attach when the chart div remounts (after the table view)
  return w;
}

function niceMax(v: number): number {
  if (v <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

function TableToggle({ show, onToggle }: { show: boolean; onToggle: () => void }) {
  return (
    <button onClick={onToggle} className="rounded border border-line px-2 py-0.5 text-[11px] text-ink-2 hover:text-ink" aria-pressed={show}>
      {show ? "차트로 보기" : "표로 보기"}
    </button>
  );
}

type Tip = { x: number; y: number; label: string; value: string } | null;

export function ColumnChart({ labels, values, unit, height = 180, ariaLabel }:
  { labels: string[]; values: number[]; unit: string; height?: number; ariaLabel: string }) {
  const [table, setTable] = useState(false);
  const [tip, setTip] = useState<Tip>(null);
  const [hover, setHover] = useState<number | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  const W = useWidth(ref, table), H = height, padL = 34, padR = 8, padT = 10, padB = 22;
  const max = niceMax(Math.max(...values, 0));
  const band = (W - padL - padR) / Math.max(values.length, 1);
  const bw = Math.min(24, Math.max(2, band - 2));   // <=24px, 2px surface gap between touching bars
  const y = (v: number) => padT + (H - padT - padB) * (1 - v / max);
  const ticks = [0, max / 2, max];
  const peak = values.indexOf(Math.max(...values));

  if (table) {
    return (
      <div>
        <div className="mb-2 flex justify-end"><TableToggle show onToggle={() => setTable(false)} /></div>
        <div className="max-h-56 overflow-auto"><table className="w-full text-xs tnum">
          <thead><tr className="text-left text-ink-2"><th className="py-1">일자 (KST)</th><th className="py-1 text-right">{unit}</th></tr></thead>
          <tbody>{labels.map((l, i) => <tr key={l} className="border-t border-line"><td className="py-1">{l}</td><td className="py-1 text-right">{nf.format(values[i])}</td></tr>)}</tbody>
        </table></div>
      </div>
    );
  }
  return (
    <div ref={ref} className="relative">
      <div className="mb-1 flex justify-end"><TableToggle show={false} onToggle={() => setTable(true)} /></div>
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full" role="img" aria-label={ariaLabel} onMouseLeave={() => { setTip(null); setHover(null); }}>
        {ticks.map((t) => (
          <g key={t}>
            <line x1={padL} x2={W - padR} y1={y(t)} y2={y(t)} stroke={t === 0 ? "var(--axis)" : "var(--grid)"} strokeWidth={1} />
            <text x={padL - 6} y={y(t) + 3} textAnchor="end" fontSize={10} fill="var(--text-2)" className="tnum">{nf.format(t)}</text>
          </g>
        ))}
        {values.map((v, i) => {
          const cx = padL + band * i + band / 2;
          const top = y(v), base = y(0), h = Math.max(0, base - top), r = Math.min(4, bw / 2, h);
          const x0 = cx - bw / 2;
          const d = h <= 0 ? "" : `M${x0},${base} V${top + r} Q${x0},${top} ${x0 + r},${top} H${x0 + bw - r} Q${x0 + bw},${top} ${x0 + bw},${top + r} V${base} Z`;
          return (
            <g key={i}>
              {d && <path d={d} fill="var(--series)" opacity={hover === null || hover === i ? 1 : 0.55} />}
              <rect x={padL + band * i} y={padT} width={band} height={H - padT - padB} fill="transparent"
                onMouseEnter={(e) => {
                  setHover(i);
                  const box = ref.current?.getBoundingClientRect();
                  const sb = (e.currentTarget.ownerSVGElement as SVGSVGElement).getBoundingClientRect();
                  setTip({ x: (cx / W) * sb.width + (sb.left - (box?.left ?? 0)), y: (top / H) * sb.height + 20,
                           label: labels[i], value: `${nf.format(v)} ${unit}` });
                }} />
            </g>
          );
        })}
        {labels.length > 0 && [0, Math.floor(labels.length / 2), labels.length - 1].map((i) => (
          <text key={i} x={padL + band * i + band / 2} y={H - 6} textAnchor="middle" fontSize={10} fill="var(--text-2)" className="tnum">{labels[i].slice(5)}</text>
        ))}
        {peak >= 0 && values[peak] > 0 && (
          <text x={padL + band * peak + band / 2} y={y(values[peak]) - 4} textAnchor="middle" fontSize={10} fill="var(--text)" className="tnum">{nf.format(values[peak])}</text>
        )}
      </svg>
      {tip && (
        <div className="pointer-events-none absolute z-10 -translate-x-1/2 whitespace-nowrap rounded-md border border-line-strong bg-surface-3 px-2 py-1 text-xs shadow-lg"
          style={{ left: tip.x, top: tip.y }}>
          <div className="text-ink-2">{tip.label}</div><div className="font-semibold text-ink tnum">{tip.value}</div>
        </div>
      )}
    </div>
  );
}

export function LineChart({ points, format, ariaLabel, height = 160 }:
  { points: { x: string; y: number }[]; format: (v: number) => string; ariaLabel: string; height?: number }) {
  const [table, setTable] = useState(false);
  const [hi, setHi] = useState<number | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  const W = useWidth(ref, table), H = height, padL = 46, padR = 12, padT = 12, padB = 22;
  const max = useMemo(() => niceMax(Math.max(...points.map((p) => p.y), 0) * 1.05), [points]);
  const x = (i: number) => padL + (points.length <= 1 ? (W - padL - padR) / 2 : (i * (W - padL - padR)) / (points.length - 1));
  const y = (v: number) => padT + (H - padT - padB) * (1 - v / max);
  const d = points.map((p, i) => `${i ? "L" : "M"}${x(i)},${y(p.y)}`).join(" ");

  if (table || points.length === 0) {
    return (
      <div>
        {points.length > 0 && <div className="mb-2 flex justify-end"><TableToggle show onToggle={() => setTable(false)} /></div>}
        <div className="max-h-56 overflow-auto"><table className="w-full text-xs tnum">
          <thead><tr className="text-left text-ink-2"><th className="py-1">일자</th><th className="py-1 text-right">값</th></tr></thead>
          <tbody>{points.map((p) => <tr key={p.x} className="border-t border-line"><td className="py-1">{p.x}</td><td className="py-1 text-right">{format(p.y)}</td></tr>)}</tbody>
        </table></div>
      </div>
    );
  }
  const last = points.length - 1;
  return (
    <div ref={ref} className="relative">
      <div className="mb-1 flex justify-end"><TableToggle show={false} onToggle={() => setTable(true)} /></div>
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full" role="img" aria-label={ariaLabel}
        onMouseMove={(e) => {
          const r = e.currentTarget.getBoundingClientRect();
          const px = ((e.clientX - r.left) / r.width) * W;
          let best = 0;
          points.forEach((_, i) => { if (Math.abs(x(i) - px) < Math.abs(x(best) - px)) best = i; });
          setHi(best);
        }} onMouseLeave={() => setHi(null)}>
        {[0, max / 2, max].map((t) => (
          <g key={t}>
            <line x1={padL} x2={W - padR} y1={y(t)} y2={y(t)} stroke={t === 0 ? "var(--axis)" : "var(--grid)"} strokeWidth={1} />
            <text x={padL - 6} y={y(t) + 3} textAnchor="end" fontSize={10} fill="var(--text-2)" className="tnum">{format(t)}</text>
          </g>
        ))}
        <path d={`${d} L${x(last)},${y(0)} L${x(0)},${y(0)} Z`} fill="var(--series)" opacity={0.1} />
        <path d={d} fill="none" stroke="var(--series)" strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
        <circle cx={x(last)} cy={y(points[last].y)} r={4} fill="var(--series)" stroke="var(--surface)" strokeWidth={2} />
        <text x={x(last) - 6} y={y(points[last].y) - 8} textAnchor="end" fontSize={10} fill="var(--text)" className="tnum">{format(points[last].y)}</text>
        {hi !== null && (
          <g>
            <line x1={x(hi)} x2={x(hi)} y1={padT} y2={H - padB} stroke="var(--axis)" strokeWidth={1} />
            <circle cx={x(hi)} cy={y(points[hi].y)} r={4} fill="var(--series)" stroke="var(--surface)" strokeWidth={2} />
          </g>
        )}
        <text x={padL} y={H - 6} fontSize={10} fill="var(--text-2)" className="tnum">{points[0].x}</text>
        <text x={W - padR} y={H - 6} textAnchor="end" fontSize={10} fill="var(--text-2)" className="tnum">{points[last].x}</text>
      </svg>
      {hi !== null && (
        <div className="pointer-events-none absolute right-2 top-7 rounded-md border border-line-strong bg-surface-3 px-2 py-1 text-xs shadow-lg">
          <span className="text-ink-2">{points[hi].x}</span> <b className="text-ink tnum">{format(points[hi].y)}</b>
        </div>
      )}
    </div>
  );
}

/* ---- Phase 8 (Threat Analytics) ------------------------------------------------------------ */

export interface Series { key: string; label: string; color: string }
export interface Col { label: string; values: Record<string, number>; muted?: boolean }

/** Columns over time or categories; stacked when given >= 2 series (legend shown, table view).
    `muted` columns (e.g. before collection started) are drawn hatched and named in the legend. */
export function StackedColumns({ cols, series, unit, ariaLabel, height = 180, mutedLabel, tickFmt = (s: string) => s }:
  { cols: Col[]; series: Series[]; unit: string; ariaLabel: string; height?: number; mutedLabel?: string; tickFmt?: (s: string) => string }) {
  const [table, setTable] = useState(false);
  const [hover, setHover] = useState<number | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  const W = useWidth(ref, table), H = height, padL = 38, padR = 8, padT = 10, padB = 22;
  const tot = (c: Col) => series.reduce((a, s) => a + (c.values[s.key] ?? 0), 0);
  const max = niceMax(Math.max(0, ...cols.map(tot)));
  const band = (W - padL - padR) / Math.max(cols.length, 1);
  const bw = Math.min(28, Math.max(2, band - 2));
  const y = (v: number) => padT + (H - padT - padB) * (1 - v / max);
  const hasMuted = cols.some((c) => c.muted);
  const legend = (series.length > 1 || (hasMuted && mutedLabel)) && (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-ink-2">
      {series.length > 1 && series.map((s) => (
        <span key={s.key} className="inline-flex items-center gap-1.5"><span className="inline-block h-2.5 w-2.5 rounded-sm" style={{ background: s.color }} aria-hidden />{s.label}</span>))}
      {hasMuted && mutedLabel && <span className="inline-flex items-center gap-1.5"><span className="inline-block h-2.5 w-2.5 rounded-sm"
        style={{ background: "repeating-linear-gradient(45deg, var(--text-3) 0 1.5px, transparent 1.5px 4px)" }} aria-hidden />{mutedLabel}</span>}
    </div>);

  if (table) {
    return (
      <div>
        <div className="mb-2 flex items-start justify-between gap-2">{legend || <span />}<TableToggle show onToggle={() => setTable(false)} /></div>
        <div className="max-h-64 overflow-auto"><table className="w-full text-xs tnum">
          <thead><tr className="text-left text-ink-2"><th className="py-1 pr-2 font-normal">구간</th>
            {series.map((s) => <th key={s.key} className="py-1 pr-2 text-right font-normal">{s.label}</th>)}</tr></thead>
          <tbody>{cols.map((c) => (
            <tr key={c.label} className="border-t border-line"><td className="py-1 pr-2">{c.label}{c.muted && mutedLabel ? ` (${mutedLabel})` : ""}</td>
              {series.map((s) => <td key={s.key} className="py-1 pr-2 text-right">{nf.format(c.values[s.key] ?? 0)}</td>)}</tr>))}</tbody>
        </table></div>
      </div>
    );
  }
  const h = hover === null ? null : cols[hover];
  const ticksIdx = cols.length <= 8 ? cols.map((_, i) => i) : [0, Math.floor(cols.length / 2), cols.length - 1];
  return (
    <div ref={ref} className="relative">
      <div className="mb-1 flex items-start justify-between gap-2">{legend || <span />}<TableToggle show={false} onToggle={() => setTable(true)} /></div>
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full" role="img" aria-label={ariaLabel} onMouseLeave={() => setHover(null)}>
        <defs>{series.map((s) => (
          <pattern key={s.key} id={`hatch-${s.key}`} width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
            <rect width="2" height="5" fill={s.color} /></pattern>))}</defs>
        {[0, max / 2, max].map((t) => (
          <g key={t}>
            <line x1={padL} x2={W - padR} y1={y(t)} y2={y(t)} stroke={t === 0 ? "var(--axis)" : "var(--grid)"} strokeWidth={1} />
            <text x={padL - 6} y={y(t) + 3} textAnchor="end" fontSize={10} fill="var(--text-2)" className="tnum">{nf.format(t)}</text>
          </g>))}
        {cols.map((c, i) => {
          const x0 = padL + band * i + (band - bw) / 2;
          let acc = 0;
          const segs = series.map((s) => {
            const v = c.values[s.key] ?? 0;
            const y1 = y(acc), y2 = y(acc + v);
            acc += v;
            return { s, v, top: y2, base: y1 };
          }).filter((g) => g.v > 0);
          return (
            <g key={c.label} opacity={hover === null || hover === i ? 1 : 0.55}>
              {segs.map((g, k) => {
                const last = k === segs.length - 1;
                const gap = k > 0 ? 1 : 0;                       // 2px surface gap between stacked segments
                const hgt = Math.max(0, g.base - g.top - gap - (k > 0 ? 1 : 0));
                const top = g.top, base = g.base - gap, r = last ? Math.min(4, bw / 2, hgt) : 0;
                const d = hgt <= 0 ? "" : `M${x0},${base} V${top + r} Q${x0},${top} ${x0 + r},${top} H${x0 + bw - r} Q${x0 + bw},${top} ${x0 + bw},${top + r} V${base} Z`;
                return d ? <path key={g.s.key} d={d} fill={c.muted ? `url(#hatch-${g.s.key})` : g.s.color} /> : null;
              })}
              <rect x={padL + band * i} y={padT} width={band} height={H - padT - padB} fill="transparent"
                onMouseEnter={() => setHover(i)} />
            </g>);
        })}
        {cols.length > 0 && ticksIdx.map((i) => (
          <text key={i} x={padL + band * i + band / 2} y={H - 6} textAnchor="middle" fontSize={10} fill="var(--text-2)" className="tnum">{tickFmt(cols[i].label)}</text>))}
      </svg>
      {h && (
        <div className="pointer-events-none absolute right-2 top-8 z-10 rounded-md border border-line-strong bg-surface-3 px-2 py-1 text-xs shadow-lg">
          <div className="text-ink-2">{h.label}{h.muted && mutedLabel ? ` · ${mutedLabel}` : ""}</div>
          {series.map((s) => <div key={s.key} className="tnum text-ink">{series.length > 1 && <span className="text-ink-2">{s.label} </span>}<b>{nf.format(h.values[s.key] ?? 0)}</b> {unit}</div>)}
        </div>)}
    </div>
  );
}

/** Ranked horizontal bars (one series); values as text at the bar end. */
export function HBars({ rows, max: maxRows = 10, empty = "데이터 없음", unit = "건" }:
  { rows: { key: string; n: number }[]; max?: number; empty?: string; unit?: string }) {
  const [all, setAll] = useState(false);
  if (!rows.length) return <p className="text-sm text-ink-3">{empty}</p>;
  const shown = all ? rows : rows.slice(0, maxRows);
  const m = Math.max(...rows.map((r) => r.n), 1);
  return (
    <div>
      <ul className="space-y-1.5">{shown.map((r) => (
        <li key={r.key} className="grid grid-cols-[minmax(0,40%)_1fr] items-center gap-2 text-xs" title={`${r.key}: ${nf.format(r.n)}${unit}`}>
          <span className="truncate text-ink-2">{r.key}</span>
          <span className="flex min-w-0 items-center gap-1.5">
            <span className="h-2.5 shrink-0 rounded-r" style={{ width: `${Math.max(1, (r.n / m) * 80)}%`, background: "var(--series)" }} />
            <span className="text-ink tnum">{nf.format(r.n)}</span>
          </span>
        </li>))}</ul>
      {rows.length > maxRows && <button onClick={() => setAll(!all)} className="mt-1.5 text-[11px] text-ink-3 hover:text-ink hover:underline">
        {all ? "접기" : `전체 ${rows.length}개 보기`}</button>}
    </div>
  );
}