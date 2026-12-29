import { clamp, esc } from "./util";

export const CATEGORY_COLORS = ["#ff7a1a", "#6aa8ff", "#c9c2b8", "#57d977", "#c9a6ff", "#5c574f", "#ffb37a", "#8fc0ff"];

/**
 * Small KPI sparkline. Real mode passes a single current point: no fabricated
 * history (a dashed baseline + live end dot). Markup is the final state;
 * main.ts replays the draw-in (stroke-dashoffset) on screen entry and the
 * end dot pulses via CSS. Reduced motion never touches it.
 */
export function sparkline(points: number[], color: string): string {
  const w = 86;
  const h = 30;
  if (points.length < 2) {
    return `<svg class="spark" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" aria-hidden="true">
      <line class="spark-base" x1="0" y1="${h - 4}" x2="${w}" y2="${h - 4}" stroke="#333" stroke-width="2" stroke-dasharray="3 4"/>
      <circle class="spark-end" cx="${w - 4}" cy="${h - 4}" r="3.5" fill="${color}"/></svg>`;
  }
  const max = Math.max(...points, 1);
  const min = Math.min(...points, 0);
  const span = Math.max(max - min, 1);
  const coords = points.map(
    (p, i) =>
      [(i / (points.length - 1)) * (w - 4), h - 3 - ((p - min) / span) * (h - 8)] as const,
  );
  const pts = coords.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const [ex, ey] = coords[coords.length - 1];
  return `<svg class="spark" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" aria-hidden="true">
    <polyline class="spark-line" points="${pts}" fill="none" stroke="${color}" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round"/>
    <circle class="spark-end" cx="${ex.toFixed(1)}" cy="${ey.toFixed(1)}" r="3" fill="${color}"/></svg>`;
}

/**
 * Segmented tick gauge like the approved preview, 0..100. Ticks that belong
 * to the score carry .lit in the markup (final state); on screen entry
 * main.ts un-lights and re-lights them in order while the score counts up.
 */
export function gauge(score: number): string {
  const s = clamp(score, 0, 100);
  let ticks = "";
  for (let i = 0; i <= 40; i++) {
    const a = Math.PI * (1 - i / 40);
    const on = i / 40 <= s / 100;
    const r1 = 92;
    const r2 = on ? 112 : 104;
    const x1 = 120 + r1 * Math.cos(a);
    const y1 = 122 - r1 * Math.sin(a);
    const x2 = 120 + r2 * Math.cos(a);
    const y2 = 122 - r2 * Math.sin(a);
    ticks += `<line class="gauge-tick${on ? " lit" : ""}" data-lit="${on ? "1" : "0"}" x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke-width="4" stroke-linecap="round"/>`;
  }
  return `<svg class="gauge-svg" width="240" height="132" viewBox="0 0 240 132" role="img" aria-label="Security score ${s} of 100"><g class="gauge-ticks">${ticks}</g></svg>`;
}

/**
 * Vault-health chart. Sample mode draws a labelled sample curve (draw-in +
 * travelling marker, as previewed); real mode shows only today's real score
 * point with a pulsing halo — history is never invented, and the marker
 * never travels along a curve that does not exist.
 */
export function healthChart(score: number, sample: boolean): string {
  const s = clamp(score, 0, 100);
  const grid = `<g stroke="#222"><line x1="34" y1="30" x2="545" y2="30"/><line x1="34" y1="85" x2="545" y2="85"/><line x1="34" y1="140" x2="545" y2="140"/></g>`;
  const defs = `<defs><linearGradient id="healthFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ff7a1a" stop-opacity=".35"/><stop offset="1" stop-color="#ff7a1a" stop-opacity="0"/></linearGradient></defs>`;
  if (sample) {
    const curve =
      "M34,168 C90,150 120,158 165,132 C210,106 240,118 285,92 C320,72 345,58 380,66 C430,78 480,44 545,30";
    return `<svg class="health-svg" viewBox="0 0 560 210" width="100%" height="205" role="img" aria-label="Sample vault health curve">
      ${defs}${grid}
      <path class="health-area" d="${curve} L545,195 L34,195 Z" fill="url(#healthFill)"/>
      <path class="health-base" d="M34,182 C140,176 260,168 380,158 C450,152 500,148 545,144" fill="none" stroke="#5c574f" stroke-width="2" stroke-dasharray="5 6"/>
      <path class="health-main" d="${curve}" fill="none" stroke="#ff7a1a" stroke-width="3.5" stroke-linecap="round"/>
      <circle class="health-halo" cx="545" cy="30" r="13"/>
      <circle class="health-marker" cx="545" cy="30" r="6"/>
      <g font-size="11" fill="#8f8a82"><text x="34" y="208">Sample</text><text x="500" y="208">Now</text></g>
    </svg>`;
  }
  const y = 195 - (s / 100) * 165;
  return `<svg class="health-svg" viewBox="0 0 560 210" width="100%" height="205" role="img" aria-label="Current security score ${s}">
    ${defs}${grid}
    <line class="health-now-line" x1="34" y1="${y.toFixed(1)}" x2="545" y2="${y.toFixed(1)}" stroke="#ff7a1a" stroke-width="1.5" stroke-dasharray="4 6" opacity=".55"/>
    <circle class="health-halo" cx="545" cy="${y.toFixed(1)}" r="14"/>
    <circle class="health-marker" cx="545" cy="${y.toFixed(1)}" r="7"/>
    <text x="545" y="${(y - 16).toFixed(1)}" text-anchor="end" fill="#ffb37a" font-size="13" font-weight="700">${s}</text>
    <g font-size="11" fill="#8f8a82"><text x="34" y="208">History builds up as you use the vault</text><text x="500" y="208">Now</text></g>
  </svg>`;
}

export interface DonutSlice {
  name: string;
  count: number;
  color: string;
}

/** Top categories as donut slices, the rest folded into "Other". */
export function donutSlices(categories: { name: string; count: number }[]): DonutSlice[] {
  const sorted = [...categories].filter((c) => c.count > 0).sort((a, b) => b.count - a.count);
  const top = sorted.slice(0, 4);
  const rest = sorted.slice(4).reduce((sum, c) => sum + c.count, 0);
  const slices = top.map((c, i) => ({ name: c.name, count: c.count, color: CATEGORY_COLORS[i] }));
  if (rest > 0) slices.push({ name: "Other", count: rest, color: CATEGORY_COLORS[5] });
  return slices;
}

/**
 * Category donut. Segments carry their final dasharray in markup; on entry
 * main.ts sweeps each segment in (stroke-dasharray transition, staggered)
 * while the centre count counts up to the exact total.
 */
export function donut(slices: DonutSlice[], total: number): string {
  if (total <= 0 || slices.length === 0) {
    return `<svg class="donut-svg" width="118" height="118" viewBox="0 0 42 42" role="img" aria-label="No items yet">
      <circle cx="21" cy="21" r="15.9" fill="none" stroke="#262626" stroke-width="6"/>
      <text class="donut-num" data-count="0" x="21" y="20" text-anchor="middle" fill="#fff" font-size="8" font-weight="800">0</text>
      <text x="21" y="25.5" text-anchor="middle" fill="#8f8a82" font-size="3.4">items</text></svg>`;
  }
  let offset = 25; // start at top, like the preview
  const circles = slices
    .map((slice) => {
      const pct = (slice.count / total) * 100;
      const el = `<circle class="donut-seg" cx="21" cy="21" r="15.9" fill="none" stroke="${slice.color}" stroke-width="6" stroke-dasharray="${pct.toFixed(2)} ${(100 - pct).toFixed(2)}" stroke-dashoffset="${offset.toFixed(2)}" data-dash="${pct.toFixed(2)} ${(100 - pct).toFixed(2)}"><title>${esc(slice.name)}: ${slice.count}</title></circle>`;
      offset -= pct;
      return el;
    })
    .join("");
  return `<svg class="donut-svg" width="118" height="118" viewBox="0 0 42 42" role="img" aria-label="${total} items by category">
    <circle cx="21" cy="21" r="15.9" fill="none" stroke="#262626" stroke-width="6"/>
    ${circles}
    <text class="donut-num" data-count="${total}" data-count-delay="600" data-count-duration="1200" x="21" y="20" text-anchor="middle" fill="#fff" font-size="8" font-weight="800">${total}</text>
    <text x="21" y="25.5" text-anchor="middle" fill="#8f8a82" font-size="3.4">items</text></svg>`;
}
