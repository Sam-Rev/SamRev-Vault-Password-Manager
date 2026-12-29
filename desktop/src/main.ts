import "./style.css";
import logoUrl from "./assets/logo.png";
import {
  createApi,
  detectCardBrand,
  localEstimateStrength,
  pickOpenFile,
  pickSaveFile,
  validateGeneratorConfig,
  validatePassphraseConfig,
  validateUsernameConfig,
  type VaultApi,
} from "./api";
import { CATEGORY_COLORS, donut, donutSlices, gauge, healthChart, sparkline } from "./charts";
import { issuerInitials, issuerLogo } from "./logos";
import {
  DEFAULT_GENERATOR_CONFIG,
  DEFAULT_PASSPHRASE_CONFIG,
  DEFAULT_USERNAME_CONFIG,
  emptyItemInput,
} from "./types";
import type {
  AuthenticatorInput,
  AuthenticatorMeta,
  AuthenticatorQrPreview,
  GeneratorConfig,
  HealthReport,
  HistoryEntry,
  ImportFormat,
  ImportReport,
  ItemDetails,
  ItemInput,
  ItemMeta,
  ItemType,
  PassphraseConfig,
  Stats,
  StrengthEstimate,
  TotpCode,
  UsernameConfig,
  VaultStatus,
} from "./types";
import {
  AnimationScope,
  ageLabel,
  clamp,
  countUp,
  debounce,
  errorMessage,
  esc,
  hostOf,
  reducedMotion,
} from "./util";

type Screen = "unlock" | "create" | "overview" | "vault" | "categories" | "generator" | "health" | "authenticator" | "security" | "trash";
type TypeFilter = ItemType | "all";
type GenTab = "password" | "passphrase" | "username";

interface GenHistoryEntry {
  id: number;
  type: GenTab;
  value: string;
  at: number; // epoch ms
}

const api: VaultApi = createApi();
const appEl = document.getElementById("app") as HTMLDivElement;

// ------------------------------------------------------------------ icons
const I = {
  lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><rect x="4" y="11" width="16" height="10" rx="2.5" fill="currentColor" stroke="none"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
  unlock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><rect x="4" y="11" width="16" height="10" rx="2.5"/><path d="M8 11V7a4 4 0 0 1 7.7-1.5"/></svg>',
  search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.8-3.8"/></svg>',
  star: '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M12 2.6l2.9 5.9 6.5.9-4.7 4.6 1.1 6.4L12 17.4l-5.8 3-1.1-6.4L.4 9.4l6.5-.9z"/></svg>',
  eye: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/></svg>',
  eyeOff: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M4 4l16 16"/><path d="M9.9 6.2A9.4 9.4 0 0 1 12 6c6 0 9.5 6 9.5 6a17.6 17.6 0 0 1-3.3 3.7M6 8.5A16.9 16.9 0 0 0 2.5 12S6 18 12 18c1.2 0 2.3-.2 3.3-.6"/></svg>',
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="9" y="9" width="12" height="12" rx="2.5"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
  edit: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.8 2.8 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5z"/></svg>',
  trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M4 7h16M9 7V4h6v3m-8 0 1 13h8l1-13"/></svg>',
  plus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.6-6.4M21 3v6h-6"/></svg>',
  check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="m4.5 12.5 5 5 10-11"/></svg>',
  key: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round"><circle cx="8" cy="15" r="4.5"/><path d="m11.2 11.8 8.3-8.3M16 7l3 3M13.5 9.5l2.5 2.5"/></svg>',
  archive: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="5" rx="1.5"/><path d="M5 9v10a1.5 1.5 0 0 0 1.5 1.5h11A1.5 1.5 0 0 0 19 19V9M10 13h4"/></svg>',
  download: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v11m0 0 4.5-4.5M12 15 7.5 10.5M4 19h16"/></svg>',
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linejoin="round"><path d="M12 3l7 2.5V11c0 4.8-3 8.2-7 10-4-1.8-7-5.2-7-10V5.5z"/><path d="m9 11.5 2.2 2.2L15.5 9.4" stroke-linecap="round"/></svg>',
  note: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4M9 12h6M9 16h6"/></svg>',
  card: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round"><rect x="3" y="5" width="18" height="14" rx="2.5"/><path d="M3 10h18M7 15h4"/></svg>',
  identity: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round"><circle cx="12" cy="8" r="3.6"/><path d="M5 20c1.4-3.2 4-4.6 7-4.6s5.6 1.4 7 4.6"/></svg>',
  clock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round"><circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/></svg>',
  pulse: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12h4l2.5-6 4 12L16 12h5"/></svg>',
};

export const TYPE_LABELS: Record<ItemType, string> = {
  login: "Login",
  note: "Secure note",
  card: "Card",
  identity: "Identity",
};

function typeIcon(type: ItemType): string {
  return type === "note" ? I.note : type === "card" ? I.card : type === "identity" ? I.identity : I.key;
}

// ------------------------------------------------------------------ state
interface ModalState {
  kind: "item" | "delete" | "backup" | "confirm" | "detail" | "auth-add" | "auth-edit" | "auth-delete" | "auth-export" | "auth-import";
  editingId: string | null; // null = add
  detailId?: string;
  addType?: ItemType;
  deleteId?: string;
  deleteTitle?: string;
  prefillPassword?: string;
  backupTab?: "export" | "restore";
  confirmTitle?: string;
  confirmText?: string;
  confirmLabel?: string;
  confirmAction?: "empty-trash" | "permanent-delete" | "delete-category" | "auth-permanent-delete";
  confirmId?: string;
  authId?: string;
  authIssuer?: string;
}

const state = {
  screen: "overview" as Screen,
  status: null as VaultStatus | null,
  stats: null as Stats | null,
  items: [] as ItemMeta[],
  categories: [] as string[],
  query: "",
  categoryFilter: null as string | null,
  typeFilter: "all" as TypeFilter,
  favoritesOnly: false,
  health: null as HealthReport | null,
  authenticators: [] as AuthenticatorMeta[],
  trashedAuthenticators: [] as AuthenticatorMeta[],
  authQuery: "",
  modalDetail: null as ItemDetails | null,
  autoLockMin: Number(localStorage.getItem("samrev.autolock") ?? "5"),
  insightDismissed: false,
  modal: null as ModalState | null,
  genTab: "password" as GenTab,
  genConfig: { ...DEFAULT_GENERATOR_CONFIG } as GeneratorConfig,
  passConfig: { ...DEFAULT_PASSPHRASE_CONFIG } as PassphraseConfig,
  userConfig: { ...DEFAULT_USERNAME_CONFIG } as UsernameConfig,
  genOutput: "",
  genStrength: null as StrengthEstimate | null,
  genPassOutput: "",
  genPassEntropy: null as number | null,
  genUserOutput: "",
  // Session-only generator history: state only, never localStorage,
  // cleared on lock. Newest first, capped at 20.
  genHistory: [] as GenHistoryEntry[],
  genHistoryOpen: false,
  unlockError: "",
  busy: false,
  trashItems: [] as ItemMeta[],
  unlockMode: "master" as "master" | "recovery",
  lastBackup: null as { path: string; item_count: number; at: number } | null, // this session only
  importReport: null as ImportReport | null,
  importPath: "",
  importFormat: "auto" as ImportFormat,
  recoveryPending: null as string | null, // generated code, shown once until confirmed/cancelled
  backupDraft: { exportPath: "", restorePath: "" },
  modalHistory: null as HistoryEntry[] | null,
  renamingCategory: null as string | null,
};

const revealed = new Map<string, number>(); // item id -> auto-hide timer (password/card)
const totpExpanded = new Set<string>(); // item ids with the live code open in the list
const detailCache = new Map<string, ItemDetails>(); // non-login list previews + detail modal
const detailPending = new Set<string>();
const historyTimers = new Map<number, number>(); // history index -> auto-hide timer
let clipboardTimer: number | undefined;
let idleTimer: number | undefined;
let toastTimer: number | undefined;

// ------------------------------------------------------------------ helpers
function toast(message: string, isError = false): void {
  document.querySelector(".toast")?.remove();
  const el = document.createElement("div");
  el.className = `toast${isError ? " err" : ""}`;
  el.textContent = message;
  document.body.appendChild(el);
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => el.remove(), 4200);
}

async function copyToClipboard(text: string, label: string): Promise<boolean> {
  if (!navigator.clipboard?.writeText) {
    toast("Clipboard is not available here — reveal the password and copy it manually.", true);
    return false;
  }
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    toast("Could not copy to the clipboard.", true);
    return false;
  }
  toast(`${label} copied — clipboard clears in 30s.`);
  window.clearTimeout(clipboardTimer);
  clipboardTimer = window.setTimeout(() => {
    navigator.clipboard?.writeText("").catch(() => undefined);
  }, 30_000);
  return true;
}

function sampleBadge(): string {
  return api.sample ? '<span class="sample">SAMPLE DATA — preview only</span>' : "";
}

function categoryColor(name: string): string {
  let hash = 0;
  for (const ch of name) hash = (hash * 31 + ch.charCodeAt(0)) >>> 0;
  return CATEGORY_COLORS[hash % CATEGORY_COLORS.length];
}

function pillFor(labelRaw: string, score: number): string {
  const label = ["weak", "fair", "good", "excellent"].includes(labelRaw) ? labelRaw : "empty";
  return `<span class="strength-pill s-${label}" title="Strength score ${clamp(score, 0, 100)} of 100">${esc(labelRaw)} · ${clamp(score, 0, 100)}</span>`;
}

function strengthPill(item: ItemMeta): string {
  return pillFor(item.strength_label, item.strength_score);
}

function dateLabel(epochMs: number): string {
  return new Date(epochMs).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

function defaultBackupPath(): string {
  const d = new Date();
  const stamp = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  return `~/samrev-backup-${stamp}.samrev`;
}

/** Split a recovery code into display groups (by separators, else chunks of 4). */
function codeGroups(code: string): string[] {
  const parts = code.trim().split(/[^A-Za-z0-9]+/).filter(Boolean);
  if (parts.length > 1) return parts;
  const flat = parts[0] ?? "";
  return flat.match(/.{1,4}/g) ?? [flat];
}

function meterHtml(est: StrengthEstimate | null): string {
  if (!est || est.label === "empty") {
    return `<div class="meter"><div class="track"><div class="fill grey" style="width:0%"></div></div>
      <div class="meter-lab"><span>Strength</span><span>—</span></div></div>`;
  }
  const cls = est.label === "weak" ? "red" : est.label === "fair" ? "" : est.label === "good" ? "blue" : "green";
  return `<div class="meter"><div class="track"><div class="fill ${cls}" style="width:${clamp(est.score, 0, 100)}%"></div></div>
    <div class="meter-lab"><span>${esc(est.label)}</span><span>${clamp(est.score, 0, 100)} / 100</span></div></div>`;
}

/** Strength via the core command; local mirror as fallback (e.g. before unlock). */
async function estimate(password: string): Promise<StrengthEstimate> {
  if (api.sample) return localEstimateStrength(password);
  try {
    return await api.estimateStrength(password);
  } catch {
    return localEstimateStrength(password);
  }
}


// ------------------------------------------------------------------ motion
// Dashboard animation language from the approved animated-home preview:
// odometer count-ups, sparkline/curve draw-ins, heatmap stagger, gauge
// ticks lighting to the score, bars/donut sweeping in, generator
// scramble-settle, nav pill sliding. Rules that keep it honest and safe:
//  - markup always carries the exact final state; JS only replays motion
//    on screen entry (once per screen), so re-renders, modals and
//    reduced-motion all show final values immediately;
//  - only transform / opacity / stroke animate; nothing blocks input;
//  - ambient motion is only for live elements (status dot, sparkline end
//    dot, health marker/halo, gauge glow, high-priority alert) and pauses
//    off-screen via IntersectionObserver;
//  - every timer/observer lives in one AnimationScope that render() and
//    lockVault() dispose, dropping closures (incl. a scrambling generated
//    password) with the DOM they painted.
let animScope = new AnimationScope();
let lastRenderedScreen: Screen | null = null;
let navThumbPrev: { x: number; w: number } | null = null;
let scrambleSeq = 0;

function cleanupAnimations(): void {
  animScope.dispose();
  animScope = new AnimationScope();
  scrambleSeq++; // any in-flight scramble closure is now stale
}

/** Pause CSS motion (and JS loops checking .anim-paused) off-screen. */
function setupPauseWatchers(): void {
  const els = document.querySelectorAll<HTMLElement>("[data-anim-watch]");
  if (els.length === 0) return;
  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        entry.target.classList.toggle("anim-paused", !entry.isIntersecting);
      }
    },
    { threshold: 0 },
  );
  animScope.trackObserver(observer);
  els.forEach((el) => {
    const rect = el.getBoundingClientRect();
    el.classList.toggle("anim-paused", rect.bottom < 0 || rect.top > window.innerHeight);
    observer.observe(el);
  });
}

function isPaused(el: Element): boolean {
  return !!el.closest(".anim-paused");
}

/** Run fn once the element's card is on-screen (immediately if it already is). */
function whenVisible(el: Element, fn: () => void): void {
  if (!isPaused(el)) {
    fn();
    return;
  }
  const id = animScope.interval(() => {
    if (!el.isConnected) {
      animScope.clearInterval(id);
    } else if (!isPaused(el)) {
      animScope.clearInterval(id);
      fn();
    }
  }, 200);
}

function animateCountUps(): void {
  document.querySelectorAll<HTMLElement>("[data-count]").forEach((el) => {
    countUp(animScope, el, Number(el.dataset.count || 0), {
      duration: Number(el.dataset.countDuration || 1100),
      delay: Number(el.dataset.countDelay || 250),
      paused: () => isPaused(el),
    });
  });
}

/** Strength / deduction / category bars grow via scaleX (width is final). */
function animateBars(): void {
  document.querySelectorAll<HTMLElement>("[data-grow]").forEach((el) => {
    el.style.transform = "scaleX(0)";
    whenVisible(el, () => {
      el.style.transitionDelay = `${el.dataset.growDelay || 0}ms`;
      // Next frame so the scaleX(0) start state paints before transitioning.
      animScope.raf(() => {
        el.style.transform = "scaleX(1)";
      });
    });
  });
}

/** Gauge ticks light in order up to the score; score counts up alongside. */
function animateGauges(): void {
  document.querySelectorAll<SVGSVGElement>(".gauge-svg").forEach((svg) => {
    const ticks = [...svg.querySelectorAll<SVGLineElement>(".gauge-tick")];
    ticks.forEach((tick) => tick.classList.remove("lit"));
    whenVisible(svg, () => {
      ticks.forEach((tick, i) => {
        if (tick.dataset.lit === "1") {
          animScope.timeout(() => tick.classList.add("lit"), 450 + i * 38);
        }
      });
    });
  });
}

/** Donut segments sweep in (stroke-dasharray), staggered. */
function animateDonut(): void {
  document.querySelectorAll<SVGCircleElement>(".donut-seg").forEach((seg, i) => {
    const finalDash = seg.dataset.dash || seg.getAttribute("stroke-dasharray") || "";
    seg.style.transition = "none";
    seg.setAttribute("stroke-dasharray", "0 100");
    whenVisible(seg, () => {
      animScope.timeout(() => {
        seg.style.transition = "";
        seg.style.transitionDelay = `${i * 90}ms`;
        seg.setAttribute("stroke-dasharray", finalDash);
        animScope.timeout(() => {
          seg.style.transitionDelay = "";
        }, 1100 + i * 90);
      }, 600);
    });
  });
}

/** KPI sparklines draw in; the end dot keeps pulsing (CSS, pause-aware). */
function animateSparklines(): void {
  document.querySelectorAll<SVGPolylineElement>(".spark-line").forEach((line, i) => {
    const length = line.getTotalLength();
    line.style.strokeDasharray = String(length);
    line.style.strokeDashoffset = String(length);
    const dot = line.parentElement?.querySelector<SVGCircleElement>(".spark-end");
    if (dot) dot.style.visibility = "hidden"; // appears as the line lands
    whenVisible(line, () => {
      animScope.timeout(() => {
        line.style.transition = "stroke-dashoffset 1.1s cubic-bezier(.22,1,.36,1)";
        line.style.strokeDashoffset = "0";
      }, 350 + i * 130);
      animScope.timeout(() => {
        if (dot) dot.style.visibility = "";
      }, 350 + i * 130 + 1000);
    });
  });
}

/**
 * Health curve draw-in (sample curve) / fade-in (real single point).
 * The travelling marker is ambient and handled separately; in real mode
 * the marker stays on today's real score and only its halo pulses.
 */
function animateHealthCurveDraw(): void {
  const main = document.querySelector<SVGPathElement>(".health-main");
  const area = document.querySelector<SVGPathElement>(".health-area");
  if (main) {
    const length = main.getTotalLength();
    main.style.strokeDasharray = String(length);
    main.style.strokeDashoffset = String(length);
    if (area) area.style.opacity = "0";
    whenVisible(main, () => {
      animScope.timeout(() => {
        main.style.transition = "stroke-dashoffset 1.6s cubic-bezier(.22,1,.36,1)";
        main.style.strokeDashoffset = "0";
        if (area) {
          area.style.transition = "opacity 1.2s cubic-bezier(.22,1,.36,1) .5s";
          area.style.opacity = "1";
        }
      }, 400);
    });
  }
  const nowLine = document.querySelector<SVGLineElement>(".health-now-line");
  if (nowLine) {
    nowLine.style.opacity = "0";
    whenVisible(nowLine, () => {
      animScope.timeout(() => {
        nowLine.style.transition = "opacity 1s cubic-bezier(.22,1,.36,1)";
        nowLine.style.opacity = ".55";
      }, 400);
    });
  }
}

/** Ambient: marker travels the sample curve (ping-pong), pausing off-screen. */
function startHealthMarkerTravel(): void {
  if (reducedMotion() || state.screen !== "overview" || !api.sample) return;
  const main = document.querySelector<SVGPathElement>(".health-main");
  const marker = document.querySelector<SVGCircleElement>(".health-marker");
  const halo = document.querySelector<SVGCircleElement>(".health-halo");
  if (!main || !marker || !halo) return;
  const length = main.getTotalLength();
  let elapsed = -400; // marker waits at the start while the curve draws in
  let last: number | undefined;
  const step = (now: number) => {
    if (!main.isConnected || state.screen !== "overview") return;
    if (last !== undefined && !isPaused(main)) elapsed += now - last;
    last = now;
    const p = (Math.max(0, elapsed) % 9000) / 9000;
    const ping = p < 0.5 ? p * 2 : 2 - p * 2;
    const eased = ping * ping * (3 - 2 * ping);
    const pt = main.getPointAtLength(length * (0.08 + 0.84 * eased));
    marker.setAttribute("cx", String(pt.x));
    marker.setAttribute("cy", String(pt.y));
    halo.setAttribute("cx", String(pt.x));
    halo.setAttribute("cy", String(pt.y));
    animScope.raf(step);
  };
  animScope.raf(step);
}

/** Sliding nav pill: transform-only (translateX + scaleX from a 100px base). */
function positionNavThumb(slideFromPrev: boolean): void {
  const nav = document.querySelector<HTMLElement>(".nav");
  const thumb = nav?.querySelector<HTMLElement>(".nav-thumb");
  const active = nav?.querySelector<HTMLButtonElement>("[data-nav].on");
  if (!nav || !thumb || !active) return;
  const x = active.offsetLeft;
  const w = active.offsetWidth;
  const place = (px: number, pw: number) => {
    thumb.style.transform = `translateX(${px}px) scaleX(${pw / 100})`;
  };
  thumb.classList.add("placed");
  if (slideFromPrev && navThumbPrev && !reducedMotion()) {
    thumb.style.transition = "none";
    place(navThumbPrev.x, navThumbPrev.w);
    void thumb.offsetWidth; // paint the previous position before sliding
    thumb.style.transition = "";
    place(x, w);
  } else {
    thumb.style.transition = "none";
    place(x, w);
    void thumb.offsetWidth;
    thumb.style.transition = "";
  }
  navThumbPrev = { x, w };
}

const SCRAMBLE_SETS: [RegExp, string][] = [
  [/[0-9]/, "0123456789"],
  [/[A-Z]/, "ABCDEFGHJKLMNPQRSTUVWXYZ"],
  [/[a-z]/, "abcdefghijkmnpqrstuvwxyz"],
  [/[^A-Za-z0-9\s\-_.]/, "!@#$%^&*"],
];

/**
 * Scramble-settle over a value the Rust core already generated. The real
 * value is in state before this runs — copy/use/history always use it,
 * never the scrambled glyphs (deterministic visual noise, no randomness,
 * and never a source of password material). Separators stay put so
 * passphrases/usernames keep their shape while settling left to right.
 */
function scrambleInto(codeEl: HTMLElement, finalValue: string, type: GenTab = "password"): void {
  const seq = ++scrambleSeq;
  codeEl.setAttribute("aria-label", finalValue);
  if (reducedMotion() || !finalValue) {
    codeEl.innerHTML = colorCoded(finalValue, type);
    return;
  }
  const chars = [...finalValue];
  const frames = Math.min(22, Math.max(10, Math.ceil(chars.length / 2)));
  let frame = 0;
  const glyph = (ch: string, index: number): string => {
    for (const [pattern, set] of SCRAMBLE_SETS) {
      if (pattern.test(ch)) return set[(frame * 7 + index * 13 + ch.charCodeAt(0)) % set.length];
    }
    return ch; // space / - / _ / . separators never scramble
  };
  const renderFrame = () => {
    const settled = Math.floor((frame / frames) * chars.length);
    codeEl.innerHTML = colorCoded(
      chars.map((ch, i) => (i < settled ? ch : glyph(ch, i))).join(""),
      type,
    );
  };
  renderFrame();
  const id = animScope.interval(() => {
    if (seq !== scrambleSeq || !codeEl.isConnected) {
      animScope.clearInterval(id);
      return;
    }
    frame++;
    if (frame >= frames) {
      animScope.clearInterval(id);
      codeEl.innerHTML = colorCoded(finalValue, type); // exact real value
      return;
    }
    renderFrame();
  }, 32);
}

/** Strength meter fill grows when a new estimate lands. */
function animateMeter(): void {
  const fill = document.querySelector<HTMLElement>("#gen-meter .fill");
  if (!fill || reducedMotion()) return;
  fill.style.transitionDuration = ".6s";
  fill.style.transform = "scaleX(0)";
  animScope.raf(() => {
    fill.style.transform = "scaleX(1)";
  });
}

/** Copy pill (preview): rises over the generator card, then fades. */
function showCopyPill(anchorId: string): void {
  const pill = document.getElementById(anchorId);
  if (!pill) return;
  pill.classList.add("show");
  animScope.timeout(() => pill.classList.remove("show"), 1600);
}

/** Everything motion-related for a freshly rendered screen. */
function afterRenderAnimations(entering: boolean): void {
  positionNavThumb(entering);
  setupPauseWatchers();
  if (entering && !reducedMotion()) {
    document
      .querySelectorAll("[data-anim-in]")
      .forEach((el) => el.classList.add("anim-in"));
    animateCountUps();
    animateBars();
    animateGauges();
    animateDonut();
    animateSparklines();
    animateHealthCurveDraw();
  }
  startHealthMarkerTravel();
}

// ------------------------------------------------------------------ auto-lock
function resetIdleTimer(): void {
  window.clearTimeout(idleTimer);
  if (state.screen === "unlock" || state.screen === "create") return;
  if (!state.autoLockMin || state.autoLockMin <= 0) return; // never
  idleTimer = window.setTimeout(() => {
    void lockVault("Vault auto-locked after inactivity.");
  }, state.autoLockMin * 60_000);
}

/** True once the vault is locked (also defeats TS narrowing across awaits). */
function isLockedScreen(): boolean {
  return state.screen === "unlock" || state.screen === "create";
}

async function lockVault(message?: string): Promise<void> {
  cleanupAnimations(); // timers/observers/scramble closures die before secrets do
  stopTotpTicker();
  navThumbPrev = null;
  hideAllRevealed();
  closeModal();
  try {
    state.status = await api.lockVault();
  } catch {
    state.status = { exists: true, locked: true, recovery_enabled: state.status?.recovery_enabled ?? false };
  }
  state.screen = "unlock";
  state.unlockMode = "master";
  state.unlockError = "";
  state.stats = null;
  state.items = [];
  state.trashItems = [];
  state.health = null;
  state.authenticators = [];
  state.trashedAuthenticators = [];
  state.authQuery = "";
  stopAuthenticatorCards();
  void api.cancelAuthenticatorQr().catch(() => undefined);
  state.modalDetail = null;
  detailCache.clear();
  detailPending.clear();
  totpExpanded.clear();
  state.recoveryPending = null; // a shown-but-unconfirmed code never survives a lock
  state.genOutput = "";
  state.genStrength = null;
  state.genPassOutput = "";
  state.genPassEntropy = null;
  state.genUserOutput = "";
  state.genHistory = []; // session-only history clears when the vault locks
  state.genHistoryOpen = false;
  state.importReport = null;
  render();
  if (message) toast(message);
}

function hideAllRevealed(): void {
  for (const timer of revealed.values()) window.clearTimeout(timer);
  revealed.clear();
  totpExpanded.clear();
}

// ------------------------------------------------------------------ live TOTP
// One shared 250ms ticker updates every [data-totp-for] box in the DOM
// (list rows, detail modal, edit form): countdown ring + bar + seconds,
// refetching the code from the core when the window rolls over. The code
// lives only in that element's dataset; removing the element (lock,
// navigation, collapse) removes the code with it.
let totpTicker: number | undefined;

function formatTotpCode(code: string): string {
  const half = Math.ceil(code.length / 2);
  return code.length > 4 ? `${code.slice(0, half)} ${code.slice(half)}` : code;
}

function totpBoxHtml(itemId: string): string {
  return `<div class="totp-box" data-totp-for="${esc(itemId)}">
    <span class="totp-label">${I.clock} One-time code</span>
    <code class="totp-code" data-totp-code>··· ···</code>
    <span class="totp-ring" aria-hidden="true"><svg viewBox="0 0 24 24">
      <circle class="totp-ring-bg" cx="12" cy="12" r="10"/>
      <circle class="totp-ring-fg" cx="12" cy="12" r="10"/>
    </svg><span class="totp-secs" data-totp-secs>–</span></span>
    <span class="totp-bar" aria-hidden="true"><span class="totp-bar-fill" data-totp-bar></span></span>
    <button type="button" class="btn small" data-totp-copy="${esc(itemId)}">${I.copy} Copy</button>
  </div>`;
}

async function loadTotpInto(box: HTMLElement): Promise<void> {
  const itemId = box.dataset.totpFor as string;
  if (box.dataset.fetching) return;
  box.dataset.fetching = "1";
  try {
    const totp: TotpCode = await api.totpCode(itemId);
    if (!box.isConnected) return;
    box.dataset.code = totp.code;
    box.dataset.period = String(totp.period || 30);
    box.dataset.expiresAt = String(Date.now() + totp.seconds_remaining * 1000);
    const codeEl = box.querySelector("[data-totp-code]");
    if (codeEl) codeEl.textContent = formatTotpCode(totp.code);
    paintTotpBox(box);
  } catch (err) {
    if (box.isConnected) {
      const codeEl = box.querySelector("[data-totp-code]");
      if (codeEl) codeEl.textContent = "unavailable";
      toast(errorMessage(err), true);
    }
  } finally {
    delete box.dataset.fetching;
  }
}

function stopTotpTicker(): void {
  if (totpTicker !== undefined) window.clearInterval(totpTicker);
  totpTicker = undefined;
}

function paintTotpBox(box: HTMLElement): void {
  const period = Number(box.dataset.period || 30);
  const expiresAt = Number(box.dataset.expiresAt || 0);
  if (!expiresAt) return;
  const remainingMs = expiresAt - Date.now();
  if (remainingMs <= 0) {
    void loadTotpInto(box); // window rolled over: fetch the next code
    return;
  }
  const secs = Math.ceil(remainingMs / 1000);
  const fraction = Math.min(1, remainingMs / (period * 1000));
  const secsEl = box.querySelector("[data-totp-secs]");
  if (secsEl) secsEl.textContent = String(secs);
  const bar = box.querySelector<HTMLElement>("[data-totp-bar]");
  if (bar) bar.style.transform = `scaleX(${fraction.toFixed(4)})`; // linear countdown
  const ring = box.querySelector<SVGCircleElement>(".totp-ring-fg");
  if (ring) {
    const circumference = 2 * Math.PI * 10;
    ring.style.strokeDasharray = String(circumference);
    ring.style.strokeDashoffset = String(circumference * (1 - fraction));
  }
  box.classList.toggle("totp-urgent", secs <= 5);
}

function startTotpBoxes(root: ParentNode = document): void {
  const boxes = root.querySelectorAll<HTMLElement>("[data-totp-for]");
  if (boxes.length === 0) return;
  boxes.forEach((box) => {
    if (!box.dataset.code) void loadTotpInto(box);
    if (box.dataset.bound) return;
    box.dataset.bound = "1";
    box.querySelector<HTMLButtonElement>("[data-totp-copy]")?.addEventListener("click", () => {
      const code = box.dataset.code;
      if (code) void copyToClipboard(code, "One-time code");
      else toast("Code is still loading — try again in a second.", true);
    });
  });
  if (totpTicker === undefined) {
    totpTicker = window.setInterval(() => {
      const boxes = document.querySelectorAll<HTMLElement>("[data-totp-for]");
      if (boxes.length === 0) {
        stopTotpTicker(); // navigation/lock removed every box: no idle ticker
        return;
      }
      boxes.forEach(paintTotpBox);
    }, 250);
  }
}

// ------------------------------------------------------------------ data
async function refreshData(): Promise<void> {
  const [stats, categories, trash, trashedAuth] = await Promise.all([
    api.vaultStats(),
    api.listCategories(),
    api.listTrash(),
    api.listTrashedAuthenticators(),
  ]);
  state.stats = stats;
  state.categories = categories;
  state.trashItems = trash;
  state.trashedAuthenticators = trashedAuth;
  detailCache.clear();
}

async function refreshItems(): Promise<void> {
  state.items = await api.listItems(state.query, state.categoryFilter);
}

// ------------------------------------------------------------------ shell
function shellHtml(content: string): string {
  const nav: [Screen, string][] = [
    ["overview", "Overview"],
    ["vault", "Vault"],
    ["categories", "Categories"],
    ["generator", "Generator"],
    ["health", "Health"],
    ["authenticator", "Authenticator"],
    ["security", "Security"],
    ["trash", `Trash${state.trashItems.length + state.trashedAuthenticators.length ? `<span class="nav-badge">${state.trashItems.length + state.trashedAuthenticators.length}</span>` : ""}`],
  ];
  const lockOptions = [1, 5, 15, 30, 0]
    .map(
      (m) =>
        `<option value="${m}"${state.autoLockMin === m ? " selected" : ""}>${m === 0 ? "Never" : `${m} min`}</option>`,
    )
    .join("");
  return `<div class="app">
    <div class="top">
      <div class="logo"><img src="${logoUrl}" alt="" aria-hidden="true"></div><div class="brand">SamRev</div>
      <span class="chip">Local Vault Linux</span>
      <nav class="nav" aria-label="Main"><span class="nav-thumb" aria-hidden="true"></span>${nav
        .map(
          ([screen, label]) =>
            `<button type="button" data-nav="${screen}" class="${state.screen === screen ? "on" : ""}">${label}</button>`,
        )
        .join("")}</nav>
      <label class="search">${I.search}<input id="top-search" type="search" placeholder="Search items…" value="${esc(state.query)}" aria-label="Search items"><span class="kbd">Ctrl K</span></label>
      <label class="autolock">Auto-lock <select id="autolock" aria-label="Auto-lock after inactivity">${lockOptions}</select></label>
      <button type="button" class="iconbtn" id="lock-btn" title="Lock vault" aria-label="Lock vault">${I.unlock}</button>
      <div class="avatar" aria-hidden="true">SR</div>
    </div>
    <div class="status" data-anim-watch><span class="dot"></span> Vault unlocked · local only · no cloud · no telemetry ${sampleBadge()}</div>
    ${content}
  </div>
  ${state.modal ? modalHtml() : ""}`;
}

function bindShell(): void {
  document.querySelectorAll<HTMLButtonElement>("[data-nav]").forEach((btn) => {
    btn.addEventListener("click", () => void goTo(btn.dataset.nav as Screen));
  });
  const search = document.getElementById("top-search") as HTMLInputElement | null;
  search?.addEventListener(
    "input",
    debounce(() => {
      state.query = search.value;
      if (state.screen !== "vault") {
        void goTo("vault", false).then(() => {
          const el = document.getElementById("top-search") as HTMLInputElement | null;
          el?.focus();
          el?.setSelectionRange(el.value.length, el.value.length);
        });
      } else {
        void refreshItems()
          .then(() => renderPreservingSearch("top-search"))
          .catch((err) => toast(errorMessage(err), true));
      }
    }, 180),
  );
  document.getElementById("autolock")?.addEventListener("change", (e) => {
    state.autoLockMin = Number((e.target as HTMLSelectElement).value);
    localStorage.setItem("samrev.autolock", String(state.autoLockMin));
    resetIdleTimer();
    toast(state.autoLockMin === 0 ? "Auto-lock off." : `Auto-lock after ${state.autoLockMin} min idle.`);
    if (state.screen === "overview") render();
  });
  document.getElementById("lock-btn")?.addEventListener("click", () => void lockVault("Vault locked."));
  bindModal();
}

async function goTo(screen: Screen, refetch = true): Promise<void> {
  state.screen = screen;
  hideAllRevealed();
  if (refetch) {
    try {
      await refreshData();
      if (screen === "vault") await refreshItems();
      if (screen === "health") state.health = await api.healthReport();
      if (screen === "authenticator") state.authenticators = await api.listAuthenticators("");
    } catch (err) {
      toast(errorMessage(err), true);
    }
  } else if (screen === "vault") {
    await refreshItems().catch((err) => toast(errorMessage(err), true));
  }
  render();
  resetIdleTimer();
}

// ------------------------------------------------------------------ generator helpers
/**
 * Color-coded generator output (reference style, our colors): digits blue,
 * symbols orange-red, letters default. Passphrase/username stay plain with
 * only digits colored.
 */
function colorCoded(value: string, type: GenTab = "password"): string {
  return [...value]
    .map((ch) => {
      if (/[0-9]/.test(ch)) return `<span class="gen-digit">${esc(ch)}</span>`;
      if (type === "password" && /[^A-Za-z0-9]/.test(ch)) {
        return `<span class="gen-symbol">${esc(ch)}</span>`;
      }
      return esc(ch);
    })
    .join("");
}

let genHistorySeq = 0;
function recordGenHistory(type: GenTab, value: string): void {
  if (!value) return;
  state.genHistory.unshift({ id: ++genHistorySeq, type, value, at: Date.now() });
  state.genHistory = state.genHistory.slice(0, 20);
  const list = document.getElementById("gen-history-list");
  if (list) list.innerHTML = genHistoryListHtml();
  const count = document.getElementById("gen-history-count");
  if (count) count.textContent = state.genHistory.length ? String(state.genHistory.length) : "";
}

function genHistoryListHtml(): string {
  if (state.genHistory.length === 0) {
    return '<p class="hint" style="margin:0">Nothing generated yet this session.</p>';
  }
  const label = { password: "Password", passphrase: "Passphrase", username: "Username" } as const;
  return state.genHistory
    .map(
      (h) => `<div class="gen-history-row">
        <span class="gen-history-type">${label[h.type]}</span>
        <span class="gen-history-time">${esc(
          new Date(h.at).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
        )}</span>
        <code class="gen-history-value" title="${esc(h.value)}">${colorCoded(h.value, h.type)}</code>
        <button type="button" class="iconbtn" data-gen-history-copy="${h.id}" title="Copy" aria-label="Copy ${label[h.type].toLowerCase()} from history">${I.copy}</button>
      </div>`,
    )
    .join("");
}

function currentGenOutput(): string {
  return state.genTab === "password"
    ? state.genOutput
    : state.genTab === "passphrase"
      ? state.genPassOutput
      : state.genUserOutput;
}

function currentGenError(): string | null {
  return state.genTab === "password"
    ? validateGeneratorConfig(state.genConfig)
    : state.genTab === "passphrase"
      ? validatePassphraseConfig(state.passConfig)
      : validateUsernameConfig(state.userConfig);
}

// ------------------------------------------------------------------ overview
function kpiCard(
  label: string,
  value: number,
  sub: string,
  pill: string,
  points: number[],
  color: string,
  index: number,
): string {
  return `<div class="card kpi lift rise" data-anim-in data-anim-watch style="--i:${index}"><div class="lab">${esc(label)} ${pill}</div>
    <div class="num" data-count="${value}" data-count-delay="${250 + index * 90}">${value}</div><div class="sub">${esc(sub)}</div>
    ${sparkline(api.sample ? points : [value], color)}</div>`;
}

function heatCell(band: number, value: number, index: number): string {
  const v = clamp(Math.round(value), 0, 100);
  let cls = "o5";
  if (v > 0) {
    if (band === 0) cls = v >= 45 ? "o1" : v >= 25 ? "o2" : "o3";
    else if (band === 1) cls = v >= 35 ? "o2" : "o3";
    else if (band === 2) cls = v >= 25 ? "o3" : "o4";
    else cls = "o4";
  }
  return `<td class="cell ${cls}" data-anim-in style="--i:${Math.min(index, 40)}" title="${v}% in this age band">${v}%</td>`;
}

function insightHtml(stats: Stats): string {
  if (state.insightDismissed) {
    return `<div class="card lift rise" data-anim-in style="--i:6"><h3>Insight dismissed</h3><div class="hint">It comes back next time you unlock.</div>
      <button type="button" class="btn small" data-insight-show>Show again</button></div>`;
  }
  let headline: string;
  let action: string;
  let actionLabel: string;
  if (stats.total === 0) {
    headline = `Your vault is empty. Add your <mark>first item</mark> to get started.`;
    action = "add";
    actionLabel = "Add item";
  } else if (stats.reused_items > 0) {
    headline = `<span data-count="${stats.reused_groups}" data-count-delay="700">${stats.reused_groups}</span> reused password${stats.reused_groups === 1 ? "" : "s"} protect${stats.reused_groups === 1 ? "s" : ""} <mark><span data-count="${stats.reused_items}" data-count-delay="760">${stats.reused_items}</span> accounts</mark>. Fixing them lifts your score most.`;
    action = "health";
    actionLabel = "Fix first";
  } else if (stats.weak > 0) {
    headline = `<span data-count="${stats.weak}" data-count-delay="700">${stats.weak}</span> weak password${stats.weak === 1 ? "" : "s"} can be replaced with <mark>strong generated ones</mark>.`;
    action = "health";
    actionLabel = "See weak logins";
  } else if (stats.old > 0) {
    headline = `<span data-count="${stats.old}" data-count-delay="700">${stats.old}</span> password${stats.old === 1 ? " is" : "s are"} older than a year. <mark>Rotating them</mark> keeps the vault fresh.`;
    action = "health";
    actionLabel = "Review health";
  } else if (stats.no_totp_count > 0) {
    headline = `<span data-count="${stats.no_totp_count}" data-count-delay="700">${stats.no_totp_count}</span> login${stats.no_totp_count === 1 ? " has" : "s have"} no <mark>two-factor code</mark> yet. Adding TOTP is the next upgrade.`;
    action = "health";
    actionLabel = "Add 2FA";
  } else {
    headline = `No weak, reused or old passwords. Your vault is in <mark>great shape</mark>.`;
    action = "vault";
    actionLabel = "Open vault";
  }
  return `<div class="card insight lift rise" data-anim-in data-anim-watch style="--i:6"><span class="tag">✦ SamRev noticed</span>
    <h2>${headline}</h2>
    <button type="button" class="btn" data-insight-action="${action}">${actionLabel}</button>
    <button type="button" class="btn ghost" data-insight-later>Later</button></div>`;
}

function alertsHtml(stats: Stats): string {
  const alerts: { bg: string; fg: string; icon: string; text: string; sub: string; hot?: boolean }[] = [];
  if (stats.reused_items > 0) {
    alerts.push({
      bg: "#3d1410", fg: "#ff9a86", icon: "!",
      text: `Reused password on ${stats.reused_items} accounts (${stats.reused_groups} group${stats.reused_groups === 1 ? "" : "s"})`,
      sub: "High priority · fix first",
      hot: true,
    });
  }
  if (stats.weak > 0) {
    alerts.push({
      bg: "#14263d", fg: "#8fc0ff", icon: "↗",
      text: `${stats.weak} weak password${stats.weak === 1 ? "" : "s"} can be strengthened`,
      sub: "Generator is ready",
    });
  }
  if (stats.old > 0) {
    alerts.push({
      bg: "#2a1a3d", fg: "#c9a6ff", icon: "◷",
      text: `${stats.old} password${stats.old === 1 ? " is" : "s are"} older than 1 year`,
      sub: "Rotate when you can",
    });
  }
  if (stats.no_totp_count > 0) {
    alerts.push({
      bg: "#2a1a0e", fg: "#ffb37a", icon: "◷",
      text: `${stats.no_totp_count} of ${stats.total_logins} logins have no two-factor code`,
      sub: "Add TOTP in the Health report",
    });
  }
  if (alerts.length === 0) {
    alerts.push({
      bg: "#12351f", fg: "#6fe08c", icon: "✓",
      text: stats.total === 0 ? "No items yet — nothing at risk" : "All local checks pass",
      sub: "No weak, reused or old passwords",
    });
  }
  alerts.push({
    bg: "#12351f", fg: "#6fe08c", icon: "✓",
    text: api.sample ? "Sample mode — no real vault is open" : "Vault stays on this PC",
    sub: api.sample ? "Fake items only, nothing is saved" : "No cloud, no account, no telemetry",
  });
  return alerts
    .slice(0, 5)
    .map(
      (a, i) => `<div class="alert${a.hot ? " hot" : ""}" data-anim-in style="--i:${i}"><div class="ic" style="background:${a.bg};color:${a.fg}">${a.icon}</div>
        <p>${esc(a.text)}<br><small>${esc(a.sub)}</small></p></div>`,
    )
    .join("");
}

function overviewHtml(): string {
  const stats = state.stats as Stats;
  const slices = donutSlices(stats.categories);
  const strengthRows: [string, number, string][] = [
    ["Excellent", stats.strength.excellent, ""],
    ["Good", stats.strength.good, "blue"],
    ["Fair", stats.strength.fair, "grey"],
    ["Weak", stats.strength.weak, "red"],
  ];
  const heatRows = stats.age_by_category
    .map(
      (row, rowIndex) =>
        `<tr><td class="rowlab" title="${esc(row.category)}">${esc(row.category)}</td>${row.bands
          .map((v, band) => heatCell(band, v, rowIndex * row.bands.length + band))
          .join("")}</tr>`,
    )
    .join("");
  return `
  <div class="head rise" data-anim-in style="--i:0"><h1>Vault Pulse</h1><div class="spacer"></div>
    <button type="button" class="btn" id="backup-btn" title="Export or restore an encrypted backup">${I.archive} Encrypted backup</button>
    <button type="button" class="btn orange" data-add-item>${I.plus} Add item</button></div>
  <div class="grid">
    <div>
      <div class="kpis">
        ${kpiCard("Total items", stats.total, `${stats.total_logins} logins + ${stats.total - stats.total_logins} more`, '<span class="pill neutral">local</span>', [12, 13, 14, 16, 17, 19, stats.total], "#ff7a1a", 0)}
        ${kpiCard("Weak passwords", stats.weak, "below strength target", stats.weak ? '<span class="pill warn">fix</span>' : '<span class="pill up">ok</span>', [6, 5, 6, 4, 4, 3, stats.weak], "#8a857d", 1)}
        ${kpiCard("Reused", stats.reused_items, "same password, many sites", stats.reused_items ? '<span class="pill bad">risk</span>' : '<span class="pill up">ok</span>', [7, 7, 6, 6, 5, 4, stats.reused_items], "#ff6a4d", 2)}
        ${kpiCard("Older than 1 year", stats.old, "time for fresh passwords", stats.old ? '<span class="pill warn">rotate</span>' : '<span class="pill up">ok</span>', [9, 8, 8, 7, 7, 6, stats.old], "#ff7a1a", 3)}
      </div>
      <div class="row2">
        <div class="card lift rise" data-anim-in data-anim-watch style="--i:4">
          <h3>Vault health</h3>
          <div class="big"><span data-count="${clamp(stats.score, 0, 100)}" data-count-delay="350">${clamp(stats.score, 0, 100)}</span> <small>${api.sample ? "sample curve" : "current score"}</small></div>
          ${healthChart(stats.score, api.sample)}
          <div class="note">✦ ${
            api.sample
              ? "<b>Sample data:</b> this curve is illustrative. In your real vault only real scores are shown."
              : "<b>Honest chart:</b> history builds up as you use the vault — no invented past scores."
          }</div>
        </div>
        <div class="card lift rise" data-anim-in data-anim-watch style="--i:5">
          <h3>Password age by category</h3><div class="hint">Each square = share of items in that age band</div>
          ${
            heatRows
              ? `<table class="heat"><tr><th></th><th>&lt;3m</th><th>3–6m</th><th>6–12m</th><th>1–2y</th><th>2y+</th></tr>${heatRows}</table>
                 <div class="legend">Fresh <i style="background:#ff7a1a"></i><i style="background:#b84a0d"></i><i style="background:#6e3410"></i><i style="background:#2a1a0e"></i> Old</div>`
              : '<div class="hint">No items yet — add one and its age will show here.</div>'
          }
        </div>
      </div>
      <div class="row3">
        ${insightHtml(stats)}
        <div class="card lift rise" data-anim-in data-anim-watch style="--i:7"><h3>Strength distribution</h3><div class="hint">${stats.total_logins} login${stats.total_logins === 1 ? "" : "s"}</div>
          ${strengthRows
            .map(
              ([label, count, cls], i) =>
                `<div class="bar-row"><span>${label}</span><div class="track"><div class="fill ${cls}" data-grow data-grow-delay="${650 + i * 140}" style="width:${stats.total_logins ? Math.round((count / stats.total_logins) * 100) : 0}%"></div></div><b data-count="${count}" data-count-delay="${650 + i * 140}" data-count-duration="900">${count}</b></div>`,
            )
            .join("")}
        </div>
        <div class="card lift rise" data-anim-in data-anim-watch style="--i:8"><h3>Categories</h3><div class="hint">Where your items live</div>
          <div class="donutwrap">${donut(slices, stats.total)}
            <div class="legend2">${
              slices.length
                ? slices
                    .map(
                      (s, i) =>
                        `<div class="dleg-item" data-anim-in style="--i:${i}"><i style="background:${s.color}"></i>${esc(s.name)} <b>${stats.total ? Math.round((s.count / stats.total) * 100) : 0}%</b></div>`,
                    )
                    .join("")
                : "<div>No categories yet</div>"
            }</div>
          </div>
        </div>
        <div class="card lift rise" data-anim-in data-anim-watch style="--i:9"><h3>Generator</h3><div class="hint">Strong password, made locally</div>
          <div class="genout genout-flex" id="ov-gen-out"><code>${state.genOutput ? colorCoded(state.genOutput) : "Press generate"}</code></div>
          <div class="ov-gen-lenrow">
            <label for="ov-gen-len">Length</label>
            <input type="number" id="ov-gen-len" min="12" max="128" step="1" value="${Number.isFinite(state.genConfig.length) ? state.genConfig.length : ""}" aria-label="Password length">
            <span class="hint" style="margin:0">12–128 characters</span>
          </div>
          <div class="gen-error" id="ov-gen-error" role="alert" ${validateGeneratorConfig(state.genConfig) ? "" : "hidden"}>${esc(validateGeneratorConfig(state.genConfig) ?? "")}</div>
          <div class="genrow genrow-pill">
            <span class="copy-pill" id="ov-copy-pill" aria-hidden="true">Copied ✓ clears in 30s</span>
            <button type="button" class="btn orange small" id="ov-gen-btn" ${validateGeneratorConfig(state.genConfig) ? "disabled" : ""}>Generate</button>
            <button type="button" class="btn small" id="ov-gen-copy">Copy</button>
          </div>
          <div class="hint" style="margin:8px 0 0">Copy clears the clipboard after 30s.</div>
        </div>
      </div>
    </div>
    <div class="right">
      <div class="card gauge lift rise" data-anim-in data-anim-watch style="--i:4">
        <h3 style="text-align:left">Security score</h3>
        ${gauge(stats.score)}
        <div class="score" data-count="${clamp(stats.score, 0, 100)}" data-count-delay="450" data-count-duration="1400">${clamp(stats.score, 0, 100)}</div><div class="of">of 100</div>
        <div class="mini" data-anim-in style="--i:0"><span>Encryption</span><b>${api.sample ? "Sample mode" : "Argon2id + AEAD"}</b></div>
        <div class="mini" data-anim-in style="--i:1"><span>Auto-lock</span><b>${state.autoLockMin === 0 ? "Off" : `${state.autoLockMin} minutes`}</b></div>
        <div class="mini" data-anim-in style="--i:2"><span>Items</span><b>${stats.total} (${stats.total_logins} logins)</b></div>
        <div class="mini" data-anim-in style="--i:3"><span>Logins with 2FA</span><b>${stats.total_logins - stats.no_totp_count} of ${stats.total_logins}</b></div>
        <div class="mini" data-anim-in style="--i:4"><span>Recovery kit</span><b>${state.status?.recovery_enabled ? "Enabled" : "Not set up"}</b></div>
        <div class="mini" data-anim-in style="--i:5"><span>Trash</span><b>${state.trashItems.length + state.trashedAuthenticators.length} entr${state.trashItems.length + state.trashedAuthenticators.length === 1 ? "y" : "ies"}</b></div>
        <div class="mini" data-anim-in style="--i:6"><span>Cloud / telemetry</span><b>None</b></div>
      </div>
      <div class="card lift rise" data-anim-in data-anim-watch style="--i:5"><h3>Alerts</h3><div class="hint">Local checks only — nothing leaves this PC</div>
        ${alertsHtml(stats)}
      </div>
    </div>
  </div>`;
}

function bindOverview(): void {
  document.getElementById("backup-btn")?.addEventListener("click", () => openBackupDialog("export"));
  document.querySelector("[data-insight-later]")?.addEventListener("click", () => {
    state.insightDismissed = true;
    render();
  });
  document.querySelector("[data-insight-show]")?.addEventListener("click", () => {
    state.insightDismissed = false;
    render();
  });
  document.querySelector<HTMLButtonElement>("[data-insight-action]")?.addEventListener("click", (e) => {
    const action = (e.currentTarget as HTMLButtonElement).dataset.insightAction;
    if (action === "add") openItemModal(null);
    else if (action === "generator") void goTo("generator");
    else if (action === "health") void goTo("health");
    else {
      state.categoryFilter = null;
      state.query = "";
      void goTo("vault");
    }
  });
  const len = document.getElementById("ov-gen-len") as HTMLInputElement | null;
  len?.addEventListener("input", () => {
    state.genConfig.length = len.value === "" ? Number.NaN : Number(len.value);
    const error = validateGeneratorConfig(state.genConfig);
    const box = document.getElementById("ov-gen-error");
    if (box) {
      box.hidden = !error;
      box.textContent = error ?? "";
    }
    const btn = document.getElementById("ov-gen-btn") as HTMLButtonElement | null;
    if (btn) btn.disabled = !!error;
  });
  document.getElementById("ov-gen-btn")?.addEventListener("click", () => void generateInto("ov-gen-out"));
  document.getElementById("ov-gen-copy")?.addEventListener("click", () => {
    // Copies the real generated value from state, even mid-scramble.
    if (state.genOutput) {
      void copyToClipboard(state.genOutput, "Generated password").then((ok) => {
        if (ok) showCopyPill("ov-copy-pill");
      });
    } else toast("Generate a password first.", true);
  });
}

async function generateInto(outputId: string): Promise<void> {
  const error = validateGeneratorConfig(state.genConfig);
  if (error) {
    toast(error, true);
    return;
  }
  let generated: string;
  try {
    generated = await api.generatePassword(state.genConfig);
  } catch (err) {
    toast(errorMessage(err), true);
    return;
  }
  if (isLockedScreen()) return; // locked mid-generate: drop it
  state.genOutput = generated;
  state.genStrength = await estimate(state.genOutput);
  if (isLockedScreen()) {
    state.genOutput = "";
    state.genStrength = null;
    return;
  }
  recordGenHistory("password", state.genOutput);
  const out = document.getElementById(outputId);
  if (out) {
    const code = out.querySelector<HTMLElement>("code");
    if (code) scrambleInto(code, state.genOutput);
    else out.innerHTML = colorCoded(state.genOutput);
  }
  const meter = document.getElementById("gen-meter");
  if (meter) {
    meter.innerHTML = meterHtml(state.genStrength);
    animateMeter();
  }
}

// ------------------------------------------------------------------ vault
function visibleItems(): ItemMeta[] {
  return state.items.filter(
    (it) =>
      (state.typeFilter === "all" || it.type === state.typeFilter) &&
      (!state.favoritesOnly || it.favorite),
  );
}

/** "expired" / "soon" (within 2 months) for an MM/YY expiry, else null. */
function expiryState(expiry: string): "expired" | "soon" | null {
  const m = /^(\d{1,2})[/-](\d{2}|\d{4})$/.exec(expiry.trim());
  if (!m) return null;
  const month = Number(m[1]);
  const year = m[2].length === 2 ? 2000 + Number(m[2]) : Number(m[2]);
  if (month < 1 || month > 12) return null;
  const endOfMonth = new Date(year, month, 0, 23, 59, 59).getTime();
  if (endOfMonth < Date.now()) return "expired";
  if (endOfMonth - Date.now() < 62 * 86_400_000) return "soon";
  return null;
}

function itemSub(item: ItemMeta): string {
  const detail = detailCache.get(item.id);
  switch (item.type) {
    case "login":
      return [item.username, hostOf(item.url)].filter(Boolean).join(" · ") || "Login";
    case "note": {
      const preview = (detail?.note_body ?? "")
        .split("\n")
        .map((line) => line.trim())
        .find(Boolean);
      return preview ? (preview.length > 96 ? `${preview.slice(0, 96)}…` : preview) : "Secure note";
    }
    case "card": {
      const masked = `${item.card_brand || "Card"} •••• ${item.card_last4 || "????"}`;
      const extra = [detail?.expiry ? `expires ${detail.expiry}` : "", detail?.cardholder ?? ""]
        .filter(Boolean)
        .join(" · ");
      return extra ? `${masked} · ${extra}` : masked;
    }
    case "identity":
      return [detail?.full_name ?? "", detail?.email ?? ""].filter(Boolean).join(" · ") || "Identity";
  }
}

function itemRowHtml(item: ItemMeta, index = 99): string {
  const detail = detailCache.get(item.id);
  const tags = item.tags.map((t) => `<span class="tagchip">${esc(t)}</span>`).join(" ");
  const tileContent =
    item.type === "login"
      ? esc((item.title.trim()[0] ?? "?").toUpperCase())
      : typeIcon(item.type);
  const expiry = item.type === "card" && detail ? expiryState(detail.expiry) : null;

  const meta: string[] = [];
  if (item.category) meta.push(`<span class="tagchip">${esc(item.category)}</span>`);
  if (item.type === "login") {
    meta.push(strengthPill(item));
    if (item.reused) {
      meta.push('<span class="pill bad" title="This password is used on other items too">reused</span>');
    }
    if (item.has_totp) {
      meta.push('<span class="pill totp-pill" title="Two-factor code stored in SamRev">2FA</span>');
    }
    meta.push(`<span class="age" title="Password age">${ageLabel(item.age_days)}</span>`);
  } else {
    meta.push(`<span class="pill neutral">${TYPE_LABELS[item.type]}</span>`);
    if (expiry === "expired") meta.push('<span class="pill bad">expired</span>');
    else if (expiry === "soon") meta.push('<span class="pill warn">expires soon</span>');
    meta.push(
      `<span class="age" title="Last updated">${esc(dateLabel(item.updated_at))}</span>`,
    );
  }

  const actions: string[] = [];
  if (item.type === "login") {
    if (item.has_totp) {
      actions.push(
        `<button type="button" class="iconbtn${totpExpanded.has(item.id) ? " on" : ""}" data-totp="${esc(item.id)}" title="Show one-time code" aria-label="Show one-time code for ${esc(item.title)}">${I.clock}</button>`,
      );
    }
    actions.push(
      `<button type="button" class="iconbtn" data-reveal="${esc(item.id)}" title="Reveal password (auto-hides in 15s)" aria-label="Reveal password for ${esc(item.title)}">${I.eye}</button>`,
      `<button type="button" class="iconbtn" data-copy="${esc(item.id)}" title="Copy password (clipboard clears in 30s)" aria-label="Copy password for ${esc(item.title)}">${I.copy}</button>`,
    );
  } else if (item.type === "note") {
    actions.push(
      `<button type="button" class="iconbtn" data-detail="${esc(item.id)}" title="View note" aria-label="View ${esc(item.title)}">${I.eye}</button>`,
      `<button type="button" class="iconbtn" data-copy-note="${esc(item.id)}" title="Copy note (clipboard clears in 30s)" aria-label="Copy ${esc(item.title)}">${I.copy}</button>`,
    );
  } else if (item.type === "card") {
    actions.push(
      `<button type="button" class="iconbtn" data-reveal-card="${esc(item.id)}" title="Reveal card number and CVV (auto-hides in 15s)" aria-label="Reveal card ${esc(item.title)}">${I.eye}</button>`,
      `<button type="button" class="iconbtn" data-copy-card="${esc(item.id)}" title="Copy card number (clipboard clears in 30s)" aria-label="Copy card number for ${esc(item.title)}">${I.copy}</button>`,
    );
  } else {
    actions.push(
      `<button type="button" class="iconbtn" data-detail="${esc(item.id)}" title="View identity" aria-label="View ${esc(item.title)}">${I.eye}</button>`,
      `<button type="button" class="iconbtn" data-copy-email="${esc(item.id)}" title="Copy email (clipboard clears in 30s)" aria-label="Copy email for ${esc(item.title)}">${I.copy}</button>`,
    );
  }
  actions.push(
    `<button type="button" class="iconbtn" data-edit="${esc(item.id)}" title="Edit" aria-label="Edit ${esc(item.title)}">${I.edit}</button>`,
    `<button type="button" class="iconbtn danger" data-delete="${esc(item.id)}" title="Move to trash" aria-label="Move ${esc(item.title)} to trash">${I.trash}</button>`,
  );

  return `<div class="item${index < 12 ? " rise" : ""}"${index < 12 ? ` data-anim-in data-anim-watch style="--i:${index + 3}"` : ""} data-item="${esc(item.id)}">
    <div class="item-main">
      <div class="tile${item.type !== "login" ? " tile-icon" : ""}" style="background:${categoryColor(item.category || "?")}" aria-hidden="true">${tileContent}</div>
      <div class="item-id">
        <div class="item-title"><button type="button" class="item-title-btn" data-detail="${esc(item.id)}" title="View details">${esc(item.title)}</button> ${tags}</div>
        <div class="item-sub">${esc(itemSub(item))}</div>
      </div>
      <div class="item-meta">
        ${meta.join("")}
        <button type="button" class="star${item.favorite ? " on" : ""}" data-fav="${esc(item.id)}" title="${item.favorite ? "Remove favorite" : "Mark favorite"}" aria-label="Toggle favorite for ${esc(item.title)}">${I.star}</button>
        <div class="row-actions">${actions.join("")}</div>
      </div>
    </div>
    <div class="reveal-slot">${totpExpanded.has(item.id) ? `<div class="reveal totp-reveal">${totpBoxHtml(item.id)}</div>` : ""}</div>
  </div>`;
}

function vaultListHtml(): string {
  const items = visibleItems();
  if (items.length === 0) {
    const filtered = state.query || state.categoryFilter || state.favoritesOnly || state.typeFilter !== "all";
    const typeName =
      state.typeFilter === "all" ? "items" : `${TYPE_LABELS[state.typeFilter].toLowerCase()}s`;
    return `<div class="empty"><h3>${filtered ? "No items match" : "Your vault is empty"}</h3>
      <p>${filtered ? `No ${typeName} match this search and filters. Try clearing them.` : "Add your first login, note, card or identity — it stays encrypted on this PC."}</p>
      ${filtered ? '<button type="button" class="btn" data-clear-filters>Clear filters</button>' : `<button type="button" class="btn orange" data-add-item>${I.plus} Add item</button>`}
      </div>`;
  }
  return `<div class="items">${items.map((it, i) => itemRowHtml(it, i)).join("")}</div>`;
}

function vaultHtml(): string {
  const counts = new Map((state.stats?.categories ?? []).map((c) => [c.name, c.count]));
  const chip = (label: string, value: string | null, count?: number) =>
    `<button type="button" data-chip="${value === null ? "" : esc(value)}" class="${state.categoryFilter === value && !state.favoritesOnly ? "on" : ""}">${esc(label)}${count !== undefined ? `<span class="count">${count}</span>` : ""}</button>`;
  const typeCounts = new Map<ItemType, number>();
  for (const it of state.items) typeCounts.set(it.type, (typeCounts.get(it.type) ?? 0) + 1);
  const typeChip = (label: string, value: TypeFilter) => {
    const count = value === "all" ? state.items.length : (typeCounts.get(value) ?? 0);
    return `<button type="button" data-type-chip="${value}" class="${state.typeFilter === value ? "on" : ""}">${label}<span class="count">${count}</span></button>`;
  };
  return `
  <div class="head rise" data-anim-in style="--i:0"><h1>Vault</h1><div class="spacer"></div>
    <button type="button" class="btn orange" data-add-item>${I.plus} Add item</button></div>
  <div class="vault-tools rise" data-anim-in style="--i:1">
    <label class="search">${I.search}<input id="vault-search" type="search" placeholder="Search title, username, note, card, identity…" value="${esc(state.query)}" aria-label="Search vault"></label>
    <span class="hint" style="color:var(--faint);font-size:12px">Reveal auto-hides in 15s · copy clears the clipboard in 30s · cards stay masked until you reveal them</span>
  </div>
  <div class="chips-row rise" data-anim-in style="--i:2"><span class="chips-label">Type</span><div class="chips">
    ${typeChip("All", "all")}
    ${typeChip("Logins", "login")}
    ${typeChip("Notes", "note")}
    ${typeChip("Cards", "card")}
    ${typeChip("Identities", "identity")}
  </div></div>
  <div class="chips-row rise" data-anim-in style="--i:2"><span class="chips-label">Category</span><div class="chips">
    ${chip("All", null, state.stats?.total)}
    ${state.categories.map((c) => chip(c, c, counts.get(c) ?? 0)).join("")}
    <button type="button" data-chip-fav class="${state.favoritesOnly ? "on" : ""}">★ Favorites</button>
  </div></div>
  <div id="vault-list">${vaultListHtml()}</div>`;
}

function syncVaultSearch(): void {
  const el = document.getElementById("vault-search") as HTMLInputElement | null;
  if (el && el.value !== state.query) el.value = state.query;
}

function renderVaultList(): void {
  const list = document.getElementById("vault-list");
  if (list) {
    list.innerHTML = vaultListHtml();
    bindItemRows(list);
    ensureDetailPreviews();
  }
}

/**
 * Note previews, card expiry and identity name/email live in the details
 * DTO (the list DTO only carries type/has_totp/brand/last4), so fetch
 * details for visible non-login rows once and re-render with previews.
 */
function ensureDetailPreviews(): void {
  const wanted = visibleItems().filter(
    (it) => it.type !== "login" && !detailCache.has(it.id) && !detailPending.has(it.id),
  );
  if (wanted.length === 0) return;
  for (const it of wanted) detailPending.add(it.id);
  void Promise.allSettled(
    wanted.map(async (it) => {
      const details = await api.getItemDetails(it.id);
      detailCache.set(it.id, details);
    }),
  ).then(() => {
    for (const it of wanted) detailPending.delete(it.id);
    if (state.screen === "vault") renderVaultList();
  });
}

function renderPreservingSearch(inputId: string): void {
  const before = document.getElementById(inputId) as HTMLInputElement | null;
  const caret = before?.selectionStart ?? null;
  render();
  const after = document.getElementById(inputId) as HTMLInputElement | null;
  if (after) {
    after.focus();
    if (caret !== null) after.setSelectionRange(caret, caret);
  }
}

function bindVault(): void {
  const search = document.getElementById("vault-search") as HTMLInputElement | null;
  search?.addEventListener(
    "input",
    debounce(() => {
      state.query = search.value;
      const top = document.getElementById("top-search") as HTMLInputElement | null;
      if (top) top.value = state.query;
      void refreshItems()
        .then(() => renderPreservingSearch("vault-search"))
        .catch((err) => toast(errorMessage(err), true));
    }, 160),
  );
  document.querySelectorAll<HTMLButtonElement>("[data-type-chip]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.typeFilter = btn.dataset.typeChip as TypeFilter;
      render();
    });
  });
  document.querySelectorAll<HTMLButtonElement>("[data-chip]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.favoritesOnly = false;
      state.categoryFilter = btn.dataset.chip ? btn.dataset.chip : null;
      void refreshItems()
        .then(render)
        .catch((err) => toast(errorMessage(err), true));
    });
  });
  document.querySelector("[data-chip-fav]")?.addEventListener("click", () => {
    state.favoritesOnly = !state.favoritesOnly;
    render();
  });
  const list = document.getElementById("vault-list");
  if (list) {
    bindItemRows(list);
    ensureDetailPreviews();
  }
}

function bindItemRows(root: HTMLElement): void {
  root.querySelector("[data-clear-filters]")?.addEventListener("click", () => {
    state.query = "";
    state.categoryFilter = null;
    state.typeFilter = "all";
    state.favoritesOnly = false;
    void refreshItems().then(render);
  });
  root.querySelectorAll<HTMLButtonElement>("[data-fav]").forEach((btn) =>
    btn.addEventListener("click", () => void toggleFavorite(btn.dataset.fav as string)),
  );
  root.querySelectorAll<HTMLButtonElement>("[data-detail]").forEach((btn) =>
    btn.addEventListener("click", () => openDetail(btn.dataset.detail as string)),
  );
  root.querySelectorAll<HTMLButtonElement>("[data-totp]").forEach((btn) =>
    btn.addEventListener("click", () => toggleTotp(btn)),
  );
  root.querySelectorAll<HTMLButtonElement>("[data-reveal]").forEach((btn) =>
    btn.addEventListener("click", () => void toggleReveal(btn)),
  );
  root.querySelectorAll<HTMLButtonElement>("[data-reveal-card]").forEach((btn) =>
    btn.addEventListener("click", () => void toggleCardReveal(btn)),
  );
  root.querySelectorAll<HTMLButtonElement>("[data-copy]").forEach((btn) =>
    btn.addEventListener("click", () => void copyItemPassword(btn.dataset.copy as string)),
  );
  root.querySelectorAll<HTMLButtonElement>("[data-copy-card]").forEach((btn) =>
    btn.addEventListener("click", () => void copyCardNumber(btn.dataset.copyCard as string)),
  );
  root.querySelectorAll<HTMLButtonElement>("[data-copy-note]").forEach((btn) =>
    btn.addEventListener("click", () => void copyNoteBody(btn.dataset.copyNote as string)),
  );
  root.querySelectorAll<HTMLButtonElement>("[data-copy-email]").forEach((btn) =>
    btn.addEventListener("click", () => void copyIdentityEmail(btn.dataset.copyEmail as string)),
  );
  root.querySelectorAll<HTMLButtonElement>("[data-edit]").forEach((btn) =>
    btn.addEventListener("click", () => openItemModal(btn.dataset.edit as string)),
  );
  root.querySelectorAll<HTMLButtonElement>("[data-delete]").forEach((btn) =>
    btn.addEventListener("click", () => {
      const id = btn.dataset.delete as string;
      const item = state.items.find((it) => it.id === id);
      state.modal = { kind: "delete", editingId: null, deleteId: id, deleteTitle: item?.title ?? "this item" };
      render();
    }),
  );
  bindAddButtons(root);
  startTotpBoxes(root);
}

/** Full input from details, secrets left empty (= keep existing). */
function inputFromDetails(d: ItemDetails): ItemInput {
  return {
    ...emptyItemInput(d.type),
    title: d.title,
    category: d.category,
    tags: [...d.tags],
    favorite: d.favorite,
    notes: d.notes,
    username: d.username,
    password: null,
    url: d.url,
    totp: null,
    clear_totp: false,
    note_body: d.note_body ?? "",
    cardholder: d.cardholder ?? "",
    card_number: "",
    expiry: d.expiry ?? "",
    cvv: "",
    full_name: d.full_name ?? "",
    email: d.email ?? "",
    phone: d.phone ?? "",
    address: d.address ?? "",
    city: d.city ?? "",
    postal_code: d.postal_code ?? "",
    country: d.country ?? "",
  };
}

async function toggleFavorite(id: string): Promise<void> {
  try {
    const details = await api.getItemDetails(id);
    const input = inputFromDetails(details);
    input.favorite = !details.favorite;
    await api.updateItem(id, input);
    detailCache.delete(id);
    await refreshItems();
    if (state.screen === "vault") renderVaultList();
    else render();
  } catch (err) {
    toast(errorMessage(err), true);
  }
}

function clearRowReveal(row: Element | null, id: string): void {
  const slot = row?.querySelector(".reveal-slot");
  if (slot) slot.innerHTML = "";
  if (revealed.has(id)) {
    window.clearTimeout(revealed.get(id));
    revealed.delete(id);
  }
  totpExpanded.delete(id);
}

function toggleTotp(btn: HTMLButtonElement): void {
  const id = btn.dataset.totp as string;
  const row = btn.closest(".item");
  const slot = row?.querySelector(".reveal-slot");
  if (!slot) return;
  if (totpExpanded.has(id)) {
    clearRowReveal(row, id);
    btn.classList.remove("on");
    return;
  }
  clearRowReveal(row, id); // one open secret per row
  totpExpanded.add(id);
  slot.innerHTML = `<div class="reveal totp-reveal">${totpBoxHtml(id)}</div>`;
  btn.classList.add("on");
  startTotpBoxes(slot as HTMLElement);
}

async function toggleReveal(btn: HTMLButtonElement): Promise<void> {
  const id = btn.dataset.reveal as string;
  const row = btn.closest(".item");
  const slot = row?.querySelector(".reveal-slot");
  if (!slot) return;
  if (revealed.has(id)) {
    clearRowReveal(row, id);
    btn.innerHTML = I.eye;
    return;
  }
  try {
    const password = await api.revealPassword(id);
    clearRowReveal(row, id);
    const code = document.createElement("code");
    code.textContent = password; // textContent: never parsed as HTML
    slot.innerHTML = `<div class="reveal"><small>Password</small><span class="reveal-pw"></span>
      <small>auto-hides in 15s</small><div class="spacer"></div>
      <button type="button" class="btn small" data-reveal-copy>${I.copy} Copy</button>
      <button type="button" class="btn small" data-reveal-hide>Hide</button></div>`;
    slot.querySelector(".reveal-pw")?.appendChild(code);
    btn.innerHTML = I.eyeOff;
    slot.querySelector("[data-reveal-copy]")?.addEventListener("click", () => void copyToClipboard(password, "Password"));
    slot.querySelector("[data-reveal-hide]")?.addEventListener("click", () => {
      clearRowReveal(row, id);
      btn.innerHTML = I.eye;
    });
    revealed.set(
      id,
      window.setTimeout(() => {
        clearRowReveal(row, id);
        btn.innerHTML = I.eye;
      }, 15_000),
    );
  } catch (err) {
    toast(errorMessage(err), true);
  }
}

function formatCardNumber(raw: string): string {
  const digits = raw.replace(/\D/g, "");
  return digits.replace(/(\d{4})(?=\d)/g, "$1 ") || raw;
}

async function toggleCardReveal(btn: HTMLButtonElement): Promise<void> {
  const id = btn.dataset.revealCard as string;
  const row = btn.closest(".item");
  const slot = row?.querySelector(".reveal-slot");
  if (!slot) return;
  if (revealed.has(id)) {
    clearRowReveal(row, id);
    btn.innerHTML = I.eye;
    return;
  }
  try {
    const card = await api.revealCard(id);
    clearRowReveal(row, id);
    const number = document.createElement("code");
    number.textContent = formatCardNumber(card.card_number);
    const cvv = document.createElement("code");
    cvv.textContent = card.cvv || "—";
    slot.innerHTML = `<div class="reveal"><small>Card number</small><span class="reveal-pw" data-card-number></span>
      <small>CVV</small><span class="reveal-pw" data-card-cvv></span>
      <small>auto-hides in 15s</small><div class="spacer"></div>
      <button type="button" class="btn small" data-card-copy>${I.copy} Copy number</button>
      <button type="button" class="btn small" data-card-hide>Hide</button></div>`;
    slot.querySelector("[data-card-number]")?.appendChild(number);
    slot.querySelector("[data-card-cvv]")?.appendChild(cvv);
    btn.innerHTML = I.eyeOff;
    slot.querySelector("[data-card-copy]")?.addEventListener("click", () =>
      void copyToClipboard(card.card_number.replace(/\s+/g, ""), "Card number"),
    );
    slot.querySelector("[data-card-hide]")?.addEventListener("click", () => {
      clearRowReveal(row, id);
      btn.innerHTML = I.eye;
    });
    revealed.set(
      id,
      window.setTimeout(() => {
        clearRowReveal(row, id);
        btn.innerHTML = I.eye;
      }, 15_000),
    );
  } catch (err) {
    toast(errorMessage(err), true);
  }
}

async function copyItemPassword(id: string): Promise<void> {
  try {
    const password = await api.revealPassword(id);
    await copyToClipboard(password, "Password");
  } catch (err) {
    toast(errorMessage(err), true);
  }
}

async function copyCardNumber(id: string): Promise<void> {
  try {
    const card = await api.revealCard(id);
    await copyToClipboard(card.card_number.replace(/\s+/g, ""), "Card number");
  } catch (err) {
    toast(errorMessage(err), true);
  }
}

async function copyNoteBody(id: string): Promise<void> {
  try {
    const details = detailCache.get(id) ?? (await api.getItemDetails(id));
    detailCache.set(id, details);
    if (!details.note_body) {
      toast("This note is empty — nothing to copy.", true);
      return;
    }
    await copyToClipboard(details.note_body, "Note");
  } catch (err) {
    toast(errorMessage(err), true);
  }
}

async function copyIdentityEmail(id: string): Promise<void> {
  try {
    const details = detailCache.get(id) ?? (await api.getItemDetails(id));
    detailCache.set(id, details);
    if (!details.email) {
      toast("This identity has no email saved.", true);
      return;
    }
    await copyToClipboard(details.email, "Email");
  } catch (err) {
    toast(errorMessage(err), true);
  }
}

function bindAddButtons(root: ParentNode = document): void {
  root.querySelectorAll<HTMLButtonElement>("[data-add-item]").forEach((btn) => {
    if (btn.dataset.bound) return;
    btn.dataset.bound = "1";
    btn.addEventListener("click", () =>
      openItemModal(null, undefined, state.typeFilter === "all" ? "login" : state.typeFilter),
    );
  });
}

// ------------------------------------------------------------------ categories
function categoriesHtml(): string {
  const counts = new Map((state.stats?.categories ?? []).map((c) => [c.name, c.count]));
  const total = state.stats?.total ?? 0;
  const names = [...new Set([...state.categories, ...counts.keys()])].sort((a, b) => a.localeCompare(b));
  const cards = names
    .map((name, index) => {
      const count = counts.get(name) ?? 0;
      const share = total ? Math.round((count / total) * 100) : 0;
      const color = categoryColor(name);
      const renaming = state.renamingCategory === name;
      return `<div class="cat-card lift${index < 12 ? " rise" : ""}" data-anim-watch${index < 12 ? ` data-anim-in style="--i:${index + 2}"` : ""}>
        <button type="button" class="cat-main" data-cat="${esc(name)}" title="Show ${esc(name)} items in the vault">
        <div class="cat-head"><div class="tile" style="background:${color}">${esc((name.trim()[0] ?? "?").toUpperCase())}</div>
          <div><h3>${esc(name)}</h3><div class="cat-count">${count} item${count === 1 ? "" : "s"}</div></div></div>
        <div class="track"><div class="fill" data-grow data-grow-delay="${400 + Math.min(index, 12) * 80}" style="width:${share}%;background:${color}"></div></div>
        <div class="share"><span>Share of vault</span><b>${share}%</b></div>
        </button>
        ${renaming
          ? `<form class="cat-rename" data-cat-rename-form="${esc(name)}">
              <input type="text" value="${esc(name)}" maxlength="60" aria-label="New name for ${esc(name)}" data-cat-rename-input>
              <button type="submit" class="btn small orange">Save</button>
              <button type="button" class="btn small" data-cat-rename-cancel>Cancel</button>
            </form>`
          : `<div class="cat-actions">
              <button type="button" class="btn small" data-cat-rename="${esc(name)}">Rename</button>
              <button type="button" class="btn small danger" data-cat-delete="${esc(name)}" data-cat-count="${count}">${I.trash} Delete</button>
            </div>`}
      </div>`;
    })
    .join("");
  return `
  <div class="head rise" data-anim-in style="--i:0"><h1>Categories</h1><div class="spacer"></div>
    <button type="button" class="btn orange" data-add-item>${I.plus} Add item</button></div>
  <form class="addcat rise" data-anim-in style="--i:1" id="addcat-form">
    <input id="addcat-name" type="text" placeholder="New category name…" maxlength="60" aria-label="New category name">
    <button type="submit" class="btn">${I.plus} Add category</button>
  </form>
  ${names.length ? `<div class="cat-grid">${cards}</div>` : '<div class="empty"><h3>No categories yet</h3><p>Add one above, or create it while adding an item.</p></div>'}`;
}

function bindCategories(): void {
  document.querySelectorAll<HTMLButtonElement>("[data-cat]").forEach((btn) =>
    btn.addEventListener("click", () => {
      state.categoryFilter = btn.dataset.cat ?? null;
      state.favoritesOnly = false;
      void goTo("vault");
    }),
  );
  document.querySelectorAll<HTMLButtonElement>("[data-cat-delete]").forEach((btn) =>
    btn.addEventListener("click", () => {
      const name = btn.dataset.catDelete ?? "";
      const count = Number(btn.dataset.catCount ?? "0");
      state.modal = {
        kind: "confirm",
        editingId: null,
        confirmTitle: `Delete category “${name}”?`,
        confirmText: count
          ? `The category is removed. Its ${count} item${count === 1 ? "" : "s"} stay in your vault as uncategorized — nothing is deleted.`
          : "The empty category is removed. No items are affected.",
        confirmLabel: "Delete category",
        confirmAction: "delete-category",
        confirmId: name,
      };
      render();
    }),
  );
  document.querySelectorAll<HTMLButtonElement>("[data-cat-rename]").forEach((btn) =>
    btn.addEventListener("click", () => {
      state.renamingCategory = btn.dataset.catRename ?? null;
      render();
      const input = document.querySelector<HTMLInputElement>("[data-cat-rename-input]");
      input?.focus();
      input?.select();
    }),
  );
  document.querySelector<HTMLButtonElement>("[data-cat-rename-cancel]")?.addEventListener("click", () => {
    state.renamingCategory = null;
    render();
  });
  document.querySelectorAll<HTMLFormElement>("[data-cat-rename-form]").forEach((form) =>
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      const oldName = form.dataset.catRenameForm ?? "";
      const input = form.querySelector<HTMLInputElement>("[data-cat-rename-input]");
      const newName = input?.value.trim() ?? "";
      if (!newName || newName === oldName) {
        state.renamingCategory = null;
        render();
        return;
      }
      void api
        .renameCategory(oldName, newName)
        .then(async (categories) => {
          state.categories = categories;
          state.renamingCategory = null;
          if (state.categoryFilter === oldName) state.categoryFilter = newName;
          await refreshData();
          render();
          toast(`Category renamed to “${newName}”.`);
        })
        .catch((err) => toast(errorMessage(err), true));
    }),
  );
  document.getElementById("addcat-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    const input = document.getElementById("addcat-name") as HTMLInputElement;
    const name = input.value.trim();
    if (!name) return;
    void api
      .addCategory(name)
      .then(async (categories) => {
        state.categories = categories;
        await refreshData();
        render();
        toast(`Category “${name}” added.`);
      })
      .catch((err) => toast(errorMessage(err), true));
  });
}

// ------------------------------------------------------------------ generator
function toggleRow(id: string, label: string, hint: string, checked: boolean): string {
  return `<div class="toggle-row"><div><p>${label}</p><small>${hint}</small></div>
    <label class="switch"><input type="checkbox" id="${id}"${checked ? " checked" : ""} aria-label="${label}"><i></i></label></div>`;
}

function genCheck(id: string, label: string, checked: boolean): string {
  return `<label class="gen-check"><input type="checkbox" id="${id}"${checked ? " checked" : ""}> ${esc(label)}</label>`;
}

function genNumField(id: string, label: string, value: number, min: number, max: number, hint: string): string {
  return `<div class="field gen-field"><label for="${id}">${esc(label)}</label>
    <input type="number" id="${id}" min="${min}" max="${max}" step="1" inputmode="numeric"
      value="${Number.isFinite(value) ? value : ""}">
    <div class="field-hint">${esc(hint)}</div></div>`;
}

function genSeparatorField(id: string, value: string, allowNone: boolean, allowSpace: boolean): string {
  const options: [string, string][] = [
    ["-", "- (hyphen)"],
    ["_", "_ (underscore)"],
    [".", ". (dot)"],
  ];
  if (allowSpace) options.push([" ", "Space"]);
  if (allowNone) options.push(["", "None"]);
  return `<div class="field gen-field"><label for="${id}">Separator</label>
    <select id="${id}">${options
      .map(([v, label]) => `<option value="${esc(v)}"${v === value ? " selected" : ""}>${esc(label)}</option>`)
      .join("")}</select></div>`;
}

function passphraseEntropyLine(): string {
  const cfg = state.passConfig;
  const bits =
    state.genPassEntropy ??
    (validatePassphraseConfig(cfg)
      ? null
      : cfg.word_count * Math.log2(7776) + (cfg.include_number ? Math.log2(10) : 0));
  return bits === null
    ? "EFF wordlist, 7,776 words"
    : `≈ ${bits.toFixed(1)} bits of entropy · EFF wordlist, 7,776 words`;
}

function passwordOptionsHtml(): string {
  const cfg = state.genConfig;
  return `
    ${genNumField("gen-len", "Length", cfg.length, 12, 128, "Value must be between 12 and 128.")}
    <div class="gen-include">
      <div class="gen-include-label">Include</div>
      <div class="gen-checks">
        ${genCheck("gen-upper", "A-Z", cfg.include_uppercase)}
        ${genCheck("gen-lower", "a-z", cfg.include_lowercase)}
        ${genCheck("gen-numbers", "0-9", cfg.include_numbers)}
        ${genCheck("gen-symbols", "!@#$%^&*", cfg.include_symbols)}
      </div>
    </div>
    <div class="gen-mins">
      ${genNumField("gen-min-numbers", "Minimum numbers", cfg.min_numbers, 0, 128, "")}
      ${genNumField("gen-min-special", "Minimum special", cfg.min_special, 0, 128, "")}
    </div>
    ${genCheck("gen-ambiguous", "Avoid ambiguous characters", cfg.exclude_ambiguous)}
    <div class="note">Longer beats complicated: 20 characters is a strong default for most accounts. Ambiguous look-alikes (l, 1, O, 0…) are skipped when avoided.</div>`;
}

function passphraseOptionsHtml(): string {
  const cfg = state.passConfig;
  return `
    <div class="gen-two">
      ${genNumField("gen-words", "Number of words", cfg.word_count, 3, 12, "Value must be between 3 and 12.")}
      ${genSeparatorField("gen-pass-sep", cfg.separator, false, true)}
    </div>
    ${toggleRow("gen-pass-cap", "Capitalize", "Capitalize the first letter of each word", cfg.capitalize)}
    ${toggleRow("gen-pass-number", "Include number", "Append one digit to the last word", cfg.include_number)}
    <div class="note">Words are drawn from the EFF large wordlist (7,776 words) — easy to type, hard to guess.</div>`;
}

function usernameOptionsHtml(): string {
  const cfg = state.userConfig;
  const modeTabs = `<div class="tabs gen-mode" role="tablist" aria-label="Username type">
      <button type="button" data-gen-mode="word" class="${cfg.mode === "word" ? "on" : ""}">Word</button>
      <button type="button" data-gen-mode="random" class="${cfg.mode === "random" ? "on" : ""}">Random</button>
    </div>`;
  const body =
    cfg.mode === "word"
      ? `${genSeparatorField("gen-user-sep", cfg.separator, true, false)}
         ${toggleRow("gen-user-cap", "Capitalize", "Capitalize the adjective and noun", cfg.capitalize)}
         ${toggleRow("gen-user-number", "Include number", "Append a 2-digit number after the noun", cfg.include_number)}`
      : `${genNumField("gen-user-len", "Length", cfg.length, 8, 32, "Value must be between 8 and 32. Lowercase letters and digits, starting with a letter.")}`;
  return `${modeTabs}${body}
    <div class="note">Usernames are not checked for uniqueness — the site you use it on decides if it is available.</div>`;
}

function generatorHtml(): string {
  const tab = state.genTab;
  const output = currentGenOutput();
  const error = currentGenError();
  const title = tab === "password" ? "Generated password" : tab === "passphrase" ? "Generated passphrase" : "Generated username";
  const tabs: [GenTab, string][] = [
    ["password", "Password"],
    ["passphrase", "Passphrase"],
    ["username", "Username"],
  ];
  return `
  <div class="head rise" data-anim-in style="--i:0"><h1>Generator</h1><div class="spacer"></div>
    ${sampleBadge()}</div>
  <div class="gen-wrap">
    <div class="tabs gen-tabs rise" data-anim-in style="--i:1" role="tablist" aria-label="Generator type">
      ${tabs.map(([id, label]) => `<button type="button" role="tab" data-gen-tab="${id}" class="${tab === id ? "on" : ""}" aria-selected="${tab === id}">${label}</button>`).join("")}
    </div>
    <div class="card rise" data-anim-in data-anim-watch style="--i:2">
      <h3>${title}</h3><div class="hint">Made locally${api.sample ? " in sample mode" : " by the vault core"} — never sent anywhere</div>
      <div class="genout gen-big genout-flex">
        <code id="gen-out">${output ? colorCoded(output, tab) : "Press generate"}</code>
        <span class="genout-actions">
          <button type="button" class="iconbtn" id="gen-refresh" title="Generate a new one" aria-label="Generate a new ${tab}" ${error ? "disabled" : ""}>${I.refresh}</button>
          <button type="button" class="iconbtn" id="gen-copy" title="Copy" aria-label="Copy generated ${tab}">${I.copy}</button>
        </span>
      </div>
      ${tab === "password" ? `<div id="gen-meter">${meterHtml(state.genStrength)}</div>` : ""}
      ${tab === "passphrase" ? `<div class="gen-entropy" id="gen-entropy">${esc(passphraseEntropyLine())}</div>` : ""}
      ${tab === "username" ? `<div class="gen-entropy">No uniqueness guarantee — check availability on the site.</div>` : ""}
      <div class="genrow genrow-pill" style="margin-top:14px">
        <span class="copy-pill" id="gen-copy-pill" aria-hidden="true">Copied ✓ clears in 30s</span>
        <button type="button" class="btn orange" id="gen-btn" ${error ? "disabled" : ""}>${I.refresh} Generate</button>
        ${tab !== "username" ? `<button type="button" class="btn" id="gen-use" ${output ? "" : "disabled"}>${I.plus} Use in new item</button>` : ""}
        <span class="hint" style="margin:0">Copy clears the clipboard after 30s.</span>
      </div>
    </div>
    <div class="card rise" data-anim-in data-anim-watch style="--i:3">
      <h3>Options</h3><div class="hint">${tab === "password" ? "Length, character types and minimums" : tab === "passphrase" ? "Words, separator and extras" : "Word pair or random characters"}</div>
      ${tab === "password" ? passwordOptionsHtml() : tab === "passphrase" ? passphraseOptionsHtml() : usernameOptionsHtml()}
      <div class="gen-error" id="gen-error" role="alert" ${error ? "" : "hidden"}>${esc(error ?? "")}</div>
    </div>
    <div class="card gen-history-card rise" data-anim-in data-anim-watch style="--i:4">
      <button type="button" class="gen-history-head" id="gen-history-toggle" aria-expanded="${state.genHistoryOpen}">
        <span>Generator history</span>
        <span class="gen-history-count" id="gen-history-count">${state.genHistory.length ? state.genHistory.length : ""}</span>
        <span class="gen-chevron${state.genHistoryOpen ? " open" : ""}" id="gen-history-chevron">›</span>
      </button>
      <div id="gen-history-body" ${state.genHistoryOpen ? "" : "hidden"}>
        <p class="hint" style="margin-top:10px">History lives only in this session and clears when the vault locks.</p>
        <div id="gen-history-list">${genHistoryListHtml()}</div>
        <div class="genrow">
          <button type="button" class="btn small" id="gen-history-clear">Clear history</button>
        </div>
      </div>
    </div>
  </div>`;
}

function syncGenValidation(): void {
  const error = currentGenError();
  const box = document.getElementById("gen-error");
  if (box) {
    box.hidden = !error;
    box.textContent = error ?? "";
  }
  for (const id of ["gen-btn", "gen-refresh"]) {
    const btn = document.getElementById(id) as HTMLButtonElement | null;
    if (btn) btn.disabled = !!error;
  }
  if (state.genTab === "passphrase") {
    const line = document.getElementById("gen-entropy");
    if (line) line.textContent = passphraseEntropyLine();
  }
}

async function generateCurrent(): Promise<void> {
  const error = currentGenError();
  if (error) {
    syncGenValidation();
    return; // never generate an invalid config
  }
  const tab = state.genTab;
  try {
    if (tab === "password") {
      const generated = await api.generatePassword(state.genConfig);
      if (isLockedScreen()) return; // locked: drop it
      state.genOutput = generated;
      state.genStrength = await estimate(state.genOutput);
      if (isLockedScreen()) {
        state.genOutput = "";
        state.genStrength = null;
        return;
      }
      recordGenHistory("password", state.genOutput);
    } else if (tab === "passphrase") {
      const result = await api.generatePassphrase(state.passConfig);
      if (isLockedScreen()) return;
      state.genPassOutput = result.value;
      state.genPassEntropy = result.entropy_bits;
      recordGenHistory("passphrase", result.value);
    } else {
      const generated = await api.generateUsername(state.userConfig);
      if (isLockedScreen()) return;
      state.genUserOutput = generated;
      recordGenHistory("username", state.genUserOutput);
    }
  } catch (err) {
    toast(errorMessage(err), true);
    return;
  }
  const out = document.getElementById("gen-out");
  // Scramble-settle is visual only over the core-generated value in state;
  // copy / use-in-item / history already hold the real value.
  if (out && state.genTab === tab) scrambleInto(out, currentGenOutput(), tab);
  const meter = document.getElementById("gen-meter");
  if (meter) {
    meter.innerHTML = meterHtml(state.genStrength);
    animateMeter();
  }
  const entropy = document.getElementById("gen-entropy");
  if (entropy && state.genTab === "passphrase") entropy.textContent = passphraseEntropyLine();
  const use = document.getElementById("gen-use") as HTMLButtonElement | null;
  if (use) use.disabled = !currentGenOutput();
}

function bindGenerator(): void {
  document.querySelectorAll<HTMLButtonElement>("[data-gen-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.genTab = btn.dataset.genTab as GenTab;
      render();
    });
  });
  document.querySelectorAll<HTMLButtonElement>("[data-gen-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.userConfig.mode = btn.dataset.genMode as UsernameConfig["mode"];
      render();
    });
  });

  const bindNum = (id: string, set: (n: number) => void) => {
    document.getElementById(id)?.addEventListener("input", (e) => {
      const value = (e.target as HTMLInputElement).value;
      set(value === "" ? Number.NaN : Number(value));
      syncGenValidation();
    });
  };
  const bindCheck = (id: string, set: (checked: boolean) => void) => {
    document.getElementById(id)?.addEventListener("change", (e) => {
      set((e.target as HTMLInputElement).checked);
      syncGenValidation();
    });
  };
  const bindSelect = (id: string, set: (value: string) => void) => {
    document.getElementById(id)?.addEventListener("change", (e) => {
      set((e.target as HTMLSelectElement).value);
      syncGenValidation();
    });
  };

  bindNum("gen-len", (n) => (state.genConfig.length = n));
  bindNum("gen-min-numbers", (n) => (state.genConfig.min_numbers = n));
  bindNum("gen-min-special", (n) => (state.genConfig.min_special = n));
  bindCheck("gen-upper", (v) => (state.genConfig.include_uppercase = v));
  bindCheck("gen-lower", (v) => (state.genConfig.include_lowercase = v));
  bindCheck("gen-numbers", (v) => (state.genConfig.include_numbers = v));
  bindCheck("gen-symbols", (v) => (state.genConfig.include_symbols = v));
  bindCheck("gen-ambiguous", (v) => (state.genConfig.exclude_ambiguous = v));

  bindNum("gen-words", (n) => {
    state.passConfig.word_count = n;
    state.genPassEntropy = null; // entropy line follows the chosen word count
  });
  bindSelect("gen-pass-sep", (v) => (state.passConfig.separator = v as PassphraseConfig["separator"]));
  bindCheck("gen-pass-cap", (v) => (state.passConfig.capitalize = v));
  bindCheck("gen-pass-number", (v) => {
    state.passConfig.include_number = v;
    state.genPassEntropy = null;
  });

  bindNum("gen-user-len", (n) => (state.userConfig.length = n));
  bindSelect("gen-user-sep", (v) => (state.userConfig.separator = v as UsernameConfig["separator"]));
  bindCheck("gen-user-cap", (v) => (state.userConfig.capitalize = v));
  bindCheck("gen-user-number", (v) => (state.userConfig.include_number = v));

  document.getElementById("gen-btn")?.addEventListener("click", () => void generateCurrent());
  document.getElementById("gen-refresh")?.addEventListener("click", () => void generateCurrent());
  document.getElementById("gen-copy")?.addEventListener("click", () => {
    const output = currentGenOutput();
    if (output) {
      const label =
        state.genTab === "password"
          ? "Generated password"
          : state.genTab === "passphrase"
            ? "Generated passphrase"
            : "Generated username";
      void copyToClipboard(output, label).then((ok) => {
        if (ok) showCopyPill("gen-copy-pill");
      });
    } else toast("Generate one first.", true);
  });
  document.getElementById("gen-use")?.addEventListener("click", () => {
    const output = currentGenOutput();
    if (!output) {
      toast("Generate one first.", true);
      return;
    }
    openItemModal(null, output);
  });

  document.getElementById("gen-history-toggle")?.addEventListener("click", () => {
    state.genHistoryOpen = !state.genHistoryOpen;
    const body = document.getElementById("gen-history-body");
    if (body) body.hidden = !state.genHistoryOpen;
    document
      .getElementById("gen-history-toggle")
      ?.setAttribute("aria-expanded", String(state.genHistoryOpen));
    document.getElementById("gen-history-chevron")?.classList.toggle("open", state.genHistoryOpen);
  });
  document.getElementById("gen-history-clear")?.addEventListener("click", () => {
    state.genHistory = [];
    const list = document.getElementById("gen-history-list");
    if (list) list.innerHTML = genHistoryListHtml();
    const count = document.getElementById("gen-history-count");
    if (count) count.textContent = "";
  });
  document.getElementById("gen-history-list")?.addEventListener("click", (e) => {
    const btn = (e.target as HTMLElement).closest<HTMLButtonElement>("[data-gen-history-copy]");
    if (!btn) return;
    const entry = state.genHistory.find((h) => h.id === Number(btn.dataset.genHistoryCopy));
    if (entry) void copyToClipboard(entry.value, `Generated ${entry.type}`);
  });

  if (!currentGenOutput() && !currentGenError()) void generateCurrent();
}

// ------------------------------------------------------------------ modal
let modalDraft: ItemInput | null = null; // add form draft, or filled when editing
let modalEditingMeta: ItemDetails | null = null; // details of the item being edited

function openItemModal(editingId: string | null, prefillPassword?: string, addType: ItemType = "login"): void {
  state.modalHistory = null;
  state.modalDetail = null;
  modalEditingMeta = null;
  if (editingId) {
    modalDraft = null;
    state.modal = { kind: "item", editingId };
    render();
    void api
      .getItemDetails(editingId)
      .then((d) => {
        if (state.modal?.editingId !== editingId) return;
        modalEditingMeta = d;
        modalDraft = inputFromDetails(d);
        render();
        if (d.type === "login") {
          void api
            .itemHistory(editingId)
            .then((history) => {
              if (state.modal?.editingId !== editingId) return;
              state.modalHistory = history;
              captureModalDraft();
              render();
            })
            .catch(() => {
              state.modalHistory = [];
            });
        } else {
          state.modalHistory = [];
        }
      })
      .catch((err) => {
        toast(errorMessage(err), true);
        closeModal();
        render();
      });
    return;
  }
  modalDraft = {
    ...emptyItemInput(addType),
    password: prefillPassword ?? null,
    category: state.categoryFilter ?? "",
  };
  state.modal = { kind: "item", editingId: null, prefillPassword, addType };
  render();
}

function openDetail(id: string): void {
  state.modalDetail = detailCache.get(id) ?? null;
  state.modal = { kind: "detail", editingId: null, detailId: id };
  render();
  if (!state.modalDetail) {
    void api
      .getItemDetails(id)
      .then((d) => {
        detailCache.set(id, d);
        if (state.modal?.kind === "detail" && state.modal.detailId === id) {
          state.modalDetail = d;
          render();
        }
      })
      .catch((err) => {
        toast(errorMessage(err), true);
        closeModal();
        render();
      });
  }
}

function closeModal(): void {
  if (state.modal?.kind === "auth-add" && authQrPreview) {
    void api.cancelAuthenticatorQr().catch(() => undefined);
  }
  resetAuthModalState();
  state.modal = null;
  modalDraft = null;
  modalEditingMeta = null;
  state.modalDetail = null;
  state.modalHistory = null;
  for (const timer of historyTimers.values()) window.clearTimeout(timer);
  historyTimers.clear();
}

/** Preserve unsaved item-form edits across a re-render (type switch, history). */
function captureModalDraft(): void {
  if (!modalDraft || !document.getElementById("item-form")) return;
  const get = (id: string) => (document.getElementById(id) as HTMLInputElement | null)?.value;
  const category = get("f-category");
  const next: ItemInput = { ...modalDraft };
  if (get("f-title") !== undefined) next.title = get("f-title") as string;
  if (get("f-username") !== undefined) next.username = get("f-username") as string;
  if (get("f-password") !== undefined) next.password = get("f-password") ? (get("f-password") as string) : null;
  if (get("f-url") !== undefined) next.url = get("f-url") as string;
  if (get("f-totp") !== undefined) next.totp = get("f-totp")?.trim() ? (get("f-totp") as string).trim() : null;
  const clearTotp = document.getElementById("f-clear-totp") as HTMLInputElement | null;
  if (clearTotp) next.clear_totp = clearTotp.checked;
  if (get("f-note-body") !== undefined) next.note_body = get("f-note-body") as string;
  if (get("f-cardholder") !== undefined) next.cardholder = get("f-cardholder") as string;
  if (get("f-card-number") !== undefined) next.card_number = get("f-card-number") as string;
  if (get("f-expiry") !== undefined) next.expiry = get("f-expiry") as string;
  if (get("f-cvv") !== undefined) next.cvv = get("f-cvv") as string;
  if (get("f-full-name") !== undefined) next.full_name = get("f-full-name") as string;
  if (get("f-email") !== undefined) next.email = get("f-email") as string;
  if (get("f-phone") !== undefined) next.phone = get("f-phone") as string;
  if (get("f-address") !== undefined) next.address = get("f-address") as string;
  if (get("f-city") !== undefined) next.city = get("f-city") as string;
  if (get("f-postal") !== undefined) next.postal_code = get("f-postal") as string;
  if (get("f-country") !== undefined) next.country = get("f-country") as string;
  if (get("f-notes") !== undefined) next.notes = get("f-notes") as string;
  if (category !== undefined && category !== "__new__") next.category = category;
  if (get("f-tags") !== undefined) {
    next.tags = (get("f-tags") as string).split(",").map((t) => t.trim()).filter(Boolean);
  }
  const favorite = document.getElementById("f-favorite") as HTMLInputElement | null;
  if (favorite) next.favorite = favorite.checked;
  modalDraft = next;
}

function historyHtml(): string {
  const history = state.modalHistory;
  if (history === null) return '<div class="history"><h3>Password history</h3><p class="hint">Loading…</p></div>';
  if (history.length === 0) {
    return '<div class="history"><h3>Password history</h3><p class="hint">No previous passwords yet. When you change this password, the old one is kept here.</p></div>';
  }
  const rows = history
    .map(
      (h) => `<div class="history-row">
        <div class="history-meta"><b>${esc(dateLabel(h.changed_at))}</b>
          <span class="age">${ageLabel((Date.now() - h.changed_at) / 86_400_000)}</span>${pillFor(h.strength_label, h.strength_score)}</div>
        <div class="row-actions">
          <button type="button" class="btn small" data-history-reveal="${h.index}">${I.eye} Reveal</button>
          <button type="button" class="btn small" data-history-restore="${h.index}">Restore</button>
        </div>
        <div class="reveal-slot" data-history-slot="${h.index}"></div>
      </div>`,
    )
    .join("");
  return `<div class="history"><h3>Password history</h3>
    <p class="hint">Previous passwords for this item. Reveal auto-hides in 15s; Restore makes that password current again (the one you replace is kept here).</p>
    ${rows}</div>`;
}

// ------------------------------------------------------------------ detail modal
function detailField(label: string, value: string, copyLabel?: string): string {
  if (!value) return "";
  return `<div class="detail-field"><span>${esc(label)}</span>
    <div class="detail-value"><b>${esc(value)}</b>${
      copyLabel
        ? `<button type="button" class="iconbtn" data-detail-copy="${esc(value)}" data-detail-copy-label="${esc(copyLabel)}" title="Copy ${esc(copyLabel.toLowerCase())}" aria-label="Copy ${esc(copyLabel.toLowerCase())}">${I.copy}</button>`
        : ""
    }</div></div>`;
}

function detailModalHtml(): string {
  const modal = state.modal as ModalState;
  const d = state.modalDetail;
  if (!d) {
    return `<div class="overlay" data-overlay><div class="modal" role="dialog" aria-modal="true"><p class="hint">Loading item…</p></div></div>`;
  }
  const expiry = d.type === "card" ? expiryState(d.expiry ?? "") : null;
  let body = "";
  if (d.type === "login") {
    body = `
      <div class="detail-grid">
        ${detailField("Username", d.username, "Username")}
        ${detailField("Website", d.url)}
        ${detailField("Category", d.category)}
        ${detailField("Password age", ageLabel(d.age_days))}
      </div>
      <div class="detail-actions">
        <button type="button" class="btn small" data-detail-reveal-pw>${I.eye} Reveal password</button>
        <button type="button" class="btn small" data-detail-copy-pw>${I.copy} Copy password</button>
        ${strengthPill(d)}
        ${d.reused ? '<span class="pill bad">reused</span>' : ""}
      </div>
      <div class="reveal-slot" data-detail-slot></div>
      ${d.has_totp ? `<div class="reveal totp-reveal">${totpBoxHtml(d.id)}</div>` : '<p class="field-hint">No two-factor code stored for this login yet. Edit the item to add a TOTP secret.</p>'}`;
  } else if (d.type === "note") {
    body = `
      <div class="note-body">${esc(d.note_body || "(empty note)")}</div>
      <div class="detail-actions">
        <button type="button" class="btn small" data-detail-copy-note>${I.copy} Copy note</button>
        <span class="age">Updated ${esc(dateLabel(d.updated_at))}</span>
      </div>`;
  } else if (d.type === "card") {
    body = `
      <div class="card-preview">
        <div class="card-preview-top"><span>${esc(d.card_brand || "Card")}</span>${expiry === "expired" ? '<span class="pill bad">expired</span>' : expiry === "soon" ? '<span class="pill warn">expires soon</span>' : ""}</div>
        <div class="card-preview-number">•••• •••• •••• ${esc(d.card_last4 || "????")}</div>
        <div class="card-preview-bottom"><span>${esc(d.cardholder || "—")}</span><span>${esc(d.expiry || "—")}</span></div>
      </div>
      <div class="detail-grid">
        ${detailField("Cardholder", d.cardholder)}
        ${detailField("Expires", d.expiry ?? "")}
        ${detailField("Category", d.category)}
      </div>
      <div class="detail-actions">
        <button type="button" class="btn small" data-detail-reveal-card>${I.eye} Reveal number &amp; CVV</button>
        <button type="button" class="btn small" data-detail-copy-card>${I.copy} Copy number</button>
      </div>
      <div class="reveal-slot" data-detail-slot></div>
      <p class="field-hint">Masked by default. The full number and CVV only appear when you reveal them, and hide again after 15s.</p>`;
  } else {
    const addressLine = [d.address, d.city, d.postal_code, d.country].filter(Boolean).join(", ");
    body = `
      <div class="detail-grid">
        ${detailField("Full name", d.full_name ?? "", "Full name")}
        ${detailField("Email", d.email ?? "", "Email")}
        ${detailField("Phone", d.phone ?? "", "Phone")}
        ${detailField("Address", addressLine, "Address")}
        ${detailField("Category", d.category)}
      </div>`;
  }
  return `<div class="overlay" data-overlay><div class="modal" role="dialog" aria-modal="true" aria-label="${esc(d.title)} details">
    <div class="detail-head">
      <div class="tile${d.type !== "login" ? " tile-icon" : ""}" style="background:${categoryColor(d.category || "?")}" aria-hidden="true">${d.type === "login" ? esc((d.title.trim()[0] ?? "?").toUpperCase()) : typeIcon(d.type)}</div>
      <div class="detail-title">
        <h2>${esc(d.title)}${d.favorite ? ' <span class="detail-star" aria-hidden="true">★</span>' : ""}</h2>
        <p class="hint" style="margin:0">${TYPE_LABELS[d.type]}${d.category ? ` · ${esc(d.category)}` : ""}${d.tags.length ? ` · ${d.tags.map((t) => esc(t)).join(", ")}` : ""}</p>
      </div>
    </div>
    ${body}
    ${d.notes && d.type !== "note" ? `<div class="detail-notes"><span>Notes</span><p>${esc(d.notes)}</p></div>` : ""}
    <div class="modal-actions">
      <button type="button" class="btn" data-modal-cancel>Close</button>
      <button type="button" class="btn orange" data-detail-edit="${esc(d.id)}">${I.edit} Edit</button>
    </div>
    <span hidden data-detail-id="${esc(modal.detailId ?? d.id)}"></span>
  </div></div>`;
}

function bindDetailModal(): void {
  const d = state.modalDetail;
  if (!d) return;
  document.querySelector("[data-detail-edit]")?.addEventListener("click", () => openItemModal(d.id));
  document.querySelectorAll<HTMLButtonElement>("[data-detail-copy]").forEach((btn) =>
    btn.addEventListener("click", () =>
      void copyToClipboard(btn.dataset.detailCopy as string, btn.dataset.detailCopyLabel ?? "Value"),
    ),
  );
  document.querySelector("[data-detail-copy-pw]")?.addEventListener("click", () => void copyItemPassword(d.id));
  document.querySelector("[data-detail-copy-note]")?.addEventListener("click", () => void copyNoteBody(d.id));
  document.querySelector("[data-detail-copy-card]")?.addEventListener("click", () => void copyCardNumber(d.id));

  const slot = document.querySelector("[data-detail-slot]");
  const revealInto = (label: string, value: string, copyLabel: string, copyValue = value) => {
    if (!slot) return;
    const code = document.createElement("code");
    code.textContent = value;
    slot.innerHTML = `<div class="reveal"><small>${esc(label)}</small><span class="reveal-pw"></span>
      <small>auto-hides in 15s</small><div class="spacer"></div>
      <button type="button" class="btn small" data-slot-copy>${I.copy} Copy</button>
      <button type="button" class="btn small" data-slot-hide>Hide</button></div>`;
    slot.querySelector(".reveal-pw")?.appendChild(code);
    slot.querySelector("[data-slot-copy]")?.addEventListener("click", () => void copyToClipboard(copyValue, copyLabel));
    const hide = () => {
      slot.innerHTML = "";
    };
    slot.querySelector("[data-slot-hide]")?.addEventListener("click", hide);
    window.setTimeout(hide, 15_000);
  };
  document.querySelector("[data-detail-reveal-pw]")?.addEventListener("click", () => {
    void api
      .revealPassword(d.id)
      .then((pw) => revealInto("Password", pw, "Password"))
      .catch((err) => toast(errorMessage(err), true));
  });
  document.querySelector("[data-detail-reveal-card]")?.addEventListener("click", () => {
    void api
      .revealCard(d.id)
      .then((card) =>
        revealInto(
          "Card number · CVV",
          `${formatCardNumber(card.card_number)}  ·  CVV ${card.cvv || "—"}`,
          "Card number",
          card.card_number.replace(/\s+/g, ""),
        ),
      )
      .catch((err) => toast(errorMessage(err), true));
  });
}

// ------------------------------------------------------------------ item form
function typePickerHtml(current: ItemType, editing: boolean): string {
  const types: [ItemType, string][] = [
    ["login", "Login"],
    ["note", "Note"],
    ["card", "Card"],
    ["identity", "Identity"],
  ];
  return `<div class="tabs type-picker" role="tablist" aria-label="Item type">
    ${types
      .map(
        ([type, label]) =>
          `<button type="button" role="tab" data-item-type="${type}" class="${current === type ? "on" : ""}" aria-selected="${current === type}" ${editing ? "disabled" : ""}>${typeIcon(type)} ${label}</button>`,
      )
      .join("")}
  </div>${editing ? '<p class="field-hint" style="margin:-8px 0 12px">Type is fixed after creation — add a new item to store something of another type.</p>' : ""}`;
}

function loginFieldsHtml(d: ItemInput, editing: boolean): string {
  const hasTotp = modalEditingMeta?.has_totp ?? false;
  return `
    <div class="field"><label for="f-username">Username</label><input id="f-username" maxlength="160" value="${esc(d.username)}" placeholder="you@example.com" autocomplete="off"></div>
    <div class="field"><label for="f-url">Website URL</label><input id="f-url" maxlength="300" value="${esc(d.url)}" placeholder="https://example.com" autocomplete="off"></div>
    <div class="field wide"><label for="f-password">Password${editing ? "" : " *"}</label>
      <div class="pw-gen">
        <div class="pw-wrap"><input id="f-password" type="password" value="${esc(d.password ?? "")}" placeholder="${editing ? "Leave blank to keep current" : "Type or generate"}" autocomplete="new-password">
          <button type="button" class="pw-eye" data-pw-eye="f-password" aria-label="Show or hide password">${I.eye}</button></div>
        <button type="button" class="btn" id="f-generate">${I.refresh} Generate</button>
      </div>
      <div id="f-meter">${meterHtml(d.password ? localEstimateStrength(d.password) : null)}</div>
    </div>
    <div class="field wide"><label for="f-totp">Two-factor (TOTP) secret</label>
      ${
        editing && hasTotp
          ? `<div class="totp-set"><span class="pill totp-pill">2FA set</span><span>A TOTP secret is stored for this login. Paste a new one below to replace it, or tick remove.</span></div>
             <div class="reveal totp-reveal">${totpBoxHtml(modalEditingMeta?.id ?? "")}</div>`
          : ""
      }
      <input id="f-totp" class="mono-input" type="text" autocomplete="off" spellcheck="false"
        value="${esc(d.totp ?? "")}"
        placeholder="${editing && hasTotp ? "Paste a new secret to replace the stored one" : "Base32 secret or otpauth:// URI from the site's 2FA setup"}">
      <p class="field-hint">Optional. SamRev stores the secret encrypted and shows the rotating 6-digit code — the secret itself is never shown again.</p>
      ${
        editing && hasTotp
          ? `<label class="checkrow danger-check"><input type="checkbox" id="f-clear-totp"${d.clear_totp ? " checked" : ""}> Remove the stored TOTP secret</label>`
          : ""
      }
    </div>`;
}

function noteFieldsHtml(d: ItemInput): string {
  return `
    <div class="field wide"><label for="f-note-body">Secure note *</label>
      <textarea id="f-note-body" class="note-textarea" maxlength="20000" placeholder="Anything worth keeping encrypted — recovery hints, codes, instructions…">${esc(d.note_body)}</textarea>
      <p class="field-hint">Stored encrypted like a password. The first line shows as the preview in your vault list.</p>
    </div>`;
}

function cardFieldsHtml(d: ItemInput, editing: boolean): string {
  const meta = modalEditingMeta;
  const masked = meta?.card_last4 ? `${meta.card_brand || "Card"} •••• ${meta.card_last4}` : "";
  return `
    <div class="field"><label for="f-cardholder">Cardholder</label><input id="f-cardholder" maxlength="120" value="${esc(d.cardholder)}" placeholder="Name on the card" autocomplete="off"></div>
    <div class="field"><label for="f-expiry">Expiry (MM/YY)</label><input id="f-expiry" maxlength="7" value="${esc(d.expiry)}" placeholder="12/28" autocomplete="off" inputmode="numeric"></div>
    <div class="field wide"><label for="f-card-number">Card number${editing ? "" : " *"}</label>
      <div class="pw-wrap"><input id="f-card-number" class="mono-input" type="password" autocomplete="off" spellcheck="false" inputmode="numeric"
        value="${esc(d.card_number)}" placeholder="${editing && masked ? `Leave blank to keep ${masked}` : "4242 4242 4242 4242"}">
        <button type="button" class="pw-eye" data-pw-eye="f-card-number" aria-label="Show or hide card number">${I.eye}</button></div>
      <p class="field-hint" id="f-card-brand">${d.card_number ? esc(detectCardBrand(d.card_number)) : masked ? `Stored: ${esc(masked)} — masked everywhere until you reveal it.` : "Masked everywhere until you reveal it. Only the brand and last 4 digits show in lists."}</p>
    </div>
    <div class="field"><label for="f-cvv">CVV</label>
      <div class="pw-wrap"><input id="f-cvv" class="mono-input" type="password" autocomplete="off" spellcheck="false" inputmode="numeric" maxlength="4"
        value="${esc(d.cvv)}" placeholder="${editing ? "Leave blank to keep" : "3–4 digits"}">
        <button type="button" class="pw-eye" data-pw-eye="f-cvv" aria-label="Show or hide CVV">${I.eye}</button></div>
    </div>`;
}

function identityFieldsHtml(d: ItemInput): string {
  return `
    <div class="field"><label for="f-full-name">Full name</label><input id="f-full-name" maxlength="160" value="${esc(d.full_name)}" placeholder="Your full name" autocomplete="off"></div>
    <div class="field"><label for="f-email">Email</label><input id="f-email" type="email" maxlength="160" value="${esc(d.email)}" placeholder="you@example.com" autocomplete="off"></div>
    <div class="field"><label for="f-phone">Phone</label><input id="f-phone" maxlength="40" value="${esc(d.phone)}" placeholder="+212 …" autocomplete="off"></div>
    <div class="field"><label for="f-country">Country</label><input id="f-country" maxlength="80" value="${esc(d.country)}" placeholder="Morocco" autocomplete="off"></div>
    <div class="field wide"><label for="f-address">Address</label><input id="f-address" maxlength="240" value="${esc(d.address)}" placeholder="Street and number" autocomplete="off"></div>
    <div class="field"><label for="f-city">City</label><input id="f-city" maxlength="80" value="${esc(d.city)}" placeholder="City" autocomplete="off"></div>
    <div class="field"><label for="f-postal">Postal code</label><input id="f-postal" maxlength="20" value="${esc(d.postal_code)}" placeholder="10000" autocomplete="off"></div>`;
}

function modalHtml(): string {
  const modal = state.modal as ModalState;
  if (modal.kind.startsWith("auth-")) return authModalHtml();
  if (modal.kind === "detail") return detailModalHtml();
  if (modal.kind === "delete") {
    return `<div class="overlay" data-overlay><div class="modal" role="dialog" aria-modal="true" aria-label="Move item to trash">
      <h2>Move “${esc(modal.deleteTitle ?? "")}” to trash?</h2>
      <p class="hint">It leaves your vault and waits in Trash, where you can restore it or delete it forever.</p>
      <div class="modal-actions">
        <button type="button" class="btn" data-modal-cancel>Cancel</button>
        <button type="button" class="btn danger" id="delete-confirm">${I.trash} Move to trash</button>
      </div></div></div>`;
  }
  if (modal.kind === "confirm") {
    return `<div class="overlay" data-overlay><div class="modal" role="dialog" aria-modal="true" aria-label="${esc(modal.confirmTitle ?? "Confirm")}">
      <h2>${esc(modal.confirmTitle ?? "Are you sure?")}</h2>
      <p class="hint">${esc(modal.confirmText ?? "")}</p>
      <div class="modal-actions">
        <button type="button" class="btn" data-modal-cancel>Cancel</button>
        <button type="button" class="btn danger" id="confirm-yes">${I.trash} ${esc(modal.confirmLabel ?? "Confirm")}</button>
      </div></div></div>`;
  }
  if (modal.kind === "backup") return backupDialogHtml(modal.backupTab ?? "export");
  const editing = modal.editingId !== null;
  if (!modalDraft) {
    return `<div class="overlay" data-overlay><div class="modal" role="dialog" aria-modal="true"><p class="hint">Loading item…</p></div></div>`;
  }
  const d = modalDraft;
  const categoryOptions =
    `<option value=""${d.category ? "" : " selected"}>No category</option>` +
    [...new Set([...state.categories, d.category].filter(Boolean))]
      .map((c) => `<option value="${esc(c)}"${c === d.category ? " selected" : ""}>${esc(c)}</option>`)
      .join("");
  const typeFields =
    d.type === "login"
      ? loginFieldsHtml(d, editing)
      : d.type === "note"
        ? noteFieldsHtml(d)
        : d.type === "card"
          ? cardFieldsHtml(d, editing)
          : identityFieldsHtml(d);
  const titlePlaceholder =
    d.type === "login"
      ? "e.g. Bank, Email, GitHub"
      : d.type === "note"
        ? "e.g. Recovery notes"
        : d.type === "card"
          ? "e.g. Main Visa card"
          : "e.g. My identity";
  return `<div class="overlay" data-overlay><div class="modal" role="dialog" aria-modal="true" aria-label="${editing ? "Edit" : "Add"} ${TYPE_LABELS[d.type].toLowerCase()}">
    <h2>${editing ? "Edit" : "Add"} ${TYPE_LABELS[d.type].toLowerCase()}</h2>
    <p class="hint">${editing ? "Leave secret fields blank to keep what is stored." : "Stored encrypted in your local vault."}${api.sample ? " Sample mode: nothing is saved to disk." : ""}</p>
    ${typePickerHtml(d.type, editing)}
    <div id="modal-error"></div>
    <form id="item-form">
      <div class="form-grid">
        <div class="field wide"><label for="f-title">Title *</label><input id="f-title" required maxlength="120" value="${esc(d.title)}" placeholder="${titlePlaceholder}"></div>
        ${typeFields}
        <div class="field"><label for="f-category">Category</label>
          <select id="f-category">${categoryOptions}<option value="__new__">+ New category…</option></select></div>
        <div class="field" id="f-newcat-wrap" hidden><label for="f-newcat">New category name</label><input id="f-newcat" maxlength="60" placeholder="e.g. Finance"></div>
        <div class="field"><label for="f-tags">Tags (comma separated)</label><input id="f-tags" maxlength="200" value="${esc(d.tags.join(", "))}" placeholder="main, work"></div>
        ${
          d.type === "note"
            ? ""
            : `<div class="field wide"><label for="f-notes">Notes</label><textarea id="f-notes" maxlength="2000" placeholder="Anything worth remembering (not the secret itself)">${esc(d.notes)}</textarea></div>`
        }
      </div>
      <label class="checkrow"><input type="checkbox" id="f-favorite"${d.favorite ? " checked" : ""}> Favorite ★</label>
      <div class="modal-actions">
        <button type="button" class="btn" data-modal-cancel>Cancel</button>
        <button type="submit" class="btn orange" id="item-save">${editing ? "Save changes" : `Add ${TYPE_LABELS[d.type].toLowerCase()}`}</button>
      </div>
    </form>
    ${editing && d.type === "login" ? historyHtml() : ""}
  </div></div>`;
}

function bindModal(): void {
  if (!state.modal) return;
  const overlay = document.querySelector("[data-overlay]");
  overlay?.addEventListener("click", (e) => {
    if (e.target === overlay) {
      closeModal();
      render();
    }
  });
  document.querySelectorAll("[data-modal-cancel]").forEach((btn) =>
    btn.addEventListener("click", () => {
      closeModal();
      render();
    }),
  );
  document.getElementById("delete-confirm")?.addEventListener("click", () => void confirmDelete());
  document.getElementById("confirm-yes")?.addEventListener("click", () => void runConfirmAction());
  if (state.modal.kind.startsWith("auth-")) bindAuthModal();
  if (state.modal.kind === "backup") bindBackupDialog();
  if (state.modal.kind === "detail") bindDetailModal();
  bindHistoryButtons();
  bindPasswordEyes(document);
  startTotpBoxes(document);

  document.querySelectorAll<HTMLButtonElement>("[data-item-type]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (!modalDraft || state.modal?.editingId) return;
      captureModalDraft();
      modalDraft.type = btn.dataset.itemType as ItemType;
      render();
      document.getElementById("f-title")?.focus();
    });
  });

  const categorySelect = document.getElementById("f-category") as HTMLSelectElement | null;
  const syncNewCategory = () => {
    const wrap = document.getElementById("f-newcat-wrap");
    if (wrap) wrap.hidden = categorySelect?.value !== "__new__";
  };
  syncNewCategory(); // __new__ may already be the initial value (no categories yet)
  categorySelect?.addEventListener("change", () => {
    syncNewCategory();
    if (categorySelect.value === "__new__") document.getElementById("f-newcat")?.focus();
  });

  const passwordInput = document.getElementById("f-password") as HTMLInputElement | null;
  passwordInput?.addEventListener(
    "input",
    debounce(() => {
      void estimate(passwordInput.value).then((est) => {
        const meter = document.getElementById("f-meter");
        if (meter) meter.innerHTML = meterHtml(passwordInput.value ? est : null);
      });
    }, 200),
  );
  document.getElementById("f-generate")?.addEventListener("click", () => {
    const genError = validateGeneratorConfig(state.genConfig);
    if (genError) {
      toast(`Generator options are invalid: ${genError}`, true);
      return;
    }
    void api
      .generatePassword(state.genConfig)
      .then(async (password) => {
        if (passwordInput) {
          passwordInput.value = password;
          passwordInput.type = "text";
        }
        const meter = document.getElementById("f-meter");
        if (meter) meter.innerHTML = meterHtml(await estimate(password));
      })
      .catch((err) => toast(errorMessage(err), true));
  });

  const cardNumberInput = document.getElementById("f-card-number") as HTMLInputElement | null;
  cardNumberInput?.addEventListener("input", () => {
    const hint = document.getElementById("f-card-brand");
    if (!hint) return;
    const brand = detectCardBrand(cardNumberInput.value);
    const digits = cardNumberInput.value.replace(/\D/g, "");
    hint.textContent = digits
      ? `${brand} •••• ${digits.slice(-4)} — masked everywhere until you reveal it.`
      : "Masked everywhere until you reveal it. Only the brand and last 4 digits show in lists.";
  });

  document.getElementById("item-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    void saveItem();
  });
  if (state.modal.kind === "item") document.getElementById("f-title")?.focus();
}

async function saveItem(): Promise<void> {
  const modal = state.modal;
  if (!modal || modal.kind !== "item" || !modalDraft) return;
  captureModalDraft();
  const d = modalDraft;
  const editing = modal.editingId !== null;
  const errorBox = document.getElementById("modal-error");
  const fail = (msg: string) => {
    if (errorBox) errorBox.innerHTML = `<div class="error">${esc(msg)}</div>`;
  };
  const title = d.title.trim();
  if (!title) return fail("Give the item a title.");
  if (d.type === "login" && !editing && !d.password) return fail("Set a password, or press Generate.");
  if (d.type === "note" && !d.note_body.trim()) return fail("Write the note first — an empty secure note helps nobody.");
  if (d.type === "card") {
    const digits = d.card_number.replace(/\D/g, "");
    if (!editing && !digits) return fail("Enter the card number.");
    if (digits && (digits.length < 12 || digits.length > 19)) {
      return fail("That card number does not look complete — check the digits.");
    }
    if (d.expiry.trim() && !/^(0[1-9]|1[0-2])[/-](\d{2}|\d{4})$/.test(d.expiry.trim())) {
      return fail("Expiry must look like MM/YY, for example 12/28.");
    }
    if (d.cvv.trim() && !/^\d{3,4}$/.test(d.cvv.trim())) {
      return fail("CVV is the 3–4 digit code on the card.");
    }
  }
  if (d.type === "identity" && !d.full_name.trim() && !d.email.trim()) {
    return fail("Add at least a full name or an email for this identity.");
  }
  if (d.type === "login" && d.totp && d.clear_totp) {
    return fail("You pasted a new TOTP secret and also ticked remove — pick one.");
  }

  try {
    let category = (document.getElementById("f-category") as HTMLSelectElement | null)?.value ?? d.category;
    if (category === "__new__") {
      category = ((document.getElementById("f-newcat") as HTMLInputElement | null)?.value ?? "").trim();
      if (!category) return fail("Type the new category name, or pick an existing one.");
      state.categories = await api.addCategory(category);
    }
    const input: ItemInput = {
      ...d,
      title,
      category,
      username: d.username.trim(),
      url: d.url.trim(),
      cardholder: d.cardholder.trim(),
      expiry: d.expiry.trim(),
      cvv: d.cvv.trim(),
      full_name: d.full_name.trim(),
      email: d.email.trim(),
      phone: d.phone.trim(),
      address: d.address.trim(),
      city: d.city.trim(),
      postal_code: d.postal_code.trim(),
      country: d.country.trim(),
    };
    if (editing) await api.updateItem(modal.editingId as string, input);
    else await api.addItem(input);
    if (modal.editingId) detailCache.delete(modal.editingId);
    closeModal();
    await refreshData();
    if (state.screen === "vault") await refreshItems();
    if (state.screen === "health") state.health = await api.healthReport();
    render();
    toast(editing ? "Item updated." : `${TYPE_LABELS[input.type]} added to your vault.`);
  } catch (err) {
    fail(errorMessage(err));
  }
}

async function confirmDelete(): Promise<void> {
  const modal = state.modal;
  if (!modal?.deleteId) return;
  try {
    await api.deleteItem(modal.deleteId);
    detailCache.delete(modal.deleteId);
    totpExpanded.delete(modal.deleteId);
    closeModal();
    await refreshData();
    if (state.screen === "vault") await refreshItems();
    if (state.screen === "health") state.health = await api.healthReport();
    render();
    toast("Moved to trash — restore it any time from Trash.");
  } catch (err) {
    toast(errorMessage(err), true);
  }
}

function bindPasswordEyes(root: ParentNode): void {
  root.querySelectorAll<HTMLButtonElement>("[data-pw-eye]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const input = document.getElementById(btn.dataset.pwEye as string) as HTMLInputElement | null;
      if (!input) return;
      input.type = input.type === "password" ? "text" : "password";
      btn.innerHTML = input.type === "password" ? I.eye : I.eyeOff;
      input.focus();
    });
  });
}


// ------------------------------------------------------------------ unlock / create
function recoveryUnlockHtml(): string {
  return `<div class="unlock-wrap"><div class="unlock-card rise" data-anim-in style="--i:0">
    <div class="unlock-top"><div class="logo"><img src="${logoUrl}" alt="" aria-hidden="true"></div><div class="brand">SamRev</div>${sampleBadge()}</div>
    <h1>Use your recovery code</h1>
    <p class="sub">Type the recovery code from your recovery kit, then choose a new master password. The old master password stops working.</p>
    ${state.unlockError ? `<div class="error" role="alert">${esc(state.unlockError)}</div>` : ""}
    <form id="recovery-form">
      <div class="field"><label for="recovery-code">Recovery code</label>
        <input id="recovery-code" class="mono-input" type="text" autocomplete="off" spellcheck="false"
          placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"></div>
      <div class="field"><label for="recovery-new">New master password</label>
        <div class="pw-wrap"><input id="recovery-new" type="password" autocomplete="new-password" placeholder="At least 8 characters — longer is stronger">
          <button type="button" class="pw-eye" data-pw-eye="recovery-new" aria-label="Show or hide password">${I.eye}</button></div>
        <div id="recovery-meter"></div>
      </div>
      <div class="field"><label for="recovery-confirm">Confirm new master password</label>
        <div class="pw-wrap"><input id="recovery-confirm" type="password" autocomplete="new-password" placeholder="Type it again">
          <button type="button" class="pw-eye" data-pw-eye="recovery-confirm" aria-label="Show or hide password">${I.eye}</button></div>
      </div>
      <button type="submit" class="btn orange" id="recovery-submit" ${state.busy ? "disabled" : ""}>${state.busy ? "Working…" : "Unlock with recovery code"}</button>
    </form>
    <div class="unlock-links">
      <button type="button" class="linkbtn" id="recovery-back">Back to master password</button>
      <button type="button" class="linkbtn" data-restore-backup>Restore from backup</button>
    </div>
    ${api.sample ? '<p class="unlock-foot">Sample mode: the fake code is SAMP-LE42-7K9P-X3QD-M8HT-2W5N-9R4T-K6XD</p>' : ""}
  </div></div>${state.modal ? modalHtml() : ""}`;
}

function unlockHtml(): string {
  if (state.screen === "unlock" && state.unlockMode === "recovery") return recoveryUnlockHtml();
  const creating = state.screen === "create";
  return `<div class="unlock-wrap"><div class="unlock-card rise" data-anim-in style="--i:0">
    <div class="unlock-top"><div class="logo"><img src="${logoUrl}" alt="" aria-hidden="true"></div><div class="brand">SamRev</div>${sampleBadge()}</div>
    <h1>${creating ? "Create your vault" : "Unlock your vault"}</h1>
    <p class="sub">${
      creating
        ? "One master password protects everything. Choose a long one you will remember — there is no reset and no company that can recover it for you."
        : "Enter your master password to open the vault on this PC."
    }</p>
    ${state.unlockError ? `<div class="error" role="alert">${esc(state.unlockError)}</div>` : ""}
    <form id="unlock-form">
      <div class="field"><label for="master">Master password</label>
        <div class="pw-wrap"><input id="master" type="password" autocomplete="${creating ? "new-password" : "current-password"}" placeholder="${creating ? "At least 8 characters — longer is stronger" : "Your master password"}">
          <button type="button" class="pw-eye" data-pw-eye="master" aria-label="Show or hide password">${I.eye}</button></div>
        ${creating ? '<div id="master-meter"></div>' : ""}
      </div>
      ${
        creating
          ? `<div class="field"><label for="master-confirm">Confirm master password</label>
              <div class="pw-wrap"><input id="master-confirm" type="password" autocomplete="new-password" placeholder="Type it again">
                <button type="button" class="pw-eye" data-pw-eye="master-confirm" aria-label="Show or hide password">${I.eye}</button></div>
            </div>`
          : ""
      }
      <button type="submit" class="btn orange" id="unlock-submit" ${state.busy ? "disabled" : ""}>${
        state.busy ? "Working…" : creating ? "Create vault" : "Unlock"
      }</button>
    </form>
    <div class="local-points">
      <div>${I.shield} No account, no cloud — the vault stays on this PC</div>
      <div>${I.check} Argon2id + authenticated encryption, no telemetry</div>
      <div>${I.lock} Auto-lock and clipboard auto-clear protect an open vault</div>
    </div>
    <div class="unlock-links">
      ${creating ? "" : '<button type="button" class="linkbtn" id="forgot-recovery">Forgot master password? Use recovery code</button>'}
      <button type="button" class="linkbtn" data-restore-backup>Restore from backup</button>
    </div>
    <p class="unlock-foot">${
      api.sample
        ? creating
          ? "Sample mode: this creates nothing on disk — fake items only."
          : "Sample mode: any password unlocks the fake preview vault."
        : creating
          ? "Already have a backup? Restore it instead of starting empty."
          : "No recovery kit and no backup? Without the master password the vault cannot be opened — that is the point."
    }</p>
  </div></div>${state.modal ? modalHtml() : ""}`;
}

function bindUnlock(): void {
  bindModal();
  bindPasswordEyes(document);
  document.getElementById("forgot-recovery")?.addEventListener("click", () => {
    state.unlockMode = "recovery";
    state.unlockError = "";
    render();
  });
  document.getElementById("recovery-back")?.addEventListener("click", () => {
    state.unlockMode = "master";
    state.unlockError = "";
    render();
  });
  document.querySelectorAll("[data-restore-backup]").forEach((btn) =>
    btn.addEventListener("click", () => openBackupDialog("restore")),
  );
  const recoveryNew = document.getElementById("recovery-new") as HTMLInputElement | null;
  if (recoveryNew) {
    const meter = document.getElementById("recovery-meter");
    if (meter) meter.innerHTML = meterHtml(null);
    recoveryNew.addEventListener(
      "input",
      debounce(() => {
        void estimate(recoveryNew.value).then((est) => {
          if (meter) meter.innerHTML = meterHtml(recoveryNew.value ? est : null);
        });
      }, 200),
    );
    document.getElementById("recovery-code")?.focus();
  }
  document.getElementById("recovery-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    void submitRecoveryUnlock();
  });
  const master = document.getElementById("master") as HTMLInputElement | null;
  master?.focus();
  if (state.screen === "create") {
    const meter = document.getElementById("master-meter");
    if (meter) meter.innerHTML = meterHtml(null);
    master?.addEventListener(
      "input",
      debounce(() => {
        void estimate(master.value).then((est) => {
          if (meter) meter.innerHTML = meterHtml(master.value ? est : null);
        });
      }, 200),
    );
  }
  document.getElementById("unlock-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    void submitUnlock();
  });
}

async function submitUnlock(): Promise<void> {
  const creating = state.screen === "create";
  const master = (document.getElementById("master") as HTMLInputElement | null)?.value ?? "";
  const confirm = (document.getElementById("master-confirm") as HTMLInputElement | null)?.value ?? "";
  const fail = (msg: string) => {
    state.unlockError = msg;
    state.busy = false;
    render();
  };
  if (!master) return fail("Enter your master password.");
  if (creating && master.length < 8) return fail("Use at least 8 characters — a longer passphrase is much stronger.");
  if (creating && master !== confirm) return fail("The two passwords do not match. Try again.");

  state.busy = true;
  state.unlockError = "";
  render();
  try {
    state.status = creating ? await api.createVault(master) : await api.unlockVault(master);
    state.busy = false;
    state.insightDismissed = false;
    try {
      await refreshData();
    } catch (err) {
      return fail(`Vault opened, but loading its data failed: ${errorMessage(err)}`);
    }
    state.screen = "overview";
    render();
    resetIdleTimer();
    toast(creating ? "Vault created. Welcome, Samir." : "Vault unlocked.");
  } catch (err) {
    fail(
      creating
        ? errorMessage(err)
        : api.sample
          ? errorMessage(err)
          : "Wrong master password, or the vault file is damaged. Check and try again.",
    );
  }
}

async function submitRecoveryUnlock(): Promise<void> {
  const code = (document.getElementById("recovery-code") as HTMLInputElement | null)?.value.trim() ?? "";
  const next = (document.getElementById("recovery-new") as HTMLInputElement | null)?.value ?? "";
  const confirm = (document.getElementById("recovery-confirm") as HTMLInputElement | null)?.value ?? "";
  const fail = (msg: string) => {
    state.unlockError = msg;
    state.busy = false;
    render();
    const el = document.getElementById("recovery-code") as HTMLInputElement | null;
    if (el) el.value = code; // keep the typed code so a typo is easy to fix
  };
  if (!code) return fail("Enter your recovery code.");
  if (next.length < 8) return fail("New master password must be at least 8 characters — a longer passphrase is much stronger.");
  if (next !== confirm) return fail("The two new passwords do not match. Try again.");
  state.busy = true;
  state.unlockError = "";
  render();
  try {
    state.status = await api.unlockWithRecovery(code, next);
    state.busy = false;
    state.unlockMode = "master";
    state.insightDismissed = false;
    await refreshData();
    state.screen = "overview";
    render();
    resetIdleTimer();
    toast("Vault unlocked with your recovery code. Your new master password is active now.");
  } catch (err) {
    fail(errorMessage(err));
  }
}

// ------------------------------------------------------------------ authenticator
// Standalone TOTP accounts as compact cards, 6 per row (approved
// preview): bundled local issuer logos (never fetched), 30 ticks
// extinguishing one per second, a linear progress line, odometer
// seconds, digit-roll stagger on refresh, a gentle last-5s pulse,
// copy pill with 30s clipboard auto-clear, hover tilt, reduced-motion
// support, and off-screen pause. Codes are computed in Rust; only
// code + period + countdown ever reach this layer, and they live in
// the card runtime map below, cleared on lock/navigation.

const authReducedMotion =
  typeof matchMedia !== "undefined" && matchMedia("(prefers-reduced-motion: reduce)").matches;

interface AuthCardRuntime {
  id: string;
  period: number;
  digits: number;
  code: string;
  expiresAt: number;
  fetching: boolean;
  paused: boolean;
  lastSecs: number;
  el: HTMLElement;
  slots: HTMLElement[];
  secSlots: HTMLElement[];
  ticks: HTMLElement[];
  bar: HTMLElement | null;
  tickHost: HTMLElement | null;
}

const authCards = new Map<string, AuthCardRuntime>();
let authRaf: number | undefined;
let authObserver: IntersectionObserver | undefined;

// Add/edit modal working state (never persisted; secrets typed here go
// straight to Rust and are not kept after the modal closes).
let authAddMethod: "qr" | "manual" | "link" = "qr";
let authQrPreview: AuthenticatorQrPreview | null = null;
let authLogoBase64: string | null = null;
let authLogoPreviewUrl: string | null = null;
let authEditMeta: AuthenticatorMeta | null = null;
let authRemoveLogo = false;

function authLogoTileHtml(meta: AuthenticatorMeta, sizeClass = ""): string {
  if (meta.custom_logo_data_url) {
    return `<div class="issuer-ic ${sizeClass}" title="${esc(meta.issuer)} custom logo"><img src="${esc(meta.custom_logo_data_url)}" alt="" aria-hidden="true"></div>`;
  }
  const logo = issuerLogo(meta.issuer);
  if (logo) {
    return `<div class="issuer-ic ${sizeClass}" style="background:${logo.bg}" title="${esc(meta.issuer)} logo">${logo.svg}</div>`;
  }
  const init = issuerInitials(meta.issuer);
  return `<div class="issuer-ic ${sizeClass}" style="background:${init.bg};color:${init.color}" title="${esc(meta.issuer)}" aria-hidden="true">${esc(init.initials)}</div>`;
}

function authSlotHtml(initial: string): string {
  return `<span class="slot"><span class="col"><span>${esc(initial)}</span></span></span>`;
}

function authCardHtml(meta: AuthenticatorMeta, index: number): string {
  const tickCount = Math.min(Math.max(meta.period, 1), 60);
  const ticks = Array.from({ length: tickCount }, () => "<i></i>").join("");
  const half = Math.ceil(meta.digits / 2);
  const slots = Array.from({ length: meta.digits }, (_, i) =>
    `${i === half ? '<span class="gap"></span>' : ""}${authSlotHtml("0")}`,
  ).join("");
  const secs = String(Math.min(meta.period, 99)).padStart(2, "0");
  return `<article class="tcard" data-auth-card="${esc(meta.id)}" data-period="${meta.period}" data-digits="${meta.digits}"
      style="animation-delay:${(index % 6) * 40}ms" aria-label="${esc(meta.issuer)} one-time code">
    <div class="trow">
      ${authLogoTileHtml(meta)}
      <div class="who"><div class="issuer" title="${esc(meta.issuer)}">${esc(meta.issuer)}</div><div class="account" title="${esc(meta.account)}">${esc(meta.account || "—")}</div></div>
      <div class="actions">
        <button type="button" class="iconbtn auth-iconbtn" data-auth-edit="${esc(meta.id)}" title="Edit ${esc(meta.issuer)}" aria-label="Edit ${esc(meta.issuer)}">${I.edit}</button>
        <button type="button" class="iconbtn auth-iconbtn del" data-auth-delete="${esc(meta.id)}" title="Delete ${esc(meta.issuer)}" aria-label="Delete ${esc(meta.issuer)}">${I.trash}</button>
      </div>
    </div>
    <div class="codewrap">
      <div class="code${meta.digits > 6 ? " code-8" : ""}" data-auth-code>${slots}</div>
      <div class="secs"><div class="num" data-auth-secs>${authSlotHtml(secs[0])}${authSlotHtml(secs[1])}</div><div class="lab">sec left</div></div>
    </div>
    <div class="ticks" data-auth-ticks aria-hidden="true">${ticks}</div>
    <div class="progress" aria-hidden="true"><i data-auth-bar></i></div>
    <div class="tfoot"><span class="tag">${esc(meta.algorithm)} · ${meta.digits} · ${meta.period}s</span>
      <button type="button" class="copybtn" data-auth-copy="${esc(meta.id)}">Copy code</button></div>
    <div class="copied" data-auth-copied>Copied</div>
  </article>`;
}

function visibleAuthenticators(): AuthenticatorMeta[] {
  const q = state.authQuery.trim().toLowerCase();
  if (!q) return state.authenticators;
  return state.authenticators.filter(
    (a) => a.issuer.toLowerCase().includes(q) || a.account.toLowerCase().includes(q),
  );
}

function authenticatorGridHtml(): string {
  const visible = visibleAuthenticators();
  if (state.authenticators.length === 0) {
    return `<div class="empty"><h3>No authenticator accounts yet</h3>
      <p>Add your first 2FA account with a QR image, a manual secret, or an otpauth link. Codes stay in your encrypted vault, on this PC.</p>
      <button type="button" class="btn orange" data-auth-add>${I.plus} Add account</button></div>`;
  }
  if (visible.length === 0) {
    return `<div class="empty"><h3>No accounts match “${esc(state.authQuery)}”</h3>
      <p>Try another issuer or account name.</p></div>`;
  }
  return `<div class="auth-grid">${visible.map((meta, i) => authCardHtml(meta, i)).join("")}</div>`;
}

function authenticatorHtml(): string {
  const count = state.authenticators.length;
  return `
  <div class="head rise" data-anim-in style="--i:0"><h1>Authenticator</h1>
    <span class="chip">${count} account${count === 1 ? "" : "s"}</span>
    <span class="chip">Codes refresh every 30s</span>
    <div class="spacer"></div>
    <label class="search auth-search">${I.search}<input id="auth-search" type="search" placeholder="Search accounts…" value="${esc(state.authQuery)}" aria-label="Search authenticator accounts"></label>
    <button type="button" class="btn" data-auth-import title="Merge accounts from an encrypted backup">${I.download} Import</button>
    <button type="button" class="btn" data-auth-export title="Encrypted export that stays on this PC">${I.archive} Export</button>
    <button type="button" class="btn orange" data-auth-add>${I.plus} Add account</button>
  </div>
  <p class="page-hint rise" data-anim-in style="--i:1">Standalone 2FA codes in the same encrypted vault. Site logos are matched locally from a bundled set — nothing is fetched from the network, so the app never reveals which services you use.</p>
  <div id="auth-grid-host">${authenticatorGridHtml()}</div>`;
}

function rollAuthSlot(slot: HTMLElement, next: string, delay: number): void {
  const col = slot.querySelector<HTMLElement>(".col");
  if (!col || col.firstElementChild?.textContent === next) return;
  if (authReducedMotion) {
    if (col.firstElementChild) col.firstElementChild.textContent = next;
    return;
  }
  const span = document.createElement("span");
  span.textContent = next;
  col.appendChild(span);
  col.style.transitionDelay = `${delay}ms`;
  requestAnimationFrame(() => {
    col.style.transform = "translateY(-1em)";
  });
  window.setTimeout(() => {
    col.style.transition = "none";
    col.style.transform = "none";
    col.firstElementChild?.remove();
    col.style.transitionDelay = "0ms";
    requestAnimationFrame(() => {
      col.style.transition = "";
    });
  }, 560 + delay);
}

async function loadAuthCode(card: AuthCardRuntime): Promise<void> {
  if (card.fetching) return;
  card.fetching = true;
  try {
    const totp = await api.authenticatorCode(card.id);
    if (!card.el.isConnected || authCards.get(card.id) !== card) return;
    card.code = totp.code;
    card.period = totp.period || card.period;
    card.expiresAt = Date.now() + totp.seconds_remaining * 1000;
    [...totp.code].forEach((digit, i) => {
      if (card.slots[i]) rollAuthSlot(card.slots[i], digit, i * 55);
    });
    paintAuthCard(card, true);
  } catch (err) {
    if (card.el.isConnected) toast(errorMessage(err), true);
  } finally {
    card.fetching = false;
  }
}

function paintAuthCard(card: AuthCardRuntime, force = false): void {
  if (!card.expiresAt) return;
  const remainingMs = card.expiresAt - Date.now();
  if (remainingMs <= 0) {
    void loadAuthCode(card); // window rolled over: fetch the next code
    return;
  }
  if (card.bar) {
    card.bar.style.transform = `scaleX(${Math.min(1, remainingMs / (card.period * 1000))})`;
  }
  const secs = Math.ceil(remainingMs / 1000);
  if (!force && secs === card.lastSecs) return;
  card.lastSecs = secs;
  const lit = Math.round((secs / card.period) * card.ticks.length);
  card.ticks.forEach((tick, i) => tick.classList.toggle("off", i >= lit));
  card.tickHost?.classList.toggle("urgent", secs <= 5);
  const label = String(Math.min(secs, 99)).padStart(2, "0");
  if (card.secSlots[0]) rollAuthSlot(card.secSlots[0], label[0], 0);
  if (card.secSlots[1]) rollAuthSlot(card.secSlots[1], label[1], 45);
}

function stopAuthenticatorCards(): void {
  if (authRaf !== undefined) cancelAnimationFrame(authRaf);
  authRaf = undefined;
  authObserver?.disconnect();
  authObserver = undefined;
  authCards.clear(); // codes leave memory with the cards
}

function startAuthenticatorCards(): void {
  stopAuthenticatorCards();
  const els = document.querySelectorAll<HTMLElement>("[data-auth-card]");
  if (els.length === 0) return;
  authObserver = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        const card = authCards.get((entry.target as HTMLElement).dataset.authCard as string);
        if (card) card.paused = !entry.isIntersecting;
        entry.target.classList.toggle("paused", !entry.isIntersecting);
      }
    },
    { threshold: 0 },
  );
  els.forEach((el) => {
    const id = el.dataset.authCard as string;
    const card: AuthCardRuntime = {
      id,
      period: Number(el.dataset.period || 30),
      digits: Number(el.dataset.digits || 6),
      code: "",
      expiresAt: 0,
      fetching: false,
      paused: false,
      lastSecs: -1,
      el,
      slots: [...el.querySelectorAll<HTMLElement>("[data-auth-code] .slot")],
      secSlots: [...el.querySelectorAll<HTMLElement>("[data-auth-secs] .slot")],
      ticks: [...el.querySelectorAll<HTMLElement>("[data-auth-ticks] i")],
      bar: el.querySelector<HTMLElement>("[data-auth-bar]"),
      tickHost: el.querySelector<HTMLElement>("[data-auth-ticks]"),
    };
    authCards.set(id, card);
    authObserver?.observe(el);
    void loadAuthCode(card);

    el.querySelector<HTMLButtonElement>("[data-auth-copy]")?.addEventListener("click", () => {
      if (!card.code) {
        toast("Code is still loading — try again in a second.", true);
        return;
      }
      void copyToClipboard(card.code, "One-time code");
      const pill = el.querySelector<HTMLElement>("[data-auth-copied]");
      if (pill) {
        pill.classList.add("show");
        window.setTimeout(() => pill.classList.remove("show"), 1400);
      }
    });
    el.querySelector<HTMLButtonElement>("[data-auth-edit]")?.addEventListener("click", () => {
      const meta = state.authenticators.find((a) => a.id === id);
      if (meta) openAuthEdit(meta);
    });
    el.querySelector<HTMLButtonElement>("[data-auth-delete]")?.addEventListener("click", () => {
      const meta = state.authenticators.find((a) => a.id === id);
      if (!meta) return;
      state.modal = { kind: "auth-delete", editingId: null, authId: id, authIssuer: meta.issuer };
      render();
    });

    if (!authReducedMotion) {
      el.addEventListener("mousemove", (e) => {
        const rect = el.getBoundingClientRect();
        const x = (e.clientX - rect.left) / rect.width - 0.5;
        const y = (e.clientY - rect.top) / rect.height - 0.5;
        el.style.transform = `perspective(900px) rotateY(${x * 3}deg) rotateX(${-y * 3}deg) translateY(-2px)`;
      });
      el.addEventListener("mouseleave", () => {
        el.style.transform = "";
      });
    }
  });
  const loop = () => {
    if (state.screen !== "authenticator" || state.modal) {
      // Keep codes fresh behind a modal without painting; resume on close.
      authRaf = requestAnimationFrame(loop);
      return;
    }
    for (const card of authCards.values()) {
      if (!card.paused && card.el.isConnected) paintAuthCard(card);
    }
    authRaf = requestAnimationFrame(loop);
  };
  authRaf = requestAnimationFrame(loop);
}

function renderAuthenticatorGrid(): void {
  const host = document.getElementById("auth-grid-host");
  if (!host) return;
  host.innerHTML = authenticatorGridHtml();
  bindAuthAddButtons(host);
  startAuthenticatorCards();
}

function bindAuthAddButtons(root: ParentNode): void {
  root.querySelectorAll<HTMLButtonElement>("[data-auth-add]").forEach((btn) =>
    btn.addEventListener("click", () => openAuthAdd()),
  );
}

async function refreshAuthenticators(): Promise<void> {
  state.authenticators = await api.listAuthenticators("");
  await refreshData();
}

function bindAuthenticator(): void {
  const search = document.getElementById("auth-search") as HTMLInputElement | null;
  search?.addEventListener(
    "input",
    debounce(() => {
      state.authQuery = search.value;
      renderAuthenticatorGrid();
    }, 150),
  );
  bindAuthAddButtons(document);
  document.querySelector("[data-auth-export]")?.addEventListener("click", () => {
    state.modal = { kind: "auth-export", editingId: null };
    render();
  });
  document.querySelector("[data-auth-import]")?.addEventListener("click", () => {
    state.modal = { kind: "auth-import", editingId: null };
    render();
  });
  startAuthenticatorCards();
}

// --- add / edit / delete / export / import modals ---------------------------

function resetAuthModalState(): void {
  authQrPreview = null;
  authLogoBase64 = null;
  authLogoPreviewUrl = null;
  authEditMeta = null;
  authRemoveLogo = false;
}

function openAuthAdd(): void {
  resetAuthModalState();
  authAddMethod = "qr";
  state.modal = { kind: "auth-add", editingId: null };
  render();
}

function openAuthEdit(meta: AuthenticatorMeta): void {
  resetAuthModalState();
  authEditMeta = meta;
  state.modal = { kind: "auth-edit", editingId: null, authId: meta.id, authIssuer: meta.issuer };
  render();
}

/** Read an uploaded image file as base64 with client-side limits.
 * Rust re-validates type (magic bytes), size, and dimensions. */
async function readImageBase64(
  file: File,
  maxBytes: number,
  what: string,
): Promise<{ base64: string; dataUrl: string }> {
  if (file.type && !["image/png", "image/jpeg", "image/webp"].includes(file.type)) {
    throw new Error(
      file.type === "image/svg+xml"
        ? `${what} must be a PNG, JPEG, or WebP image — SVG is not accepted, for safety.`
        : `${what} must be a PNG, JPEG, or WebP image.`,
    );
  }
  if (file.size > maxBytes) {
    throw new Error(`${what} is too large (max ${Math.round(maxBytes / 1024 / 1024)} MB).`);
  }
  const dataUrl = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ""));
    reader.onerror = () => reject(new Error(`${what} could not be read.`));
    reader.readAsDataURL(file);
  });
  const base64 = dataUrl.split(",")[1] ?? "";
  if (!base64) throw new Error(`${what} could not be read.`);
  return { base64, dataUrl };
}

function authLogoRowHtml(currentMeta: AuthenticatorMeta | null): string {
  const preview = authLogoPreviewUrl
    ? `<div class="issuer-ic issuer-ic-lg"><img src="${esc(authLogoPreviewUrl)}" alt="" aria-hidden="true"></div>`
    : currentMeta && !authRemoveLogo
      ? authLogoTileHtml(currentMeta, "issuer-ic-lg")
      : `<div class="issuer-ic issuer-ic-lg" style="background:#26221f;color:#8f8a82" aria-hidden="true">?</div>`;
  return `<div class="logorow">
    ${preview}
    <p>Logo matched locally from the bundled icon set. No network fetch — the app never reveals which services you use.
    A custom logo (PNG, JPEG, or WebP) is stored inside the encrypted vault.</p>
    <div class="logorow-actions">
      <button type="button" class="btn small" id="auth-logo-upload">Upload custom logo</button>
      ${currentMeta?.custom_logo_data_url || authLogoBase64 ? '<button type="button" class="btn small danger" id="auth-logo-remove">Remove custom logo</button>' : ""}
    </div>
    <input type="file" id="auth-logo-file" accept="image/png,image/jpeg,image/webp" hidden>
  </div>`;
}

function authAlgorithmOptions(current: string): string {
  return ["SHA1", "SHA256", "SHA512"]
    .map((a) => `<option value="${a}"${a === current ? " selected" : ""}>${a}</option>`)
    .join("");
}

function authAddModalHtml(): string {
  const method = authAddMethod;
  const qrPanel = authQrPreview
    ? `<div class="ok-box">QR code read locally — the image was discarded and the secret never left the Rust core.
        Confirm the issuer and account, then add it.</div>
      <div class="form-grid">
        <div class="field"><label for="auth-qr-issuer">Issuer</label><input id="auth-qr-issuer" maxlength="120" value="${esc(authQrPreview.issuer)}" placeholder="Site or app name"></div>
        <div class="field"><label for="auth-qr-account">Account</label><input id="auth-qr-account" maxlength="160" value="${esc(authQrPreview.account)}" placeholder="you@example.com"></div>
      </div>
      <p class="field-hint">${esc(authQrPreview.algorithm)} · ${authQrPreview.digits} digits · ${authQrPreview.period} seconds</p>
      ${authLogoRowHtml(null)}
      <div class="modal-actions">
        <button type="button" class="btn" id="auth-qr-again">Use a different QR image</button>
        <button type="button" class="btn" data-modal-cancel>Cancel</button>
        <button type="button" class="btn orange" id="auth-qr-confirm">${I.plus} Add account</button>
      </div>`
    : `<div class="drop" id="auth-qr-drop" role="button" tabindex="0" aria-label="Upload QR image">
        Drop a QR screenshot here, or <b>browse files</b><br>
        <span class="drop-sub">PNG, JPEG, or WebP, up to 4 MB. The image is decoded locally in Rust, then discarded. Nothing is uploaded.</span>
      </div>
      <input type="file" id="auth-qr-file" accept="image/png,image/jpeg,image/webp" hidden>
      <div class="modal-actions"><button type="button" class="btn" data-modal-cancel>Cancel</button></div>`;
  const manualPanel = `
    <div class="form-grid">
      <div class="field"><label for="auth-manual-issuer">Issuer *</label><input id="auth-manual-issuer" maxlength="120" placeholder="e.g. Example Bank"></div>
      <div class="field"><label for="auth-manual-account">Account</label><input id="auth-manual-account" maxlength="160" placeholder="samir@example.com"></div>
      <div class="field wide"><label for="auth-manual-secret">Secret key (base32) *</label>
        <input id="auth-manual-secret" class="mono-input" type="text" autocomplete="off" spellcheck="false" placeholder="JBSW Y3DP EHPK 3PXP"></div>
      <div class="field"><label for="auth-manual-algorithm">Algorithm</label><select id="auth-manual-algorithm">${authAlgorithmOptions("SHA1")}</select></div>
      <div class="field"><label for="auth-manual-digits">Digits</label>
        <select id="auth-manual-digits"><option value="6" selected>6 digits</option><option value="8">8 digits</option></select></div>
      <div class="field"><label for="auth-manual-period">Period</label>
        <select id="auth-manual-period"><option value="30" selected>30 seconds</option><option value="60">60 seconds</option></select></div>
    </div>
    ${authLogoRowHtml(null)}
    <div class="modal-actions">
      <button type="button" class="btn" data-modal-cancel>Cancel</button>
      <button type="button" class="btn orange" id="auth-manual-add">${I.plus} Add account</button>
    </div>`;
  const linkPanel = `
    <div class="field"><label for="auth-link-uri">otpauth:// link *</label>
      <input id="auth-link-uri" class="mono-input" type="text" autocomplete="off" spellcheck="false"
        placeholder="otpauth://totp/Example:samir@example.com?secret=…&amp;issuer=Example"></div>
    <div class="form-grid">
      <div class="field"><label for="auth-link-issuer">Issuer (optional override)</label><input id="auth-link-issuer" maxlength="120" placeholder="From the link"></div>
      <div class="field"><label for="auth-link-account">Account (optional override)</label><input id="auth-link-account" maxlength="160" placeholder="From the link"></div>
    </div>
    ${authLogoRowHtml(null)}
    <div class="modal-actions">
      <button type="button" class="btn" data-modal-cancel>Cancel</button>
      <button type="button" class="btn orange" id="auth-link-add">${I.plus} Add account</button>
    </div>`;
  return `<div class="overlay" data-overlay><div class="modal" role="dialog" aria-modal="true" aria-label="Add authenticator account">
    <h2>Add account</h2>
    <p class="hint">Three ways in, same encrypted vault. Secrets never leave this PC.${api.sample ? " Sample mode: nothing is saved to disk, and QR upload simulates the preview step." : ""}</p>
    <div class="tabs auth-methods" role="tablist" aria-label="Add method">
      <button type="button" role="tab" data-auth-method="qr" class="${method === "qr" ? "on" : ""}" aria-selected="${method === "qr"}">Upload QR image</button>
      <button type="button" role="tab" data-auth-method="manual" class="${method === "manual" ? "on" : ""}" aria-selected="${method === "manual"}">Manual secret</button>
      <button type="button" role="tab" data-auth-method="link" class="${method === "link" ? "on" : ""}" aria-selected="${method === "link"}">Paste otpauth link</button>
    </div>
    <div id="auth-error"></div>
    ${method === "qr" ? qrPanel : method === "manual" ? manualPanel : linkPanel}
  </div></div>`;
}

function authEditModalHtml(): string {
  const meta = authEditMeta;
  if (!meta) return "";
  return `<div class="overlay" data-overlay><div class="modal" role="dialog" aria-modal="true" aria-label="Edit authenticator account">
    <h2>Edit account</h2>
    <p class="hint">Changes save inside the encrypted vault. Replacing the secret needs the new QR or key from the site — the old code stops working as soon as the site issues a new secret.</p>
    <div id="auth-error"></div>
    <div class="form-grid">
      <div class="field"><label for="auth-edit-issuer">Issuer</label><input id="auth-edit-issuer" maxlength="120" value="${esc(meta.issuer)}"></div>
      <div class="field"><label for="auth-edit-account">Account</label><input id="auth-edit-account" maxlength="160" value="${esc(meta.account)}"></div>
      <div class="field"><label for="auth-edit-algorithm">Algorithm</label><select id="auth-edit-algorithm">${authAlgorithmOptions(meta.algorithm)}</select></div>
      <div class="field"><label for="auth-edit-digits">Digits</label>
        <select id="auth-edit-digits"><option value="6"${meta.digits === 6 ? " selected" : ""}>6 digits</option><option value="8"${meta.digits === 8 ? " selected" : ""}>8 digits</option></select></div>
      <div class="field"><label for="auth-edit-period">Period</label>
        <select id="auth-edit-period">
          <option value="30"${meta.period === 30 ? " selected" : ""}>30 seconds</option>
          <option value="60"${meta.period === 60 ? " selected" : ""}>60 seconds</option>
          ${meta.period !== 30 && meta.period !== 60 ? `<option value="${meta.period}" selected>${meta.period} seconds</option>` : ""}
        </select></div>
      <div class="field"><label>Secret</label><input value="•••• •••• •••• ••••" readonly aria-label="Secret is stored and never shown"></div>
      <div class="field wide"><label for="auth-edit-secret">Replace secret (optional)</label>
        <input id="auth-edit-secret" class="mono-input" type="text" autocomplete="off" spellcheck="false"
          placeholder="Paste a new base32 secret or otpauth:// link to replace the stored one"></div>
    </div>
    ${authLogoRowHtml(meta)}
    <div class="modal-actions">
      <button type="button" class="btn danger" id="auth-edit-delete">${I.trash} Delete account</button>
      <div class="spacer"></div>
      <button type="button" class="btn" data-modal-cancel>Cancel</button>
      <button type="button" class="btn orange" id="auth-edit-save">Save changes</button>
    </div>
  </div></div>`;
}

function authDeleteModalHtml(): string {
  const modal = state.modal as ModalState;
  return `<div class="overlay" data-overlay><div class="modal" role="dialog" aria-modal="true" aria-label="Delete authenticator account">
    <h2>Delete ${esc(modal.authIssuer ?? "account")}?</h2>
    <div class="warn-box">This code will stop working here. If this is your only 2FA for the site, you could lock yourself out —
      make sure the site has another method, or re-enroll first. The account moves to <b>Trash</b> and can be restored from there
      until you empty it.</div>
    <div class="field"><label for="auth-delete-confirm-input">Type DELETE to confirm</label>
      <input id="auth-delete-confirm-input" placeholder="DELETE" autocomplete="off"></div>
    <div class="modal-actions">
      <button type="button" class="btn" data-modal-cancel>Cancel</button>
      <button type="button" class="btn danger" id="auth-delete-go" disabled>${I.trash} Move to Trash</button>
    </div>
  </div></div>`;
}

function defaultAuthenticatorExportPath(): string {
  const d = new Date();
  const stamp = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  return `~/samrev-authenticator-${stamp}.samrevbk`;
}

function authExportModalHtml(): string {
  const count = state.authenticators.length;
  return `<div class="overlay" data-overlay><div class="modal" role="dialog" aria-modal="true" aria-label="Export authenticator">
    <h2>${I.archive} Export authenticator</h2>
    <p class="hint">Creates an <b>encrypted .samrevbk file that stays on this PC</b> — keep it on your SSD or a USB stick.
      If this PC is lost, this file plus its backup password brings every account back.
      Authenticator accounts are also included in the full vault backup automatically.</p>
    <div class="warn-box">There is <b>no plaintext export</b>, on purpose: a readable file with every 2FA secret would defeat the
      whole vault. Anyone with the file still needs the backup password.</div>
    <div id="auth-error"></div>
    <div class="field"><label for="auth-export-path">Save export to</label>
      <div class="path-row"><input id="auth-export-path" class="mono-input" type="text" spellcheck="false" value="${esc(defaultAuthenticatorExportPath())}">
      <button type="button" class="btn" id="auth-export-browse">Browse…</button></div></div>
    <div class="form-grid">
      <div class="field"><label for="auth-export-pw">Backup password</label>
        <div class="pw-wrap"><input id="auth-export-pw" type="password" autocomplete="new-password" placeholder="At least 8 characters">
          <button type="button" class="pw-eye" data-pw-eye="auth-export-pw" aria-label="Show or hide password">${I.eye}</button></div></div>
      <div class="field"><label for="auth-export-confirm">Confirm password</label>
        <div class="pw-wrap"><input id="auth-export-confirm" type="password" autocomplete="new-password" placeholder="Type it again">
          <button type="button" class="pw-eye" data-pw-eye="auth-export-confirm" aria-label="Show or hide password">${I.eye}</button></div></div>
      <div class="field"><label>Contents</label><input value="${count} authenticator account${count === 1 ? "" : "s"}${api.sample ? " (sample)" : ""}" readonly></div>
    </div>
    <p class="field-hint"><b>Import</b> works the other way too: merge a .samrevbk (or a full vault backup) from the Import button, or add accounts one by one.</p>
    <div class="modal-actions">
      <button type="button" class="btn" data-modal-cancel>Close</button>
      <button type="button" class="btn orange" id="auth-export-go">${I.archive} Export encrypted file</button>
    </div>
  </div></div>`;
}

function authImportModalHtml(): string {
  return `<div class="overlay" data-overlay><div class="modal" role="dialog" aria-modal="true" aria-label="Import authenticator backup">
    <h2>${I.download} Import authenticator backup</h2>
    <p class="hint">Merge accounts from an encrypted <b>.samrevbk</b> authenticator export — or from a full vault backup,
      in which case only its authenticator accounts are taken. Accounts already here (same issuer, account, and secret)
      are skipped, and your vault items are never touched by this import.</p>
    <div id="auth-error"></div>
    <div class="field"><label for="auth-import-path">Backup file</label>
      <div class="path-row"><input id="auth-import-path" class="mono-input" type="text" spellcheck="false" placeholder="~/samrev-authenticator-2026-12-28.samrevbk">
      <button type="button" class="btn" id="auth-import-browse">Browse…</button></div></div>
    <div class="field"><label for="auth-import-pw">Backup password</label>
      <div class="pw-wrap"><input id="auth-import-pw" type="password" autocomplete="off" placeholder="The password set when the export was made">
        <button type="button" class="pw-eye" data-pw-eye="auth-import-pw" aria-label="Show or hide password">${I.eye}</button></div></div>
    <div class="modal-actions">
      <button type="button" class="btn" data-modal-cancel>Cancel</button>
      <button type="button" class="btn orange" id="auth-import-go">${I.download} Import accounts</button>
    </div>
  </div></div>`;
}

function authModalHtml(): string {
  const kind = state.modal?.kind;
  if (kind === "auth-add") return authAddModalHtml();
  if (kind === "auth-edit") return authEditModalHtml();
  if (kind === "auth-delete") return authDeleteModalHtml();
  if (kind === "auth-export") return authExportModalHtml();
  if (kind === "auth-import") return authImportModalHtml();
  return "";
}

function bindAuthModal(): void {
  const kind = state.modal?.kind;
  if (!kind?.startsWith("auth-")) return;
  const errorBox = document.getElementById("auth-error");
  const fail = (msg: string) => {
    if (errorBox) errorBox.innerHTML = `<div class="error" role="alert">${esc(msg)}</div>`;
  };
  const get = (id: string) => (document.getElementById(id) as HTMLInputElement | null)?.value ?? "";
  const finish = async (message: string) => {
    closeModal();
    await refreshAuthenticators();
    render();
    toast(message);
  };

  // Custom-logo upload/remove, shared by add + edit.
  const logoFile = document.getElementById("auth-logo-file") as HTMLInputElement | null;
  document.getElementById("auth-logo-upload")?.addEventListener("click", () => logoFile?.click());
  logoFile?.addEventListener("change", () => {
    const file = logoFile.files?.[0];
    if (!file) return;
    void readImageBase64(file, 2 * 1024 * 1024, "Logo image")
      .then(({ base64, dataUrl }) => {
        authLogoBase64 = base64;
        authLogoPreviewUrl = dataUrl;
        authRemoveLogo = false;
        render();
      })
      .catch((err) => fail(errorMessage(err)));
  });
  document.getElementById("auth-logo-remove")?.addEventListener("click", () => {
    authLogoBase64 = null;
    authLogoPreviewUrl = null;
    authRemoveLogo = true;
    render();
  });

  if (kind === "auth-add") {
    document.querySelectorAll<HTMLButtonElement>("[data-auth-method]").forEach((btn) =>
      btn.addEventListener("click", () => {
        authAddMethod = btn.dataset.authMethod as typeof authAddMethod;
        if (authAddMethod !== "qr" && authQrPreview) {
          authQrPreview = null;
          void api.cancelAuthenticatorQr().catch(() => undefined);
        }
        render();
      }),
    );
    const qrFile = document.getElementById("auth-qr-file") as HTMLInputElement | null;
    const drop = document.getElementById("auth-qr-drop");
    const handleQrFile = (file: File) => {
      void (async () => {
        try {
          const { base64 } = await readImageBase64(file, 4 * 1024 * 1024, "QR image");
          authQrPreview = await api.decodeAuthenticatorQr(base64);
          render();
        } catch (err) {
          fail(errorMessage(err));
        }
      })();
    };
    drop?.addEventListener("click", () => qrFile?.click());
    drop?.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        qrFile?.click();
      }
    });
    drop?.addEventListener("dragover", (e) => {
      e.preventDefault();
      drop.classList.add("drag");
    });
    drop?.addEventListener("dragleave", () => drop.classList.remove("drag"));
    drop?.addEventListener("drop", (e) => {
      e.preventDefault();
      drop.classList.remove("drag");
      const file = e.dataTransfer?.files?.[0];
      if (file) handleQrFile(file);
    });
    qrFile?.addEventListener("change", () => {
      const file = qrFile.files?.[0];
      if (file) handleQrFile(file);
    });
    document.getElementById("auth-qr-again")?.addEventListener("click", () => {
      authQrPreview = null;
      void api.cancelAuthenticatorQr().catch(() => undefined);
      render();
    });
    document.getElementById("auth-qr-confirm")?.addEventListener("click", () => {
      void (async () => {
        try {
          await api.confirmAuthenticatorQr(
            get("auth-qr-issuer"),
            get("auth-qr-account"),
            authLogoBase64,
          );
          await finish("Authenticator account added.");
        } catch (err) {
          fail(errorMessage(err));
        }
      })();
    });
    document.getElementById("auth-manual-add")?.addEventListener("click", () => {
      void (async () => {
        try {
          await api.addAuthenticator({
            issuer: get("auth-manual-issuer"),
            account: get("auth-manual-account"),
            secret: get("auth-manual-secret"),
            algorithm: get("auth-manual-algorithm"),
            digits: Number(get("auth-manual-digits")),
            period: Number(get("auth-manual-period")),
            custom_logo_base64: authLogoBase64,
            clear_custom_logo: false,
          });
          await finish("Authenticator account added.");
        } catch (err) {
          fail(errorMessage(err));
        }
      })();
    });
    document.getElementById("auth-link-add")?.addEventListener("click", () => {
      void (async () => {
        try {
          await api.addAuthenticator({
            issuer: get("auth-link-issuer"),
            account: get("auth-link-account"),
            secret: get("auth-link-uri"),
            algorithm: null,
            digits: null,
            period: null,
            custom_logo_base64: authLogoBase64,
            clear_custom_logo: false,
          });
          await finish("Authenticator account added.");
        } catch (err) {
          fail(errorMessage(err));
        }
      })();
    });
  }

  if (kind === "auth-edit" && authEditMeta) {
    const meta = authEditMeta;
    document.getElementById("auth-edit-save")?.addEventListener("click", () => {
      void (async () => {
        try {
          const secret = get("auth-edit-secret").trim();
          await api.updateAuthenticator(meta.id, {
            issuer: get("auth-edit-issuer"),
            account: get("auth-edit-account"),
            secret: secret || null,
            algorithm: get("auth-edit-algorithm"),
            digits: Number(get("auth-edit-digits")),
            period: Number(get("auth-edit-period")),
            custom_logo_base64: authLogoBase64,
            clear_custom_logo: authRemoveLogo && !authLogoBase64,
          });
          await finish("Authenticator account updated.");
        } catch (err) {
          fail(errorMessage(err));
        }
      })();
    });
    document.getElementById("auth-edit-delete")?.addEventListener("click", () => {
      state.modal = { kind: "auth-delete", editingId: null, authId: meta.id, authIssuer: meta.issuer };
      render();
    });
  }

  if (kind === "auth-delete") {
    const input = document.getElementById("auth-delete-confirm-input") as HTMLInputElement | null;
    const go = document.getElementById("auth-delete-go") as HTMLButtonElement | null;
    input?.addEventListener("input", () => {
      if (go) go.disabled = input.value.trim().toUpperCase() !== "DELETE";
    });
    window.setTimeout(() => input?.focus(), 60);
    go?.addEventListener("click", () => {
      const id = state.modal?.authId;
      if (!id) return;
      void (async () => {
        try {
          await api.deleteAuthenticator(id);
          await finish("Moved to Trash — restore it any time from Trash.");
        } catch (err) {
          toast(errorMessage(err), true);
        }
      })();
    });
  }

  if (kind === "auth-export") {
    document.getElementById("auth-export-browse")?.addEventListener("click", () => {
      void (async () => {
        try {
          const name = get("auth-export-path").split("/").pop() || "samrev-authenticator.samrevbk";
          const chosen = await pickSaveFile(name, [
            { name: "SamRev authenticator export", extensions: ["samrevbk"] },
          ]);
          if (chosen) {
            const input = document.getElementById("auth-export-path") as HTMLInputElement | null;
            if (input) input.value = chosen;
          }
        } catch (err) {
          fail(errorMessage(err));
        }
      })();
    });
    document.getElementById("auth-export-go")?.addEventListener("click", () => {
      void (async () => {
        const path = get("auth-export-path").trim();
        const password = get("auth-export-pw");
        if (!path) return fail("Choose where to save the export file.");
        if (password.length < 8) return fail("Backup password must be at least 8 characters.");
        if (password !== get("auth-export-confirm")) {
          return fail("The two backup passwords do not match. Try again.");
        }
        try {
          const result = await api.exportAuthenticatorBackup(path, password);
          closeModal();
          render();
          toast(
            `Encrypted authenticator export saved: ${result.item_count} account${result.item_count === 1 ? "" : "s"} → ${result.path}`,
          );
        } catch (err) {
          fail(errorMessage(err));
        }
      })();
    });
  }

  if (kind === "auth-import") {
    document.getElementById("auth-import-browse")?.addEventListener("click", () => {
      void (async () => {
        try {
          const chosen = await pickOpenFile([
            { name: "SamRev backup", extensions: ["samrevbk", "samrev"] },
          ]);
          if (chosen) {
            const input = document.getElementById("auth-import-path") as HTMLInputElement | null;
            if (input) input.value = chosen;
          }
        } catch (err) {
          fail(errorMessage(err));
        }
      })();
    });
    document.getElementById("auth-import-go")?.addEventListener("click", () => {
      void (async () => {
        const path = get("auth-import-path").trim();
        const password = get("auth-import-pw");
        if (!path) return fail("Enter the path of the backup file to import.");
        if (!password) return fail("Enter the backup password.");
        try {
          const report = await api.importAuthenticatorBackup(path, password);
          await finish(
            `Import finished: ${report.added} added, ${report.skipped} already here and skipped.`,
          );
        } catch (err) {
          fail(errorMessage(err));
        }
      })();
    });
  }
}

// ------------------------------------------------------------------ trash
function trashHtml(): string {
  const items = state.trashItems;
  const rows = items
    .map((item, index) => {
      const sub =
        item.type === "login"
          ? [item.username, hostOf(item.url)].filter(Boolean).join(" · ")
          : item.type === "card"
            ? `${item.card_brand || "Card"} •••• ${item.card_last4 || "????"}`
            : TYPE_LABELS[item.type];
      return `<div class="item${index < 12 ? " rise" : ""}"${index < 12 ? ` data-anim-in data-anim-watch style="--i:${index + 2}"` : ""}>
      <div class="item-main">
        <div class="tile${item.type !== "login" ? " tile-icon" : ""}" style="background:${categoryColor(item.category || "?")}" aria-hidden="true">${item.type === "login" ? esc((item.title.trim()[0] ?? "?").toUpperCase()) : typeIcon(item.type)}</div>
        <div class="item-id">
          <div class="item-title">${esc(item.title)}</div>
          <div class="item-sub">${esc(sub || "—")}</div>
        </div>
        <div class="item-meta">
          ${item.category ? `<span class="tagchip">${esc(item.category)}</span>` : ""}
          ${item.type === "login" ? strengthPill(item) : `<span class="pill neutral">${TYPE_LABELS[item.type]}</span>`}
          <span class="age">${item.deleted_at ? `trashed ${esc(dateLabel(item.deleted_at))}` : "in trash"}</span>
          <button type="button" class="btn small" data-trash-restore="${esc(item.id)}">${I.refresh} Restore</button>
          <button type="button" class="btn small danger" data-trash-delete="${esc(item.id)}" data-trash-title="${esc(item.title)}">${I.trash} Delete forever</button>
        </div>
      </div>
    </div>`;
    })
    .join("");
  const authRows = state.trashedAuthenticators
    .map(
      (a, index) => `<div class="item${index < 12 ? " rise" : ""}"${index < 12 ? ` data-anim-in data-anim-watch style="--i:${index + 2}"` : ""}>
      <div class="item-main">
        ${authLogoTileHtml(a)}
        <div class="item-id">
          <div class="item-title">${esc(a.issuer)}</div>
          <div class="item-sub">${esc(a.account || "—")}</div>
        </div>
        <div class="item-meta">
          <span class="pill neutral">Authenticator</span>
          <span class="age">${a.deleted_at ? `trashed ${esc(dateLabel(a.deleted_at))}` : "in trash"}</span>
          <button type="button" class="btn small" data-auth-trash-restore="${esc(a.id)}">${I.refresh} Restore</button>
          <button type="button" class="btn small danger" data-auth-trash-delete="${esc(a.id)}" data-auth-trash-title="${esc(a.issuer)}">${I.trash} Delete forever</button>
        </div>
      </div>
    </div>`,
    )
    .join("");
  const total = items.length + state.trashedAuthenticators.length;
  return `
  <div class="head rise" data-anim-in style="--i:0"><h1>Trash</h1><div class="spacer"></div>
    ${total ? `<button type="button" class="btn danger" id="empty-trash">${I.trash} Empty trash (${total})</button>` : ""}</div>
  <p class="page-hint rise" data-anim-in style="--i:1">Deleted items and authenticator accounts wait here until you restore them or delete them forever. Nothing here counts toward your security score.</p>
  ${total === 0 ? `<div class="empty"><h3>Trash is empty</h3><p>Items you delete from the vault land here first — nothing is gone until you say so.</p>
    <button type="button" class="btn" data-nav-vault>Open vault</button></div>` : ""}
  ${items.length ? `<div class="items">${rows}</div>` : ""}
  ${state.trashedAuthenticators.length ? `<h2 class="trash-section-title">Authenticator accounts</h2><div class="items">${authRows}</div>` : ""}`;
}

function bindTrash(): void {
  document.querySelector("[data-nav-vault]")?.addEventListener("click", () => void goTo("vault"));
  document.querySelectorAll<HTMLButtonElement>("[data-trash-restore]").forEach((btn) =>
    btn.addEventListener("click", () => {
      void api
        .restoreItem(btn.dataset.trashRestore as string)
        .then(async () => {
          await refreshData();
          render();
          toast("Item restored to your vault.");
        })
        .catch((err) => toast(errorMessage(err), true));
    }),
  );
  document.querySelectorAll<HTMLButtonElement>("[data-trash-delete]").forEach((btn) =>
    btn.addEventListener("click", () => {
      state.modal = {
        kind: "confirm",
        editingId: null,
        confirmTitle: `Delete “${btn.dataset.trashTitle ?? "this item"}” forever?`,
        confirmText: "This cannot be undone. The item and its history are gone for good.",
        confirmLabel: "Delete forever",
        confirmAction: "permanent-delete",
        confirmId: btn.dataset.trashDelete,
      };
      render();
    }),
  );
  document.querySelectorAll<HTMLButtonElement>("[data-auth-trash-restore]").forEach((btn) =>
    btn.addEventListener("click", () => {
      void api
        .restoreAuthenticator(btn.dataset.authTrashRestore as string)
        .then(async () => {
          await refreshData();
          render();
          toast("Authenticator account restored.");
        })
        .catch((err) => toast(errorMessage(err), true));
    }),
  );
  document.querySelectorAll<HTMLButtonElement>("[data-auth-trash-delete]").forEach((btn) =>
    btn.addEventListener("click", () => {
      state.modal = {
        kind: "confirm",
        editingId: null,
        confirmTitle: `Delete “${btn.dataset.authTrashTitle ?? "this account"}” forever?`,
        confirmText:
          "This cannot be undone. The authenticator secret is gone for good — if this was your only 2FA for the site, you could lock yourself out.",
        confirmLabel: "Delete forever",
        confirmAction: "auth-permanent-delete",
        confirmId: btn.dataset.authTrashDelete,
      };
      render();
    }),
  );
  document.getElementById("empty-trash")?.addEventListener("click", () => {
    const total = state.trashItems.length + state.trashedAuthenticators.length;
    state.modal = {
      kind: "confirm",
      editingId: null,
      confirmTitle: `Empty the trash (${total} entr${total === 1 ? "y" : "ies"})?`,
      confirmText:
        "Every trashed item and authenticator account is deleted forever, including password history and 2FA secrets. This cannot be undone.",
      confirmLabel: "Empty trash",
      confirmAction: "empty-trash",
    };
    render();
  });
}

async function runConfirmAction(): Promise<void> {
  const modal = state.modal;
  if (!modal || modal.kind !== "confirm") return;
  try {
    if (modal.confirmAction === "empty-trash") {
      const count = await api.emptyTrash();
      closeModal();
      await refreshData();
      render();
      toast(`Trash emptied — ${count} entr${count === 1 ? "y" : "ies"} deleted forever.`);
    } else if (modal.confirmAction === "delete-category" && modal.confirmId) {
      state.categories = await api.deleteCategory(modal.confirmId);
      if (state.categoryFilter === modal.confirmId) state.categoryFilter = null;
      closeModal();
      await refreshData();
      render();
      toast("Category deleted — its items are now uncategorized.");
    } else if (modal.confirmAction === "permanent-delete" && modal.confirmId) {
      await api.permanentlyDeleteItem(modal.confirmId);
      closeModal();
      await refreshData();
      render();
      toast("Item deleted forever.");
    } else if (modal.confirmAction === "auth-permanent-delete" && modal.confirmId) {
      await api.permanentlyDeleteAuthenticator(modal.confirmId);
      closeModal();
      await refreshData();
      render();
      toast("Authenticator account deleted forever.");
    }
  } catch (err) {
    toast(errorMessage(err), true);
  }
}

// ------------------------------------------------------------------ history buttons (item modal)
function bindHistoryButtons(): void {
  const editingId = state.modal?.kind === "item" ? state.modal.editingId : null;
  if (!editingId) return;
  document.querySelectorAll<HTMLButtonElement>("[data-history-reveal]").forEach((btn) =>
    btn.addEventListener("click", () => void toggleHistoryReveal(editingId, btn)),
  );
  document.querySelectorAll<HTMLButtonElement>("[data-history-restore]").forEach((btn) =>
    btn.addEventListener("click", () => {
      const index = Number(btn.dataset.historyRestore);
      void (async () => {
        try {
          captureModalDraft(); // keep unsaved edits across the re-render
          await api.restoreHistoryPassword(editingId, index);
          state.modalHistory = await api.itemHistory(editingId);
          await refreshData();
          render();
          toast("That password is current again. The replaced one is in the history now.");
        } catch (err) {
          toast(errorMessage(err), true);
        }
      })();
    }),
  );
}

async function toggleHistoryReveal(itemId: string, btn: HTMLButtonElement): Promise<void> {
  const index = Number(btn.dataset.historyReveal);
  const slot = document.querySelector(`[data-history-slot="${index}"]`);
  if (!slot) return;
  if (historyTimers.has(index)) {
    window.clearTimeout(historyTimers.get(index));
    historyTimers.delete(index);
    slot.innerHTML = "";
    btn.innerHTML = `${I.eye} Reveal`;
    return;
  }
  try {
    const password = await api.revealHistoryPassword(itemId, index);
    const code = document.createElement("code");
    code.textContent = password; // textContent: never parsed as HTML
    slot.innerHTML = `<div class="reveal"><small>Old password</small><span class="reveal-pw"></span>
      <small>auto-hides in 15s</small><div class="spacer"></div>
      <button type="button" class="btn small" data-history-copy>${I.copy} Copy</button>
      <button type="button" class="btn small" data-history-hide>Hide</button></div>`;
    slot.querySelector(".reveal-pw")?.appendChild(code);
    btn.innerHTML = `${I.eyeOff} Hide`;
    slot.querySelector("[data-history-copy]")?.addEventListener("click", () => void copyToClipboard(password, "Old password"));
    slot.querySelector("[data-history-hide]")?.addEventListener("click", () => void toggleHistoryReveal(itemId, btn));
    historyTimers.set(
      index,
      window.setTimeout(() => {
        historyTimers.delete(index);
        slot.innerHTML = "";
        btn.innerHTML = `${I.eye} Reveal`;
      }, 15_000),
    );
  } catch (err) {
    toast(errorMessage(err), true);
  }
}

// ------------------------------------------------------------------ backup dialog
function openBackupDialog(tab: "export" | "restore"): void {
  if (!state.backupDraft.exportPath) state.backupDraft.exportPath = defaultBackupPath();
  state.modal = { kind: "backup", editingId: null, backupTab: tab };
  render();
}

function backupDialogHtml(tab: "export" | "restore"): string {
  const vaultExists = state.status?.exists ?? false;
  const exportForm = `
    <p class="hint">One encrypted file with your whole vault, protected by its own backup password. Keep a copy somewhere safe — a USB stick or another disk, not only this PC.</p>
    <div class="field"><label for="bk-export-path">Save backup to</label>
      <div class="path-row"><input id="bk-export-path" class="mono-input" type="text" spellcheck="false" value="${esc(state.backupDraft.exportPath)}">
      <button type="button" class="btn" id="bk-export-browse">Browse…</button></div></div>
    <div class="field"><label for="bk-export-pw">Backup password</label>
      <div class="pw-wrap"><input id="bk-export-pw" type="password" autocomplete="new-password" placeholder="Different from your master password is best">
        <button type="button" class="pw-eye" data-pw-eye="bk-export-pw" aria-label="Show or hide password">${I.eye}</button></div>
      <div id="bk-export-meter"></div>
      <p class="field-hint">Anyone with the file still needs this password. Without it the backup cannot be opened — not even by SamRev.</p>
    </div>
    <div class="field"><label for="bk-export-confirm">Confirm backup password</label>
      <div class="pw-wrap"><input id="bk-export-confirm" type="password" autocomplete="new-password" placeholder="Type it again">
        <button type="button" class="pw-eye" data-pw-eye="bk-export-confirm" aria-label="Show or hide password">${I.eye}</button></div>
    </div>
    <div class="modal-actions">
      <button type="button" class="btn" data-modal-cancel>Cancel</button>
      <button type="button" class="btn orange" id="bk-export-btn">${I.archive} Export encrypted backup</button>
    </div>`;
  const restoreForm = `
    <p class="hint">Restore replaces the vault on this PC with the one inside the backup file, then unlocks it with the new master password you choose here.</p>
    <div class="warn-box">⚠ Restoring overwrites the current vault on this PC. Items added since that backup was made will be lost.</div>
    <div class="field"><label for="bk-restore-path">Backup file</label>
      <div class="path-row"><input id="bk-restore-path" class="mono-input" type="text" spellcheck="false" placeholder="~/samrev-backup-2026-12-27.samrev" value="${esc(state.backupDraft.restorePath)}">
      <button type="button" class="btn" id="bk-restore-browse">Browse…</button></div></div>
    <div class="field"><label for="bk-restore-pw">Backup password</label>
      <div class="pw-wrap"><input id="bk-restore-pw" type="password" autocomplete="off" placeholder="The password set when the backup was made">
        <button type="button" class="pw-eye" data-pw-eye="bk-restore-pw" aria-label="Show or hide password">${I.eye}</button></div>
    </div>
    <div class="field"><label for="bk-restore-new">New master password</label>
      <div class="pw-wrap"><input id="bk-restore-new" type="password" autocomplete="new-password" placeholder="At least 8 characters — longer is stronger">
        <button type="button" class="pw-eye" data-pw-eye="bk-restore-new" aria-label="Show or hide password">${I.eye}</button></div>
      <div id="bk-restore-meter"></div>
    </div>
    <div class="field"><label for="bk-restore-confirm">Confirm new master password</label>
      <div class="pw-wrap"><input id="bk-restore-confirm" type="password" autocomplete="new-password" placeholder="Type it again">
        <button type="button" class="pw-eye" data-pw-eye="bk-restore-confirm" aria-label="Show or hide password">${I.eye}</button></div>
    </div>
    ${
      vaultExists
        ? `<label class="checkrow danger-check"><input type="checkbox" id="bk-replace">
             I understand this replaces the vault currently on this PC</label>`
        : ""
    }
    <div class="modal-actions">
      <button type="button" class="btn" data-modal-cancel>Cancel</button>
      <button type="button" class="btn orange" id="bk-restore-btn">${I.refresh} Restore backup</button>
    </div>`;
  return `<div class="overlay" data-overlay><div class="modal" role="dialog" aria-modal="true" aria-label="Encrypted backup">
    <h2>Encrypted backup</h2>
    <div class="tabs" role="tablist">
      <button type="button" role="tab" data-backup-tab="export" class="${tab === "export" ? "on" : ""}">Export backup</button>
      <button type="button" role="tab" data-backup-tab="restore" class="${tab === "restore" ? "on" : ""}">Restore backup</button>
    </div>
    <div id="bk-error"></div>
    ${tab === "export" ? exportForm : restoreForm}
    <p class="field-hint" style="margin-top:12px">Use Browse… to pick the file, or type a path. ${api.sample ? "Sample mode: nothing is written to disk." : ""}</p>
  </div></div>`;
}

function bindBackupDialog(): void {
  const errorBox = document.getElementById("bk-error");
  const fail = (msg: string) => {
    if (errorBox) errorBox.innerHTML = `<div class="error" role="alert">${esc(msg)}</div>`;
  };
  const get = (id: string) => (document.getElementById(id) as HTMLInputElement | null)?.value ?? "";
  document.querySelectorAll<HTMLButtonElement>("[data-backup-tab]").forEach((btn) =>
    btn.addEventListener("click", () => {
      // Keep typed paths when switching tabs; passwords are never kept.
      if (document.getElementById("bk-export-path")) state.backupDraft.exportPath = get("bk-export-path");
      if (document.getElementById("bk-restore-path")) state.backupDraft.restorePath = get("bk-restore-path");
      if (state.modal) state.modal.backupTab = btn.dataset.backupTab as "export" | "restore";
      render();
    }),
  );
  const meterFor = (inputId: string, meterId: string) => {
    const input = document.getElementById(inputId) as HTMLInputElement | null;
    const meter = document.getElementById(meterId);
    if (!input || !meter) return;
    meter.innerHTML = meterHtml(null);
    input.addEventListener(
      "input",
      debounce(() => {
        void estimate(input.value).then((est) => {
          meter.innerHTML = meterHtml(input.value ? est : null);
        });
      }, 200),
    );
  };
  meterFor("bk-export-pw", "bk-export-meter");
  meterFor("bk-restore-new", "bk-restore-meter");

  // Phase 6 native picker; typed path stays as fallback (sample mode).
  document.getElementById("bk-export-browse")?.addEventListener("click", () => {
    void (async () => {
      try {
        const current = get("bk-export-path").trim();
        const name = current.split("/").pop() || "samrev-backup.samrev";
        const chosen = await pickSaveFile(name, [{ name: "SamRev backup", extensions: ["samrev"] }]);
        if (chosen) {
          state.backupDraft.exportPath = chosen;
          const input = document.getElementById("bk-export-path") as HTMLInputElement | null;
          if (input) input.value = chosen;
        }
      } catch (err) {
        fail(errorMessage(err));
      }
    })();
  });
  document.getElementById("bk-restore-browse")?.addEventListener("click", () => {
    void (async () => {
      try {
        const chosen = await pickOpenFile([{ name: "SamRev backup", extensions: ["samrev"] }]);
        if (chosen) {
          state.backupDraft.restorePath = chosen;
          const input = document.getElementById("bk-restore-path") as HTMLInputElement | null;
          if (input) input.value = chosen;
        }
      } catch (err) {
        fail(errorMessage(err));
      }
    })();
  });

  document.getElementById("bk-export-btn")?.addEventListener("click", () => {
    void (async () => {
      const path = get("bk-export-path").trim();
      const password = get("bk-export-pw");
      if (!path) return fail("Choose where to save the backup file.");
      if (password.length < 8) return fail("Backup password must be at least 8 characters — longer is much stronger.");
      if (password !== get("bk-export-confirm")) return fail("The two backup passwords do not match. Try again.");
      try {
        const result = await api.exportBackup(path, password);
        state.backupDraft.exportPath = result.path;
        state.lastBackup = { path: result.path, item_count: result.item_count, at: Date.now() };
        closeModal();
        render();
        toast(`Encrypted backup saved: ${result.item_count} item${result.item_count === 1 ? "" : "s"} → ${result.path}`);
      } catch (err) {
        fail(errorMessage(err));
      }
    })();
  });

  document.getElementById("bk-restore-btn")?.addEventListener("click", () => {
    void (async () => {
      const path = get("bk-restore-path").trim();
      const backupPassword = get("bk-restore-pw");
      const next = get("bk-restore-new");
      const replace = (document.getElementById("bk-replace") as HTMLInputElement | null)?.checked ?? false;
      if (!path) return fail("Enter the backup file path.");
      if (!backupPassword) return fail("Enter the backup password.");
      if (next.length < 8) return fail("New master password must be at least 8 characters.");
      if (next !== get("bk-restore-confirm")) return fail("The two new master passwords do not match. Try again.");
      if ((state.status?.exists ?? false) && !replace) {
        return fail("Tick the confirmation box first — restoring replaces the vault on this PC.");
      }
      try {
        state.status = await api.restoreBackup(path, backupPassword, next, replace);
        state.backupDraft.restorePath = path;
        closeModal();
        state.unlockMode = "master";
        state.unlockError = "";
        await refreshData();
        state.screen = "overview";
        render();
        resetIdleTimer();
        toast("Backup restored and vault unlocked with your new master password.");
      } catch (err) {
        fail(errorMessage(err));
      }
    })();
  });
}

// ------------------------------------------------------------------ health report
type HealthKind = "weak" | "reused" | "old" | "no_totp";

function healthRowHtml(item: ItemMeta, kind: HealthKind, index = 99): string {
  const sub = [item.username, hostOf(item.url)].filter(Boolean).join(" · ");
  const badge =
    kind === "weak"
      ? strengthPill(item)
      : kind === "reused"
        ? '<span class="pill bad">reused</span>'
        : kind === "old"
          ? `<span class="pill warn">${ageLabel(item.age_days)}</span>`
          : '<span class="pill neutral">no 2FA</span>';
  const fix =
    kind === "no_totp"
      ? `<button type="button" class="btn small orange" data-health-edit="${esc(item.id)}">${I.clock} Add 2FA</button>`
      : `<button type="button" class="btn small" data-health-generate="${esc(item.title)}" title="Generate a replacement password">${I.refresh} Generate replacement</button>`;
  return `<div class="health-row${index < 8 ? " rise" : ""}"${index < 8 ? ` data-anim-in style="--i:${index + 4}"` : ""}>
    <div class="tile" style="background:${categoryColor(item.category || "?")}" aria-hidden="true">${esc((item.title.trim()[0] ?? "?").toUpperCase())}</div>
    <div class="health-row-id">
      <button type="button" class="item-title-btn" data-health-open="${esc(item.id)}" title="View details">${esc(item.title)}</button>
      <div class="item-sub">${esc(sub || item.category || "Login")}</div>
    </div>
    ${badge}
    <div class="health-row-actions">
      <button type="button" class="btn small" data-health-open="${esc(item.id)}">Open</button>
      ${fix}
    </div>
  </div>`;
}

function healthSectionHtml(
  kind: HealthKind,
  title: string,
  hint: string,
  items: ItemMeta[],
  allClear: string,
  index = 0,
): string {
  return `<div class="card health-section lift rise" data-anim-in data-anim-watch style="--i:${index + 3}">
    <div class="sec-head"><div class="sec-icon">${kind === "no_totp" ? I.clock : kind === "old" ? I.clock : I.shield}</div>
      <div><h3>${esc(title)}</h3><div class="hint" style="margin:0">${esc(hint)}</div></div>
      <div class="spacer"></div>
      <span class="pill ${items.length ? (kind === "reused" || kind === "weak" ? "bad" : "warn") : "up"}">${items.length}</span></div>
    ${
      items.length
        ? `<div class="health-rows">${items.map((it, i) => healthRowHtml(it, kind, i)).join("")}</div>`
        : `<div class="all-clear">${I.check}<span>${esc(allClear)}</span></div>`
    }
  </div>`;
}

function deductionRow(label: string, count: number, total: number, points: number, max: number, color: string): string {
  const shown = Number.isInteger(points) ? String(points) : points.toFixed(1);
  return `<div class="deduction">
    <div class="deduction-top"><span>${esc(label)}</span>
      <span class="deduction-count">${count} of ${total} logins</span>
      <b class="${points > 0 ? "deduction-points" : "deduction-none"}">${points > 0 ? `−${shown}` : "0"} pts</b></div>
    <div class="track"><div class="fill" data-grow data-grow-delay="500" style="width:${max ? Math.min(100, (points / max) * 100) : 0}%;background:${color}"></div></div>
  </div>`;
}

function healthHtml(): string {
  const report = state.health;
  if (!report) {
    return `<div class="head"><h1>Health</h1></div><div class="loading">Checking your logins locally…</div>`;
  }
  const total = report.total_logins;
  const verdict =
    total === 0
      ? "No logins yet — add one and its health will show here."
      : report.score >= 90
        ? "Excellent shape. Keep rotating the oldest passwords and add 2FA where you can."
        : report.score >= 70
          ? "Good, with clear wins available below — reused and weak passwords first."
          : report.score >= 45
            ? "Needs attention. Fix reused passwords first, then the weak ones."
            : "At risk. Start with reused passwords — one leak should never open many accounts.";
  return `
  <div class="head rise" data-anim-in style="--i:0"><h1>Health</h1><div class="spacer"></div>
    <span class="chip">Local checks only · nothing leaves this PC</span></div>
  <p class="page-hint rise" data-anim-in style="--i:1">Weak, reused and old passwords lower your score. Missing two-factor codes are listed so you can add them — they do not change the score.</p>
  <div class="health-top">
    <div class="card gauge health-gauge lift rise" data-anim-in data-anim-watch style="--i:2">
      <h3 style="text-align:left">Security score</h3>
      ${gauge(report.score)}
      <div class="score" data-count="${clamp(report.score, 0, 100)}" data-count-delay="450" data-count-duration="1400">${clamp(report.score, 0, 100)}</div><div class="of">of 100 · ${total} login${total === 1 ? "" : "s"}</div>
      <p class="health-verdict">${esc(verdict)}</p>
    </div>
    <div class="card lift rise" data-anim-in data-anim-watch style="--i:2">
      <h3>How the score is built</h3>
      <div class="hint">Starts at 100. Each problem costs points in proportion to its share of your logins — so fixing the biggest group lifts the score most.</div>
      ${deductionRow("Weak passwords", report.weak_count, total, report.deductions.weak, 40, "#ff6a4d")}
      ${deductionRow("Reused passwords", report.reused_count, total, report.deductions.reused, 35, "#ff7a1a")}
      ${deductionRow("Older than 1 year", report.old_count, total, report.deductions.old, 25, "#ffb37a")}
      <div class="note">✦ <b>Missing 2FA (${report.no_totp_count} of ${total})</b> does not deduct points — many sites still do not offer TOTP — but every login you protect below is one less account a stolen password can open.</div>
      <div class="health-kpis">
        <div><b data-count="${report.weak_count}" data-count-delay="500">${report.weak_count}</b><span>weak</span></div>
        <div><b data-count="${report.reused_count}" data-count-delay="590">${report.reused_count}</b><span>reused</span></div>
        <div><b data-count="${report.old_count}" data-count-delay="680">${report.old_count}</b><span>old (&gt;1y)</span></div>
        <div><b data-count="${report.no_totp_count}" data-count-delay="770">${report.no_totp_count}</b><span>no 2FA</span></div>
      </div>
    </div>
  </div>
  <div class="health-grid">
    <div class="sec-col">
      ${healthSectionHtml("weak", "Weak passwords", "Easy to guess or crack — replace these first", report.weak, "No weak passwords. All clear.", 0)}
      ${healthSectionHtml("old", "Old passwords", "Not changed in over a year", report.old, "Nothing older than a year. All clear.", 2)}
    </div>
    <div class="sec-col">
      ${healthSectionHtml("reused", "Reused passwords", "One leak opens every account sharing it", report.reused, "No reused passwords. All clear.", 1)}
      ${healthSectionHtml("no_totp", "No two-factor code", "Add a TOTP secret where the site offers 2FA", report.no_totp, "Every login has a two-factor code. All clear.", 3)}
    </div>
  </div>`;
}

function bindHealth(): void {
  document.querySelectorAll<HTMLButtonElement>("[data-health-open]").forEach((btn) =>
    btn.addEventListener("click", () => openDetail(btn.dataset.healthOpen as string)),
  );
  document.querySelectorAll<HTMLButtonElement>("[data-health-edit]").forEach((btn) =>
    btn.addEventListener("click", () => openItemModal(btn.dataset.healthEdit as string)),
  );
  document.querySelectorAll<HTMLButtonElement>("[data-health-generate]").forEach((btn) =>
    btn.addEventListener("click", () => {
      const title = btn.dataset.healthGenerate ?? "that login";
      void goTo("generator").then(() =>
        toast(`Generate a replacement, copy it, then edit “${title}” and change it on the site too.`),
      );
    }),
  );
}


// ------------------------------------------------------------------ security screen
function recoveryCardHtml(): string {
  const enabled = state.status?.recovery_enabled ?? false;
  const pending = state.recoveryPending;
  let body: string;
  if (pending) {
    const groups = codeGroups(pending);
    const checkGroup = Math.min(3, groups.length); // 1-based group the user retypes
    body = `
      <div class="warn-box">Write this code down now and store it offline — on paper, somewhere safe.
        Anyone with this code can open your vault. It is shown <b>once</b>; SamRev cannot show it again.</div>
      <div class="code-groups" aria-label="Your recovery code">${groups
        .map((g, i) => `<span class="code-group${i + 1 === checkGroup ? " check" : ""}">${esc(g)}</span>`)
        .join('<span class="code-sep">–</span>')}</div>
      <div id="recovery-error"></div>
      <div class="field"><label for="recovery-check">To activate it, retype group ${checkGroup} (highlighted) from your written copy</label>
        <input id="recovery-check" class="mono-input" type="text" autocomplete="off" spellcheck="false"
          placeholder="Group ${checkGroup}" data-check-group="${checkGroup}"></div>
      <div class="genrow">
        <button type="button" class="btn orange" id="recovery-confirm-btn">${I.check} Confirm &amp; activate</button>
        <button type="button" class="btn" id="recovery-cancel-btn">Cancel</button>
        <span class="hint" style="margin:0">${enabled ? "Cancelling keeps your current code active." : "Cancelling leaves the recovery kit off."}</span>
      </div>`;
  } else {
    body = `
      <p class="sec-text">A recovery code is your way back in if you forget the master password.
        It lives on paper, offline — never in the cloud, never in a screenshot.</p>
      <div class="genrow">
        <button type="button" class="btn orange" id="recovery-generate-btn">${I.key} ${enabled ? "Regenerate recovery code" : "Generate recovery code"}</button>
        ${enabled ? '<span class="hint" style="margin:0">The old code stays active until you confirm the new one.</span>' : ""}
      </div>`;
  }
  return `<div class="card sec-card rise" data-anim-in data-anim-watch style="--i:2">
    <div class="sec-head"><div class="sec-icon">${I.key}</div>
      <div><h3>Recovery kit</h3><div class="hint" style="margin:0">Forgot-master-password rescue, kept offline</div></div>
      <div class="spacer"></div>
      <span class="pill ${enabled ? "up" : "warn"}">${enabled ? "enabled" : "not set up"}</span></div>
    ${body}
  </div>`;
}

function changePasswordCardHtml(): string {
  return `<div class="card sec-card rise" data-anim-in data-anim-watch style="--i:3">
    <div class="sec-head"><div class="sec-icon">${I.lock}</div>
      <div><h3>Master password</h3><div class="hint" style="margin:0">Change the password that unlocks this vault</div></div></div>
    <div id="cp-error"></div>
    <form id="cp-form">
      <div class="field"><label for="cp-current">Current master password</label>
        <div class="pw-wrap"><input id="cp-current" type="password" autocomplete="current-password">
          <button type="button" class="pw-eye" data-pw-eye="cp-current" aria-label="Show or hide password">${I.eye}</button></div></div>
      <div class="field"><label for="cp-new">New master password</label>
        <div class="pw-wrap"><input id="cp-new" type="password" autocomplete="new-password" placeholder="At least 8 characters — longer is stronger">
          <button type="button" class="pw-eye" data-pw-eye="cp-new" aria-label="Show or hide password">${I.eye}</button></div>
        <div id="cp-meter"></div></div>
      <div class="field"><label for="cp-confirm">Confirm new master password</label>
        <div class="pw-wrap"><input id="cp-confirm" type="password" autocomplete="new-password" placeholder="Type it again">
          <button type="button" class="pw-eye" data-pw-eye="cp-confirm" aria-label="Show or hide password">${I.eye}</button></div></div>
      <button type="submit" class="btn orange" id="cp-btn">${I.check} Change master password</button>
    </form>
  </div>`;
}

function backupCardHtml(): string {
  const last = state.lastBackup;
  return `<div class="card sec-card rise" data-anim-in data-anim-watch style="--i:4">
    <div class="sec-head"><div class="sec-icon">${I.archive}</div>
      <div><h3>Encrypted backup</h3><div class="hint" style="margin:0">Your safety copy if this PC or vault is lost</div></div></div>
    ${
      last
        ? `<div class="mini"><span>Last backup (this session)</span><b>${esc(dateLabel(last.at))}</b></div>
           <div class="mini"><span>File</span><b class="mono-small">${esc(last.path)}</b></div>
           <div class="mini"><span>Items inside</span><b>${last.item_count}</b></div>`
        : `<p class="sec-text">No backup made in this session yet. SamRev does not track older backups — keep your own note of where the file and its password live.</p>`
    }
    <div class="genrow">
      <button type="button" class="btn orange" id="sec-export-btn">${I.archive} Export backup</button>
      <button type="button" class="btn" id="sec-restore-btn">${I.refresh} Restore backup</button>
    </div>
  </div>`;
}

function importCardHtml(): string {
  const report = state.importReport;
  const formats: [ImportFormat, string][] = [
    ["auto", "Auto-detect"],
    ["bitwarden", "Bitwarden JSON"],
    ["chrome", "Chrome CSV"],
    ["generic", "Generic CSV"],
  ];
  return `<div class="card sec-card rise" data-anim-in data-anim-watch style="--i:5">
    <div class="sec-head"><div class="sec-icon">${I.download}</div>
      <div><h3>Import logins</h3><div class="hint" style="margin:0">Bring items in from another password manager</div></div></div>
    <div class="warn-box">⚠ Export files from other managers are <b>plaintext</b> — anyone who opens the file reads every password.
      Import, then delete the source file right away (and empty the system trash).</div>
    <div id="import-error"></div>
    <form id="import-form">
      <div class="field"><label for="import-path">Import file</label>
        <div class="path-row"><input id="import-path" class="mono-input" type="text" spellcheck="false"
          placeholder="~/Downloads/bitwarden_export.json" value="${esc(state.importPath)}">
        <button type="button" class="btn" id="import-browse">Browse…</button></div></div>
      <div class="import-row">
        <div class="field"><label for="import-format">Format</label>
          <select id="import-format">${formats
            .map(([value, label]) => `<option value="${value}"${state.importFormat === value ? " selected" : ""}>${label}</option>`)
            .join("")}</select></div>
        <button type="submit" class="btn orange" id="import-btn">${I.download} Import</button>
      </div>
    </form>
    ${
      report
        ? `<div class="import-report" role="status">
            <div class="report-stats">
              <div><b class="ok">${report.added}</b><span>added</span></div>
              <div><b>${report.skipped}</b><span>skipped</span></div>
              <div><b class="${report.failed ? "bad-num" : ""}">${report.failed}</b><span>failed</span></div>
            </div>
            ${report.errors.length ? `<ul class="report-errors">${report.errors.map((e) => `<li>${esc(e)}</li>`).join("")}</ul>` : ""}
            <p class="field-hint">Now delete the plaintext source file.${api.sample ? " Sample mode: this report is simulated, no file was read." : ""}</p>
          </div>`
        : ""
    }
  </div>`;
}

function securityHtml(): string {
  return `
  <div class="head rise" data-anim-in style="--i:0"><h1>Security</h1><div class="spacer"></div>
    <span class="chip">Safety net · local only</span></div>
  <p class="page-hint rise" data-anim-in style="--i:1">Recovery kit, encrypted backups and import — the things that save you on a bad day. Nothing here leaves this PC.</p>
  <div class="security-grid">
    <div class="sec-col">${recoveryCardHtml()}${changePasswordCardHtml()}</div>
    <div class="sec-col">${backupCardHtml()}${importCardHtml()}</div>
  </div>`;
}

function bindSecurity(): void {
  bindPasswordEyes(document);
  // Recovery kit
  document.getElementById("recovery-generate-btn")?.addEventListener("click", () => {
    void api
      .generateRecoveryCode()
      .then((result) => {
        state.recoveryPending = result.code;
        render();
        document.getElementById("recovery-check")?.focus();
      })
      .catch((err) => toast(errorMessage(err), true));
  });
  document.getElementById("recovery-cancel-btn")?.addEventListener("click", () => {
    state.recoveryPending = null; // pending code discarded; the active one (if any) is untouched
    render();
    toast(state.status?.recovery_enabled ? "Cancelled — your current recovery code stays active." : "Cancelled — recovery kit is still off.");
  });
  document.getElementById("recovery-confirm-btn")?.addEventListener("click", () => {
    void (async () => {
      const pending = state.recoveryPending;
      if (!pending) return;
      const input = document.getElementById("recovery-check") as HTMLInputElement | null;
      const errorBox = document.getElementById("recovery-error");
      const fail = (msg: string) => {
        if (errorBox) errorBox.innerHTML = `<div class="error" role="alert">${esc(msg)}</div>`;
      };
      const groups = codeGroups(pending);
      const checkGroup = Math.min(3, groups.length);
      const typed = (input?.value ?? "").toUpperCase().replace(/[^A-Z0-9]/g, "");
      const expected = groups[checkGroup - 1].toUpperCase().replace(/[^A-Z0-9]/g, "");
      if (!typed) return fail(`Retype group ${checkGroup} from your written copy to activate the code.`);
      if (typed !== expected) return fail(`Group ${checkGroup} does not match. Check your written copy — the code is not active yet.`);
      try {
        state.status = await api.confirmRecoveryCode(pending);
        state.recoveryPending = null;
        render();
        toast("Recovery kit active. Store the written code somewhere safe and offline.");
      } catch (err) {
        fail(errorMessage(err));
      }
    })();
  });
  // Change master password
  const cpNew = document.getElementById("cp-new") as HTMLInputElement | null;
  const cpMeter = document.getElementById("cp-meter");
  if (cpMeter) cpMeter.innerHTML = meterHtml(null);
  cpNew?.addEventListener(
    "input",
    debounce(() => {
      void estimate(cpNew.value).then((est) => {
        if (cpMeter) cpMeter.innerHTML = meterHtml(cpNew.value ? est : null);
      });
    }, 200),
  );
  document.getElementById("cp-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    void (async () => {
      const get = (id: string) => (document.getElementById(id) as HTMLInputElement | null)?.value ?? "";
      const errorBox = document.getElementById("cp-error");
      const fail = (msg: string) => {
        if (errorBox) errorBox.innerHTML = `<div class="error" role="alert">${esc(msg)}</div>`;
      };
      const current = get("cp-current");
      const next = get("cp-new");
      if (!current) return fail("Enter your current master password.");
      if (next.length < 8) return fail("New master password must be at least 8 characters — longer is much stronger.");
      if (next === current) return fail("The new password is the same as the current one.");
      if (next !== get("cp-confirm")) return fail("The two new passwords do not match. Try again.");
      try {
        state.status = await api.changeMasterPassword(current, next);
        render();
        toast("Master password changed. Use the new one next time you unlock.");
      } catch (err) {
        fail(errorMessage(err));
      }
    })();
  });
  // Backup card
  document.getElementById("sec-export-btn")?.addEventListener("click", () => openBackupDialog("export"));
  document.getElementById("sec-restore-btn")?.addEventListener("click", () => openBackupDialog("restore"));
  // Import
  document.getElementById("import-browse")?.addEventListener("click", () => {
    void (async () => {
      try {
        const chosen = await pickOpenFile([
          { name: "Import file (JSON or CSV)", extensions: ["json", "csv"] },
        ]);
        if (chosen) {
          state.importPath = chosen;
          const input = document.getElementById("import-path") as HTMLInputElement | null;
          if (input) input.value = chosen;
        }
      } catch (err) {
        toast(errorMessage(err), true);
      }
    })();
  });
  document.getElementById("import-form")?.addEventListener("submit", (e) => {
    e.preventDefault();
    void (async () => {
      const path = (document.getElementById("import-path") as HTMLInputElement | null)?.value.trim() ?? "";
      const format = ((document.getElementById("import-format") as HTMLSelectElement | null)?.value ?? "auto") as ImportFormat;
      const errorBox = document.getElementById("import-error");
      state.importPath = path;
      state.importFormat = format;
      if (!path) {
        if (errorBox) errorBox.innerHTML = '<div class="error" role="alert">Enter the path of the file to import.</div>';
        return;
      }
      try {
        state.importReport = await api.importItems(path, format);
        await refreshData();
        render();
        toast(`Import finished: ${state.importReport.added} added, ${state.importReport.skipped} skipped, ${state.importReport.failed} failed.`);
      } catch (err) {
        if (errorBox) errorBox.innerHTML = `<div class="error" role="alert">${esc(errorMessage(err))}</div>`;
      }
    })();
  });
}

// ------------------------------------------------------------------ render + boot
function render(): void {
  cleanupAnimations(); // previous screen's timers/observers die with its DOM
  stopAuthenticatorCards();
  const entering = state.screen !== lastRenderedScreen; // entrance plays once per screen
  const prevNavBtn = document.querySelector<HTMLButtonElement>(".nav [data-nav].on");
  if (prevNavBtn) navThumbPrev = { x: prevNavBtn.offsetLeft, w: prevNavBtn.offsetWidth };
  if (isLockedScreen()) {
    lastRenderedScreen = state.screen;
    navThumbPrev = null;
    appEl.innerHTML = unlockHtml();
    bindUnlock();
    afterRenderAnimations(entering);
    return;
  }
  if (!state.stats) {
    lastRenderedScreen = null; // entrance still owed once real content lands
    appEl.innerHTML = '<div class="loading">Opening your vault…</div>';
    return;
  }
  lastRenderedScreen = state.screen;
  const content =
    state.screen === "overview"
      ? overviewHtml()
      : state.screen === "vault"
        ? vaultHtml()
        : state.screen === "categories"
          ? categoriesHtml()
          : state.screen === "health"
            ? healthHtml()
            : state.screen === "authenticator"
              ? authenticatorHtml()
              : state.screen === "security"
            ? securityHtml()
            : state.screen === "trash"
              ? trashHtml()
              : generatorHtml();
  appEl.innerHTML = shellHtml(content);
  bindShell();
  bindAddButtons(document);
  if (state.screen === "overview") bindOverview();
  else if (state.screen === "vault") bindVault();
  else if (state.screen === "categories") bindCategories();
  else if (state.screen === "health") bindHealth();
  else if (state.screen === "authenticator") bindAuthenticator();
  else if (state.screen === "security") bindSecurity();
  else if (state.screen === "trash") bindTrash();
  else bindGenerator();
  afterRenderAnimations(entering);
  resetIdleTimer();
}

async function boot(): Promise<void> {
  appEl.innerHTML = '<div class="loading">Opening your vault…</div>';
  const params = new URLSearchParams(location.search);
  const requested = params.get("screen") as Screen | null;
  const dialog = params.get("dialog"); // sample-mode screenshot helpers, ignored in the real app
  try {
    state.status = await api.vaultStatus();
  } catch {
    state.status = { exists: false, locked: true, recovery_enabled: false };
  }

  if (api.sample) {
    // Sample mode starts unlocked on Overview unless a screen is requested.
    // ?screen=security|trash and ?dialog=backup|restore|recovery|import exist
    // for screenshots; every flow behind them is the real sample-mode flow.
    if (requested === "unlock" || requested === "create") {
      if (requested === "unlock") await api.lockVault();
      state.screen = requested;
      state.status = await api.vaultStatus();
      if (dialog === "recovery" && requested === "unlock") state.unlockMode = "recovery";
      render();
      if (dialog === "restore" || dialog === "backup") openBackupDialog("restore");
      return;
    }
    state.screen =
      requested && ["overview", "vault", "categories", "generator", "health", "authenticator", "security", "trash"].includes(requested)
        ? requested
        : "overview";
    // Generator screenshot hooks (sample mode only):
    // ?screen=generator&gentab=password|passphrase|username[&genhistory=1]
    const gentab = params.get("gentab");
    if (gentab === "password" || gentab === "passphrase" || gentab === "username") {
      state.genTab = gentab;
    }
    if (params.get("genhistory") === "1") {
      state.genHistoryOpen = true;
      const now = Date.now();
      state.genHistory = [
        { id: ++genHistorySeq, type: "password", value: "Sample-Password-42!", at: now },
        { id: ++genHistorySeq, type: "passphrase", value: "Sample-Correct-Horse-Battery7", at: now - 120_000 },
        { id: ++genHistorySeq, type: "username", value: "Sample-Falcon42", at: now - 300_000 },
      ];
      // Prefill outputs so the screenshot is stable (no auto-generate).
      state.genOutput = "Sample-Password-42!";
      state.genStrength = localEstimateStrength(state.genOutput);
      state.genPassOutput = "Sample-Correct-Horse-Battery7";
      state.genPassEntropy = 6 * Math.log2(7776) + Math.log2(10);
      state.genUserOutput = "Sample-Falcon42";
    }
    // Phase 5 screenshot hooks (sample mode only):
    // ?screen=vault&type=login|note|card|identity[&detail=<id>][&totp=<id>]
    // ?screen=health
    const typeParam = params.get("type");
    if (typeParam === "login" || typeParam === "note" || typeParam === "card" || typeParam === "identity") {
      state.typeFilter = typeParam;
    }
    await refreshData();
    if (state.screen === "vault") await refreshItems();
    if (state.screen === "health") state.health = await api.healthReport();
    if (state.screen === "authenticator") state.authenticators = await api.listAuthenticators("");
    if (dialog === "recovery" && state.screen === "security") {
      state.recoveryPending = (await api.generateRecoveryCode()).code;
    }
    if (dialog === "import" && state.screen === "security") {
      state.importPath = "~/Downloads/sample-import.csv";
      state.importFormat = "auto";
      state.importReport = await api.importItems(state.importPath, state.importFormat);
    }
    render();
    if (dialog === "auth-add" && state.screen === "authenticator") openAuthAdd();
    if (dialog === "auth-export" && state.screen === "authenticator") {
      state.modal = { kind: "auth-export", editingId: null };
      render();
    }
    if (dialog === "backup") openBackupDialog("export");
    if (dialog === "restore") openBackupDialog("restore");
    if (dialog === "history") openItemModal("sample-1"); // edit modal with password history
    if (dialog === "add") {
      openItemModal(null, undefined, state.typeFilter === "all" ? "login" : state.typeFilter);
    }
    if (dialog === "edit" && params.get("id")) openItemModal(params.get("id") as string);
    const detailParam = params.get("detail");
    if (detailParam && state.screen === "vault") openDetail(detailParam);
    const totpParam = params.get("totp");
    if (totpParam && state.screen === "vault") {
      totpExpanded.add(totpParam);
      renderVaultList();
    }
    return;
  }

  // Real mode: the vault state decides; ?screen only picks among unlocked screens.
  if (!state.status.exists) {
    state.screen = "create";
  } else if (state.status.locked) {
    state.screen = "unlock";
  } else if (requested === "unlock" || requested === "create") {
    await lockVault();
    return;
  } else {
    state.screen =
      requested && ["overview", "vault", "categories", "generator", "health", "authenticator", "security", "trash"].includes(requested) ? requested : "overview";
    await refreshData().catch((err) => toast(errorMessage(err), true));
    if (state.screen === "vault") await refreshItems().catch(() => undefined);
    if (state.screen === "authenticator") {
      state.authenticators = await api.listAuthenticators("").catch(() => []);
    }
    if (state.screen === "health") {
      state.health = await api.healthReport().catch(() => null);
    }
  }
  render();
}

// Idle tracking for auto-lock + Ctrl/Cmd+K search shortcut.
for (const event of ["pointerdown", "keydown"] as const) {
  window.addEventListener(event, () => resetIdleTimer(), { passive: true });
}
window.addEventListener("resize", () => positionNavThumb(false), { passive: true });
window.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    document.getElementById("top-search")?.focus();
  }
  if (e.key === "Escape" && state.modal) {
    closeModal();
    render();
  }
});

void boot();
