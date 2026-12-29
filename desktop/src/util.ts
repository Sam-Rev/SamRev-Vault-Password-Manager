/** Escape a string for safe interpolation into HTML text or attributes. */
export function esc(value: unknown): string {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function clamp(n: number, lo: number, hi: number): number {
  return Math.min(hi, Math.max(lo, n));
}

export function ageLabel(days: number): string {
  const d = Math.max(0, Math.floor(days));
  if (d < 1) return "today";
  if (d < 30) return `${d}d old`;
  if (d < 365) {
    const m = Math.floor(d / 30);
    return `${m} mo old`;
  }
  const y = (d / 365).toFixed(1).replace(/\.0$/, "");
  return `${y} y old`;
}

export function hostOf(url: string): string {
  if (!url) return "";
  try {
    return new URL(url.includes("://") ? url : `https://${url}`).hostname;
  } catch {
    return url;
  }
}

export function errorMessage(err: unknown): string {
  if (typeof err === "string" && err.trim()) return err;
  if (err instanceof Error && err.message) return err.message;
  return "Something went wrong. Please try again.";
}

export function debounce<A extends unknown[]>(fn: (...args: A) => void, ms: number): (...args: A) => void {
  let timer: number | undefined;
  return (...args: A) => {
    window.clearTimeout(timer);
    timer = window.setTimeout(() => fn(...args), ms);
  };
}

// ------------------------------------------------------------------ motion
// One AnimationScope owns every timer / interval / rAF / observer a screen
// creates. render() and lock dispose the scope before the DOM (and any
// secret a closure captured) is dropped, so nothing leaks across screens
// and no animation can paint into a locked or replaced view.

export function reducedMotion(): boolean {
  return typeof matchMedia !== "undefined" && matchMedia("(prefers-reduced-motion: reduce)").matches;
}

export class AnimationScope {
  private timers = new Set<number>();
  private intervals = new Set<number>();
  private rafs = new Set<number>();
  private observers = new Set<IntersectionObserver>();
  disposed = false;

  timeout(fn: () => void, ms: number): number {
    const id = window.setTimeout(() => {
      this.timers.delete(id);
      if (!this.disposed) fn();
    }, ms);
    this.timers.add(id);
    return id;
  }

  clearTimeout(id: number | undefined): void {
    if (id === undefined) return;
    window.clearTimeout(id);
    this.timers.delete(id);
  }

  interval(fn: () => void, ms: number): number {
    const id = window.setInterval(() => {
      if (!this.disposed) fn();
    }, ms);
    this.intervals.add(id);
    return id;
  }

  clearInterval(id: number | undefined): void {
    if (id === undefined) return;
    window.clearInterval(id);
    this.intervals.delete(id);
  }

  /** One-shot rAF; the callback receives the frame timestamp. */
  raf(fn: (now: number) => void): number {
    const id = requestAnimationFrame((now) => {
      this.rafs.delete(id);
      if (!this.disposed) fn(now);
    });
    this.rafs.add(id);
    return id;
  }

  trackObserver(observer: IntersectionObserver): void {
    this.observers.add(observer);
  }

  observe(el: Element, onChange: (intersecting: boolean) => void): IntersectionObserver {
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) onChange(entry.isIntersecting);
      },
      { threshold: 0 },
    );
    observer.observe(el);
    this.observers.add(observer);
    return observer;
  }

  dispose(): void {
    this.disposed = true;
    for (const id of this.timers) window.clearTimeout(id);
    for (const id of this.intervals) window.clearInterval(id);
    for (const id of this.rafs) cancelAnimationFrame(id);
    for (const observer of this.observers) observer.disconnect();
    this.timers.clear();
    this.intervals.clear();
    this.rafs.clear();
    this.observers.clear();
  }
}

/**
 * Odometer count-up to an exact final value. Markup already contains the
 * final number; this only replays 0 -> final when motion is allowed, and
 * always lands on the exact value. `paused` lets an off-screen card freeze
 * mid-count instead of finishing unseen. Returns a cancel function.
 */
export function countUp(
  scope: AnimationScope,
  el: Element,
  to: number,
  opts: { duration?: number; delay?: number; paused?: () => boolean } = {},
): () => void {
  const final = Math.round(to);
  if (reducedMotion() || final === 0) {
    el.textContent = String(final);
    return () => undefined;
  }
  const duration = opts.duration ?? 1100;
  let cancelled = false;
  let start: number | undefined;
  let pausedTotal = 0;
  let pauseBegan: number | undefined;
  el.textContent = "0";
  const step = (now: number) => {
    if (cancelled || scope.disposed || !el.isConnected) return;
    if (start === undefined) start = now;
    if (opts.paused?.()) {
      if (pauseBegan === undefined) pauseBegan = now;
      scope.raf(step);
      return;
    }
    if (pauseBegan !== undefined) {
      pausedTotal += now - pauseBegan;
      pauseBegan = undefined;
    }
    const p = Math.min(1, (now - start - pausedTotal) / duration);
    const eased = 1 - Math.pow(1 - p, 3);
    el.textContent = String(Math.round(final * eased));
    if (p < 1) scope.raf(step);
    else el.textContent = String(final); // exact final value, always
  };
  const timer = scope.timeout(() => scope.raf(step), opts.delay ?? 0);
  return () => {
    cancelled = true;
    scope.clearTimeout(timer);
  };
}
