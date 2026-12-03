// Minimal browser stand-in for running the REAL app bundle (cloud.ts + store.ts + supabase client) under Node (T-29, H4).
// Scope: exactly what the bundle touches (checked by grep over the bundle): window.localStorage / bare localStorage, window events,
// location, navigator.onLine, document.visibilityState, matchMedia. Nothing here talks to the network.
// "Devices": every device owns its own in-memory Storage; `activate(device)` points window.localStorage and the bare global
// `localStorage` at it (the supabase client captures the Storage object that is active when the client is first used).

export class MemoryStorage {
  #m = new Map();
  get length() { return this.#m.size; }
  key(i) { return [...this.#m.keys()][i] ?? null; }
  getItem(k) { const key = String(k); return this.#m.has(key) ? this.#m.get(key) : null; }
  setItem(k, v) { this.#m.set(String(k), String(v)); }
  removeItem(k) { this.#m.delete(String(k)); }
  clear() { this.#m.clear(); }
}

export function createDevice(name) {
  const events = new EventTarget();
  return { name, storage: new MemoryStorage(), events };
}

/** Installs the globals once; returns controls. `onLine` can be flipped to simulate offline. */
export function installBrowserStub() {
  const state = { active: null, onLine: true };
  const win = {
    get localStorage() { return state.active.storage; },
    addEventListener: (...a) => state.active.events.addEventListener(...a),
    removeEventListener: (...a) => state.active.events.removeEventListener(...a),
    dispatchEvent: (e) => state.active.events.dispatchEvent(e),
    location: { protocol: "https:", hostname: "localhost", host: "localhost", href: "https://localhost/", origin: "https://localhost", pathname: "/", search: "", hash: "", ancestorOrigins: [] },
    history: { replaceState() {}, pushState() {} },
    matchMedia: () => ({ matches: false, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} }),
    ErrorEvent: class ErrorEvent extends Event {},
    PublicKeyCredential: undefined,
    parent: null,
  };
  win.parent = win;
  win.window = win;
  const doc = {
    visibilityState: "visible",
    referrer: "",
    documentElement: { lang: "de", dataset: {}, style: { setProperty() {}, removeProperty() {} }, classList: { add() {}, remove() {}, toggle() {}, contains: () => false }, setAttribute() {}, getAttribute: () => null },
    addEventListener() {}, removeEventListener() {},
  };
  const nav = { get onLine() { return state.onLine; }, language: "de-DE", languages: ["de-DE"], userAgent: "mjc-h4-node", product: "Gecko" };
  const define = (k, v) => Object.defineProperty(globalThis, k, { value: v, configurable: true, writable: true });
  define("window", win);
  define("document", doc);
  define("navigator", nav);
  define("location", win.location);
  // Devices must be independent: auth-js would otherwise broadcast SIGNED_OUT between instances of this one process (a real second device never sees it).
  define("BroadcastChannel", undefined);
  Object.defineProperty(globalThis, "localStorage", { get: () => state.active.storage, configurable: true });
  return {
    activate(device) { state.active = device; },
    setOnLine(v) { state.onLine = Boolean(v); },
    get active() { return state.active; },
  };
}
