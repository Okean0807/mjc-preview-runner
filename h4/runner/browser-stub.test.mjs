// Offline tests for the browser stub: storage semantics and device isolation.
import test from "node:test";
import assert from "node:assert/strict";
import { MemoryStorage, createDevice, installBrowserStub } from "./browser-stub.mjs";

test("MemoryStorage behaves like Storage", () => {
  const s = new MemoryStorage();
  assert.equal(s.getItem("a"), null);
  s.setItem("a", 1); s.setItem("b", "x");
  assert.equal(s.getItem("a"), "1");
  assert.equal(s.length, 2);
  assert.equal(s.key(0), "a");
  assert.equal(s.key(5), null);
  s.removeItem("a");
  assert.equal(s.getItem("a"), null);
  s.clear();
  assert.equal(s.length, 0);
});

test("devices are isolated: window.localStorage and the bare global follow the active device; events are per device", () => {
  const stub = installBrowserStub();
  const d1 = createDevice("d1"), d2 = createDevice("d2");
  stub.activate(d1); window.localStorage.setItem("k", "one");
  stub.activate(d2); assert.equal(localStorage.getItem("k"), null); localStorage.setItem("k", "two");
  stub.activate(d1); assert.equal(localStorage.getItem("k"), "one"); assert.equal(window.localStorage.getItem("k"), "one");
  let hits = 0;
  stub.activate(d1); window.addEventListener("x", () => { hits += 1; });
  stub.activate(d2); window.dispatchEvent(new Event("x"));
  assert.equal(hits, 0);
  stub.activate(d1); window.dispatchEvent(new Event("x"));
  assert.equal(hits, 1);
});

test("offline switch, no BroadcastChannel (devices must not hear each other), no network primitives touched", () => {
  const stub = installBrowserStub();
  stub.activate(createDevice("d"));
  assert.equal(navigator.onLine, true);
  stub.setOnLine(false);
  assert.equal(navigator.onLine, false);
  assert.equal(globalThis.BroadcastChannel, undefined);
  assert.equal(window.parent, window);
  assert.equal(location.hostname, "localhost");
});
