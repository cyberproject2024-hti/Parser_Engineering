/**
 * Promise-based client wrapper around the Pyodide Web Worker.
 * Routes streaming `progress` events, correlates request/response IDs,
 * and supports cooperative cancellation via SharedArrayBuffer or Service Worker.
 */
export class PyWorkerClient {
  constructor(workerUrl = "./js/pyworker.js") {
    this.worker = new Worker(workerUrl, { type: "module" });
    this._nextId = 1;
    this._pending = new Map();
    this._progressListeners = new Set();
    this._swReady = false;

    this.worker.addEventListener("message", (event) => {
      const msg = event.data || {};
      if (msg.type === "progress") {
        for (const cb of this._progressListeners) {
          cb(msg);
        }
        return;
      }
      const entry = this._pending.get(msg.id);
      if (!entry) return;
      this._pending.delete(msg.id);
      if (msg.type === "error") {
        entry.reject(new Error(msg.error || "Worker error"));
      } else {
        entry.resolve(msg.result);
      }
    });

    this.worker.addEventListener("error", (event) => {
      const err = new Error(event.message || "Web Worker crashed");
      for (const entry of this._pending.values()) {
        entry.reject(err);
      }
      this._pending.clear();
    });
  }

  async registerCancelServiceWorker() {
    if (!("serviceWorker" in navigator)) return false;
    try {
      const reg = await navigator.serviceWorker.register("./sw.js", { scope: "./" });
      await Promise.race([
        navigator.serviceWorker.ready,
        new Promise((r) => setTimeout(r, 1200)),
      ]);
      this._swReady = Boolean(reg.active || navigator.serviceWorker.controller);
      return this._swReady;
    } catch {
      return false;
    }
  }

  onProgress(callback) {
    this._progressListeners.add(callback);
    return () => this._progressListeners.delete(callback);
  }

  call(action, payload = {}) {
    const id = this._nextId++;
    const message = { id, action, ...payload };
    let cancelArray = null;

    if (action === "runAnalysis" && typeof SharedArrayBuffer !== "undefined" && self.crossOriginIsolated) {
      const sab = new SharedArrayBuffer(4);
      cancelArray = new Int32Array(sab);
      message.cancelBuffer = sab;
    }

    const promise = new Promise((resolve, reject) => {
      this._pending.set(id, { resolve, reject, cancelArray });
      this.worker.postMessage(message);
    });
    promise.requestId = id;
    return promise;
  }

  cancel(requestId) {
    const entry = this._pending.get(requestId);
    if (entry?.cancelArray) {
      Atomics.store(entry.cancelArray, 0, 1);
    }
    if (navigator.serviceWorker?.controller) {
      navigator.serviceWorker.controller.postMessage({ type: "cancel", id: requestId });
    }
  }
}
