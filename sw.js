/**
 * Lightweight Service Worker for WearableParser.
 * Provides an in-memory cancellation-flag endpoint for synchronous Pyodide
 * Web Worker calls (when SharedArrayBuffer/COOP-COEP headers are unavailable,
 * such as GitHub Pages). Makes zero external network requests.
 */

const cancelledIds = new Set();

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("message", (event) => {
  const data = event.data || {};
  if (data.type === "cancel" && data.id !== undefined) {
    cancelledIds.add(String(data.id));
  } else if (data.type === "clearCancel" && data.id !== undefined) {
    cancelledIds.delete(String(data.id));
  }
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (url.pathname.endsWith("/__wp_cancel_check__")) {
    const id = url.searchParams.get("id") || "";
    const cancelled = cancelledIds.has(id);
    event.respondWith(
      new Response(JSON.stringify({ cancelled }), {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
        },
      })
    );
  }
});
