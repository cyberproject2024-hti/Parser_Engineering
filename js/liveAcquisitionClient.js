const HELPER_BASE = "http://127.0.0.1:8765";
const HELPER_API_VERSION = 1;

async function request(path, { body, pairingToken } = {}) {
  const headers = {};
  const options = {
    method: body === undefined ? "GET" : "POST",
    mode: "cors",
    credentials: "omit",
    cache: "no-store",
    headers,
  };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  if (pairingToken) headers["X-Pairing-Token"] = pairingToken;

  let response;
  try {
    response = await fetch(`${HELPER_BASE}${path}`, options);
  } catch (error) {
    const reason = error instanceof Error ? ` Browser detail: ${error.message}` : "";
    throw new Error(
      "Could not reach the local acquisition helper at http://127.0.0.1:8765. " +
      "ADB does not run in the browser: keep the WearableParser helper running on this computer, " +
      "use this site from its exact HTTPS origin, and allow local-network access if the browser asks." +
      reason
    );
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.error || `Local helper request failed (${response.status}).`);
  }
  return data;
}

export async function connectToHelper() {
  const health = await request("/v1/health");
  if (health.api_version !== HELPER_API_VERSION) {
    throw new Error(
      "The local helper is outdated. Install/update the WearableParser local helper and retry."
    );
  }
  return health;
}

export async function discoverDevices(platform) {
  return request("/v1/discover", { body: { platform } });
}

export async function previewDevice(
  platform,
  deviceId,
  includeVendorExports = false
) {
  return request("/v1/preview", {
    body: {
      platform,
      device_id: deviceId,
      include_vendor_exports: includeVendorExports,
    },
  });
}

export async function acquireDevice(
  platform,
  deviceId,
  pairingToken,
  selectedExports = [],
  profile,
  includeDeviceContext = true,
  includeVendorExports = false
) {
  const result = await request("/v1/acquire", {
    body: {
      platform,
      device_id: deviceId,
      selected_exports: selectedExports,
      include_device_context: includeDeviceContext,
      include_vendor_exports: includeVendorExports,
      profile,
    },
    pairingToken,
  });
  const files = [];
  const fileHashes = {};
  for (const entry of result.files || []) {
    const response = await fetch(
      `${HELPER_BASE}/v1/file/${encodeURIComponent(result.transfer_id)}/${encodeURIComponent(entry.id)}`,
      { mode: "cors", credentials: "omit", cache: "no-store" }
    );
    if (!response.ok) {
      throw new Error(`Could not download acquired file ${entry.name} from the helper.`);
    }
    const blob = await response.blob();
    if (blob.size !== entry.size) {
      throw new Error(`Acquired file size verification failed for ${entry.name}.`);
    }
    const digest = await crypto.subtle.digest("SHA-256", await blob.arrayBuffer());
    const actualHash = Array.from(new Uint8Array(digest), (byte) =>
      byte.toString(16).padStart(2, "0")
    ).join("");
    if (actualHash.toLowerCase() !== String(entry.sha256).toLowerCase()) {
      throw new Error(`Acquired file SHA-256 verification failed for ${entry.name}.`);
    }
    const fileName = entry.name.split("/").pop();
    files.push({
      name: entry.name,
      file: new File([blob], fileName, { type: "application/octet-stream" }),
      size: entry.size,
    });
    fileHashes[entry.name] = actualHash;
  }
  return { ...result, files, fileHashes };
}
