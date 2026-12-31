/**
 * WearableParser Pyodide Web Worker.
 *
 * Hosts Python 3.14 (Pyodide WASM) off the UI thread, mounts /engine/smartwatch_fw
 * into the virtual filesystem, persists /cases on IndexedDB via IDBFS, and exposes
 * a structured request/response + progress streaming protocol to the UI.
 */

import { loadPyodide } from "../vendor/pyodide/pyodide.mjs";

const CASES_DIR = "/cases";
const ENGINE_DIR = "/engine/smartwatch_fw";
const CHUNK_BYTES = 4 * 1024 * 1024; // 4 MiB chunks for File/Blob streaming

const ENGINE_FILES = [
  "__init__.py",
  "_web_capture.py",
  "analysis.py",
  "casestore.py",
  "catalog.py",
  "custody.py",
  "engines.py",
  "explain.py",
  "ingest.py",
  "insights.py",
  "profile.py",
  "report.py",
  "report_pdf.py",
  "schema.py",
  "service.py",
  "settings.py",
  "store.py",
  "timeutil.py",
  "tools.py",
  "web_compat.py",
];

const VENDORED_WHEELS = [
  "et_xmlfile-2.0.0-py3-none-any.whl",
  "openpyxl-3.1.5-py2.py3-none-any.whl",
  "reportlab-5.1.0-py3-none-any.whl",
];

let pyodide = null;
let idbfsMounted = false;
let initPromise = null;
let activeCancelSab = null;
let activeCancelUrl = null;
let lastCancelPollMs = 0;
let cachedCancelResult = false;
let swCancelEnabled = false;

function emitProgress(requestId, stage, message, percent = -1) {
  self.postMessage({
    type: "progress",
    id: requestId,
    stage: String(stage || "working"),
    message: String(message || ""),
    percent: Number.isFinite(percent) ? percent : -1,
  });
}

function syncFromIdb() {
  if (!idbfsMounted || !pyodide) return Promise.resolve();
  return new Promise((resolve, reject) => {
    pyodide.FS.syncfs(true, (err) => {
      if (err) reject(err);
      else resolve();
    });
  });
}

function syncToIdb() {
  if (!idbfsMounted || !pyodide) return Promise.resolve();
  return new Promise((resolve, reject) => {
    pyodide.FS.syncfs(false, (err) => {
      if (err) reject(err);
      else resolve();
    });
  });
}

/**
 * Cooperative cancellation check invoked from Python during analysis.
 * Uses SharedArrayBuffer (when crossOriginIsolated) or a throttled sync XHR
 * to our same-origin Service Worker (when active).
 */
function checkCancelledSync() {
  if (activeCancelSab) {
    if (Atomics.load(activeCancelSab, 0) === 1) {
      return true;
    }
  }
  if (swCancelEnabled && activeCancelUrl) {
    const now = Date.now();
    if (now - lastCancelPollMs >= 200) {
      lastCancelPollMs = now;
      try {
        const xhr = new XMLHttpRequest();
        xhr.open("GET", activeCancelUrl, false);
        xhr.send(null);
        if (xhr.status === 200) {
          const data = JSON.parse(xhr.responseText);
          cachedCancelResult = Boolean(data.cancelled);
        }
      } catch {
        // Ignore if SW is not controlling this worker yet
      }
    }
    return cachedCancelResult;
  }
  return false;
}

/**
 * Initialize Pyodide, mount IDBFS at /cases, load vendored packages and wheels,
 * and copy /engine/smartwatch_fw into Pyodide's virtual filesystem.
 */
async function initRuntime(requestId, opts = {}) {
  if (typeof opts.swActive === "boolean") {
    swCancelEnabled = opts.swActive;
  }
  if (initPromise) return initPromise;

  initPromise = (async () => {
    emitProgress(requestId, "boot", "Loading vendored Pyodide runtime…", 10);
    const indexURL = new URL("../vendor/pyodide/", import.meta.url).href;
    pyodide = await loadPyodide({ indexURL });

    emitProgress(requestId, "storage", "Mounting IndexedDB case store (/cases)…", 25);
    pyodide.FS.mkdirTree(CASES_DIR);
    try {
      pyodide.FS.mount(pyodide.FS.filesystems.IDBFS, {}, CASES_DIR);
      idbfsMounted = true;
      await syncFromIdb();
    } catch (err) {
      idbfsMounted = false;
      console.warn("IDBFS mount failed; falling back to session memory:", err);
    }

    emitProgress(requestId, "packages", "Loading scientific & PDF packages…", 45);
    await pyodide.loadPackage([
      "numpy",
      "pandas",
      "matplotlib",
      "tzdata",
      "pillow",
      "micropip",
      "charset-normalizer",
    ]);

    emitProgress(requestId, "wheels", "Installing vendored openpyxl & reportlab wheels…", 68);
    const micropip = pyodide.pyimport("micropip");
    for (const wheel of VENDORED_WHEELS) {
      const wheelUrl = new URL(`../vendor/wheels/${wheel}`, import.meta.url).href;
      await micropip.install(wheelUrl, false);
    }

    emitProgress(requestId, "engine", "Mounting smartwatch_fw forensic engine…", 82);
    pyodide.FS.mkdirTree(ENGINE_DIR);
    const fetched = await Promise.all(
      ENGINE_FILES.map(async (name) => {
        const url = new URL(`../engine/smartwatch_fw/${name}`, import.meta.url).href;
        const resp = await fetch(url, { cache: "no-store" });
        if (!resp.ok) {
          throw new Error(`Failed to load engine file ${name}: HTTP ${resp.status}`);
        }
        return [name, await resp.text()];
      })
    );
    for (const [name, source] of fetched) {
      pyodide.FS.writeFile(`${ENGINE_DIR}/${name}`, source, { encoding: "utf8" });
    }

    emitProgress(requestId, "init", "Initializing Python bridge & web_compat shim…", 94);
    const infoJson = pyodide.runPython(`
import json, sys
from zoneinfo import available_timezones
if "/engine" not in sys.path:
    sys.path.insert(0, "/engine")

import numpy, pandas, matplotlib, PIL, openpyxl, reportlab
import smartwatch_fw
from smartwatch_fw import AnalysisCancelled, EvidenceIntegrityError, VERSION, service, catalog, web_compat
from smartwatch_fw.casestore import CaseStore, new_case_id

web_compat.install()
CASES_ROOT = "${CASES_DIR}"
STORE = CaseStore(CASES_ROOT)

def _serialize_analysis(case_id: str, analysis: dict) -> dict:
    import base64

    samples = analysis.get("samples")
    findings = analysis.get("findings")
    outcome = analysis.get("outcome", {})
    meta = analysis.get("meta", {})
    profile = analysis.get("profile", {})
    insights = analysis.get("insights", {})

    findings_rows = []
    if findings is not None and len(findings):
        findings_rows = findings.fillna("").to_dict(orient="records")

    sample_metrics = {}
    if samples is not None and len(samples) and "metric" in samples.columns:
        sample_metrics = {
            str(k): int(v) for k, v in samples["metric"].value_counts().to_dict().items()
        }

    def _json_scalar(value):
        if pandas.isna(value):
            return None
        return value.item() if hasattr(value, "item") else value

    report_stats = insights.get("report_stats")
    report_stats_rows = []
    if report_stats is not None and len(report_stats):
        report_stats_rows = [
            {
                key: _json_scalar(value)
                for key, value in row.items()
                if not str(key).startswith("_")
            }
            for row in report_stats.to_dict(orient="records")
        ]
    report_daily = insights.get("report_daily")
    report_daily_rows = []
    if report_daily is not None and len(report_daily):
        report_daily_rows = [
            {key: _json_scalar(value) for key, value in row.items()}
            for row in report_daily.to_dict(orient="records")
        ]

    kpis = [{"label": str(k), "value": str(v)} for k, v in (insights.get("kpis") or [])]
    window_dates = []
    charts = []
    if samples is not None and len(samples) and "ts" in samples.columns:
        local_dates = pandas.to_datetime(samples["ts"], utc=True, errors="coerce")
        local_dates = local_dates.dt.tz_convert(analysis.get("timezone", "UTC"))
        window_dates = sorted(
            str(value)
            for value in local_dates.dt.strftime("%Y-%m-%d").dropna().unique()
        )
    for name in insights.get("report_figures", []):
        image = insights["fig"](name)
        caption = insights.get("report_captions", {}).get(name)
        if image and caption:
            charts.append({
                "name": name,
                "caption": str(caption),
                "data_url": "data:image/png;base64," + base64.b64encode(image).decode("ascii"),
            })

    return {
        "case_id": case_id,
        "meta": meta,
        "outcome": outcome,
        "timezone": analysis.get("timezone", "UTC"),
        "sample_count": int(len(samples)) if samples is not None else 0,
        "sample_metrics": sample_metrics,
        "findings": findings_rows,
        "kpis": kpis,
        "report_stats": report_stats_rows,
        "report_daily": report_daily_rows,
        "claims": profile.get("claims", []),
        "not_assessed": profile.get("not_assessed", []),
        "notes": outcome.get("notes", []),
        "truncation_notes": outcome.get("truncation_notes", []),
        "scope": analysis.get("scope"),
        "window_dates": window_dates,
        "charts": charts,
        "html": analysis.get("html") or analysis.get("saved_html") or "",
    }

json.dumps({
    "engine_version": VERSION,
    "python_version": sys.version.split()[0],
    "pyodide_packages": {
        "numpy": numpy.__version__,
        "pandas": pandas.__version__,
        "matplotlib": matplotlib.__version__,
        "pillow": PIL.__version__,
        "openpyxl": openpyxl.__version__,
        "reportlab": reportlab.__version__,
    },
    "interfaces": catalog.INTERFACES,
    "subtypes": catalog.ACQUISITION_SUBTYPES,
    "families": catalog.FAMILIES,
    "timezones": sorted(available_timezones()),
})
    `);

    const metadata = JSON.parse(infoJson);
    metadata.idbfsMounted = idbfsMounted;
    metadata.pyodide_version = "314.0.8";
    emitProgress(requestId, "ready", "Engine ready.", 100);
    return metadata;
  })();

  try {
    return await initPromise;
  } catch (err) {
    initPromise = null;
    throw err;
  }
}

function pyCall(fnCode, kwargs = {}) {
  const globals = pyodide.globals;
  globals.set("_wp_args_json", JSON.stringify(kwargs));
  try {
    const outJson = pyodide.runPython(fnCode);
    return JSON.parse(outJson);
  } finally {
    globals.delete("_wp_args_json");
  }
}

async function streamBlobToVfs(file, destPath) {
  const total = file.size;
  let offset = 0;
  const stream = pyodide.FS.open(destPath, "w+");
  try {
    while (offset < total) {
      const end = Math.min(offset + CHUNK_BYTES, total);
      const sliceBuf = await file.slice(offset, end).arrayBuffer();
      const bytes = new Uint8Array(sliceBuf);
      pyodide.FS.write(stream, bytes, 0, bytes.length, offset);
      offset = end;
    }
  } finally {
    pyodide.FS.close(stream);
  }
}

const handlers = {
  async init(msg, requestId) {
    return await initRuntime(requestId, { swActive: msg.swActive });
  },

  async recordLiveAcquisitionConsent(msg) {
    const authorityReference = String(msg.authorityReference || "").trim();
    if (!msg.caseId || !authorityReference || msg.confirmed !== true) {
      throw new Error("A case, authority reference, and explicit confirmation are required.");
    }
    await initRuntime(null);
    const result = pyCall(
      `
import json
args = json.loads(_wp_args_json)
case = STORE.get_case(args["caseId"])
case.log(
    "LIVE_ACQUISITION_AUTHORITY_CONFIRMED",
    authority_reference=args["authorityReference"],
    consent_confirmed=True,
)
json.dumps({"caseId": case.id, "custody": STORE.custody(case.id)}, default=str)
      `,
      { caseId: msg.caseId, authorityReference }
    );
    await syncToIdb();
    return result;
  },

  async recordLiveAcquisitionResult(msg) {
    const allowedStatuses = new Set([
      "ready", "partial", "unsupported", "denied", "disconnected", "failed",
    ]);
    const allowedProfiles = new Set([
      "rooted_android",
      "non_rooted_android",
      "non_jailbroken_iphone",
      "jailbroken_iphone",
    ]);
    if (
      !msg.caseId ||
      !allowedStatuses.has(msg.status) ||
      !allowedProfiles.has(msg.profile) ||
      !Array.isArray(msg.files)
    ) {
      throw new Error("A valid live-acquisition result is required.");
    }
    await initRuntime(null);
    const result = pyCall(
      `
import hashlib, json, uuid
from pathlib import Path, PurePosixPath
from smartwatch_fw.custody import atomic_write_bytes
args = json.loads(_wp_args_json)
case = STORE.get_case(args["caseId"])
details = args.get("details") or {}
manifest = details.get("acquisition_manifest")
acquisition_id = str(
    details.get("acquisition_id")
    or (manifest or {}).get("acquisition_id")
    or uuid.uuid4().hex[:12]
)
if not acquisition_id.isalnum():
    raise ValueError("The acquisition identifier is invalid.")
audit_entries = details.get("audit_entries") or []
if not isinstance(audit_entries, list) or any(
    not isinstance(entry, dict) for entry in audit_entries
):
    raise ValueError("The acquisition audit entries are invalid.")
audit_bytes = b"".join(
    json.dumps(entry, sort_keys=True, default=str).encode("utf-8") + b"\\n"
    for entry in audit_entries
)
audit_digest = hashlib.sha256(audit_bytes).hexdigest()
expected_audit_digest = details.get("audit_log_sha256")
if expected_audit_digest and audit_digest != expected_audit_digest:
    raise ValueError("The acquisition audit log hash did not verify.")
manifest_digest = None
manifest_bytes = None
if manifest is not None:
    if not isinstance(manifest, dict):
        raise ValueError("The acquisition manifest must be an object.")
    if manifest.get("acquisition_id") != acquisition_id:
        raise ValueError("The acquisition identifier does not match its manifest.")
    package_path = PurePosixPath(str(manifest.get("package_path", "")))
    if package_path.is_absolute() or ".." in package_path.parts or not package_path.parts:
        raise ValueError("The acquisition manifest contains an unsafe package path.")
    manifest_bytes = json.dumps(
        manifest, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    manifest_digest = hashlib.sha256(manifest_bytes).hexdigest()
    if manifest_digest != details.get("manifest_sha256"):
        raise ValueError("The acquisition manifest hash did not verify.")
acquisition_dir = case.root / "acquisitions" / acquisition_id
acquisition_dir.mkdir(parents=True, exist_ok=False)
audit_path = acquisition_dir / "live_acquisition.jsonl"
atomic_write_bytes(audit_path, audit_bytes)
manifest_path = None
if manifest is not None:
    manifest_path = acquisition_dir / "manifest.json"
    atomic_write_bytes(manifest_path, manifest_bytes)
for entry in audit_entries:
    case.log(
        "LIVE_ACQUISITION_AUDIT_EVENT",
        acquisition_id=acquisition_id,
        audit_action=entry.get("action", "unknown"),
        acquisition_audit=entry,
    )
case.log(
    "LIVE_ACQUISITION_RESULT",
    platform=args["platform"],
    profile=args["profile"],
    device_id=args["deviceId"],
    model=args["model"],
    os_version=args["osVersion"],
    status=args["status"],
    partial=args["partial"],
    message=args["message"],
    files=args["files"],
    details={
        key: value
        for key, value in details.items()
        if key not in {"acquisition_manifest", "audit_entries"}
    },
)
case.log(
    "LIVE_ACQUISITION_AUDIT_LINK",
    acquisition_id=acquisition_id,
    audit_path=str(audit_path.relative_to(case.root).as_posix()),
    audit_log_sha256=audit_digest,
    audit_entries=len(audit_entries),
    manifest_path=(
        str(manifest_path.relative_to(case.root).as_posix())
        if manifest_path
        else None
    ),
    manifest_sha256=manifest_digest,
    package_path=(manifest or {}).get("package_path"),
)
json.dumps({"caseId": case.id, "custody": STORE.custody(case.id)}, default=str)
      `,
      {
        caseId: msg.caseId,
        platform: msg.platform,
        profile: msg.profile,
        deviceId: msg.deviceId,
        model: msg.model,
        osVersion: msg.osVersion,
        status: msg.status,
        partial: Boolean(msg.partial),
        message: String(msg.message || ""),
        files: msg.files,
        details: msg.details || {},
      }
    );
    await syncToIdb();
    return result;
  },

  async listCases() {
    await initRuntime(null);
    return pyCall(`
import json
cases = STORE.list_all()
json.dumps({"cases": cases}, default=str)
    `);
  },

  async purgeExpired() {
    await initRuntime(null);
    const res = pyCall(`
import json
purged = STORE.purge_expired()
json.dumps({"purged": purged, "cases": STORE.list_all()}, default=str)
    `);
    await syncToIdb();
    return res;
  },

  async createCase(msg) {
    await initRuntime(null);
    const result = pyCall(
      `
import json
args = json.loads(_wp_args_json)
case = STORE.create_case(
    case_id=args.get("caseId") or None,
    examiner=args.get("examiner") or "unspecified",
    authority=args.get("authority") or "unspecified",
)
info = STORE.case_info(case.id)
chain = case.verify_chain()
custody = STORE.custody(case.id)
json.dumps({
    "case": info,
    "chain": {
        "valid": chain.valid,
        "first_broken_sequence": chain.first_broken_sequence,
        "reason": chain.reason,
        "head_hash": chain.head_hash,
        "entries_checked": chain.entries_checked,
    },
    "custody": custody,
}, default=str)
      `,
      {
        caseId: msg.caseId || "",
        examiner: msg.examiner || "web-user",
        authority: msg.authority || "",
      }
    );
    await syncToIdb();
    return result;
  },

  async getCaseInfo(msg) {
    await initRuntime(null);
    return pyCall(
      `
import json
args = json.loads(_wp_args_json)
case_id = args["caseId"]
info = STORE.case_info(case_id)
chain = STORE.verify_chain(case_id)
custody = STORE.custody(case_id)
case_root = STORE.case_path(case_id)
has_analysis = (case_root / "outcome.json").is_file() and (case_root / "meta.json").is_file()
json.dumps({
    "case": info,
    "hasAnalysis": has_analysis,
    "chain": {
        "valid": chain.valid,
        "first_broken_sequence": chain.first_broken_sequence,
        "reason": chain.reason,
        "head_hash": chain.head_hash,
        "entries_checked": chain.entries_checked,
    },
    "custody": custody,
}, default=str)
      `,
      { caseId: msg.caseId }
    );
  },

  async ingestFiles(msg, requestId) {
    await initRuntime(null);
    const caseId = msg.caseId;
    const files = msg.files || [];
    const surface = msg.surface || msg.interface || "other";
    const intakePrefix = String(msg.intakePrefix || "").replace(/\\/g, "/");
    const prefixParts = intakePrefix ? intakePrefix.split("/") : [];
    if (
      intakePrefix.startsWith("/") ||
      /^[A-Za-z]:/.test(intakePrefix) ||
      prefixParts.some((part) => !part || part === "." || part === "..")
    ) {
      throw new Error(`Unsafe intake package path: ${intakePrefix}`);
    }

    const prep = pyCall(
      `
import json
args = json.loads(_wp_args_json)
case = STORE.get_case(args["caseId"])
intake = case.root / "intake"
intake.mkdir(parents=True, exist_ok=True)
json.dumps({"intakeDir": str(intake)})
      `,
      { caseId }
    );

    const preparedFiles = files.map((entry, index) => {
      const fileObj = entry.file || entry;
      const rawName = String(
        entry.name || fileObj.webkitRelativePath || fileObj.name || `upload_${index}`
      ).replace(/\\/g, "/");
      const parts = rawName.split("/");
      if (
        rawName.startsWith("/") ||
        /^[A-Za-z]:/.test(rawName) ||
        parts.some((part) => !part || part === "." || part === "..")
      ) {
        throw new Error(`Unsafe evidence path: ${rawName}`);
      }
      const safeName = parts
        .map((part) => part.replace(/[<>:"|?*\x00-\x1f]/g, "_"))
        .join("/");
      const packagePath = prefixParts.length
        ? `${prefixParts.join("/")}/${safeName}`
        : safeName;
      return {
        fileObj,
        name: packagePath,
        destPath: `${prep.intakeDir}/${packagePath}`,
      };
    });
    const destinations = preparedFiles.map((entry) => entry.destPath);
    if (new Set(destinations).size !== destinations.length) {
      throw new Error("Selected files resolve to duplicate intake paths.");
    }
    const alreadyPresent = preparedFiles.find(
      (entry) => pyodide.FS.analyzePath(entry.destPath).exists
    );
    if (alreadyPresent) {
      throw new Error(
        `Evidence path already exists in this case: ${alreadyPresent.name}. Rename the file before ingesting it again.`
      );
    }

    const ingestedPaths = [];
    for (let i = 0; i < preparedFiles.length; i += 1) {
      const { fileObj, name, destPath } = preparedFiles[i];

      emitProgress(
        requestId,
        "ingest",
        `Streaming ${name} (${i + 1}/${preparedFiles.length}) to case intake…`,
        Math.round((i / Math.max(files.length, 1)) * 70)
      );
      pyodide.FS.mkdirTree(destPath.slice(0, destPath.lastIndexOf("/")));
      await streamBlobToVfs(fileObj, destPath);
      ingestedPaths.push(destPath);
    }

    emitProgress(requestId, "hash", "Computing SHA-256 & preserving evidence…", 80);
    const result = pyCall(
      `
import json
from pathlib import Path
args = json.loads(_wp_args_json)
case = STORE.get_case(args["caseId"])
items = []
acquisition_methods = args.get("acquisitionMethods") or {}
allowed_methods = {
    "adb_host", "adb_pull", "adb_shell", "bugreport", "device_context",
    "device_listing", "ios_backup", "ios_health_export", "manual_upload",
    "user_export",
}
for p in args["paths"]:
    relative_path = Path(p).relative_to(case.root / "intake").as_posix()
    method = acquisition_methods.get(relative_path, "manual_upload")
    if method not in allowed_methods:
        raise ValueError("An evidence acquisition method is invalid.")
    item = case.add_evidence(
        p,
        surface=args["surface"],
        acquisition_method=method,
    )
    case.log(
        "EVIDENCE_ACQUISITION_METHOD",
        artifact_id=item.get("sha256"),
        artifact_sha256=item.get("sha256"),
        name=item.get("name"),
        path=relative_path,
        acquisition_method=method,
    )
    items.append(item)

if args.get("logIntake"):
    case.log(
        "intake",
        family=args.get("family", ""),
        interface=args.get("interface", "other"),
        acquisition_detail=args.get("acquisitionDetail", ""),
        context=args.get("context", ""),
        timezone=args.get("timezone", "UTC"),
    )

chain = case.verify_chain()
info = STORE.case_info(case.id)
custody = STORE.custody(case.id)
json.dumps({
    "ingested": items,
    "case": info,
    "chain": {
        "valid": chain.valid,
        "first_broken_sequence": chain.first_broken_sequence,
        "reason": chain.reason,
        "head_hash": chain.head_hash,
        "entries_checked": chain.entries_checked,
    },
    "custody": custody,
}, default=str)
      `,
      {
        caseId,
        paths: ingestedPaths,
        surface,
        acquisitionMethods: msg.acquisitionMethods || {},
        logIntake: msg.logIntake !== false,
        family: msg.family || "",
        interface: msg.interface || surface,
        acquisitionDetail: msg.acquisitionDetail || "",
        context: msg.context || "",
        timezone: msg.timezone || "UTC",
      }
    );

    await syncToIdb();
    emitProgress(requestId, "done", `Ingested and hashed ${ingestedPaths.length} file(s).`, 100);
    return result;
  },

  async runAnalysis(msg, requestId) {
    await initRuntime(null);
    activeCancelSab = msg.cancelBuffer ? new Int32Array(msg.cancelBuffer) : null;
    activeCancelUrl = new URL(`../__wp_cancel_check__?id=${encodeURIComponent(String(requestId))}`, import.meta.url).href;
    lastCancelPollMs = 0;
    cachedCancelResult = false;

    const globals = pyodide.globals;
    let processedCount = 0;
    const progressCb = (message) => {
      processedCount += 1;
      const pct = Math.min(10 + processedCount * 10, 88);
      emitProgress(requestId, "analysis", String(message), pct);
    };
    const cancelCb = () => checkCancelledSync();

    globals.set("_wp_progress_cb", progressCb);
    globals.set("_wp_cancel_cb", cancelCb);
    globals.set("_wp_args_json", JSON.stringify({
      caseId: msg.caseId,
      family: msg.family || "Unknown / other wearable",
      interface: msg.interface || "other",
      acquisitionDetail: msg.acquisitionDetail || "",
      context: msg.context || "",
      timezone: msg.timezone || "UTC",
    }));

    emitProgress(requestId, "verify", "Verifying custody chain and input evidence hashes…", 5);
    let resJson;
    try {
      resJson = pyodide.runPython(`
import json
args = json.loads(_wp_args_json)
case = STORE.get_case(args["caseId"])
intake_dir = case.root / "intake"
files = sorted([p for p in intake_dir.rglob("*") if p.is_file()]) if intake_dir.exists() else []
if not files:
    raise FileNotFoundError("No evidence files are present in this case's intake folder.")

if args.get("family") or args.get("interface"):
    case.log(
        "intake",
        family=args.get("family", ""),
        interface=args.get("interface", "other"),
        acquisition_detail=args.get("acquisitionDetail", ""),
        context=args.get("context", ""),
        timezone=args.get("timezone", "UTC"),
    )

try:
    meta = service.run_analysis(
        case,
        files,
        args["family"],
        args["interface"],
        args["timezone"],
        progress=lambda m: _wp_progress_cb(str(m)),
        should_cancel=lambda: bool(_wp_cancel_cb()),
    )
    loaded = service.load_analysis(case.id, CASES_ROOT, args["timezone"])
    payload = _serialize_analysis(case.id, loaded)
    payload["case"] = STORE.case_info(case.id)
    chain = case.verify_chain()
    payload["chain"] = {
        "valid": chain.valid,
        "first_broken_sequence": chain.first_broken_sequence,
        "reason": chain.reason,
        "head_hash": chain.head_hash,
        "entries_checked": chain.entries_checked,
    }
    payload["custody"] = STORE.custody(case.id)
    out = json.dumps({"status": "ok", "analysis": payload}, default=str)
except AnalysisCancelled as exc:
    out = json.dumps({"status": "cancelled", "message": str(exc)})
except EvidenceIntegrityError as exc:
    chain = case.verify_chain()
    out = json.dumps({
        "status": "integrity_error",
        "message": str(exc),
        "chain": {
            "valid": chain.valid,
            "first_broken_sequence": chain.first_broken_sequence,
            "reason": chain.reason,
            "head_hash": chain.head_hash,
            "entries_checked": chain.entries_checked,
        },
        "custody": STORE.custody(case.id),
    }, default=str)
out
      `);
    } finally {
      globals.delete("_wp_progress_cb");
      globals.delete("_wp_cancel_cb");
      globals.delete("_wp_args_json");
      activeCancelSab = null;
      activeCancelUrl = null;
    }

    await syncToIdb();
    const parsed = JSON.parse(resJson);
    if (parsed.status === "ok") {
      emitProgress(requestId, "complete", "Forensic analysis complete.", 100);
    } else if (parsed.status === "cancelled") {
      emitProgress(requestId, "cancelled", "Analysis cancelled by examiner.", 0);
    }
    return parsed;
  },

  async getFindings(msg) {
    await initRuntime(null);
    return pyCall(
      `
import json
args = json.loads(_wp_args_json)
loaded = service.load_analysis(args["caseId"], CASES_ROOT, args.get("timezone") or "UTC")
payload = _serialize_analysis(args["caseId"], loaded)
json.dumps({"analysis": payload}, default=str)
      `,
      { caseId: msg.caseId, timezone: msg.timezone || "UTC" }
    );
  },

  async scopeAnalysis(msg) {
    await initRuntime(null);
    return pyCall(
      `
import json
args = json.loads(_wp_args_json)
loaded = service.load_analysis(args["caseId"], CASES_ROOT, args.get("timezone") or "UTC")
scoped = service.build_participant_window_analysis(
    loaded,
    args["participantId"],
    args["start"],
    args["end"],
)
payload = _serialize_analysis(args["caseId"], scoped)
json.dumps({"analysis": payload}, default=str)
      `,
      {
        caseId: msg.caseId,
        participantId: msg.participantId,
        start: msg.start,
        end: msg.end,
        timezone: msg.timezone || "UTC",
      }
    );
  },

  async exportReportPdf(msg) {
    await initRuntime(null);
    const result = pyCall(
      `
import base64, json
args = json.loads(_wp_args_json)
analysis = service.load_analysis(args["caseId"], CASES_ROOT, args.get("timezone") or "UTC")
if args.get("participantId"):
    analysis = service.build_participant_window_analysis(
        analysis,
        args["participantId"],
        args["start"],
        args["end"],
    )
pdf = service.build_pdf_for_analysis(analysis)
json.dumps({
    "filename": f"{args['caseId']}-report.pdf",
    "bytesBase64": base64.b64encode(pdf).decode("ascii"),
    "size": len(pdf),
})
      `,
      {
        caseId: msg.caseId,
        participantId: msg.participantId || "",
        start: msg.start || "",
        end: msg.end || "",
        timezone: msg.timezone || "UTC",
      }
    );
    return result;
  },

  async verifyChain(msg) {
    await initRuntime(null);
    return pyCall(
      `
import json
args = json.loads(_wp_args_json)
chain = STORE.verify_chain(args["caseId"])
json.dumps({
    "valid": chain.valid,
    "first_broken_sequence": chain.first_broken_sequence,
    "reason": chain.reason,
    "head_hash": chain.head_hash,
    "entries_checked": chain.entries_checked,
})
      `,
      { caseId: msg.caseId }
    );
  },

  async exportBundle(msg) {
    await initRuntime(null);
    const res = pyCall(
      `
import base64, json
args = json.loads(_wp_args_json)
payload = STORE.bundle(args["caseId"])
chain = STORE.verify_chain(args["caseId"])
json.dumps({
    "filename": f"{args['caseId']}.zip",
    "bytesBase64": base64.b64encode(payload).decode("ascii"),
    "size": len(payload),
    "chain": {
        "valid": chain.valid,
        "first_broken_sequence": chain.first_broken_sequence,
        "reason": chain.reason,
        "head_hash": chain.head_hash,
        "entries_checked": chain.entries_checked,
    },
})
      `,
      { caseId: msg.caseId }
    );
    await syncToIdb();
    return res;
  },

  async importBundle(msg) {
    await initRuntime(null);
    const fileObj = msg.file;
    const tmpZip = `/tmp/import_bundle_${Date.now()}.zip`;
    await streamBlobToVfs(fileObj, tmpZip);
    const res = pyCall(
      `
import json, shutil, zipfile
from pathlib import Path
from smartwatch_fw.casestore import sanitize_case_id

args = json.loads(_wp_args_json)
zip_path = Path(args["zipPath"])
try:
    with zipfile.ZipFile(zip_path, "r") as zf:
        members = zf.namelist()
        if "custody.jsonl" not in members or "case.json" not in members:
            raise ValueError("Archive is not a valid WearableParser case bundle (missing case.json or custody.jsonl).")
        case_meta = json.loads(zf.read("case.json").decode("utf-8"))
        case_id = sanitize_case_id(case_meta.get("case_id", ""))
        dest = STORE.case_path(case_id)
        if dest.exists():
            raise FileExistsError(f"Case {case_id} already exists in browser storage.")
        dest.mkdir(parents=True, exist_ok=True)
        try:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                target = (dest / info.filename).resolve()
                if dest.resolve() not in target.parents:
                    raise ValueError(f"Unsafe path in bundle: {info.filename}")
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
        except Exception:
            shutil.rmtree(dest, ignore_errors=True)
            raise
    chain = STORE.verify_chain(case_id)
    info = STORE.case_info(case_id)
    json.dumps({
        "case": info,
        "chain": {
            "valid": chain.valid,
            "first_broken_sequence": chain.first_broken_sequence,
            "reason": chain.reason,
            "head_hash": chain.head_hash,
            "entries_checked": chain.entries_checked,
        },
        "cases": STORE.list_all(),
    }, default=str)
finally:
    if zip_path.exists():
        zip_path.unlink()
      `,
      { zipPath: tmpZip }
    );
    await syncToIdb();
    return res;
  },

  async deleteCase(msg) {
    await initRuntime(null);
    const res = pyCall(
      `
import json, os
args = json.loads(_wp_args_json)
case_root = STORE.case_path(args["caseId"])
for p in case_root.rglob("*"):
    try:
        os.chmod(p, 0o700 if p.is_dir() else 0o600)
    except OSError:
        pass
STORE.delete_case(args["caseId"])
json.dumps({"deleted": args["caseId"], "cases": STORE.list_all()}, default=str)
      `,
      { caseId: msg.caseId }
    );
    await syncToIdb();
    return res;
  },
};

self.onmessage = async (event) => {
  const msg = event.data || {};
  const { id, action } = msg;
  const handler = handlers[action];
  if (!handler) {
    self.postMessage({
      type: "error",
      id,
      action,
      error: `Unknown or unimplemented worker action: ${action}`,
    });
    return;
  }
  try {
    const result = await handler(msg, id);
    self.postMessage({ type: "result", id, action, result });
  } catch (err) {
    self.postMessage({
      type: "error",
      id,
      action,
      error: err?.message ? String(err.message) : String(err),
    });
  }
};
