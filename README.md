# WearableParser

WearableParser is a research prototype for examining user-supplied smartwatch
and wearable evidence. It provides a static browser workbench and a Python
desktop application. The software is an investigative aid; it is not a medical
diagnostic system and does not determine legal admissibility.

## Methodology and workflow

The system implements the following case-based workflow:

1. **Case setup and intake:** The examiner creates a case and selects a wearable
   family, acquisition interface, and reporting time zone. Input files are
   registered by name, size, and SHA-256 digest. The engine retains
   content-addressed, read-only copies of registered evidence for analysis.
2. **Integrity checks:** Before analysis, source and preserved-file digests are
   compared with their registered values. Analysis uses verified working
   copies, and the evidence is checked again after processing. A detected
   mismatch is logged and prevents or invalidates the analysis.
3. **Artifact triage and normalization:** The parser examines supported
   structured exports, archives, wearable databases, and network captures.
   Recognized measurements are normalized into tabular samples. Timestamps are
   interpreted using the selected IANA time zone, with ambiguous or invalid
   values handled conservatively. Unsupported, corrupt, encrypted, or
   unrecognized inputs are reported as limitations; they are not treated as
   evidence that no activity occurred.
4. **Findings and reporting:** The engine derives bounded summaries and
   findings from extracted measurements and produces case outputs, including
   CSV and JSON data and HTML and PDF reports. Reports include case and
   analysis parameters, evidence references, and a chain-of-custody summary.
   Reports for live-acquisition evidence also include a manifest-driven device
   summary and human-data coverage matrix; uploaded-file reports retain the
   existing report sections without those live-only additions.
5. **Custody verification:** Case actions and generated artifacts are recorded
   in a timestamped JSONL custody ledger with hash-linked entries. The
   application can verify the chain and create a local demonstration anchor.
   A valid chain can reveal subsequent changes to the recorded sequence. It
   does not establish the authenticity of evidence at collection, the
   lawfulness of collection, or an independent timestamp for a local anchor.

The browser version runs Python in a Pyodide Web Worker, keeping analysis off
the user-interface thread. Case data is stored in browser IndexedDB through
Pyodide's IDBFS filesystem. The static site does not send case files to a
server, and this repository does not include an upload receiver. The desktop
application performs case analysis locally.

### Live acquisition boundary

Live acquisition is an optional, separate workflow. The Android adapter is
limited to read-only device inspection and user-selected public exports; each
acquisition records a provenance manifest, source and host hashes, and a
hash-linked command/file audit. It does not escalate privileges or collect
app-private health databases. The iOS
adapter uses an encrypted logical backup only when encryption is already
enabled; it does not change device settings or bypass trust/passcodes.
Direct-watch extraction and several rooted, jailbroken, or proprietary routes
are unsupported. The browser helper is local-only and requires explicit
authorization and confirmation. See
[`docs/LIVE_ACQUISITION.md`](docs/LIVE_ACQUISITION.md) for the implemented
routes, unsupported cases, and deployment caveats.

### Scope of contribution and limitations

The implementation integrates local wearable-data triage, integrity-aware case
handling, and report generation across browser and desktop interfaces. The
available code and documentation do not establish a novel algorithm or, by
themselves, support a scholarly novelty claim. Any research contribution
requires comparison with prior work and a documented evaluation. Automated
tests use synthetic fixtures and mocked acquisition paths; they do not certify
physical devices, operating-system versions, or field performance. The hash
chain and parsers are prototype controls and are not substitutes for validated
forensic procedures or independent verification.

## Project layout

| Path | Role |
|---|---|
| `index.html`, `css/`, `js/` | Static browser interface and worker client |
| `engine/smartwatch_fw/` | Python analysis, ingestion, reporting, and custody engine |
| `vendor/` | Vendored Pyodide runtime and wheels required by the offline browser build |
| `Wearable_Parser/smartwatch_fw/` | Desktop Python engine package |
| `Wearable_Parser/desktop/` | PySide6 desktop application |
| `Wearable_Parser/live_acquisition/` | Optional Android and iOS acquisition adapters |
| `Wearable_Parser/tests/` | Python tests, including synthetic and characterization fixtures |
| `docs/` | Implementation and acquisition-scope notes |

## Running the browser workbench

Serve the repository root over HTTP; opening `index.html` directly with a
`file://` URL is not the supported workflow. For example, with Python installed:

```powershell
python -m http.server 8000
```

Then open `http://localhost:8000`. The browser must permit the worker,
service-worker, and IndexedDB features used by the application. Browser and
device-helper behavior can vary by deployment and requires environment-specific
testing.

## Running the desktop application and tests

From `Wearable_Parser/`, install the pinned default dependencies and start the
desktop UI:

```powershell
python -m pip install -r requirements.txt
python -m desktop.main
```

Run the automated test suite from the same directory:

```powershell
python -m pytest
```

Live-acquisition dependencies are optional and separately pinned in
`requirements-live.txt`. Their implementation status and limitations are
documented in [`docs/LIVE_ACQUISITION.md`](docs/LIVE_ACQUISITION.md). Tests
using mocks do not imply support for every device within a stated policy
version range.

## Data handling before publication

Evidence and generated cases may contain health measurements, device
identifiers, or other personal information. The root `.gitignore` excludes the
current `samples/` directory, local environments, generated builds, and common
case-data paths. Keep real or identifiable evidence out of version control;
only add fixtures after confirming they are synthetic or appropriately
anonymized and authorized for publication. Vendored files under `vendor/` are
required by the static browser application and are intentionally not ignored.
