# Live Data Acquisition

Live acquisition is opt-in and separate from the existing file parser. Normal
`.zip`, `.db`, `.csv`, and `.json` intake does not load device adapters, query
devices, or contact the local helper.

## What is currently implemented

| Route | Current capability | Explicit limitation |
|---|---|---|
| Non-rooted Android 10–17 | Read-only ADB commands from the approved command list, optional context JSON, opt-in recursive listing of public Download/Documents exports, and accessible external-storage files for allowlisted companion apps | Sensitive command outputs are individually opt-in and may be denied by Android. Does not access app-private databases or escalate root. |
| Rooted Android | Profile appears in the selector | Acquisition is unsupported; the app does not invoke `su` or root-only commands. |
| Non-jailbroken iPhone, iOS 15–27.x | Read-only encrypted logical backup through USB, provided backup encryption is already enabled; extract Health-named backup files for the existing parser | Does not enable backup encryption, bypass trust/passcodes, or acquire a jailbroken filesystem. Apple Watch data is limited to data already synced to the iPhone. |
| Jailbroken iPhone | Profile appears in the selector | Acquisition is unsupported; the app does not extract a jailbroken filesystem. |
| Garmin / Fitbit | Existing vendor exports or companion-app data supplied as files | No direct device extraction. |
| Other targets | Reported unsupported with a reason | Direct Apple Watch, Wear OS 2, Tizen, HarmonyOS, proprietary RTOS bands, bypasses, rooting/jailbreaking, and real-time vital streaming are out of scope. |

The iOS jailbroken filesystem route is not implemented. Chipset/version eligibility
is only a policy assessment and is not proof that a device is jailbroken. Device
and operating-system support must be tested on hardware before being represented
as verified. Android acquisitions are marked partial because non-rooted
collection is limited to allowlisted ADB outputs and files accessible from
public storage; it does not implement a Wear OS-specific health-data collector.

The Android adapter offers the approved ADB command categories: device
information, event logs, notifications, application usage/activity, contacts,
call logs and SMS, Wi-Fi/IP/Bluetooth, user accounts, installed applications,
and a bug report. Items containing sensitive personal data are unchecked until
the examiner explicitly selects them. Each command is fixed in an allowlist;
arbitrary shell commands are not accepted. All ADB command outputs are
unchecked by default, and sensitive personal-data commands remain explicitly
opt-in. A bug report and an available Bluetooth HCI snoop log require separate
confirmation because they may contain personal or communications metadata.
`Device_Properties.txt` is a full `getprop` dump; the complete third-party
application list is included only when that output is selected. Download and
Documents are not searched unless the examiner opts in, and only selected
matching exports are pulled. Android may deny individual commands; the output
records failures instead of claiming those data were acquired.

The adapter records device model, OS/SDK, trust/lock/root status, and detected
companion-app version/debuggable details. It lists each detected companion
app's public `/sdcard/Android/data/<package>` and
`/sdcard/Android/media/<package>` paths before attempting any supported pull;
listing outputs and failures are retained as evidence. For boAt Crest
(`com.coveiot.android.boat`) and Da Fit (`com.crrepa.band.dafit`), it attempts
to copy accessible public files. `run-as` is used only for a package reported
as debuggable, and only as a read-only access preflight; it does not enumerate
or copy private files. Health Connect permission information is recorded when
available, but the private Health Connect datastore is not read by this ADB
workflow. Access varies by Android version and vendor. Non-rooted ADB cannot
read the apps' private
`/data/user/0/<package>` databases; the adapter does not bypass that boundary.
The examiner chooses a destination folder. Acquired files are copied there into
a `WearableParser_LiveEvidence_<id>` folder and also preserved under the
selected case's `intake` folder for custody and analysis. Each package has a
canonical manifest with per-file method, source path, size, host/device hashes
and device mtime where available. The package inventory SHA-256 is computed
from the sorted relative paths, byte counts, and intake file hashes; it is an
inventory digest, not a hash of concatenated package bytes. The manifest's
SHA-256 is stored outside the manifest in the hash-chained case ledger. The
per-acquisition audit log is linked and rehashed there as well. The desktop app
rechecks the manifest, audit log, package inventory, and evidence files before
analysis and again before report generation, recording hash checkpoints and
refusing analysis on integrity failures. The browser helper stores the same
acquisition sidecars and custody links, and the browser engine performs the
same integrity checks before analysis and report generation.

HTML and PDF reports begin with a custody summary based on the stored case
ledger and acquisition manifests. Live-acquisition evidence adds a device
summary and a human-data coverage matrix; ordinary uploaded evidence does not
show those sections. Coverage distinguishes parsed data, present-but-unparsed
files, searched locations with no matching data, inaccessible locations,
unselected searches, and command errors. Device details and collection options
are limited to recorded values; missing values are not treated as verified.

The shared parser in both the desktop and browser engines identifies comma-
and tab-delimited exports by their content, including files nested in archives,
and routes them through the existing timestamp/metric mappings. Recognized
`HwBleLog` text is parsed only for paired Android bond-state transitions
(10=none, 11=bonding, 12=bonded). These are device/pairing metadata, not health
measurements; original timestamps are retained, and timestamps without an
explicit offset are treated as device-local without inferring a timezone. The
parser does not attach a device name or address from unrelated log text. Other
TXT/JSON outputs continue through the existing format-specific parsers and do
not become health metrics merely because they contain logs or metadata.

## Optional dependencies and licensing

Install the exact pins in `Wearable_Parser/requirements-live.txt` only in the
optional acquisition environment. The ordinary desktop/web parser does not
depend on them. `adbutils`, `pymobiledevice3`, and
`iphone-backup-decrypt` are used by the implemented Android/iOS routes.
`paramiko` and `garmin-fit-sdk` are pinned for the requested optional routes but
are not currently invoked: jailbroken filesystem access and FIT decoding remain
unimplemented. `pymobiledevice3` is GPL-3.0-or-later; isolating it in an
adapter does not determine whether its use or distribution is compatible with
the application. Obtain a licence review before shipping it.

For the desktop app, build a live-enabled bundle with
`Wearable_Parser/scripts/build_desktop_live.ps1`; the regular build stays
offline and does not bundle the optional device dependencies. For the website
helper on Windows, run `Wearable_Parser/scripts/start_live_helper.ps1` with
`-Origin` set to the exact HTTPS website origin.

## Website helper

The static website cannot access USB devices itself. Run the local helper from
the optional acquisition environment, setting `--origin` to the exact HTTPS
website origin. It binds only to `127.0.0.1`, requires matching Host and Origin
headers, prints a one-time pairing token locally, and asks for local
confirmation for every acquisition. The iPhone backup password is entered
locally by the helper and is never sent through the browser. The helper exposes
fixed discovery, preview, acquisition, and acquired-file download actions; it
does not accept shell commands.

Android ADB is executed by this Python helper on the computer connected to the
device, not by the browser. The helper includes an ADB executable. Enable USB
debugging and accept its authorization prompt; if the helper reports that no
ADB executable is available, install Android Platform Tools and add its
`platform-tools` directory to `PATH`. When the `adb` command is available,
`adb devices` should list the connected device as `device`, not `unauthorized`.
The helper creates the one-time pairing token automatically; copy it from the
helper terminal rather than generating one. Acquired files are ingested into
the active case in the browser's IndexedDB-backed
`/cases/<case-id>/intake` storage, not directly into the operating-system
Downloads folder. Export a verified case bundle from the Cases tab to download
a portable ZIP; the browser controls where that ZIP is saved.

Web acquisition currently supports local-only parsing. There is no HTTPS upload
receiver in this repository; uploading acquired data remains unavailable until
an approved receiver/API is configured. Browser local-network permissions,
cross-origin restrictions, and supported browser/OS combinations require
deployment-specific testing.

## Verification status

Automated tests use mocked devices to verify opt-in boundaries, policy
decisions, hashing, failure handling, and helper request validation. There are
no attached Android/iOS devices or browser automation configuration in this
workspace, so no physical device/OS/browser combination is certified by these
tests. Android 10–17 and iOS 15–27.x are policy ranges, not tested device/OS
combinations. Wear OS 3+ policy decisions are tested with mock metadata, but
the current adapter does not detect Wear OS versions from hardware or collect
Wear OS health data. The website has no browser automation setup, so
browser/OS permissions and local-network blocking remain untested.
