# Live Data Acquisition

Live acquisition is opt-in and separate from the existing file parser. Normal
`.zip`, `.db`, `.csv`, and `.json` intake does not load device adapters, query
devices, or contact the local helper.

## What is currently implemented

| Route | Current capability | Explicit limitation |
|---|---|---|
| Non-rooted Android 10–17 | Read-only ADB device-state inspection, a filtered context JSON, and user-selected files in public Downloads/Documents folders | Does not access app-private health databases or escalate root. The context records basic device properties and only allowlisted smartwatch-companion package identifiers; Wear OS version and health data are not currently acquired. |
| Rooted Android | Profile appears in the selector | Acquisition is unsupported; the app does not invoke `su` or root-only commands. |
| Non-jailbroken iPhone, iOS 15–27.x | Read-only encrypted logical backup through USB, provided backup encryption is already enabled; extract Health-named backup files for the existing parser | Does not enable backup encryption, bypass trust/passcodes, or acquire a jailbroken filesystem. Apple Watch data is limited to data already synced to the iPhone. |
| Jailbroken iPhone | Profile appears in the selector | Acquisition is unsupported; the app does not extract a jailbroken filesystem. |
| Garmin / Fitbit | Existing vendor exports or companion-app data supplied as files | No direct device extraction. |
| Other targets | Reported unsupported with a reason | Direct Apple Watch, Wear OS 2, Tizen, HarmonyOS, proprietary RTOS bands, bypasses, rooting/jailbreaking, and real-time vital streaming are out of scope. |

The iOS jailbroken filesystem route is not implemented. Chipset/version eligibility
is only a policy assessment and is not proof that a device is jailbroken. Device
and operating-system support must be tested on hardware before being represented
as verified. Android acquisitions are marked partial because the current
adapter collects only filtered device context and selected public exports; it
does not implement a Wear OS-specific health-data collector.

The Android context JSON contains selected device properties and package IDs
matching known smartwatch companion-app names. It does not collect the broader
ADB command-sheet categories containing message/call contents, notification
text, account details, app usage/access histories, recent activities, or a full
bug report. These sources can contain unrelated private user data and are not
needed for the current smartwatch-context pipeline. No arbitrary ADB command
execution is exposed.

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
