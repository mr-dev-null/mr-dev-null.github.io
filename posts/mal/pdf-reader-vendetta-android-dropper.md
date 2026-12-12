---
title: The PDF Reader That Couldn't Read PDFs — Anatomy of a Malaysian Banking Dropper
description: A 1.6 MB Android app called PDF Reader with no PDF engine inside. Instead: a poisoned manifest, an in-memory DEX loader, a fake VPN tunnel used as an install gate, and a Telegram-driven payload pipeline aimed at Malaysian banking apps. Full static and isolated dynamic analysis.
category: mal
date: 2026-12-12
reading_time: 20
tags: [android, malware-analysis, dropper, vpnservice, mitre-attack, banking-trojan]
slug: pdf-reader-vendetta-android-dropper
---

**Part 1 of 2 — findings.** The [step-by-step reversing walkthrough](/mal/reversing-android-dropper-step-by-step.html) is Part 2.

## In 60 seconds

- **What it is.** A real, in-the-wild Android dropper that ships as an app called *PDF Reader*. I pulled it from the MalwareBazaar public corpus, so the exact file below can be downloaded and checked by anyone.
- **What it does.** It contains no PDF code. It loads a second stage from memory, brings up a "VPN" that proxies nothing, downloads an APK from its controller, and installs it.
- **Why it matters.** The target list is ten Malaysian banking apps plus two caller-ID apps (Truecaller and Whoscall), and it is fetched remotely — the operator can retarget the campaign without shipping a new build. The theft code lives in the downloaded payload, never in this APK.
- **How it was established.** Static analysis plus an isolated emulator run against a local fake controller. The method, command by command, is in [Part 2](/mal/reversing-android-dropper-step-by-step.html).

---

## Introduction

I spent the last few days pulling apart this sample, which sat in my queue under the name `pdf-reader`. It installs as **PDF Reader**, shows a PDF viewer icon, and opens something that looks like a document. It contains no PDF rendering code at all.

What it does contain is a three-stage delivery pipeline: an in-memory DEX loader, a "VPN" that never proxies anything, a download protocol that speaks to a controller over a non-standard port, and a Telegram bot on the other end that gets a message every time someone installs it. The final payload — the part that actually does damage — is never shipped inside the APK. That is the whole point.


---

## At a glance

- **Label:** `pdf-reader` (delivered as an APK named `PDF Reader`)
- **APK SHA-256:** `71c4785260ff6b5a4015dae0eb8d9a893a1d8969b2ad96c3474a00bc66819be9`
- **Size:** 1,624,622 bytes (1.6 MB on disk, ~275 MB uncompressed)
- **Package:** `org.xhar.ejqgm.upjf54`
- **Signer:** self-signed, `CN=Android`
- **minSdk / targetSdk:** 26 / 34
- **Type:** dropper / loader, not a complete trojan
- **Claimed theme:** PDF reader/editor
- **Actual interest:** ten Malaysian retail banking apps, plus Truecaller and Whoscall
- **Provenance:** MalwareBazaar public corpus — a real campaign build, not a test file
- **Confidence:** mechanism **high**, campaign attribution **medium**

The package name is random-looking, and the app declares `usesCleartextTraffic="true"`, `extractNativeLibs="true"`, and a permission set that no PDF viewer needs: `REQUEST_INSTALL_PACKAGES`, `QUERY_ALL_PACKAGES`, `BIND_VPN_SERVICE`, `FOREGROUND_SERVICE`, `RECEIVE_BOOT_COMPLETED`, `SCHEDULE_EXACT_ALARM`.

![Three stages: loader inside the APK, dropper in memory, payload on the server](/images/pdf-reader-vendetta/05-three-stage-chain.png "Figure 1 — What ships, what runs in memory, and what never ships at all.")

---

## One APK, three namespaces

Nearly every Android sample I look at has one coherent namespace. This one has three, which is the first hint that it is assembled from parts:

- **App identity:** `org.xhar.ejqgm.upjf54`
- **Loader `Application` class:** `com.glass.wild.Hmeatoyster`
- **Dropper components:** `com.netshield.vpn.service.vpn`
- **Native library:** `libnsk.so`, exposing exactly one symbol, `Java_com_netshield_vpn_service_vpn_KeyRing_nativeKey`

Three namespaces in one APK usually means purchased, reused, or leaked code wrapped by something newer. For a defender it is also a cheap fingerprint: legitimate PDF apps do not ship a class called `Hmeatoyster` next to a VPN service named `Netshield`.

The manifest also declares components that never appear in a PDF app's architecture: `LandingShell`, `ConnectActivity`, `InvoicePopupActivity`, `PdfErrorActivity`, `DeveloperGuideActivity`, `RelayActivity`, `TunnelService`, `SideloadWatcher`, `AutoLink`, `StatusChecker`, `ProfileInstallReceiver`, and a `FileProvider` with authority `…upjf54.fp`.

---

## The APK that fights its own manifest

Before any code analysis, the sample spends real effort making standard tooling fail. Three techniques are stacked on top of each other.

### 1. A poisoned string pool

The `AndroidManifest.xml` inside the APK is binary XML (AXML). Its **string pool** contains fifteen injected strings that look like fragments of markup:

```
' >\n  </manifest>\n  android:name'
' >\n  </activity>\n  android:name'
' >\n  </intent-filter>\n  android:name'
```

Then, in **all 53 elements**, one attribute name is repointed at one of these strings. Render the manifest as text and you get something like this:

```xml
<manifest ... attrN="0x0" >
  </manifest>
  android:name="0x0" package="org.xhar.ejqgm.upjf54" ...>
```

A fake closing tag plus a fake opening attribute in the middle of a real tag. The XML is now unbalanced, so `apktool`, jadx, and androguard all fail or produce garbage. `apktool` in particular dies before it can decode anything else.

Why does Android itself not care? Because `ResXMLTree` never uses the attribute name string for matching — it uses the `res_id` from the resource map. The textual name is metadata that only humans and tools read. The runtime ignores it entirely.

### 2. A foreign chunk in the middle of the XML

The attacker also injected a `RES_TABLE` chunk (type `0x0200`, 1348 bytes) into the manifest at offset 6888. Parsers that assume a strict AXML chunk sequence — the vast majority — bail out. Android's parser is tolerant enough to skip it.

### 3. Resource paths that look like other files

The resource table (`resources.arsc`) declares package `com.pdf.editor.reader` with 267 keys, but only 27 real strings. The interesting part is the file-path entries: all 96 of them resolve to entries that **do exist** in the APK, but their paths are renamed to look like something an analyst would skip:

- `res/…/classes.dex/ .xml`
- `res/…/kotlin/ .xml`
- layout files masquerading as parts of the DEX or Kotlin runtime

This is not corruption. The layouts are genuine AXML and render perfectly at runtime — I confirmed that in the emulator. The renaming exists so that a human or a scanner scrolling the ZIP listing sees junk instead of `res/layout/activity_*.xml`.

### 4. A zip bomb

377 entries, 275 MB uncompressed, from a 1.6 MB file:

- **192 DEX files**, 188 of them exactly 1 MiB of zeros
- **34 assets** under `assets/iDM/` that are 1 MiB of zeros each
- **37 `res/raw/*.bin`** files, same story
- decoy directory-traversal and Unicode-confusable filenames
- four different files named `AndroidManifest.xml`

Anything that eagerly extracts or dexopts the whole archive will spend minutes and gigabytes to learn nothing. For analysis I rebuilt a filtered APK containing only real entries — this is the difference between a 15-second and a 15-minute decompile.

> [!info]
> I wrote a small AXML parser that treats attribute names as untrusted: it reads the `res_id` for every attribute, reports how many of the dropped ones have none, and keeps only names that look like identifiers. All 53 injected attributes turn out to carry no resource ID at all — which is why Android ignores them even though a decompiler renders them. The full listing is in [Part 2](/mal/reversing-android-dropper-step-by-step.html). The cleaned manifest is what all component analysis in this post is based on.

---

## Layer 0: the loader

`com.glass.wild.Hmeatoyster` is the `Application` class. It runs before any activity, which means everything below happens before the user sees a single pixel.

The loader reads `assets/<garbled-path>/enql.jpeg` — a file with a JPEG extension that is not a JPEG. It is RC4-encrypted with the two-byte key `Up`. Decrypt it and you get a ZIP containing `app_nest/enql.jpeg`, and inside that ZIP is the real `classes.dex`.

The DEX is **never written to disk**. The loader:

1. Calls the hidden-API bypass (`HiddenApiBypass`) to exempt reflection restrictions.
2. Loads the DEX into memory with `InMemoryDexClassLoader`.
3. Hands control to the stage-2 entry point.

The only on-disk artifact is the decrypted `enql.jpeg` (191,410 bytes in my run, SHA-256 `174f75ea39ec4d6275c50a9694201f91d97f2a847fd81650a839d9b9c74a198d`), which still contains a valid `classes.dex` of 421,372 bytes.

Two details are worth calling out because they defeat "per-DEX" analysis:

- The class that drives the loader (`c.b.a.a`) lives in `classes3.dex` but is **invoked from `classes2.dex`**. Grep `classes2.dex` for the logic and you find nothing.
- The method is padded with hundreds of no-op `mul-int`/`iget` instructions. jadx gives up and shows the method as empty-looking; the actual control flow is about twenty bytecode instructions. `dexdump` reads it fine. This is the "looks dead but isn't" pattern: decompiler output is not ground truth, bytecode is.

The stage-2 DEX has 503 classes and SHA-256 `08384eed473cfa34ea72f398f4684869478f37c5011dbeb0c0d1e1785080c1ba`.

---

## Layer 1: the dropper

Stage 2 is where the actual operation lives. Namespace `com.netshield.vpn.service.vpn`, logging tags `HMEA`, `NsApi`, `NsConnect`, `NsProv`, and a preference store named `vendetta_pro_cfg` / `vendetta_pro_logs`. "Vendetta Pro" is the string the operators use internally; it appears nowhere in the UI.

### The key lives in native code

`KeyRing` calls `System.loadLibrary("nsk")`. `libnsk.so` ships in four ABIs and exports exactly one function: `nativeKey()`, which returns 32 bytes from `.rodata`.

The 32 bytes are stored as two halves at offsets `0x530` and `0x540`, and the code reads the **high** half first. That reversed order is deliberate — read the section linearly and you assemble the wrong key. I confirmed both halves and the order twice: by decrypting the C2 blob, and independently in Ghidra, where both 16-byte reads come from `Java_..._KeyRing_nativeKey` at `0x1006f0`.

The key is AES-256-GCM. With it, twelve encrypted blobs in `j/f0.java` open into the C2 configuration. The key itself is redacted here.

![Two key halves in .rodata and the order the JNI function reads them](/images/pdf-reader-vendetta/08-native-key-layout.png "Figure 2 — The halves are stored in address order and read in reverse; assembling them linearly yields a GCM tag failure.")

### C2 protocol

The controller is a plain HTTP server on a non-standard port:

- `GET /cfg` — returns a base64 blob (`IV || AES-GCM ciphertext`) that re-keys the client at runtime
- `GET /prepare?uid=<id>` — returns a `request_id` ticket
- `GET /status/<request_id>?uid=<id>` — polled until the ticket is ready (up to ~180 s)
- `GET /fetch?uid=<id>&request_id=<id>` — returns a password-protected AES ZIP
- `GET /server_status` — health probe

The client sends a fixed `User-Agent: ns/1` and writes everything it learns into SharedPreferences.

![Sequence of the C2 protocol, including the status polling loop](/images/pdf-reader-vendetta/07-c2-protocol.png "Figure 3 — Reconstructed from call sites and confirmed against a local controller: a poll every ~1.5 s, one request when the response was correct, 85 wasted ones when it was not.")

The ZIP has a single entry, `data.dat`, and a password that the controller supplies in the config — the operator's value is redacted, and in the lab I substituted my own. Extract it and you get a `.pkg` file, which is just an APK. The dropper then calls `PackageManager.getPackageArchiveInfo()` on it, reads the package name out of **that file**, and commits the install through `PackageInstaller`.

This is a subtle but important correction to a common assumption: the "target app" is not chosen by the server. The server only supplies an APK; the package name comes from the APK's own manifest. In my lab run, the fake payload was a benign system APK, so the dropper recorded `com.android.proxyhandler` as the target — proof of where the value comes from.

`RelayActivity` handles the install result:

- `0` (`SUCCESS`) — save `last_target`, tear down the VPN, open the target app
- `-1` (`PENDING_USER_ACTION`) — fire the user-action intent
- `1` / `3` — clean up and retry

### The VPN is not a VPN

`TunnelService` builds a `VpnService` with a real-looking configuration:

```java
new VpnService.Builder(this)
    .setSession("Netshield")
    .addAddress("10.44.10.2", 24)
    .addRoute("0.0.0.0", 0)
    .setMtu(1500)
    .addAllowedApplication("com.android.vending")
    .addAllowedApplication("com.google.android.gms");
```

The detail to read carefully is `addAllowedApplication()`. Despite how it sounds, it is an **allowlist, not a blocklist**: only the packages named there are routed through the tunnel. Every other app keeps using the normal system network. Blocking apps outright would require `addDisallowedApplication()`.

So the routing is narrow, and it does not include the dropper itself:

- `com.android.vending` and `com.google.android.gms` go into the tunnel.
- Everything else — the launcher, the browser, and the dropper — stays on the ordinary network.

The device log confirms it. `ConnectivityService` lists the VPN network's UIDs as exactly `{10128, 10134, 20128, 20134}`, which resolve to Google Play Services/GSF and the Play Store in two user profiles, while the owner UID `10192` (`org.xhar.ejqgm.upjf54`) is absent:

```text
Routes: [ 0.0.0.0/0 -> 0.0.0.0 tun0, ::/0 unreachable ]
Uids: <{10128-10128, 10134-10134, 20128-20128, 20134-20134}>
OwnerUid: 10192
```

There is also no read/write loop on the TUN file descriptor, so the traffic that does enter the tunnel is never forwarded. For those two packages connectivity stalls. The rest of the device is untouched: this was never a device-wide block, and treating it as one gets the analysis backwards.

So why ask for it? Three reasons:

1. It is a security gesture. "VPN protection is required to open this document" is a sentence users have been trained to accept.
2. It is a foreground service, which buys process lifetime.
3. It is a **gate**, though a soft one. `ConnectActivity.k()` logs `revealInstall — VPN not live, deferring` and returns while `TunnelService`'s live flag is unset; the retry path waits about eight seconds for that flag before giving up and continuing anyway. The intent is to require the tunnel; the implementation is a delay, not a hard stop.

And if the user revokes it, `onRevoke` schedules `setExactAndAllowWhileIdle` and brings it straight back.

### Telegram as the reporting channel

`NotificationHelper` fetches a JSON config from a public gist (bot token and chat ID — redacted) and posts to the Telegram Bot API. Each install produces a `NEW INSTALL` message with `Build.MODEL`, `BRAND`, `VERSION.RELEASE`, Android ID, a hashed device identifier, public IP resolved through seven fallback services, carrier, network type, and install time. A `SETUP COMPLETE` message follows once the VPN is up, including the list of installed banking apps.

That list is not hardcoded. It is fetched from a Pastebin paste, which currently holds twelve packages — ten Malaysian banks plus two caller-ID apps:

```
com.maybank2u.life            com.cimb.cimbocto
com.rhbgroup.rhbmobilebanking my.com.hsbc.hsbcmalaysia
my.com.hongleongconnect.mobileconnect  com.bsn.mybsn
com.bankislam.bimbmobile      com.affin.ntbs
my.com.muamalat.mobile.rib    com.irakyatmob.bkrm
com.truecaller                gogolook.callgogolook2
```

Two things follow from this. First, the target list is **remote**: the operator can retarget the campaign without shipping a new APK, which is the behaviour of a live operation rather than a dumped sample. Second, the two non-banks are revealing: `com.truecaller` and `gogolook.callgogolook2` are Truecaller and Whoscall, caller-ID apps whose value is the incoming call and message stream. Pairing them with ten banks suggests the payload is meant to sit on that stream, not merely on the banking apps themselves.

The `uid` sent to the C2 (`ADB-WAN-APP`) is hardcoded in the DEX. It is not derived from the device. Anyone reading a report that treats it as a victim identifier is reading it wrong — a small reminder to verify field provenance instead of trusting names.

---

## Running it: what the lab confirmed

Static analysis tells you what the code can do. It does not tell you whether the sample actually works, especially when the APK is deliberately hostile to tooling. So I ran it.

### Isolation first

The sample was executed in an AVD (`lab34`, API 34, x86_64) with a network boundary that I have since tightened. What the recorded run actually enforced:

- IPv4 egress blocked with `iptables` except `lo`, `10.0.2.2` and `10.0.2.3` — `ping 8.8.8.8` returned 100% loss. IPv6 was **not** blocked in this run: the image had a default IPv6 route and no `ip6tables` rules. A probe to a public IPv6 address returned 100% loss, so nothing left that way, but that was the image's behaviour rather than my rule. [Part 2](/mal/reversing-android-dropper-step-by-step.html) now blocks both families and verifies it.
- global HTTP proxy pointed at a local mitmproxy instance that rewrites `202[.]155[.]10[.]165:5001` to a local fake controller and kills every other destination
- the fake controller implements the same `/cfg → /prepare → /status → /fetch` flow and serves a **benign system APK** as the payload

No packet reached the real infrastructure. The Telegram, gist, and Pastebin calls were attempted by the app and did not leave the lab.

### The chain, end to end

- The loader logged `HMEA: HAB addHiddenApiExemptions result=true` and `DEX inject OK (2 DEXes via IMCL)`.
- `app_nest/enql.jpeg` was written to disk and contained a valid `classes.dex`.
- The config blob decrypted and was persisted (`ns_boot.xml`), which proves the native key path works on-device, not just on paper.
- The VPN consent dialog appeared. Accepting it brought up `tun0 10.44.10.2/24`, routed `0.0.0.0/0` into it, marked `::/0` unreachable, and attached only the two allowlisted packages — the dropper's own UID was not among them.
- The client hit `/cfg`, then `/prepare?uid=ADB-WAN-APP`, then polled `/status/<id>`. The first run sent **85** polls and none of them worked, because my fake server answered `{"state":"ready"}` and the client reads `status`. After I added the key and restarted the server, a second run needed **one** poll, then downloaded `/fetch` (9,966 bytes). The "86" in my notes is 85 + 1 across two runs, not a constant in the client.
- The ZIP extracted to `cache/wk/ADB-WAN-APP-<ticket>.pkg`, SHA-256 `40ad5fffd725c1917bc64b0f911a616c072939b5a2c97cecc865ab1e44be9f9d`.
- `ns_flow.xml` recorded `apk=…/<ticket>.pkg`, `tgt=com.android.proxyhandler`, `vpn_ok=true`.

One implementation detail that the run surfaced: the poll loop requires the JSON key `status`. My first fake response used `{"state":"ready"}`, the client ignored it, and kept asking at roughly one request every 1.5 seconds until the server restart killed the connection with a 502. The bytecode was right; my server was wrong. That is a useful reminder that "the sample hangs" is usually a statement about your test harness.

![Android VPN consent dialog](/images/pdf-reader-vendetta/01-vpn-consent.png "Figure 4 — The system VpnService consent dialog. Note the display name: Pdf Editor, not the PDF Reader branding.")

![Fake Google Play update sheet over a fake invoice PDF](/images/pdf-reader-vendetta/02-fake-play-update.png "Figure 5 — A fake Update available sheet rendered over a fake invoice named invoice10-12-2026.pdf. The Update button drives the install flow.")

![PDF error screen with an Update PDF button](/images/pdf-reader-vendetta/03-pdf-error-update.png "Figure 6 — PdfErrorActivity: a manufactured Can't open the PDF file error with a single call to action.")

### What did not happen, and why

`PackageInstaller.createSession/commit` never appeared. The obvious explanation — "the install is blocked until Accessibility is enabled" — is wrong. The test payload, `com.android.proxyhandler`, was **already installed** on the system image (`firstInstallTime` 2024-07-11). The dropper checked, took the "already installed, just open it" branch, and never reached the installer. To observe the install path I need a harmless test APK with a package name that does not exist on the image.

The Telegram attempt is more interesting. One second after the fake error screen appeared, logcat showed:

```
E/NotificationHelper: Config fetch error:
  java.security.cert.CertPathValidatorException:
  Trust anchor for certification path not found.
```

That is the app trying to fetch its remote config over HTTPS, rejecting the lab proxy's certificate, and giving up. It is a failed attempt, not an absent capability — worth stating precisely, because "no traffic seen" and "no traffic attempted" are different findings.

### The method that was patched by hand

The bytecode produced the most interesting discovery of the whole analysis. `t.a.y(Context, String)` was supposed to open the target app after a successful install, trying up to five intents. In this build it does this instead:

- at offset `0`, unconditionally start `PdfErrorActivity`
- `return true`

The five-intent "open the target" code is still there, sitting after the `return`, with no branch reaching it. It is dead code. Someone compiled the method and then patched it, deliberately, so that this variant **always** lands the user on "Can't open the PDF file → Enable Accessibility".

That reframes the fake error screen. It is not a fallback for a failed launch. It is the intended destination.

---

## What is not in this sample

I searched stage 1 for the usual banking-trojan primitives and came up empty:

- SMS read/send: no
- Contacts: no
- Camera/microphone: no
- Custom `AccessibilityService`: no
- `NotificationListenerService`: no
- Device admin: no
- Overlay (`SYSTEM_ALERT_WINDOW`): no
- Clipboard access: no
- Keylogging or screen capture: no

This APK is a delivery vehicle. The capabilities that actually steal money live in the payload it downloads, which is not in my possession.

There is one nuance. `StatusChecker` polls `accessibility_enabled` every two seconds, but the app never declares an accessibility service of its own. It is waiting for a **third party** — the payload it is about to install — to bring one. The dropper is built to hand off to something more capable.

---


## Detection opportunities

The sample is hostile to tooling but loud to defenders. In rough order of value:

- **Permission combinations.** `REQUEST_INSTALL_PACKAGES` + `QUERY_ALL_PACKAGES` + `BIND_VPN_SERVICE` + `RECEIVE_BOOT_COMPLETED` in an app that claims to read documents. Any two of those together deserve a look; all four is a verdict.
- **A manifest that breaks parsers.** This is the strongest signal in the whole file. Legitimate apps do not poison their own string pool, inject unknown chunks into AXML, or name layouts `classes.dex/ .xml`. A build pipeline that fails on the manifest is itself an alert.
- **Zip-bomb shape.** Hundreds of 1 MiB zero-filled DEX and asset entries is not an obfuscation accident; it is a denial-of-analysis design.
- **Behavioural:** a `VpnService` that comes up with a default route but never reads from its TUN descriptor. That combination is rare in legitimate VPN clients.
- **Network:** `User-Agent: ns/1`, `/prepare?uid=`, `/status/<id>?uid=`, and a password-protected ZIP with a single `data.dat` entry.
- **Telegram as C2.** A process that talks to `api.telegram.org` without being a messaging app is worth a conversation. Same for runtime config pulled from a gist or Pastebin.
- **Bypass economics.** Because the payload is fetched per victim, blocking the initial APK does not stop the campaign. Sinkholing the controller and monitoring the Telegram channel do more damage.

### Indicators

- APK SHA-256: `71c4785260ff6b5a4015dae0eb8d9a893a1d8969b2ad96c3474a00bc66819be9`
- Stage-2 DEX SHA-256: `08384eed473cfa34ea72f398f4684869478f37c5011dbeb0c0d1e1785080c1ba`
- Dropped stage-2 archive SHA-256: `174f75ea39ec4d6275c50a9694201f91d97f2a847fd81650a839d9b9c74a198d`
- C2: `http://202[.]155[.]10[.]165:5001` (paths `/cfg`, `/prepare`, `/status/`, `/fetch`, `/server_status`)
- SharedPreferences: `vendetta_pro_cfg`, `vendetta_pro_logs`, `ns_flow`, `ns_boot`, `ns_link`
- Log tags: `HMEA`, `NsApi`, `NsConnect`, `NsProv`
- Package names: `org.xhar.ejqgm.upjf54`, `com.netshield.vpn.service.vpn`, loader `com.glass.wild.Hmeatoyster`
- Native: `libnsk.so`, single export `Java_com_netshield_vpn_service_vpn_KeyRing_nativeKey`

**What is published and what is withheld.** Published: the APK and stage hashes, the controller host as a defanged indicator, the protocol paths, and the preference and log names — everything a defender needs to block, detect, or hunt. Withheld: the Telegram bot token, the AES key, the payload ZIP password, and the gist and Pastebin identifiers. The first list is made of addresses and observable constants; the second is a set of live credentials. Publishing the token would give a reader the ability to read the operator's messages or send new ones, and no defender needs it to detect the traffic. They are all trivially recoverable from the sample by anyone who actually needs them.

---


## Closing notes

The engineering here is not sophisticated in the cryptographic sense — RC4 with a two-byte key, a static AES key in `.rodata`, a Telegram bot. It is sophisticated in **friction**: every layer assumes an analyst will give up. A poisoned manifest makes the decompiler fail. A zip bomb makes extraction expensive. A patched method makes the decompiled logic lie. A dead-code branch makes the "what does it do next" question answerable only at the bytecode level.

That is the takeaway for anyone doing Android triage: when a sample is hard to open, the difficulty is a finding, not an obstacle to route around. And when the decompiler shows you a method that does nothing, check the bytecode before you believe it.

If you want the method behind these findings — the parsers, the offsets, the dead ends, and the public-tool equivalents — that is covered step by step in [Reversing a Hostile Android APK](/mal/reversing-android-dropper-step-by-step.html).

The full research repository — timelines, hashes, raw evidence, rejected findings included — is the source for this post. If you are defending against this campaign and need the redacted indicators or a YARA draft, get in touch.

*Thanks for reading.*
