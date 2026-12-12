---
title: Reversing a Hostile Android APK, Step by Step — From Poisoned Manifest to C2
description: A complete 0-to-100 walkthrough: install the tools, filter the zip bomb, parse a poisoned binary manifest, dump the resource table, recover an in-memory DEX, read the key out of .rodata, rebuild the C2 protocol, and run it in a lab that cannot call home. Every script is included and every output is real.
category: mal
date: 2026-12-12
reading_time: 45
tags: [android, reverse-engineering, malware-analysis, methodology, jadx, frida, ghidra]
slug: reversing-android-dropper-step-by-step
---

## Read this first

**Part 2 of 2 — method.** The [findings post](/mal/pdf-reader-vendetta-android-dropper.html) says what this sample does. This one is the full walkthrough: from an empty machine to a documented C2 protocol, with nothing skipped.



---


## Part 1 — What an APK actually is

Before touching the sample, get the mental model right. An APK is a ZIP file with conventions. Every "weird" behaviour later follows from this diagram.

![An APK is a zip: binary manifest, resource table, DEX files, native libraries](/images/pdf-reader-vendetta/10-apk-internals.png "Figure 2 — The five things that matter, and where this sample cheats in three of them.")

The five parts you will deal with:

- **`AndroidManifest.xml`** — not text. A binary format (AXML) made of chunks: a string pool, a resource map, then elements whose attribute *names* are string indexes. The platform matches attributes by numeric resource ID, which is why a poisoned name does not stop Android.
- **`resources.arsc`** — the resource table. It maps numeric IDs (`0x7f07000b`) to types, keys, and values. For file-backed resources the value is a path inside the APK.
- **`classes.dex`** — Dalvik bytecode. An app can ship several. Each has a class table and a method table; the bytecode is a register machine, not JVM stack code.
- **`res/` and `assets/`** — resources and raw files. `res/` is indexed by the table; `assets/` is free-form and is where droppers hide things.
- **`lib/<abi>/*.so`** — native code, loaded with `System.loadLibrary`. JNI exports are normal ELF symbols, which makes them easy to find and easy to hide behind a generic name.

There is also `META-INF/` with signatures. It tells you who signed the APK, and self-signed certificates are the norm for malware.

The practical consequence: **do not start with a decompiler**. Start with a ZIP listing. Sizes and counts tell you what kind of file you have before any parser can lie to you.

---

## Part 2 — Get a sample and fingerprint it

Use a sample you are authorized to analyze: this one is in the MalwareBazaar corpus, filed under the SHA-256 quoted in the [findings post](/mal/pdf-reader-vendetta-android-dropper.html). I will not walk you through the download itself — the method applies to any sample, and the corpus changes daily.

MalwareBazaar delivers every entry inside a ZIP protected with the fixed password `infected`. That is a convention of the corpus, not a secret that belongs to this file, which is why it appears in plain text here while the sample's own keys do not.

```bash
mkdir -p ~/case && cd ~/case
sha256sum sample.zip                 # archive hash
7z x -pinfected sample.zip -o.
sha256sum *.apk                      # APK hash
file *.apk
```

Record both hashes in a text file with timestamps. That file is your chain of custody, and you will cite it later.

> [!tip]
> The APK filename is often the SHA-256 of the APK. Keep the delivered name. If you rename it, keep a mapping in your notes — otherwise your report will contain a hash that matches nothing you can point to.

Why `7z` and not `unzip`: the archive is AES-encrypted (method 99). `unzip` stops with "unsupported compression method". This is the first of many places where the standard tool is not the right tool.

---

## Part 3 — Step 1: triage the archive before decompiling

```bash
zipinfo -l sample.apk | tail -1
python3 - <<'PY'
import zipfile
z = zipfile.ZipFile("sample.apk")
print(len(z.infolist()), "entries")
for i in sorted(z.infolist(), key=lambda i: i.file_size, reverse=True)[:3]:
    print(i.file_size, i.filename)
PY
```

Real output from this sample:

```text
377 files, 275076216 bytes uncompressed, 1571086 bytes compressed:  99.4%
377 entries
1048576 res/raw/zWHS7.bin
1048576 res/raw/Ztwe21.bin
1048576 res/raw/yAMTj13.bin
```

377 entries, 275 MB uncompressed, from a 1.6 MB file. A 99.4% compression ratio is not a normal app. The distribution is the tell:

- 192 `.dex` files, 188 of them exactly 1 MiB of `0x00`
- 34 `assets/iDM/*.bin`, 1 MiB of zeros each
- 37 `res/raw/*.bin`, same pattern
- four different entries named `AndroidManifest.xml`
- decoy traversal paths and Unicode-confusable names
- the largest real entry is a 631,844-byte `classes4.dex`

This is a zip bomb aimed at analysis, not at disk space. `apktool` extracts everything, `jadx` may try to dexopt every DEX, and a scanner will spend minutes to conclude nothing. Filter first.

### The filter script

```python
#!/usr/bin/env python3
# filter_apk.py — drop zero-filled padding entries, keep everything real
import sys, zipfile

def is_padding(data):
    return len(data) > 256_000 and data.count(b"\x00") > len(data) * 0.98

src, dst = sys.argv[1], sys.argv[2]
kept = dropped = 0
with zipfile.ZipFile(src) as zi, zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as zo:
    for info in zi.infolist():
        data = zi.read(info)
        if is_padding(data):
            dropped += 1
            continue
        zo.writestr(info, data)
        kept += 1
print("kept=%d dropped=%d" % (kept, dropped))
```

```bash
python3 filter_apk.py sample.apk filtered.apk
```

```text
kept=118 dropped=259
```

118 real entries, 259 padding blocks. `filtered.apk` is 1.3 MB and behaves like a normal APK for every static tool.

> [!warn]
> `filtered.apk` is for static analysis only. Rewriting the ZIP drops the APK signing block and invalidates the `META-INF` digests, so `adb install` will reject it. Install the original APK in Part 10; keep the filtered copy for jadx, `dexdump` and `aapt2`. Check any APK before trusting it with `apksigner verify --print-certs <file>`. (If you do need to install a modified build, re-sign it with `apksigner sign --ks` and a throwaway key.)

Two quick sanity checks that cost nothing:

```bash
apkid sample.apk
```

APKiD reports compiler and packer fingerprints. Read the output skeptically: on this sample its two `anti_vm` hits came from `com.mobiroller.core`, which only reads `Build.MANUFACTURER` and `Build.TAGS` to report the device model back to its dashboard — it never compares them to an emulator. A false positive, and one that would have shipped if I had not traced the two source lines. Rule: APKiD tells you where to look, not what is true.

Now the most useful two minutes of the whole triage:

```bash
aapt2 dump badging sample.apk
```

```text
warn: unexpected chunk type 0.
package: name='org.xhar.ejqgm.upjf54' versionCode='1' versionName='1.0' ...
minSdkVersion:'26'
targetSdkVersion:'34'
uses-permission: name='android.permission.REQUEST_INSTALL_PACKAGES'
...
application-label:'Pdf Editor'
application-icon-120:'res/values/bools.xml/////.png'
launchable-activity: name='com.netshield.vpn.service.vpn.LandingShell'
```

Read those last three lines again. The app calls itself *Pdf Editor*, its icon path is `res/values/bools.xml/////.png`, and the activity that starts on launch belongs to the `com.netshield.vpn.service.vpn` namespace — a VPN package that has no business being the entry point of a PDF tool. That is three findings in one command, before opening a single DEX.

`aapt2` succeeds where `apktool` will fail in a moment, because it uses the platform's own parser. Hold on to that asymmetry: it is the proof that the manifest is not damaged, only hostile.

> [!tip]
> Every tool in this guide is free. `aapt2` and `dexdump` ship inside the Android SDK build-tools you already installed; jadx, Ghidra, Frida, mitmproxy and CyberChef are open source. The only thing you write yourself is a parser for a file format that stock tools refuse — and that is the part that teaches you the format.

---

## Part 4 — Step 2: read the manifest without trusting it

### Why the usual tools fail

`apktool`, `jadx`, and androguard all parse attribute *names* to build an XML tree. This sample makes 15 of those names into fragments of markup:

```text
' > </manifest> android:name'
' > </intent-filter> android:name'
```

Every one of the 53 elements gets one extra dummy attribute pointing at one of those strings. The result, rendered as text, is unbalanced:

```xml
<manifest ... attr="0x0" >
  </manifest>
  android:name="0x0" package="org.xhar.ejqgm.upjf54" ...>
```

Any XML parser dies there. Android does not, because `ResXMLTree` matches attributes by the resource ID stored next to the name index. The name is decoration for humans; the ID is the truth.

There is a second trick: a `RES_TABLE` chunk (type `0x0200`, 1348 bytes) injected at offset 6888, which breaks parsers that assume a strict chunk order. Android skips unknown chunks; strict parsers do not.

![The poisoned string pool, and why the runtime ignores it](/images/pdf-reader-vendetta/06-axml-poisoning.png "Figure 3 — One attribute name is a lie in every element; the resource id next to it is not.")

### The parser

About a hundred lines of `struct` and no dependencies. The important parts: walk chunks, read the string pool, keep the resource map, then for each start element read each attribute's `(ns, name, raw, type, data)` and its `res_id`.

```python
#!/usr/bin/env python3
# axml.py — print a binary AndroidManifest.xml without trusting attribute names
import struct, sys

def u8len(buf, p):
    """A length in a UTF-8 pool is 1 or 2 bytes; 0x80 marks two."""
    n = buf[p]
    if n & 0x80:
        return ((n & 0x7F) << 8) | buf[p + 1], p + 2
    return n, p + 1

def string_pool(buf, off):
    hsize = struct.unpack_from("<H", buf, off + 2)[0]
    count = struct.unpack_from("<I", buf, off + 8)[0]
    flags = struct.unpack_from("<I", buf, off + 16)[0]
    start = struct.unpack_from("<I", buf, off + 20)[0]
    utf8 = bool(flags & 0x100)
    out, base = [], off + start
    for so in struct.unpack_from("<%dI" % count, buf, off + hsize):
        p = base + so
        if utf8:
            _, p = u8len(buf, p)           # length in UTF-16 units, unused
            n, p = u8len(buf, p)           # length in bytes
            out.append(buf[p:p + n].decode("utf-8", "replace"))
        else:
            n = struct.unpack_from("<H", buf, p)[0]
            p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", buf, p)[0]
                p += 2
            out.append(buf[p:p + n * 2].decode("utf-16-le", "replace"))
    return out

def walk(buf):
    strings, resmap = [], []
    off, end = 8, struct.unpack_from("<I", buf, 4)[0]
    while off + 8 <= end:
        ctype, hsize, csize = struct.unpack_from("<HHI", buf, off)
        if csize == 0:
            break
        if ctype == 0x0001:
            strings = string_pool(buf, off)
        elif ctype == 0x0180:
            resmap = list(struct.unpack_from("<%dI" % ((csize - hsize) // 4), buf, off + hsize))
        elif ctype == 0x0102:
            _, name_i, a_start, a_size, a_count = struct.unpack_from("<IIHHH", buf, off + hsize)
            attrs = []
            for i in range(a_count):
                a = off + hsize + a_start + i * a_size
                ans, aname, araw, _, _, vtype, vdata = struct.unpack_from("<IIIHBBI", buf, a)
                attrs.append({
                    "ns": strings[ans] if ans < len(strings) else "",
                    "name": strings[aname] if aname < len(strings) else "?",
                    "raw": strings[araw] if araw not in (0xFFFFFFFF, -1) and araw < len(strings) else None,
                    "res_id": resmap[aname] if aname < len(resmap) else None,
                    "type": vtype, "data": vdata,
                })
            yield "start", (strings[name_i], attrs)
        elif ctype == 0x0103:
            _, name_i = struct.unpack_from("<II", buf, off + hsize)
            yield "end", strings[name_i]
        off += csize

JUNK = set("<>'\n\r\t")

def render(buf):
    lines, depth, poisoned, noid = [], 0, 0, 0
    for kind, payload in walk(buf):
        if kind == "start":
            tag, attrs = payload
            good = [a for a in attrs if not any(c in a["name"] for c in JUNK)]
            bad = [a for a in attrs if a not in good]
            poisoned += len(bad)
            noid += sum(1 for a in bad if a["res_id"] is None)
            parts = []
            for a in good:
                prefix = "android:" if a["ns"].endswith("/android") else ""
                if a["raw"] is not None:
                    val = a["raw"]
                elif a["type"] == 0x12:
                    val = "true" if a["data"] else "false"
                elif a["type"] == 0x10:
                    val = str(a["data"])
                else:
                    val = "0x%x" % a["data"]
                parts.append('%s%s="%s"' % (prefix, a["name"], val))
            lines.append("%s<%s %s>" % ("  " * depth, tag, " ".join(parts)))
            depth += 1
        else:
            depth -= 1
            lines.append("%s</%s>" % ("  " * depth, payload))
    return "\n".join(lines), poisoned, noid

data = open(sys.argv[1], "rb").read()
text, poisoned, noid = render(data)
print(text)
print("\n# dropped %d injected attribute(s); %d carried no resource ID"
      % (poisoned, noid), file=sys.stderr)
```

Run it against the manifest you pulled out of the APK:

```bash
unzip -p filtered.apk AndroidManifest.xml > AndroidManifest.xml
python3 axml.py AndroidManifest.xml > manifest.txt
```

```text
# dropped 53 injected attribute(s); 53 carried no resource ID
```

53 injected attributes removed, and the file now looks like a manifest. The second number is the more interesting one: every one of the 53 has no entry in the resource map. That is not a coincidence — it is why the platform never acts on them. `ResXMLTree` matches attributes by `res_id`, so an attribute with no ID is invisible to Android no matter what its name string says:

```xml
<manifest android:versionCode="1" android:versionName="1.0"
          android:compileSdkVersion="34" package="org.xhar.ejqgm.upjf54"
          platformBuildVersionCode="34" platformBuildVersionName="14">
  <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34">
  </uses-sdk>
  <uses-permission android:name="android.permission.INTERNET">
  </uses-permission>
  <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES">
  </uses-permission>
```

### The one parsing detail that breaks naive parsers

A string pool has two encodings, and the length prefix is not always one byte.

When `flags & 0x100` is set, the pool is UTF-8 and each string begins with **two** lengths: the character count in UTF-16 units, then the byte count. Each of those is stored in one byte, or two when the high bit of the first byte is set — in which case the value is `((b0 & 0x7F) << 8) | b1`. When the flag is clear, the pool is UTF-16LE and the length counts 16-bit units, with the same high-bit trick.

My first version of all three parsers below advanced the offset correctly but used the raw first byte as the length, so every string longer than 127 bytes came out wrong. The helper that fixes it is four lines:

```python
def u8len(buf, p):
    """A length in a UTF-8 pool is 1 or 2 bytes; 0x80 marks two."""
    n = buf[p]
    if n & 0x80:
        return ((n & 0x7F) << 8) | buf[p + 1], p + 2
    return n, p + 1
```

It matters on this sample, not just in theory. The global string pool in `resources.arsc` is UTF-8, and one value there is 192 bytes:

```text
0x7f080013 play_whats_new_body  'Improved connection reliability across regions. ...
                                    Under-the-hood bug fixes and stability improvements.'
```

With the naive version, that 192-byte value was cut at exactly 128 bytes. Its length is stored as `80 c0`, and the code took the first byte, `0x80`, as the number. One decoy XML in the APK loses a 143-byte string the same way, also at 128 bytes, because its prefix starts with `0x80` as well. The manifest itself uses UTF-16, which is exactly why the bug can survive a test run against the one file you happened to check first.

If your output shows mojibake paths, a truncated string, or no `enql.jpeg`, suspect the pool reader before the sample. `zipinfo` and `aapt2` are not lying to you; your offset arithmetic is.

### How to read the result

Do not scan for "suspicious" names. Ask three questions:

- **What can it install?** `REQUEST_INSTALL_PACKAGES` means it can prompt to install another APK. `QUERY_ALL_PACKAGES` means it can enumerate every app on the device.
- **What does it want to sit on top of?** `BIND_VPN_SERVICE` plus `FOREGROUND_SERVICE` plus `RECEIVE_BOOT_COMPLETED` is a persistence and interception combo that no PDF viewer needs.
- **What runs without the user?** Every exported component and receiver. `BOOT_COMPLETED`, `SmsReceiver`-style names, `PackageInstaller` result receivers, and anything with `android:exported="true"`.

In this sample the list is a verdict by itself: install packages, query all packages, bind VPN, foreground service, boot completed, exact alarms — declared by an app whose only visible function is displaying a PDF error.

The components tell you the shape of the app before you read a line of bytecode: a landing activity, a "connect" activity, an invoice popup, a PDF error page, an install relay, a VPN service, a sideload watcher, an auto-link receiver, a status checker, and a file provider.

---

## Part 5 — Step 3: the resource table, and the paths that lie

`resources.arsc` is a second structure with its own chunk format. The parts you need:

- a **global string pool** at the top
- a **package chunk** with a name, a type-name pool, and a key pool
- one **type chunk** per resource type (`layout`, `drawable`, `string`, …)
- per type, an array of entry offsets and entries of `{key index, value type, value data}`

The classic mistake is trusting the type names. The type list here is `['style', 'color', 'dimen', 'drawable', 'attr', 'integer', 'layout', 'string', 'plurals', '?10', 'xml']` — the app's own `id` resources (`pdfUpdateButton` = `0x7f050071`) sit inside the type whose name says `attr`, and one type name is literally `?10`. Resolve by numeric ID; use names only for display.

The second classic mistake is believing the paths. Here is the dumper output for layouts:

```text
type 7 (layout) entries=13
  0x7f070000 activity_main                      '/classes.dex/ .xml'
  0x7f070001 custom_dialog                      'META-INF/classes.dex.xml'
  0x7f070002 ime_base_split_test_activity       'kotlin/annotation/AndroidManifest.xml.xml'
  0x7f070004 notification_action                'kotlin/coroutines/resources.arsc.xml'
```

Those look like garbage until you ask the right question: *do these paths exist in the archive?*

```bash
unzip -p sample.apk resources.arsc > resources.arsc
python3 arsc.py resources.arsc --type layout
python3 respath.py resources.arsc sample.apk
```

```text
96/96 paths exist in the APK
```

Every path resolves. The layouts are valid binary XML and render correctly on a device. Nothing is corrupted. The names are chosen so that a human scrolling a ZIP listing sees `classes.dex/ .xml` and skips it. That is triage evasion, not breakage.

> [!info]
> Run the path check against the **original** APK, not the filtered one. Filtering removes padding, and a path that used to resolve can look missing. This is exactly the kind of unforced error that turns into a wrong report.

### The two scripts

```python
#!/usr/bin/env python3
# arsc.py — dump resources.arsc (types, keys, values)
import struct, sys

def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]

def u8len(b, p):
    """A length in a UTF-8 pool is 1 or 2 bytes; 0x80 marks two."""
    n = b[p]
    if n & 0x80:
        return ((n & 0x7F) << 8) | b[p + 1], p + 2
    return n, p + 1

def pool(b, off):
    hsize, count = u16(b, off + 2), u32(b, off + 8)
    utf8 = bool(u32(b, off + 16) & 0x100)
    base = off + u32(b, off + 20)
    out = []
    for i in range(count):
        p = base + u32(b, off + hsize + 4 * i)
        if utf8:
            _, p = u8len(b, p)
            n, p = u8len(b, p)
            out.append(b[p:p + n].decode("utf-8", "replace"))
        else:
            n = u16(b, p); p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | u16(b, p); p += 2
            out.append(b[p:p + n * 2].decode("utf-16-le", "replace"))
    return out

b = open(sys.argv[1], "rb").read()
only = sys.argv[sys.argv.index("--type") + 1] if "--type" in sys.argv else None

gpool = pkg = None
off = u16(b, 2)
while off + 8 <= len(b):
    t, size = u16(b, off), u32(b, off + 4)
    if not size: break
    if t == 0x0001 and gpool is None: gpool = pool(b, off)
    elif t == 0x0200: pkg = off; break
    off += size

name = b[pkg + 12:pkg + 268].decode("utf-16-le", "replace").split("\x00")[0]
tnames = pool(b, pkg + u32(b, pkg + 268))
keys = pool(b, pkg + u32(b, pkg + 276))
print("package=%s types=%s keys=%d" % (name, tnames, len(keys)))

o = pkg + u16(b, pkg + 2)
while o < pkg + u32(b, pkg + 4) and o + 8 <= len(b):
    t, size = u16(b, o), u32(b, o + 4)
    if not size: break
    if t == 0x0201:
        tid, count, start = b[o + 8], u32(b, o + 12), u32(b, o + 16)
        tname = tnames[tid - 1] if 0 < tid <= len(tnames) else "?%d" % tid
        if only is None or only == tname:
            print("type %d (%s) entries=%d" % (tid, tname, count))
            base = o + start
            for i, eo in enumerate(struct.unpack_from("<%dI" % count, b, o + u16(b, o + 2))):
                if eo == 0xFFFFFFFF: continue
                ep = base + eo
                key, dtype, data = keys[u32(b, ep + 4)], b[ep + 11], u32(b, ep + 12)
                val = repr(gpool[data]) if dtype == 0x03 and data < len(gpool) else "0x%08x" % data
                print("  0x7f%02x%04x %-36s %s" % (tid, i, key, val))
    o += size
```

```python
#!/usr/bin/env python3
# respath.py — do the file paths in resources.arsc exist in the APK?
import struct, sys, zipfile

def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]

def u8len(b, p):
    """A length in a UTF-8 pool is 1 or 2 bytes; 0x80 marks two."""
    n = b[p]
    if n & 0x80:
        return ((n & 0x7F) << 8) | b[p + 1], p + 2
    return n, p + 1

def pool(b, off):
    hsize, count = u16(b, off + 2), u32(b, off + 8)
    utf8 = bool(u32(b, off + 16) & 0x100)
    base, out = off + u32(b, off + 20), []
    for i in range(count):
        p = base + u32(b, off + hsize + 4 * i)
        if utf8:
            _, p = u8len(b, p)
            n, p = u8len(b, p)
            out.append(b[p:p + n].decode("utf-8", "replace"))
        else:
            n = u16(b, p); p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | u16(b, p); p += 2
            out.append(b[p:p + n * 2].decode("utf-16-le", "replace"))
    return out

b = open(sys.argv[1], "rb").read()
names = set(zipfile.ZipFile(sys.argv[2]).namelist())

strings = pkg = None
off = u16(b, 2)
while off + 8 <= len(b):
    t, size = u16(b, off), u32(b, off + 4)
    if not size: break
    if t == 0x0001 and strings is None: strings = pool(b, off)
    elif t == 0x0200: pkg = off; break
    off += size

tnames = pool(b, pkg + u32(b, pkg + 268))
keys = pool(b, pkg + u32(b, pkg + 276))
found = total = 0
o = pkg + u16(b, pkg + 2)
while o < pkg + u32(b, pkg + 4) and o + 8 <= len(b):
    t, size = u16(b, o), u32(b, o + 4)
    if not size: break
    if t == 0x0201:
        tid, count, start = b[o + 8], u32(b, o + 12), u32(b, o + 16)
        tname = tnames[tid - 1] if 0 < tid <= len(tnames) else "?%d" % tid
        for i, eo in enumerate(struct.unpack_from("<%dI" % count, b, o + u16(b, o + 2))):
            if eo == 0xFFFFFFFF: continue
            ep = start + o + eo
            if b[ep + 11] != 0x03: continue
            data = u32(b, ep + 12)
            if data >= len(strings): continue
            path = strings[data]
            if not path.endswith((".xml", ".png", ".jpg", ".webp")): continue
            total += 1
            ok = path in names
            found += ok
            print("%s %-8s %-38s %s" % ("OK  " if ok else "MISS", tname,
                  keys[u32(b, ep + 4)][:38], path))
    o += size
print("\n%d/%d paths exist in the APK" % (found, total))
```

The only difference between "96/96" and "44/96" is which APK you pass: the same script, a different input, the opposite conclusion. Keep a note of it — that is how a clean finding turns into a wrong report.

---

## Part 6 — Step 4: DEX, and the decompiler that lies

```bash
jadx --no-res -d jadx_out filtered.apk
```

`--no-res` skips resources, which are not your problem here. Point your editor at `jadx_out/sources` and answer three questions:

- which class is the `Application`?
- what does it load, and from where?
- what runs before the first activity is visible?

On this sample the `Application` is `com.glass.wild.Hmeatoyster`. It holds one asset whose name is random Unicode noise and ends in `enql.jpeg`. That file is RC4 with a two-byte key (`Up`), and what comes out is a ZIP containing exactly one file: a 421,372-byte `classes.dex`.

### The call that hides inside arithmetic noise

The loader itself lives in `c.b.a.a.d(ClassLoader, File, List<File>)`, in a later dex. What it does, in order:

- unlocks hidden APIs (`HiddenApiBypass.addHiddenApiExemptions("L")`)
- collects candidate files: every file in the `app_nest` directory plus the asset list
- for each one, checks the `PK` magic; if it is a ZIP, extracts every `.dex` entry **in memory**; otherwise treats the bytes as a raw DEX
- builds `InMemoryDexClassLoader(buffers, classLoader.getParent())`
- reflectively overwrites the app's `ClassLoader.parent` with that loader, so the manifest-declared stage-1 activities resolve

Nothing is written to disk. That is the whole trick, and it is roughly thirty lines.

Finding the caller is the hard part. `Hmeatoyster.attachBaseContext` is 408 instructions, and the counts inside it are not an accident:

```text
93 × iget     86 × const     59 × mul-int
58 × iput     50 × add-int   47 × sub-int
12 × invoke-virtual
```

Almost all of it is arithmetic between fields and float constants that feeds other fields and changes nothing observable. It exists to make a decompiler give up or emit nonsense, and it worked well enough that the first reading of the Java said "no loader call here". The bytecode says otherwise:

```bash
unzip -p filtered.apk classes2.dex > classes2.dex
dexdump -d classes2.dex | grep -B3 -A3 "Lc/b/a/a;.d"
```

```text
0a2054: 5471 8f03        |0304: iget-object v1, v7, Lcom/glass/wild/Hmeatoyster;.r:Landroid/content/Context;
0a2058: 6e10 1a00 0100   |0306: invoke-virtual {v1}, Landroid/content/Context;.getClassLoader:()Ljava/lang/ClassLoader;
0a205e: 0c01             |0309: move-result-object v1
0a2060: 7130 d901 0108   |030a: invoke-static {v1, v0, v8}, Lc/b/a/a;.d:(Ljava/lang/ClassLoader;Ljava/io/File;Ljava/util/List;)V // method@01d9
```

Two details worth copying into your notes. First, `dexdump` prints the reference as `Lc/b/a/a;.d:` — a dot, not `->`. A grep for `Lc/b/a/a;->d` returns nothing and you conclude the call does not exist. Second, the call is at `030a`, near the end of a method that starts with hundreds of instructions of noise, which is exactly why an automated triage pass misses it.

`attachBaseContext` runs before `onCreate` and before any activity, so stage 1 is already loaded by the time the icon is tapped. That is the finding, and it came from four lines of `dexdump`, not from the decompiler.

> [!tip]
> jadx is a convenience, not an oracle. `dexdump` ships with the SDK build-tools; `baksmali` is the other public option; `jadx-gui` can show you smali for a single method.

### Recovering stage 2

The second stage never touches the disk on its own, so you reconstruct it offline:

```python
#!/usr/bin/env python3
# stage2.py — pull the in-memory DEX out of the RC4-wrapped asset
import hashlib, io, sys, zipfile

def rc4(key, data):
    s, j = list(range(256)), 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out, i, j = bytearray(), 0, 0
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(byte ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)

apk = zipfile.ZipFile(sys.argv[1])
for name in apk.namelist():
    if not name.endswith("enql.jpeg"):
        continue
    blob = rc4(b"Up", apk.read(name))
    if not blob.startswith(b"PK"):
        continue
    print("asset      :", name)
    print("decrypted  :", len(blob), hashlib.sha256(blob).hexdigest()[:16])
    with zipfile.ZipFile(io.BytesIO(blob)) as nested:
        print("nested zip :", nested.namelist())
        dex = nested.read("classes.dex")
    open(sys.argv[2] + "/classes.dex", "wb").write(dex)
    print("classes.dex:", len(dex), hashlib.sha256(dex).hexdigest())
```

```bash
mkdir -p stage2 && python3 stage2.py sample.apk stage2
```

```text
asset      : assets/Ы¦pfЫ–…/enql.jpeg
decrypted  : 191410 174f75ea39ec4d62
nested zip : ['classes.dex']
classes.dex: 421372 08384eed473cfa34ea72f398f4684869478f37c5011dbeb0c0d1e1785080c1ba
```

The asset name is random Unicode noise, and the only way to find it is to look for the `.jpeg` suffix and try the key. Two hashes to keep: the decrypted archive and the extracted DEX. The DEX hash is what you cite when you say "stage 2".

```bash
jadx --no-res -d jadx_stage2 stage2/classes.dex
```

503 classes, and the real dropper: `com.netshield.vpn.service.vpn`.

---

## Part 7 — Step 5: the native library and the key

The dropper's config is encrypted with a key that comes from native code:

```java
static { System.loadLibrary("nsk"); }
native byte[] nativeKey();
```

Start with symbols, not a disassembler:

```bash
unzip filtered.apk 'lib/*'
readelf -Ws lib/x86_64/libnsk.so | grep Java_
```

```text
     5: 00000000000006f0   285 FUNC    GLOBAL DEFAULT   13 Java_com_netshield_vpn_service_vpn_KeyRing_nativeKey
```

One JNI export. No registration table, no obfuscation. The library also ships for `arm64-v8a`, `armeabi-v7a`, and `x86`, all with the same layout.

Now look at what the function reads:

```bash
objdump -d --no-show-raw-insn lib/x86_64/libnsk.so | sed -n '/nativeKey/,/ret/p' | head -30
objdump -s -j .rodata lib/x86_64/libnsk.so | head -20
```

You will see two 16-byte blocks at `0x530` and `0x540`, and the loads come from `0x540` first. That is the trap: reading `.rodata` linearly assembles the wrong key, and the resulting AES-GCM tag failure looks exactly like "wrong key".

### Confirm with Ghidra

Save this as `KeyRefs.java` and run it headless:

```java
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;

public class KeyRefs extends GhidraScript {
    public void run() throws Exception {
        Address base = currentProgram.getImageBase();
        for (long off : new long[]{0x530, 0x540}) {
            Address a = base.add(off);
            println("AT " + a + " = " + hex(getBytes(a, 16)));
            for (Reference r : getReferencesTo(a)) {
                Function f = getFunctionContaining(r.getFromAddress());
                println("  from " + r.getFromAddress() + " in " + (f == null ? "?" : f.getName()));
            }
        }
    }
    String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }
}
```

```bash
$GHIDRA/support/analyzeHeadless /tmp/ghidra_proj nsk \
  -import lib/x86_64/libnsk.so \
  -scriptPath . -postScript KeyRefs.java -deleteProject
```

```text
AT 00100530 = 5e01c49d...5d9d48da   (16 bytes, truncated here)
AT 00100540 = 13c64d45...3fb80b79   (16 bytes, truncated here)
  from 00100713 in Java_com_netshield_vpn_service_vpn_KeyRing_nativeKey
  from 00100708 in Java_com_netshield_vpn_service_vpn_KeyRing_nativeKey
```

Two reads, both inside the JNI function. The section header also references `0x530`; that reference is noise, and telling them apart is the point of scripting it. (The bytes are elided in this post — the point is the two source addresses and which one comes first, not the secret.)

![The two halves and the order they are read](/images/pdf-reader-vendetta/08-native-key-layout.png "Figure 4 — Address order and read order are not the same thing.")

The key is the two halves in read order: `0x540` then `0x530`. Thirty-two bytes is AES-256. Assemble it without a disassembler:

```bash
od -An -tx1 -j 0x540 -N 16 lib/x86_64/libnsk.so | tr -d ' \n' > key.hex
od -An -tx1 -j 0x530 -N 16 lib/x86_64/libnsk.so | tr -d ' \n' >> key.hex
wc -c key.hex        # 64 characters = 32 bytes
```

If you concatenate them in address order instead, you get a perfectly valid 64-character hex string and an AES-GCM tag failure. Keep `key.hex` for the next step — and keep it out of your screenshots.

---

## Part 8 — Step 6: decrypt the config, offline

Twelve encrypted strings in `j/f0.java` (`f531c` through `f542n`) hold the entire configuration: base URL, the five endpoint paths, the query parameter names, the ZIP password, the entry name, and the two preference file names. The format is 12-byte IV, then ciphertext, then the 16-byte GCM tag — which is why a wrong key fails loudly instead of returning garbage.

```python
#!/usr/bin/env python3
# decrypt_blobs.py — try a key against every hex/base64 blob in a file
import base64, re, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

key = bytes.fromhex(open(sys.argv[2]).read().strip())
text = open(sys.argv[1], "r", errors="ignore").read()

def candidates(s):
    for m in re.findall(r'"([A-Za-z0-9+/=]{40,})"', s):
        yield "b64", m
    for m in re.findall(r'"([0-9a-fA-F]{64,})"', s):
        yield "hex", m

aes = AESGCM(key)
for kind, value in candidates(text):
    try:
        blob = base64.b64decode(value) if kind == "b64" else bytes.fromhex(value)
        pt = aes.decrypt(blob[:12], blob[12:], None)
        print("OK", kind, pt[:120])
    except Exception:
        pass
```

Practice this on the strings you extracted from the stage-2 sources; the output is JSON with the base URL, endpoint paths, ZIP password, ZIP entry name, and preference file names.

Three rules for this step:

- **Never** let the sample fetch its config for you. Decrypting offline is the difference between analysis and interaction.
- Check the IV length before doubting the key. 12 bytes is standard, 16 is a variant.
- If the tag fails, the order or the key is wrong. Do not "try variations" for an hour; go back to the loads.

---

## Part 9 — Step 7: rebuild the protocol and fake the server

The endpoint strings mean nothing until you read the call sites. Reading them in order gives you the state machine:

- `GET /cfg` returns a base64 blob that re-keys the client at runtime
- `GET /prepare?uid=` returns a ticket (`request_id`)
- `GET /status/<id>?uid=` is polled until it returns `"status": "ready"`; the interval in my run was about one request every 1.5 seconds
- `GET /fetch?uid=&request_id=` returns the encrypted ZIP
- `GET /server_status` is a health probe

Plus two details that only exist in code: a fixed `User-Agent: ns/1`, and a ZIP with a single entry, `data.dat`.

![Sequence of the C2 protocol, reconstructed from the client](/images/pdf-reader-vendetta/07-c2-protocol.png "Figure 5 — The loop is the part worth rebuilding: it is where a fake server either works or hangs forever.")

### The fake controller

```python
#!/usr/bin/env python3
# fake_c2.py — answers the real protocol, serves a harmless APK
import base64, json, os, sys, time, uuid
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

KEY = bytes.fromhex(os.environ["AES_KEY"])     # the key you extracted
PAYLOAD = sys.argv[1]                           # a ZIP with entry data.dat
PW = os.environ.get("PAYLOAD_PW", "infected")
PENDING = int(os.environ.get("PENDING_POLLS", "0"))   # demo only; 0 = ready at once

REAL_HOST = os.environ["REAL_C2_HOST"]          # the origin from your decrypted config
REAL_PORT = int(os.environ.get("REAL_C2_PORT", "5001"))
BASE = f"http://{REAL_HOST}:{REAL_PORT}"

TICKETS = {}                                    # rid -> {uid, polls}

def seal(obj):
    iv = os.urandom(12)
    return base64.b64encode(iv + AESGCM(KEY).encrypt(iv, json.dumps(obj).encode(), None)).decode()

class H(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj).encode())

    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query)
        print(u.path, q, self.headers.get("User-Agent"), flush=True)

        if u.path == "/server_status":
            return self._json(200, {"ok": True})
        if u.path == "/cfg":
            return self._json(200, {"blob": seal({
                "base": BASE, "p_health": "/server_status",
                "p_prepare": "/prepare", "p_status": "/status/", "p_fetch": "/fetch",
                "q_uid": "uid", "q_reqid": "request_id",
                "zip_pw": PW, "zip_entry": "data.dat",
                "t_cfg": "vendetta_pro_cfg", "t_log": "vendetta_pro_logs",
                "issued_at": int(time.time()), "ttl_s": 3600})})
        if u.path == "/prepare":
            uid = (q.get("uid") or [""])[0]
            if not uid:
                return self._json(400, {"error": "missing uid"})
            rid = uuid.uuid4().hex
            TICKETS[rid] = {"uid": uid, "polls": 0}
            return self._json(200, {"request_id": rid})
        if u.path.startswith("/status/"):
            rid = u.path.rsplit("/", 1)[1]
            t = TICKETS.get(rid)
            if not t or t["uid"] != (q.get("uid") or [""])[0]:
                return self._json(404, {"error": "unknown ticket"})
            t["polls"] += 1
            ready = t["polls"] > PENDING
            print(f"[{rid}] poll {t['polls']} -> {'ready' if ready else 'pending'}", flush=True)
            return self._json(200, {"status": "ready" if ready else "pending"})
        if u.path == "/fetch":
            rid = (q.get("request_id") or [""])[0]
            t = TICKETS.get(rid)
            if not t or t["uid"] != (q.get("uid") or [""])[0]:
                return self._json(404, {"error": "unknown ticket"})
            if t["polls"] <= PENDING:
                return self._json(409, {"error": "not ready"})
            return self._send(200, open(PAYLOAD, "rb").read(), "application/octet-stream")
        self._json(404, {"error": "not found"})

ThreadingHTTPServer(("127.0.0.1", 5001), H).serve_forever()
```

The ticket check is not a security feature — this server only talks to your emulator — but it keeps the lab honest: a wrong `request_id` returns 404 and an early `/fetch` returns 409, so the client's own error handling is exercised instead of being masked by a server that answers everything.

`PENDING_POLLS` exists so you can watch the loop on purpose. The default of `0` means the first `/status` is already ready — which is also what the recorded run did **after** the harness bug described below was fixed.

Test the controller before you involve the sample. Start it with `PENDING_POLLS=2` for this check:

```bash
RID=$(curl -s 'http://127.0.0.1:5001/prepare?uid=ADB-WAN-APP' | jq -r .request_id)
curl -s -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:5001/status/$RID?uid=other"
curl -s -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:5001/fetch?uid=ADB-WAN-APP&request_id=$RID"
for i in 1 2 3; do curl -s "http://127.0.0.1:5001/status/$RID?uid=ADB-WAN-APP"; echo; done
```

That prints `404`, `409`, then `pending`, `pending`, `ready` — the exact states above, without a single packet leaving the host. If your server does not produce that sequence, the emulator will not produce anything useful either.

`jq` is the only extra utility here; `python3 -c` works as a substitute if you would rather not install it.

### Build the payload ZIP and start the server

The client does not hardcode the archive password: it reads `zip_pw` out of the config it just decrypted, then opens the download with it. That means the fake server can supply a password of your choosing — you do not need the operator's. Pick one, use it in both places, and keep the real value out of your notes:

```bash
export REAL_C2_HOST='<the C2 host from your decrypted config>'
export REAL_C2_PORT=5001
export AES_KEY=$(cat key.hex)         # the native key, from Part 7
export PAYLOAD_PW='infected'          # any value; it only has to match
cp /path/to/harmless.apk data.dat
7z a -tzip -p"$PAYLOAD_PW" payload.zip data.dat
python3 fake_c2.py payload.zip
```

Use a harmless APK as `data.dat` — never the malware's real second stage. The server now hands out the protocol fields, the archive password, and a ciphertext sealed with the real key, so the client accepts it exactly like the live controller's.

`base` deserves a warning. The client writes the value from `/cfg` into its preferences and builds every later request from it, so `base` must be the same origin your proxy rule matches. Pointing it at `10.0.2.2` — the emulator's alias for the host — looks convenient and breaks the chain: the addon sees a host it was not told to map and kills the request. The recorded run used the real origin, and the listing above follows it.

Two things to notice. The config blob is encrypted with the key you extracted, so the app accepts it exactly like the real one. And the status key must be `status` — my first fake server returned `{"state": "ready"}` and the app kept polling. That was a harness bug, not malware behaviour, and it is the single most common way people misread a dropper.

### The proxy rule

```python
# mitm_addon.py — rewrite the C2, kill everything else
import os
from mitmproxy import http

# The origin from your decrypted config. The findings post prints it defanged.
REAL = (os.environ["REAL_C2_HOST"], int(os.environ.get("REAL_C2_PORT", "5001")))
LOCAL = ("127.0.0.1", 5001)       # your fake controller

def request(flow: http.HTTPFlow) -> None:
    if (flow.request.pretty_host, flow.request.port) == REAL:
        flow.request.host, flow.request.port = LOCAL
        flow.request.scheme = "http"
        return
    flow.kill()
```

```bash
mitmdump -s mitm_addon.py --listen-host 0.0.0.0 --listen-port 8081
```

Default-deny matters more than logging here. A proxy that forwards "just this once" is not a lab.

---

## Part 10 — Step 8: run it where it cannot call home

```bash
emulator -avd lab34 -no-window -no-audio -no-boot-anim \
         -gpu swiftshader_indirect -no-snapshot -no-metrics -port 5554 &
adb wait-for-device
adb install -r -g sample.apk     # original, not filtered.apk — see the warning above
```

Root the emulator (Google APIs images allow it), then enforce the block *before* launching the app. Use a dedicated chain per address family: repeated runs then replace the policy instead of stacking rules, and each rule's position is explicit.

```bash
adb root

# IPv4: loopback, the host proxy port, the emulator DNS. Reject the rest.
adb shell '
iptables -D OUTPUT -j LAB_OUT 2>/dev/null
iptables -F LAB_OUT 2>/dev/null; iptables -X LAB_OUT 2>/dev/null
iptables -N LAB_OUT
iptables -A LAB_OUT -o lo -j ACCEPT
iptables -A LAB_OUT -d 10.0.2.2 -p tcp --dport 8081 -j ACCEPT
iptables -A LAB_OUT -d 10.0.2.3 -p udp --dport 53 -j ACCEPT
iptables -A LAB_OUT -d 10.0.2.3 -p tcp --dport 53 -j ACCEPT
iptables -A LAB_OUT -j REJECT
iptables -I OUTPUT 1 -j LAB_OUT
'

# IPv6: nothing outside loopback is needed.
adb shell '
ip6tables -D OUTPUT -j LAB6_OUT 2>/dev/null
ip6tables -F LAB6_OUT 2>/dev/null; ip6tables -X LAB6_OUT 2>/dev/null
ip6tables -N LAB6_OUT
ip6tables -A LAB6_OUT -o lo -j ACCEPT
ip6tables -A LAB6_OUT -j REJECT
ip6tables -I OUTPUT 1 -j LAB6_OUT
'

adb shell 'settings put global http_proxy 10.0.2.2:8081'
```

The IPv4 chain allows exactly one host service — the proxy on 8081 — not the whole `10.0.2.2` address. Allowing the address would also expose every other listener on your host, which is a door you do not need open. DNS is optional: with a system HTTP proxy the guest rarely resolves names itself, so drop those two rules if your run does not need them.

IPv6 is not optional. `iptables` only manages IPv4; `ip6tables` is a separate rule set, and an image with an IPv6 default route can leave your lab by a path your IPv4 rules never see. In the recorded run I had not added the IPv6 chain: the image had a default IPv6 route via router advertisement, a probe to a public IPv6 address lost 100% of its packets, and `ip6tables -L OUTPUT` was empty. The loss was the image's behaviour, not my rule, which is exactly the kind of accident an isolation claim must not rest on. `ip6tables` is present on the API 34 image (`/system/bin/ip6tables`); if it is missing on yours, change images rather than assume the guest has no IPv6.

Verify the rules, not the ping:

```bash
adb shell 'iptables -vnL LAB_OUT; ip6tables -vnL LAB6_OUT'
adb shell 'ping -c1 -W2 8.8.8.8; ping6 -c1 -W2 2606:4700:4700::1111'
```

Both probes must fail, and the counters on the `REJECT` rules must increase while they fail. A single failed ping proves one packet was dropped, not that the policy is what you think it is.

Two layers, two jobs. The system proxy is not the security boundary: an app can bypass a proxy, and many samples do exactly that. The egress chains make a direct connection to the real origin impossible — only the proxy port is reachable — and the `mitm_addon.py` default-deny handles anything that still arrives at the proxy. If you find yourself disabling one of the two layers "just to get it working", stop: that is the moment the lab stops being a lab.

### Frida

Push the matching `frida-server` for the emulator ABI and start it. Take the server build from the same release as your `frida-tools` version (`frida --version`), asset name `frida-server-<version>-android-x86_64.xz`, and unpack it:

```bash
adb push frida-server-android-x86_64 /data/local/tmp/frida-server
adb shell 'chmod 755 /data/local/tmp/frida-server'
adb shell 'su 0 /data/local/tmp/frida-server &'
adb forward tcp:27042 tcp:27042
```

A minimal hook for the loader:

```javascript
// hook.js — log the hidden-API bypass and the classloader swap
Java.perform(function () {
    var App = Java.use("com.glass.wild.Hmeatoyster");
    App.onCreate.implementation = function () {
        console.log("[hook] Application.onCreate");
        return this.onCreate();
    };
    var DexCL = Java.use("dalvik.system.InMemoryDexClassLoader");
    DexCL.$init.overload("[Ljava.nio.ByteBuffer;", "java.lang.ClassLoader")
        .implementation = function (bufs, parent) {
            console.log("[hook] InMemoryDexClassLoader, buffers=" + bufs.length);
            return this.$init(bufs, parent);
        };
});
```

Attach by PID. On this build, attaching by package name failed, and Python's `session.create_script` did not expose the `Java` global; the CLI worked:

```bash
frida -H 127.0.0.1:27042 -p $(adb shell pidof org.xhar.ejqgm.upjf54) -l hook.js -q
```

### The click-through

Now launch and do exactly what a victim does: open the app, accept the VPN prompt, wait for the fake "update" sheet, tap it. Watch three streams at once:

```bash
adb logcat -s HMEA:V NsApi:V NsConnect:V NsProv:V
tail -f fake_c2.log
mitmdump -s mitm_addon.py --listen-port 8081
```

What you should see, in order: hidden-API bypass, DEX injection, the config request, the ticket, the polling, the download, and the VPN interface. On this sample the run produced:

```text
HMEA: HAB addHiddenApiExemptions result=true
HMEA: DEX inject OK (2 DEXes via IMCL)
GET /cfg                 ua=ns/1
GET /prepare?uid=ADB-WAN-APP
GET /status/<id>          (85 in run 1, all pending; 1 in run 2)
GET /fetch
```

The first run sent 85 status requests, roughly one every 1.5 seconds, and every one of them was useless: my server answered `{"state":"ready"}` and the client only reads `status`. The run ended when I restarted the server and the client's next request hit a closed listener — the log shows a 502, not a client-side timeout. After I added the key, the next run needed exactly one poll.

So the "86 requests" figure that appears in my notes is 85 plus 1 across two runs. It is not a constant in the sample, and presenting it as one would be describing a harness bug as malware behaviour. That is the sort of number you should always trace back to the log before quoting it.

Then the file landed in `cache/wk/` as `ADB-WAN-APP-<ticket>.pkg`, 20,894 bytes, and its hash matched the payload the fake server served.



### A record you can cite

Two runs produced the chain, and the difference between them is the useful part:

- run 1 — ticket `34940ed5…`, 85 `/status` requests, every one pending, ended by a harness restart (HTTP 502), no download
- run 2 — ticket `c255c1ad…`, one `/status`, then `/fetch` returned 9,966 bytes
- dropped file — `cache/wk/ADB-WAN-APP-c255c1ad….pkg`, 20,894 bytes, SHA-256 `40ad5fff…be9f9d`

Keep the controller log, the proxy log and logcat in one directory, a subdirectory per run. A report that quotes a request count without the log it came from is a rumour with a hash attached.

![The VPN consent dialog, captured in the isolated run](/images/pdf-reader-vendetta/01-vpn-consent.png "Figure 6 — The gate: the flow waits for this dialog, then continues after roughly eight seconds even if the tunnel never comes up.")

![The fake Google Play update sheet over a fake invoice](/images/pdf-reader-vendetta/02-fake-play-update.png "Figure 7 — A fake Play Store sheet rendered inside the app over a fake invoice named invoice10-12-2026.pdf. The victim never leaves the PDF viewer; the Update button is the whole social-engineering step.")

Both screenshots come from the same run as the log above. If your run reaches the second screen and the proxy log stays empty, look upstream: the C2 work starts after the VPN step, and the client only waits about eight seconds for the tunnel before continuing anyway (`j.b0`). A missing tunnel delays the flow; it does not prove the flow is impossible. An empty proxy log is a harness problem first, a malware finding second.

### What that tunnel actually routes

`TunnelService` calls `addAllowedApplication()` for `com.android.vending` and `com.google.android.gms`. That is an **allowlist**: only those packages are routed into the VPN, and every other app — including the dropper — stays on the normal network. The `ConnectivityService` line from the run shows it directly:

```text
Routes: [ 0.0.0.0/0 -> 0.0.0.0 tun0, ::/0 unreachable ]
Uids: <{10128-10128, 10134-10134, 20128-20128, 20134-20134}>
OwnerUid: 10192
```

`10128` is Play Services/GSF, `10134` is the Play Store, and `10192` — the sample — is not in the VPN's UID set. Because the service never reads from the TUN descriptor, only those two packages lose connectivity. The device is not cut off, and the sample's own C2 traffic still reaches your proxy, which is exactly why the run works.

This is a useful habit for any VPN-based sample: read `addAllowedApplication` versus `addDisallowedApplication` before writing the sentence "the malware blocks the victim's traffic". The two calls produce opposite behaviour.

---

## Part 11 — Step 9: find the tampering in the bytecode

`t.a.y(Context, String)` is the method that should open the target app once the payload is in place. On this sample it does not: at offset zero it starts `PdfErrorActivity` and returns. Everything in this part is a **static** finding. The recorded run never produced a successful install — the test payload was already present — so what the run confirms is the screen, not the install.

```text
0000: new-instance v0, Intent
0002: const-class v1, PdfErrorActivity
0004: invoke-direct  Intent.<init>(ctx, PdfErrorActivity)
0007: const/high16 v1, 0x14000000
0009: invoke-virtual Intent.addFlags
000c: invoke-virtual ctx.startActivity
000f: const/4 v0, #int 1
0010: return v0
```

The method returns unconditionally at `0x0010`, and the code that would open the target app starts at `0x0011` with nothing branching to it. That is dead code — compiled, then patched by hand. The inference is direct: a successful install still lands on the fake error page instead of inside the banking app, because the branch that would launch it cannot be reached.

The run agrees about the consequence, not the cause. After `/fetch` and the ZIP decryption, the next activity to appear in logcat was `PdfErrorActivity`, which is exactly what this method starts; the `PackageInstaller` session and its prompt never appeared, because the payload was already installed. So the screen is observed, the install is not, and the two are worth keeping apart in a report.

To find this class of tampering systematically:

- list every `return` and check whether anything branches after it
- check the exception table — a handler can still reach code after a return
- compare the method's size with the decompiled body; a large gap is a hint
- confirm with runtime behaviour if the branch is reachable

`dexdump -d` shows offsets and branch targets; `baksmali` gives you labels, which is easier to eyeball for large methods.

![The fake PDF error page that the patched method always shows](/images/pdf-reader-vendetta/03-pdf-error-update.png "Figure 8 — The user-visible result of the patch: an error page with an Update button, which loops back into the same download flow.")

---

## Part 12 — Step 10: turn artifacts into a report

Keep three labels and use them literally:

- **Fact** — observed in an artifact or a run, with a path, an offset, or a hash.
- **Inference** — follows from facts by a stated argument, but was not observed.
- **Hypothesis** — plausible, untested, labelled as such.

Every claim in the findings post is one of these. The final payload was never in my possession, so overlay, ATS abuse, and OTP theft are inference or hypothesis, not fact.

### Three findings I rejected

- **"The resource table is corrupted."** It is not. All 96 paths resolve and the layouts render. The correct claim is "resource paths are renamed to evade triage".
- **"Anti-VM behaviour detected."** Every APKiD hit traced to a third-party SDK's generic checks, not to the dropper.
- **"The installer is gated behind Accessibility."** The installer branch was never exercised: the test payload was already installed, so the code took the "already installed" path. `dumpsys package` proved it.

Each of these was plausible and each would have shipped in a report if I had not gone back to the artifact.

---

## The scripts, in one place

Everything custom in this guide fits in ten small files. Nothing is hidden in a repo you have to clone:

- `filter_apk.py` — drops zero-filled padding, ~15 lines
- `axml.py` — the manifest parser, ~100 lines
- `arsc.py` — the resource-table dumper, ~60 lines
- `respath.py` — the path-existence checker, ~55 lines
- `stage2.py` — RC4 + nested ZIP + DEX extraction, ~50 lines
- `decrypt_blobs.py` — AES-GCM over candidate strings, ~25 lines
- `fake_c2.py` — the controller, ~75 lines
- `mitm_addon.py` — map-or-kill proxy rule, ~12 lines
- `KeyRefs.java` — Ghidra headless script for the native key, ~30 lines
- `hook.js` — Frida hook for `InMemoryDexClassLoader`, ~15 lines

About 400 lines of Python across the first eight, plus two files in other languages. The Python dependencies are `cryptography` for AES-GCM and `mitmproxy` for the addon; everything else is the standard library. The reason the scripts are short is that the format knowledge is the work; once you know the offsets, the code is mechanical.

---


## Where this leaves you

You now have the full chain: a filtered APK, a readable manifest, a resource map with its lies exposed, the in-memory stage, the key, the config, the protocol, and a run that proves the protocol executes. That is the same evidence the findings post summarizes.

If something here does not reproduce on your sample, the difference is usually one of three things: a different build, a harness bug of yours, or a step you skipped because a tool "looked like it worked". The last one is the expensive one.
