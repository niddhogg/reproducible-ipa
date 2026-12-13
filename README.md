# Reproducible IPA

**Check that an iPhone app from the App Store, with its Apple Watch app, is exactly the build its published source
produces. No jailbreak, no decryption, any computer.**

by Volodymyr Duchenchuk

```
./reproducible-ipa org.mozilla.ios.Firefox my-firefox-build.ipa
...
MATCH: the App Store copy is the reference build 162.0 (81547) (build my-firefox-build.ipa)
       except only the differences RULES allow.
```

**The problem: you can read the code, you can't check the app.** Many iPhone apps publish their source code, but the
copy people install is encrypted by the App Store. Comparing the two meant breaking Apple's encryption, on a jailbroken
phone, against [Apple's terms](https://www.apple.com/legal/internet-services/itunes/us/terms.html). So nobody checked.

**The solution: the answer is already in Apple's signature.** Next to the hashes of the encrypted code, Apple's signature
holds the SHA-256 of every 4 KB page *before* encryption. Plain pages are compared byte for byte, encrypted pages by that
hash. Nothing is decrypted. iPhone, Apple Watch and macOS supported (Mac apps are not encrypted, so there every
byte is compared).

## Five iPhone apps, rebuilt from source: all MATCH

| App | Result | What it covers |
|---|---|---|
| Telegram 13.5, with its Apple Watch app | **MATCH** | 16 executables (Watch app: arm64_32 and arm64), 48,980 encrypted pages; the Watch app's TDLib, shipped prebuilt by a third party, rebuilt from its source too |
| Signal 8.40 | **MATCH** | 21 executables; the four libraries Signal ships prebuilt (libsignal, RingRTC, WebRTC, MobileCoin) rebuilt from source too |
| Bitwarden 2026.11.0, with its Apple Watch app | **MATCH** | 13 executables, Watch app and widget in both slices; its Rust SDK rebuilt from source too |
| Firefox 162.0 | **MATCH** | 21 executables; NSS and NSPR taken as Mozilla publishes them (equal to Mozilla's build artifacts) |
| MetaMask 8.23.0 | **MATCH** | 9 executables and the JavaScript bundle; **but** three closed libraries inside (Braze, Veriff, Sumsub) that nobody outside can rebuild, and the app can replace its JavaScript after install (rule 12) |

Every executable compared page by page, every other file byte for byte, asset catalogs by content (rules 6, 13 to 15
explain the few images a build machine renders differently). Recipes: [telegram-ios-repro](../telegram-ios-repro); the
other four are not published yet.

**Does it catch a change?** One number changed in Telegram's source (`granularity * 1.1` to `1.2` in SwiftSignalKit, a
framework the App Store encrypts), rebuilt, checked against the App Store copy: **NO MATCH**, one of its 52 encrypted
pages no longer matches Apple's hash. The same rebuild without the change: **MATCH**.
[examples/telegram-ios-13.5/controls](examples/telegram-ios-13.5/controls)

## Can Apple's hash be trusted?

Apple does not document this table. So we tested it, from three sides:

1. **Apple's own source.** The XNU kernel and Apple's code-signing library declare the field (CodeDirectory version
   0x20500, `preEncryptOffset`, "offset of pre-encrypt hash slots") and compare a page with it exactly as this tool does.
2. **100+ popular iPhone apps, 26 of them with an Apple Watch app.** On all of them Apple's signature verifies to the
   Apple Root CA on every executable, and the table matches every page that is not encrypted: **1,179,201 of 1,179,201**. 22 of them are also
   offered on Apple Silicon Macs, where the copy is plain except at most one page per executable, so there the iPhone
   table can be checked against the real code: **564,934 of 564,934 pages match**, across all architectures.
3. **A developer trying to cheat.** On a test app we published on the App Store and in TestFlight, we uploaded builds
   with a lying table:
   - lying hashes in the main binary: Apple **recomputed** them from the uploaded code (App Store release);
   - lying hashes in frameworks, on every page or mixed, with one or two hash tables: **recomputed**, already at
     TestFlight processing, before review;
   - code outside a proper bundle (a dylib at the app root, a bare dylib in `Frameworks/`, a Mach-O in a `.bundle`):
     **rejected** before the store (ITMS-90171, ITMS-90426, ITMS-90166);
   - lying hashes in the Apple Watch app, both slices, and its complication: **recomputed**;
   - false encryption header fields: **rejected** at validation.

So the developer cannot put a false hash, or loose code, past Apple. What does pass Apple untouched is resources
(`Info.plist` keys, strings, data files), and those the tool compares byte for byte anyway.
Every attempt, how the false table was made, and what Apple did with each: [docs/apple-recomputes.md](docs/apple-recomputes.md).

## How it works

How much the App Store encrypts depends on the copy:

| Copy | Encrypted | Give the tool |
|---|---|---|
| iPhone app downloaded with [ipatool](https://github.com/majd/ipatool) | the code of every executable, frameworks and the Watch app included | the bundle id (downloaded for you) or the `.ipa` |
| iPhone app installed on an Apple Silicon Mac | at most one 4 KB page per executable (the main one, some frameworks and extensions); 92 of 816,668 pages in the 32 copies we measured | `/Applications/NAME.app` (if the developer offers the app on Macs) |

(Mac apps are not encrypted at all; the tool compares them byte for byte too. Telegram for Mac matched that way, from
the Mac App Store and from Telegram's site: [docs/telegram-findings.md](docs/telegram-findings.md).)

The tool verifies Apple's signature itself, in pure Python (chain to the pinned Apple Root CA, the App Store marker, the
RSA signatures, the signed CodeDirectory), compares entitlements, and allows only a closed list of differences the App
Store makes, each by a fixed rule: re-signing fields, `BuildMachineOSBuild`, `LC_UUID`, one random linker choice of GOT
slot, build-time stamps in App Intents files, icons actool renders at build time (pixels within 4/255), images actool
derives from PDFs. Anything else is `NO MATCH`. `./reproducible-ipa --rules` prints the list; details:
[docs/how-it-works.md](docs/how-it-works.md).

## Check it yourself

Python 3.8 or newer, standard library only, read-only on its inputs. macOS and Linux; Windows not tested yet.

```
# the App Store copy against your own build from source
./reproducible-ipa ph.telegra.Telegraph my-build.ipa --version-id 896515099

# against a published manifest instead of a build (a minute, no rebuild)
./reproducible-ipa ph.telegra.Telegraph examples/telegram-ios-13.5/manifest.json --version-id 896515099

# a copy you already have: an .ipa, or the iPhone app installed on your Mac
./reproducible-ipa Telegram.ipa my-build.ipa
./reproducible-ipa /Applications/Telegram.app my-build.ipa
```

The first argument is the App Store copy: a bundle id or App Store id (downloaded with ipatool, which you log in to
with your own Apple Account; `--version-id` picks an older version), an `.ipa`, or an installed app. The second is the
reference: your build from source (`.ipa` or `.app`), or its manifest (`.json`).

**Your build's signature does not matter.** The App Store re-signs everything anyway. A build signed for development, or
by another team, passes, with the differences its profile makes named in a note. An unsigned build has no entitlements
to compare: give the project's files with `--entitlements EXECUTABLE=FILE --team TEAMID`, or the note says they were not
checked. `--strict` turns every note into a failure.

**Manifests.** A manifest is the fingerprint of a build: one JSON file with the SHA-256 of every file and every 4 KB code
page, the entitlements and the asset catalogs' contents. It is what a developer publishes with a release, so users can
check without rebuilding, and it keeps build secrets out (`--private-plist-key` hashes API keys together):

```
./reproducible-ipa manifest my-build.ipa -o manifest.json --source "owner/repo@commit"
```

Three levels of trust: check against a published manifest (you trust whoever built it); rebuild with the recipe and
check against your own build (you trust nobody but Apple); as a developer, publish a manifest with every release.
A release nobody has rebuilt yet: [docs/checking-a-new-release.md](docs/checking-a-new-release.md).

## What a MATCH proves

A MATCH proves that **the developer shipped exactly the build the published source produces.** It does not prove that
the source is safe (that is an audit), anything about the developer's servers, or code the app downloads after install
(rule 12 names the update mechanisms it finds).

Two parties could put code on your phone that is not the published source:

- **The developer:** under pressure, through an insider, or a compromised build server. For a given version the App
  Store serves the one build the developer uploaded, and the check shows whether that build is what the source
  produces. That is where most of the risk is, and it is the part that can be verified.
- **Apple:** it controls the hardware, the system and the delivery, and could give one person a different app or a
  different iOS. Nothing that runs on Apple's hardware rules that out, a decrypted copy on a jailbroken phone included:
  it is read through the same system.

So decryption adds nothing against the developer that the pre-encryption hashes do not already give, and nothing one
could rely on against Apple. This tool takes the position every app on Apple's platforms is in anyway: **trust Apple,
verify the developer.**

**What Apple could add.** Show the installed app's code hash (one CDHash per executable covers every page; iOS checks it
at every launch but shows it to no one); keep a public transparency log of every App Store build, as Apple already does
for [Private Cloud Compute](https://security.apple.com/documentation/private-cloud-compute/); let developers name the
source commit and manifest of each release on its App Store page.

## What is new here

| | This tool | Decrypting the copy (Telegram's guide, the Signal for iOS check, BarbossHack) |
|---|---|---|
| Needs | any computer with Python; an Apple Account for ipatool | a jailbroken phone, or a Mac and a tool that recovers FairPlay keys |
| DRM and the phone | nothing decrypted, the phone untouched | removes Apple's encryption, against Apple's terms |
| What is compared | every file, asset catalogs by content, encrypted pages by Apple's signed hashes | the decrypted files; Telegram's guide leaves its app extensions and Watch app unchecked |
| Apple Watch apps | checked (inside the iPhone app) | not checked in Telegram's guide |

We found no earlier check against source without decryption and no earlier check of an Apple Watch app. "Not found" is
not "never done"; corrections welcome. The Signal for iOS check (commandersaki/signal-ios-build-verification) works
with decrypted copies; its planted-change controls and cross-checks with Apple's tools are a good model, and we adopted
both.

## For developers: make your app cheap to check

1. Publish the source of each release, every submodule included, no later than the release.
2. Pin every tool and build at a fixed path; no stale caches; set `SOURCE_DATE_EPOCH`; sort anything emitted in hash order.
3. Build twice and compare.
4. Publish a manifest per release (`reproducible-ipa manifest`).
5. Ship app icons as finished images where you can; avoid closed binary SDKs, or say which ones you ship.

What it took for Telegram (a core commit missing from GitHub, a compiler that varies run to run, two toolchains):
[docs/telegram-findings.md](docs/telegram-findings.md). More: [docs/for-developers.md](docs/for-developers.md).

## Open questions

- Apple does not document the pre-encryption table and could change it; the developer-cheating test above has to be
  repeated from time to time (it needs no App Review: TestFlight on a Mac is enough).
- Encrypted Apple Watch code is checked only through Apple's hash: Watch apps have no Mac copy to compare with.
- Watch-only apps (no iPhone app) are not handled yet.
- Images a build machine renders differently (icons, PDF-derived bitmaps) are compared within a tolerance (rules 6,
  13 to 15); an invisible watermark inside that tolerance would pass.

## The same story as a web page

[docs/index.html](docs/index.html): one page with diagrams, no external scripts or fonts. GitHub Pages: Settings, Pages,
"Deploy from a branch", branch `main`, folder `/docs`.

## Status

Built and tested by Volodymyr Duchenchuk; not affiliated with Apple, Telegram, Signal, Mozilla, Bitwarden or MetaMask.
Corrections and reports welcome. License: MIT.

## Related repositories

- **reproducible-ipa** (this one): the tool
- **[telegram-ios-repro](../telegram-ios-repro)**: Telegram for iPhone 13.5 with its Apple Watch app, rebuilt from source: MATCH
- **[telegram-macos-appstore-repro](../telegram-macos-appstore-repro)**, **[telegram-macos-direct-repro](../telegram-macos-direct-repro)**:
  Telegram for Mac 13.3.0 (Mac App Store, and Telegram's site), rebuilt from source: MATCH
