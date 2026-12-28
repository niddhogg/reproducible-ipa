# Reproducible IPA

**Verify iPhone apps against their source. No jailbreak. No decryption.**

Website: **[reproducible-ipa.com](https://reproducible-ipa.com)**

Reproducible builds for iPhone, Apple Watch and Mac: one command checks that the app in the App Store is exactly the
build its published source produces.

```
$ ./reproducible-ipa Firefox.ipa my-firefox-build.ipa --prebuilt survey.json
...
MATCH: the App Store copy is the reference build 162.0 (81547) (build my-firefox-build.ipa)
       except only the differences RULES allow.
```

**The problem: you can read the code, you can't check the app.** Many iPhone apps publish their source code, but the App
Store copy is encrypted. Comparing the two meant breaking Apple's protection first, which
[Apple's terms](https://www.apple.com/legal/internet-services/itunes/us/terms.html) forbid.

**The solution: now you can check it, without breaking anything.** Apple's own signature holds the hash of every page of
code before encryption. Every page is compared with it. One command, any computer.

Contents: [Five apps](#five-apps-five-stories) · [How it works](#how-it-works) · [Check it yourself](#check-it-yourself) ·
[Can Apple's hash be trusted?](#can-apples-hash-be-trusted) · [What a MATCH proves](#what-a-match-proves) ·
[For developers](#for-developers-make-your-app-cheap-to-check) · [Open questions](#open-questions)

## Five apps, five stories

Each of these apps publishes its source, and each tells a different story about checking its iPhone and Apple Watch build.
A check was possible, but only the hard way: decrypt the App Store copy first, on a jailbroken phone or with a
key-recovery tool, against Apple's terms, and sometimes with parts left out.

| App | Before | Now |
|---|---|---|
| <img src="docs/img/telegram.png" width="44" alt=""><br>**Telegram** 13.5 + Apple Watch | An official guide, but only through a jailbroken phone. Its own example of success lists the Watch app and five extensions as "can't be checked currently". | **MATCH WITH CLOSED LIBRARIES.** All 16 executables match, the Watch app included. Its prebuilt TDLib and the Rust standard library inside rebuilt from source too. One closed library, Google reCAPTCHA, is byte for byte Google's official release. [Recipe](https://github.com/niddhogg/reproducible-telegram-ios) |
| <img src="docs/img/signal.png" width="44" alt=""><br>**Signal** 8.40 | No official guide for the iPhone app. A community project does check it, starting from decrypted App Store copies. | **MATCH.** All 21 executables. The four libraries Signal ships prebuilt (libsignal, RingRTC, WebRTC, MobileCoin), rebuilt from source too. |
| <img src="docs/img/bitwarden.png" width="44" alt=""><br>**Bitwarden** 2026.11.0 + Apple Watch | No reproducible-build guide for the iPhone app, and no community check. It does build on public CI and publish the IPA it uploads to Apple. | **MATCH.** All 13 executables, the Watch app included. Its Rust SDK rebuilt from source too. |
| <img src="docs/img/firefox.png" width="44" alt=""><br>**Firefox** 162.0 | No reproducible-build guide for the iPhone app, and no community check. Mozilla does keep the IPA it uploads to Apple public. | **MATCH.** All 21 executables. The libraries it takes ready-made (Mozilla's Rust components, Glean, Sentry) rebuilt from source too. |
| <img src="docs/img/metamask.png" width="44" alt=""><br>**MetaMask** 8.23.0 | No guide for the iPhone app. [WalletScrutiny](https://walletscrutiny.com/iphone/io.metamask.MetaMask/), the project that checks wallets against their source, says it plainly: "Several years passed. Nobody could reproduce any iPhone app." | **MATCH WITH CLOSED LIBRARIES.** All 9 executables and the JavaScript match, and its open prebuilt libraries were rebuilt from source too. Three closed SDKs inside cannot be rebuilt: Braze, Veriff, Sumsub; each is the vendor's official release. |

Telegram for Mac 13.3.0 matched too, both [from the Mac App Store](https://github.com/niddhogg/reproducible-telegram-macos-appstore) and
[from Telegram's site](https://github.com/niddhogg/reproducible-telegram-macos-direct), with one reservation: six of its core files are not in the public
source, so we reconstructed them. That check is older than the one of prebuilt libraries: the code matches, the libraries
inside were not surveyed, so today's tool says `INCOMPLETE` for it. The recipes for the other four iPhone apps are being prepared.
Sources for "before" read 2026-12-10 to 2026-12-13; corrections welcome.

**One number in the source, and the check fails.** A check that never fails proves nothing. So we changed one number in
Telegram for iPhone's source, in a framework the App Store encrypts (`granularity * 1.1` to `1.2` in SwiftSignalKit), rebuilt,
and checked the real App Store copy against it: **NO MATCH**, an encrypted page no longer matches Apple's hash. The same
rebuild without the change matched. [Outputs](examples/telegram-ios-13.5/controls)

On Telegram for Mac two more planted changes, one word and one line, gave NO MATCH too.
[Outputs](examples/telegram-macos-13.3.0/controls)

## How it works

**The code is public, the build is the developer's word.** Anyone can read published source, but nobody installs it: people
install a binary from the App Store, and nothing ties that binary to the source. A developer under pressure, an insider or
a compromised build server could ship something else, and readers of the code would never know. The way to find out is to
rebuild the app from the source and compare.

<p align="center"><img src="docs/img/problem.svg" alt="Published source, the developer&#39;s build, the App Store, your device. Is the app in the App Store built from that source?"></p>

**Why it was so hard.** The copy people install has its code encrypted with Apple's FairPlay; a build from source is plain.
Encrypted and plain bytes cannot be compared.

<p align="center"><img src="docs/img/no-comparison.svg" width="420" alt="Encrypted pages of the App Store copy and plain pages of a build from source: no comparison"></p>

**The answer was already in Apple's signature.** Every App Store executable carries Apple's signature, and inside it a
table of hashes, one per 4 KB page. Next to it, since version 0x20500 of that structure (the CodeDirectory), there is a
**second** table: the SHA-256 of every page **before** encryption. So a build from source can be compared page by page:
plain pages byte for byte, encrypted pages by that hash. Nothing is decrypted.

<p align="center"><img src="docs/img/how-it-works.svg" alt="Apple&#39;s signature holds two tables: hashes of the encrypted pages and hashes of the same pages before encryption. The hashes of a build from source equal the second one: MATCH"></p>

The values in the picture are illustrative.

The tool, in pure Python:

1. verifies Apple's signature itself, up to the pinned Apple Root CA, and that it covers the table;
2. compares every page of code and the entitlements, then, as a bonus, the resources (below);
3. allows only a closed list of differences the App Store or Xcode makes, each by a fixed rule (`./reproducible-ipa --rules`).
   Anything else is `NO MATCH`, with every reason.

Details and every rule: [docs/how-it-works.md](docs/how-it-works.md).

### What matters most: the code

| | What | How it is checked | Weight |
|---|---|---|---|
| 1 | **Code**: every page of every executable, the Watch app included | by the hashes in Apple's signature | **The main check.** This is what the tool is for |
| 2 | **Other files**: texts, settings, data | byte for byte | A bonus. Apple's page hashes do not cover these files |
| 3 | **Images and asset catalogs** (`.car`) | by content, some within a tolerance (rules 6, 13 to 15) | A bonus, **experimental** |

**Why images are experimental.** Xcode draws some of them anew on every build, and another Mac draws them slightly
differently. The tool has to read Apple's undocumented image formats and judge whether a difference is only that. These
rules are new and were measured on few apps, so they can be wrong either way: refuse a harmless image, or miss a faint
change. An image is not code. A `NO MATCH` whose only reasons are images says nothing against the code: the output lists
every executable on its own.

**One exception: code shipped as a file.** React Native apps such as MetaMask keep their JavaScript in an ordinary file
(`main.jsbundle`). There the byte-for-byte comparison of row 2 is part of the main check, not a bonus.

| | Decrypting the copy (the old way) | Reproducible IPA |
|---|---|---|
| You need | a jailbroken phone, or a Mac and a decryption tool | any computer with Python; an Apple Account for downloading |
| DRM and the phone | removes Apple's encryption, against Apple's terms; a jailbreak weakens the phone | nothing decrypted, the phone untouched |
| What is compared | the decrypted files; Telegram's guide lists its extensions and Watch app as not checked | every file byte for byte, every code page by Apple's signed hashes, asset catalogs by content |
| Platforms | iPhone | iPhone, Apple Watch, Mac App Store, Mac apps from the developer's site |
| Apple Watch apps | left unchecked (Telegram's guide) | checked, inside the iPhone app, both architectures |
| The copy on your own phone | yes, if the phone is jailbroken; tools without a jailbreak work on a downloaded copy | no: the copy the App Store serves. On a Mac, yes: the iPhone app you installed |

We found no earlier check against source without decryption, no checked Apple Watch app, and no Mac App Store app checked
byte for byte. "Not found" is not "never
done"; corrections welcome. The community check of Signal
([commandersaki/signal-ios-build-verification](https://github.com/commandersaki/signal-ios-build-verification)) is a good
model for planted changes and cross-checks with Apple's tools; we adopted both.

## Check it yourself

Python 3.8 or newer, standard library only; a check only reads its inputs and
never goes online, unless you ask for a signature (`--signed-by`). Tested on macOS and Linux, not yet on Windows.

```
git clone https://github.com/niddhogg/reproducible-ipa && cd reproducible-ipa

# the App Store copy of Telegram 13.5 against your own build from source (and its survey of prebuilt code)
./reproducible-ipa Telegram.ipa my-build.ipa --prebuilt survey.json

# no time to rebuild: against our published manifest
./reproducible-ipa Telegram.ipa examples/telegram-ios-13.5/manifest.json

# the iPhone app installed on your Mac, or the developer's own .ipa (a GitHub release)
./reproducible-ipa /Applications/NAME.app my-build.ipa
./reproducible-ipa Bitwarden.ipa my-build.ipa
```

One command, always: no flags to know about images or signing. `--strict` is the only switch you may want.

- **First argument, the copy to check:** an `.ipa`, or an app installed on your Mac. The developer's own `.ipa` (signed by
  them, not encrypted, e.g. attached to a GitHub release) is compared byte for byte, and the result says it was signed by
  the developer's team, not by Apple.
- **Second argument, the reference:** your build from source (`.ipa` or `.app`), or a published manifest (`.json`).
- **Your build's signature does not matter.** Not signed at all (`CODE_SIGNING_ALLOWED=NO`): compared as codesign would
  lay it out, nothing to sign by hand; the note says its entitlements were not checked (an unsigned build has none).
  To check them too, give the project's files: `--team TEAMID --entitlements EXECUTABLE=FILE.entitlements` for each
  executable that has one (apps and extensions without a file may then carry only their app and team identifiers), and
  `--build-setting NAME=VALUE` for each build setting the files use, like `$(BASE_BUNDLE_ID)`.
  Signed ad hoc, for development, or by another team: it passes, with the differences the profile makes named in a note.
  `--strict` allows none of the differences a note explains.
- **Prebuilt code:** libraries the build takes ready-made instead of compiling. `MATCH` means they were rebuilt from source
  too, at every depth; otherwise the result is `INCOMPLETE` and lists them, or `MATCH WITH CLOSED LIBRARIES` when the only
  ones left are closed code, each checked to be the vendor's official release. A closed library never gives a plain
  `MATCH`, and the tool does not check whether closed code runs in a sandbox. How: [docs/prebuilt-code.md](docs/prebuilt-code.md).
  This holds for a mismatch too: `NO MATCH` is given only when every library is accounted for. Before that the result is
  `INCOMPLETE`, with the differences found so far listed next to the libraries still to rebuild.
- **Exit code:** 0 `MATCH`, 4 `MATCH WITH CLOSED LIBRARIES`, 3 `INCOMPLETE` (nothing differs so far), 1 `NO MATCH` or
  `INCOMPLETE` with differences, 2 the check could not be made.

**Getting the App Store copy is up to you; a check only reads files and never talks to Apple.** Ways we know:
- On an Apple Silicon Mac, install the iPhone app from the Mac App Store ("iPhone & iPad Apps") and give
  `/Applications/NAME.app`. Most code is checked byte for byte there (one page per executable is encrypted), but this
  copy has no Watch app, and many apps are not offered for Mac.
- A Mac app: install it from the Mac App Store.
- The iPhone `.ipa` with its Watch app: third-party downloaders such as [ipatool](https://github.com/majd/ipatool) fetch it
  with your own Apple Account, and can pick an older version. They are not Apple's software, and
  [Apple's terms](https://www.apple.com/legal/internet-services/itunes/us/terms.html) allow access to the store only with
  Apple's; whether to use one is your decision.

**A manifest** is the fingerprint of a build: one JSON file with the hash of every file and every page of code. Build secrets
stay out of it (`--private-plist-key`). Whoever checks against a manifest relies on the one who made it; whoever rebuilds
relies only on Apple.

```
./reproducible-ipa manifest my-build.ipa --prebuilt survey.json -o manifest.json --source "owner/repo@commit"
```

A manifest also carries the survey of prebuilt code and the proofs for it. It can be signed (Sigstore, or a GitHub
attestation from the developer's CI) and checked with `--signed-by`: [docs/prebuilt-code.md](docs/prebuilt-code.md#signed-manifests).

What is inside, in short (Telegram for iPhone 13.5):

```
"version": "13.5", "build": "37946",
"source": "Telegram-iOS release-13.5 (4334a025...)",
"files": {
  "Info.plist": {"sha256": "f7c98d4b...", "size": 6199},
  "Frameworks/TelegramUIFramework.framework/...": {"slices": {"arm64": {"pages": [ 30,235 page hashes ]}}},
  ... 947 files
```

**Quick, or trusting only Apple.** A check against a published manifest takes about a minute, but you rely on whoever made
it. A rebuild with the recipe takes hours and makes your own manifest; then you rely on nobody but Apple.

**The tool checks itself, too:** `python3 tests/test_reproducible_ipa.py` builds and signs a tiny app and attacks it: forged
certificates, hidden slices, doubled archive entries, manifests with gaps. Each attack must end without a `MATCH`.

A release that has no manifest yet: [docs/checking-a-new-release.md](docs/checking-a-new-release.md).

## Can Apple's hash be trusted?

Apple does not describe the pre-encryption table in its developer documentation. Three things establish it:

1. **Apple's own source.** The iOS and macOS kernel
   [declares the field](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/osfmk/kern/cs_blobs.h#L251).
   Apple's code-signing library names it
   ["pre-encrypt hash slots"](https://github.com/apple-oss-distributions/Security/blob/Security-61901.120.67/OSX/libsecurity_codesigning/lib/codedirectory.h#L216)
   and has [a check](https://github.com/apple-oss-distributions/Security/blob/Security-61901.120.67/OSX/libsecurity_codesigning/lib/StaticCode.cpp#L1325)
   that hashes every page and compares it with this table. This tool makes the same comparison.
2. **Over a million pages, no mismatch.** On 100+ popular iPhone apps, 26 of them with an Apple Watch app, Apple's signature
   verifies and the table matches every page that is not encrypted: 1,179,201 of 1,179,201. 22 of these apps are also offered
   on Macs, where almost nothing is encrypted: there the table matched the real code on 564,934 of 564,934 pages.
3. **We played a developer trying to cheat it.** We made a test app, published it on the App Store and in TestFlight, and
   uploaded builds whose table lies about their own code:

| What the developer tried | What Apple did |
|---|---|
| A false table in the main binary | **recomputed** from the uploaded code |
| False tables in frameworks: every page, mixed, two hash tables at once | **recomputed**, already at TestFlight processing, before App Review |
| False tables in the Apple Watch app and its complication | **recomputed** |
| Code outside a proper bundle: at the app root, bare in `Frameworks/`, inside a `.bundle` | **rejected** (ITMS-90171, ITMS-90426, ITMS-90166) |
| No encryption fields, or false ones (already encrypted, empty, shifted) | **rejected** (ITMS-90125, ITMS-90180) |
| One byte changed in an app icon | **rejected** (ITMS-90013): Apple decodes every image |
| A 16 KB page size in the table | cannot be made: `codesign` sets 4 KB for iPhone code, and editing the field breaks Apple's signature |
| Changed resources: `Info.plist` keys, strings, data files | kept as uploaded; this tool compares them byte for byte, so each is a `NO MATCH` |

So a developer cannot put a false hash, or loose code, past Apple. Every attempt and how it was made:
[docs/apple-recomputes.md](docs/apple-recomputes.md).

## What a MATCH proves

**Trust Apple, verify the developer.**

<p align="center"><img src="docs/img/trust.svg" alt="Apple is trusted: it controls the hardware, the operating system and delivery, and could give one person another app or another iOS. The developer is verified: a MATCH shows that the app in the App Store is exactly the build the published source produces."></p>

A MATCH does not say the source is safe (that is an audit), nor anything about the developer's servers, nor about code the
app downloads later, as MetaMask can (the tool names the update mechanisms it finds). It does cover the libraries the app
takes ready-made: a `MATCH` needs each of them rebuilt from source too ([docs/prebuilt-code.md](docs/prebuilt-code.md)). The five results hold for the versions
above; the next release needs its own check.

**One more check, if you have a Mac.** Without a jailbreak, iOS does not let you read an installed app. macOS does: install the
iPhone app on an Apple Silicon Mac, if its developer offers it there (Telegram and Signal do not), and Apple encrypts at most
one 4 KB page per executable. The rest is compared byte for byte, on the copy you installed.

<p align="center"><img src="docs/img/encrypted-share.svg" alt="How much of the code Apple encrypts: iPhone app from the App Store 79.3%, the same app on a Mac 0.01%, Mac app 0%"></p>

First two rows: the same 22 popular apps, 585,315 code pages, 75 of them encrypted on the Mac.

**Why not decrypt anyway.** Decrypting the App Store copy answers the same question by another route: it compares plain bytes
instead of their hashes. Against the developer it adds nothing, and it is no more independent of Apple, whose system does
the decrypting. What is really running on one particular phone is another question: on a current iPhone you have to take its
own iOS's word for it.

**What Apple could add.** Checking the copy on the iPhone itself is something only Apple can open up, and it already has the
pieces:

1. **Show the installed app's code hash.** Apple's signature is chained, so one hash per executable (the CDHash) covers every
   page. iOS checks it at every launch but shows it to no one. If the phone reported it, signed by the device, anyone could
   compare it with a published manifest.
2. **A public log of every App Store build.** An append-only log of each release's code hashes would prove that everyone got
   the same build. Apple already runs one for
   [Private Cloud Compute](https://security.apple.com/documentation/private-cloud-compute/), Google runs one for
   [Pixel firmware](https://developers.google.com/android/binary_transparency/overview).
3. **Source and manifest in the listing.** Let developers name the source commit and the manifest of each release on its App
   Store page, so checking an app takes one click instead of a project like this one.

**If you cannot trust the platform vendor,** you need another platform, for example GrapheneOS on a Pixel, whose hardware
attestation reports the running system to an outside verifier. It still trusts the hardware and its firmware, but its
operating system is open and the same image for everyone.

## For developers: make your app cheap to check

1. Publish the source of each release, every submodule included, no later than the release.
2. Pin every tool, build at a fixed path, no stale caches, set `SOURCE_DATE_EPOCH`, sort whatever a tool writes in hash order.
3. Build twice and compare.
4. Publish a manifest with every release (`reproducible-ipa manifest`).
5. Avoid closed binary SDKs, or say which ones you ship. Ship app icons as finished images where you can.
6. Build with link maps (`LD_GENERATE_MAP_FILE=YES`), publish the survey of prebuilt code, and a recipe for each prebuilt
   library you ship, or build them in the same CI. Sign the manifest in CI (`actions/attest`).

More: [docs/for-developers.md](docs/for-developers.md). What it took for Telegram:
[docs/telegram-findings.md](docs/telegram-findings.md).

## Open questions

- Apple does not document the pre-encryption table and could change it, so the cheating test has to be repeated. It needs no
  App Review: a TestFlight build installed on a Mac is enough.
- Apps that exist only for Apple Watch, without an iPhone app, are not handled yet.
- The image check is experimental. Images a build machine renders differently (icons, pictures made from PDFs) are compared
  within a tolerance (rules 6, 13 to 15): an invisible watermark inside it would pass, and rule 14 can miss detail thinner
  than about 4 to 6 source pixels, such as a line of thin text.

## Repositories

- **reproducible-ipa** (this one): the tool, its docs, the [website](https://reproducible-ipa.com) ([source](docs/index.html))
- **[reproducible-telegram-ios](https://github.com/niddhogg/reproducible-telegram-ios)**: Telegram for iPhone 13.5 with its Apple Watch app, rebuilt from source
- **[reproducible-telegram-macos-appstore](https://github.com/niddhogg/reproducible-telegram-macos-appstore)**, **[reproducible-telegram-macos-direct](https://github.com/niddhogg/reproducible-telegram-macos-direct)**:
  Telegram for Mac 13.3.0, from the Mac App Store and from Telegram's site, rebuilt from source

Built and tested by Volodymyr Duchenchuk; not affiliated with Apple, Telegram, Signal, Mozilla, Bitwarden or MetaMask. App icons
belong to their owners and only name the apps. Corrections and reports welcome. License: MIT, with the exceptions in
[NOTICE](NOTICE).
