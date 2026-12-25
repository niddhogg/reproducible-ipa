# What it took to verify Telegram, and what Telegram could change

We checked Telegram on every Apple platform it ships on: the iPhone app with its Apple Watch app (App Store), and the Mac
app through both of its channels (Mac App Store and osx.telegram.org). The iPhone app matches its public source. The two
Mac builds match the public source plus six core files we had to write ourselves to match the shipped app, because the core
commit the release pins is not on GitHub. For those six files the check is as strong about behavior as for the rest:
the shipped code does exactly what our reconstruction says. Only the source there is ours, not Telegram's. This page lists what stood in the way, because each obstacle is something a developer can remove.

| Build | Result | Effort | Main obstacles |
|---|---|---|---|
| iPhone 13.5 + Apple Watch | MATCH WITH CLOSED LIBRARIES (Google reCAPTCHA) | moderate | CI paths, an older Xcode for 3 libraries, a third-party prebuilt package in the Watch app |
| Mac 13.3.0, Mac App Store | MATCH, six core files reconstructed, SharedCore's `LC_UUID` differs | much harder | source not on GitHub, a mix of toolchains, random orders, a Swift compiler that varies |
| Mac 13.3.0, osx.telegram.org | MATCH, the same six files reconstructed, one function from two compiler runs, SharedCore's `LC_UUID` differs | a little more on top | a second build of the same version, its own varying files |

Recipes: [reproducible-telegram-ios](https://github.com/niddhogg/reproducible-telegram-ios), [reproducible-telegram-macos-appstore](https://github.com/niddhogg/reproducible-telegram-macos-appstore),
[reproducible-telegram-macos-direct](https://github.com/niddhogg/reproducible-telegram-macos-direct).

## iPhone 13.5 (37946): nearly deterministic, but tied to Telegram's machine

Telegram's iOS build (Bazel) is nearly deterministic: one random linker choice (rule 3) varies between builds. A rebuild
matches once it repeats facts of Telegram's CI that we found recorded nowhere public:

- the checkout path `/Users/Shared/telegram-ios` and the Bazel root of the CI user `admin` (both end up in the binary);
- mozjpeg, libwebp and dav1d whose code matches Xcode 26.5 while the release names Xcode 27.1 (consistent with a build
  cache that ignores the Xcode version);
- no Homebrew tools on the machine (PHP present changes a TDLib header);
- the Apple Watch app's API id and hash, passed as build arguments;
- fake provisioning profiles in the repository that have expired, and none for the WidgetRuntime extension;
- the Watch app links TDLib from a prebuilt third-party package (Swiftgram TDLibFramework); we rebuilt it from its own
  source on its CI's setup (Xcode 16.4, the runner's path, gperf 3.3, no PHP): 1474 of 1475 objects identical; the
  1475th is Xcode's version stub (`TDLibFramework_vers.o`: only the text
  `@(#)PROGRAM:TDLibFramework  PROJECT:TDLibFramework-1` and the number 1.0), checked by content.

## Mac 13.3.0 (283611): two builds, much harder

### Source we could not get

The public source did not contain everything 13.3.0 ships. The release commit of telegram-macos
(`7dde3d61f186f17a62daf8cefd0a431f800992e8`) pins its core (`submodules/telegram-ios`) to commit
`f58daae7060b739ec19bce6e7e8aedf20c370e9e`, which is not in TelegramMessenger/Telegram-iOS on GitHub; the submodule's own
URL (`gitlab.com/peter-iakovlev/telegram-ios`) asks for credentials (both checked 2026-12-10). The closest public core
misses:

- the media encryption migration in Postbox (`MediaBoxEncryptionMigration`, `MediaBox`, `MediaBoxContent`,
  `MediaBoxFileCipher`), a cache in `PreferencesTable`, a change in TelegramCore's `RecentPeers`: absent from the public
  telegram-ios commit the Mac app pins (`30eae38cf9`). We wrote this code ourselves until the machine
  code of every function matched;
- 4 TelegramVoip files that appeared only in a later public commit (`81d99b7344`).

Dates: the release commit's author date is 2026-11-30, its committer date 2026-12-02. The Mac App Store's metadata gives
2026-12-01 for 13.3.0. The build times compiled into the binaries (Nov 30 and Dec 1) are the CI machine's local time,
zone unknown. A committer date after the builds is consistent with a commit rewritten after them; git dates prove
neither that nor when the source was published.

The reconstructed code compiles to the shipped machine code, but its private function names cannot be read from a
stripped binary, and the linker's `LC_UUID` of SharedCore is a hash over them. That UUID is the one difference left.

### A build that records its machine and its moment

- Two toolchains: the app by Xcode 26.2; the code of the C libraries (OpenSSL, mozjpeg, libwebp, libvpx, dav1d, opus,
  OpenH264) matches Xcode 15.2, consistent with a stale cache; nasm 2.16.03 and yasm 1.3.0 for the assembly.
- Paths of the CI user `mikerenoir` (`/Users/mikerenoir/build-<channel>/telegrammacos`, its DerivedData, its Cargo home in
  a Rust library), and Xcode's install path in the debug map, which changes `LC_UUID`.
- Dates: `__DATE__`/`__TIME__` in mimalloc, a build date in mozjpeg (both reproduced with `SOURCE_DATE_EPOCH`). The two
  channels' C libraries are consistent with two different stale caches: mozjpeg says `build 20250417` in the Mac App Store build and
  `build 20241005` in the site build.
- Link-flag order: SwiftPM writes some link flags in random order per package graph; the two channels shipped different
  orders (WidgetService links libz in another place in each).
- Sparkle (site build only) was linked without the linker's ad-hoc signature, consistent with Xcode signing it during
  the build; an unsigned rebuild must ask for that explicitly.
- Random orders: FFmpeg's gas-preprocessor writes a literal pool in Perl hash order; SwiftPM writes linker flags in Swift
  Dictionary order, random per generation of its build description.

### A compiler that does not repeat itself

Swift 6.2.3 compiles some files differently from run to run, with the same command: the order of code blocks, whether a
bounds check is removed. Same behavior, different bytes. In Telegram for Mac at least 12 files do it across the two builds
(13 objects in 9 files in the App Store build; among them `ChatNeuralActivityView`, `HiddenChatsSettings`,
`BusinessChatbotController`, `ProfileMusicAnalysis`, `AIDuckModel`). In the from-scratch reruns each took 20 to 100
compiles until the shipped variant appeared; one (`PieChart.o` for Intel in the site build) did not appear in 2,400
compiles in that build's tree and was taken from the App Store build's tree, where the same object comes out.

One function, `ChatNeuralCloud.step` in the osx.telegram.org build, never appeared in about 30,000 compiles and
compiler runs to IR. Splitting the compile showed where the variation is: from the same IR, LLVM gave the same object in 6
of 6 runs; the Swift optimizer's output (the IR) varies. The shipped `step` is one variant of `step` itself together with
one variant of `stepMotes`, a function inlined into it. Each variant appears in our runs (about 1 in 240 and 1 in 41),
never both in the same run. We merged the two IR outputs by hand (irmix.py) and generated the object from the merged IR:
each half is the compiler's output for the published source, the combination is ours.

Disabling address randomization makes the compiler nearly deterministic, so the variation follows address randomization;
we did not identify the code in the compiler that causes it.

### Two channels from one source

The Mac App Store build and the osx.telegram.org build are the same version from the same source, built with different
settings (`Appstore` and `Stable` configurations: sandbox, updater, entitlements, compile conditions). They differ in
code, so each needs its own manifest. They also differ in trust: an App Store version is one upload that Apple signs for
everyone; the site version and its Sparkle updates come from Telegram's own server, which could give one person a
different build. On a Mac anyone can check the copy they actually run.

## What Telegram, or any developer, could change

1. **Publish before releasing.** The exact source of each release, all submodules included, before the app reaches the
   stores, so a release can be checked when it arrives.
2. **Publish the build, not only the code.** Per release and per channel: toolchain versions, paths, configuration, CI
   logs, and a manifest of the result (`reproducible-ipa manifest`).
3. **Make the build independent of the machine.** Fixed or remapped paths (`-debug-prefix-map`, `-file-prefix-map`,
   `--remap-path-prefix` for Rust), one pinned toolchain without stale caches, `SOURCE_DATE_EPOCH`, sorted link order,
   pinned tools.
4. **Check determinism in CI.** Build twice; when the Swift compiler varies for a file, report it and publish which
   variant shipped.

With these, checking a release is one command against the published manifest, and a rebuild of a few hours on a Mac
for anyone who wants their own manifest. Without them, it is a long reconstruction for each version, as this was.
