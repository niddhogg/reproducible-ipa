# Making your app checkable

Rules learned while rebuilding real App Store releases (Telegram and a game) byte for byte.

**Make the build reproducible**
- Pin every tool, not only Xcode: CocoaPods and gems, the Rust toolchain, Swift packages via `Package.resolved`, CMake and
  similar for third-party libraries. A build cache keyed without the compiler version can ship stale objects (Telegram 13.5
  ships three libraries built by an older Xcode).
- Build at a fixed path: `__FILE__`, debug paths and the linker's `LC_UUID` record it.
- Set the version and build number in the commit, not by a tool on the build machine.
- Declare each library once. A library linked both from the project settings and from a Swift package is kept by Xcode at
  one of two positions at random, which reorders the load commands and every reference to them.
- No per-build randomization in your own code (renamed symbols, random seeds), and none in tools: FFmpeg's gas-preprocessor
  and SwiftPM's generated linker flags come out in hash order; pin or sort them. Set `SOURCE_DATE_EPOCH` for `__DATE__`.
- Build twice and compare. The Swift compiler (6.2.3) compiles a few files differently from run to run; when it does,
  report it and publish which variant shipped (Telegram for Mac has at least 12 such files across its two builds).
- No Xcode-generated mergeable-library stub frameworks: they embed a random temporary path.
- Prebuilt dependencies need their own recipe: a check of your source alone trusts them.

**Keep everything checkable**
- Ship app icons as finished images where you can. Icons actool renders at build time (for example from Icon Composer
  files) get random names and rendering noise, and are the one part of an app compared with a tolerance (rule 6).
  Everything else in asset catalogs, and compiled interface files (`.nib`, storyboards), compare exactly.
- Keep "available on Apple Silicon Macs" on in App Store Connect: then anyone with such a Mac can get the copy in which
  only one page is encrypted.

**Publish**
- The source, tagged, no later than the release: a version people already run but nobody can check is the gap
  this whole method exists to close. Holding back a security fix until the release ships is fine; publishing the source
  days after it is not.
- A manifest for every release (`reproducible-ipa manifest`), with the commit and the exact tool versions.
- One manifest per distribution channel. An App Store build and a build for your own site are different builds of the same
  version (sandbox, updater, entitlements, compile flags); publish the configuration and the manifest of each.
- Ideally build and upload from public CI, so the manifest comes from the same run that uploaded the build.
