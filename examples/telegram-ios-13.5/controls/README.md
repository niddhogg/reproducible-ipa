# Control on encrypted code: one number changed

A check that never fails proves nothing, and on Mac nothing is encrypted. So this control is on the iPhone app, where the
new method matters: one number in Telegram's SwiftSignalKit, a framework the App Store encrypts, changed from
`granularity * 1.1` to `granularity * 1.2` ([oneword.patch](oneword.patch)), rebuilt with the recipe, a manifest made
from that build, and the real App Store copy checked against it.

Result ([expected-output.txt](expected-output.txt)): **NO MATCH**, `Frameworks/SwiftSignalKitFramework.framework/
SwiftSignalKitFramework: code differs`. SwiftSignalKit has 52 encrypted pages in the App Store copy; with the change, 51
still match Apple's pre-encryption hashes and one does not. Everything else in the app still matches. The same rebuild
without the change gives MATCH (the recipe's own result), and after restoring the source the rebuild was byte-identical
to the build before the control.

Script: `13.5/control.sh` in [reproducible-telegram-ios](https://github.com/niddhogg/reproducible-telegram-ios) (run `build.sh` once first; the control
rebuild takes a few minutes from Bazel's cache). Run on 2026-12-10,
before the tool also asked for prebuilt code; today it reports the same difference and `NO MATCH`, and adds that prebuilt code was not surveyed.
