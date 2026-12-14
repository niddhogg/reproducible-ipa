# Example: Telegram for iPhone 13.5 (37946) with the Apple Watch app

**MATCH.** The App Store copy is the build Telegram's public source produces, the Watch app included. (`--version-id`
gets exactly 13.5, also after newer versions are out; 13.5 was the current version on 2026-12-10.)
[expected-output.txt](expected-output.txt) is the full output.

```
../../reproducible-ipa fetch --bundle-id ph.telegra.Telegraph --version-id 896515099 -o dl/
../../reproducible-ipa dl/ph.telegra.Telegraph.ipa manifest.json 
```

- 913 files byte-identical; all 16 executables match, 14 in the iPhone app and 2 in the Watch app (plain pages byte for
  byte, encrypted pages by Apple's pre-encryption hashes; TelegramUI alone has 26,733 encrypted pages).
- The Watch app matches on both watch architectures: arm64_32 and arm64.
- Allowed differences, each by a fixed rule: Apple's signing fields, `BuildMachineOSBuild` / `DTAppStoreToolsBuild`,
  `LC_UUID` of TelegramUI (it follows the random linker choice of rule 3).
- The asset catalog compared by content (rule 6): 5,861 of 5,867 entries identical; the other 6 are app icons actool
  renders at build time, within 0.27/255 of ours (4 allowed), and the two PNG app icons rendered with them are within
  0.50/255.
- Control on encrypted code: one number changed in SwiftSignalKit gives NO MATCH, caught on one encrypted page:
  [controls/](controls).
- The Watch app's API id and hash are in the manifest only as one hash of both values (`--private-plist-key`).

The manifest comes from our rebuild. The recipe (environment, patches, build script) and the rebuild of the Watch app's
TDLib package are in [reproducible-telegram-ios](https://github.com/niddhogg/reproducible-telegram-ios).
