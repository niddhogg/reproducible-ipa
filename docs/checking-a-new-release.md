# Checking a new release

Steps for a person or an agent checking that a new App Store release matches its public source. Use a rebuild repository
([reproducible-telegram-ios](https://github.com/niddhogg/reproducible-telegram-ios)) as the model and an example folder
([examples/telegram-ios-13.5](../examples/telegram-ios-13.5)) for what to publish.

**Never claim a result that a command did not print.** A difference that no rule allows is a finding: stop and find its
cause, do not explain it away.

## 1. The copy to check

- iPhone (with its Apple Watch app): the `.ipa` of that version, however you get it (the README lists ways; the tool
  itself does not download), or the iPhone app installed on an Apple Silicon Mac (no Watch app there). Mac: install the app from the Mac App Store, or download it from the
  developer's site (Developer ID).
- Read its `Info.plist`: `CFBundleShortVersionString` and `CFBundleVersion` name the release; `DTXcodeBuild` names the
  Xcode that built it (Mac: `BuildMachineOSBuild` names the build machine's macOS).

## 2. The build from source

- Check out the tag of that version, with submodules, at the path the developer's CI uses (paths end up in the binary;
  the rebuild repository's README lists what Telegram's CI records: source path, build root, Xcode versions, tools absent).
- Build with exactly the Xcode of `DTXcodeBuild`, with `LD_GENERATE_MAP_FILE=YES` (link maps; they do not change the
  binary).
- Survey the prebuilt code: `reproducible-ipa survey --inputs SOURCE-TREE --inputs DerivedData/SourcePackages --linkmaps
  DerivedData/Build/Intermediates.noindex --build DerivedData/Build -o survey.json`. Rebuild each library it lists from its
  own source and compare (`reproducible-ipa THEIR-FILE YOUR-BUILD --source URL@COMMIT`), or check closed code against the
  vendor's release (`--closed URL --vendor NAME`). See [prebuilt-code.md](prebuilt-code.md).
- The build may stay unsigned (`CODE_SIGNING_ALLOWED=NO`); there is nothing to sign by hand.
- `reproducible-ipa manifest BUILD --prebuilt survey.json -o manifest.json --source "repo@commit, recipe"`, optionally `--team TEAMID --entitlements EXECUTABLE=FILE` for each
  executable of an unsigned build that has a `.entitlements` file in the project (else its entitlements are not checked, and
  the result says so; with them, apps and extensions without a file may carry only the app and team identifiers), with
  `--build-setting NAME=VALUE` for every build setting the files use (take them from `xcodebuild -showBuildSettings`), and `--private-plist-key` for every build argument that must not become public
  (Telegram: `TG_API_ID`, `TG_API_HASH`). Name with `--recovered-input WHAT` every input the build took from their own
  build instead of the source (for example the time `strip` wrote into a Swift library at their export, read from the App
  Store copy): the manifest keeps it and every check prints it next to the result.

## 3. The check

- `reproducible-ipa COPY manifest.json`, or straight against the build: `reproducible-ipa COPY BUILD.ipa --prebuilt
  survey.json`. No other flags: an
  unsigned build, a build signed for development (rule 8), images rasterized from PDFs (rule 15) and the developer's own
  signed `.ipa` are all recognised. The result names the team of a copy the developer signed (Developer ID, or their own
  `.ipa`); `--team TEAMID` makes the check require that team. For Mac apps, also
  `crosscheck.sh COPY BUILD` for a second opinion that uses Apple's tools only.
- `MATCH`: done. `MATCH WITH CLOSED LIBRARIES`: done, name the closed libraries in the result. `INCOMPLETE`: no
  result yet, whether or not something differs; rebuild the prebuilt code it lists. `NO MATCH`: every line names a file and why. Typical causes, in the order to try: a different path or
  Xcode, a library built by another toolchain, a compiler that is not deterministic for one file (recompile it; compare
  functions, not only sizes), or a real difference between the source and the shipped app.

## 4. Controls (once per method, and whenever the method changes)

Plant one changed line in the source, rebuild, make a manifest and check the real copy against it: it must say
`NO MATCH` and name the executable. Rebuild without the change: it must say `MATCH`. See
[examples/telegram-macos-13.3.0/controls](../examples/telegram-macos-13.3.0/controls).

## 5. Publishing

- Publish the manifest, the full output of the check, and the recipe. Never publish app files (`.ipa`, `.app`), account data
  (`iTunesMetadata.plist`, receipts), credentials, build arguments that are secret, or local user names and paths:
  search the outputs for them before committing.
- Wording: a MATCH shows that the developer shipped exactly the build the published source produces. It says nothing about
  whether the source itself is safe; always say so.
