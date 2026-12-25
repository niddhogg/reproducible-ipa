# Example: Telegram for Mac 13.3.0 (283611), both channels

Telegram ships its Mac app twice: through the Mac App Store, and from its own site (osx.telegram.org, Developer ID
signature, Sparkle updates). They are different builds of the same version: the channel switches compile flags, the
updater and the entitlements. Each needs its own manifest.

These outputs are from before the tool also asked for prebuilt code (libraries a build takes ready-made). The manifests carry no
survey of it, so today's tool finds the same code pages matching and says `INCOMPLETE`: see
[prebuilt-code.md](../../docs/prebuilt-code.md).

| Channel | Check | Result |
|---|---|---|
| Mac App Store | `reproducible-ipa /Applications/Telegram.app appstore/manifest.json` | MATCH: [appstore/expected-output.txt](appstore/expected-output.txt) (the package as ipatool downloads it); the same output for a copy installed by the Mac App Store app: [appstore/installed-copy-check.txt](appstore/installed-copy-check.txt) |
| osx.telegram.org | `reproducible-ipa Telegram.app direct/manifest.json --team 6N38VWS5BX` | MATCH: [direct/expected-output.txt](direct/expected-output.txt) |

Both also pass [crosscheck.sh](../../crosscheck.sh), which uses only Apple's tools (it counts Apple's 16 KB pages for Mac
arm64 code and compares non-code files its own way, so its counts differ from the check's):
[appstore/crosscheck-output.txt](appstore/crosscheck-output.txt), [direct/crosscheck-output.txt](direct/crosscheck-output.txt).

Allowed differences in both: the signature, `BuildMachineOSBuild`, and `LC_UUID` of SharedCore. The asset catalog is
compared by content (rule 6): 2,865 of 2,872 entries identical, the other 7 are icons actool renders at build time, with
the same pixels as ours under another random temporary name. That UUID is a hash over the private function names of code Telegram
did not publish for 13.3.0; we wrote that code ourselves to match, and its machine code does, but its private
names cannot be recovered from a stripped binary.

[controls/](controls): one line (backdoor) and one word (subtle) of Telegram's source changed and rebuilt; the check says
NO MATCH and names the executable, and so does crosscheck.sh (outputs next to each). Unchanged rebuild: MATCH.

The recipes are in [reproducible-telegram-macos-appstore](https://github.com/niddhogg/reproducible-telegram-macos-appstore) and
[reproducible-telegram-macos-direct](https://github.com/niddhogg/reproducible-telegram-macos-direct). The source of both manifests is telegram-macos
`7dde3d61f186f17a62daf8cefd0a431f800992e8` with telegram-ios `30eae38cf988f4c560f4b9e5c9401ef0b0bc530d`, plus six core
files we wrote to match the shipped app, because the core commit the release pins (`f58daae7060b`) is not on
GitHub. For those six files the MATCH is as strong about behavior as for the rest: the shipped code does exactly what our
reconstruction says. Only the readable source there is ours, not Telegram's.
