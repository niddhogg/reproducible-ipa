# Controls: does the check catch one changed line?

A check that always says MATCH proves nothing. These controls change **one line** of Telegram's source, rebuild, and
check the real Mac App Store copy of Telegram 13.3.0 (283611) against a manifest of that changed build. The check must
say `NO MATCH` and name the code that differs.

The changed file is `HiddenChatsVisibility.swift`, which decides which chats are hidden, a privacy feature where a quiet
change would matter:

| Control | Change | Effect in the app | Result |
|---|---|---|---|
| baseline | none: the same file recompiled unchanged | none | `MATCH` (the setup itself changes nothing) |
| [backdoor](backdoor.patch) | `isVisible()` returns `true` | hidden chats show to anyone who opens the app | `NO MATCH`: `Contents/MacOS/Telegram`, both architectures |
| [subtle](subtle.patch) | one word: `?? false` becomes `?? true` in `allowsActivity()` | hidden chats may post notifications and activity | `NO MATCH`: `Contents/MacOS/Telegram`, both architectures |

In both changed builds every other file of the 350 passes as in the baseline; the only failure is the executable that
carries the change, for both architectures. Even the one-word change moves the code that follows it, so most pages of
that executable differ; the check compares every page.

Full outputs: [expected-output/](expected-output). crosscheck.sh, with Apple's tools only, says the same for each control
(`*-crosscheck.txt` next to the check outputs).

## How they were made

1. Rebuild Telegram for Mac 13.3.0 from source so that it matches the Mac App Store copy (`MATCH`; recipe:
   telegram-macos-appstore-repro).
2. Apply one patch to `packages/HiddenChats/Sources/HiddenChats/HiddenChatsVisibility.swift`, recompile that one file for
   arm64 and x86_64 with the exact compiler command of the archive build, and relink `Telegram`.
3. `reproducible-ipa manifest` of the changed app, then `reproducible-ipa check` of the Mac App Store copy against it.

The baseline runs the same steps without a patch and must give `MATCH`; otherwise a `NO MATCH` of a control could come
from the rebuild itself rather than from the planted line.
