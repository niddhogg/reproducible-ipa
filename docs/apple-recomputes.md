# Can a developer fake Apple's pre-encryption hashes? We tried.

The whole check rests on one table in Apple's signature: the SHA-256 of every code page before encryption. Apple does
not document it. If a developer could write that table themselves, they could ship code the table does not describe,
and a check against it would say MATCH anyway.

So we played that developer. We made a test app, published it on the App Store and in TestFlight in December 2026, and
uploaded builds whose table lies about their own code.

## How the false table was made

1. Change a few bytes on chosen code pages.
2. Sign with Apple's `codesign` and its undocumented option `--generate-pre-encrypt-hashes`: the table now holds the
   hashes of the changed pages.
3. Put the original bytes back.
4. Sign again, asking the Security framework to keep the existing pre-encryption table: the ordinary page hashes now
   describe the real code (so the app runs), the pre-encryption table still describes the changed one.

Before upload, the false entries were recorded. After Apple's processing, each one either holds the hash of the real
code (Apple recomputed the table) or still holds the false one (Apple kept the developer's table).

## What we tried, and what Apple did

| Attempt | Apple | Where we read it back |
|---|---|---|
| False table in the **main binary**, 5 pages | **recomputed**: all 5 hold the hash of the real code; in the whole table 5,165 of 5,167 entries equal the uploaded pages (the other 2 are header pages Apple edits) | App Store release: the iPhone `.ipa` (ipatool) and the copy installed on a Mac, whose table is identical |
| False tables in two **prebuilt third-party frameworks** (5 and 2 pages) | **recomputed**, 5 of 5 and 2 of 2 | TestFlight build installed on a Mac, before App Review |
| A test framework with **every page** false (8) | **recomputed**, 8 of 8 | TestFlight |
| A test framework with false and true pages **mixed** (4 false) | **recomputed**, 4 of 4 | TestFlight |
| A test framework with **two hash tables** (SHA-1 and SHA-256), false in both (3) | **recomputed**, 3 of 3 | TestFlight |
| A control framework, no false entries | unchanged | TestFlight |
| False tables in the **Apple Watch app** (arm64 and arm64_32) and its complication | **recomputed** | App Store release, the iPhone `.ipa` (the Watch app ships inside) |
| A library at the **app root** | **rejected** at upload validation (ITMS-90171) | |
| A bare library in **`Frameworks/`** (plain C, no Swift) | **rejected** at processing (ITMS-90426): iOS allows no standalone library outside a framework bundle except Xcode's own Swift libraries ([TN2435](https://developer.apple.com/library/archive/technotes/tn2435/_index.html)) | |
| Executable code inside a **`.bundle`** | **rejected** at validation (ITMS-90166, ITMS-90530) | |
| A framework with **no encryption info** | **rejected** at validation (ITMS-90125) | |
| Encryption info marked **already encrypted** (`cryptid 1`), **empty** (`cryptsize 0`), or **shifted** (`cryptoff`) | **rejected** at validation (ITMS-90125, ITMS-90125, ITMS-90180) | |
| One byte changed in an **app icon** | **rejected** at processing (ITMS-90013): Apple decodes images | |
| A **16 KB page size** in an iPhone binary's table | **cannot be made**: `codesign` sets 4 KB, and changing the field afterwards breaks Apple's signature | |
| Changed **resources**: an extra `Info.plist` key, one byte in a strings file, in game data and in a framework's privacy manifest, 5 added files, a symbolic link | **kept** as uploaded | TestFlight copy, byte for byte |

## And on apps we did not build

On 117 popular iPhone apps (26 of them with an Apple Watch app), Apple's App Store signature verifies to the Apple Root CA on
every executable (except the small Watch launcher stub that Apple itself puts into three of them, signed as Apple's own code), and the table matches every page that is not encrypted: **1,179,201 of 1,179,201**. 22 of them are also offered on Apple Silicon Macs,
where the copy is plain except at most one page per executable, so there the iPhone table can be compared with the real
code: **564,934 of 564,934 pages match**, across all architecture slices.

## What follows

- **A developer cannot get a false hash past Apple.** Apple computes the table itself from the code it receives, already
  at TestFlight processing, and replaces whatever the developer wrote.
- **Loose code does not get in.** Every executable must be a proper app, extension or framework, which Apple encrypts
  and hashes.
- **Resources pass untouched.** Apple's table covers code only. This tool compares every other file byte for byte, so a
  changed resource is a `NO MATCH` too.

## What stays open

- Apple does not document any of this and could change it. The test needs no App Review (a TestFlight build installed
  on a Mac is enough), so it can be repeated.
- Apps that exist only for Apple Watch, without an iPhone app, are not handled yet.
