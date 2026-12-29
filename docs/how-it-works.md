# How it works

The main check is the code: every page of every executable, by the hashes in Apple's signature. Comparing the resources
is a bonus, and the image part of it (rules 6, 13, 14, 15) is experimental. The exception is code shipped as a file, such
as the JavaScript of a React Native app: there the byte-for-byte comparison is part of the main check.

## Apple's signature carries the plain hashes

An App Store app is a set of Mach-O executables (the app, its extensions, its frameworks, a Watch app) plus resources.
Apple re-signs every executable and encrypts part of its code with FairPlay. Each signature holds a CodeDirectory: a table
of SHA-256 hashes, one per 4 KB page, which the system checks when it loads a page.

App Store signatures use CodeDirectory version 0x20500, which adds a second table (`preEncryptOffset` in Apple's
open-source `codedirectory.h`): the hash of every page **before** encryption. For a plain page both tables hold the same
hash; for an encrypted page the second one holds the hash of the plain page. Both tables are inside the CodeDirectory that
Apple's signature covers.

So a build from source is checked page by page: plain pages byte for byte, encrypted pages against the pre-encryption
hash. Tools that decrypt App Store apps already use this table to validate their output; here it replaces decryption.

### How we know the table is what its name says

Apple does not describe this table in its developer documentation. Three things establish it:

1. **Apple's published source.** The XNU kernel declares the field in `osfmk/kern/cs_blobs.h` (CodeDirectory version
   0x20500: `uint32_t preEncryptOffset;`). Apple's code-signing library names it in
   `Security/OSX/libsecurity_codesigning/lib/codedirectory.h` (`preEncryptOffset; // offset of pre-encrypt hash slots`,
   `supportsPreEncrypt = 0x20500; // first version to support pre-encrypt hashes`), and with the
   flag `kSecCSValidatePEH` its executable check ([StaticCode.cpp](https://github.com/apple-oss-distributions/Security/blob/Security-61901.120.67/OSX/libsecurity_codesigning/lib/StaticCode.cpp#L1325))
   hashes every page and compares it with the pre-encryption slots: the same comparison this tool makes. The open kernel
   source only declares the field; we found nothing there that reads it.
2. **Measurement.** For every encrypted page we checked, the SHA-256 of our page from source equals its entry: 26,733
   encrypted pages of Telegram's TelegramUI alone, about 15,000 of its Watch app, all pages of the other apps we tried.
   A chance match of one 256-bit hash is out of the question; tens of thousands in a row leave one explanation: the
   table holds the hashes of exactly these plain pages, that is, of what the developer uploaded. A control shows the
   converse on encrypted code: one number changed in Telegram's SwiftSignalKit, an encrypted framework, and one of its 52
   encrypted pages no longer matches its entry (`NO MATCH`, examples/telegram-ios-13.5/controls).
3. **The signature.** The table is inside the CodeDirectory whose hash Apple signs; the check verifies that signature up
   to the Apple Root CA. Nobody but Apple can change the table without breaking that signature, and since its entries
   are the hashes of the uploaded build's pages (point 2), nothing about the buyer is in them.

What rests on Apple's signed table, not on something this checks: that the encrypted bytes decrypt to these pages.

## How much Apple encrypts

Measured on real App Store copies:

| Copy | Encrypted |
|---|---|
| A native Mac App Store app | nothing (only re-signed) |
| An iPhone app installed on an Apple Silicon Mac | at most one 4 KB page per executable (22 popular apps: 75 pages of 585,315) |
| An iPhone app downloaded with ipatool | the code pages of every executable, frameworks included (the same 22 apps: 79.3% of the pages) |

The check is the same for all; only the share of pages compared by hash changes.

## The differences the App Store makes

Each is allowed only by a fixed rule; anything else is `NO MATCH` (`reproducible-ipa --rules` prints the full list):

| Difference | Why | Rule |
|---|---|---|
| `cryptid`, `cryptsize` | Apple encrypts | only these fields; encrypted pages by pre-encryption hash |
| signature size, `__LINKEDIT` size | Apple re-signs | the bytes before the signature are identical |
| Info.plist: `DTAppStoreToolsBuild`, `ITSDRMScheme`, `UISupportedDevices`, `MinimumOSVersion` | Apple adds or sets them per device | only these keys; every other key identical |
| `BuildMachineOSBuild` | Xcode writes the build machine's macOS | allowed with a note (fails with `--strict`) |
| icons actool renders at build time, in asset catalogs (`.car`) and as PNG app icons | actool gives them a random temporary name and some rendering noise | the name only in its random part; pixels within 4/255 (below); an asset name may point at another part of the same icon; allowed with a note (with `--strict` only the random name is allowed) |
| `LC_UUID` | the linker hashes the build path | allowed with a note (fails with `--strict`) |
| one of two identical GOT slots, in call stubs and in an `adrp`+`ldr` pair in `__text` (64-bit and arm64_32) | the linker picks at random | both slots must bind the same symbol; only the slot number may differ, registers and every other bit are compared; for encrypted pages the manifest holds both outputs; in a rebuilt framework (a proof) every other byte is compared and the proof names it |
| App Intents phrase index `*.lproj/nlu.appintents/nlu.lzfse` | Xcode writes the build time into it | only that one field (FlatBuffer root field 1, its field 1, a Unix time 2020 to 2100) may hold another time; every other byte identical. In some apps the version id beside the time, 32 hex digits, also changes on every build of the same phrases (it follows the order of a Swift Set; with `SWIFT_DETERMINISTIC_HASHING=1` it stays): then it may be another one if on both sides it stands at the same place and is the name of the only `.version` file in that folder, and those files have the same content (rule 10; a note; fails with `--strict`) |
| App Intents metadata `Metadata.appintents/extract.actionsdata` | Xcode writes its Swift Sets and Dictionaries in random order (two builds of one source differ the same way) | only `resolvableInputTypes` and `systemProtocols` compared as sets, and `typeSpecificMetadata`, `systemProtocolMetadata` and `systemProtocolMetadataV2` as key/value pairs; every other list in order; duplicate JSON keys fail; its `version.json` (keys also in random order) compared as parsed JSON (rule 11; fails with `--strict`) |
| JPEG images inside PDFs of a catalog | actool decodes them with the build machine's JPEG decoder (hardware or software) and stores the pixels losslessly | the rewritten PDF identical but for those image streams; every pixel a possible decoding of the source JPEG from the build tree (rule 13, below; needs `--source-root`; fails with `--strict`) |
| bitmaps actool rasterizes from such a PDF page (one JPEG image) | the same decoder difference, plus resampling | every pixel within what the source pixels under it can give (rule 14, below; needs `--source-root`; fails with `--strict`) |
| bitmaps actool rasterizes from vector PDFs (the catalog names them `NAME.pdf`; found without a flag) | the build machine anti-aliases shape edges differently | alpha identical, colours identical but in the anti-aliased rim (rule 15, below; fails with `--strict`) |
| Siri intent definitions (`*.intentdefinition`) | Xcode writes the build machine's macOS build into `INIntentDefinitionSystemVersion` | every other byte identical, that value a macOS build number (rule 16; a note; fails with `--strict`) |
| objects in a rebuilt static library (a proof) | two sources with one basename (`a.cpp`, `a.mm`) become `a-<32 hex>.o`; Xcode 15 takes the suffix from a random id | such an object may match one of yours with the same basename and another 32-hex suffix only if its bytes are identical; named in the proof (rule 17) |
| the author's signature on a ready-made framework (a proof) | only the owner of the certificate can sign it | the signature itself and the two sizes that include it, only when it is the last load command and ends the file; every byte before it is compared; named in the proof (rule 18) |
| compiled Core Data models (`NAME.momd/VERSION.omo`) | Xcode's model compiler writes the entries in an order that changes from run to run, once for every target | the file must be byte for byte one your own build made of the same model for another target: same names, and the plain `VERSION.mom` beside it identical; nothing is interpreted. Or every byte identical but the order of the lists that name an entity and all its heirs, which is a set: the members are read from the identical `VERSION.mom`, and each such list must be there exactly once, at the same place (rule 19; a note; fails with `--strict`) |
| compiled interface files (`*.nib`) | ibtool writes a nib's outlet collections, and sometimes the members of one, in an order that changes from run to run, and numbers the objects after it | both files read whole and compared as graphs: everything identical, only the outlet collections (each filling another property) may have changed places with each other, and the same members may stand in another order inside a collection (rule 20; a note; fails with `--strict`) |
| pictures drawn from an SVG or PDF (in asset catalogs) | actool now and then draws the same drawing a little differently: an edge, seldom a whole shape in a neighbour's color | the picture must be, byte for byte, one that the reference build's own catalog gives when it is drawn again from the same source (`reproducible-ipa redraw`, then `--redrawn DIR`); the redrawn catalog must be the same in every other table, name and picture. No difference in pixels is tolerated (rule 21) |
| the same pictures, when nothing above explains the difference | the slip can be in the App Store copy, and then no redrawing shows it | the pixels that differ must be a thin sliver along the lines of the drawing itself, read from the source (`--source-root`): at most 0.5% of the visible pixels, none farther than 4 pixels from an outline, one pixel thin or long and up to 4 thick. A dot, a line or a shape more or less, or another color, is a difference. The note names the picture, so that you can look at both. A manifest needs the picture in it (`manifest --picture NAME`) (rule 22; fails with `--strict`) |
| entitlements | Apple drops `get-task-allow`, `beta-reports-active` | everything else identical, in both encodings. A reference build signed for development, or entitlements from a project file, may differ only as the App Store profile makes them: `get-task-allow` dropped, `aps-environment`, `icloud-container-environment`, `appattest-environment` development to production, for iPhone and Watch the file's `com.apple.security.*` keys but `application-groups` dropped as Xcode does (Mac sandbox keys in a file shared with a Catalyst build), and another team's id; each named in a note (rule 8; fails with `--strict`) |
| the DRM files in `SC_Info/`, the signature files in `_CodeSignature/`, the Mac App Store receipt, `embedded.mobileprovision`, `embedded.provisionprofile` | DRM, signing | not compared, by exact file name (rule 7); an executable is never skipped, and any other file in those folders is compared |

**Asset catalogs (rule 6).** An asset catalog is a BOM file of tables: the renditions (every image, PDF, color and data
asset, for each scale, appearance and size), the asset names that point at them, and a few lookup tables.
`reproducible-ipa` reads them in pure Python (LZFSE decompression included) and compares every table and every
rendition with the manifest. One kind of entry differs between two builds of the same source: icons actool renders at
build time. Their file name carries a UUID, the process id and another random number, and the renderer leaves a little
noise in the pixels. For those the manifest keeps a fingerprint of the picture, the mean of each color channel over a
64x64 grid of blocks, and the check allows an icon whose fixed fields and name stem are identical when no block mean
moves by more than 4/255. The same holds for an app icon PNG next to the catalog (`Telegram60x60@2x.png`) whose icon the
catalog holds as rendered, for the pictures of a Mac icon file (`.icns`) next to it, and for small sizes of such icons that
actool packs together into one picture (`ZZZZPackedAsset`); every other PNG and every other picture in a pack is compared
byte for byte. Telegram's largest move was 0.27/255 in its
catalog and 0.50/255 in its two PNG app icons; a 24x24 square painted into an icon moved a block by 27/255, another
appearance of the same icon by 219/255. Planted changes in Telegram's App Store catalog (one byte of a PDF, one color,
two swapped asset names, an icon's pixels or name taken from another appearance, an extra rendition, a painted square,
one pixel of a PNG that is not a rendered app icon) each gave `NO MATCH`; noise of plus or minus 2 in every pixel of an
icon passes, and so would one pixel one step brighter in a rendered icon. The ipatool copy holds the catalog as it was
uploaded: the same renditions as the build.

**GOT slots and App Intents files (rules 3, 10, 11).** When a symbol has two GOT slots, the linker picks one at
random for each build; Bitwarden showed it outside the stubs too, in one `ldr` of `objc_msgSend`'s address in
`__text`, in the iPhone app and in both slices of its Apple Watch app. The manifest builds the other output from the
reference build (only the two twin slots swapped) and, for plain pages, a form of the code where such a load is
replaced by a token of the bound symbol plus every instruction bit except the slot. Swapping to a slot of another
symbol, or changing the register, is `NO MATCH`. App Intents (Siri, Shortcuts) add two files that differ between two
builds of the same source: a phrase index per language whose metadata table holds the build time in seconds, and a
JSON file where a Swift Set and a Swift Dictionary (flattened into key, value, key, value) come out in random order.
Tests that each gave `NO MATCH`: a changed byte next to the time field, a non-time value in it, values moved to other
keys of the dictionary, a duplicate JSON key; another order of the set or of the dictionary's pairs passes.

**Symbolic links (rule 9).** A Mac framework is built of links (`Versions/Current`, the framework's binary and
`Resources` at its top), and a link can point anywhere, also outside the app. The manifest lists every link with its
target, and the copy must have exactly those: a link pointing elsewhere, an extra link or a missing one is `NO MATCH`.
In an `.ipa` links are read from the archive and never created on disk. Tested on Telegram for Mac (3 links in the
App Store build, 8 in the site build): `Versions/Current` pointed at another version, an extra link to `/tmp`, a
removed link, and a link added to the iPhone `.ipa` each gave `NO MATCH`.

The manifest keeps Info.plist values as SHA-256 hashes, never the values themselves. A value with few possible
candidates (an API id is a small number) could still be recovered from its hash by trying them all, so
`manifest --private-plist-key KEY` hashes all such keys of a plist together into one entry: one long random value among
them (an API hash) makes the whole entry impossible to reverse.

Every executable must carry Apple's App Store signature, verified in pure Python: certificate chain to the pinned Apple
Root CA, every issuer in it a certificate that may issue certificates (a developer's own may not), Apple's store marker on the leaf certificate, the RSA signatures, and the signed CodeDirectory with the
pre-encryption hashes. Every architecture slice is checked (arm64, arm64_32 for Apple Watch, x86_64 for Intel Macs).

**Images actool derives from PDFs (rules 13, 14, 15).** actool rewrites every PDF of a catalog through CoreGraphics.
JPEG images inside are not copied: they are decoded and stored losslessly (Flate), with whatever JPEG decoder the build
machine uses. On an M1 Max that is the hardware decoder; Mozilla's Firefox 162.0 was built on a Bitrise M4 Pro virtual
machine, which decoded in software with chroma samples replicated instead of interpolated, so the same source picture
gave pixels up to 147/255 apart at sharp colour edges (and within 1 elsewhere). The bitmaps actool rasterizes from those
PDFs differ the same way, and bitmaps rasterized from vector PDFs differ in the anti-aliased rim of shapes (Bitwarden
2026.11.0: 39 pixels of one illustration; Firefox: 2,000 of 4.2 million, and 773 between two of our own runs). None of
this is decided by a tolerance against the reference build:

- Rule 13 (a rewritten PDF): with `manifest --source-root BUILD_TREE` the manifest records, for each PDF rendition whose
  source PDF holds JPEG images, the source file (path and sha256) and which image object came from which JPEG. The check
  parses the PDF whole (every byte: header, objects in order, the xref pointing at each object, the trailer) and requires
  it identical to the reference build's but for those image streams. Each image pixel must then be a possible decoding of
  the source JPEG: `reproducible-ipa` decodes the JPEG in pure Python, bit-exact with libjpeg-turbo's integer IDCT
  (checked on 25 JPEGs). Each channel must lie within what luma 2 from the IDCT, chroma anywhere between the decoded
  chroma samples next to the pixel (+-1) and the YCbCr to RGB conversion (+-0.5) allow; where no channel is 0 or 255
  (no clamping), the pixel's own luma must also be within 2.5 of the IDCT and its chroma within 2.25 of those samples
  (measured on the 32 images: 1.96 and 1.85 at most; the per-channel box alone needs luma 2 and chroma 1 to pass).
  Where the image's mask is 0 the pixel must be 0; where it is partly transparent the pixel is compared as displayed
  (premultiplied, +-1). All 16 such images of Firefox pass in both builds. A word drawn into the picture is caught from
  4/255 of contrast either way, a hue shift of 4, a copied 64x64 block, and a source JPEG re-encoded with its own
  quantization tables even without a change.
- Rule 14 (a bitmap rasterized from a page that draws only one JPEG image, clipped to the page; the manifest records
  the page size, the image's placement and the scale): every channel of every pixel, premultiplied, must lie between the
  lowest and highest values the source pixels under it can decode to, colour times alpha with alpha from the image's
  mask; the footprint is widened by 4 source pixels and the range by 10% plus 2, because resampling filters and
  reduced-size JPEG decoding overshoot at edges (measured: without the 10% up to 209 pixels per bitmap fail, by up to 18;
  a footprint widened by 3 leaves alpha 1 to 3 off at up to 424 pixels). Opaque pixels whose footprint nowhere clamps
  must also keep their luma and chroma within the footprint's range plus 30% of it and 2.5 (luma) or 2 (chroma)
  (measured on the 10 bitmaps: 2.30 and 1.70 at most). In flat areas that is the source value +-2.5, so a word drawn
  at 4/255 and a hue shift of 4 are caught, and a bitmap rasterized from a source with a word drawn in fails against the
  real one. What it does not catch: a pixel may take any value between the source pixels under it, so detail thinner
  than that footprint (about 4 to 6 source pixels) need not be there; a bitmap of the real source also passes against
  a source with thin extra text.
- Rule 15 (a bitmap rasterized from a vector PDF: every bitmap rendition the catalog names `NAME.pdf`, found by the
  tool itself): the manifest records a hash of the alpha plane and a hash of the colours with the anti-aliased rim (pixels with alpha 1..254 or
  next to a pixel of other alpha) blanked. The check requires both equal and the rim pixels to be valid premultiplied
  colours. Only the 1-pixel rim of existing shapes can change colour: 0.1 to 1.3% of the pixels in the bitmaps seen.

These bitmaps use CoreUI's compression 11 ("deepmap2", vImage's Deepmap2): tiles of LZFSE (or raw LZVN under 4 KB);
mode 2 stores an alpha plane, a predictor per row (none, Paeth on luma, left, up, mean) and sign-magnitude residuals of
lossless YCoCg-R with chroma halved; mode 3 raw pixels; mode 4 a palette; mode 1 raw and untiled; pixel formats gray +
alpha, RGBA 8-bit and RGBA half float. The pure-Python decoder in `reproducible-ipa` is our own
implementation of this undocumented format; it matches Apple's CoreUI byte for byte on every compression-11 rendition of
10 app copies. Bitmaps rasterized from vector PDFs are not fingerprinted by default: decoding all of them in pure
Python would take tens of minutes for Firefox (705 million pixels); name the ones a check reports.

## Mac apps

- Apple's leaf certificate is "Apple Mac OS Application Signing", marker `1.2.840.113635.100.6.1.9` (iPhone apps:
  "Apple iPhone OS Application Signing", `.6.1.3`). One app must carry one store's signatures.
- Apple signs Mac arm64 code in 16 KB pages (iPhone: 4 KB). The copy is checked against its own signature in the
  signature's page size; pages are compared with the reference build in 4 KB pages.
- Entitlements from a project's `.entitlements` files are compared as they are: Apple adds no app or team identifier to
  Mac App Store apps (it does on iPhone).
- The input is meant to be the app installed from the Mac App Store, so that macOS, not a tool, unpacks the delivery.
  The Mac code itself is not FairPlay-encrypted, but the Mac App Store delivers the package encrypted; ipatool can
  download Mac App Store packages and removes that delivery encryption. We checked Telegram for Mac both ways, the
  package and a copy installed by the Mac App Store app on 2026-12-10, with identical outputs
  (examples/telegram-macos-13.3.0/appstore/installed-copy-check.txt).

## Mac apps downloaded outside the App Store (Developer ID)

Many Mac apps also ship from the developer's site (Telegram does, with Sparkle updates). There Apple does not re-sign:
the developer signs with a Developer ID certificate that Apple issued (leaf marker `1.2.840.113635.100.6.1.13`), and Apple
only notarizes (a ticket stapled as `Contents/CodeResources`, not code). Nothing is encrypted.

- `reproducible-ipa APP M`: every executable must be signed by one team's Developer ID, and the result names that team:
  anyone with a Developer ID of their own could sign the same code, so read the team (or give `--team TEAMID` to require
  it). A copy someone else signed can still carry other entitlements; they are compared when the reference build has
  them, and named as not checked when it does not. codesign writes these signatures in BER with
  indefinite lengths; the parser reads both encodings.
- Apple's own code that Xcode copies into the app unchanged (the Swift runtime libraries of apps that support older macOS)
  keeps Apple's signature ("Software Signing", marker `1.2.840.113635.100.6.22`). Such a file passes only when it is
  byte-identical to the reference build's copy and Apple's signature on it checks out to Apple Root CA; it never counts as
  the developer's signature.
- It is a different build from the App Store one (other compile flags, the updater framework, other entitlements), so it
  needs its own manifest.
- Trust differs: the developer's own server delivers it and its updates, so it can give one person a different build;
  in the App Store the developer uploads one build for everyone. In exchange, on a Mac anyone can check exactly the copy
  they have installed and run.

## What a MATCH proves

The pre-encryption table sits in Apple's signature, and its entries are the hashes of the uploaded build's plain pages
(measured, see above); the developer takes no part in the encryption and cannot change the table without breaking
Apple's signature. A MATCH proves that the developer uploaded exactly the build the published source
produces. Keeping a match while changing a page would need a SHA-256 second preimage.

It does not prove:
- **that the encrypted bytes decrypt to that code.** The phone checks the hashes of the encrypted bytes; the plain hashes
  are Apple's signed (and undocumented) table. A false one would be signed with Apple's key in every copy, which makes
  it evidence. Only decryption removes this trust, and it guards only against Apple, which controls the operating system anyway: iOS installs
  are personalized per device, so Apple could also give one phone a special system build.
- **that a given phone received this copy.** Without a jailbreak the copy on a phone cannot be read, and with one it is
  read through that phone's iOS. Since Xcode 14 (2022) Apple no longer accepts bitcode, so it has nothing to recompile
  apps from; as far as anyone outside Apple can tell, every device gets the uploaded code, and thinning removes slices and
  resources without rewriting the code that remains.
- **that the source is safe.** That is an audit of the source; the check tells which source to audit.
- **anything about the server** or about remote settings.
- **code the app downloads after install.** An app built on React Native, Capacitor or Flutter can replace its
  logic over the air (Expo Updates, CodePush, Capacitor Live Updates, Capgo, Shorebird). Rule 12 finds these mechanisms
  in the app's files and names the server, the channel and the key that signs updates; the MATCH then carries a note
  that it covers the code the store ships, and `--strict` fails. Whether such an update is safe needs its own check.
- **that an icon actool renders at build time is pixel-exact** (rule 6): a change smaller than its rendering noise,
  4/255 per block, would pass. Everything else in asset catalogs is compared exactly, and compiled interface files
  (`.nib`, storyboards) matched byte for byte in every check here.
- **that a picture drawn from an SVG or PDF is drawn exactly the same** (rule 22): Xcode itself now and then draws one
  drawing a little differently, so we needed a line between its slips and a changed picture. This is the best one we have found
  so far. In a test with 2,248 noticeable forgeries of SVG drawings that the rule had not seen before, none of the 1,393 with
  something added, removed, recolored or turned passed; one line moved by half a point did. While we made the rule, a thin gray
  line lying exactly on an edge of the drawing passed too. PDF drawings were not forged. The result names every such picture, so look at
  both copies. If you know a better rule, please [open an issue](https://github.com/niddhogg/reproducible-ipa/issues).
- **that images actool derives from PDFs are pixel-exact** (rules 13, 14, 15): inside the slack (luma 2/255, chroma
  between neighbouring samples, the anti-aliased rim of vector shapes) a low-amplitude watermark or hidden bit channel
  would pass; content a person can see would not.

## Prebuilt code

A rebuild copies whatever machine code the build takes ready-made, so the tool asks for that code to be accounted for
separately: the survey lists it (by sha256, with the link maps saying what went into the app), and each piece needs a
proof that it was rebuilt from its own source (written by the tool when a rebuild matched) or a record that it is closed
code, byte for byte the vendor's official release. Proofs are [in-toto](https://in-toto.io) statements about a sha256; a
proof lists the prebuilt code inside that library in turn, so the check walks the whole tree. Results, trust and signed
manifests: [prebuilt-code.md](prebuilt-code.md).

## Prior work

- Telegram: reproducible builds for iOS and Android since version 5.13; the iOS check needs a decrypted copy, and its
  example result lists the app extensions and the Watch app as not checked.
- BarbossHack/reproducible: tracks messenger reproducibility; iOS via a jailbroken phone and decryption.
- A Signal for iOS check (commandersaki/signal-ios-build-verification, since November 2026): works with decrypted App
  Store copies (its documents name unfairplay for decrypting your own copy) and compares the binaries.
- UnfairPlay: decrypts App Store apps and validates the result with the pre-encryption hashes.

We found no earlier check against source without decryption, no earlier check of an Apple Watch app, and no earlier
reproduction of Telegram for Mac. "Not found" is not "never done"; corrections welcome.

## Open questions

- Apple does not document the pre-encryption table. If it changes, encrypted pages could only be checked by decrypting.
- Which variant an iPhone itself receives (one encrypted page, or all code) has been reported for iOS 26 but not measured
  here.
