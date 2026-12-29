# Prebuilt code: libraries the build does not compile

Rebuilding an app from its source proves the code the build compiles. Most apps also take machine code ready-made: an
`.xcframework` a Swift package downloads, a static library committed to the repository, a WASM module inside a Rust
crate. A rebuild copies those files, so a match says nothing about them. And a library may itself contain another
prebuilt library, and so on.

So `MATCH` means: the app's code matches, **and** every piece of prebuilt code inside it, at every depth, was rebuilt from
its source and matched too. When that is not (yet) so, the tool says what is missing.

| Result | Exit | Meaning |
|---|---|---|
| `MATCH` | 0 | the app's code matches, and every prebuilt library inside was rebuilt from source and matches |
| `MATCH WITH CLOSED LIBRARIES` | 4 | not a plain `MATCH`: the app's code matches, but some libraries are closed code, each byte for byte the vendor's official release |
| `INCOMPLETE` | 3 | nothing differs so far, but some prebuilt code is not accounted for; the tool lists it, with where its source probably is |
| `NO MATCH` | 1 | the app differs. Prebuilt code not accounted for is listed too, but it cannot change the result: no library still to rebuild makes this build equal to the app |

Closed code is not bad in itself (a payment or identity-check SDK, say); it just cannot be rebuilt. The tool checks that it
is exactly the vendor's public release, so it was not changed for this one app, and names it. It never gives a plain `MATCH`
with closed code inside, and it does not check whether that code runs in a sandbox: that needs a review of the open code
around it (see [closed-code-cages.md](closed-code-cages.md)). Until someone has done one, count closed code as having all of
the app's rights.

## Three steps

**1. Survey the build.** After building, list the prebuilt machine code in everything the build read, and what the linker
actually loaded:

```
# Xcode: build with LD_GENERATE_MAP_FILE=YES, so the linker writes a map of every file it loaded
reproducible-ipa survey --inputs SOURCE-TREE --inputs DerivedData/SourcePackages \
    --linkmaps DerivedData/Build/Intermediates.noindex --build DerivedData/Build -o survey.json
```

The survey finds static libraries, object files, frameworks and WASM modules for iPhone, Apple Watch, Apple TV and
Vision Pro (simulator code, Mac tools and debug symbols are skipped). A library whose objects name no platform
is taken for the one its `.xcframework` slice folder names, if every copy of it lies in such a folder; otherwise it counts. The link maps tell which of them went into the
app. A file the linker loaded from anywhere else (not the inputs, not the build's own output, not Xcode) is reported as
of unknown origin. Xcode copies the ready-made libraries of Swift packages next to its own products, so the survey also
reads the `SourcePackages` folder beside the build when you leave it out, and a framework linked from the products
folder that no link map and no object list of this build accounts for is reported as of unknown origin too. A copy
that differs from a surveyed file only in its code signature (Flutter signs the engine it copies) counts as that file. Without link
maps nobody knows what was linked, so every static library found counts. A WASM module always counts: it can be embedded
in other code as bytes, which no link map shows. The tool finds modules in programs, in resource packs and written as
base64 in JavaScript, and each one needs its own proof. `reproducible-ipa wasm-scan APP-OR-FOLDER` lists them all; the
encrypted pages of an App Store copy cannot be searched, so scan your build too.

A Flutter app also takes in Dart's core libraries, which Flutter downloads already compiled
(`flutter_patched_sdk_product/platform_strong.dill`) and compiles into the app together with the app's own Dart code. No link
map shows that file. Give Flutter's download folder to the survey (`--inputs FLUTTER/bin/cache/artifacts/engine/common`):
when the app holds compiled Dart code, the file needs a proof like any other library, and without it in the survey the
result stays `INCOMPLETE`. Google builds it on Intel processors; built on Apple silicon it differs in one byte (the sign of
`double.nan`), so rebuild it with the Intel Dart SDK (Rosetta is enough).

A compiler's own runtime (`libclang_rt`) counts as Xcode's only when it comes from Xcode. When a project brings another
compiler, as Chromium does, its ready-made runtime is prebuilt code like any other. If the output is stripped and there is no
link map, the tool says it does not know whether the runtime went in, and the result stays `INCOMPLETE`.

For each prebuilt file the survey notes where its source probably is: the Swift package that brought it (from
`Package.resolved`: repository, version, commit) and the build machine's paths inside it (like
`/builds/worker/checkouts/...`). That is a hint for whoever rebuilds it, not proof.

**2. Rebuild each library, any way you like, and compare.** The same form as for an app: their file, then yours.

```
reproducible-ipa THEIR-libfoo.a YOUR-libfoo.a --source https://github.com/owner/foo@COMMIT --version 1.2 \
    --prebuilt foo-survey.json
```

Static libraries are compared object by object; one exception, checked by content, is the version stub Xcode writes when it
packs a library into a framework (`NAME_vers.o`, only the expected text and the number 1.0). Whether it matches or not, the
tool writes a **proof** to `~/.reproducible-ipa/proofs/NAME/VERSION/` (or `$REPRODUCIBLE_IPA_HOME`). Nobody writes proofs by
hand.

`--prebuilt` is the survey of the library's own build (with `--outputs YOUR-libfoo.a`, which tells it what went into the
library). Without it the library counts as rebuilt, but whatever prebuilt code is inside it stays unknown, so apps using it
stay `INCOMPLETE`. Nesting works the same at every depth: a library is accounted for only when everything inside it is.

**The same library shipped twice.** Some packages hold one file for `arm64` and another for `arm64` and `arm64e`. When the
part the app has is byte for byte the same in both, it is one library and needs one proof. A single other byte makes it another
library.

**When only a part of a library is linked.** Your rebuild may differ from the developer's archive in objects the linker never
took. With the linker's map the proof can show that every object that did go in matches, byte for byte. The whole archive
still reads `DIFFERS`, and the proof names what differs. For a WebAssembly module (linked by `wasm-ld`):

```
reproducible-ipa THEIR-lib.rlib YOUR-lib.rlib --source URL@COMMIT --prebuilt lib-survey.json \
    --link-map module.map --link-output linked.wasm --shipped THEIR-module.wasm
```

If other programs changed the module after the link (`wasm-bindgen`, `wasm-opt`), add the end of the run (`--run-end`), those
programs (`--replay-tool TARBALL=RELEASE-URL`, or `--replay-crate` for one built from crates.io) and each step
(`--replay-step`). The tool checks each program against the checksum its project published, runs the steps again and requires
the same bytes. **This is the one thing that goes online and runs other programs**: it fetches checksums from github.com and
index.crates.io, and runs the programs in a macOS sandbox without network, so it works only on a Mac. A linker that cannot
write a map can give its `--trace` output instead (`--link-trace`, with `--no-map-reason`).

Closed code cannot be rebuilt. Download the vendor's official release and compare:

```
reproducible-ipa THEIR-FILE FILE-FROM-THE-OFFICIAL-RELEASE --closed https://vendor.example/sdk-1.0.zip --vendor "Vendor" \
    --xcframework Vendor.xcframework      # optional: macOS codesign checks the vendor's signature on it
```

**3. Check the app.** Against your own build, give its survey; a published manifest carries its survey and its proofs:

```
reproducible-ipa App.ipa my-build.ipa --prebuilt survey.json
reproducible-ipa manifest my-build.ipa --prebuilt survey.json -o manifest.json     # to publish
```

## Whose proofs count

- **Against your own build:** only proofs in your own store (`~/.reproducible-ipa/proofs`), that is, libraries you rebuilt
  yourself. Others' proofs are shown, not counted: you rebuilt to avoid trusting anyone.
- **Against a published manifest:** the proofs inside it, as you already rely on whoever made the manifest.
- A proof whose format is newer than the tool is not counted ("update the tool"). A tool version found to write false
  proofs goes on a list in later versions; its proofs stop counting.

## Your own trust policy

You may decide to take some prebuilt files on trust, say a vendor SDK your company accepts. List them by sha256 (never by
name: a name is easy to fake) and pass the file:

```
{"trust": [{"sha256": "628a9875...", "why": "vendor SDK we accept"}]}

reproducible-ipa App.ipa manifest.json --trust policy.json
```

The result names them as trusted by you but stays `INCOMPLETE`: trust is your decision, not a check, so it never makes a
`MATCH`. The policy is always the checker's own file: a manifest cannot carry one.

## Signed manifests

A signature says who made a manifest and that nobody changed it since. It does not replace the check; it closes another
hole: anyone can publish a manifest and call it ours.

- A developer's CI on GitHub signs it with `actions/attest` (a GitHub artifact attestation): the signature names the
  repository, the workflow and the commit. Check with `--signed-by github:OWNER/REPO` (uses the GitHub CLI, `gh`).
- Anyone else signs with Sigstore: `cosign sign-blob manifest.json --bundle manifest.json.sigstore.json`. The signature goes
  into a public log, so one person cannot quietly get a different manifest. Check with `--signed-by IDENTITY` (an email or
  URI; uses `cosign`).

Without `--signed-by` the tool says whether a manifest is signed and does not check it. With it, a wrong or missing
signature is `NO MATCH`. These two checks use `gh` and `cosign`, which go online. So does making a proof with `--replay-tool` or
`--replay-crate` (see step 2). Everything else stays offline.

## What this does not cover

- What is inside closed code. The tool checks that it is the vendor's release, not what it does.
- Code shipped as something other than machine code: JavaScript, Hermes bytecode (React Native). Not surveyed yet.
- A forged proof. The tool checks a proof's record again, but anyone can write a file in which every field is right. Only
  your own rebuild, or a signature of someone you trust, closes that.
- With `--link-trace`, and with a map of a module that has no function names, the tie between the link and the shipped file is
  weaker: a trace that leaves out an object is not noticed.
- The compilers themselves (Xcode, Swift, clang). They are the trusted base, as in every reproducible-builds project.
  Not so the code a toolchain puts into the app: the Rust standard library rustup downloads ready-made ends up inside every
  Rust library. Survey `RUSTUP_HOME` too (`--inputs`), and it counts like any other prebuilt code.
- Bazel builds (Telegram) need link maps through `--linkopt`; without them every static library found counts.
