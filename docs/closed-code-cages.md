# Closed code in a cage, on iPhone

A rebuild proves that an app is its published source. Closed code inside it (an analytics SDK, an identity check,
a vendor library) cannot be rebuilt, so the most a check can say about it is that it is the vendor's official
release. What it does is the vendor's secret.

How much that matters depends on where the closed code runs.

## Linked into the app: a black box with all of the app's rights

On iOS, native code linked into an app (static library or framework, Swift, Objective-C, C or Rust alike) runs in the
app's own process. It shares the app's memory, Keychain groups, files, entitlements and network. iOS has no boundary
inside a process.

We showed this with a throwaway notes app: a linked "analytics SDK", called only as `start()`, read the app's
encryption key from the Keychain and from memory and decrypted the note the app had only shown as ciphertext. On
iPhone, Apple Watch and Mac alike. The same SDK moved into a separate process on the Mac reached neither the key
nor the note. (That was a plain second process: it still had the network.)

An App Store app on iPhone cannot start a process of its own. Two cages are left, and both hold when used correctly.

**Neither can hold a native library.** The closed code has to be JavaScript or WebAssembly. An app that uses a closed
native SDK (`.framework`, `.a`) cannot cage it as it is; it has to replace it with such a version, if there is one. An
app extension is not a way out either: it runs in its own process, but its network cannot be taken away, and the app
cannot start it when it needs it.

## Cage 1: a WebView (separate process)

The closed code ships as JavaScript or WebAssembly and runs in a `WKWebView`. WebKit runs the page in its own
WebContent process with its own sandbox. The app talks to it only through the message handlers it registers.

Tested from inside the cage (iPhone simulator): no Keychain API exists in a page; the app's memory is in another
process; `file://` reads of the app container and system files fail; the only bridge is one-way and returns nothing;
storage and cookies are the WebView's own; the pasteboard is refused.

What it does **not** close by itself:
- **The network.** A page can send data out (an image, a beacon) from any origin. Close it with a `WKContentRuleList`
  that blocks everything, or allows only the vendor's host, and a CSP. With the rule on, the probe was blocked.
- **The bridge.** Whatever the app's own handlers pass into the page, the closed code has. Keep the channel narrow
  (for analytics: an event name, never the user's data) and accept only a fixed message shape back.

Good for: SDKs that also have a web version, including ones with UI and camera (`getUserMedia`), and whole closed user
interfaces built for the web. A larger test of the same cage, a full Flutter interface built for the web, held 74 ways
out where the uncaged version leaked about 45.

Costs: one more process (tens of MB), slower first start; Lockdown Mode disables WebAssembly in every WebView, so an
app needs a plain fallback screen for it.

## Cage 2: WebAssembly in an interpreter inside the app

The closed code ships as a `.wasm` module run by a small open interpreter linked into the app (we used wasm3, which
needs no JIT, so no special entitlement). The module can touch only its own linear memory and can call only the
functions the app imports into it. WebAssembly has no system calls: files, network and Keychain cannot even be
named.

Tested: every read outside the module's memory was stopped by the interpreter. One honest weak point, shown: an import
that trusts a pointer and length from the module without checking `[ptr, ptr+len)` lets the module read the app's
memory (a planted secret leaked); the bounds-checked version blocked it.

Good for: pure computation (key-sharing math, parsers, codecs) where nothing should leave the app: there is no
network unless the app gives it one.

Costs: interpreted, so slower (about 2x on a Mac, up to 13x in a debug build on the simulator); no UI, no camera; the
boundary is the interpreter and every import, not a process.

## When closed code may be called "sandboxed"

The `reproducible-ipa` tool does not decide this. It always reports closed code as `MATCH WITH CLOSED LIBRARIES`, because
condition 5 cannot be read from the files: someone has to review the open code around the cage. All five conditions must
hold. The first four can be read from the IPA; the fifth is a review by an AI model, with the answer kept by the hash of
the reviewed code, so it is repeated only when that code changes.

| # | Condition | WebView | Interpreter | Checked from |
|---|---|---|---|---|
| 1 | No closed native code in any executable (app, extensions, frameworks); no `dlopen` of non-system libraries | yes | yes | the IPA |
| 2 | Closed code only as bundled JS/WASM with a pinned hash; nothing fetched at run time (FairPlay encrypts executables only, so this bundle's hash is readable in any App Store copy) | yes | yes | the IPA |
| 3 | The host (WebView set-up and message handlers, or the interpreter and its import table) is open and rebuilt | yes | yes; no JIT pages, no dynamic-codesigning entitlement | the IPA |
| 4 | A network restriction is in place (content rule list, CSP) | yes | none needed unless an import gives network | the IPA |
| 5 | What the bridge passes in and out is safe: no keys, files, memory, other handlers or network; every import bounds-checks guest pointers | yes | yes | the open source, by review |

A test set of good and leaky bridges and imports, with the right answers, measures the AI review.

Labels on our results website, not in the tool: **MATCH · ALL OPEN** (nothing closed), **MATCH · SANDBOXED** (closed code only in a cage meeting all
five), **MATCH · BLACK BOX** (closed code linked in), **NO MATCH**.

## Who does this today

Of the 20 large privacy-relevant apps we check, none: every closed library we found (Braze, Sumsub, Veriff, a
key-sharing library, Google reCAPTCHA, Setapp) is native code linked into the app with its full rights, and none can be
caged as it is. What replacing it would take:

| Library | Version that can run in a cage |
|---|---|
| Sumsub, Veriff (identity checks) | the vendor's web version |
| Braze (customer messaging) | the vendor's web version, without push notifications |
| Key-sharing library | would have to be built as WebAssembly |
| Google reCAPTCHA | Google's web version, and the app's server has to accept its answers |
| Setapp (subscription check) | none that we know of |
