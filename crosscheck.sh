#!/bin/bash
# crosscheck.sh CHECKED.app REFERENCE.app
# An independent second opinion on reproducible-ipa, with Apple's own tools only (codesign, lipo, otool) and shasum:
# no code of this project reads the signature. For every executable and architecture it takes the page hashes that the
# signature of the CHECKED copy (Mac App Store, Developer ID) carries, as codesign prints them, and compares them with
# shasum of the same pages of the REFERENCE build (your build from source). Page 0 holds the header, and code may follow
# it on the same page: everything after the load commands must be equal byte for byte, and of the load commands only the
# signature's size fields may differ (and LC_UUID, the build identifier, which is noted).
# First, codesign --verify --deep --strict checks that the CHECKED copy's signatures are valid, so the page hashes read
# from them are the signed ones. Every other file is compared with shasum; this script does not judge non-code
# differences (it points to reproducible-ipa's rules for them). macOS only. Pages Apple encrypted (iPhone apps) cannot
# be checked this way: codesign prints the hashes of the encrypted pages, not the pre-encryption table reproducible-ipa
# reads.
set -uo pipefail
[ $# -eq 2 ] || { echo "usage: crosscheck.sh CHECKED.app REFERENCE.app"; exit 2; }
C="${1%/}"; R="${2%/}"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
bad=0; same=0; total=0
if v=$(codesign --verify --deep --strict "$C" 2>&1); then echo "codesign --verify --deep --strict: the checked copy's signatures are valid"
else echo "codesign --verify --deep --strict FAILED on the checked copy: $v"; echo "crosscheck: STOP (the page hashes would come from an invalid signature)"; exit 1; fi

page_hashes_of_signature() {   # FILE ARCH -> "PAGESIZE" on line 1, then one hash per page, in order
  codesign -d -vvvvvv --arch "$2" "$1" 2>&1 | awk '
    /^Page size=/ { split($0, a, "="); print a[2] }
    /^ +[0-9]+=/ { sub(/^ +/, ""); split($0, a, "="); print a[2] }'
}

code_limit() {                 # THIN_FILE -> offset where the code signature starts (what the page hashes cover)
  otool -l "$1" | awk '/cmd LC_CODE_SIGNATURE/ { f = 1 } f && /dataoff/ { print $2; exit }'
}

header_end() {                 # THIN_FILE -> end of the Mach-O header and load commands
  otool -h "$1" | awk 'NR == 4 { print $7 + 32 }'
}

load_commands() {              # THIN_FILE -> one line per field: "LC_SEGMENT_64/__TEXT/__text.size 0x10"
  otool -l "$1" | awk '
    $1 == "Load" { cmd = seg = sect = ""; next }
    $1 == "cmd" { cmd = $2 } $1 == "sectname" { sect = $2 } $1 == "segname" { seg = $2 }
    NF > 1 { f = $1; $1 = ""; print cmd "/" seg "/" sect "." f $0 }'
}

# the only load-command fields a re-signed copy may differ in: the size of the signature and of the segment that holds it
SIGNATURE_FIELDS="LC_CODE_SIGNATURE//.datasize LC_SEGMENT_64/__LINKEDIT/.filesize LC_SEGMENT_64/__LINKEDIT/.vmsize"
not_signature_field() { case " $SIGNATURE_FIELDS LC_UUID//.uuid " in *" $1 "*) return 1;; esac; return 0; }

while IFS= read -r -d '' f; do
  rel="${f#$C/}"
  case "$rel" in */_CodeSignature/*|*/_MASReceipt/*|Contents/CodeResources|*/embedded.provisionprofile) continue;; esac
  total=$((total + 1))
  if [ ! -f "$R/$rel" ]; then echo "MISSING in reference: $rel"; bad=$((bad + 1)); continue; fi
  if ! file -b "$f" | grep -q "Mach-O"; then
    if cmp -s "$f" "$R/$rel"; then same=$((same + 1)); else echo "differs (not code; see reproducible-ipa rules): $rel"; fi
    continue
  fi
  archs=$(lipo -archs "$f" 2>&1); rarchs=$(lipo -archs "$R/$rel" 2>&1)
  if [ "$archs" != "$rarchs" ]; then echo "$rel: architectures $archs, the reference has $rarchs"; bad=$((bad + 1)); continue; fi
  for arch in $archs; do
    lipo -thin "$arch" "$f" -output "$T/c" 2>/dev/null || cp "$f" "$T/c"
    lipo -thin "$arch" "$R/$rel" -output "$T/r" 2>/dev/null || cp "$R/$rel" "$T/r"
    page_hashes_of_signature "$f" "$arch" > "$T/sig"
    ps=$(head -1 "$T/sig"); n=$(($(wc -l < "$T/sig") - 1))
    if [ -z "$ps" ] || [ "$n" -le 0 ]; then echo "$rel [$arch]: no page hashes in its signature"; bad=$((bad + 1)); continue; fi
    lim=$(code_limit "$T/r")
    rm -rf "$T/p"; mkdir "$T/p"; head -c "$lim" "$T/r" > "$T/rc"; (cd "$T/p" && split -a 6 -b "$ps" ../rc pg.)
    (cd "$T/p" && ls | sort | xargs shasum -a 256 | awk '{ print $1 }') > "$T/ours"
    diffpages=$(paste -d' ' <(tail -n +2 "$T/sig") "$T/ours" | awk '$1 != $2 { printf "%d ", NR - 1 }')
    m=$(wc -l < "$T/ours" | tr -d ' ')
    if [ "$m" != "$n" ]; then echo "$rel [$arch]: $n pages signed, the reference has $m"; bad=$((bad + 1)); continue; fi
    he=$(header_end "$T/r"); last_header_page=$(( (he - 1) / ps ))
    beyond=$(for p in $diffpages; do [ "$p" -gt "$last_header_page" ] && printf "%d " "$p"; done)
    fields=$(diff <(load_commands "$T/c") <(load_commands "$T/r") | awk '/^[<>]/ { print $2 }' | sort -u | tr '\n' ' ')
    other=$(for x in $fields; do not_signature_field "$x" && printf "%s " "$x"; done)
    cmp -s <(head -c 32 "$T/c") <(head -c 32 "$T/r") || other="${other}mach_header "
    # what follows the load commands on the header pages: code or padding, equal byte for byte
    end=$(( (last_header_page + 1) * ps )); [ "$end" -gt "$lim" ] && end=$lim
    cmp -s <(head -c "$end" "$T/c" | tail -c +$((he + 1))) <(head -c "$end" "$T/r" | tail -c +$((he + 1))) || other="${other}bytes_after_the_load_commands "
    if [ -z "$diffpages" ]; then echo "$rel [$arch]: all $n pages equal"
    elif [ -z "$beyond" ] && [ -z "$other" ]; then
      note=""; case " $fields " in *" LC_UUID//.uuid "*) note=" (and LC_UUID, the build identifier: reproducible-ipa rule 4)";; esac
      echo "$rel [$arch]: $n pages; all code pages equal; header pages ${diffpages}differ only in the signature size fields$note"
    else
      if [ -n "$beyond" ]; then
        what="$(echo $beyond | wc -w | tr -d ' ') of $n, first: $(echo $beyond | cut -d' ' -f1-8)"
      else what="header only"; fi
      echo "$rel [$arch]: PAGES DIFFER: $what${other:+; differs beyond the signature: $other}"; bad=$((bad + 1))
    fi
  done
done < <(find "$C" -type f -print0)
while IFS= read -r -d '' f; do
  rel="${f#$R/}"; case "$rel" in */_CodeSignature/*|*/embedded.provisionprofile) continue;; esac
  [ -f "$C/$rel" ] || { echo "MISSING in the checked copy: $rel"; bad=$((bad + 1)); }
done < <(find "$R" -type f -print0)
echo "files: $total, non-code files identical: $same"
[ "$bad" -eq 0 ] && echo "crosscheck: every code page equal; headers differ only in the signature size fields (and LC_UUID where noted)" || echo "crosscheck: $bad problem(s)"
[ "$bad" -eq 0 ]
