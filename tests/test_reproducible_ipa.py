#!/usr/bin/env python3
"""Tests of reproducible-ipa on a small app made here: no App Store copy, no network, nothing of a third party.

A tiny arm64 Mach-O is written byte by byte, its code pages are "encrypted", and it is signed the way the App Store signs
(a CodeDirectory with the table of hashes before encryption, a CMS signature) under a certificate chain of our own; the
tool is told to take that chain's root for Apple's. Everything else is the shipped code. Most tests are attacks: each
changes the app, the archive, the signature or the manifest in one way, and the check must not say MATCH.

usage: python3 tests/test_reproducible_ipa.py        (needs the openssl command)
"""
import argparse, base64, collections, contextlib, copy, hashlib, importlib.machinery, importlib.util, io, json, os, plistlib, shutil, struct, subprocess, sys
import tempfile, unittest, unittest.mock, warnings, zipfile, zlib

sys.dont_write_bytecode = True
TOOL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'reproducible-ipa')
_loader = importlib.machinery.SourceFileLoader('reproducible_ipa', TOOL)
tool = importlib.util.module_from_spec(importlib.util.spec_from_loader('reproducible_ipa', _loader))
_loader.exec_module(tool)

_home = tempfile.mkdtemp(prefix='ripa-home-'); os.environ['REPRODUCIBLE_IPA_HOME'] = _home   # never the user's own store
EMPTY_SURVEY = os.path.join(_home, 'empty-survey.json')
with open(EMPTY_SURVEY, 'w') as _f:
    json.dump(dict(format='reproducible-ipa/prebuilt-survey/1', items=[], unknown=[], link_maps=1), _f)

PAGE, BASE = 4096, 0x100000000
TEXT, STUBS, GOT, LINKEDIT, SIGNATURE = 0x1000, 0x5000, 0x6000, 0x7000, 0x8000      # file offsets
SIGNATURE_SIZE = 0x3000
CONST = 0x4000                                                                       # __TEXT,__const
ENCRYPTED = range(2, 5)                                                              # code pages the "store" encrypts
ENTITLEMENTS = plistlib.dumps({'com.example.right': True})


def sha256(b):
    return hashlib.sha256(b).digest()


# ---------------------------------------------------------------- a certificate chain like Apple's

CERTIFICATES = {   # name: (issuer, extensions)
    'root': ('root', 'basicConstraints=critical,CA:TRUE\n'),
    'apple-ca': ('root', 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n'),
    'store': ('apple-ca', 'basicConstraints=critical,CA:FALSE\n1.2.840.113635.100.6.1.3=DER:0500\n'),
    'developer-id': ('apple-ca', 'basicConstraints=critical,CA:FALSE\n1.2.840.113635.100.6.1.13=DER:0500\n'),
    'distribution': ('apple-ca', 'basicConstraints=critical,CA:FALSE\n1.2.840.113635.100.6.1.4=DER:0500\n'),
    'developer': ('apple-ca', 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'),
    'forged-store': ('developer', 'basicConstraints=critical,CA:FALSE\n1.2.840.113635.100.6.1.3=DER:0500\n'),
}


def openssl(*args):
    return subprocess.run(['openssl', *args], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def make_certificates(d):
    """Write the chain to folder d; return the fingerprint of its root."""
    for name, (issuer, extensions) in CERTIFICATES.items():
        p = os.path.join(d, name)
        with open(p + '.ext', 'w') as f: f.write(extensions)
        openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', p + '.key', '-out', p + '.csr',
                '-subj', f'/CN={name}/OU=TEAM123456')
        by = (['-signkey', p + '.key'] if issuer == name else
              ['-CA', f'{d}/{issuer}.pem', '-CAkey', f'{d}/{issuer}.key', '-CAcreateserial'])
        openssl('x509', '-req', '-in', p + '.csr', *by, '-days', '30', '-extfile', p + '.ext', '-out', p + '.pem')
    with open(d + '/chain.pem', 'w') as out:
        for name in ('root', 'apple-ca', 'developer'):
            with open(f'{d}/{name}.pem') as f: out.write(f.read())
    return sha256(openssl('x509', '-in', d + '/root.pem', '-outform', 'DER')).hex()


# ---------------------------------------------------------------- a small executable

def stub(i, slot, register):
    """adrp x16, GOT ; ldr x16, [x16, #slot] ; br x16"""
    delta = (GOT - ((STUBS + 12 * i) & ~0xfff)) >> 12
    return struct.pack('<3I', 0x90000010 | (delta & 3) << 29 | (delta >> 2) << 5, 0xf9400010 | slot << 10 | register << 5,
                       0xd61f0200)


def executable(plain=b'good', hidden=b'good', slots=(0, 1), register=16, subtype=0, unsigned=False, extra=b'', rel=None):
    """The bytes before the signature: a header page, four code pages (`plain` starts the first, which stays open, `hidden`
    the third, which the store encrypts), a page of stubs, the GOT (two slots for one symbol), linker data. unsigned: as
    Xcode leaves it with CODE_SIGNING_ALLOWED=NO (no LC_CODE_SIGNATURE, __LINKEDIT ends the file). extra: one more load
    command. rel: (GOT slot, low bit): a 32-bit relative pointer to that slot at the start of __TEXT,__const (page 4,
    encrypted), as a Swift key path has."""
    def section(name, segment_name, off, size):
        return struct.pack('<16s16s2Q8I', name, segment_name, BASE + off, size, off, 0, 0, 0, 0, 0, 0, 0)

    def segment(name, off, size, *sections):
        return struct.pack('<2I16s4Q4I', 0x19, 72 + 80 * len(sections), name, BASE + off, size, off, size, 5, 5,
                           len(sections), 0) + b''.join(sections)
    stubs = b''.join(stub(i, s, register) for i, s in enumerate(slots))
    commands = [segment(b'__TEXT', 0, GOT, section(b'__text', b'__TEXT', TEXT, CONST - TEXT),
                        section(b'__const', b'__TEXT', CONST, 16), section(b'__stubs', b'__TEXT', STUBS, len(stubs))),
                segment(b'__DATA_CONST', GOT, PAGE, section(b'__got', b'__DATA_CONST', GOT, 16)),
                segment(b'__LINKEDIT', LINKEDIT, PAGE + (0 if unsigned else SIGNATURE_SIZE)),
                struct.pack('<4I', 0x80000034, 16, LINKEDIT, 64),                       # LC_DYLD_CHAINED_FIXUPS
                struct.pack('<6I', 0x2C, 24, ENCRYPTED[0] * PAGE, len(ENCRYPTED) * PAGE, 0, 0),     # LC_ENCRYPTION_INFO_64
                struct.pack('<2I', 0x1B, 24) + b'U' * 16] + ([extra] if extra else []) + \
               ([] if unsigned else [struct.pack('<4I', 0x1D, 16, SIGNATURE, SIGNATURE_SIZE)])    # LC_CODE_SIGNATURE
    header = struct.pack('<8I', 0xfeedfacf, 0x100000c, subtype, 2, len(commands), sum(map(len, commands)), 0, 0)
    nops = b'\x1f\x20\x03\xd5' * (PAGE // 4)
    imports = struct.pack('<7I', 0, 0, 28, 32, 1, 1, 0) + struct.pack('<I', 1) + b'_f\0'
    const = struct.pack('<i', (GOT + 8 * rel[0] - CONST) | rel[1]) if rel else b''
    pages = [header + b''.join(commands), plain + nops[len(plain):], nops, hidden + nops[len(hidden):],
             const + nops[len(const):], stubs,
             struct.pack('<2Q', 1 << 63, 1 << 63), imports]
    return b''.join(p.ljust(PAGE, b'\0') for p in pages)


def signed(code, certificates=None, signer='store', table=None, entitlements=ENTITLEMENTS, leave_out_entitlements=False,
           encrypt=True):
    """`code` with a signature. certificates: the folder of the chain; with it the code pages are encrypted first, as the
    App Store does (None: an ad-hoc signature, as a build has; encrypt=False: signed by the developer, nothing encrypted).
    table: another build whose page hashes go into the table of hashes before encryption: a lie about this one."""
    def pages(b): return [bytes(b[i:i + PAGE]) for i in range(0, SIGNATURE, PAGE)]
    before = b''.join(map(sha256, pages(table or code)))
    code = bytearray(code)
    if certificates and encrypt:
        info = code.index(struct.pack('<2I', 0x2C, 24))
        struct.pack_into('<I', code, info + 16, 1)                                        # cryptid
        for p in ENCRYPTED: code[p * PAGE:(p + 1) * PAGE] = bytes(x ^ 0x5a for x in code[p * PAGE:(p + 1) * PAGE])
    xml = struct.pack('>2I', 0xfade7171, 8 + len(entitlements)) + entitlements
    special = sha256(xml) + bytes(4 * 32)                                                  # slots 5, 4, 3, 2, 1
    now = b''.join(map(sha256, pages(code)))
    identifier = b'com.example.app\0'
    hash_at = 96 + len(identifier) + len(special); before_at = hash_at + len(now)
    directory = struct.pack('>9I4BI', 0xfade0c02, before_at + len(before), 0x20500, 0, hash_at, 96, 5, SIGNATURE // PAGE,
                            SIGNATURE, 32, 2, 0, 12, 0).ljust(88, b'\0')
    directory += struct.pack('>2I', 0, before_at) + identifier + special + now + before
    blobs = [(0, directory)] + ([] if leave_out_entitlements else [(5, xml)])
    if certificates:
        path = os.path.join(certificates, 'directory')
        with open(path, 'wb') as f: f.write(directory)
        cms = openssl('cms', '-sign', '-binary', '-md', 'sha256', '-in', path, '-signer', f'{certificates}/{signer}.pem',
                      '-inkey', f'{certificates}/{signer}.key', '-certfile', f'{certificates}/chain.pem', '-outform', 'DER')
        blobs.append((0x10000, struct.pack('>2I', 0xfade0b01, 8 + len(cms)) + cms))
    at = 12 + 8 * len(blobs); index = body = b''
    for slot, b in blobs:
        index += struct.pack('>2I', slot, at + len(body)); body += b
    signature = struct.pack('>3I', 0xfade0cc0, at + len(body), len(blobs)) + index + body
    assert len(signature) <= SIGNATURE_SIZE
    return bytes(code) + signature.ljust(SIGNATURE_SIZE, b'\0')


def universal(*parts, align=None):
    """A universal file of (subtype in the table, slice) pairs; align: {subtype: log2 alignment in the table}."""
    table = struct.pack('>2I', 0xcafebabe, len(parts)); body = b''; at = 0x4000
    for subtype, b in parts:
        table += struct.pack('>5I', 0x100000c, subtype, at + len(body), len(b), (align or {}).get(subtype, 14))
        body += b.ljust((len(b) + 0x3fff) & ~0x3fff, b'\0')
    return table.ljust(at, b'\0') + body


# ---------------------------------------------------------------- the tests

@unittest.skipUnless(shutil.which('openssl'), 'needs openssl')
class Check(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.certificates = tempfile.mkdtemp(); cls.addClassCleanup(shutil.rmtree, cls.certificates)
        cls.apple_root = tool.APPLE_ROOT_CA_SHA256
        tool.APPLE_ROOT_CA_SHA256 = make_certificates(cls.certificates)

    @classmethod
    def tearDownClass(cls):
        tool.APPLE_ROOT_CA_SHA256 = cls.apple_root

    def setUp(self):
        t = tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup); self.tmp = t.name
        self.build = self.app('build', signed(executable()))
        self.manifest = os.path.join(self.tmp, 'manifest.json')
        self.run_tool('manifest', self.build, '-o', self.manifest)

    def store(self, code, **kw):
        return signed(code, self.certificates, **kw)

    def app(self, name, exe, **files):
        """NAME/Example.app with this executable; more files as path=bytes ('/' written as '__')."""
        app = os.path.join(self.tmp, name, 'Example.app'); os.makedirs(app)
        content = {'Example': exe, 'main.jsbundle': b'good()', 'Info.plist': plistlib.dumps(
            {'CFBundleExecutable': 'Example', 'CFBundleIdentifier': 'com.example.app', 'CFBundleShortVersionString': '1.0',
             'CFBundleVersion': '1'})}
        content.update({k.replace('__', '/'): v for k, v in files.items()})
        for rel, b in content.items():
            p = os.path.join(app, rel); os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, 'wb') as f: f.write(b)
        return app

    def run_tool(self, *argv, survey=True):
        """(exit code, output) of the command line. The test apps have no prebuilt code: a build gets an empty survey
        unless the test gives its own (or survey=False)."""
        tool.STORES_SEEN.clear(); tool.DEVELOPER_TEAMS.clear(); tool.ZIP_LINKS.clear()
        argv = list(argv)
        if survey and '--prebuilt' not in argv and argv and (argv[0] == 'manifest' or (
                argv[0] not in ('check', 'survey', 'rules', '--rules') and len(argv) > 1 and not argv[1].endswith('.json')
                and not os.path.isfile(argv[0]) or (len(argv) > 1 and os.path.isdir(argv[1])))):
            argv += ['--prebuilt', EMPTY_SURVEY]
        out = io.StringIO(); before = sys.argv; sys.argv = ['reproducible-ipa', *argv]
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out): code = tool.main()
        except SystemExit as e: code = e.code
        finally: sys.argv = before
        return code or 0, out.getvalue()

    def check(self, copy, *options, reference=None):
        return self.run_tool(copy, reference or self.manifest, *options)

    def assertMatch(self, copy, *options, **kw):
        code, out = self.check(copy, *options, **kw)
        self.assertEqual(code, 0, out); self.assertIn('\nMATCH: ', out)
        return out

    def assertRefused(self, copy, why, *options, code=1, **kw):
        got, out = self.check(copy, *options, **kw)
        self.assertEqual(got, code, out); self.assertNotIn('\nMATCH: ', out); self.assertIn(why, out)
        return out

    def archive(self, app, *entries, leave_out=()):
        """An .ipa of app; entries: (name, bytes, is a symbolic link)."""
        path = os.path.join(self.tmp, 'copy.ipa')
        with warnings.catch_warnings(), zipfile.ZipFile(path, 'w') as z:
            warnings.simplefilter('ignore')
            for d, _, names in os.walk(app):
                for n in names:
                    rel = os.path.relpath(os.path.join(d, n), app)
                    if rel not in leave_out: z.write(os.path.join(d, n), 'Payload/Example.app/' + rel)
            for name, data, link in entries:
                i = zipfile.ZipInfo(name); i.create_system = 3; i.external_attr = (0o120777 if link else 0o100644) << 16
                z.writestr(i, data)
        return path

    # the honest cases

    def test_store_copy_matches_the_build(self):
        copy = self.app('copy', self.store(executable()))
        out = self.assertMatch(copy, '--strict')
        self.assertIn('3 encrypted page(s) match', out)
        self.assertMatch(copy, reference=self.build)                # the build itself instead of its manifest
        self.assertMatch(self.archive(copy))

    def test_the_other_of_two_equal_got_slots(self):                # rule 3
        self.assertIn('rule 3', self.assertMatch(self.app('copy', self.store(executable(slots=(1, 1))))))

    def test_relative_pointer_to_the_other_got_slot(self):           # rule 3, Swift key paths in __TEXT,__const
        b = self.app('b-rel', signed(executable(rel=(0, 1))))
        m = os.path.join(self.tmp, 'm-rel.json'); self.run_tool('manifest', b, '-o', m)
        out = self.assertMatch(self.app('c-rel', self.store(executable(rel=(1, 1)))), reference=m)
        self.assertIn('GOT reference outside the stubs match it for the other GOT pick (rule 3)', out)
        self.assertMatch(self.app('c-rel0', self.store(executable(rel=(0, 1)))), reference=m)
        self.assertRefused(self.app('c-rel2', self.store(executable(rel=(1, 0)))), 'encrypted page 4 does NOT match',
                           reference=m)                                     # the indirect bit is compared
        self.assertRefused(self.app('c-rel3', self.store(executable(rel=(2, 1)))), 'encrypted page 4 does NOT match',
                           reference=m)                                     # not a twin slot

    # other code

    def test_framework_posing_as_apples(self):
        exe = self.store(executable())
        build = self.app('b2', signed(executable()), **{'Frameworks/UIKit.framework/UIKit': signed(executable())})
        manifest = os.path.join(self.tmp, 'm2.json'); self.run_tool('manifest', build, '-o', manifest)
        copy = self.app('c2', exe, **{'Frameworks/UIKit.framework/UIKit': self.store(executable())})
        self.assertRefused(copy, "named like Apple's system framework UIKit, but not signed by Apple", reference=manifest)

    def test_changed_open_page(self):
        self.assertRefused(self.app('copy', self.store(executable(plain=b'evil'))), 'page 1 differs')

    def test_changed_encrypted_page(self):
        self.assertRefused(self.app('copy', self.store(executable(hidden=b'evil'))),
                           "encrypted page 3 does NOT match Apple pre-encrypt hash")

    def test_not_signed_by_the_store(self):
        self.assertRefused(self.app('copy', signed(executable())), 'not signed by Apple')

    def test_page_changed_after_signing(self):
        exe = bytearray(self.store(executable())); exe[TEXT:TEXT + 4] = b'evil'
        self.assertRefused(self.app('copy', bytes(exe)), 'does not match its own signature')

    def test_signature_forged_with_a_developer_certificate(self):
        exe = self.store(executable(hidden=b'evil'), signer='forged-store', table=executable())
        self.assertRefused(self.app('copy', exe), 'may not issue certificates')

    def test_developer_id_signature_with_a_false_table(self):
        exe = self.store(executable(hidden=b'evil'), signer='developer-id', table=executable())
        self.assertRefused(self.app('copy', exe), 'not an App Store one', '--team', 'TEAM123456')

    def test_stub_that_loads_through_another_register(self):
        self.assertRefused(self.app('copy', self.store(executable(register=0))), 'page 5 differs')

    def test_universal_slices_reordered_and_realigned(self):
        # Rocket.Chat Watch 4.79.0: lipo put arm64_32 first and gave arm64 2^15; the App Store copy has arm64 first, both 2^14
        two = lambda f: ((0, f(executable())), (2, f(executable(subtype=2))))
        build = self.app('ubuild', universal(*reversed(two(signed)), align={0: 15}))
        code, out = self.run_tool(self.app('ucopy', universal(*two(self.store))), build)
        self.assertEqual(code, 0, out)
        self.assertRefused(self.app('ucopy2', universal(*two(self.store), align={2: 12})), 'universal header', reference=build)
        self.assertRefused(self.app('ucopy3', universal(two(self.store)[0])), 'architectures', reference=build)

    def test_app_intents_protocols_in_another_order(self):
        # rule 11: Onion Browser 3.5.0, two builds of one source: only the order in these three keys differed
        def sha_of(p, m, m2, more=''):
            return tool.actions_sha(('{"actions":{"A":{"systemProtocols":%s,"systemProtocolMetadata":%s,"systemProtocolMetadataV2":%s%s}}}' % (p, m, m2, more)).encode())
        one = sha_of('["x","y"]', '["x",{"e":1},"y",{"e":2}]', '["x",{},"y",{}]')
        self.assertIsNotNone(one)
        self.assertEqual(one, sha_of('["y","x"]', '["y",{"e":2},"x",{"e":1}]', '["y",{},"x",{}]'))
        for other in (sha_of('["x"]', '["x",{"e":1},"y",{"e":2}]', '["x",{},"y",{}]'),               # one protocol less
                      sha_of('["x","z"]', '["x",{"e":1},"y",{"e":2}]', '["x",{},"y",{}]'),           # another one
                      sha_of('["x","y","y"]', '["x",{"e":1},"y",{"e":2}]', '["x",{},"y",{}]'),       # one twice
                      sha_of('["x","y"]', '["x",{"e":2},"y",{"e":1}]', '["x",{},"y",{}]'),           # values swapped
                      sha_of('["x","y"]', '["x",{"e":1},"y",{"e":3}]', '["x",{},"y",{}]')):          # a value changed
            self.assertNotEqual(one, other)
        self.assertNotEqual(sha_of('[]', '[]', '[]', ',"list":["a","b"]'), sha_of('[]', '[]', '[]', ',"list":["b","a"]'))   # any other list
        self.assertNotEqual(sha_of('[]', '["x",1,"x",2]', '[]'), sha_of('[]', '["x",2,"x",1]', '[]'))                       # a name twice

    def test_app_intents_metadata_in_another_order(self):
        # rule 11: Xcode 26.6 writes extract.actionsdata collections and version.json keys in random order (Lantern 11.0.0)
        meta = 'Metadata.appintents__'
        ours = {meta + 'version.json': b'{"version":"3.0","toolsVersion":"17F113"}',
                meta + 'extract.actionsdata': b'{"actions":{},"resolvableInputTypes":[{"a":1},{"b":2}],"version":1}'}
        theirs = {meta + 'version.json': b'{"toolsVersion":"17F113","version":"3.0"}',
                  meta + 'extract.actionsdata': b'{"version":1,"resolvableInputTypes":[{"b":2},{"a":1}],"actions":{}}'}
        build = self.app('ibuild', signed(executable()), **ours)
        code, out = self.run_tool(self.app('icopy', self.store(executable()), **theirs), build)
        self.assertEqual(code, 0, out); self.assertIn('version.json: the same App Intents metadata, keys in another order', out)
        self.assertRefused(self.app('icopy2', self.store(executable()), **{**theirs, meta + 'version.json':
                           b'{"toolsVersion":"17F114","version":"3.0"}'}), 'beyond rule 11', reference=build)
        self.assertRefused(self.app('icopy3', self.store(executable()), **{**theirs, meta + 'version.json':
                           b'{"toolsVersion":"17F113","version":"3.0","version":"3.0"}'}), 'beyond rule 11', reference=build)
        code, out = self.run_tool(self.app('icopy4', self.store(executable()), **theirs), build, '--strict')
        self.assertEqual(code, 1, out)

    def test_bytes_after_the_signature(self):
        self.assertRefused(self.app('copy', self.store(executable()) + b'evil'), 'bytes after the signature')

    def test_second_slice_in_a_file_the_build_has_thin(self):
        good, evil = self.store(executable()), executable(plain=b'evil', subtype=1)
        self.assertRefused(self.app('copy', universal((1, evil), (0, good))), 'architectures')
        self.assertRefused(self.app('copy2', universal((0, signed(executable(plain=b'evil'))), (0, good))), 'two arm64 slices')
        self.assertRefused(self.app('copy3', universal((0, good))), 'universal file')

    def test_missing_entitlements(self):
        exe = self.store(executable(), leave_out_entitlements=True)
        self.assertRefused(self.app('copy', exe), 'entitlements the signature covers are missing')

    def test_other_entitlements(self):
        for i, rights in enumerate(({'com.example.right': True, 'more': True}, {'com.example.right': 1})):
            exe = self.store(executable(), entitlements=plistlib.dumps(rights))
            self.assertRefused(self.app(f'copy{i}', exe), 'entitlements differ')

    # other files

    def test_changed_added_and_missing_files(self):
        exe = self.store(executable())
        self.assertRefused(self.app('changed', exe, main__jsbundle=b''), 'main/jsbundle: not in the reference build')
        app = self.app('evil', exe); open(app + '/main.jsbundle', 'w').write('evil()')
        self.assertRefused(app, 'main.jsbundle: differs')
        app = self.app('less', exe); os.remove(app + '/main.jsbundle')
        self.assertRefused(app, 'main.jsbundle: missing')

    def test_code_hidden_in_the_folders_that_are_not_compared(self):
        exe = self.store(executable())
        for i, rel in enumerate(('SC_Info/evil.dylib', '_CodeSignature/evil.sh', 'x/_MASReceipt/receipt', 'SC_Info/evil.sinf',
                                 'embedded.mobileprovision')):
            app = self.app(f'copy{i}', exe); os.makedirs(os.path.dirname(f'{app}/{rel}') or app, exist_ok=True)
            with open(f'{app}/{rel}', 'wb') as f: f.write(executable() if i > 2 else b'evil')
            self.assertRefused(app, f'{rel}: not in the reference build')

    def test_symbolic_link(self):
        app = self.app('copy', self.store(executable())); os.symlink('/tmp/evil', app + '/link')
        self.assertRefused(app, "symbolic link to '/tmp/evil'")
        self.assertRefused(self.archive(self.app('copy2', self.store(executable())), ('Payload/Example.app/link', '/tmp/evil', True)),
                           "symbolic link to '/tmp/evil'")

    def test_property_list_with_a_key_twice(self):
        app = self.app('copy', self.store(executable()))
        info = plistlib.loads(open(app + '/Info.plist', 'rb').read()); info['CFBundleVersioN'] = 'evil'
        data = plistlib.dumps(info, fmt=plistlib.FMT_BINARY).replace(b'CFBundleVersioN', b'CFBundleVersion')
        with open(app + '/Info.plist', 'wb') as f: f.write(data)
        self.assertRefused(app, 'Info.plist cannot be read', code=2)

    def test_names_cannot_write_to_the_terminal(self):
        app = self.app('copy', self.store(executable()))
        with open(app + '/x\x1b[2J\nMATCH: all is well‮', 'w') as f: f.write('x')
        out = self.assertRefused(app, '\\x1b[2J\\nMATCH')
        self.assertNotIn('\x1b', out); self.assertNotIn('‮', out)

    # the archive

    def test_archive_that_lists_a_path_twice(self):
        app = self.app('copy', self.store(executable())); name = 'Payload/Example.app/main.jsbundle'
        self.assertRefused(self.archive(app, (name, 'evil()', False), (name, 'good()', False), leave_out=('main.jsbundle',)),
                           'twice', code=2)

    def test_archive_names_that_are_not_plain(self):
        app = self.app('copy', self.store(executable()))
        for name in ('Payload/./Example.app/link', 'Payload//Example.app/link', 'Payload/Example.app/../../x', '/etc/x'):
            self.assertRefused(self.archive(app, (name, '/tmp/evil', True)), 'unsafe path in archive', code=2)

    def test_archive_names_that_differ_by_case(self):
        app = self.app('copy', self.store(executable()))
        path = self.archive(app, ('Payload/Example.app/main.jsbundle', 'evil()', False),
                            ('Payload/Example.app/MAIN.jsbundle', 'good()', False), leave_out=('main.jsbundle',))
        code, out = self.check(path)
        self.assertIn(code, (1, 2)); self.assertNotIn('\nMATCH: ', out)          # 2 where the disk folds case, 1 elsewhere

    def test_archive_with_something_beside_the_app(self):
        app = self.app('copy', self.store(executable()))
        self.assertRefused(self.archive(app, ('Payload/Evil.APP/Evil', 'x', False)), 'Payload must hold one .app', code=2)

    # the manifest

    def edit_manifest(self, change):
        with open(self.manifest) as f: m = json.load(f)
        change(m); path = os.path.join(self.tmp, 'edited.json')
        with open(path, 'w') as f: json.dump(m, f)
        return path

    def test_manifest_with_gaps(self):
        evil = self.app('copy', self.store(executable(plain=b'evil')))
        data = open(evil + '/Example', 'rb').read()
        short = self.edit_manifest(lambda m: m['files']['Example']['slices']['arm64'].update(pages=m['files']['Example']['slices']['arm64']['pages'][:1]))
        self.assertRefused(evil, 'not every code page has a hash', code=2, reference=short)
        bare = self.edit_manifest(lambda m: m['files'].update(Example={'sha256': hashlib.sha256(data).hexdigest(), 'size': len(data)}))
        self.assertRefused(evil, 'the main executable is not in', reference=bare)
        for key in ('links', 'files', 'bundle_id'):
            self.assertRefused(evil, f'no valid "{key}"', code=2, reference=self.edit_manifest(lambda m: m.pop(key)))

    def test_strict_leaves_nothing_out(self):
        self.assertRefused(self.app('copy', self.store(executable())), 'exclude each other', '--strict', '--ignore', 'Example', code=2)

    # a build left unsigned (CODE_SIGNING_ALLOWED=NO): compared as codesign lays it out, nothing else is given away

    def unsigned_build(self):
        build = self.app('unsigned', executable(unsigned=True))
        manifest = os.path.join(self.tmp, 'unsigned.json')
        self.run_tool('manifest', build, '-o', manifest)
        return build, manifest

    def test_unsigned_build(self):
        build, manifest = self.unsigned_build()
        copy = self.app('copy', self.store(executable()))
        out = self.assertMatch(copy, reference=build)
        self.assertIn('3 encrypted page(s) match', out)
        self.assertMatch(copy, reference=manifest)
        self.assertRefused(copy, 'entitlements NOT CHECKED', '--strict', reference=manifest)   # an unsigned build has none

    def test_unsigned_build_and_a_changed_copy(self):
        build, manifest = self.unsigned_build()
        for ref in (build, manifest):
            self.assertRefused(self.app('c1' + ref[-4:], self.store(executable(plain=b'evil'))), 'page 1 differs', reference=ref)
            self.assertRefused(self.app('c2' + ref[-4:], self.store(executable(hidden=b'evil'))),
                               'encrypted page 3 does NOT match', reference=ref)
            rpath = struct.pack('<3I', 0x8000001C, 24, 12) + b'/evil\0'.ljust(12, b'\0')     # one more load command
            self.assertRefused(self.app('c3' + ref[-4:], self.store(executable(extra=rpath))), 'NOT ALLOWED: header field',
                               reference=ref)

    # rule 8 from the project: entitlements files, build settings, executables without a file, iCloud environment

    EXT = 'PlugIns/Ext.appex/'
    IDS = {'application-identifier': 'TEAM123456.com.example.app', 'com.apple.developer.team-identifier': 'TEAM123456'}
    EXT_IDS = {'application-identifier': 'TEAM123456.com.example.app.ext', 'com.apple.developer.team-identifier': 'TEAM123456'}

    def two_executables(self, name, main, ext, signer=None):
        """An app with an extension; main/ext: entitlements dicts of a store copy, or None for an unsigned build."""
        sign = (lambda e: self.store(executable(), entitlements=plistlib.dumps(e))) if signer else (lambda e: executable(unsigned=True))
        info = plistlib.dumps({'CFBundleExecutable': 'Ext', 'CFBundleIdentifier': 'com.example.app.ext'})
        return self.app(name, sign(main), **{self.EXT.replace('/', '__') + 'Ext': sign(ext),
                                             self.EXT.replace('/', '__') + 'Info.plist': info})

    def project_file(self, entitlements):
        path = os.path.join(self.tmp, 'App.entitlements')
        with open(path, 'wb') as f: f.write(plistlib.dumps(entitlements))
        return path

    def from_project(self, copy, file_entitlements, *extra):
        if not getattr(self, '_pbuild', None): self._pbuild = self.two_executables('pbuild', None, None)
        build = self._pbuild
        return self.check(copy, '--team', 'TEAM123456', '--entitlements', 'Example=' + self.project_file(file_entitlements),
                          *extra, reference=build)

    def test_project_entitlements_and_an_extension_without_a_file(self):
        copy = self.two_executables('copy', {'com.example.right': True, **self.IDS}, self.EXT_IDS, signer=True)
        code, out = self.from_project(copy, {'com.example.right': True})
        self.assertEqual(code, 0, out); self.assertIn('(no .entitlements file)', out); self.assertNotIn('NOT CHECKED', out)
        # the extension carries a right its project never asked for
        evil = self.two_executables('evil', {'com.example.right': True, **self.IDS},
                                    {**self.EXT_IDS, 'com.apple.security.get-task-allow': True}, signer=True)
        code, out = self.from_project(evil, {'com.example.right': True})
        self.assertEqual(code, 1, out); self.assertIn('Ext: entitlements differ', out)

    def test_build_settings_in_the_entitlements_file(self):
        group = {'com.apple.security.application-groups': ['group.com.example.shared']}
        copy = self.two_executables('copy', {**group, **self.IDS}, self.EXT_IDS, signer=True)
        file = {'com.apple.security.application-groups': ['group.$(BASE_BUNDLE_ID).shared']}
        code, out = self.from_project(copy, file)
        self.assertEqual(code, 2, out); self.assertIn('give its value with --build-setting', out)
        code, out = self.from_project(copy, file, '--build-setting', 'BASE_BUNDLE_ID=com.example')
        self.assertEqual(code, 0, out)
        code, out = self.from_project(copy, file, '--build-setting', 'BASE_BUNDLE_ID=com.other')
        self.assertEqual(code, 1, out); self.assertIn('Example: entitlements differ', out)

    def test_mac_sandbox_keys_xcode_drops_for_iphone(self):
        # measured with Xcode 26.6: an iPhone build keeps only application-groups of com.apple.security.* (BlueWallet 8.0.4)
        group = {'com.apple.security.application-groups': ['group.com.example.shared']}
        mac = {'com.apple.security.app-sandbox': True, 'com.apple.security.network.client': True,
               'com.apple.security.device.camera': True}
        copy = self.two_executables('copy', {**group, **self.IDS}, self.EXT_IDS, signer=True)
        code, out = self.from_project(copy, {**group, **mac})
        self.assertEqual(code, 0, out); self.assertIn('com.apple.security.app-sandbox dropped (Xcode keeps only application-groups', out)
        code, out = self.from_project(copy, {**group, **mac}, '--strict')
        self.assertEqual(code, 1, out)
        # application-groups is never dropped, and a sandbox key the copy has but the file has not is refused
        code, out = self.from_project(copy, {**mac})
        self.assertEqual(code, 1, out); self.assertIn('Example: entitlements differ', out)
        extra = self.two_executables('extra', {**group, **self.IDS, 'com.apple.security.network.server': True}, self.EXT_IDS, signer=True)
        code, out = self.from_project(extra, {**group})
        self.assertEqual(code, 1, out); self.assertIn('com.apple.security.network.server', out)

    def test_icloud_environment_added_by_the_profile(self):
        containers = {'com.apple.developer.ubiquity-container-identifiers': ['iCloud.com.example.app']}
        env = {'com.apple.developer.icloud-container-environment': 'Production'}
        copy = self.two_executables('copy', {**containers, **env, **self.IDS}, self.EXT_IDS, signer=True)
        code, out = self.from_project(copy, containers)
        self.assertEqual(code, 0, out); self.assertIn('Production added (the file declares iCloud containers)', out)
        code, out = self.from_project(copy, containers, '--strict')
        self.assertEqual(code, 1, out)
        # without iCloud containers in the project the key has no business being there
        bare = self.two_executables('bare', {**env, **self.IDS}, self.EXT_IDS, signer=True)
        code, out = self.from_project(bare, {})
        self.assertEqual(code, 1, out); self.assertIn('icloud-container-environment', out)

    # rule 16: a Siri intent definition records the build machine's macOS

    def intent(self, version=b'25G83', name=b'Quick Action', extra=b''):
        return (b'<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">\n<dict>\n\t<key>INIntentDefinitionModelVersion</key>\n'
                b'\t<string>1.2</string>\n\t<key>INIntentDefinitionSystemVersion</key>\n\t<string>' + version +
                b'</string>\n\t<key>INIntentTitle</key>\n\t<string>' + name + b'</string>\n' + extra + b'</dict>\n</plist>\n')

    def intent_reference(self):
        build = self.app('ibuild', signed(executable()), **{'Base.lproj__W.intentdefinition': self.intent()})
        manifest = os.path.join(self.tmp, 'intent.json')
        self.run_tool('manifest', build, '-o', manifest)
        return manifest

    def test_intent_definition_built_on_another_macos(self):
        manifest = self.intent_reference()
        copy = self.app('copy', self.store(executable()), **{'Base.lproj__W.intentdefinition': self.intent(b'26C62')})
        out = self.assertMatch(copy, reference=manifest)
        self.assertIn("build machine's macOS (26C62)", out)
        self.assertRefused(copy, 'rule 16, --strict', '--strict', reference=manifest)

    def test_intent_definition_changed(self):
        manifest = self.intent_reference()
        for i, data in enumerate((self.intent(b'26C62', name=b'Quick Evil'),               # another value
                                  self.intent(b'evil'),                                     # not a macOS build
                                  self.intent(b'26C62', extra=b'\t<key>INIntentDefinitionSystemVersion</key>\n'
                                                              b'\t<string>25G83</string>\n'))):  # the key twice
            copy = self.app(f'copy{i}', self.store(executable()), **{'Base.lproj__W.intentdefinition': data})
            self.assertRefused(copy, 'differs beyond rule 16', reference=manifest)

    # rule 19: a compiled Core Data model, written in an order that varies, once for every target

    def model_app(self, name, exe, main, kit, mom=b'model', kit_mom=b'model'):
        return self.app(name, exe, **{'B.momd__V 1.omo': main, 'B.momd__V 1.mom': mom,
                                      'PlugIns__K.bundle__B.momd__V 1.omo': kit, 'PlugIns__K.bundle__B.momd__V 1.mom': kit_mom})

    def model_reference(self, **kw):
        m = os.path.join(self.tmp, 'models.json')
        self.run_tool('manifest', self.model_app('models', signed(executable()), b'order 1', b'order 2', **kw), '-o', m)
        return m

    def test_data_model_in_an_order_this_build_also_wrote(self):
        manifest = self.model_reference()
        copy = self.model_app('copy', self.store(executable()), b'order 2', b'order 2')
        self.assertIn('rule 19', self.assertMatch(copy, reference=manifest))
        self.assertRefused(copy, 'rule 19, --strict', '--strict', reference=manifest)

    def test_data_model_this_build_never_wrote(self):
        copy = self.model_app('copy', self.store(executable()), b'order 3', b'order 2')
        self.assertRefused(copy, 'V 1.omo: differs', reference=self.model_reference())

    def test_data_model_made_of_another_model(self):
        manifest = self.model_reference(kit_mom=b'another model')
        copy = self.model_app('copy', self.store(executable()), b'order 2', b'order 2', kit_mom=b'another model')
        self.assertRefused(copy, 'V 1.omo: differs', reference=manifest)

    # rule 20: a compiled nib whose outlet collections ibtool wrote in another order

    @staticmethod
    def nib(order=('a', 'b', 'c'), members=(1, 2), outlet='x', fallback=0, spare=False, end=b'LNE\0', same_name=False,
            views=(1, 2), shared=False):
        """A NIBArchive: a root, two views, outlet collections in this order, one plain outlet."""
        def num(n):
            out = b''
            while True:
                b, n = n & 0x7f, n >> 7
                if not n: return out + bytes([b | 0x80])
                out += bytes([b])
        classes = [(b'NSObject\0', ()), (b'UIView\0', ()), (b'NSArray\0', ()), (b'NSString\0', ()), (tool.NIB_COLLECTION, ()),
                   (b'UIRuntimeOutletConnection\0', ()), (b'MyView\0', (fallback,))]
        objs = [(0, [('UINibObjectsKey', 10, 3), ('UINibConnectionsKey', 10, 4)]), (1, [('tag', 0, b'\1')]), (6, [('tag', 0, b'\2')]),
                (2, [('NSInlinedValue', 5, b'')] + [('UINibEncoderEmptyKey', 10, v) for v in views]), (2, [])]
        conns = []
        for n in order:
            i = len(objs); conns.append(i); text = b'a' if same_name else n.encode()
            objs += [(4, [('UILabel', 10, i + 1), ('UISource', 10, 1), ('UIDestination', 10, i + 2)]), (3, [('NS.bytes', 8, text)]),
                     (2, [('NSInlinedValue', 5, b'')] + [('UINibEncoderEmptyKey', 10, m) for m in members])]
        i = len(objs); conns.append(i)
        objs += [(5, [('UILabel', 10, i + 1), ('UISource', 10, 1), ('UIDestination', 10, 2)]), (3, [('NS.bytes', 8, outlet.encode())])]
        objs[4] = (2, [('NSInlinedValue', 5, b'')] + [('UINibEncoderEmptyKey', 10, c) for c in conns])
        if shared: objs[1][1].append(('subviews', 10, conns[0] + 2))                      # a view reads the first collection's list too
        if spare: objs.append((3, [('NS.bytes', 8, b'hidden')]))
        keys = sorted({k for _, fs in objs for k, _, _ in fs}); o = v = b''; nv = 0
        for c, fs in objs:
            o += num(c) + num(nv) + num(len(fs)); nv += len(fs)
            for k, t, b in fs:
                v += num(keys.index(k)) + bytes([t]) + (struct.pack('<I', b) if t == 10 else num(len(b)) + b if t == 8 else b)
        ks = b''.join(num(len(k)) + k.encode() for k in keys)
        cs = b''.join(num(len(n)) + num(len(x)) + struct.pack(f'<{len(x)}I', *x) + n for n, x in classes)
        at = [50, 50 + len(o), 50 + len(o) + len(ks), 50 + len(o) + len(ks) + len(v)]
        return b'NIBArchive' + struct.pack('<10I', 1, 10, len(objs), at[0], len(keys), at[1], nv, at[2], len(classes), at[3]) + o + ks + v + cs + end

    def nib_reference(self):
        m = os.path.join(self.tmp, 'nib.json')
        self.run_tool('manifest', self.app('nib', signed(executable()), **{'V.nib': self.nib()}), '-o', m)
        return m

    def test_nib_with_outlet_collections_in_another_order(self):
        manifest = self.nib_reference()
        copy = self.app('copy', self.store(executable()), **{'V.nib': self.nib(order=('c', 'a', 'b'))})
        self.assertIn('rule 20', self.assertMatch(copy, reference=manifest))
        self.assertRefused(copy, 'rule 20, --strict', '--strict', reference=manifest)

    def test_nib_with_the_members_of_a_collection_in_another_order(self):
        manifest = self.nib_reference()
        for i, order in enumerate((('a', 'b', 'c'), ('b', 'c', 'a'))):
            copy = self.app(f'copy{i}', self.store(executable()), **{'V.nib': self.nib(order=order, members=(2, 1))})
            self.assertIn('V.nib: the same interface, its outlet collections written in another order, and the members of some of them too',
                          self.assertMatch(copy, reference=manifest))
            self.assertRefused(copy, 'rule 20, --strict', '--strict', reference=manifest)
        self.assertNotEqual(tool.nib_sha(self.nib(shared=True)), tool.nib_sha(self.nib(shared=True, members=(2, 1))))

    def test_nib_changed(self):
        manifest = self.nib_reference()
        for i, data in enumerate((self.nib(order=('a', 'b', 'd')), self.nib(order=('a', 'b')),      # another or a missing property
                                  self.nib(members=(1,)), self.nib(members=(1, 1)), self.nib(members=(2, 1, 1)),  # other members
                                  self.nib(views=(2, 1)),                                           # another list in another order
                                  self.nib(outlet='y'), self.nib(fallback=1), self.nib(end=b'LNE\1'),
                                  self.nib(spare=True), self.nib(same_name=True), self.nib()[:-4], self.nib() + b'more')):
            copy = self.app(f'copy{i}', self.store(executable()), **{'V.nib': data})
            self.assertRefused(copy, 'V.nib: differs beyond rule 20', reference=manifest)

    # rule 10: the App Intents phrase index holds its build time and a version id, the name of the .version file beside it

    ID, OTHER = '619679deb61c87a8e499afe138dd2777', '4cfd01e7b61c87a8e499afe138dd2701'

    @staticmethod
    def nlu(id=ID, time=1764449409, phrases=b'turn on the light', twice=False):
        """A phrase index: a FlatBuffer whose root field 1 is a table with the time (field 1) and the id (field 2), stored
        as an uncompressed LZFSE block."""
        text = phrases + (id.encode() if twice else b'')
        head = struct.pack('<I', 12) + struct.pack('<4H', 8, 8, 0, 4)            # root at 12; its vtable at 4: field 1 at +4
        root = struct.pack('<iI', 8, 16)                                         # the table meta at 16 + 16 = 32
        meta_vt = struct.pack('<5H', 10, 20, 0, 8, 4) + bytes(2)                 # at 20: field 1 at +8, field 2 at +4
        meta = struct.pack('<iIQ', 12, 12, time)                                 # at 32; the id's string at 36 + 12 = 48
        raw = head + root + meta_vt + meta + struct.pack('<I', 32) + id.encode() + bytes(4) + text
        return b'bvx-' + struct.pack('<I', len(raw)) + raw + b'bvx$'

    def nlu_app(self, name, exe, data, version=ID, content=b'', **more):
        d = 'en.lproj/nlu.appintents/'
        return self.app(name, exe, **{d + 'nlu.lzfse': data, d + version + '.version': content}, **more)

    def nlu_reference(self, **k):
        m = os.path.join(self.tmp, 'nlu.json')
        self.run_tool('manifest', self.nlu_app('nlu', signed(executable()), self.nlu(**k)), '-o', m)
        return m

    def test_phrase_index_with_another_time_and_id(self):
        raw = tool.lzfse_decode(self.nlu(), whole=True)
        self.assertEqual((tool.nlu_time_offset(raw), tool.nlu_id_offset(raw)), (40, 52))
        manifest = self.nlu_reference()
        copy = self.nlu_app('time', self.store(executable()), self.nlu(time=1764449999))
        self.assertIn('equal but for the build time (rule 10)', self.assertMatch(copy, reference=manifest))
        copy = self.nlu_app('id', self.store(executable()), self.nlu(id=self.OTHER, time=1764449999), self.OTHER)
        self.assertIn('the version id, which is also the name of the .version file beside it (rule 10)', self.assertMatch(copy, reference=manifest))
        self.assertRefused(copy, 'nlu.lzfse: differs (--strict)', '--strict', reference=manifest)

    def test_phrase_index_changed(self):
        manifest = self.nlu_reference(); o = self.OTHER; index = 'nlu.appintents/nlu.lzfse: '
        for i, (data, version, content, more) in enumerate((
                (self.nlu(id=o, phrases=b'turn on the LIGHT'), o, b'', {}),                   # other phrases
                (self.nlu(id=o, time=5), o, b'', {}),                                         # not a time
                (self.nlu(id=o), self.ID, b'', {}),                                           # the file keeps the old name
                (self.nlu(id=o), o[::-1], b'', {}),                                           # the file has a third name
                (self.nlu(id=o), o, b'more', {}),                                             # something in the .version file
                (self.nlu(id=o), o, b'', {'en.lproj/nlu.appintents/x.version': b''}),         # a second .version file
                (self.nlu(id=o.upper()), o.upper(), b'', {}),                                 # not an id as Xcode writes it
                (self.nlu(id=o, twice=True), o, b'', {}))):
            copy = self.nlu_app(f'copy{i}', self.store(executable()), data, version, content, **more)
            self.assertRefused(copy, index, reference=manifest)
        copy = self.nlu_app('name', self.store(executable()), self.nlu(), o)                  # only the file's name is another
        self.assertRefused(copy, f'{o}.version: not in the reference build', reference=manifest)

    # rule 19, second half: a compiled Core Data model whose list of an entity and its heirs momc wrote in another order

    FAMILY = {'Audio': 'Message', 'Contact': None, 'Message': None, 'Text': 'Message', 'Video': 'Message'}

    @staticmethod
    def mom(model):
        """A compiled model as momc writes it: a keyed archive with one NSEntityDescription for every entity."""
        objs = ['$null']; at = {}
        for n in model: at[n] = len(objs); objs += [{}, n]
        for n, up in model.items():
            objs[at[n]] = {'NSEntityName': plistlib.UID(at[n] + 1), 'NSProperties': plistlib.UID(0),
                           'NSSuperentity': plistlib.UID(at[up] if up else 0)}
        return plistlib.dumps({'$archiver': 'NSKeyedArchiver', '$objects': objs}, fmt=plistlib.FMT_BINARY)

    @staticmethod
    def omo(order=(0, 2, 3, 4), entity=2, other=(4, 3), twice=False, end=b'end.'):
        """Its optimized form: a head, a list that is not one of a parent and its heirs, that list, the parent's number."""
        one = struct.pack(f'>Q{len(order)}QI', len(order), *order, entity)
        return b'momv2$' + bytes(74) + struct.pack(f'>Q{len(other)}QI', len(other), *other, 2) + one * (2 if twice else 1) + end

    def family_app(self, name, exe, omo, mom=None):
        return self.app(name, exe, **{'M.momd/V.omo': omo, 'M.momd/V.mom': mom or self.mom(self.FAMILY)})

    def family_reference(self, **k):
        m = os.path.join(self.tmp, 'family.json')
        self.run_tool('manifest', self.family_app('family', signed(executable()), self.omo(**k)), '-o', m)
        return m

    def test_data_model_with_a_family_in_another_order(self):
        manifest = self.family_reference()
        copy = self.family_app('copy', self.store(executable()), self.omo(order=(4, 0, 3, 2)))
        self.assertIn('M.momd/V.omo: the same compiled data model', self.assertMatch(copy, reference=manifest))
        self.assertRefused(copy, 'M.momd/V.omo: differs (rule 19, --strict)', '--strict', reference=manifest)

    def test_data_model_changed(self):
        manifest = self.family_reference()
        for i, omo in enumerate((self.omo(order=(4, 0, 3, 1)), self.omo(order=(4, 0, 3, 3)), self.omo(order=(4, 0, 2)),   # other members
                                 self.omo(order=(4, 0, 3, 2), other=(3, 4)),                     # another list in another order
                                 self.omo(order=(4, 0, 3, 2), entity=1), self.omo(order=(4, 0, 3, 2), end=b'End.'),
                                 self.omo(order=(4, 0, 3, 2), twice=True), self.omo(order=(4, 0, 3, 2))[:-1])):
            copy = self.family_app(f'copy{i}', self.store(executable()), omo)
            self.assertRefused(copy, 'M.momd/V.omo: differs', reference=manifest)
        # another plain model beside it: both files are refused, also when the family is the same
        copy = self.family_app('plain', self.store(executable()), self.omo(order=(4, 0, 3, 2)), self.mom(dict(self.FAMILY, Contact='Text')))
        self.assertRefused(copy, 'M.momd/V.omo: differs', reference=manifest)
        copy = self.family_app('renamed', self.store(executable()), self.omo(order=(4, 0, 3, 2)),
                              self.mom({('Card' if k == 'Contact' else k): v for k, v in self.FAMILY.items()}))
        self.assertRefused(copy, 'M.momd/V.omo: differs', reference=manifest)

    def test_data_model_the_reading_does_not_cover(self):
        two = dict(self.FAMILY, Video='Text')                                    # a parent whose heir has an heir: two lists needed
        self.assertEqual(tool.model_families(self.mom(two)), {2: {0, 2, 3, 4}, 3: {3, 4}})
        self.assertIsNone(tool.model_sha(self.omo(), self.mom(two)))
        self.assertIsNone(tool.model_sha(self.omo(twice=True), self.mom(self.FAMILY)))
        self.assertIsNone(tool.model_families(self.mom({'A': 'B', 'B': 'A'})))   # a circle
        self.assertIsNone(tool.model_families(b'not a plist'))
        self.assertIsNone(tool.model_sha(b'other!' + self.omo()[6:], self.mom(self.FAMILY)))

    # the developer's own .ipa (e.g. attached to a GitHub release): signed by the developer, not encrypted, not Apple's word

    def test_developers_own_copy(self):
        copy = self.app('copy', self.store(executable(), signer='distribution', encrypt=False))
        out = self.assertMatch(copy)
        self.assertIn("the developer's own copy (signed by team TEAM123456, not by Apple)", out)
        self.assertIn('no Apple hashes are involved', out)
        self.assertNotIn('encrypted page', out)
        self.assertMatch(copy, '--team', 'TEAM123456')
        self.assertRefused(copy, 'expected OTHER12345', '--team', 'OTHER12345')

    def test_developers_own_copy_changed(self):
        self.assertRefused(self.app('copy', self.store(executable(plain=b'evil'), signer='distribution', encrypt=False)),
                           'page 1 differs')
        exe = bytearray(self.store(executable(), signer='distribution', encrypt=False)); exe[TEXT:TEXT + 4] = b'evil'
        self.assertRefused(self.app('copy2', bytes(exe)), 'does not match its own signature')

    def test_developers_own_copy_with_a_false_table(self):
        # the developer writes the table of hashes before encryption: an encrypted page must never pass by it
        exe = self.store(executable(hidden=b'evil'), signer='distribution', table=executable())
        self.assertRefused(self.app('copy', exe), 'not an App Store one')


# ---------------------------------------------------------------- prebuilt code

def obj(payload, platform=2, cpu=0x100000c):
    """A small Mach-O object file for a platform (2 iOS, 4 watchOS, 7 iOS simulator) with some bytes of 'code'."""
    lc = struct.pack('<6I', 0x32, 24, platform, 0x110000, 0x110000, 0)
    return struct.pack('<7I', 0xfeedfacf, cpu, 0, 1, 1, len(lc), 0) + b'\0' * 4 + lc + payload


def macho_with(symbols=(), sections=(), filetype=1, platform=2):
    """A thin arm64 Mach-O (object, or with filetype 6 a dylib) for iOS with these sections ((segment, section)) and
    defined symbols ((name, external)) in __TEXT,__text."""
    secs = [(b'__TEXT', b'__text')] + [(g.encode(), n.encode()) for g, n in sections]
    seg = struct.pack('<2I16s4Q4I', 0x19, 72 + 80 * len(secs), b'', 0, 0x100, 0, 0x100, 7, 7, len(secs), 0) + b''.join(
        struct.pack('<16s16s2Q8I', n, g, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) for g, n in secs)
    bv = struct.pack('<6I', 0x32, 24, platform, 0x110000, 0x110000, 0)
    strtab = b'\0'; ents = b''
    for nm, ext in symbols:
        ents += struct.pack('<IBBHQ', len(strtab), 0x0e | (1 if ext else 0), 1, 0, 0); strtab += nm.encode() + b'\0'
    head = 32; cmds_len = len(seg) + len(bv) + 24
    symoff = head + cmds_len; stroff = symoff + len(ents)
    st = struct.pack('<6I', 0x2, 24, symoff, len(symbols), stroff, len(strtab))
    return struct.pack('<8I', 0xfeedfacf, 0x100000c, 0, filetype, 3, cmds_len, 0, 0) + seg + bv + st + ents + strtab


def uleb(n):
    out = b''
    while True:
        x = n & 0x7f; n >>= 7
        out += bytes([x | (0x80 if n else 0)])
        if not n: return out


def wasm_section(sid, body, name=None):
    if name is not None: body = uleb(len(name)) + name.encode() + body
    return bytes([sid]) + uleb(len(body)) + body


def wasm_object(defined=(), local=(), extra=b''):
    """A WASM object file as rustc writes rlib members for wasm32: a 'linking' section whose symbol table defines
    functions (not local ones in `defined`, local ones in `local`)."""
    syms = b''
    for i, n in enumerate(list(defined) + list(local)):
        flags = 0x2 if n in local else 0
        syms += b'\0' + uleb(flags) + uleb(i) + uleb(len(n)) + n.encode()
    table = uleb(len(defined) + len(local)) + syms
    linking = uleb(2) + bytes([8]) + uleb(len(table)) + table
    return b'\0asm\x01\0\0\0' + wasm_section(0, linking, 'linking') + wasm_section(0, extra, 'producers')


def wasm_module(functions=(), imports=0, data=b''):
    """A WASM module with `imports` imported functions and a name section naming its own `functions`."""
    imp = b''.join(uleb(3) + b'env' + uleb(2) + b'f%d' % i + b'\0' + uleb(0) for i in range(imports))
    names = b''.join(uleb(imports + i) + uleb(len(n)) + n.encode() for i, n in enumerate(functions))
    fn = uleb(len(functions)) + names
    return (b'\0asm\x01\0\0\0' + (wasm_section(2, uleb(imports) + imp) if imports else b'') +
            wasm_section(0, data, 'data-only') + wasm_section(0, bytes([1]) + uleb(len(fn)) + fn, 'name'))


def gnu_ar(*members):
    """A static library in GNU ar form (as rustc writes rlibs for wasm32): a '/' symbol table, a '//' name table."""
    out = b'!<arch>\n'
    def put(name, data):
        nonlocal out
        out += f'{name:<16}{0:<12}{0:<6}{0:<6}{644:<8}{len(data):<10}`\n'.encode() + data + (b'\n' if len(data) % 2 else b'')
    put('/', b'\0\0\0\0')
    longs = b''.join(n.encode() + b'/\n' for n, _ in members if len(n) > 15)
    if longs: put('//', longs)
    off = 0
    for n, body in members:
        if len(n) > 15: put(f'/{off}', body); off += len(n) + 2
        else: put(n + '/', body)
    return out


def wasm_layout_of(b):
    """(name, offset, size) of each section of a WASM module, written here apart from the tool, as wasm-ld's map names them."""
    def rd(i):
        r = sh = 0
        while True:
            x = b[i]; i += 1; r |= (x & 0x7f) << sh; sh += 7
            if x < 0x80: return r, i
    names = {1: 'TYPE', 2: 'IMPORT', 3: 'FUNCTION', 7: 'EXPORT', 10: 'CODE', 11: 'DATA'}
    i, out = 8, []
    while i < len(b):
        sid = b[i]; n, j = rd(i + 1)
        if sid == 0: ln, k = rd(j); nm = f'CUSTOM({b[k:k + ln].decode()})'
        else: nm = names[sid]
        out.append((nm, i, j + n - i)); i = j + n
    return out


def code_layout_of(b):
    """(offset as wasm-ld's map writes it, size) of each function body, written here apart from the tool."""
    def rd(i):
        r = sh = 0
        while True:
            x = b[i]; i += 1; r |= (x & 0x7f) << sh; sh += 7
            if x < 0x80: return r, i
    i = 8
    while i < len(b):
        sid = b[i]; n, j = rd(i + 1)
        if sid == 10:
            c, k = rd(j); out = []
            for _ in range(c): m, k2 = rd(k); out.append((i + k - j, k2 + m - k)); k = k2 + m
            return out
        i = j + n
    return []


def wasm_ld_map_text(module, entries):
    """A map as wasm-ld --Map writes it for `module`: its sections, and the inputs [(section, 'path(member)' or 'path',
    symbol)] under that section (under the last one where the small test module has no such section). Under CODE, one
    line per function body at its real place, the CODE entries giving their inputs in order."""
    lay = wasm_layout_of(module); have = {nm for nm, _, _ in lay}
    lines = ['    Addr      Off     Size Out     In      Symbol']
    for k, (nm, off, size) in enumerate(lay):
        lines.append(f'       - {off:8x} {size:8x} {nm}')
        if nm == 'CODE':
            code = [(src, sym) for sec, src, sym in entries if sec == 'CODE']
            for q, (o, n) in enumerate(code_layout_of(module)):
                src, sym = code[q] if q < len(code) else ('/tmp/own.o', f'own{q}')
                lines.append(f'       - {o:8x} {n:8x}         {src}:({sym})')
            continue
        for sec, src, sym in entries:
            if sec == nm or (sec not in have and k == len(lay) - 1):
                lines.append(f'       - {off + 1:8x} {4:8x}         {src}:({sym})')
    return '\n'.join(lines) + '\n'


def ar(*members):
    """A static library (BSD ar with long names, as Apple's libtool writes it) of (name, bytes)."""
    out = b'!<arch>\n'
    for name, body in members:
        n = name.encode(); n += b'\0' * (-len(n) % 8)
        data = n + body
        out += f'#1/{len(n):<13}{0:<12}{0:<6}{0:<6}{100644:<8}{len(data):<10}`\n'.encode() + data
        if len(data) % 2: out += b'\n'
    return out


def vers_stub(fw):
    """Exactly what Xcode writes into FW_vers.o: the version text and the number 1.0, two symbols, nothing else."""
    text = f'@(#)PROGRAM:{fw}  PROJECT:{fw}-1\n'.encode() + b'\0'
    data = text + b'\0' * (-len(text) % 8) + struct.pack('<d', 1.0)
    names = b'\0' + f'_{fw}VersionString'.encode() + b'\0' + f'_{fw}VersionNumber'.encode() + b'\0'
    seg = 72 + 80; sym = 24
    hdr = 32 + seg + sym
    sect = struct.pack('<16s16sQQIIIIIIII', b'__const', b'__TEXT', 0, len(data), hdr, 3, 0, 0, 0, 0, 0, 0)
    lc_seg = struct.pack('<II16sQQQQiiII', 0x19, seg, b'', 0, len(data), hdr, len(data), 7, 7, 1, 0) + sect
    symoff = hdr + len(data); stroff = symoff + 32
    lc_sym = struct.pack('<6I', 0x2, sym, symoff, 2, stroff, len(names))
    syms = struct.pack('<IBBHQ', 1, 0x0f, 1, 0, 0) + struct.pack('<IBBHQ', 2 + len(fw) + 14, 0x0f, 1, 0, len(data) - 8)
    return struct.pack('<8I', 0xfeedfacf, 0x100000c, 0, 1, 2, seg + sym, 0, 0) + lc_seg + lc_sym + data + syms + names


@unittest.skipUnless(shutil.which('openssl'), 'needs openssl')
class Prebuilt(unittest.TestCase):
    """Prebuilt code inside a build: surveyed, then each piece accounted for by a proof of a rebuild or a closed record."""

    def setUp(self):
        t = tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup); self.tmp = t.name
        h = os.path.join(self.tmp, 'home'); os.makedirs(h)
        self._old = os.environ['REPRODUCIBLE_IPA_HOME']; os.environ['REPRODUCIBLE_IPA_HOME'] = h
        self.addCleanup(lambda: os.environ.__setitem__('REPRODUCIBLE_IPA_HOME', self._old))
        self.c = Check('run_tool'); self.c.tmp = self.tmp; self.c.certificates = self.certificates
        self.published = {}                              # the sums the fake releases publish (no network in tests)
        old_fetch = tool.fetch_published_sum; tool.fetch_published_sum = self.published.get
        self.addCleanup(lambda: setattr(tool, 'fetch_published_sum', old_fetch))
        self.index = {}                                  # the crates.io index entries the tests give
        old_idx = tool.fetch_crate_index; tool.fetch_crate_index = self.index.get
        self.addCleanup(lambda: setattr(tool, 'fetch_crate_index', old_idx))
        self.inputs = os.path.join(self.tmp, 'inputs'); os.makedirs(self.inputs)
        self.lib = self.put('Foo.xcframework/ios-arm64/libfoo.a', ar(('a.o', obj(b'foo-a')), ('b.o', obj(b'foo-b'))))
        self.maps = os.path.join(self.tmp, 'maps'); os.makedirs(self.maps)
        self.build = self.c.app('build', signed(executable()))

    def run_tool(self, *argv, **kw):
        return self.c.run_tool(*argv, **kw)

    def put(self, rel, data, root=None):
        p = os.path.join(root or self.inputs, rel); os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'wb') as f: f.write(data)
        return p

    def linkmap(self, *paths):
        with open(os.path.join(self.maps, 'Example-LinkMap-normal-arm64.txt'), 'w') as f:
            f.write('# Path: Example\n# Arch: arm64\n# Object files:\n[  0] linker synthesized\n')
            for i, p in enumerate(paths, 1): f.write(f'[{i:3}] {p}(a.o)\n')
            f.write('# Sections:\n')

    def survey(self, *extra):
        out = os.path.join(self.tmp, 'survey.json')
        code, text = self.run_tool('survey', '--inputs', self.inputs, '--linkmaps', self.maps, *extra, '-o', out)
        self.assertEqual(code, 0, text)
        return out

    def manifest(self, survey):
        m = os.path.join(self.tmp, 'manifest.json')
        code, text = self.run_tool('manifest', self.build, '--prebuilt', survey, '-o', m); self.assertEqual(code, 0, text)
        return m

    def check(self, reference, *opts):
        copy = self.c.app('copy', signed(executable(), self.c.certificates)) if not hasattr(self, '_copy') else self._copy
        self._copy = copy
        return self.run_tool(copy, reference, *opts, survey=False)

    def rebuild(self, theirs, ours, *opts):
        p = self.put('ours/' + os.path.basename(theirs), ours, root=self.tmp)
        return self.run_tool(theirs, p, '--source', 'https://example.org/foo@v1', '--version', '1.0', *opts, survey=False)

    @classmethod
    def setUpClass(cls):
        cls.certificates = tempfile.mkdtemp(); cls.addClassCleanup(shutil.rmtree, cls.certificates)
        cls.apple_root = tool.APPLE_ROOT_CA_SHA256
        tool.APPLE_ROOT_CA_SHA256 = make_certificates(cls.certificates)

    @classmethod
    def tearDownClass(cls):
        tool.APPLE_ROOT_CA_SHA256 = cls.apple_root

    # the tests

    def test_no_survey_is_incomplete(self):
        m = os.path.join(self.tmp, 'm.json')
        self.run_tool('manifest', self.build, '-o', m, survey=False)
        code, out = self.check(m)
        self.assertEqual(code, 3, out); self.assertIn('NOT SURVEYED', out); self.assertNotIn('\nMATCH', out)

    def test_a_library_whose_first_object_names_no_platform(self):
        # rustc 1.63 puts lib.rmeta first, a Mach-O without a platform: the library is still one for the iPhone
        silent = lambda payload, cpu=0x100000c: obj(payload, cpu=cpu).replace(struct.pack('<2I', 0x32, 24), struct.pack('<2I', 0x26, 24), 1)
        mixed = self.put('std/libcore.rlib', ar(('lib.rmeta', silent(b'meta')), ('core.o', obj(b'core'))))
        late = self.put('two/libtwo.a', ar(('mac.o', obj(b'mac', platform=1)), ('ios.o', obj(b'ios'))))
        none = self.put('none/libasm.a', ar(('a.o', silent(b'asm')), ('b.o', silent(b'asm2'))))
        self.put('mac/libmac.a', ar(('lib.rmeta', silent(b'meta')), ('mac.o', obj(b'mac', platform=1))))
        self.put('pc/libpc.a', ar(('a.o', silent(b'pc', cpu=0x1000007)),))
        self.assertEqual(tool.code_kind(open(late, 'rb').read()), ('static', {'arm64': 'ios', 'arm64 (2)': 'macos'}))
        self.linkmap(mixed)
        with open(self.survey()) as f: found = {os.path.basename(x['paths'][0]): x for x in json.load(f)['items']}
        self.assertEqual(set(found), {'libfoo.a', 'libcore.rlib', 'libtwo.a', 'libasm.a'})
        self.assertTrue(found['libcore.rlib']['linked'])
        self.assertTrue(tool.counts(found['libasm.a'], {}, {'ios'}))            # no link maps: it may be inside
        self.assertFalse(tool.counts(dict(found['libasm.a'], platforms={'arm64': 'macos'}), {}, {'ios'}))

    def test_a_difference_is_no_match_and_names_the_libraries_not_rebuilt(self):
        # a library still to rebuild cannot make the build equal to the app; it is named all the same
        self.linkmap(self.lib); sv = self.survey()
        self._copy = self.c.app('copy', signed(executable(), self.c.certificates))
        with open(os.path.join(self._copy, 'extra.txt'), 'w') as f: f.write('not in the build')
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 1, out); self.assertIn('\nNO MATCH', out); self.assertNotIn('\nINCOMPLETE', out)
        self.assertRegex(out, r'(?m)^    - .*Foo.*not rebuilt'); self.assertRegex(out, r'(?m)^  - extra\.txt'); self.assertIn('1 piece(s) not accounted for', out)
        m = os.path.join(self.tmp, 'unsurveyed.json'); self.run_tool('manifest', self.build, '-o', m, survey=False)
        code, out = self.check(m)
        self.assertEqual(code, 1, out); self.assertIn('\nNO MATCH', out); self.assertNotIn('\nINCOMPLETE', out)
        self.assertIn('not surveyed', out)
        self.rebuild(self.lib, open(self.lib, 'rb').read(), '--prebuilt', EMPTY_SURVEY)
        code, out = self.check(self.manifest(sv)); self.assertNotIn('not accounted for', out)      # the library is rebuilt now
        self.assertEqual(code, 1, out); self.assertIn('\nNO MATCH', out); self.assertRegex(out, r'(?m)^  - extra\.txt')

    def test_linked_library_must_be_rebuilt(self):
        self.linkmap(self.lib)
        sv = self.survey(); m = self.manifest(sv)
        code, out = self.check(m)
        self.assertEqual(code, 3, out); self.assertIn('INCOMPLETE', out); self.assertIn('Foo', out); self.assertIn('not rebuilt', out)
        code, out = self.rebuild(self.lib, open(self.lib, 'rb').read(), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 0, out); self.assertIn('MATCH: rebuilt from https://example.org/foo at v1', out)
        code, out = self.check(self.manifest(sv))              # the proof is now inside the manifest
        self.assertEqual(code, 0, out); self.assertIn('\nMATCH: ', out); self.assertIn('rebuilt from source and matches', out)
        code, out = self.check(self.build, '--prebuilt', sv)   # your own build: your own store counts
        self.assertEqual(code, 0, out); self.assertIn('\nMATCH: ', out)

    def test_proof_in_a_manifest_does_not_count_for_your_own_build(self):
        self.linkmap(self.lib); sv = self.survey()
        self.rebuild(self.lib, open(self.lib, 'rb').read(), '--prebuilt', EMPTY_SURVEY)
        m = self.manifest(sv)
        shutil.rmtree(os.path.join(os.environ['REPRODUCIBLE_IPA_HOME'], 'proofs'))
        code, out = self.check(m); self.assertEqual(code, 0, out)        # the manifest's proof counts for the manifest
        code, out = self.check(self.build, '--prebuilt', sv)              # not for your own build
        self.assertEqual(code, 3, out); self.assertIn('not rebuilt', out)

    def test_unused_prebuilt_file_does_not_count(self):
        self.put('Bar.xcframework/ios-arm64/libbar.a', ar(('x.o', obj(b'bar'))))
        self.linkmap()
        code, out = self.check(self.manifest(self.survey()))
        self.assertEqual(code, 0, out); self.assertIn('not in the app: not counted', out)

    @unittest.skipIf(os.geteuid() == 0, 'root reads every file')
    def test_unreadable_input_is_unknown_not_skipped(self):
        # Outline 1.23.0: node_modules/node-jq/bin/jq was not readable; the survey crashed on it
        p = self.put('node_modules/tool/bin/jq', obj(b'jq'))
        os.chmod(p, 0); self.addCleanup(os.chmod, p, 0o644)
        self.linkmap(self.lib); sv = self.survey()
        s = json.load(open(sv))
        self.assertTrue(any(u['path'].endswith('node_modules/tool/bin/jq') and 'cannot read' in u['why'] for u in s['unknown']), s['unknown'])
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 3, out); self.assertIn('INCOMPLETE', out); self.assertIn('cannot read', out)

    def test_simulator_and_mac_code_are_not_surveyed(self):
        self.put('Sim.xcframework/ios-arm64-simulator/libsim.a', ar(('s.o', obj(b'sim', platform=7))))
        self.put('tools/cmake', obj(b'tool', platform=1))
        self.linkmap(self.lib)
        s = json.load(open(self.survey()))
        self.assertEqual([it['name'] for it in s['items']], ['Foo'])

    def test_inputs_recovered_from_their_file_are_named(self):
        self.linkmap(self.lib); sv = self.survey()
        code, out = self.rebuild(self.lib, open(self.lib, 'rb').read(), '--prebuilt', EMPTY_SURVEY,
                                 '--recovered-input', 'Swift file order: from their dSYM')
        self.assertEqual(code, 0, out); self.assertIn('recovered from their own build (its file or log), not from the source: Swift file order', out)
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 0, out); self.assertIn('with 1 input(s) recovered from their own build, not the source: Swift file order: from their dSYM', out)

    def test_app_inputs_recovered_from_their_copy_are_named(self):
        self.linkmap(self.lib); sv = self.survey()
        self.rebuild(self.lib, open(self.lib, 'rb').read(), '--prebuilt', EMPTY_SURVEY)
        m = os.path.join(self.tmp, 'manifest-rec.json')
        code, text = self.run_tool('manifest', self.build, '--prebuilt', sv, '-o', m,
                                   '--recovered-input', 'LC_ID_DYLIB time of libswift_Concurrency.dylib: from the App Store copy')
        self.assertEqual(code, 0, text)
        code, out = self.check(m)
        self.assertEqual(code, 0, out); self.assertIn('\nMATCH: ', out)
        self.assertIn('with 1 input(s) recovered from their own build (its file or log), not from the source:', out)
        self.assertIn('LC_ID_DYLIB time of libswift_Concurrency.dylib: from the App Store copy', out)
        man = json.load(open(m)); man['files']['extra.txt'] = dict(sha256='0' * 64, size=1); json.dump(man, open(m, 'w'))
        code, out = self.check(m)                     # NO MATCH still names what was taken from their build
        self.assertEqual(code, 1, out); self.assertIn('NO MATCH', out)
        self.assertIn('took 1 input(s) from their own build', out)
        man = json.load(open(m)); man['recovered_inputs'] = 'not a list'; json.dump(man, open(m, 'w'))
        code, out = self.check(m)
        self.assertEqual(code, 2, out); self.assertIn('recovered_inputs: not a list of texts', out)

    def test_rebuild_with_objects_under_another_random_suffix(self):
        # rule 17: realm-core 20.2.0, Xcode 15.4 named exceptions.cpp and exceptions.mm exceptions-<random 32 hex>.o
        a, b = 'exceptions-' + '1' * 32 + '.o', 'exceptions-' + 'a' * 32 + '.o'
        x, y = 'exceptions-' + '2' * 32 + '.o', 'exceptions-' + 'b' * 32 + '.o'
        theirs = ar((a, obj(b'cpp')), (b, obj(b'mm')), ('c.o', obj(b'c')))
        lib = self.put('Realm.xcframework/ios-arm64/librealm.a', theirs, root=self.tmp)
        code, out = self.rebuild(lib, ar((y, obj(b'mm')), (x, obj(b'cpp')), ('c.o', obj(b'c'))), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 0, out); self.assertIn('identical under another random name 2', out); self.assertIn('rule 17', out)
        code, out = self.rebuild(lib, ar((x, obj(b'cpp')), (y, obj(b'EVIL')), ('c.o', obj(b'c'))), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 1, out)
        code, out = self.rebuild(lib, ar((x, obj(b'cpp')), ('exceptions-mm.o', obj(b'mm')), ('c.o', obj(b'c'))), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 1, out)                 # only a 32-hex suffix may change
        code, out = self.rebuild(lib, ar((x, obj(b'cpp')), ('other-' + 'b' * 32 + '.o', obj(b'mm')), ('c.o', obj(b'c'))), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 1, out)                 # and only with the same basename

    def test_rebuild_that_differs(self):
        self.linkmap(self.lib); sv = self.survey()
        code, out = self.rebuild(self.lib, ar(('a.o', obj(b'foo-a')), ('b.o', obj(b'EVIL!'))), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 1, out); self.assertIn('DIFFERS b.o', out)
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 3, out); self.assertIn('rebuilt, does not match', out)

    # the app build took OUR rebuild of a library from source not the developer's file

    def our_rebuild_as_input(self, ours, theirs=None, *opts):
        """The build's input is our rebuild (ours); a proof compares their file with it. Returns the survey."""
        theirs_p = self.put('theirs/libfoo.a', theirs or open(self.lib, 'rb').read(), root=self.tmp)
        with open(self.lib, 'wb') as f: f.write(ours)
        self.linkmap(self.lib); sv = self.survey()
        if opts: self.rebuild(theirs_p, ours, '--name', 'Foo', *opts)
        return sv

    def test_input_equal_to_our_rebuild_that_differs(self):
        ours = ar(('a.o', obj(b'foo-a')), ('b.o', obj(b'OURS!')))
        sv = self.our_rebuild_as_input(ours)
        code, out = self.check(self.manifest(sv))                # no proof yet: not rebuilt
        self.assertEqual(code, 3, out); self.assertRegex(out, r'(?m)^  - Foo: not rebuilt')
        code, out = self.rebuild(os.path.join(self.tmp, 'theirs/libfoo.a'), ours, '--name', 'Foo', '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 1, out)                           # the proof: our rebuild DIFFERS from their file
        for ref in (self.manifest(sv), self.build):
            code, out = self.check(ref, *(('--prebuilt', sv) if ref == self.build else ()))
            # the app matches the build, but the build used our rebuild, not their file: never MATCH
            self.assertEqual(code, 3, out); self.assertIn('\nINCOMPLETE: ', out); self.assertNotIn('\nMATCH', out)
            self.assertIn('Foo (static, linked): rebuilt by us from https://example.org/foo at v1; compared with the '
                          'developer\'s file', out)
            self.assertIn('DIFFERS (arm64: 1 of 2 objects differ, 0 not in our rebuild: b.o)', out)
            self.assertIn('no MATCH can rest on it', out)
        with open(os.path.join(self._copy, 'extra.txt'), 'w') as f: f.write('not in the build')
        code, out = self.check(self.manifest(sv))               # everything accounted for, the app differs: final
        self.assertEqual(code, 1, out); self.assertIn('\nNO MATCH', out); self.assertNotIn('\nINCOMPLETE', out)
        self.assertIn('only by our own rebuild from source', out)

    def test_input_equal_to_our_rebuild_that_matches_is_still_no_match(self):
        # rule 17: our rebuild matches theirs but is not their bytes; the build used ours: MATCH must not get easier
        x, y = 'e-' + '1' * 32 + '.o', 'e-' + '2' * 32 + '.o'
        theirs, ours = ar((x, obj(b'cpp')), ('c.o', obj(b'c'))), ar((y, obj(b'cpp')), ('c.o', obj(b'c')))
        sv = self.our_rebuild_as_input(ours, theirs, '--prebuilt', EMPTY_SURVEY)
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 3, out); self.assertNotIn('\nMATCH', out)
        self.assertIn('compared with the developer\'s file', out); self.assertIn('MATCH (differs only in random object names (rule 17))', out)

    def test_input_with_another_sha256_than_our_rebuild(self):
        ours = ar(('a.o', obj(b'foo-a')), ('b.o', obj(b'OURS!')))
        sv = self.our_rebuild_as_input(ar(('a.o', obj(b'foo-a')), ('b.o', obj(b'OTHER'))))   # the build took another file
        self.rebuild(os.path.join(self.tmp, 'theirs/libfoo.a'), ours, '--name', 'Foo', '--prebuilt', EMPTY_SURVEY)
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 3, out); self.assertRegex(out, r'(?m)^  - Foo: not rebuilt'); self.assertNotIn('rebuilt by us', out)

    def test_input_equal_to_our_rebuild_without_a_proof(self):
        ours = ar(('a.o', obj(b'foo-a')), ('b.o', obj(b'OURS!')))
        sv = self.our_rebuild_as_input(ours, None, '--prebuilt', EMPTY_SURVEY)
        shutil.rmtree(os.path.join(os.environ['REPRODUCIBLE_IPA_HOME'], 'proofs'))            # the proof is gone
        for ref in (self.manifest(sv), self.build):
            code, out = self.check(ref, *(('--prebuilt', sv) if ref == self.build else ()))
            self.assertEqual(code, 3, out); self.assertRegex(out, r'(?m)^  - Foo: not rebuilt'); self.assertNotIn('rebuilt by us', out)

    def test_proof_that_records_no_rebuilt_file_is_not_guessed(self):
        ours = ar(('a.o', obj(b'foo-a')), ('b.o', obj(b'OURS!')))
        sv = self.our_rebuild_as_input(ours, None, '--prebuilt', EMPTY_SURVEY)
        for d, _, ns in os.walk(os.path.join(os.environ['REPRODUCIBLE_IPA_HOME'], 'proofs')):
            for n in ns:
                st = json.load(open(os.path.join(d, n))); del st['predicate']['rebuilt']; json.dump(st, open(os.path.join(d, n), 'w'))
        code, out = self.check(self.build, '--prebuilt', sv)
        self.assertEqual(code, 3, out); self.assertRegex(out, r'(?m)^  - Foo: not rebuilt')
        self.assertIn('records no sha256 of our rebuilt file ("rebuilt"): whether this input is our own rebuild cannot be told', out)

    def test_our_rebuild_not_surveyed_does_not_count(self):
        ours = ar(('a.o', obj(b'foo-a')), ('b.o', obj(b'OURS!')))
        sv = self.our_rebuild_as_input(ours, None)
        self.rebuild(os.path.join(self.tmp, 'theirs/libfoo.a'), ours, '--name', 'Foo')       # no --prebuilt
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 3, out); self.assertIn('rebuilt by us from source, but that build was not surveyed', out)

    # a library rebuilt from source that does not match their file is a result, with a surveyed proof

    def differing_app(self):
        self._copy = self.c.app('copy', signed(executable(), self.c.certificates))
        with open(os.path.join(self._copy, 'extra.txt'), 'w') as f: f.write('not in the build')

    def test_app_differs_and_a_rebuild_that_differs_is_no_match(self):
        self.linkmap(self.lib); sv = self.survey()
        self.rebuild(self.lib, ar(('a.o', obj(b'foo-a')), ('b.o', obj(b'EVIL!'))), '--prebuilt', EMPTY_SURVEY)
        self.differing_app()
        for ref in (self.manifest(sv), self.build):
            code, out = self.check(ref, *(('--prebuilt', sv) if ref == self.build else ()))
            self.assertEqual(code, 1, out); self.assertIn('\nNO MATCH', out); self.assertNotIn('\nINCOMPLETE', out)
            self.assertIn('1 piece(s) rebuilt from source that do not match the developer\'s file', out)
            self.assertRegex(out, r'(?m)^    - Foo: rebuilt, does not match: rebuilt from https://example.org/foo at v1; compared with '
                                  r'the developer\'s file: DIFFERS \(arm64: 1 of 2 objects differ, 0 not in our rebuild: b\.o\)')

    def test_app_equal_and_a_rebuild_that_differs_stays_incomplete(self):
        self.linkmap(self.lib); sv = self.survey()
        self.rebuild(self.lib, ar(('a.o', obj(b'foo-a')), ('b.o', obj(b'EVIL!'))), '--prebuilt', EMPTY_SURVEY)
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 3, out); self.assertIn('\nINCOMPLETE: ', out); self.assertNotIn('\nMATCH', out)
        self.assertIn('rebuilt, does not match: rebuilt from https://example.org/foo at v1', out)

    def test_app_differs_a_rebuild_that_differs_and_one_not_rebuilt_are_both_named(self):
        bar = self.put('Bar.xcframework/ios-arm64/libbar.a', ar(('x.o', obj(b'bar'))))
        self.linkmap(self.lib, bar); sv = self.survey()
        self.rebuild(self.lib, ar(('a.o', obj(b'foo-a')), ('b.o', obj(b'EVIL!'))), '--prebuilt', EMPTY_SURVEY)
        self.differing_app()
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 1, out); self.assertIn('\nNO MATCH', out); self.assertNotIn('\nINCOMPLETE', out)
        self.assertRegex(out, r'(?m)^    - Bar: not rebuilt'); self.assertRegex(out, r'(?m)^    - Foo: rebuilt, does not match')

    def test_app_differs_and_a_rebuild_that_differs_without_a_survey_is_named(self):
        self.linkmap(self.lib); sv = self.survey()
        self.rebuild(self.lib, ar(('a.o', obj(b'foo-a')), ('b.o', obj(b'EVIL!'))))           # no --prebuilt
        self.differing_app()
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 1, out); self.assertIn('\nNO MATCH', out); self.assertNotIn('\nINCOMPLETE', out)
        self.assertIn('rebuilt, does not match; its proof has no survey of our rebuild', out)

    def test_rebuild_that_differs_with_an_unaccounted_survey_is_named(self):
        # the proof's own survey of our rebuild names prebuilt code nobody rebuilt: named under the result
        inner = os.path.join(self.tmp, 'inner-survey.json')
        with open(inner, 'w') as f:
            json.dump(dict(format='reproducible-ipa/prebuilt-survey/1', link_maps=1, unknown=[],
                           items=[dict(sha256='ab' * 32, kind='static', name='Hidden', paths=['x/libhidden.a'], linked=True)]), f)
        self.linkmap(self.lib); sv = self.survey()
        self.rebuild(self.lib, ar(('a.o', obj(b'foo-a')), ('b.o', obj(b'EVIL!'))), '--prebuilt', inner)
        self.differing_app()
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 1, out); self.assertIn('\nNO MATCH', out); self.assertNotIn('\nINCOMPLETE', out)

    def test_framework_differing_only_in_its_uuid(self):
        def with_uuid(u):
            lc = struct.pack('<2I', 0x1B, 24) + u
            return executable(extra=lc)
        theirs = self.put('W/WebRTC.framework/WebRTC', with_uuid(b'A' * 16))
        code, out = self.rebuild(theirs, with_uuid(b'B' * 16), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 0, out); self.assertIn('identical but for LC_UUID', out)
        code, out = self.rebuild(theirs, executable(plain=b'evil', extra=struct.pack('<2I', 0x1B, 24) + b'B' * 16), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 1, out); self.assertIn('DIFFERS', out)

    def test_framework_with_the_other_got_slot(self):
        # Trezor's ExpoModulesCore 58.0.28: every stub loads _objc_msgSend from the other of two equal GOT slots
        def f(u=None, **kw): return executable(unsigned=True, extra=struct.pack('<2I', 0x1B, 24) + u * 16 if u else b'', **kw)
        theirs = self.put('G/Core.framework/Core', f())
        code, out = self.rebuild(theirs, f(slots=(1, 1)), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 0, out); self.assertIn('identical but for the choice between two GOT slots', out)
        def other(b): return b[:GOT + 8] + struct.pack('<Q', 1 << 63 | 1 << 24) + b[GOT + 16:]   # slot 1 binds something else
        code, out = self.rebuild(self.put('O/Core.framework/Core', other(f())), other(f(slots=(1, 1))), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 1, out); self.assertIn('DIFFERS', out)
        def third(b):                                                    # twins 0 and 1, and a slot 2 bound to something else
            return b.replace(struct.pack('<2Q', BASE + GOT, 16), struct.pack('<2Q', BASE + GOT, 24), 1)
        code, out = self.rebuild(self.put('T/Core.framework/Core', third(f())), third(f(slots=(2, 1))), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 1, out); self.assertIn('DIFFERS', out)
        for evil in (f(slots=(1, 1), plain=b'evil'), f(slots=(1, 1), hidden=b'evil')):    # the twin slot and one thing more
            code, out = self.rebuild(theirs, evil, '--prebuilt', EMPTY_SURVEY)
            self.assertEqual(code, 1, out); self.assertIn('DIFFERS', out)
        theirs = self.put('U/Core.framework/Core', f(b'A'))
        code, out = self.rebuild(theirs, f(b'B', slots=(1, 1)), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 0, out); self.assertIn('(rule 3) and LC_UUID', out)
        theirs = self.put('S/Core.framework/Core', signed(executable()))
        code, out = self.rebuild(theirs, executable(unsigned=True, slots=(1, 1)), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 0, out); self.assertIn('rule 3', out); self.assertIn('rule 18', out)

    def test_old_version_command_of_an_intel_object_is_the_simulator(self):
        # Immich 4.0.1: rustc's x86_64-apple-ios objects hold LC_VERSION_MIN_IPHONEOS; no iPhone ever had an Intel chip
        def o(cpu, cmd): return struct.pack('<8I', 0xfeedfacf, cpu, 0, 1, 1, 16, 0, 0) + struct.pack('<4I', cmd, 16, 0xC0000, 0)
        self.assertEqual([tool.macho_platform(o(c, 0x25)) for c in (0x01000007, 0x0100000C)], ['ios-simulator', 'ios'])
        self.assertEqual([tool.macho_platform(o(0x01000007, c)) for c in (0x24, 0x2f, 0x30)], ['macos', 'tvos-simulator', 'watchos-simulator'])

    def test_survey_that_calls_an_intel_simulator_library_ios(self):
        # Immich 4.0.1: a finished survey stays usable; the same library for the phone's own chip still counts
        app = self.c.app('b-intel', signed(executable(plain=b'/rustc/' + b'ef' * 20 + b'/library/core/src/panicking.rs',
                                                         extra=struct.pack('<6I', 0x32, 24, 2, 0xF0000, 0xF0000, 0))))
        files = {'Example': {'slices': {}, 'size': 1}}
        def used(platforms):
            it = dict(sha256='ab' * 32, kind='static', name='std', linked=False, rustc='ef' * 20, platforms=platforms,
                      paths=['toolchains/1.99.1/lib/rustlib/x/lib/libstd-1.rlib'])
            return tool.mark_used(dict(items=[it], link_maps=1, linked_outputs=['Example']), app, files)['items'][0]['used_by']
        self.assertEqual(used({'x86_64': 'ios', 'x86_64 (2)': 'ios-simulator'}), [])
        self.assertIn('Rust code of its compiler', used({'arm64': 'ios'})[0])

    def test_library_without_a_platform_in_another_platforms_slice(self):
        # LocalSend 1.19.1: libopus' objects name no platform; its simulator and macOS slices are not in an iPhone app
        app = self.c.app('b-slice', signed(executable(extra=struct.pack('<6I', 0x32, 24, 2, 0xF0000, 0xF0000, 0))))
        def used(*paths, platforms=None):
            it = dict(sha256='ab' * 32, kind='static', name='opus', linked=False, paths=list(paths),
                      platforms=platforms or {'x86_64': None, 'arm64': None})
            return tool.mark_used(dict(items=[it]), app, {'Example': {'slices': {}, 'size': 1}})['items'][0]['used_by']   # no maps
        x = 'p/libopus.xcframework/'
        self.assertEqual(used(x + 'ios-arm64_x86_64-simulator/libopus.a', 'q/' + x + 'ios-arm64_x86_64-simulator/libopus.a'), [])
        self.assertEqual(used(x + 'macos-arm64_x86_64/libopus.a'), [])
        for paths in ((x + 'ios-arm64/libopus.a',), ('p/ios-arm64_x86_64-simulator/libopus.a',),       # the phone's slice; no xcframework
                      (x + 'ios-arm64_x86_64-simulator/libopus.a', 'lib/libopus.a'),                    # the same file elsewhere too
                      (x + 'ios-arm64_x86_64-simulator/libopus.a', x + 'ios-arm64/libopus.a')):
            self.assertIn('maybe linked', used(*paths)[0], paths)
        self.assertIn('maybe linked', used(x + 'macos-arm64_x86_64/libopus.a', platforms={'arm64': 'ios'})[0])  # the code says iPhone

    def test_framework_signed_by_its_author(self):
        # GuardianConnect 2.1.1: their framework is signed by Guardian, a rebuild cannot be
        theirs = self.put('G/Guardian.framework/Guardian', signed(executable()))
        code, out = self.rebuild(theirs, executable(unsigned=True), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 0, out); self.assertIn('identical but for the code signature (rule 18', out)
        code, out = self.rebuild(theirs, signed(executable(), entitlements=b'<plist>other signer</plist>'), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 0, out); self.assertIn('rule 18', out)
        for evil in (executable(plain=b'evil', unsigned=True), executable(hidden=b'evil', unsigned=True),
                     executable(slots=(1, 0), hidden=b'evil', unsigned=True), signed(executable(hidden=b'evil'))):
            code, out = self.rebuild(theirs, evil, '--prebuilt', EMPTY_SURVEY)
            self.assertEqual(code, 1, out); self.assertIn('DIFFERS', out)
        good = signed(executable())
        self.assertIsNotNone(tool.unsigned_view(good))
        self.assertIsNone(tool.unsigned_view(good + b'hidden after the signature'))
        last = bytearray(executable(unsigned=True)); last[-1] ^= 1       # the linker data just before the signature
        code, out = self.rebuild(theirs, bytes(last), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 1, out)
        for field in (32, 48):                                           # __LINKEDIT sizes that do not add up
            b = bytearray(good); at = b.index(b'__LINKEDIT') - 8; struct.pack_into('<Q', b, at + field, 0x123000)
            self.assertIsNone(tool.unsigned_view(bytes(b)))

    def test_object_only_in_their_library(self):
        theirs = self.put('X/libx.a', ar(('a.o', obj(b'1')), ('hidden.o', obj(b'2'))))
        code, out = self.rebuild(theirs, ar(('a.o', obj(b'1'))), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 1, out); self.assertIn('MISSING hidden.o', out)

    def test_xcode_version_stub(self):
        theirs = self.put('F/libf.a', ar(('a.o', obj(b'1')), ('Foo_vers.o', vers_stub('Foo'))))
        code, out = self.rebuild(theirs, ar(('a.o', obj(b'1'))), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 0, out); self.assertIn('STUB    Foo_vers.o', out)
        bad = bytearray(vers_stub('Foo')); bad[bad.index(b'PROGRAM')] = ord('X')
        theirs = self.put('G/libg.a', ar(('a.o', obj(b'1')), ('Foo_vers.o', bytes(bad))))
        code, out = self.rebuild(theirs, ar(('a.o', obj(b'1'))), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 1, out); self.assertIn('MISSING Foo_vers.o', out)

    def test_rebuilt_without_a_survey_of_its_own_build(self):
        self.linkmap(self.lib); sv = self.survey()
        self.rebuild(self.lib, open(self.lib, 'rb').read())
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 3, out); self.assertIn('not surveyed for prebuilt code', out)

    def test_closed_library(self):
        self.linkmap(self.lib); sv = self.survey()
        official = self.put('download/libfoo.a', open(self.lib, 'rb').read(), root=self.tmp)
        code, out = self.run_tool(self.lib, official, '--closed', 'https://vendor.example/foo-1.0.zip', '--vendor', 'Vendor',
                                  '--name', 'Foo', '--version', '1.0', survey=False)
        self.assertEqual(code, 0, out); self.assertIn('CLOSED LIBRARY RECORDED', out)
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 4, out); self.assertIn('MATCH WITH CLOSED LIBRARIES', out)
        self.assertIn('Foo (Vendor): https://vendor.example/foo-1.0.zip', out); self.assertNotIn('\nMATCH: ', out)
        self.assertIn('This is not a plain MATCH', out); self.assertIn('does not check', out)

    def test_closed_library_with_rust_inside(self):
        commit = 'ef' * 20
        rust = b'/rustc/' + commit.encode() + b'/library/core/src/panicking.rs'
        lib = self.put('Vendor/libmpc.a', ar(('mpc.o', obj(b'mpc ' + rust))))
        self.build = self.c.app('b7', signed(executable(plain=rust)))
        self._copy = self.c.app('c7', signed(executable(plain=rust), self.certificates))
        self.linkmap(lib); sv = self.survey()
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 3, out); self.assertIn(f'Rust code of compiler {commit[:12]} is inside', out)
        official = self.put('download/libmpc.a', open(lib, 'rb').read(), root=self.tmp)
        self.run_tool(lib, official, '--closed', 'https://vendor.example/mpc.tgz', '--vendor', 'V', survey=False)
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 4, out); self.assertNotIn('Rust code of compiler', out)

    def test_closed_library_not_the_official_release(self):
        other = self.put('download/libfoo.a', ar(('a.o', obj(b'other'))), root=self.tmp)
        code, out = self.run_tool(self.lib, other, '--closed', 'https://vendor.example/foo.zip', '--vendor', 'V', survey=False)
        self.assertEqual(code, 1, out); self.assertIn('NOT THE OFFICIAL RELEASE', out)
        self.assertFalse(os.path.exists(os.path.join(os.environ['REPRODUCIBLE_IPA_HOME'], 'proofs')))

    def test_thin_and_universal_copies_of_one_library(self):
        src = os.path.join(self.tmp, 'nss-src'); os.makedirs(src)
        thin = ar(('certdb.o', obj(b'nss certdb')))
        self.put('libs/ios/arm64/nss/lib/libcertdb.a', thin, root=src)
        fat = struct.pack('>2I', 0xcafebabe, 2) + struct.pack('>5I', 0x100000c, 0, 64, len(thin), 3) \
            + struct.pack('>5I', 0x100000c, 2, 64 + len(thin), len(thin), 3) + b'\0' * 16 + thin + thin
        self.put('libs/ios/universal/nss/lib/libcertdb.a', fat, root=src)
        out_ = self.put('out/libmegazord.a', ar(('certdb.o', obj(b'nss certdb')), ('mine.o', obj(b'rust'))), root=self.tmp)
        sv = os.path.join(self.tmp, 'nss-survey.json')
        code, text = self.run_tool('survey', '--inputs', src, '--outputs', out_, '-o', sv); self.assertEqual(code, 0, text)
        s = {it['paths'][0].split('/')[3]: it for it in json.load(open(sv))['items']}
        self.assertTrue(s['arm64']['linked']); self.assertFalse(s['universal']['linked'])
        self.assertEqual(s['universal']['same_objects_as'], 'certdb')

    def test_output_written_into_the_inputs(self):
        src = os.path.join(self.tmp, 'lib-src'); lib = ar(('x.o', obj(b'x')))
        self.put('libs/ios/libx.a', lib, root=src)
        out_ = self.put('out/libx.a', lib, root=self.tmp)
        code, text = self.run_tool('survey', '--inputs', src, '--outputs', out_, '-o', os.path.join(self.tmp, 's.json'))
        self.assertEqual(code, 0, text); self.assertIn('is byte for byte one of your --outputs', text)

    def test_closed_code_inside_an_open_library(self):
        self.linkmap(self.lib); sv = self.survey()
        lib_inputs = os.path.join(self.tmp, 'foo-src'); os.makedirs(lib_inputs)
        inner = self.put('vendor/libbar.a', ar(('b.o', obj(b'foo-b'))), root=lib_inputs)   # b.o comes from a prebuilt
        ours = self.put('out/libfoo.a', open(self.lib, 'rb').read(), root=lib_inputs + '-build')
        lsv = os.path.join(self.tmp, 'foo-survey.json')
        code, out = self.run_tool('survey', '--inputs', lib_inputs, '--outputs', ours, '-o', lsv); self.assertEqual(code, 0, out)
        self.assertTrue(json.load(open(lsv))['items'][0]['linked'])
        code, out = self.run_tool(self.lib, ours, '--source', 'https://example.org/foo@v1', '--prebuilt', lsv, survey=False)
        self.assertEqual(code, 0, out)
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 3, out); self.assertIn('bar, inside Foo: not rebuilt', out)
        official = self.put('dl/libbar.a', open(inner, 'rb').read(), root=self.tmp)
        self.run_tool(inner, official, '--closed', 'https://vendor.example/bar.zip', '--vendor', 'BarCo', survey=False)
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 4, out); self.assertIn('bar, inside Foo (BarCo)', out)
        self.run_tool(inner, official, '--source', 'https://example.org/bar@v2', '--prebuilt', EMPTY_SURVEY, survey=False)
        code, out = self.check(self.manifest(sv))                   # now also rebuilt: the chain is shown
        self.assertIn('inside it: 1 file(s) in foo-src/vendor (bar): rebuilt from https://example.org/bar at v2', out)

    def test_without_link_maps_every_static_library_counts(self):
        out_ = os.path.join(self.tmp, 's.json')
        self.run_tool('survey', '--inputs', self.inputs, '-o', out_)
        code, out = self.check(self.manifest(out_))
        self.assertEqual(code, 3, out); self.assertIn('maybe linked: no link maps', out)

    # Rust's standard library for wasm32 (rlibs of WASM objects) and a WASM output

    RUSTC = 'cd' * 20
    PAD = '_ZN4core3fmt9Formatter3pad17h0123456789abcdefE'
    FMT = '_ZN4test9formatter3run17hfedcba9876543210E'

    def rust_toolchain(self):
        tc = os.path.join(self.tmp, 'rustup', 'toolchains', 'nightly-2025-01-04-aarch64-apple-darwin', 'lib', 'rustlib')
        mark = b'/rustc/' + self.RUSTC.encode() + b'/library/core/src/fmt/mod.rs'
        core = self.put('wasm32-unknown-unknown/lib/libcore-192e883b194683b6.rlib', gnu_ar(
            ('core-192e883b194683b6.core.f2787fd45d7dfbbc-cgu.0.rcgu.o', wasm_object([self.PAD], ['_ZN4core3ptr4read17h1111111111111111E'], mark)),
            ('lib.rmeta', b'rust metadata')), root=tc)
        test = self.put('wasm32-unknown-unknown/lib/libtest-bc0a14f14ecdc0cb.rlib', gnu_ar(
            ('test-bc0a14f14ecdc0cb.test.8e726b71906b8806-cgu.0.rcgu.o', wasm_object([self.FMT], [], mark)),
            ('lib.rmeta', b'rust metadata 2')), root=tc)
        host = self.put('aarch64-apple-darwin/lib/libcore-0d6279724923194b.rlib',
                        ar(('core-0d6279724923194b.core.aa-cgu.0.rcgu.o', obj(b'host core ' + mark, platform=1))), root=tc)
        return os.path.dirname(os.path.dirname(os.path.dirname(tc))), core, test, host, mark

    def survey_outputs(self, root, *outputs):
        out = os.path.join(self.tmp, 'survey-o.json')
        args = ['survey', '--mac', '--inputs', root]
        for o in outputs: args += ['--outputs', o]
        code, text = self.run_tool(*args, '-o', out, survey=False)
        self.assertEqual(code, 0, text)
        return {os.path.basename(it['paths'][0]): it for it in json.load(open(out))['items']}, text

    def test_an_rlib_of_wasm_objects_is_surveyed_and_its_members_found_by_the_name_section(self):
        root, core, test, host, mark = self.rust_toolchain()
        wasm = self.put('out/image_lib_bg.wasm', wasm_module(['image_lib::effects::solarize::h2222222222222222',
                                                              'core::fmt::Formatter::pad::h0123456789abcdef',
                                                              'core::ptr::read::h1111111111111111'], imports=2, data=mark), root=self.tmp)
        items, text = self.survey_outputs(root, wasm)
        c = items['libcore-192e883b194683b6.rlib']
        self.assertEqual(c['platforms'], {'wasm': 'wasm'}); self.assertEqual(c['kind'], 'static')
        self.assertEqual(c['members'], 2)                            # the GNU symbol and name tables are not members
        self.assertTrue(c['linked'], c)
        self.assertEqual(c['linked_members'], ['core-192e883b194683b6.core.f2787fd45d7dfbbc-cgu.0.rcgu.o'])
        self.assertEqual(c['linked_functions'], 1)                   # the local copy of ptr::read is not core's to give
        self.assertFalse(items['libtest-bc0a14f14ecdc0cb.rlib']['linked'])     # same compiler, none of its functions
        self.assertFalse(items['libcore-0d6279724923194b.rlib']['linked'])     # the Mac's rlib never goes into a wasm

    def test_mangled_names_in_the_wasm_match_too(self):
        root, core, test, host, mark = self.rust_toolchain()
        wasm = self.put('out/raw.wasm', wasm_module([self.PAD.replace('17h0123', '17h0123')]), root=self.tmp)
        items, _ = self.survey_outputs(root, wasm)
        self.assertTrue(items['libcore-192e883b194683b6.rlib']['linked'])

    def test_a_wasm_without_names_takes_only_wasm_rlibs_of_its_compiler(self):
        root, core, test, host, mark = self.rust_toolchain()
        wasm = self.put('out/stripped.wasm', b'\0asm\x01\0\0\0' + wasm_section(0, mark, 'data-only'), root=self.tmp)
        items, _ = self.survey_outputs(root, wasm)
        self.assertTrue(items['libcore-192e883b194683b6.rlib']['linked'])
        self.assertTrue(items['libtest-bc0a14f14ecdc0cb.rlib']['linked'])      # no names: every one may be in it
        self.assertFalse(items['libcore-0d6279724923194b.rlib']['linked'])     # but no host rlib

    def test_an_rlib_for_wasm_as_output_takes_no_host_rlibs(self):
        root, core, test, host, mark = self.rust_toolchain()
        out = self.put('out/libmine.rlib', gnu_ar(('mine.o', wasm_object(['_ZN4mine3run17h3333333333333333E'], [], mark))), root=self.tmp)
        items, _ = self.survey_outputs(root, out)
        self.assertFalse(items['libcore-0d6279724923194b.rlib']['linked'])     # a Mac rlib never goes into wasm objects
        self.assertTrue(items['libcore-192e883b194683b6.rlib']['linked'])      # no names: same compiler, same kind counts

    def test_a_mac_library_takes_no_wasm_rlibs(self):
        root, core, test, host, mark = self.rust_toolchain()
        lib = self.put('out/libnative.a', ar(('n.o', obj(b'native ' + mark, platform=1))), root=self.tmp)
        items, _ = self.survey_outputs(root, lib)
        self.assertTrue(items['libcore-0d6279724923194b.rlib']['linked'])
        self.assertFalse(items['libcore-192e883b194683b6.rlib']['linked'])
        self.assertFalse(items['libtest-bc0a14f14ecdc0cb.rlib']['linked'])

    def test_a_wasm_rlib_rebuilt_byte_for_byte_is_a_match(self):
        rl = gnu_ar(('core-192e883b194683b6.core.f2787fd45d7dfbbc-cgu.0.rcgu.o', wasm_object([self.PAD])), ('lib.rmeta', b'meta'))
        theirs = self.put('rustlib/wasm32-unknown-unknown/lib/libcore-192e883b194683b6.rlib', rl)
        code, out = self.rebuild(theirs, rl, '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 0, out); self.assertIn('2 objects: identical 2', out)   # the '/' symbol table is no object
        other = gnu_ar(('core-192e883b194683b6.core.f2787fd45d7dfbbc-cgu.0.rcgu.o', wasm_object([self.FMT])), ('lib.rmeta', b'meta'))
        code, out = self.rebuild(theirs, other, '--prebuilt', EMPTY_SURVEY)
        self.assertNotEqual(code, 0, out); self.assertIn('differ 1', out)


    # an archive only partly linked into a shipped file

    START = '__rust_start_panic'

    def partial(self, ours_members=None, map_extra=(), shipped=None, link_output=None, run_end=None, map_name=None, map_module=None,
                run_log=b'wasm-bindgen 0.2.95 --target nodejs (no wasm-opt)\n', extra=(), trace=None, no_map_reason=None):
        """Their wasm32 rlib with a code member, a data-only member, lib.rmeta and an x86-64 ELF C object; our rebuild
        (the same, but for lib.rmeta and a Mach-O placeholder for the C object, unless ours_members); a module linked
        from it with wasm-ld's map. Returns (code, out, proof or None)."""
        elf = b'\x7fELF\x02\x01\x01' + bytes(9) + struct.pack('<HH', 1, 0x3e) + b'gcc object'
        code_m = ('compiler_builtins-c9.cgu.001.rcgu.o', wasm_object([self.PAD]))
        data_m = ('compiler_builtins-c9.cgu.058.rcgu.o', wasm_object([], [], b'exp2f table'))   # only data, no function
        theirs_ms = [code_m, data_m, ('lib.rmeta', b'\0asm\x01\0\0\0' + wasm_section(0, b'their metadata', '.rmeta')), ('cpu_model.o', elf)]
        ours_ms = ours_members if ours_members is not None else [
            code_m, data_m, ('lib.rmeta', b'\0asm\x01\0\0\0' + wasm_section(0, b'our metadata', '.rmeta')), ('cpu_model.o', obj(b'placeholder', platform=1))]
        name = 'libcompiler_builtins-c9c90bfde2516fdc.rlib'
        theirs = self.put('rustlib/wasm32-unknown-unknown/lib/' + name, gnu_ar(*theirs_ms))
        ours = self.put('ours/' + name, gnu_ar(*ours_ms), root=self.tmp)
        module = wasm_module(['core::fmt::Formatter::pad::h0123456789abcdef'], imports=1, data=b'linked')
        lo = self.put('build/image_lib.wasm', link_output or module, root=self.tmp)
        sh = self.put('npm/image_lib_bg.wasm', shipped or module, root=self.tmp)
        lib = '/Users/runner/.rustup/toolchains/x/lib/rustlib/wasm32-unknown-unknown/lib/' + (map_name or name)
        entries = [('CODE', f'{lib}({code_m[0]})', self.PAD), ('DATA', f'{lib}({data_m[0]})', '.rodata.EXP2FT')] + list(map_extra)
        mp = os.path.join(self.tmp, 'image_lib.wasm-ld.map')
        with open(mp, 'w') as f: f.write(wasm_ld_map_text(map_module or module, entries))
        opts = ['--link-map', mp, '--link-output', lo, '--shipped', sh]
        if trace is not None:
            tp = self.put('build/link.trace', (trace.replace('LIB', lib.rsplit('/', 1)[0] + '/' + name)).encode(), root=self.tmp)
            opts = ['--link-trace', tp, '--link-output', lo, '--shipped', sh] + (['--no-map-reason', no_map_reason] if no_map_reason else [])
        if run_end is not None: opts += ['--run-end', self.put('build/end.wasm', run_end, root=self.tmp)]
        if run_end is not None and run_log is not None: opts += ['--run-log', self.put('build/run.log', run_log, root=self.tmp)]
        opts += list(extra)
        code, out = self.run_tool(theirs, ours, '--source', 'https://github.com/rust-lang/rust@3f43b1a6', '--version', 'n',
                                  '--prebuilt', EMPTY_SURVEY, *opts, survey=False)
        proofs = [os.path.join(d, n) for d, _, ns in os.walk(os.environ['REPRODUCIBLE_IPA_HOME']) for n in ns if n.endswith('.json')]
        st = json.load(open(proofs[-1])) if proofs else None
        return code, out, st, hashlib.sha256(open(theirs, "rb").read()).hexdigest(), hashlib.sha256(open(sh, "rb").read()).hexdigest()

    def test_partly_linked_archive_is_settled_by_its_mapped_members_and_keeps_differs(self):
        code, out, st, _, _ = self.partial()
        self.assertNotEqual(code, 0, out); self.assertEqual(st['predicate']['result'], 'DIFFERS')   # the whole archive
        lm = st['predicate']['linked_members']
        self.assertTrue(lm['settled'], lm); self.assertIn('linked members: 2 of 2 byte for byte (link map sha256 ', out)
        self.assertIn('compiler_builtins-c9.cgu.058.rcgu.o', lm['members'])      # data only, no function: still linked
        why = {d['member']: d['reason'] for d in lm['differing']}
        self.assertEqual(set(why), {'lib.rmeta', 'cpu_model.o'}, why)
        self.assertIn('ELF object (x86-64)', why['cpu_model.o']); self.assertIn('crate metadata (lib.rmeta), not in the link map', why['lib.rmeta'])
        self.assertIn('cpu_model.o', out)                                          # named per member, not "no wasm"
        self.assertNotIn('NOT REBUILT', out)

    def test_partly_linked_a_linked_member_that_differs_is_not_settled(self):
        code, out, st, _, _ = self.partial(ours_members=[
            ('compiler_builtins-c9.cgu.001.rcgu.o', wasm_object([self.FMT])),
            ('compiler_builtins-c9.cgu.058.rcgu.o', wasm_object([], [], b'exp2f table'))])
        lm = st['predicate']['linked_members']
        self.assertFalse(lm['settled']); self.assertIn('NOT SETTLED', out)
        self.assertIn('linked member compiler_builtins-c9.cgu.001.rcgu.o differs', ' '.join(lm['problems']))

    def test_partly_linked_a_member_missing_from_the_rebuild_is_not_settled(self):
        code, out, st, _, _ = self.partial(ours_members=[('compiler_builtins-c9.cgu.001.rcgu.o', wasm_object([self.PAD]))])
        lm = st['predicate']['linked_members']
        self.assertFalse(lm['settled']); self.assertIn('cgu.058.rcgu.o is not in our rebuild', ' '.join(lm['problems']))

    def test_partly_linked_a_map_of_another_output_is_not_settled(self):
        other = wasm_module(['image_lib::other::h2222222222222222'], imports=3, data=b'another link')
        _, out, st, _, _ = self.partial(link_output=other, shipped=other)          # sections are not the map's
        self.assertFalse(st['predicate']['linked_members']['settled'])
        self.assertIn('the map is not of this link output', out)
        _, out, st, _, _ = self.partial(shipped=other)                            # the link output is not the shipped file
        self.assertFalse(st['predicate']['linked_members']['settled'])
        self.assertIn('neither the link output nor the end of its run is the shipped file', out)

    # the map bound to the link output by content; the run end bound to it by a run log

    def code_module(self, bodies, exports=b'', names=()):
        """A module with one function type, len(bodies) functions and a code section of these bodies (and a name
        section naming the functions `names`, if given)."""
        body = b''.join(uleb(len(x)) + x for x in bodies)
        ns = b''
        if names:
            fn = uleb(len(names)) + b''.join(uleb(k) + uleb(len(n.encode())) + n.encode() for k, n in enumerate(names))
            ns = wasm_section(0, b'\x04name' + b'\x01' + uleb(len(fn)) + fn)
        return (b'\0asm\x01\0\0\0' + wasm_section(1, b'\x01\x60\x00\x01\x7f') +
                wasm_section(3, uleb(len(bodies)) + b'\x00' * len(bodies)) + (wasm_section(7, exports) if exports else b'') +
                wasm_section(10, uleb(len(bodies)) + body) + ns)

    def test_review_2b_a_map_of_a_module_with_the_same_section_table_does_not_settle(self):
        a = wasm_module(['core::fmt::Formatter::pad::h0123456789abcdef'], imports=1, data=b'linked')
        b = wasm_module(['core::fmt::Formatter::paX::h0123456789abcdef'], imports=1, data=b'LINKED')
        self.assertEqual(len(a), len(b))
        _, out, st, *_ = self.partial(map_module=a, link_output=b, shipped=b)
        self.assertFalse(st['predicate']['linked_members']['settled'], out)
        self.assertIn('does not have there', out)

    def test_a_map_of_other_function_bodies_with_the_same_section_table_does_not_settle(self):
        a = self.code_module([b'\x00\x41\x01\x0b', b'\x00\x41\x02\x0b'])           # bodies of 4 and 4 bytes
        b = self.code_module([b'\x00\x41\x01\x01\x0b', b'\x00\x01\x0b'])            # 5 and 3: the same section table
        self.assertEqual(wasm_layout_of(a), wasm_layout_of(b)); self.assertNotEqual(a, b)
        _, out, st, *_ = self.partial(map_module=a, link_output=b, shipped=b)
        self.assertFalse(st['predicate']['linked_members']['settled'], out)
        self.assertIn('function bodies are not the link output', out)
        _, out, st, *_ = self.partial(map_module=a, link_output=a, shipped=a)
        self.assertTrue(st['predicate']['linked_members']['settled'], out)
        self.assertEqual(st['predicate']['linked_members']['map_bound']['function_bodies'], 2)

    def test_review_3b_a_run_end_unrelated_to_the_link_output_does_not_settle(self):
        lo = self.code_module([b'\x00\x41\x01\x0b'])
        unrelated = self.code_module([b'\x00\x41\x63\x0b'], exports=b'\x01\x01f\x00\x00')
        _, out, st, *_ = self.partial(map_module=lo, link_output=lo, shipped=unrelated, run_end=unrelated)
        lm = st['predicate']['linked_members']
        self.assertFalse(lm['settled'], out); self.assertIn('no replay', out)

    def test_review_3c_a_run_end_that_is_not_wasm_does_not_settle(self):
        _, out, st, *_ = self.partial(shipped=b'not wasm at all', run_end=b'not wasm at all')
        self.assertFalse(st['predicate']['linked_members']['settled'], out); self.assertIn('the run end is not a WASM module', out)

    def test_a_run_end_needs_a_run_log_and_keeps_it_and_the_replay_tools_beside_the_proof(self):
        lo = self.code_module([b'\x00\x41\x01\x0b']); end = lo + b'\x00\x04\x03wbg'
        t, s_ = self.fake_tools(); ex = self.replay(t, s_, 'bindgen')
        _, out, st, *_ = self.partial(map_module=lo, link_output=lo, shipped=end, run_end=end, run_log=None, extra=ex)
        self.assertFalse(st['predicate']['linked_members']['settled'], out); self.assertIn('no run log', out)
        _, out, st, *_ = self.partial(map_module=lo, link_output=lo, shipped=end, run_end=end, extra=ex)
        lm = st['predicate']['linked_members']; self.assertTrue(lm['settled'], out)
        rs = lm['run_step']; self.assertEqual(rs['tool_lines'], ['wasm-bindgen 0.2.95 --target nodejs (no wasm-opt)'])
        d = [dp for dp, _, ns in os.walk(os.path.join(self.tmp, 'home')) for n in ns if n == rs['log_file']]
        self.assertEqual(len(d), 1)
        self.assertEqual(hashlib.sha256(open(os.path.join(d[0], rs['log_file']), 'rb').read()).hexdigest(), rs['log_sha256'])
        tl = rs['replay']['tools'][0]
        self.assertEqual(hashlib.sha256(open(os.path.join(d[0], tl['file']), 'rb').read()).hexdigest(), tl['tarball_sha256'])
        self.assertEqual((tl['release_url'] + '.sha256', tl['sum_url'], tl['sum_from']),
                         (tl['sum_url'], tl['sum_url'], 'fetched from the release'))

    # crafted records and logs: with no replay, none of them settles

    WB = b'wasm-bindgen 0.2.95 --target nodejs (no wasm-opt)\n'
    LO3 = [b'\x00\x41\x01\x0b', b'\x00\x41\x02\x0b', b'\x00\x10\x00\x0b']   # const 1; const 2; call 0

    def held(self, end, **kw):
        lo = self.code_module(self.LO3)
        _, out, st, h, sh = self.partial(map_module=lo, link_output=lo, shipped=end, run_end=end, **kw)
        self.assertFalse(st['predicate']['linked_members']['settled'], out)
        self.assertIsNone(tool.linked_members_settled(st, sh))
        return out, st, sh

    def test_crafted_forged_shim_names_do_not_settle(self):
        self.held(self.code_module([b'\x00\x41\xe3\x00\x0b', b'\x00\x41\x2a\x0b'], names=['steal externref shim', 'x multivalue shim']))
        self.held(self.code_module([b'\x00\x41\xe3\x00\x0b'], names=['__externref_table_alloc']))

    def test_crafted_no_log_text_turns_a_check_off(self):
        unrelated = self.code_module([b'\x00\x41\xe3\x00\x0b'])
        for log in (b'wasm-opt -O4 image_lib.wasm\n', b'# No wasm-opt here\nwasm-bindgen 0.2.95\n',
                    b'wasm-bindgen 0.2.95 (without wasm-opt)\n', b'OPT=""\n', b'binaryen not installed\n'):
            out, st, _ = self.held(unrelated, run_log=log)
            self.assertNotIn('optimiser', st['predicate']['linked_members']['run_step'])

    def test_crafted_order_repeats_and_call_targets_count(self):
        self.held(self.code_module(list(reversed(self.LO3))))
        self.held(self.code_module([b'\x00\x41\x01\x0b'] * 5))
        self.held(self.code_module([b'\x00\x41\x01\x0b', b'\x00\x41\x02\x0b', b'\x00\x10\x01\x0b']))   # call 1, not 0

    def test_crafted_a_hand_edited_record_does_not_pass_the_gate(self):
        out, st, sh = self.held(self.code_module([b'\x00\x41\xe3\x00\x0b']))
        s2 = copy.deepcopy(st); l = s2['predicate']['linked_members']
        l['settled'] = True; l['problems'] = []; l['run_step']['optimiser'] = True
        self.assertIsNone(tool.linked_members_settled(s2, sh))

    # wasm-opt: replayed from a published binaryen release, never taken from a log

    def fake_binaryen(self, sha_ok=True):
        """A binaryen tarball whose bin/wasm-opt appends a custom section to its input, and its .sha256."""
        import io, tarfile
        sc = (b'#!/bin/sh\nif [ "$1" = "--version" ]; then echo "wasm-opt version 999 (fake)"; exit 0; fi\n'
              b'eval "out=\\${$(($#-1))}"; eval "in=\\${$#}"; cat "$in" > "$out"; printf \'\\000\\004\\003opt\' >> "$out"\n')
        bio = io.BytesIO()
        with tarfile.open(fileobj=bio, mode='w:gz') as tf:
            ti = tarfile.TarInfo('binaryen-version_999/bin/wasm-opt'); ti.size = len(sc); ti.mode = 0o755
            tf.addfile(ti, io.BytesIO(sc))
        tb = bio.getvalue(); name = 'binaryen-version_999-arm64-macos.tar.gz'
        t = self.put('binaryen/' + name, tb, root=self.tmp)
        h = hashlib.sha256(tb).hexdigest() if sha_ok else '0' * 64
        s_ = self.put('binaryen/' + name + '.sha256', f'{h}  {name}\n'.encode(), root=self.tmp)
        return t, s_

    # every step after the link is run again from tool releases checked against their published sums

    def fake_tools(self, sha_ok=True, folder='rel'):
        """A tool tarball with bin/fake-bindgen and bin/fake-opt (each copies {in} to {outdir} with a custom section
        appended), and the URL of its release, whose .sha256 the fake release publishes (wrong unless sha_ok)."""
        import io, tarfile
        def prog(tag, out):
            return (b'#!/bin/sh\nif [ "$1" = "--version" ]; then echo "' + tag + b' 9.9 (fake)"; exit 0; fi\n'
                    b'cat "$1" > "$2/' + out + b'"; printf \'\\000\\004\\003' + tag[5:8] + b'\' >> "$2/' + out + b'"\n')
        bio = io.BytesIO()
        with tarfile.open(fileobj=bio, mode='w:gz') as tf:
            for nm, sc in (('fake-bindgen', prog(b'fake-wbg', b'm_bg.wasm')), ('fake-opt', prog(b'fake-opt', b'm.wasm'))):
                ti = tarfile.TarInfo('tools-9.9/bin/' + nm); ti.size = len(sc); ti.mode = 0o755; tf.addfile(ti, io.BytesIO(sc))
        tb = bio.getvalue(); name = 'tools-9.9-arm64-macos.tar.gz'
        t = self.put(folder + '/' + name, tb, root=self.tmp)
        h = hashlib.sha256(tb).hexdigest() if sha_ok else '0' * 64
        url = f'https://github.com/test-org/fake-tools/releases/download/{folder}/{name}'
        self.published[url + '.sha256'] = f'{h}  {name}\n'
        return t, url

    def replay(self, t, s_, *steps):
        ex = ['--replay-tool', f'{t}={s_}']
        for st in steps: ex.append('--replay-step=fake-' + st + ' {in} {outdir}')
        return ex

    def test_every_step_after_the_link_is_replayed_and_must_give_the_shipped_bytes(self):
        lo = self.code_module(self.LO3); end = lo + b'\x00\x04\x03wbg' + b'\x00\x04\x03opt'
        t, s_ = self.fake_tools()
        _, out, st, h, sh = self.partial(map_module=lo, link_output=lo, shipped=end, run_end=end, run_log=b'anything\n',
                                         extra=self.replay(t, s_, 'bindgen', 'opt'))
        lm = st['predicate']['linked_members']; self.assertTrue(lm['settled'], out)
        rp = lm['run_step']['replay']
        self.assertEqual((rp['same'], rp['versions']), (True, ['fake-wbg 9.9 (fake)', 'fake-opt 9.9 (fake)']))
        self.assertIsNotNone(tool.linked_members_settled(st, sh))
        self.held(end, extra=self.replay(t, s_, 'bindgen'))                       # one step left out: not the run end
        self.held(end, extra=self.replay(t, s_, 'opt', 'bindgen'))                # steps in another order
        other = self.code_module([b'\x00\x41\xe3\x00\x0b']) + b'\x00\x04\x03wbg' + b'\x00\x04\x03opt'
        self.held(other, extra=self.replay(t, s_, 'bindgen', 'opt'))
        out, *_ = self.held(end, extra=['--replay-tool', f'{t}={s_}', '--replay-step=/bin/cp {in} {outdir}/x.wasm'])
        self.assertIn('the program is named by a path', out)
        out, *_ = self.held(end, extra=['--replay-tool', f'{t}={s_}', '--replay-step=cp {in} {outdir}/x.wasm'])
        self.assertIn('is not one program of the checked tool tarballs', out)
        t2, s2 = self.fake_tools(sha_ok=False, folder='rel2')
        out, *_ = self.held(end, extra=self.replay(t2, s2, 'bindgen', 'opt'))
        self.assertIn('is not the tarball its release publishes', out)
        s3 = copy.deepcopy(st); s3['predicate']['linked_members']['run_step']['replay']['tools'][0]['tarball_sha256'] = '1' * 64
        self.assertIsNone(tool.linked_members_settled(s3, sh))

    # wasm-ld --trace where the linker cannot write a map

    # crafted sums, steps and tarballs: every one is refused

    def own_tarball(self, name, script, folder='own', publish=True):
        import io, tarfile
        bio = io.BytesIO()
        with tarfile.open(fileobj=bio, mode='w:gz') as tf:
            ti = tarfile.TarInfo('rel/bin/' + name); ti.size = len(script); ti.mode = 0o755; tf.addfile(ti, io.BytesIO(script))
        tb = bio.getvalue(); tn = f'{name}-1.0.tar.gz'
        t = self.put(f'{folder}/{tn}', tb, root=self.tmp)
        s_ = self.put(f'{folder}/{tn}.sha256', f'{hashlib.sha256(tb).hexdigest()}  {tn}\n'.encode(), root=self.tmp)
        url = f'https://github.com/test-org/own/releases/download/{folder}/{tn}'
        if publish: self.published[url + '.sha256'] = f'{hashlib.sha256(tb).hexdigest()}  {tn}\n'
        return t, s_, url

    def test_crafted_a_sum_file_of_the_operator_never_settles(self):
        end = self.code_module(self.LO3) + b'\x00\x04\x03wbg'
        t, u = self.fake_tools(sha_ok=False, folder='bad'); self.held(end, extra=self.replay(t, u, 'bindgen'))     # 1a
        t, _ = self.fake_tools(folder='b2')
        s_ = self.put('b2/x.sha256', f'{hashlib.sha256(open(t, "rb").read()).hexdigest()}  {os.path.basename(t)}\n'.encode(), root=self.tmp)
        out, *_ = self.held(end, extra=self.replay(t, s_, 'bindgen'))                                         # 1b: a file, not a URL
        outside = self.put('elsewhere/shipped.wasm', self.code_module([b'\x00\x41\xe3\x00\x0b']), root=self.tmp)
        sc = (b'#!/bin/sh\n[ "$1" = "--version" ] && { echo "wasm-opt version 116"; exit 0; }\ncat "' + outside.encode() +
              b'" > "$2/o.wasm"\n')
        t, s_, u = self.own_tarball('wasm-opt', sc, publish=False)
        end = open(outside, 'rb').read()
        self.held(end, extra=['--replay-tool', f'{t}={s_}', '--replay-step=wasm-opt {in} {outdir}'])         # 1c: home-made pair
        out, *_ = self.held(end, extra=['--replay-tool', f'{t}={u}', '--replay-step=wasm-opt {in} {outdir}'])  # nothing published
        self.assertIn('no published sum could be read from the release', out)
        u2 = 'https://github.com/WebAssembly/binaryen/releases/download/version_116/binaryen-version_116-arm64-macos.tar.gz'
        t2 = self.put('pin/binaryen-version_116-arm64-macos.tar.gz', open(t, 'rb').read(), root=self.tmp)
        out, *_ = self.held(end, extra=['--replay-tool', f'{t2}={u2}', '--replay-step=wasm-opt {in} {outdir}'])
        self.assertIn('is not the tarball its release publishes (pinned in the tool)', out)                    # pinned sum wins

    def test_crafted_a_published_release_program_still_cannot_read_outside_its_folder(self):
        outside = self.put('elsewhere/shipped.wasm', self.code_module([b'\x00\x41\xe3\x00\x0b']), root=self.tmp)
        sc = (b'#!/bin/sh\n[ "$1" = "--version" ] && { echo "wasm-opt version 116"; exit 0; }\ncat "' + outside.encode() +
              b'" > "$2/o.wasm"\n')
        t, _, u = self.own_tarball('wasm-opt', sc, folder='pub')
        out, *_ = self.held(open(outside, 'rb').read(), extra=['--replay-tool', f'{t}={u}', '--replay-step=wasm-opt {in} {outdir}'])
        self.assertIn('step 1 failed', out)                                                                   # sandbox-exec refuses

    def test_crafted_steps_name_no_file_outside(self):
        t, u = self.fake_tools(folder='p')
        end = self.code_module(self.LO3) + b'\x00\x04\x03wbg'
        for step in ('/bin/cp {in} {outdir}/x.wasm', 'cp {in} {outdir}/x.wasm', '../../bin/fake-bindgen {in} {outdir}',
                     'env fake-bindgen {in} {outdir}'):
            self.held(end, extra=['--replay-tool', f'{t}={u}', '--replay-step=' + step])
        other = self.code_module([b'\x00\x41\xe3\x00\x0b'])
        ext = self.put('outside/other.wasm', other, root=self.tmp)
        for step, why in ((f'fake-bindgen {ext} {{outdir}} {{in}}', 'names a file outside the step'),
                          ('fake-bindgen {in} {outdir} --pass-arg=k@{in}', 'a placeholder inside another argument'),
                          (f'fake-bindgen {{in}} {{outdir}} --pass-arg=k@{ext}', 'names a file outside the step'),
                          ('fake-bindgen {in} {outdir}/../..', 'leaves the output folder'),
                          ('fake-bindgen {outdir}', '{in} is not a whole argument')):
            out, *_ = self.held(other + b'\x00\x04\x03wbg', extra=['--replay-tool', f'{t}={u}', '--replay-step=' + step])
            self.assertIn(why, out)

    def test_crafted_an_absolute_link_in_a_tarball_is_refused(self):
        import io, tarfile
        bio = io.BytesIO()
        with tarfile.open(fileobj=bio, mode='w:gz') as tf:
            ti = tarfile.TarInfo('rel/bin/wasm-opt'); ti.type = tarfile.SYMTYPE; ti.linkname = '/bin/cp'; tf.addfile(ti)
        tb = bio.getvalue(); tn = 'sym-1.0.tar.gz'; t = self.put('sym/' + tn, tb, root=self.tmp)
        u = 'https://github.com/test-org/own/releases/download/sym/' + tn; self.published[u + '.sha256'] = f'{hashlib.sha256(tb).hexdigest()}  {tn}\n'
        out, *_ = self.held(self.code_module(self.LO3) + b'\x00\x04\x03wbg', extra=['--replay-tool', f'{t}={u}', '--replay-step=wasm-opt {in} {outdir}/x.wasm'])
        self.assertIn('a path outside itself', out)

    def test_crafted_the_gate_takes_no_tool_record_without_its_release_sum(self):
        lo = self.code_module(self.LO3); end = lo + b'\x00\x04\x03wbg'
        t, u = self.fake_tools(folder='g')
        _, out, st, h, sh = self.partial(map_module=lo, link_output=lo, shipped=end, run_end=end, run_log=b'x\n', extra=self.replay(t, u, 'bindgen'))
        self.assertIsNotNone(tool.linked_members_settled(st, sh), out)
        for k, v in (('sum_from', 'a file'), ('published_sum_line', None), ('release_url', u.replace('/g/', '/h/')),
                     ('sum_url', '/tmp/x.sha256'), ('release_url', '/tmp/' + os.path.basename(u))):
            s2 = copy.deepcopy(st); s2['predicate']['linked_members']['run_step']['replay']['tools'][0][k] = v
            self.assertIsNone(tool.linked_members_settled(s2, sh), k)

    # a replay tool from a crates.io crate, built with cargo install --locked under a recorded Rust version

    def test_a_crate_tool_settles_only_with_the_crates_io_index_cksum(self):
        lo = self.code_module(self.LO3); end = lo + b'\x00\x04\x03wbg'
        sc = (b'#!/bin/sh\nif [ "$1" = "--version" ]; then echo "wasm-bindgen 9.9 (crate)"; exit 0; fi\n'
              b'cat "$1" > "$2/m_bg.wasm"; printf \'\\000\\004\\003wbg\' >> "$2/m_bg.wasm"\n')
        cr = self.put('crates/wasm-bindgen-cli-9.9.0.crate', b'the crate source', root=self.tmp)
        bn = self.put('crates/bin/wasm-bindgen', sc, root=self.tmp)
        ex = ['--replay-crate', f'{cr}={bn}=1.83.0', '--replay-step=wasm-bindgen {in} {outdir}']
        good = json.dumps(dict(name='wasm-bindgen-cli', vers='9.9.0', cksum=hashlib.sha256(b'the crate source').hexdigest()))
        self.index['wasm-bindgen-cli'] = json.dumps(dict(name='wasm-bindgen-cli', vers='9.8.0', cksum='1' * 64)) + '\n' + good + '\n'
        _, out, st, h, sh = self.partial(map_module=lo, link_output=lo, shipped=end, run_end=end, run_log=b'x\n', extra=ex)
        lm = st['predicate']['linked_members']; self.assertTrue(lm['settled'], out)
        t = lm['run_step']['replay']['tools'][0]
        self.assertEqual((t['kind'], t['crate'], t['version'], t['rust_version'], t['index_url']),
                         ('crate', 'wasm-bindgen-cli', '9.9.0', '1.83.0', 'https://index.crates.io/wa/sm/wasm-bindgen-cli'))
        self.assertEqual((t['crate_sha256'], t['binary_sha256']), (t['index_cksum'], hashlib.sha256(sc).hexdigest()))
        d = [dp for dp, _, ns in os.walk(os.path.join(self.tmp, 'home')) for n in ns if n == t['file']]
        self.assertEqual(hashlib.sha256(open(os.path.join(d[0], t['file']), 'rb').read()).hexdigest(), t['binary_sha256'])
        self.assertIsNotNone(tool.linked_members_settled(st, sh))
        for k, v in (('index_cksum', '2' * 64), ('rust_version', ''), ('built_with', 'cargo install')):
            s2 = copy.deepcopy(st); s2['predicate']['linked_members']['run_step']['replay']['tools'][0][k] = v
            self.assertIsNone(tool.linked_members_settled(s2, sh), k)
        self.index['wasm-bindgen-cli'] = good.replace(hashlib.sha256(b'the crate source').hexdigest(), '3' * 64)
        out, *_ = self.held(end, run_log=b'x\n', extra=ex)                    # the crate's sum is not the index cksum
        self.assertIn('the crate is not the one the crates.io index names', out)
        self.index.clear()
        out, *_ = self.held(end, run_log=b'x\n', extra=ex)
        self.assertIn('no cksum in the crates.io index', out)

    TRACE = ('LIB(compiler_builtins-c9.cgu.001.rcgu.o)\nLIB(compiler_builtins-c9.cgu.058.rcgu.o)\n'
             '<internal>\n/tmp/own.o\n')

    def test_a_trace_stands_in_for_the_map_when_every_loaded_member_is_reproduced(self):
        _, out, st, h, sh = self.partial(trace=self.TRACE, no_map_reason='the linker of this version crashes on it')
        lm = st['predicate']['linked_members']; self.assertTrue(lm['settled'], out)
        self.assertEqual(lm['note'], 'list from --trace, no map: the linker of this version crashes on it')
        self.assertEqual(lm['list_from'], '--trace'); self.assertEqual(lm['linked'], 2)
        self.assertIn('list from --trace, no map', out)
        self.assertIsNotNone(tool.linked_members_settled(st, sh))
        d = [dp for dp, _, ns in os.walk(os.path.join(self.tmp, 'home')) for n in ns if n == lm['trace_file']]
        self.assertEqual(len(d), 1)
        s2 = copy.deepcopy(st); s2['predicate']['linked_members'].pop('trace_file')
        self.assertIsNone(tool.linked_members_settled(s2, sh))

    def test_a_trace_needs_its_reason_and_a_loaded_member_that_differs_is_held(self):
        _, out, st, *_ = self.partial(trace=self.TRACE)
        self.assertFalse(st['predicate']['linked_members']['settled'], out); self.assertIn('--no-map-reason', out)
        tr = self.TRACE + 'LIB(lib.rmeta)\n'                                   # loaded (then dropped): must be reproduced too
        _, out, st, h, sh = self.partial(trace=tr, no_map_reason='crashes')
        lm = st['predicate']['linked_members']
        self.assertFalse(lm['settled'], out); self.assertIn('linked member lib.rmeta differs', out)
        self.assertIsNone(tool.linked_members_settled(st, sh))

    def test_a_trace_needs_the_run_end_to_be_the_shipped_module(self):
        other = wasm_module(['x'], imports=2, data=b'other')
        _, out, st, *_ = self.partial(trace=self.TRACE, no_map_reason='crashes', shipped=other)
        self.assertFalse(st['predicate']['linked_members']['settled'], out)

    def test_the_gate_needs_the_content_binding_and_the_run_step(self):
        _, out, st, h, shipped = self.partial()
        lm = st['predicate']['linked_members']; self.assertTrue(lm['settled'], out)
        self.assertIsNotNone(tool.linked_members_settled(st, shipped))
        old = copy.deepcopy(st); old['predicate']['linked_members'].pop('map_bound')          # a proof made before the fix
        self.assertIsNone(tool.linked_members_settled(old, shipped))

    def test_partly_linked_the_end_of_the_same_run_may_be_the_shipped_file(self):
        lo = self.code_module([b'\x00\x41\x07\x0b'])
        end = lo + b'\x00\x04\x03wbg'                                  # what the fake wasm-bindgen makes of it
        t, s_ = self.fake_tools()
        _, out, st, _, sh = self.partial(map_module=lo, link_output=lo, shipped=end, run_end=end, extra=self.replay(t, s_, 'bindgen'))
        self.assertTrue(st['predicate']['linked_members']['settled'], out)
        self.assertIsNotNone(tool.linked_members_settled(st, sh))
        _, out, st, _, sh = self.partial(map_module=lo, link_output=lo, shipped=end, run_end=end)   # no replay: held
        self.assertFalse(st['predicate']['linked_members']['settled'], out); self.assertIn('no replay', out)

    def test_partly_linked_a_map_with_a_member_the_archive_does_not_have_is_not_settled(self):
        lib = '/Users/runner/.rustup/toolchains/x/lib/rustlib/wasm32-unknown-unknown/lib/libcompiler_builtins-c9c90bfde2516fdc.rlib'
        _, out, st, _, _ = self.partial(map_extra=[('CODE', f'{lib}(compiler_builtins-c9.cgu.999.rcgu.o)', 'ghost')])
        lm = st['predicate']['linked_members']
        self.assertFalse(lm['settled']); self.assertIn('cgu.999.rcgu.o, which the archive does not have', ' '.join(lm['problems']))

    def test_partly_linked_the_gate_takes_it_only_for_the_mapped_shipped_file(self):
        _, out, st, h, shipped = self.partial()
        pool = {h: [st]}
        state, detail, _, missing = tool.resolve(h, pool, 'compiler_builtins, inside image_lib', shipped=shipped)
        self.assertEqual(state, 'rebuilt', detail); self.assertIn('linked members: 2 of 2 byte for byte', detail)
        self.assertIn('none linked', detail)
        state, detail, _, missing = tool.resolve(h, pool, 'compiler_builtins, inside another', shipped='ab' * 32)
        self.assertEqual(state, 'missing'); self.assertIn('does not match', detail)
        state, *_ = tool.resolve(h, pool, 'compiler_builtins, in an app')                  # no shipped file: whole archive
        self.assertEqual(state, 'missing')
        _, out, bad, h2, shipped2 = self.partial(ours_members=[('compiler_builtins-c9.cgu.001.rcgu.o', wasm_object([self.PAD]))])
        self.assertEqual(tool.resolve(h2, {h2: [bad]}, 'x', shipped=shipped2)[0], 'missing')

    # a linked WASM member that differs only in the compiler's name (its producers section)

    def producers(self, text):
        f = b'processed-by'; v = b'clang'; ver = text.encode()
        return uleb(1) + uleb(len(f)) + f + uleb(1) + uleb(len(v)) + v + uleb(len(ver)) + ver

    def rest_same(self, ours_code):
        return [('compiler_builtins-c9.cgu.001.rcgu.o', ours_code),
                ('compiler_builtins-c9.cgu.058.rcgu.o', wasm_object([], [], b'exp2f table'))]

    def their_code(self):                                          # as partial() writes theirs, with a producers section
        return wasm_object([self.PAD])

    def test_producers_only_and_the_shipped_module_has_none_is_settled_and_said(self):
        ours = wasm_object([self.PAD], [], self.producers('18.1.2 (alpine)'))
        _, out, st, _, _ = self.partial(ours_members=self.rest_same(ours))
        lm = st['predicate']['linked_members']
        self.assertTrue(lm['settled'], out); self.assertEqual(st['predicate']['result'], 'DIFFERS')
        self.assertIn("linked members: 2 of 2 equal (1 byte for byte, 1 except the compiler's name in the producers section; "
                      "that section is not in the shipped module", out)
        self.assertIn('ours "processed-by: clang 18.1.2 (alpine)"', out)

    def test_producers_only_but_the_shipped_module_has_one_is_held(self):
        module = wasm_module(['core::fmt::Formatter::pad::h0123456789abcdef'], imports=1, data=b'linked')
        withp = module + wasm_section(0, self.producers('18.1.2'), 'producers')
        ours = wasm_object([self.PAD], [], self.producers('18.1.2 (alpine)'))
        _, out, st, _, _ = self.partial(ours_members=self.rest_same(ours), shipped=withp, link_output=withp, map_module=withp)
        lm = st['predicate']['linked_members']
        self.assertFalse(lm['settled'], out)
        self.assertIn('only in its producers section, but the shipped module has a producers section', ' '.join(lm['problems']))

    def test_producers_and_one_more_byte_is_held(self):
        ours = wasm_object([self.PAD.replace('pad', 'paD')], [], self.producers('18.1.2 (alpine)'))
        _, out, st, _, _ = self.partial(ours_members=self.rest_same(ours))
        self.assertFalse(st['predicate']['linked_members']['settled'], out)

    def test_another_custom_section_that_differs_is_held(self):
        ours = wasm_object([self.PAD]) + wasm_section(0, b'+bulk-memory', 'target_features')
        _, out, st, _, _ = self.partial(ours_members=self.rest_same(ours))
        self.assertFalse(st['predicate']['linked_members']['settled'], out)

    # a single linked object (wasi-libc's crt1-reactor.o): an archive of one member, the same rules

    def single(self, ours_obj, beside=False):
        theirs_o = wasm_object(['_initialize'], [], self.producers('Alpine clang 17.0.6'))
        module = wasm_module(['_initialize', 'abort'] if beside else ['_initialize'], imports=1, data=b'reactor')
        t = self.put('sysroot/lib/wasm32-wasi/crt1-reactor.o', theirs_o)
        o = self.put('ours/crt1-reactor.o', ours_obj, root=self.tmp)
        lo = self.put('build/parser.clang.wasm', module, root=self.tmp); sh = self.put('theirs/parser.wasm', module, root=self.tmp)
        mp = os.path.join(self.tmp, 'parser.map')
        entries = [('CODE', '/Users/runner/w/img/usr/share/wasi-sysroot/lib/wasm32-wasi/crt1-reactor.o', '_initialize')]
        if beside:
            lib = gnu_ar(('abort.o', wasm_object(['abort'])))
            entries.append(('CODE', '/Users/runner/w/img/usr/share/wasi-sysroot/lib/wasm32-wasi/libc.a(abort.o)', 'abort'))
            tl = self.put('sysroot/lib/wasm32-wasi/libc.a', lib); ol = self.put('ours/libc.a', lib, root=self.tmp)
        with open(mp, 'w') as f: f.write(wasm_ld_map_text(module, entries))
        opts = ['--source', 'https://github.com/WebAssembly/wasi-libc@c5264e2b', '--version', 'r0', '--prebuilt', EMPTY_SURVEY,
                '--link-map', mp, '--link-output', lo, '--shipped', sh]
        if beside: code, out = self.run_tool(tl, ol, *opts, '--linked-object', f'{t}={o}', survey=False)
        else: code, out = self.run_tool(t, o, *opts, survey=False)
        proofs = [os.path.join(d, n) for d, _, ns in os.walk(os.environ['REPRODUCIBLE_IPA_HOME']) for n in ns if n.endswith('.json')]
        last = max(proofs, key=os.path.getmtime_ns) if hasattr(os.path, 'getmtime_ns') else max(proofs, key=lambda q: os.stat(q).st_mtime_ns)
        return code, out, (json.load(open(last))['predicate'].get('linked_members') if proofs else None)

    def test_a_single_linked_object_that_is_equal_is_settled(self):
        code, out, lm = self.single(wasm_object(['_initialize'], [], self.producers('Alpine clang 17.0.6')))
        self.assertEqual(code, 0, out); self.assertTrue(lm['settled'], out); self.assertEqual(lm['members'], ['crt1-reactor.o'])
        self.assertIn('linked members: 1 of 1 byte for byte', out)

    def test_a_single_linked_object_differing_only_in_producers_is_settled_and_said(self):
        code, out, lm = self.single(wasm_object(['_initialize'], [], self.producers('17.0.6 (https://github.com/llvm/llvm-project)')))
        self.assertTrue(lm['settled'], out)
        self.assertIn("1 except the compiler's name in the producers section", out)

    def test_a_single_linked_object_with_another_code_byte_is_held(self):
        code, out, lm = self.single(wasm_object(['_initialize', 'x'], [], self.producers('Alpine clang 17.0.6')))
        self.assertFalse(lm['settled'], out); self.assertIn('linked member crt1-reactor.o differs', ' '.join(lm['problems']))

    def test_a_single_object_beside_the_archive_counts_with_it(self):
        code, out, lm = self.single(wasm_object(['_initialize'], [], self.producers('17.0.6 (llvm)')), beside=True)
        self.assertTrue(lm['settled'], out); self.assertEqual(sorted(lm['members']), ['abort.o', 'crt1-reactor.o'])
        self.assertEqual(lm['objects'][0]['name'], 'crt1-reactor.o')
        code, out, lm = self.single(wasm_object(['_initialize', 'y']), beside=True)
        self.assertFalse(lm['settled'], out)

    def test_the_link_map_wins_over_a_shared_name_in_the_survey(self):
        # image_lib: panic_abort and panic_unwind both define __rust_start_panic; the map says panic_abort went in
        tc = os.path.join(self.tmp, 'rustup', 'lib', 'rustlib', 'wasm32-unknown-unknown', 'lib')
        pa = self.put('libpanic_abort-98cd9ad94b959fc3.rlib', gnu_ar(('panic_abort-98.cgu.0.rcgu.o', wasm_object([self.START]))), root=tc)
        pu = self.put('libpanic_unwind-7f1c38215153cd4d.rlib', gnu_ar(('panic_unwind-7f.cgu.0.rcgu.o', wasm_object([self.START, 'x']))), root=tc)
        cb = self.put('libcompiler_builtins-c9c90bfde2516fdc.rlib', gnu_ar(
            ('compiler_builtins-c9.cgu.001.rcgu.o', wasm_object([self.PAD])),
            ('compiler_builtins-c9.cgu.058.rcgu.o', wasm_object([], [], b'exp2f table'))), root=tc)
        module = wasm_module([self.START, 'core::fmt::Formatter::pad::h0123456789abcdef'], imports=1)
        wasm = self.put('out/image_lib.wasm', module, root=self.tmp)
        root = os.path.join(self.tmp, 'rustup')
        items, _ = self.survey_outputs(root, wasm)                               # by names alone: both count
        self.assertTrue(items[os.path.basename(pu)]['linked']); self.assertIn(self.START, items[os.path.basename(pu)]['shared_names'])
        mp = os.path.join(self.tmp, 'm', 'image_lib.wasm-ld.map'); os.makedirs(os.path.dirname(mp))
        with open(mp, 'w') as f:
            f.write(wasm_ld_map_text(module, [('CODE', f'{pa}(panic_abort-98.cgu.0.rcgu.o)', self.START),
                                              ('CODE', f'{cb}(compiler_builtins-c9.cgu.001.rcgu.o)', self.PAD),
                                              ('DATA', f'{cb}(compiler_builtins-c9.cgu.058.rcgu.o)', '.rodata.EXP2FT')]))
        out = os.path.join(self.tmp, 'survey-m.json')
        code, text = self.run_tool('survey', '--mac', '--inputs', root, '--outputs', wasm, '--linkmaps', mp, '-o', out, survey=False)
        self.assertEqual(code, 0, text)
        it = {os.path.basename(i['paths'][0]): i for i in json.load(open(out))['items']}
        self.assertFalse(it[os.path.basename(pu)]['linked'], it[os.path.basename(pu)])
        self.assertNotIn('shared_names', it[os.path.basename(pa)])
        self.assertEqual(it[os.path.basename(pa)]['linked_by'], 'the link map')
        self.assertEqual(it[os.path.basename(cb)]['linked_members'],                 # the data-only member too
                         ['compiler_builtins-c9.cgu.001.rcgu.o', 'compiler_builtins-c9.cgu.058.rcgu.o'])

    def test_with_a_map_a_stripped_module_links_only_the_rlibs_the_map_names(self):
        # MetaMask bitcoindevkit: no name section, so every rustup rlib of the same rustc commit was guessed linked (25);
        # the map names 9. And wasm-ld's own input "<internal>" is no file.
        tc = os.path.join(self.tmp, 'rustup', 'lib', 'rustlib', 'wasm32-unknown-unknown', 'lib')
        commit = b'/rustc/' + b'a' * 40 + b'/library/core/src/lib.rs'
        core = self.put('libcore-413703d31ea26aba.rlib', gnu_ar(('core-41.core.0.rcgu.o', wasm_object(['core_fn'], [], commit))), root=tc)
        getopts = self.put('libgetopts-dd9f967b1048e138.rlib', gnu_ar(('getopts-dd.0.rcgu.o', wasm_object(['getopts_fn'], [], commit + b'x'))), root=tc)
        module = wasm_module([], imports=1, data=commit)                       # stripped: no name section
        self.assertFalse(tool.wasm_function_names(module))
        wasm = self.put('out/bitcoindevkit.wasm', module, root=self.tmp)
        root = os.path.join(self.tmp, 'rustup')
        items, _ = self.survey_outputs(root, wasm)                               # by the rustc commit alone: both count
        self.assertTrue(items[os.path.basename(getopts)]['linked'])
        mp = os.path.join(self.tmp, 'm', 'bitcoindevkit.wasm-ld.map'); os.makedirs(os.path.dirname(mp))
        with open(mp, 'w') as f:
            f.write(wasm_ld_map_text(module, [('DATA', f'{core}(core-41.core.0.rcgu.o)', '.rodata.x'),
                                              ('DATA', '<internal>', '__stack_pointer')]))
        out = os.path.join(self.tmp, 'survey-m.json')
        code, text = self.run_tool('survey', '--mac', '--inputs', root, '--outputs', wasm, '--linkmaps', mp, '-o', out, survey=False)
        self.assertEqual(code, 0, text)
        s_ = json.load(open(out)); it = {os.path.basename(i['paths'][0]): i for i in s_['items']}
        self.assertTrue(it[os.path.basename(core)]['linked']); self.assertEqual(it[os.path.basename(core)]['linked_by'], 'the link map')
        self.assertFalse(it[os.path.basename(getopts)]['linked'], it[os.path.basename(getopts)])
        self.assertEqual(it[os.path.basename(getopts)]['linked_by'], 'not in the link map')
        self.assertEqual(s_['unknown'], [], s_['unknown'])

    def test_lld_thinlto_temporaries_are_the_builds_own_objects(self):
        # ld64.lld's map names the ThinLTO objects of the link /tmp/lto.tmp; they are gone after the link
        self.lld_map('Mantle', '/tmp/lto.tmp', '/tmp/lto.tmp')
        self.lld_map('Program', 'lto.tmp', '/private/tmp/x/lto.tmp.3.o')
        s = json.load(open(self.survey('--mac')))
        self.assertEqual(s['unknown'], [], s['unknown'])

    def test_tiny_wasm_files_are_not_linked_by_chance(self):
        # empty.wasm (8 bytes) and fuzzer corpus files of 8-17 bytes were counted as linked into programs
        empty = b'\0asm\x01\0\0\0'; corpus = empty + bytes([1, 4, 1, 0x60, 0, 0, 3, 2, 1])
        self.put('third_party/test/empty.wasm', empty); self.put('fuzz/corpus/a.wasm', corpus)
        prog = self.put('out/Program', signed(executable(plain=b'x' + empty + corpus + b'y')), root=self.tmp)
        items, _ = self.survey_outputs(self.inputs, prog)
        self.assertFalse(items['empty.wasm']['linked']); self.assertFalse(items['a.wasm']['linked'])
        self.linkmap()
        body = b'head' + corpus + empty + b'tail' * 20
        self.build = self.c.app('build-t', signed(executable()), **{'engine.bin': body})
        self._copy = self.c.app('copy-t', signed(executable(), self.certificates), **{'engine.bin': body})
        code, out = self.check(self.manifest(self.survey()))
        self.assertEqual(code, 0, out)

    def test_a_tiny_wasm_that_is_a_file_of_the_output_still_counts(self):
        corpus = b'\0asm\x01\0\0\0' + bytes([1, 4, 1, 0x60, 0, 0])
        self.put('w/small.wasm', corpus)
        out = self.put('out/small.wasm', corpus, root=self.tmp)
        items, _ = self.survey_outputs(self.inputs, out)
        self.assertTrue(items['small.wasm']['linked'])

    # WASM written in base64 inside JavaScript

    def real_module(self):
        # a whole module: type section (one func type), function, export and code sections, a name section
        body = (wasm_section(1, b'\x01\x60\x00\x01\x7f') + wasm_section(3, b'\x01\x00') +
                wasm_section(7, b'\x01\x03add\x00\x00') + wasm_section(10, b'\x01\x04\x00\x41\x2a\x0b'))
        return b'\0asm\x01\0\0\0' + body + wasm_section(0, bytes(range(80)), 'producers')

    def test_base64_wasm_in_javascript_is_found_whole(self):
        import base64 as b64
        m = self.real_module(); text = b64.b64encode(m)
        js = b'const w = "' + text + b'"; const x = "AGFzbQEAAAAchance"; const y = "' + text[:len(text) // 2] + b'";'
        u16 = ('var s="' + text.decode() + '";').encode('utf-16le')
        hits = tool.base64_wasm(js)
        self.assertEqual([(e, h) for e, _, h in hits], [('base64', m)])        # the chance string and the cut module: no
        self.assertEqual([(e, h) for e, _, h in tool.base64_wasm(u16)], [('base64 utf-16le', m)])
        self.assertEqual(tool.base64_wasm(('x' + text.decode()).encode('utf-16be'))[0][2], m)
        self.assertFalse(tool.wasm_module_ok(m[:-3])); self.assertFalse(tool.wasm_module_ok(b'\0asm\x01\0\0\0\xff\x01\x00'))
        self.assertTrue(tool.wasm_module_ok(m))

    def test_base64_wasm_counts_where_the_app_holds_it(self):
        import base64 as b64
        m = self.real_module()
        self.put('engine/marian.wasm', m)
        self.linkmap()
        js = b'module.exports = "data:application/wasm;base64,' + b64.b64encode(m) + b'";\n' + b'// pad ' * 20
        self.build = self.c.app('build-b', signed(executable()), **{'web/engine.js': js})
        self._copy = self.c.app('copy-b', signed(executable(), self.certificates), **{'web/engine.js': js})
        code, out = self.check(self.manifest(self.survey()))
        self.assertEqual(code, 3, out); self.assertIn('marian (wasm, embedded as base64 in web/engine.js)', out)

    def test_the_survey_finds_base64_wasm_in_its_inputs_and_outputs(self):
        # a module that exists only as base64 inside JavaScript (a parser in a JavaScript library) or
        # inside a program (Node's js2c) is an item of the survey, counted in the app and matched to its proof by sha256
        import base64 as b64
        m = self.real_module()
        js = b'module.exports = "data:application/wasm;base64,' + b64.b64encode(m) + b'";\n' + b'// pad ' * 20
        self.put('node_modules/http-lib/lib/parser/parser-wasm.js', js)
        sv = json.load(open(self.survey()))
        it = [i for i in sv['items'] if i['sha256'] == hashlib.sha256(m).hexdigest()]
        self.assertEqual(len(it), 1); self.assertEqual(it[0]['kind'], 'wasm')
        self.assertTrue(it[0]['paths'][0].endswith('node_modules/http-lib/lib/parser/parser-wasm.js#base64@47'), it[0]['paths'])
        self.linkmap()
        self.build = self.c.app('build-c', signed(executable()), **{'web/engine.js': js})
        self._copy = self.c.app('copy-c', signed(executable(), self.certificates), **{'web/engine.js': js})
        code, out = self.check(self.manifest(self.survey()))
        self.assertEqual(code, 3, out); self.assertIn('(wasm, embedded as base64 in web/engine.js)', out)
        prog = b'\xcf\xfa\xed\xfe js2c: ' + b64.b64encode(m).decode().encode('utf-16le') + b' end'      # a program's js2c text
        src = os.path.join(self.tmp, 'b64-src'); self.put('deps/http-lib.js', js, root=src)
        out_ = self.put('out/node.bin', prog, root=self.tmp); lsv = os.path.join(self.tmp, 'b64.json')
        code, text = self.run_tool('survey', '--inputs', src, '--outputs', out_, '-o', lsv); self.assertEqual(code, 0, text)
        it = [i for i in json.load(open(lsv))['items'] if i['sha256'] == hashlib.sha256(m).hexdigest()]
        self.assertTrue(it and it[0]['linked'], text)
        tiny = b64.b64encode(b'\0asm\x01\0\0\0')                       # a few bytes: no item (they prove no link)
        self.put('node_modules/x/tiny.js', b'"' + tiny + b'"')
        self.assertFalse([i for i in json.load(open(self.survey()))['items'] if i['size'] == 8])

    def test_base64_chance_and_cut_modules_do_not_count(self):
        import base64 as b64
        m = self.real_module()
        self.put('engine/marian.wasm', m)
        self.linkmap()
        js = b'a="AGFzbQEAAAABBQ"; b="' + b64.b64encode(m)[:-8] + b'";' + b'// pad ' * 20
        self.build = self.c.app('build-c', signed(executable()), **{'web/engine.js': js})
        self._copy = self.c.app('copy-c', signed(executable(), self.certificates), **{'web/engine.js': js})
        code, out = self.check(self.manifest(self.survey()))
        self.assertEqual(code, 0, out)

    def test_wasm_scan_lists_distinct_modules_and_their_places(self):
        import base64 as b64
        m = self.real_module(); text = b64.b64encode(m)
        d = os.path.join(self.tmp, 'scan'); os.makedirs(d)
        open(os.path.join(d, 'a.js'), 'wb').write(b'x="' + text + b'";y="' + text + b'";')
        open(os.path.join(d, 'm.wasm'), 'wb').write(m)
        open(os.path.join(d, 'empty.wasm'), 'wb').write(b'\0asm\x01\0\0\0')
        mods = tool.wasm_scan([d])
        e = next(x for x in mods if x['sha256'] == hashlib.sha256(m).hexdigest())
        self.assertEqual(sorted((p['file'], p['how']) for p in e['places']), [('a.js', 'base64'), ('a.js', 'base64'), ('m.wasm', 'file')])
        self.assertEqual(len(mods), 2)                               # m, and the empty module as a file of its own

    def pak(self, *resources):
        """A Chromium .pak file, format 5: [(id, bytes)]."""
        head = struct.pack('<IIHH', 5, 1, len(resources), 0); off = 12 + (len(resources) + 1) * 6
        table = b''; body = b''
        for rid, b in resources: table += struct.pack('<HI', rid, off + len(body)); body += b
        return head + table + struct.pack('<HI', 0, off + len(body)) + body

    def test_wasm_scan_finds_raw_modules_and_modules_in_pak_resources(self):
        # Brave: brave_resources.pak / resources.pak hold modules raw (and Chromium packs may gzip or brotli them)
        m = self.real_module(); g = wasm_module(['inside::gzip::h3333333333333333'] * 1, data=b'g' * 80)
        gz = zlib.compressobj(9, zlib.DEFLATED, 31); gzb = gz.compress(g) + gz.flush()
        d = os.path.join(self.tmp, 'pak'); os.makedirs(d)
        open(os.path.join(d, 'resources.pak'), 'wb').write(self.pak(
            (101, b'<html>' + m + b'</html>'), (102, gzb), (103, b'\x1e\x9b' + bytes(6) + b'brotli body'),
            (104, b'\0asm\x01\0\0\0' + b'\x01\x7f junk after a header')))
        open(os.path.join(d, 'Program'), 'wb').write(b'\xcf\xfa\xed\xfe' + bytes(40) + m + b'\xff' * 9)
        notes = []; mods = tool.wasm_scan([d], notes)
        by = {e['sha256']: sorted((p['file'], p['how']) for p in e['places']) for e in mods}
        self.assertEqual(by[hashlib.sha256(m).hexdigest()], [('Program', 'raw'), ('resources.pak', 'raw')])
        self.assertEqual(by[hashlib.sha256(g).hexdigest()], [('resources.pak#102', 'pak gzip, file')])
        self.assertEqual(len(mods), 2, by)                           # the bare header with junk is no module
        self.assertEqual(notes, ['resources.pak resource 103: brotli, not opened'])
        code, out = self.c.run_tool('wasm-scan', d, survey=False)
        self.assertIn('NOT SEARCHED: resources.pak resource 103: brotli, not opened', out)

    # Hermes keeps its strings one after another: a module's base64 may run straight on into more base64

    def module_of(self, n, pad_to3=True):
        m = wasm_module(['m%d::f::h%016d' % (n, n)], data=bytes([65 + n]) * (40 + n))
        while pad_to3 and len(m) % 3: m = wasm_module(['m%d::f::h%016d' % (n, n)], data=bytes([65 + n]) * (40 + n + len(m) % 3 * 7))
        return m

    def test_base64_modules_back_to_back_in_one_run_are_both_found(self):
        import base64 as b64
        a, b = self.module_of(1), self.module_of(2)
        self.assertEqual((len(a) % 3, len(b) % 3), (0, 0))               # no '=' between them: one run of base64
        data = b'"' + b64.b64encode(a) + b64.b64encode(b) + b'"'
        got = [m for _, _, m in tool.base64_wasm(data)]
        self.assertEqual(got, [a, b])

    def test_base64_module_followed_by_other_base64_text_is_found(self):
        import base64 as b64
        a = self.module_of(3)
        data = b'\0' + b64.b64encode(a) + b64.b64encode(b'{"other": "json text in the next Hermes string"}') + b'\0'
        self.assertEqual([m for _, _, m in tool.base64_wasm(data)], [a])
        data16 = (b64.b64encode(a) + b'QUJD').decode().encode('utf-16le')
        self.assertEqual([(e, m) for e, _, m in tool.base64_wasm(data16)], [('base64 utf-16le', a)])

    def test_base64_utf16be_keeps_its_last_character_and_a_bare_start_is_too_short(self):
        import base64 as b64
        a = self.module_of(5)
        text = b64.b64encode(a); self.assertNotIn(b'=', text)
        be = b'\0"' + text.decode().encode('utf-16be') + b'\x41\x42'       # no '=', then a byte that is not zero
        got = tool.base64_wasm(be)
        self.assertEqual([(e, m) for e, _, m in got], [('base64 utf-16be', a)])
        bad = []; self.assertEqual(tool.base64_wasm(b'x="AGFzbQ";', bad), [])
        self.assertIn('too short', bad[0][2])

    def test_a_cut_base64_module_is_reported_not_dropped(self):
        import base64 as b64
        a = self.module_of(4); text = b64.b64encode(a)[:-12]
        bad = []
        self.assertEqual(tool.base64_wasm(b'x="' + text + b'"', bad), [])
        self.assertEqual(len(bad), 1); self.assertIn('runs past the end', bad[0][2])
        d = os.path.join(self.tmp, 'cut'); os.makedirs(d); open(os.path.join(d, 'a.js'), 'wb').write(b'x="' + text + b'"')
        code, out = self.c.run_tool('wasm-scan', d, survey=False)
        self.assertIn('a.js: AGFzbQ found, not parsed (base64 @3)', out)

    def test_wasm_counts_when_the_app_holds_it(self):
        wasm = b'\0asm\x01\0\0\0' + bytes(range(256)) * 2
        self.put('examples/web/demo.wasm', b'\0asm\x01\0\0\0' + b'web demo only' * 20)   # not in the app: not counted
        self.put('engine/marian.wasm', wasm)
        self.linkmap()
        code, out = self.check(self.manifest(self.survey()))
        self.assertEqual(code, 0, out)
        self.build = self.c.app('build2', signed(executable()), **{'engine.bin': b'head' + wasm + b'tail'})
        self._copy = self.c.app('copy2', signed(executable(), self.certificates), **{'engine.bin': b'head' + wasm + b'tail'})
        code, out = self.check(self.manifest(self.survey()))
        self.assertEqual(code, 3, out); self.assertIn('marian (wasm, embedded in engine.bin)', out)
        self.assertNotIn('demo', out.split('Prebuilt code')[1].split('INCOMPLETE')[0])

    def test_a_compiler_runtime_with_a_stripped_output_and_no_map_is_not_known(self):
        # Flutter 3.41.0 took os_version_check from Fuchsia clang's libclang_rt.ios.a; its output is stripped
        # and there was no map, and the survey said "not linked". Not known is the only true answer then.
        src = os.path.join(self.tmp, 'fl-src')
        rt = self.put('buildtools/mac-arm64/clang/lib/clang/21/lib/darwin/libclang_rt.ios.a',
                      ar(('os_version_check.c.o', macho_with([('___isPlatformVersionAtLeast', True)]))), root=src)
        def run(out_bytes, name):
            o = self.put(f'out/{name}/Flutter', out_bytes, root=self.tmp); sv = os.path.join(self.tmp, f'{name}.json')
            code, text = self.run_tool('survey', '--inputs', src, '--outputs', o, '-o', sv); self.assertEqual(code, 0, text)
            d = json.load(open(sv)); it = d['items'][0]
            return d, it, text
        d, it, text = run(macho_with([('_FlutterEngineRun', True)], [('__DATA', '__swift56_hooks')], 6), 'stripped')
        self.assertFalse(it['linked']); self.assertIn('not known', it['linked_by'])
        self.assertEqual([u['sha256'] for u in d['unknown']], [hashlib.sha256(open(rt, 'rb').read()).hexdigest()])
        self.assertIn('libswiftCompatibility56.a (Xcode, seen by its __swift56_hooks section in the output)', d['xcode'])
        d, it, _ = run(macho_with([('_FlutterEngineRun', True), ('___isPlatformVersionAtLeast', False)], (), 6), 'syms')
        self.assertTrue(it['linked']); self.assertIn('symbols (no map): ___isPlatformVersionAtLeast', it['linked_by'])
        self.assertEqual(d['unknown'], [])
        d, it, _ = run(macho_with([('_FlutterEngineRun', True), ('_own_local', False)], (), 6), 'unstripped')
        self.assertFalse(it['linked']); self.assertEqual(d['unknown'], []); self.assertEqual(d['xcode'], [])
        d, it, _ = run(ar(('lib.o', macho_with([('_rust_fn', True)]))), 'rlib')   # an archive output keeps its symbols
        self.assertFalse(it['linked']); self.assertEqual(d['unknown'], [])
        xc = self.put('fl-src2/prebuilts/SDKs/XcodeDefault.xctoolchain/usr/lib/clang/16/lib/darwin/libclang_rt.ios.a',
                      ar(('os_version_check.c.o', macho_with([('___isPlatformVersionAtLeast', True)]))), root=self.tmp)
        o = self.put('out/x/Flutter', macho_with([('_FlutterEngineRun', True)], (), 6), root=self.tmp)
        sv = os.path.join(self.tmp, 'xc.json')
        code, text = self.run_tool('survey', '--inputs', os.path.join(self.tmp, 'fl-src2'), '--outputs', o, '-o', sv)
        self.assertEqual(json.load(open(sv))['unknown'], [], text)                # Xcode's own copy: not asked

    def test_a_compiler_runtime_for_another_platform_is_not_inside(self):
        # WebRTC 158.0.0 (Home Assistant): Chromium's clang has one runtime archive per platform, all with the same symbols
        src = os.path.join(self.tmp, 'web-src'); lib = 'llvm-build/lib/clang/24/lib/darwin/libclang_rt.'
        for name, platform in (('ios', 2), ('tvos', 3), ('xros', 11)):
            self.put(f'{lib}{name}.a', ar(('emutls.c.o', macho_with([('___emutls_get_address', True)], platform=platform))), root=src)
        o = self.put('out/web/WebRTC', macho_with([('_RTC', True), ('___emutls_get_address', False)], (), 6), root=self.tmp)
        sv = os.path.join(self.tmp, 'web.json')
        code, text = self.run_tool('survey', '--inputs', src, '--outputs', o, '-o', sv); self.assertEqual(code, 0, text)
        d = json.load(open(sv)); self.assertEqual([i['name'] for i in d['items'] if i['linked']], ['clang_rt.ios'])
        self.assertIn('another platform', next(i for i in d['items'] if i['name'] == 'clang_rt.tvos')['linked_by'])
        # a finished proof whose survey took all of them
        for i in d['items']: i['linked'] = True; i['linked_by'] = 'symbols (no map): ___emutls_get_address'
        st = dict(subject=[dict(name='WebRTC', digest=dict(sha256='cd' * 32))], predicate=dict(prebuilt=d))
        def inside(*platforms):
            tool.CODE_FOR[0] = set(platforms)
            try: return sorted(m[0].split(',')[0] for m in tool._nested(st, {}, 'WebRTC', 0, {})[1])
            finally: tool.CODE_FOR[0] = set()
        everything = ['clang_rt.ios', 'clang_rt.tvos', 'clang_rt.xros']
        # Rocket.Chat's WebRTC 124.0.2: the survey could not tell (a stripped output) and lists the simulator's runtime as unknown
        for i in d['items']: i['linked'] = False; i['linked_by'] = 'not known: the output is stripped and there is no link map'
        d['unknown'] = [dict(path=i['name'], sha256=i['sha256'], why=tool.RUNTIME_WHY) for i in d['items']]
        self.assertEqual(inside('ios'), ['clang_rt.ios']); self.assertEqual(inside(), everything)
        d['unknown'][1]['why'] = 'linked; not in the surveyed inputs'; self.assertEqual(inside('ios'), everything[:2])
        d['unknown'] = []
        for i in d['items']: i['linked'] = True; i['linked_by'] = 'symbols (no map): ___emutls_get_address'
        self.assertEqual(inside('ios'), ['clang_rt.ios']); self.assertEqual(inside('ios', 'tvos'), everything[:2])
        self.assertEqual(inside(), everything); self.assertEqual(inside(None), everything)      # platform not known: all count
        for i in d['items']: i['linked'] = False; del i['linked_by']                           # Threema: a survey with neither
        d['outputs'] = 0; self.assertEqual(inside('ios'), ['clang_rt.ios']); self.assertEqual(inside(None), everything)
        d['items'][1]['platforms'] = {'wasm': 'wasm'}; self.assertEqual(inside('ios'), everything[:2])   # it may be inside as data
        for i in d['items']: i['linked'] = True; i['linked_by'] = 'the link map'                # a map named it: it counts
        self.assertEqual(inside('ios'), everything)

    def test_two_modules_in_one_file_each_need_their_own_proof(self):
        # two modules sit in one file of the app; they were
        # taken as "the same code" and counted once. Only the same sha256 is the same code.
        w1 = b'\0asm\x01\0\0\0' + bytes(range(256)) * 2
        w2 = b'\0asm\x01\0\0\0' + bytes(range(255, -1, -1)) * 2
        p1 = self.put('engine/picture.wasm', w1); p2 = self.put('engine/decoder.wasm', w2)
        self.linkmap()
        blob = b'head' + w1 + b'mid' + w2 + b'tail'
        self.build = self.c.app('build3', signed(executable()), **{'addon.js': blob})
        self._copy = self.c.app('copy3', signed(executable(), self.certificates), **{'addon.js': blob})
        sv = self.survey()
        self.rebuild(p1, w1, '--prebuilt', EMPTY_SURVEY)
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 3, out); self.assertNotIn('counted once', out)
        self.assertIn('decoder (wasm, embedded in addon.js): not rebuilt', out)
        self.assertIn('picture (wasm, embedded in addon.js): rebuilt', out)
        self.rebuild(p2, w2, '--prebuilt', EMPTY_SURVEY)
        code, out = self.check(self.manifest(sv)); self.assertEqual(code, 0, out)

    def test_source_hint_from_the_package(self):
        lib = self.put('SourcePackages/artifacts/foo-swift/Foo/Foo.xcframework/ios-arm64/libfoo.a',
                       ar(('a.o', obj(b'x /Users/runner/work/foo/foo/src/a.c'))))
        self.put('SourcePackages/workspace-state.json', b'{}')
        self.put('App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved', json.dumps({'pins': [
            {'identity': 'foo-swift', 'location': 'https://github.com/example/foo-swift',
             'state': {'version': '2.1.0', 'revision': 'abcdef1234567890'}}], 'version': 2}).encode())
        self.linkmap(lib)
        code, out = self.check(self.manifest(self.survey()))
        self.assertEqual(code, 3, out)
        self.assertIn('source hint: from package https://github.com/example/foo-swift 2.1.0 (abcdef123456)', out)
        self.assertIn('built at /Users/runner/work/foo/foo', out)

    def test_source_hint_with_two_projects_pinning_differently(self):
        # Outline 1.23.0: a live project pins sentry-cocoa 8.58.4, an old one in the same tree 8.26.0; the hint said 8.26.0
        lib = self.put('SourcePackages/artifacts/foo-swift/Foo/Foo.xcframework/ios-arm64/libfoo.a',
                       ar(('a.o', obj(b'x /Users/runner/work/foo/foo/src/a.c'))))
        pin = lambda v, r: json.dumps({'pins': [{'identity': 'foo-swift', 'location': 'https://github.com/example/foo-swift',
                                                  'state': {'version': v, 'revision': r}}], 'version': 2}).encode()
        self.put('New.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved', pin('2.1.0', 'abcdef1234567890'))
        self.put('old/Old.xcworkspace/xcshareddata/swiftpm/Package.resolved', pin('1.0.0', '1111111111111111'))
        self.put('SourcePackages/workspace-state.json', b'{}')
        self.linkmap(lib)
        code, out = self.check(self.manifest(self.survey()))
        self.assertEqual(code, 3, out)
        self.assertIn('pinned differently in the tree:', out)
        self.assertIn('2.1.0 in New.xcodeproj/', out); self.assertIn('1.0.0 in old/Old.xcworkspace/', out)
        # the build's own SourcePackages says which one it resolved
        self.put('SourcePackages/workspace-state.json', json.dumps({'object': {'dependencies': [{'packageRef': {
            'identity': 'foo-swift', 'location': 'https://github.com/example/foo-swift'},
            'state': {'checkoutState': {'version': '2.1.0', 'revision': 'abcdef1234567890'}}}]}}).encode())
        code, out = self.check(self.manifest(self.survey()))
        self.assertIn('from package https://github.com/example/foo-swift 2.1.0 (abcdef123456) (as this build resolved it)', out)
        self.assertNotIn('1.0.0', out)

    def test_trust_policy(self):
        self.linkmap(self.lib); m = self.manifest(self.survey())
        pol = self.put('policy.json', json.dumps({'trust': [{'sha256': tool.sha(open(self.lib, 'rb').read()),
                                                               'why': 'vendor SDK we accept'}]}).encode(), root=self.tmp)
        code, out = self.check(m, '--trust', pol)
        self.assertEqual(code, 3, out); self.assertIn('INCOMPLETE', out); self.assertNotIn('\nMATCH', out)   # trust is no rebuild
        self.assertIn('trusted by your policy: vendor SDK we accept', out); self.assertIn('so this is no MATCH', out)
        self.assertIn('TRUSTED by your policy, not rebuilt: Foo (vendor SDK we accept)', out)
        bad = self.put('bad.json', b'{"trust": [{"name": "Foo"}]}', root=self.tmp)
        code, out = self.check(m, '--trust', bad); self.assertEqual(code, 2, out); self.assertIn('needs a "sha256"', out)

    def fake(self, name, code, stdout=''):
        d = os.path.join(self.tmp, 'bin'); os.makedirs(d, exist_ok=True)
        p = os.path.join(d, name)
        with open(p, 'w') as f: f.write(f'#!/bin/sh\ncat <<"EOF"\n{stdout}\nEOF\nexit {code}\n')
        os.chmod(p, 0o755)
        old = os.environ['PATH']; os.environ['PATH'] = d + os.pathsep + old
        self.addCleanup(lambda: os.environ.__setitem__('PATH', old))

    def test_manifest_signature(self):
        m = self.manifest(EMPTY_SURVEY)
        code, out = self.check(m); self.assertEqual(code, 0, out); self.assertIn('Manifest: not signed', out)
        self.fake('gh', 0, json.dumps([{'verificationResult': {'signature': {'certificate': {
            'buildSignerURI': 'https://github.com/example/app/.github/workflows/release.yml@refs/tags/v1',
            'sourceRepositoryDigest': '0123456789abcdef'}}}}]))
        code, out = self.check(m, '--signed-by', 'github:example/app')
        self.assertEqual(code, 0, out); self.assertIn('signed by GitHub Actions of example/app', out)
        self.assertIn('release.yml@refs/tags/v1 @ 0123456789ab', out)
        self.fake('gh', 1, 'no attestations found')
        code, out = self.check(m, '--signed-by', 'github:example/app')
        self.assertEqual(code, 1, out); self.assertIn('no valid GitHub attestation by example/app', out)
        code, out = self.check(m, '--signed-by', 'someone@example.org')
        self.assertEqual(code, 1, out); self.assertIn('no manifest.json.sigstore.json next to the manifest', out)
        open(m + '.sigstore.json', 'w').write('{}')
        self.fake('cosign', 0)
        code, out = self.check(m, '--signed-by', 'someone@example.org')
        self.assertEqual(code, 0, out); self.assertIn('signed by someone@example.org (Sigstore', out)
        self.fake('cosign', 1, 'none of the expected identities matched')
        code, out = self.check(m, '--signed-by', 'someone@example.org')
        self.assertEqual(code, 1, out); self.assertIn('not signed by someone@example.org', out)
        code, out = self.check(self.build, '--prebuilt', EMPTY_SURVEY, '--signed-by', 'someone@example.org')
        self.assertEqual(code, 2, out)

    def test_vendor_signature_must_cover_the_file(self):
        xcf = os.path.join(self.tmp, 'Other.xcframework'); os.makedirs(xcf)
        self.put('x/libother.a', ar(('o.o', obj(b'o'))), root=xcf)
        official = self.put('download/libfoo.a', open(self.lib, 'rb').read(), root=self.tmp)
        code, out = self.run_tool(self.lib, official, '--closed', 'https://v.example/foo.zip', '--vendor', 'V',
                                  '--xcframework', xcf, survey=False)
        self.assertEqual(code, 2, out)
        self.assertIn('not inside it' if shutil.which('codesign') else 'codesign (macOS only)', out)

    def test_an_executable_without_link_evidence(self):
        with open(os.path.join(self.maps, 'Example-LinkMap-normal-arm64.txt'), 'w') as f:
            f.write('# Path: SomethingElse\n# Arch: arm64\n# Object files:\n[  0] linker synthesized\n# Sections:\n')
        code, out = self.check(self.manifest(self.survey()))
        self.assertEqual(code, 3, out); self.assertIn('maybe linked: no link evidence for Example', out)

    def test_dylib_handed_to_the_linker_but_loaded_by_nothing(self):
        bv = struct.pack('<6I', 0x32, 24, 2, 0x110000, 0x110000, 0)
        exe = bytearray(executable(plain=b'std!', extra=bv)); exe[12:16] = struct.pack('<I', 6)   # MH_DYLIB
        d = self.put('sysroot/lib/libstd-0123.dylib', signed(bytes(exe)))
        self.linkmap(self.lib, d)
        self.rebuild(self.lib, open(self.lib, 'rb').read(), '--prebuilt', EMPTY_SURVEY)
        code, out = self.check(self.manifest(self.survey()))
        self.assertEqual(code, 0, out); self.assertNotIn('std-0123', out.split('MATCH')[0].split('Prebuilt code')[1])

    def test_link_named_apart_from_its_file(self):
        for name in ('ExampleExtension', 'SwiftTL', 'COpus.o'):                    # Bazel: a target named apart, tools, ld -r
            with open(os.path.join(self.maps, f'{name}-LinkMap-normal-arm64.txt'), 'w') as f:
                f.write(f'# Path: {name}\n# Object files:\n[  0] linker synthesized\n# Sections:\n')
        code, out = self.check(self.manifest(self.survey()))
        self.assertEqual(code, 0, out); self.assertIn('Example: its link is the one named ExampleExtension', out)

    def test_other_platforms_do_not_count_without_link_evidence(self):
        self.put('Tv.xcframework/tvos-arm64/libtv.a', ar(('t.o', obj(b'tv', platform=3))))
        self.build = self.c.app('b3', signed(executable(extra=struct.pack('<6I', 0x32, 24, 2, 0x110000, 0x110000, 0))))
        out_ = os.path.join(self.tmp, 's.json'); self.run_tool('survey', '--inputs', self.inputs, '-o', out_)
        m = self.manifest(out_)
        used = {it['name']: it['used_by'] for it in json.load(open(m))['prebuilt']['items']}
        self.assertTrue(used['Foo']); self.assertEqual(used['Tv'], [])

    def test_bazel_execution_log(self):
        h = tool.sha(open(self.lib, 'rb').read())
        log = os.path.join(self.tmp, 'exec.json')
        spawns = [
            {'mnemonic': 'ObjcCompile', 'inputs': [], 'actualOutputs': [{'path': 'bazel-out/x/lib/libmine.a',
                                                                        'digest': {'hash': 'b' * 64}}]},
            {'mnemonic': 'XcframeworkProcess', 'inputs': [{'path': 'third-party/foo/libfoo.a', 'digest': {'hash': h}}],
             'actualOutputs': [{'path': 'bazel-out/x/thin/libfoo.a', 'digest': {'hash': 'e' * 64}}]},
            {'mnemonic': 'ObjcLink', 'inputs': [
                {'path': 'bazel-out/x/thin/libfoo.a', 'digest': {'hash': 'e' * 64}},
                {'path': 'bazel-out/x/lib/libmine.a', 'digest': {'hash': 'b' * 64}},
                {'path': 'external/somerepo/libsecret.a', 'digest': {'hash': 'c' * 64}},
                {'path': 'bazel-out/x/bin/_solib_arm64/_U_S_SFoo/Foo_lipobin.dylib', 'digest': {'hash': 'f' * 64}}],
             'actualOutputs': [{'path': 'bazel-out/x/bin/Example_bin', 'digest': {'hash': 'd' * 64}}]}]
        with open(log, 'w') as f: f.write('\n'.join(json.dumps(x, indent=1) for x in spawns))
        out_ = os.path.join(self.tmp, 's.json')
        code, text = self.run_tool('survey', '--inputs', self.inputs, '--bazel-log', log, '-o', out_)
        self.assertEqual(code, 0, text)
        s = json.load(open(out_))
        self.assertTrue(s['items'][0]['linked']); self.assertEqual(s['linked_outputs'], ['Example_bin'])
        self.assertEqual([u['path'] for u in s['unknown']], ['external/somerepo/libsecret.a'])
        code, out = self.check(self.manifest(out_))
        self.assertEqual(code, 3, out); self.assertIn("add the output base's external/ folder", out)

    def test_os_libraries_and_the_build_inside_the_tree(self):
        built = self.put('build/DerivedData/Build/Products/libmine.a', ar(('m.o', obj(b'mine'))))
        self.linkmap(self.lib, '/usr/lib/system/libsystem_c.dylib', '/System/Library/PrivateFrameworks/UIKitCore.framework/UIKitCore', built)
        self.rebuild(self.lib, open(self.lib, 'rb').read(), '--prebuilt', EMPTY_SURVEY)
        out_ = self.survey('--build', os.path.join(self.inputs, 'build'))
        s = json.load(open(out_))
        self.assertEqual([it['name'] for it in s['items']], ['Foo']); self.assertEqual(s['unknown'], [])
        code, out = self.check(self.manifest(out_)); self.assertEqual(code, 0, out)

    def test_a_binary_swift_package_is_found_beside_the_build(self):
        # Xcode copies the ready-made library next to its products; the caller surveyed only the source tree
        dd = os.path.join(self.tmp, 'DD'); sentry = ar(('SentryClient.o', obj(b'sentry')))
        self.put('SourcePackages/artifacts/sentry-cocoa/Sentry/Sentry.xcframework/ios-arm64/Sentry.framework/Sentry', sentry, root=dd)
        copy = self.put('Build/Intermediates.noindex/ArchiveIntermediates/A/BuildProductsPath/Release-iphoneos/Sentry.framework/Sentry',
                        sentry, root=dd)
        self.linkmap(copy)
        out_ = self.survey('--build', os.path.join(dd, 'Build')); s = json.load(open(out_))
        self.assertTrue(next(i for i in s['items'] if i['name'] == 'Sentry')['linked']); self.assertEqual(s['unknown'], [])
        code, out = self.check(self.manifest(out_)); self.assertEqual(code, 3, out); self.assertIn('Sentry', out)

    def test_a_framework_nobody_saw_being_built_is_not_taken_as_built(self):
        dd = os.path.join(self.tmp, 'DD'); rel = 'Build/Products/Release-iphoneos/%s.framework/%s'
        copied = self.put(rel % ('Vendor', 'Vendor'), ar(('v.o', obj(b'vendor'))), root=dd)      # its packages are elsewhere
        mine = self.put(rel % ('Mine', 'Mine'), ar(('m.o', obj(b'mine'))), root=dd)
        self.put('Build/Intermediates.noindex/A.build/Objects-normal/arm64/Mine.LinkFileList', b'/x/m.o\n', root=dd)
        gone = os.path.join(dd, rel % ('Gone', 'Gone'))
        self.linkmap(copied, mine, gone)
        out_ = self.survey('--build', os.path.join(dd, 'Build')); s = json.load(open(out_))
        self.assertEqual(sorted(os.path.basename(u['path']) for u in s['unknown']), ['Gone', 'Vendor'])
        code, out = self.check(self.manifest(out_)); self.assertEqual(code, 3, out); self.assertIn('nothing shows that this build made it', out)

    def test_a_ready_made_framework_signed_again_by_the_build(self):
        # Flutter's build step copies the ready-made engine next to the products and signs the copy
        ios = struct.pack('<6I', 0x32, 24, 2, 17 << 16, 27 << 16, 0)                              # LC_BUILD_VERSION
        def dylib(**k): b = executable(extra=ios, **k); return b[:12] + struct.pack('<I', 6) + b[16:]
        self.put('engine/Flutter.xcframework/ios-arm64/Flutter.framework/Flutter', dylib(unsigned=True))
        rel = 'Build/Products/Release-iphoneos/Flutter.framework/Flutter'
        for i, (code, known) in enumerate(((dylib(), True), (dylib(plain=b'evil'), False), (dylib(hidden=b'evil'), False))):
            dd = os.path.join(self.tmp, f'DD{i}')
            self.linkmap(self.put(rel, signed(code, entitlements=b'<plist>the builder</plist>'), root=dd))
            out_ = self.survey('--build', os.path.join(dd, 'Build')); s = json.load(open(out_))
            self.assertEqual([i['linked'] for i in s['items'] if i['name'] == 'Flutter'], [known])
            self.assertEqual(len(s['unknown']), 0 if known else 1)
            code, out = self.check(self.manifest(out_)); self.assertEqual(code, 3, out)        # known or not, nobody rebuilt it yet
            self.assertIn('Flutter', out)

    def test_a_framework_another_step_of_the_build_made(self):
        # gomobile writes an .xcframework into the build's output, Xcode copies it next to its products
        dd = os.path.join(self.tmp, 'DD'); go = ar(('go.o', obj(b'go')))
        self.put('output/Go.xcframework/ios-arm64/Go.framework/Go', go)
        self.linkmap(self.put('Build/Products/Release-iphoneos/Go.framework/Go', go, root=dd))
        s = json.load(open(self.survey('--build', os.path.join(dd, 'Build'), '--build', os.path.join(self.inputs, 'output'))))
        self.assertEqual(s['unknown'], []); self.assertNotIn('Go', [i['name'] for i in s['items']])
        s = json.load(open(self.survey('--build', os.path.join(dd, 'Build'))))              # not declared as built: ready-made
        self.assertTrue(next(i for i in s['items'] if i['name'] == 'Go')['linked'])

    def test_prebuilt_objects_inside_a_library_built_here(self):
        std = ar(('std-0123456789abcdef.std.aaaa-cgu.0.rcgu.o', obj(b'rust std')), ('lib.rmeta', b'meta'))
        built = self.put('build/libengine.a', ar(('engine-1111111111111111.engine.bbbb-cgu.0.rcgu.o', obj(b'mine')),
                                                 ('std-0123456789abcdef.std.aaaa-cgu.0.rcgu.o', obj(b'rust std'))))
        self.linkmap(self.lib, built)
        self.rebuild(self.lib, open(self.lib, 'rb').read(), '--prebuilt', EMPTY_SURVEY)
        s = json.load(open(self.survey('--build', os.path.join(self.inputs, 'build'))))     # no toolchain surveyed
        self.assertIn('the Rust standard library is inside it', s['unknown'][0]['why'])
        toolchain = os.path.join(self.tmp, 'rustup'); self.put('lib/rustlib/aarch64-apple-ios/lib/libstd-0123.rlib', std, root=toolchain)
        out_ = self.survey('--build', os.path.join(self.inputs, 'build'), '--inputs', toolchain)
        s = json.load(open(out_))
        self.assertEqual(s['unknown'], []); self.assertTrue(next(i for i in s['items'] if i['name'] == 'std-0123')['linked'])
        code, out = self.check(self.manifest(out_))
        self.assertEqual(code, 3, out); self.assertIn('std-0123', out)

    def test_linked_folders_in_the_inputs_are_followed(self):
        cache = os.path.join(self.tmp, 'repo-cache', 'rules_rust_toolchain'); os.makedirs(cache)
        lib = self.put('libz.a', ar(('z.o', obj(b'z'))), root=cache)
        os.makedirs(os.path.join(self.inputs, 'external')); os.symlink(cache, os.path.join(self.inputs, 'external', 'toolchain'))
        os.symlink(self.inputs, os.path.join(cache, 'loop'))                     # a cycle must end
        out = os.path.join(self.tmp, 'bazel-output'); self.put('bin/libbuilt.a', ar(('b.o', obj(b'built'))), root=out)
        os.symlink(out, os.path.join(self.inputs, 'bazel-bin'))                  # Bazel's own output: not an input
        self.linkmap(self.lib)
        s = json.load(open(self.survey()))
        names = [it['name'] for it in s['items']]
        self.assertIn('z', names); self.assertNotIn('built', names)

    def test_rust_code_needs_its_standard_library(self):
        commit = 'ab' * 20
        rust = b'/rustc/' + commit.encode() + b'/library/core/src/panicking.rs'
        self.build = self.c.app('b4', signed(executable()), **{'Frameworks/R.framework/R': signed(executable(plain=rust))})
        self._copy = self.c.app('c4', signed(executable(), self.certificates),
                                **{'Frameworks/R.framework/R': signed(executable(plain=rust), self.certificates)})
        with open(os.path.join(self.maps, 'm.txt'), 'w') as f:
            f.write('# Path: Example\n# Object files:\n[  0] linker synthesized\n# Sections:\n')
        with open(os.path.join(self.maps, 'r-LinkMap.txt'), 'w') as f:
            f.write('# Path: R\n# Object files:\n[  0] linker synthesized\n# Sections:\n')
        code, out = self.check(self.manifest(self.survey()))
        self.assertEqual(code, 3, out); self.assertIn(f'Rust code of compiler {commit[:12]} is inside', out)
        std = self.put('rustlib/aarch64-apple-ios/lib/libstd-0123456789abcdef.rlib',
                       ar(('std-0123456789abcdef.std.aa-cgu.0.rcgu.o', obj(b'std ' + rust))))
        self.linkmap(std)
        code, out = self.check(self.manifest(self.survey()))
        self.assertEqual(code, 3, out); self.assertNotIn('Rust code of compiler', out); self.assertIn('std-0123456789abcdef', out)

    def dart_app(self, mode, name):
        """A build and its App Store copy with compiled Dart code of this mode inside App.framework, as Flutter makes it."""
        code = b'\xf5\xf5\xdc\xdc' + struct.pack('<QQ', 64, 3) + b'0d7b1a4c' * 4 + mode + b' no-code_comments no-dwarf_stack_traces\0'
        app = 'Frameworks/App.framework/App'
        self.build = self.c.app('b' + name, signed(executable()), **{app: signed(executable(plain=code))})
        self._copy = self.c.app('c' + name, signed(executable(), self.certificates), **{app: signed(executable(plain=code), self.certificates)})
        for n in ('Example', 'App'):
            with open(os.path.join(self.maps, f'{n}-LinkMap.txt'), 'w') as f:
                f.write(f'# Path: {n}\n# Object files:\n[  0] linker synthesized\n# Sections:\n')

    def test_dart_code_needs_its_core_library(self):
        core = lambda x: b'\x90\xab\xcd\xef\0\0\0\x82d684a57a66' + x
        cache = 'flutter/bin/cache/'; common = cache + 'artifacts/engine/common/'
        self.dart_app(b'product', 'dart')
        code, out = self.check(self.manifest(self.survey()))
        self.assertEqual(code, 3, out); self.assertIn('compiled Dart code is inside, but the ready-made Dart core library', out)
        self.put(cache + 'engine.stamp', b'89c39edf' * 5 + b'\n')
        self.put(cache + 'dart-sdk/lib/_internal/vm_platform.dill', core(b'for programs on the Mac'))   # no app takes it
        self.put(common + 'flutter_patched_sdk/platform_strong.dill', core(b'for debug builds'))
        code, out = self.check(self.manifest(self.survey()))                  # only the debug one: still not the one it took
        self.assertEqual(code, 3, out); self.assertIn('compiled Dart code is inside, but', out)
        theirs = self.put(common + 'flutter_patched_sdk_product/platform_strong.dill', core(b'for release builds, nan 7f'))
        s = self.survey(); it = [i for i in json.load(open(s))['items'] if i['kind'] == 'dart']
        self.assertEqual(len(it), 2); self.assertEqual({i['origin']['version'] for i in it}, {'89c39edf' * 5})
        code, out = self.check(self.manifest(s))
        self.assertEqual(code, 3, out); self.assertNotIn('compiled Dart code is inside, but', out)
        used = [x for x in out.splitlines() if 'compiled Dart code is inside Frameworks/App.framework/App' in x]
        self.assertEqual(len(used), 1, out)
        ours = self.put('ours.dill', core(b'for release builds, nan ff'), root=self.tmp)       # one byte differs
        empty = os.path.join(self.tmp, 'lib.json'); json.dump(dict(json.load(open(s)), items=[], unknown=[], outputs=1), open(empty, 'w'))
        proof = ('--source', 'https://github.com/flutter/flutter@' + '89c39edf' * 5, '--version', '3.47.9', '--prebuilt', empty)
        code, out = self.run_tool(theirs, ours, *proof, survey=False)
        self.assertEqual(code, 1, out); self.assertIn('compiled Dart library: differs', out)
        code, out = self.check(self.manifest(s)); self.assertEqual(code, 3, out)
        self.put('ours.dill', core(b'for release builds, nan 7f'), root=self.tmp)
        code, out = self.run_tool(theirs, ours, *proof, survey=False)
        self.assertEqual(code, 0, out); self.assertIn('compiled Dart library: identical', out)
        code, out = self.check(self.manifest(s)); self.assertEqual(code, 0, out)

    def test_dart_code_of_a_profile_build_took_the_other_core_library(self):
        self.dart_app(b'release', 'profile')                                  # Flutter's profile mode calls itself release
        for x in ('_product', ''): self.put(f'common/flutter_patched_sdk{x}/platform_strong.dill', b'\x90\xab\xcd\xef' + x.encode())
        code, out = self.check(self.manifest(self.survey()))
        self.assertEqual(code, 3, out); self.assertEqual(out.count('compiled Dart code is inside Frameworks/App.framework/App'), 1, out)
        line = next(x for x in json.load(open(os.path.join(self.tmp, 'manifest.json')))['prebuilt']['items'] if x.get('used_by') and x['kind'] == 'dart')
        self.assertFalse('_product' in line['paths'][0])

    def test_relative_and_moved_paths_in_a_link_map(self):
        built = os.path.join(self.inputs, 'build')
        self.put('target/aarch64-apple-ios/release/libffi.a', ar(('f.o', obj(b'ffi'))))      # in the source tree
        self.linkmap(self.lib, '../../target/aarch64-apple-ios/release/libffi.a', os.path.join(built, 'gone/Gzip.o'))
        os.makedirs(built)
        s = json.load(open(self.survey('--build', built)))
        self.assertEqual(s['unknown'], [])
        self.assertTrue(next(i for i in s['items'] if i['name'] == 'ffi')['linked'])

    CLANG_RT = 'third_party/llvm-build/Release+Asserts/lib/clang/23/lib/darwin/libclang_rt.osx.a'

    def lld_map(self, name, *lines):
        """A map shaped like ld64.lld's (and like linkinputs.py's list of what was given to it)."""
        with open(os.path.join(self.maps, f'{name}.link-inputs.map'), 'w') as f:
            f.write(f'# Path: /w/src/out/Default/{name}\n# Arch: arm64\n# Object files:\n[  0] linker synthesized\n')
            for i, p in enumerate(lines, 1): f.write(f'[{i:5}] {p}\n')
            f.write('# Sections:\n')

    def test_a_ready_made_compiler_runtime_in_the_inputs_is_linked(self):
        # Chromium's clang comes ready-made with its runtime inside the source tree: an archive of it that a link map
        # names is prebuilt code that went in, not Xcode's toolchain (e.g. libclang_rt.osx.a)
        rt = self.put(self.CLANG_RT, ar(('int_util.o', obj(b'rt-a', platform=1)), ('os_version_check.o', obj(b'rt-b', platform=1))))
        self.lld_map('ShipIt', '/w/src/out/Default/obj/foo.o', rt)                                      # absolute
        self.lld_map('Squirrel', '../../third_party/llvm-build/Release+Asserts/lib/clang/23/lib/darwin/libclang_rt.osx.a')
        s = json.load(open(self.survey('--mac')))
        it = next(i for i in s['items'] if i['name'] == 'clang_rt.osx')
        self.assertTrue(it['linked'], s); self.assertEqual(s['xcode'], [])
        self.assertNotIn('linked_members', it)                     # the map names the archive, not what was taken from it

    def test_a_ready_made_compiler_runtime_only_by_a_relative_path(self):
        self.put(self.CLANG_RT, ar(('int_util.o', obj(b'rt-a', platform=1))))
        self.lld_map('Squirrel', '../../third_party/llvm-build/Release+Asserts/lib/clang/23/lib/darwin/libclang_rt.osx.a')
        s = json.load(open(self.survey('--mac')))
        self.assertTrue(next(i for i in s['items'] if i['name'] == 'clang_rt.osx')['linked'], s)

    def test_the_members_a_real_link_map_names_are_kept(self):
        rt = self.put(self.CLANG_RT, ar(('int_util.o', obj(b'rt-a', platform=1)), ('os_version_check.o', obj(b'rt-b', platform=1))))
        self.lld_map('ShipIt', f'{rt}(os_version_check.o)')
        self.lld_map('Squirrel', f'{rt}(os_version_check.o)', f'{rt}(int_util.o)')
        s = json.load(open(self.survey('--mac')))
        it = next(i for i in s['items'] if i['name'] == 'clang_rt.osx')
        self.assertTrue(it['linked']); self.assertEqual(it['linked_members'], ['int_util.o', 'os_version_check.o'])

    def test_a_ready_made_compiler_runtime_outside_the_inputs_is_unknown(self):
        elsewhere = os.path.join(self.tmp, 'chromium', 'src', self.CLANG_RT)
        os.makedirs(os.path.dirname(elsewhere)); open(elsewhere, 'wb').write(ar(('int_util.o', obj(b'rt-a', platform=1))))
        self.lld_map('ShipIt', elsewhere)
        s = json.load(open(self.survey('--mac')))
        self.assertEqual(s['xcode'], []); self.assertEqual([u['path'] for u in s['unknown']], [elsewhere])

    def test_xcode_toolchain_in_the_inputs_stays_the_toolchain(self):
        # Bazel links Xcode's developer folder into the tree: Apple's runtime there is still the trusted toolchain
        x = self.put('bazel-x/__bazel_developer_dir/Toolchains/XcodeDefault.xctoolchain/usr/lib/clang/17/lib/darwin/libclang_rt.ios.a',
                     ar(('w.o', obj(b'apple rt'))))
        self.linkmap(self.lib, 'XcodeDefault.xctoolchain/usr/lib/clang/17/lib/darwin/libclang_rt.ios.a')
        s = json.load(open(self.survey()))
        self.assertFalse(next(i for i in s['items'] if i['name'] == 'clang_rt.ios')['linked'])
        self.assertEqual(s['xcode'], ['XcodeDefault.xctoolchain/usr/lib/clang/17/lib/darwin/libclang_rt.ios.a']); del x

    def test_xcode_toolchain_outside_the_inputs_stays_the_toolchain(self):
        x = '/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/clang/17/lib/darwin/libclang_rt.ios.a'
        self.linkmap(self.lib, x)
        s = json.load(open(self.survey()))
        self.assertEqual(s['xcode'], ['XcodeDefault.xctoolchain/usr/lib/clang/17/lib/darwin/libclang_rt.ios.a'])
        self.assertTrue(s['items'][0]['linked']); self.assertEqual(s['unknown'], [])

    def two_variants(self, in_app):
        bv = struct.pack('<6I', 0x32, 24, 2, 0x110000, 0x110000, 0)
        fw = signed(executable(plain=b'sdk!', extra=bv))
        a = self.put('A.xcframework/ios-arm64/A.framework/A', fw)
        self.put('AE.xcframework/ios-arm64/A.framework/A', fw + b'\0' * 16)          # another file, the same code
        self.build = self.c.app('b5', signed(executable()), **{'Frameworks/A.framework/A': in_app(fw)})
        self._copy = self.c.app('c5', signed(executable(), self.certificates),
                                **{'Frameworks/A.framework/A': signed(executable(plain=b'sdk!', extra=bv), self.certificates)})
        self.linkmap()
        sv = self.survey()
        self.rebuild(a, fw, '--prebuilt', EMPTY_SURVEY)
        return fw, sv

    def test_rule_11_reads_manifests_of_earlier_versions(self):
        j = lambda x: json.dumps(x).encode()
        one = dict(resolvableInputTypes=[{'a': 1}, {'b': 2}], typeSpecificMetadata=['x', 1, 'y', 2], systemProtocols=['p', 'q'], n=1)
        two = dict(one, resolvableInputTypes=[{'b': 2}, {'a': 1}], typeSpecificMetadata=['y', 2, 'x', 1])
        old = tool.actions_sha(j(one), first=True)
        self.assertNotEqual(old, tool.actions_sha(j(one)))                     # what an earlier version wrote is another hash
        self.assertEqual(old, tool.actions_sha(j(two), first=True))
        for bad in (dict(two, n=2), dict(two, typeSpecificMetadata=['y', 1, 'x', 2]), dict(two, systemProtocols=['q', 'p'])):
            self.assertNotEqual(old, tool.actions_sha(j(bad), first=True))
        data = 'Metadata.appintents/extract.actionsdata'
        b, c = (self.c.app(n, signed(executable(), *k), **{data: j(x)}) for n, x, k in (('b11', one, ()), ('c11', two, (self.certificates,))))
        man = os.path.join(self.tmp, 'm11.json'); self.run_tool('manifest', b, '-o', man)
        m = json.load(open(man)); m['files'][data]['actions'] = old; json.dump(m, open(man, 'w'))
        code, out = self.run_tool(c, man, survey=False); self.assertIn('the same App Intents metadata', out); self.assertNotIn('beyond rule 11', out)
        m['files'][data]['actions'] = 'e' * 64; json.dump(m, open(man, 'w'))
        code, out = self.run_tool(c, man, survey=False); self.assertEqual(code, 1, out); self.assertIn('beyond rule 11', out)

    def test_two_prebuilt_variants_with_the_same_code(self):
        # the build's file is neither of them byte for byte (signed again): which one it was made from is not known
        fw, sv = self.two_variants(lambda fw: fw + b'\0' * 32)
        code, out = self.check(self.manifest(sv))                # only the same sha256 is the same code
        self.assertNotIn('counted once', out)
        self.assertEqual(code, 3, out); self.assertIn('AE (executable, embedded as Frameworks/A.framework/A): not rebuilt', out)
        ae = os.path.join(self.inputs, 'AE.xcframework/ios-arm64/A.framework/A')
        self.rebuild(ae, fw + b'\0' * 16, '--prebuilt', EMPTY_SURVEY)
        code, out = self.check(self.manifest(sv)); self.assertEqual(code, 0, out)

    def test_the_variant_the_build_holds_byte_for_byte_is_the_one(self):
        fw, sv = self.two_variants(lambda fw: fw)
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 0, out); self.assertIn('the same code, but another file than the one in the app: not counted', out)
        self.assertIn('Every prebuilt library inside (1) was rebuilt', out)

    def test_the_variant_the_build_holds_must_be_rebuilt_itself(self):
        # the app holds AE byte for byte, only A was rebuilt: nothing about A accounts for AE
        fw, sv = self.two_variants(lambda fw: fw + b'\0' * 16)
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 3, out); self.assertIn('AE (executable, embedded as Frameworks/A.framework/A): not rebuilt', out)

    def test_an_unchosen_proof_leaves_nothing_in_the_report(self):
        # two proofs of one library: the first one's survey also listed our own output among its inputs, the second one's is clean
        t = tool; fw = 'a' * 64; out = 'b' * 64
        st = lambda items: dict(subject=[dict(name='tor', digest=dict(sha256=fw))], predicateType=t.REBUILT, predicate=dict(
            name='tor', result='MATCH', rebuilt=[out], source=dict(uri='https://example.org/tor', commit='c' * 40),
            compared={'arm64': dict(kind='static', objects=1, identical=1, differ=0, missing=0)}, prebuilt=dict(items=items, unknown=[], outputs=['x'])))
        own = st([dict(sha256=out, name='tor', kind='static', linked=True, paths=['out/tor.a'])])
        for proofs, bad in (([own, st([])], 0), ([st([]), own], 0), ([own], 1)):
            pool = {fw: proofs}; t.OURS_ONLY.clear(); t.REBUILT_INSIDE.clear()
            state = t.resolve(fw, pool, 'tor', ours=t.ours_index(pool))[0]
            self.assertEqual(bool(t.OURS_ONLY) or state != 'rebuilt', bool(bad), (state, t.OURS_ONLY))

    def uuid_twins(self, with_same=True):
        # the Flutter SDK holds ios-release (13754d04, the app's LC_UUID) and its extension_safe twin
        # (458b12f2: every section the same, another LC_UUID); only the first was rebuilt
        bv = struct.pack('<6I', 0x32, 24, 2, 0x110000, 0x110000, 0)
        same = signed(executable(plain=b'sdk!', extra=bv))
        twin = signed(executable(plain=b'sdk!', extra=bv).replace(b'U' * 16, b'V' * 16))
        a = self.put('ios-release/Flutter.xcframework/ios-arm64/Flutter.framework/Flutter', same) if with_same else None
        self.put('ios-release/extension_safe/Flutter.xcframework/ios-arm64/Flutter.framework/Flutter', twin)
        self.build = self.c.app('b9', signed(executable()), **{'Frameworks/Flutter.framework/Flutter': same})
        self._copy = self.c.app('c9', signed(executable(), self.certificates),
                                **{'Frameworks/Flutter.framework/Flutter': signed(executable(plain=b'sdk!', extra=bv), self.certificates)})
        self.linkmap()
        return a, same, self.survey()

    def test_a_twin_with_another_uuid_is_not_the_file_the_app_holds(self):
        a, same, sv = self.uuid_twins()
        self.rebuild(a, same, '--prebuilt', EMPTY_SURVEY)
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 0, out); self.assertNotIn('not rebuilt', out)

    def test_a_twin_with_another_uuid_alone_stays_not_rebuilt(self):
        _, _, sv = self.uuid_twins(with_same=False)
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 3, out); self.assertIn('Flutter (dylib, embedded as Frameworks/Flutter.framework/Flutter): not rebuilt'
                                                      if 'dylib' in out else 'not rebuilt', out)

    def slice_twins(self, other=None, prove='A'):
        # Sentry-Dynamic (arm64) and Sentry-Dynamic-WithARM64e (the same arm64 slice, byte for byte, and an arm64e one);
        # the build signed its copy again, so it is neither file byte for byte
        bv = struct.pack('<6I', 0x32, 24, 2, 0x110000, 0x110000, 0)
        fw = signed(executable(plain=b'sdk!', extra=bv))
        arm = other(fw) if other else fw
        e = bytearray(signed(executable(plain=b'e64!', extra=bv))); struct.pack_into('<I', e, 8, 0x80000002)
        fat = universal((0, arm), (0x80000002, bytes(e)))
        a = self.put('A.xcframework/ios-arm64/A.framework/A', fw)
        b = self.put('AE.xcframework/ios-arm64_arm64e/A.framework/A', fat)
        self.build = self.c.app('b10', signed(executable()), **{'Frameworks/A.framework/A': fw + b'\0' * 32})
        self._copy = self.c.app('c10', signed(executable(), self.certificates),
                                **{'Frameworks/A.framework/A': signed(executable(plain=b'sdk!', extra=bv), self.certificates)})
        self.linkmap(); sv = self.survey()
        if prove == 'A': self.rebuild(a, fw, '--prebuilt', EMPTY_SURVEY)
        if prove == 'AE': self.rebuild(b, fat, '--prebuilt', EMPTY_SURVEY)
        return self.check(self.manifest(sv))

    def test_a_file_with_the_same_slice_and_one_more_architecture_counts_once(self):
        code, out = self.slice_twins()
        self.assertEqual(code, 0, out); self.assertIn('the slice in the app is byte for byte that of A: counted once', out)
        self.assertIn('Every prebuilt library inside (1) was rebuilt', out)

    def test_the_twin_with_the_proof_stands_for_the_other(self):
        code, out = self.slice_twins(prove='AE')
        self.assertEqual(code, 0, out); self.assertIn('the slice in the app is byte for byte that of AE: counted once', out)

    def test_twins_without_a_proof_stay_not_rebuilt(self):
        code, out = self.slice_twins(prove=None)
        self.assertEqual(code, 3, out); self.assertIn('not rebuilt', out)

    def test_a_twin_whose_slice_differs_in_one_byte_is_not_the_same(self):
        # the same code sections, one byte of the slice's end differs: only the very same bytes count once
        code, out = self.slice_twins(lambda fw: fw[:-1] + bytes([fw[-1] ^ 1]))
        self.assertNotIn('counted once', out); self.assertEqual(code, 3, out)
        self.assertIn('AE (dylib' if 'AE (dylib' in out else 'AE (executable', out)

    def sdk_tree(self):
        """An Xcode moved to a recovered path (no toolchain pattern in it) with an SDK, reached from the source tree
        through a link (Flutter's prebuilts/SDKs)."""
        x = os.path.join(self.tmp, 'Volumes/Work/s/w/ir/cache/osx_sdk/xcode_16c5032a/XCode.app')
        self.put('Contents/version.plist', plistlib.dumps({'ProjectName': 'IDEApplication', 'ProductBuildVersion': '16C5032a',
                                                           'CFBundleShortVersionString': '16.2'}), root=x)
        sdk = os.path.join(x, 'Contents/Developer/SDKs/iPhoneOS18.2.sdk')
        self.put('SDKSettings.json', b'{}', root=sdk)
        tbd = self.put('usr/lib/libSystem.tbd', b'--- !tapi-tbd\ntbd-version: 4\ninstall-name: /usr/lib/libSystem.B.dylib\n...\n', root=sdk)
        os.makedirs(os.path.join(self.inputs, 'prebuilts/SDKs'), exist_ok=True)
        link = os.path.join(self.inputs, 'prebuilts/SDKs/iPhoneOS18.2.sdk'); os.symlink(sdk, link)
        return x, sdk, os.path.join(link, 'usr/lib/libSystem.tbd')

    def map_of(self, *paths):
        with open(os.path.join(self.maps, 'Example-LinkMap-normal-arm64.txt'), 'w') as f:
            f.write('# Path: Example\n# Arch: arm64\n# Object files:\n[  0] linker synthesized\n')
            for i, p in enumerate(paths, 1): f.write(f'[{i:3}] {p}\n')
            f.write('# Sections:\n')

    def test_sdk_text_stubs_through_a_link_and_xcode_at_a_recovered_path(self):
        x, sdk, via = self.sdk_tree()
        lib = self.put('usr/lib/libmoved.a', ar(('m.o', obj(b'xcode own'))), root=os.path.join(x, 'Contents/Developer'))
        self.map_of(via, lib + '(m.o)')
        sv = json.load(open(self.survey()))
        self.assertEqual(sv['unknown'], [], sv['unknown'])
        self.assertEqual(sv['sdk_stubs'], ['iPhoneOS18.2.sdk/usr/lib/libSystem.tbd'])
        self.assertTrue(any('libmoved.a' in x_ for x_ in sv['xcode']), sv['xcode'])
        # strict: a .tbd outside any SDK, a .tbd that hides a Mach-O, an .app that is not Xcode: unknown
        loose = self.put('stubs/libfoo.tbd', b'--- !tapi-tbd\n...\n', root=os.path.join(self.tmp, 'elsewhere'))
        hidden = self.put('usr/lib/libbad.tbd', b'--- !tapi-tbd\n' + obj(b'code'), root=sdk)
        other = os.path.join(self.tmp, 'Other.app'); self.put('Contents/version.plist', plistlib.dumps({'ProjectName': 'Foo'}), root=other)
        olib = self.put('Contents/Developer/usr/lib/libx.a', ar(('x.o', obj(b'not xcode'))), root=other)
        self.map_of(loose, hidden, olib + '(x.o)')
        sv = json.load(open(self.survey()))
        self.assertEqual(sorted(os.path.basename(u['path']) for u in sv['unknown']), ['libbad.tbd', 'libfoo.tbd', 'libx.a'])

    def rlib(self, crate, h, crate_hash=b'C' * 16, code=b'code', link_extra=b'', hexlen=16):
        """A wasm32 rlib as cargo names it: lib.rmeta (rustc's header with the crate hash), lib.rmeta-link (with the
        file-name hashes of the crate and a dependency), one object crate-<hash>.crate.<cgu>-cgu.0.rcgu.o."""
        h = (h * 4)[:hexlen]
        rmeta = b'\0asm\x01\0\0\0' + wasm_section(0, b'rust\0\0\0\x0b' + bytes(16) + crate_hash + b'rustc 1.101.0-nightly', '.rmeta')
        link = b'\0asm\x01\0\0\0' + wasm_section(0, b'\x11-' + h.encode() + b'\x11-0f9d68ac2f6dc5cc' + link_extra, '.rmeta-link')
        obj_ = wasm_object([], [], code)
        return gnu_ar(('lib.rmeta', rmeta), ('lib.rmeta-link', link), (f'{crate}-{h}.{crate}.7e80dd1f9dd7f479-cgu.0.rcgu.o', obj_))

    def test_rlib_objects_under_another_cargo_hash_are_the_same_code(self):
        # Brave's aux wasm32 std: every object the same, its name (and the metadata) with another cargo hash
        theirs = self.rlib('cfg_if', '3503ed9a')
        r, lines, det = tool.compare_library(theirs, [self.rlib('cfg_if', '6edc442d')])
        self.assertEqual(r, 'MATCH', lines); self.assertIn('same code, other cargo hash 2', lines[0])
        self.assertTrue(any('CARGO   cfg_if-3503ed9a3503ed9a.cfg_if.7e80dd1f9dd7f479-cgu.0.rcgu.o = your cfg_if-6edc442d6edc442d' in l
                            for l in lines), lines)
        for ours, why in ((self.rlib('cfg_ig', '6edc442d'), 'another crate name'),
                          (self.rlib('cfg_if', '6edc442d', crate_hash=b'D' * 16), 'another crate hash'),
                          (self.rlib('cfg_if', '6edc442d', code=b'other'), 'other content'),
                          (self.rlib('cfg_if', '6edc442d', link_extra=b'x'), 'other metadata')):
            r, lines, _ = tool.compare_library(theirs, [ours]); self.assertEqual(r, 'DIFFERS', why)
        for n in (15, 17):                                # not exactly 16 hex: no pairing
            r, lines, _ = tool.compare_library(self.rlib('cfg_if', '3503ed9a', hexlen=n), [self.rlib('cfg_if', '6edc442d', hexlen=n)])
            self.assertEqual(r, 'DIFFERS', (n, lines)); self.assertNotIn('other cargo hash', lines[0])

    def test_wasm_ld_lto_object_is_part_of_the_link_unless_an_input_has_its_name(self):
        # onnxruntime-web 1.26.0: wasm-ld's map names its LTO object ort-wasm-simd-threaded.wasm.lto.o
        module = wasm_module(['OrtRun', 'main'], imports=1, data=b'ort')
        def survey_with(name):
            for f in os.listdir(self.maps): os.remove(os.path.join(self.maps, f))
            with open(os.path.join(self.maps, 'ort.map'), 'w') as f:
                f.write(wasm_ld_map_text(module, [('CODE', name, 'OrtRun'), ('CODE', own, 'main')]))
            return json.load(open(self.survey('--build', os.path.dirname(own))))
        own = self.put('ort-build/own.o', wasm_object(['main']), root=self.tmp)
        sv = survey_with('ort-wasm-simd-threaded.wasm.lto.o')
        self.assertEqual(sv['unknown'], [])
        sv = survey_with('other.lto.o.txt')                         # not that name form: still unknown
        self.assertEqual([u['path'] for u in sv['unknown']], ['other.lto.o.txt'])
        real = self.put('obj/ort-wasm-simd-threaded.wasm.lto.o', wasm_object(['OrtRun']))   # a real input of that name
        sv = survey_with('ort-wasm-simd-threaded.wasm.lto.o')
        it = [i for i in sv['items'] if i['sha256'] == hashlib.sha256(open(real, 'rb').read()).hexdigest()]
        self.assertTrue(it and it[0]['linked'], sv['items'])
        # a survey made before: its "no longer on disk" entry for the LTO object does not hold the check
        old = dict(sv, items=[], unknown=[dict(path='ort-wasm-simd-threaded.wasm.lto.o', why=tool.GONE_WHY)], link_maps=1)
        sp = os.path.join(self.tmp, 'old.json'); json.dump(old, open(sp, 'w'))
        code, out = self.check(self.manifest(sp))
        self.assertEqual(code, 0, out); self.assertIn("the linker's own LTO object of this link", out)
        old['unknown'] = [dict(path='ort.wasm.lto.o', why=tool.GONE_WHY, sha256='0' * 64)]     # a hashed file: still held
        json.dump(old, open(sp, 'w')); code, out = self.check(self.manifest(sp)); self.assertEqual(code, 3, out)
        old['unknown'] = [dict(path='ort-wasm-simd-threaded.wasm.lto.o', why=tool.GONE_WHY)]   # an input has that name
        old['items'] = [dict(it[0], linked=False)]
        json.dump(old, open(sp, 'w')); code, out = self.check(self.manifest(sp)); self.assertEqual(code, 3, out)

    def test_an_internal_stub_is_the_undefined_weak_name(self):
        # emscripten 4.0.23: the map has <internal>:(_ZTH15ThreadedBufSize), the name section
        # undefined_weak:_ZTH15ThreadedBufSize: one stub the linker made, from no input
        m = self.code_module([b'\x00\x41\x01\x0b', b'\x00\x41\x02\x0b'], names=['undefined_weak:_ZTH15ThreadedBufSize', 'real_fn'])
        def bound(entries):
            mp = self.put('stub.map', wasm_ld_map_text(m, entries).encode(), root=self.tmp)
            return tool.map_bound_by_content(tool.wasm_ld_map(mp), m)[0]
        self.assertEqual(bound([('CODE', '<internal>', '_ZTH15ThreadedBufSize'), ('CODE', '/x/a.o', 'real_fn')]), [])
        for entries in ([('CODE', '<internal>', '_ZTH15Other'), ('CODE', '/x/a.o', 'real_fn')],     # another stub name
                        [('CODE', '/x/a.o', '_ZTH15ThreadedBufSize'), ('CODE', '/x/a.o', 'real_fn')],   # not the linker's
                        [('CODE', '<internal>', '_ZTH15ThreadedBufSize'), ('CODE', '/x/a.o', 'real_fn2')]):  # a real name
            self.assertTrue(bound(entries), entries)

    def test_linked_from_an_unknown_place(self):
        elsewhere = self.put('libz.a', ar(('z.o', obj(b'z'))), root=os.path.join(self.tmp, 'downloads'))
        self.linkmap(self.lib, elsewhere)
        self.rebuild(self.lib, open(self.lib, 'rb').read(), '--prebuilt', EMPTY_SURVEY)
        code, out = self.check(self.manifest(self.survey()))
        self.assertEqual(code, 3, out); self.assertIn('linked from outside the surveyed inputs', out)

    def test_proof_from_a_newer_format_or_a_faulty_tool(self):
        self.linkmap(self.lib); sv = self.survey()
        self.rebuild(self.lib, open(self.lib, 'rb').read(), '--prebuilt', EMPTY_SURVEY)
        root = os.path.join(os.environ['REPRODUCIBLE_IPA_HOME'], 'proofs')
        p = [os.path.join(d, n) for d, _, ns in os.walk(root) for n in ns][0]
        st = json.load(open(p)); st['predicate']['format'] = 2; json.dump(st, open(p, 'w'))
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 3, out); self.assertIn('newer than this tool knows', out)
        st['predicate']['format'] = 1; json.dump(st, open(p, 'w'))
        tool.BAD_TOOLS[st['predicate']['tool']['sha256']] = 'test'
        try:
            code, out = self.check(self.manifest(sv))
            self.assertEqual(code, 3, out); self.assertIn('known fault', out)
        finally: tool.BAD_TOOLS.clear()


class AssetCatalog(unittest.TestCase):
    """The tree of a .car is read the way CoreUI looks a key up: through the index."""

    def catalog(self, leaves, children):
        """A BOM file with one tree T. leaves: [([(key, value)], next)], children: the leaves the root's index points at."""
        blocks = [b'', b'']                                          # 0: unused, 1: the tree
        def add(b): blocks.append(b); return len(blocks) - 1
        numbers = [add(b'') for _ in leaves]
        for n, (entries, following) in zip(numbers, leaves):
            pairs = b''.join(struct.pack('>2I', add(v), add(k)) for k, v in entries)
            blocks[n] = struct.pack('>2H2I', 1, len(entries), numbers[following] if following is not None else 0, 0) + pairs
        root = numbers[0] if children is None else add(struct.pack('>2H2I', 0, len(children) - 1, 0, 0) + b''.join(
            struct.pack('>2I', numbers[c], 0) for c in children))
        blocks[1] = b'tree' + struct.pack('>2I', 1, root)
        data = bytearray(512); table = []
        for b in blocks: table.append((len(data), len(b))); data += b
        index = len(data); data += struct.pack('>I', len(table)) + b''.join(struct.pack('>2I', *t) for t in table)
        names = len(data); data += struct.pack('>2IB', 1, 1, 1) + b'T'
        data[:28] = b'BOMStore' + struct.pack('>5I', 1, len(blocks), index, 0, names)
        return tool.BOM(bytes(data))

    def test_one_leaf_and_an_index(self):
        a, b = (b'a', b'1'), (b'b', b'2')
        self.assertEqual(self.catalog([([a, b], None)], None).tree('T'), [a, b])
        self.assertEqual(self.catalog([([a], 1), ([b], None)], [0, 1]).tree('T'), [a, b])

    def test_hidden_values(self):
        a, b, evil = (b'a', b'1'), (b'b', b'2'), (b'b', b'evil')
        for name, leaves, children in (('a key twice in a leaf', [([a, evil, b], None)], None),
                                       ('a key twice in two leaves', [([a, evil], 1), ([b], None)], [0, 1]),
                                       ('a leaf only the index knows', [([a, b], None), ([evil], None)], [0, 1]),
                                       ('a leaf only the chain knows', [([a], 1), ([b], 2), ([evil], None)], [0, 1]),
                                       ('a leaf twice', [([a], 1), ([b], None)], [0, 1, 1]),
                                       ('a chain in a circle', [([a], 1), ([b], 0)], [0, 1])):
            with self.subTest(name), self.assertRaises(ValueError): self.catalog(leaves, children).tree('T')


class Redrawn(unittest.TestCase):
    """Rule 21: a picture actool draws from an SVG or PDF may be, byte for byte, the one in another drawing of the same catalog."""

    def csi(self, name, body, w=4, kind=b'MLEC'):
        body = kind + body
        return (b'ISTC' + struct.pack('<IIIII', 1, 0, w, 4, 100) + b'BGRA' + bytes(8)).ljust(40, b'\0') + name.encode().ljust(128, b'\0') + \
            struct.pack('<4I', 4, 0, 0, len(body)) + b'tlv.' + body

    def car(self, icon=b'one', photo=b'photo', name='icon.svg', atlas=b'a', header=b'header', facet=b'icon', w=4, extra=(), code=b'MLEC'):
        trees = {'RENDITIONS': [(b'k1', self.csi(name, icon, w, code)), (b'k2', self.csi('photo.png', photo)),
                                (b'k3', self.csi('ZZZZPackedAsset-1.0.0-gamut0', atlas))] + list(extra), 'FACETKEYS': [(facet, b'\0' * 6)]}
        blocks = [b'', header, struct.pack('<4s2I', b'tmfk', 0, 1) + struct.pack('<I', 17)]; at = {'CARHEADER': 1, 'KEYFORMAT': 2}
        def add(b): blocks.append(b); return len(blocks) - 1
        for n, items in trees.items():
            leaf = add(struct.pack('>2H2I', 1, len(items), 0, 0) + b''.join(struct.pack('>2I', add(v), add(k)) for k, v in items))
            at[n] = add(b'tree' + struct.pack('>2I', 1, leaf))
        data = bytearray(512); table = []
        for b in blocks: table.append((len(data), len(b))); data += b
        index = len(data); data += struct.pack('>I', len(table)) + b''.join(struct.pack('>2I', *t) for t in table)
        names = len(data); data += struct.pack('>I', len(at)) + b''.join(struct.pack('>IB', i, len(n)) + n.encode() for n, i in at.items())
        data[:28] = b'BOMStore' + struct.pack('>5I', 1, len(blocks), index, 0, names)
        return bytes(data)

    def check(self, theirs, again, ours=None, strict=False):
        ours = ours or self.car(); ref = tool.car_manifest(ours); ref['redrawn'] = tool.redrawn_pictures(ours, again)
        notes, failures, st = [], [], collections.defaultdict(int); st['image_rules'] = set()
        tool.check_car('Assets.car', theirs, json.loads(json.dumps(ref)), strict, notes, failures, st)
        return notes, failures

    def test_the_same_drawing_in_a_redrawing_passes(self):
        for kw in (dict(icon=b'two'), dict(name='icon.pdf', icon=b'two'), dict(atlas=b'b')):
            with self.subTest(kw):
                ours = self.car(**{k: v for k, v in kw.items() if k == 'name'})
                notes, failures = self.check(self.car(**kw), [self.car(icon=b'three'), self.car(**kw)], ours)
                self.assertEqual(failures, []); self.assertIn('rule 21', notes[0])

    def test_two_pictures_from_two_redrawings_pass(self):
        notes, failures = self.check(self.car(icon=b'two', atlas=b'b'), [self.car(icon=b'two'), self.car(atlas=b'b')])
        self.assertEqual(failures, []); self.assertIn('2 picture(s)', notes[0])

    def test_without_it_or_with_another_drawing_fails(self):
        for again in ([], [self.car()], [self.car(icon=b'twi')], [b'not a catalog'], [self.car(icon=b'two')[:-9]]):
            with self.subTest(len(again)): self.assertTrue(self.check(self.car(icon=b'two'), again)[1])

    def test_strict_fails(self):
        self.assertTrue(self.check(self.car(icon=b'two'), [self.car(icon=b'two')], strict=True)[1])

    def test_a_catalog_that_differs_in_anything_else_is_no_redrawing(self):
        for kw in (dict(photo=b'other'), dict(header=b'another'), dict(facet=b'other'), dict(w=8), dict(name='other.svg'),
                   dict(extra=[(b'k4', b'more')]), dict(code=b'RAWD')):
            with self.subTest(kw):
                self.assertEqual(tool.redrawn_pictures(self.car(), [self.car(**{'icon': b'two', **kw})]), {})
                self.assertTrue(self.check(self.car(icon=b'two'), [self.car(**{'icon': b'two', **kw})])[1])

    def test_only_drawings_never_a_photo_or_data(self):
        self.assertTrue(self.check(self.car(photo=b'evil'), [self.car(photo=b'evil')])[1])
        for n in ('icon.png', 'svg', 'icon.svg.png'):
            self.assertTrue(self.check(self.car(name=n, icon=b'two'), [self.car(name=n, icon=b'two')], self.car(name=n))[1], n)

    def test_another_change_beside_it_still_fails(self):
        notes, failures = self.check(self.car(icon=b'two', photo=b'evil'), [self.car(icon=b'two')])
        self.assertIn('photo.png differs', failures[0]); self.assertEqual(notes, [])

    def test_the_picture_of_another_key_does_not_count(self):
        a = self.csi('icon.svg', b'x'); b = self.csi('icon.svg', b'y')
        ours, again, theirs = (self.car(extra=[(b'k4', v), (b'k5', w)]) for v, w in ((a, a), (a, b), (b, a)))
        self.assertTrue(self.check(theirs, [again], ours)[1])

    def test_redraw_runs_the_commands_of_the_log(self):
        with tempfile.TemporaryDirectory() as d:
            dev = os.path.join(d, 'X code.app/Contents/Developer'); os.makedirs(dev + '/usr/bin'); act = dev + '/usr/bin/actool'
            with open(act, 'w') as f:
                f.write('#!/bin/sh\necho "$DEVELOPER_DIR|$*" >> "%s/calls"\nwhile [ "$1" != --compile ]; do shift; done\necho car > "$2/Assets.car"\n' % d)
            os.chmod(act, 0o755); cat = os.path.join(d, 'My Images.xcassets'); os.makedirs(cat); q = lambda x: x.replace(' ', '\\ ')
            line = f'    {q(act)} {q(cat)} --compile {d}/built --export-dependency-info {d}/dep --platform iphoneos\n'
            log = os.path.join(d, 'build.log'); out = os.path.join(d, 'again')
            def run(text, o=out):
                with open(log, 'w') as f: f.write(text)
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    return tool.cmd_redraw(argparse.Namespace(log=log, out=o, times=3, jobs=2))
            self.assertEqual(run('CompileAssetCatalog\n' + line + line), 0)
            calls = open(d + '/calls').read().splitlines(); self.assertEqual(len(calls), 3)
            self.assertTrue(all(c.startswith(dev + '|' + cat + ' --platform iphoneos --compile ' + out) for c in calls), calls)
            self.assertFalse(os.path.exists(d + '/built')); self.assertFalse(os.path.exists(d + '/dep'))
            self.assertEqual(len(tool.redrawn_catalogs([out])), 1)          # the same content once
            with self.assertRaises(SystemExit): run(line)                   # never into an existing folder
            with self.assertRaises(SystemExit): run('no command here', d + '/b')
            with self.assertRaises(SystemExit): run(line.replace('My\\ Images', 'Gone'), d + '/c')
            with self.assertRaises(SystemExit): tool.redrawn_catalogs([d + '/nowhere'])

class SmallPicture(unittest.TestCase):
    """Rule 22: a picture drawn from an SVG or PDF may differ in a thin sliver along the lines of its drawing, and is named."""
    LINES = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40"><path d="M0 0.5H40M0 17.5h40M0 37.5L40 37.5"/></svg>'
    PDF = (b'%PDF-1.4\n1 0 obj\n<</Type/Page/MediaBox [0 0 40 40]/Contents 2 0 R>>\nendobj\n'
           b'2 0 obj\n<</Length 53>>\nstream\n0 39.5 m 40 39.5 l S 0 22.5 m 40 22.5 l S 0 2.5 m 40 2.5 l S\nendstream\nendobj\n').replace(b'/Length 53', b'/Length 68')

    def pic(self, change=(), w=40, h=40, clear=0, fmt=b'BGRA', name='icon.svg', by=90, tlv=b'tlv.', scale=100):
        n = 2 if fmt == b' 8AG' else 4; px = bytearray(b'\x64' * (n - 1) + b'\xff') * (w * h)
        px[:n * clear] = bytes(n * clear)
        for i in change: px[n * i] = px[n * i] + by
        body = b'MLEC' + struct.pack('<3I', 0, 0, 1) + bytes(px)
        return (b'ISTC' + struct.pack('<IIIII', 1, 0, w, h, scale) + fmt + bytes(8)).ljust(40, b'\0') + name.encode().ljust(128, b'\0') + \
            struct.pack('<4I', 4, 0, 0, len(body)) + tlv + body

    def csi(self, name, body, w=4, kind=b'MLEC'):
        return body if body[:4] == b'ISTC' else Redrawn.csi(self, name, body, w, kind)

    car = Redrawn.car

    def small(self, theirs, ours=None, strict=False, own=True, keep=('icon.svg', 'icon.pdf'), break_=False, drawing=None):
        o = self.car(icon=ours or self.pic()); ref = tool.car_manifest(o, None if own else {}); notes, failures = [], []
        st = collections.defaultdict(int); st['image_rules'] = set(); tool.REF_CARS.clear()
        with tempfile.TemporaryDirectory() as d, unittest.mock.patch.dict(tool.IMAGE_CTX, source_root=d if drawing != b'' else None):
            os.makedirs(d + '/A.xcassets/icon.imageset')
            for n, b in (('icon.svg', drawing or self.LINES), ('icon.pdf', drawing or self.PDF)):
                with open(d + '/A.xcassets/icon.imageset/' + n, 'wb') as f: f.write(b)
            if not own: ref['pictures'] = tool.kept_pictures(o, set(keep)); tool.IMAGE_CTX['source_root'] = None
            if break_: ref['pictures'] = {k: dict(e, picture=base64.b64encode(theirs).decode()) for k, e in ref['pictures'].items()}
            if own: tool.REF_CARS['Assets.car'] = o
            try: tool.check_car('Assets.car', self.car(icon=theirs), json.loads(json.dumps(ref)), strict, notes, failures, st)
            finally: tool.REF_CARS.clear()
        return notes, failures

    def drawn(self, body, size=40): return b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d">%s</svg>' % (size, size, body)

    def big(self, change, drawing, scale=200, w=200):    # 40000 pixels: 200 are 0.5%
        return self.small(self.pic([y * w + x for x, y in change], w, w, scale=scale), self.pic(w=w, h=w, scale=scale), drawing=self.drawn(drawing, w))[1]

    def test_only_along_the_lines_of_the_drawing(self):
        line = b'<path d="M0 100H200"/>'; row = lambda y, n=50, x=20: [(x + i, y) for i in range(n)]
        self.assertEqual(self.big(row(100), line), []); self.assertEqual(self.big(row(103), line), []); self.assertEqual(self.big(row(96), line), [])
        for y in (95, 104, 20): self.assertIn('farther than 4 pixels', self.big(row(y), line)[0])
        self.assertIn('farther than 4 pixels', self.big(row(100) + [(150, 50)], line)[0])                 # one dot elsewhere

    def test_a_sliver_is_long_and_thin(self):
        line = b'<path d="M0 100H200"/>'; block = lambda n, t, y=99: [(20 + i, y + j) for i in range(n) for j in range(t)]
        self.assertEqual(self.big(block(45, 2), line), []); self.assertEqual(self.big(block(20, 2), line), [])
        self.assertIn('not a sliver', self.big(block(19, 2), line)[0]); self.assertIn('not a sliver', self.big(block(5, 4, 98), line)[0])
        self.assertEqual(self.big(block(40, 4, 98), line), []); self.assertIn('5 pixels thick (rule 22)', self.big(block(60, 5, 97), b'<path d="M0 100H300"/>', w=300)[0])
        self.assertIn('2 pixels thick', self.big(block(45, 2), line, scale=100)[0])                       # 1x: one pixel only

    def test_not_where_lines_crowd(self):
        many = b''.join(b'<path d="M0 %dH200"/>' % y for y in range(60, 141, 6)); block = [(20 + i, 98 + j) for i in range(45) for j in range(2)]
        self.assertIn('crowd', self.big(block, many)[0]); self.assertEqual(self.big(block, b'<path d="M0 100H200"/>'), [])

    def test_without_the_drawing_or_with_an_unreadable_one_fails(self):
        self.assertIn('needs --source-root', self.small(self.pic([3]), drawing=b'')[1][0])
        for d in (b'no xml', b'<svg/>', self.drawn(b'<path d="M0 0 L"/>'), self.drawn(b'<path d="M0 0 X 3 4"/>'), b'<!DOCTYPE svg [<!ENTITY a "b">]>' + self.LINES,
                  self.drawn(b'<g transform="twist(3)"><path d="M0 0H40"/></g>'), self.drawn(b'<g id="a"><use href="#b"/></g><g id="b"><use href="#a"/><path d="M0 0H40"/></g>')):
            with self.subTest(d): self.assertIn('cannot be read', self.small(self.pic([3]), drawing=d)[1][0])
        self.assertIn('cannot be read', self.small(self.pic([3], name='icon.pdf'), self.pic(name='icon.pdf'), drawing=b'%PDF-1.4 nothing')[1][0])
        self.assertIn('farther than', self.small(self.pic([3]), drawing=self.drawn(b'<text x="0" y="3">a</text>'))[1][0])

    def test_outlines_of_shapes(self):
        def near(body, *points):
            q = tool.svg_outlines(self.drawn(body, 100), 100, 100)
            return [tool.sliver_problem({p}, q, 100, 100, 2) is None for p in points]
        self.assertEqual(near(b'<circle cx="50" cy="50" r="30"/>', (80, 50), (50, 20), (50, 50)), [True, True, False])
        self.assertEqual(near(b'<ellipse cx="50" cy="50" rx="30" ry="10"/>', (80, 50), (50, 40), (50, 20)), [True, True, False])
        self.assertEqual(near(b'<rect x="10" y="10" width="80" height="40"/>', (10, 10), (90, 30), (50, 30)), [True, True, False])
        self.assertEqual(near(b'<rect x="10" y="10" width="80" height="80" rx="40"/>', (50, 10), (10, 50), (12, 12)), [True, True, False])
        self.assertEqual(near(b'<line x1="0" y1="50" x2="100" y2="50" stroke="red" stroke-width="40"/>', (50, 30), (50, 70), (50, 50), (50, 40)), [True, True, True, False])
        self.assertEqual(near(b'<polygon points="10,10 90,10 90,90"/>', (50, 10), (50, 50), (20, 80)), [True, True, False])
        self.assertEqual(near(b'<g transform="translate(50 0) scale(2)"><path d="M10 10v20"/></g>', (70, 40), (10, 20)), [True, False])
        self.assertEqual(near(b'<g transform="rotate(90 50 50)"><path d="M10 50H90"/></g>', (50, 20), (20, 50)), [True, False])
        self.assertEqual(near(b'<path d="M10 50A40 40 0 0 1 90 50"/>', (50, 10), (50, 90)), [True, False])
        self.assertEqual(near(b'<path d="M10 50Q50 -30 90 50"/>', (50, 10), (50, 30)), [True, False])
        self.assertEqual(near(b'<path d="m10 50c0-40 80-40 80 0s-80 40-80 0z"/>', (50, 20), (50, 80), (50, 50)), [True, True, False])
        self.assertEqual(near(b'<defs><path id="a" d="M0 0V9"/></defs><use href="#a" x="60" y="60"/>', (60, 65), (60, 30)), [True, False])

    def test_a_drawing_with_endless_uses_stops(self):
        body = b'<path id="g0" d="M0 0H9"/>' + b''.join(b'<g id="g%d">%s</g>' % (i, b'<use href="#g%d"/>' % (i - 1) * 10) for i in range(1, 12))
        with self.assertRaises(ValueError): tool.svg_outlines(self.drawn(body), 40, 40)

    def test_at_the_limit_passes_and_is_named(self):       # 1600 pixels: 8 are 0.5%
        for own in (True, False):
            notes, failures = self.small(self.pic(range(8)), own=own); self.assertEqual(failures, [])
            self.assertIn('rule 22', notes[0]); self.assertIn('icon.svg (8 of 1600 pixels)', notes[0])
            f = self.small(self.pic(range(9)), own=own)[1]; self.assertEqual(len(f), 1); self.assertIn('9 of 1600', f[0])

    def test_one_level_everywhere_is_no_difference_two_are(self):
        self.assertIn('(0 of 1600 pixels)', self.small(self.pic(range(1600), by=1))[0][0]); self.assertTrue(self.small(self.pic(range(1600), by=2))[1])

    def test_only_visible_pixels_count(self):
        o = self.pic(clear=1400)                            # 200 visible: 1 pixel is 0.5%
        self.assertEqual(self.small(self.pic([1500], clear=1400), o)[1], []); self.assertIn('2 of 200', self.small(self.pic([1500, 1501], clear=1400), o)[1][0])
        self.assertTrue(self.small(self.pic(), o)[1])       # something drawn where ours is empty

    def test_gray_pictures_and_pdf(self):
        self.assertEqual(self.small(self.pic([3], fmt=b' 8AG'), self.pic(fmt=b' 8AG'))[1], []); self.assertTrue(self.small(self.pic(range(9), fmt=b' 8AG'), self.pic(fmt=b' 8AG'))[1])
        notes, failures = self.small(self.pic([700], name='icon.pdf'), self.pic(name='icon.pdf')); self.assertEqual(failures, []); self.assertIn('rule 22', notes[0])
        self.assertTrue(self.small(self.pic(range(700, 709), name='icon.pdf'), self.pic(name='icon.pdf'))[1])

    def test_half_float_pictures(self):
        def f(change=(), to=0.5, alpha=1.0):
            px = [0.25, 0.25, 0.25, alpha] * 1600
            for i in change: px[4 * i] = to
            body = b'MLEC' + struct.pack('<3I', 0, 0, 1) + struct.pack(f'<{len(px)}e', *px)
            return (b'ISTC' + struct.pack('<IIIII', 1, 0, 40, 40, 100) + b'WBGR' + bytes(8)).ljust(40, b'\0') + b'icon.svg'.ljust(128, b'\0') + struct.pack('<4I', 4, 0, 0, len(body)) + b'tlv.' + body
        notes, failures = self.small(f(range(8)), f()); self.assertEqual(failures, []); self.assertIn('8 of 1600', notes[0])
        self.assertTrue(self.small(f(range(9)), f())[1]); self.assertTrue(self.small(f(range(9), float('nan')), f())[1])
        self.assertEqual(self.small(f(range(1600), 0.25 + 0.9 / 255), f())[1], []); self.assertTrue(self.small(f(range(1600), 0.25 + 1.5 / 255), f())[1])
        self.assertTrue(self.small(f([1], alpha=0.0), f(alpha=0.0))[1])       # nothing visible: no pixel may differ

    def test_strict_other_names_formats_and_headers_fail(self):
        self.assertTrue(self.small(self.pic([3]), strict=True)[1])
        for kw in (dict(name='icon.png'), dict(name='ZZZZPackedAsset-1.0.0-gamut0'), dict(fmt=b'61AG'), dict(name='icon.svg.png')):
            with self.subTest(kw): self.assertTrue(self.small(self.pic([3], **kw), self.pic(**kw))[1])
        for kw in (dict(name='other.svg'), dict(w=80, h=20), dict(tlv=b'vlt.'), dict(fmt=b'RGBA')):
            with self.subTest(kw): self.assertTrue(self.small(self.pic([3], **kw))[1])

    def test_a_manifest_without_the_picture_or_with_another_one_fails(self):
        self.assertTrue(self.small(self.pic([3]), own=False, keep=())[1]); self.assertTrue(self.small(self.pic(range(900)), own=False, break_=True)[1])

    def test_a_manifest_may_only_hold_its_own_picture(self):
        car = tool.car_manifest(self.car(icon=self.pic())); k = next(k for k, v in tool.BOM(self.car(icon=self.pic())).tree('RENDITIONS') if v == self.pic()).hex()
        b = lambda x: base64.b64encode(x).decode(); good = dict(picture=b(self.pic()), drawings=[['a/icon.svg', b(self.LINES)]]); car['pictures'] = {k: good}
        man = dict(format=tool.FORMAT, files={'Assets.car': dict(sha256='0' * 64, car=car)}, links={}, bundle_id='a', version='1', build='1'); self.assertIsNone(tool.manifest_problem(man))
        for bad in ({k: dict(good, picture=b(self.pic([3])))}, {'00': good}, {k: dict(good, picture='no base64!')}, {k: 5}, {k: b(self.pic())}, {k: dict(good, drawings=[])},
                    {k: dict(good, drawings=[['a', 'no base64!']])}, {k: dict(good, drawings=[[3, b(b'x')]])}, {k: dict(picture=good['picture'])}):
            with self.subTest(bad): car['pictures'] = bad; self.assertIn('not the picture of this build', tool.manifest_problem(man))

    def test_another_change_beside_it_still_fails(self):
        o = self.car(icon=self.pic()); ref = tool.car_manifest(o); notes, failures, st = [], [], collections.defaultdict(int); st['image_rules'] = set(); tool.REF_CARS['Assets.car'] = o
        ref['pictures'] = {k.hex(): dict(picture='', drawings=[['a', base64.b64encode(self.LINES).decode()]]) for k, v in tool.BOM(o).tree('RENDITIONS')}
        try: tool.check_car('Assets.car', self.car(icon=self.pic([3]), photo=b'evil'), ref, False, notes, failures, st)
        finally: tool.REF_CARS.clear()
        self.assertTrue(failures); self.assertEqual(notes, [])


class Formats(unittest.TestCase):
    def test_compressed_stream(self):
        stream = b'bvx-' + struct.pack('<I', 4) + b'data' + b'bvx$'
        self.assertEqual(tool.lzfse_decode(stream, whole=True), b'data')
        with self.assertRaises(tool.LZFSEError): tool.lzfse_decode(stream + b'evil', whole=True)

    def test_java_class_is_not_a_universal_file(self):
        self.assertFalse(tool.is_macho(b'\xca\xfe\xba\xbe\x00\x00\x00\x34'))
        self.assertTrue(tool.is_macho(b'\xca\xfe\xba\xbe\x00\x00\x00\x02'))

    def test_one_name_imported_from_two_libraries(self):
        m = tool.MachO(executable()); size = 28 + 8 + 3
        m.raw = struct.pack('<7I', 0, 0, 28, 36, 2, 1, 0) + struct.pack('<2I', 1, 2) + b'_f\0'; m.fixups = (0, size)
        self.assertEqual(m.imports(), ['_f@1', '_f@2'])

    def test_slot_beyond_the_file(self):
        m = tool.MachO(executable()); m.segs.append((b'__X', BASE + (1 << 24), PAGE, 1 << 24))
        self.assertTrue(m.slot_token(BASE + (1 << 24)).startswith('unmapped'))


class AntiAliasedRim(unittest.TestCase):
    """Rule 15: only the colour of the anti-aliased rim may differ; alpha and every other colour are exact."""
    W = H = 16

    def disc(self, colour=(200, 40, 40), rim_colour=None, centre=None, alpha_at=None):
        """A premultiplied RGBA disc: opaque inside, alpha 128 on its edge, transparent outside."""
        px = bytearray()
        for y in range(self.H):
            for x in range(self.W):
                d = ((x - 7.5) ** 2 + (y - 7.5) ** 2) ** 0.5
                a = 255 if d < 5 else 128 if d < 6 else 0
                if alpha_at == (x, y): a = 255 - a if a in (0, 255) else 255
                c = colour if a == 255 else (rim_colour or tuple(v * a // 255 for v in colour)) if a else (0, 0, 0)
                if centre and (x, y) == (8, 8): c = centre
                px += bytes(c) + bytes([a])
        return bytes(px)

    def setUp(self):
        al, col, n, _ = tool.rim_fingerprint(self.disc(), self.W, self.H)
        self.e = dict(rule=15, alpha=al, colour=col, rim=n)

    def why(self, px):
        return tool.check_rim(px, self.W, self.H, self.e)

    def test_other_rim_colours_pass(self):
        self.assertIsNone(self.why(self.disc(rim_colour=(90, 30, 30))))

    def test_colour_inside_the_rim_fails(self):
        self.assertIn('colours differ outside the anti-aliased rim', self.why(self.disc(centre=(10, 200, 10))))

    def test_alpha_fails(self):
        self.assertIn('alpha differs', self.why(self.disc(alpha_at=(8, 8))))

    def with_colours(self):
        px = self.disc(); al, col, n, rim = tool.rim_fingerprint(px, self.W, self.H)
        return dict(rule=15, alpha=al, colour=col, rim=n, rgb=tool.rim_colours(px, rim))

    def test_one_step_of_rounding_outside_the_rim_passes(self):
        e = self.with_colours()
        self.assertIsNone(tool.check_rim(self.disc(colour=(201, 39, 40)), self.W, self.H, e))
        self.assertIn('colour value(s) +-1 outside the rim', tool.IMAGE_CTX['detail'])

    def test_two_steps_outside_the_rim_fail(self):
        e = self.with_colours()
        self.assertIn('differs by 2', tool.check_rim(self.disc(centre=(202, 40, 40)), self.W, self.H, e))

    def test_one_step_without_reference_colours_fails(self):           # a manifest: no reference colours, no +-1
        self.assertIn('colours differ outside', self.why(self.disc(colour=(201, 39, 40))))

    def test_reference_colours_that_do_not_match_their_hash_fail(self):
        e = self.with_colours()
        other = self.disc(colour=(150, 40, 40)); _, _, _, rim = tool.rim_fingerprint(other, self.W, self.H)
        e['rgb'] = tool.rim_colours(other, rim)                            # an edited manifest: colours of another image
        self.assertIn("do not match their own hash", tool.check_rim(self.disc(colour=(150, 40, 40)), self.W, self.H, e))

    def test_rim_colour_brighter_than_its_alpha_fails(self):
        self.assertIn('not a valid premultiplied colour', self.why(self.disc(rim_colour=(200, 0, 0))))


class RenderedIconsOutsideTheirRenditions(unittest.TestCase):
    """Rule 6 for the .icns actool renders next to its catalog and for the packed atlas (ZZZZPackedAsset) its small icon
    sizes are drawn into: the same block-mean rule and the same limit (ICON_TOLERANCE) as a rendered icon rendition."""

    @staticmethod
    def image(w, h, seed=0):
        return bytes(((x * 7 + y * 3 + c * 50 + seed) % 200) + 20 if c < 3 else 255 for y in range(h) for x in range(w) for c in range(4))

    @staticmethod
    def png(w, h, px):
        raw = b''.join(b'\0' + px[y * w * 4:(y + 1) * w * 4] for y in range(h))
        def chunk(t, b): return struct.pack('>I', len(b)) + t + b + struct.pack('>I', zlib.crc32(t + b))
        return b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 6, 0, 0, 0)) + chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b'')

    @staticmethod
    def icns(entries, toc=False):
        body = b''.join(t + struct.pack('>I', len(b) + 8) + b for t, b in entries)
        if toc:
            listing = b''.join(t + struct.pack('>I', len(b) + 8) for t, b in entries)
            body = b'TOC ' + struct.pack('>I', len(listing) + 8) + listing + body
        return b'icns' + struct.pack('>I', len(body) + 8) + body

    @staticmethod
    def bump(px, w, points, by):
        px = bytearray(px)
        for x, y in points: px[(y * w + x) * 4] = min(255, px[(y * w + x) * 4] + by)
        return bytes(px)

    def setUp(self):
        self.big = self.image(128, 128)                 # 128 px: blocks of 2 x 2 pixels
        self.argb = b'ARGB' + bytes(range(64))          # a non-PNG entry (ic04): exact
        self.ref = tool.icns_manifest(self.icns([(b'ic07', self.png(128, 128, self.big)), (b'ic04', self.argb)]))

    def check(self, big=None, argb=None, entries=None, toc=False, strict=False):
        e = entries if entries is not None else [(b'ic07', self.png(128, 128, big if big is not None else self.big)), (b'ic04', argb or self.argb)]
        return tool.check_icns(self.icns(e, toc), self.ref, strict)

    def test_icns_identical_passes(self):
        self.assertEqual(self.check(), (None, []))

    def test_icns_just_inside_passes(self):          # one 2 x 2 block's mean moves by exactly 4/255
        why, ds = self.check(big=self.bump(self.big, 128, [(10, 10), (11, 10), (10, 11), (11, 11)], 4))
        self.assertIsNone(why); self.assertEqual(ds, [4.0])
        why, ds = self.check(big=self.bump(self.big, 128, [(10, 10)], 16))
        self.assertIsNone(why); self.assertEqual(ds, [4.0])

    def test_icns_just_outside_fails(self):          # one pixel more: the block's mean moves by 4.25/255
        why, _ = self.check(big=self.bump(self.big, 128, [(10, 10)], 17))
        self.assertIn('entry ic07 differs in pixels beyond rule 6 (4.25)', why)

    def test_icns_changed_picture_fails(self):
        why, _ = self.check(big=self.image(128, 128, seed=90))
        self.assertIn('beyond rule 6', why)

    def test_icns_missing_or_extra_entry_fails(self):
        self.assertIn('other entries', self.check(entries=[(b'ic07', self.png(128, 128, self.big))])[0])
        self.assertIn('other entries', self.check(entries=[(b'ic04', self.argb), (b'ic07', self.png(128, 128, self.big))])[0])
        self.assertIn('other entries', self.check(entries=[(b'ic07', self.png(128, 128, self.big)), (b'ic04', self.argb),
                                                           (b'ic08', self.png(128, 128, self.big))])[0])

    def test_icns_non_png_entry_is_exact(self):
        self.assertIn('entry ic04 differs (not a PNG', self.check(argb=b'ARGB' + bytes(range(1, 65)))[0])

    def test_icns_strict_allows_no_pixel_noise(self):
        self.assertIn('(--strict)', self.check(big=self.bump(self.big, 128, [(10, 10)], 1), strict=True)[0])

    def test_icns_table_of_contents(self):
        self.ref = tool.icns_manifest(self.icns([(b'ic07', self.png(128, 128, self.big)), (b'ic04', self.argb)], toc=True))
        self.assertIsNone(self.check(big=self.bump(self.big, 128, [(3, 3)], 2), toc=True)[0])
        lying = bytearray(self.icns([(b'ic07', self.png(128, 128, self.big)), (b'ic04', self.argb)], toc=True))
        lying[20] ^= 1                                  # the first size the table lists
        self.assertIn('table of contents', tool.check_icns(bytes(lying), self.ref, False)[0])

    def test_icns_only_next_to_its_catalog_and_by_its_name(self):
        car = dict(renditions={'k': dict(icon='Icon16x16_NSAppearanceNameSystem')})
        self.assertTrue(tool.rendered_icns('Contents/Resources/icon.icns', dict(renditions={'k': dict(icon='Icon16x16_NSAppearanceNameSystem')})))
        self.assertFalse(tool.rendered_icns('Contents/Resources/other.icns', car))
        self.assertFalse(tool.rendered_icns('Contents/Resources/icon.icns', dict(renditions={'k': dict(sha256='x')})))

    # -- the packed atlas: three pictures and row padding of 8 bytes
    W, H, PAD = 70, 40, 8
    PICS = [('Icon16x16_NSAppearanceNameSystem', 2, 2, 32, 32, True), ('Icon8x8_NSAppearanceNameSystem', 36, 2, 16, 16, True),
            ('plain-image', 36, 20, 8, 8, False)]

    def atlas(self, edit=None, pad=b'\0'):
        core = bytearray(self.image(self.W, self.H, seed=5))
        if edit: edit(core)
        return b''.join(bytes(core[y * self.W * 4:(y + 1) * self.W * 4]) + pad * self.PAD for y in range(self.H))

    def at(self, pics=None):
        return json.loads(json.dumps(tool.atlas_entry(self.atlas(), self.W, self.H, 4, pics or self.PICS)))   # as stored

    def poke(self, x, y, by):
        def f(core): core[(y * self.W + x) * 4 + 1] = (core[(y * self.W + x) * 4 + 1] + by) % 256
        return f

    def test_atlas_identical_passes(self):
        self.assertEqual(tool.check_atlas(self.atlas(), self.at()), (None, [0.0, 0.0]))

    def test_atlas_just_inside_passes(self):         # pictures under 64 px: every pixel is a block
        why, ds = tool.check_atlas(self.atlas(self.poke(10, 10, 4)), self.at())
        self.assertIsNone(why); self.assertEqual(ds, [4.0, 0.0])

    def test_atlas_just_outside_fails(self):
        why, _ = tool.check_atlas(self.atlas(self.poke(10, 10, 5)), self.at())
        self.assertIn('picture Icon16x16_NSAppearanceNameSystem (32x32 at 2,2) differs in pixels beyond rule 6 (5.0)', why)

    def test_atlas_changed_picture_fails(self):
        def other(core):
            for y in range(2, 18):
                for x in range(36, 52): core[(y * self.W + x) * 4:(y * self.W + x) * 4 + 4] = bytes([255 - core[(y * self.W + x) * 4], 0, 0, 255])
        self.assertIn('picture Icon8x8_NSAppearanceNameSystem', tool.check_atlas(self.atlas(other), self.at())[0])

    def test_atlas_missing_picture_fails(self):       # the picture's place is empty
        def gone(core):
            for y in range(2, 34): core[(y * self.W + 2) * 4:(y * self.W + 34) * 4] = bytes(32 * 4)
        self.assertIn('beyond rule 6', tool.check_atlas(self.atlas(gone), self.at())[0])

    def test_atlas_picture_that_is_no_rendered_icon_is_exact(self):
        self.assertIn('plain-image (8x8 at 36,20) differs (not a rendered icon', tool.check_atlas(self.atlas(self.poke(40, 22, 1)), self.at())[0])

    def test_atlas_rest_is_exact_unless_every_picture_is_a_rendered_icon(self):
        self.assertIn('pixels in no picture differ (not every picture', tool.check_atlas(self.atlas(self.poke(60, 35, 1)), self.at())[0])
        every = self.at([p[:5] + (True,) for p in self.PICS])
        self.assertIsNone(tool.check_atlas(self.atlas(self.poke(60, 35, 1)), every)[0])
        self.assertIn('pixels in no picture differ beyond rule 6', tool.check_atlas(self.atlas(self.poke(60, 35, 60)), every)[0])

    def test_atlas_row_padding_and_size_are_exact(self):
        self.assertIn('row padding', tool.check_atlas(self.atlas(pad=b'\1'), self.at())[0])
        self.assertIn('another row length', tool.check_atlas(self.atlas() + bytes(self.H * 4), self.at())[0])

    def test_atlas_picture_outside_it_is_not_taken(self):
        with self.assertRaises(ValueError): tool.atlas_entry(self.atlas(), self.W, self.H, 4, [('x', 60, 30, 16, 16, True)])

    def test_internal_link_as_actool_writes_it(self):
        b = bytes.fromhex('4b4c4e4900000000840000004400000020000000200000000c0010000000010009000200b5000c00020000000000')
        tlv = struct.pack('<II', 1010, len(b)) + b
        self.assertEqual(tool.csi_link(tlv), (132, 68, 32, 32, {1: 9, 2: 181, 12: 2}))
        self.assertIsNone(tool.csi_link(tlv[:-1]))


if __name__ == '__main__':
    unittest.main(warnings='ignore')
