#!/usr/bin/env python3
"""Tests of reproducible-ipa on a small app made here: no App Store copy, no network, nothing of a third party.

A tiny arm64 Mach-O is written byte by byte, its code pages are "encrypted", and it is signed the way the App Store signs
(a CodeDirectory with the table of hashes before encryption, a CMS signature) under a certificate chain of our own; the
tool is told to take that chain's root for Apple's. Everything else is the shipped code. Most tests are attacks: each
changes the app, the archive, the signature or the manifest in one way, and the check must not say MATCH.

usage: python3 tests/test_reproducible_ipa.py        (needs the openssl command)
"""
import contextlib, hashlib, importlib.machinery, importlib.util, io, json, os, plistlib, shutil, struct, subprocess, sys
import tempfile, unittest, warnings, zipfile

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

    def test_no_final_no_match_before_the_libraries_are_rebuilt(self):
        # a difference in the app is no reason to skip its libraries: until they are rebuilt there is no verdict at all
        self.linkmap(self.lib); sv = self.survey()
        self._copy = self.c.app('copy', signed(executable(), self.c.certificates))
        with open(os.path.join(self._copy, 'extra.txt'), 'w') as f: f.write('not in the build')
        code, out = self.check(self.manifest(sv))
        self.assertEqual(code, 1, out); self.assertIn('\nINCOMPLETE: ', out); self.assertNotIn('\nNO MATCH', out)
        self.assertRegex(out, r'(?m)^  - .*Foo.*not rebuilt'); self.assertRegex(out, r'(?m)^  ! extra\.txt')
        m = os.path.join(self.tmp, 'unsurveyed.json'); self.run_tool('manifest', self.build, '-o', m, survey=False)
        code, out = self.check(m)
        self.assertEqual(code, 1, out); self.assertIn('\nINCOMPLETE: ', out); self.assertNotIn('\nNO MATCH', out)
        self.rebuild(self.lib, open(self.lib, 'rb').read(), '--prebuilt', EMPTY_SURVEY)
        code, out = self.check(self.manifest(sv))              # the library is rebuilt now: the mismatch is final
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

    def test_framework_differing_only_in_its_uuid(self):
        def with_uuid(u):
            lc = struct.pack('<2I', 0x1B, 24) + u
            return executable(extra=lc)
        theirs = self.put('W/WebRTC.framework/WebRTC', with_uuid(b'A' * 16))
        code, out = self.rebuild(theirs, with_uuid(b'B' * 16), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 0, out); self.assertIn('identical but for LC_UUID', out)
        code, out = self.rebuild(theirs, executable(plain=b'evil', extra=struct.pack('<2I', 0x1B, 24) + b'B' * 16), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 1, out); self.assertIn('DIFFERS', out)

    def test_framework_signed_by_its_author(self):
        # GuardianConnect 2.1.1: their framework is signed by Guardian, a rebuild cannot be
        theirs = self.put('G/Guardian.framework/Guardian', signed(executable()))
        code, out = self.rebuild(theirs, executable(unsigned=True), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 0, out); self.assertIn('identical but for the code signature (rule 18', out)
        code, out = self.rebuild(theirs, signed(executable(), entitlements=b'<plist>other signer</plist>'), '--prebuilt', EMPTY_SURVEY)
        self.assertEqual(code, 0, out); self.assertIn('rule 18', out)
        for evil in (executable(plain=b'evil', unsigned=True), executable(hidden=b'evil', unsigned=True),
                     executable(slots=(1, 0), unsigned=True), signed(executable(hidden=b'evil'))):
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

    def test_relative_and_moved_paths_in_a_link_map(self):
        built = os.path.join(self.inputs, 'build')
        self.put('target/aarch64-apple-ios/release/libffi.a', ar(('f.o', obj(b'ffi'))))      # in the source tree
        self.linkmap(self.lib, '../../target/aarch64-apple-ios/release/libffi.a', os.path.join(built, 'gone/Gzip.o'))
        os.makedirs(built)
        s = json.load(open(self.survey('--build', built)))
        self.assertEqual(s['unknown'], [])
        self.assertTrue(next(i for i in s['items'] if i['name'] == 'ffi')['linked'])

    def test_two_prebuilt_variants_with_the_same_code(self):
        bv = struct.pack('<6I', 0x32, 24, 2, 0x110000, 0x110000, 0)
        fw = signed(executable(plain=b'sdk!', extra=bv))
        a = self.put('A.xcframework/ios-arm64/A.framework/A', fw)
        self.put('AE.xcframework/ios-arm64/A.framework/A', fw + b'\0' * 16)          # another file, the same code
        self.build = self.c.app('b5', signed(executable()), **{'Frameworks/A.framework/A': fw})
        self._copy = self.c.app('c5', signed(executable(), self.certificates),
                                **{'Frameworks/A.framework/A': signed(executable(plain=b'sdk!', extra=bv), self.certificates)})
        self.linkmap()
        sv = self.survey()
        self.rebuild(a, fw, '--prebuilt', EMPTY_SURVEY)
        code, out = self.check(self.manifest(sv))
        self.assertIn('the same code as A (embedded as Frameworks/A.framework/A): counted once', out)
        self.assertEqual(code, 0, out)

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


if __name__ == '__main__':
    unittest.main(warnings='ignore')
