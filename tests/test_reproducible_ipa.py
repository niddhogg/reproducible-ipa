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

PAGE, BASE = 4096, 0x100000000
TEXT, STUBS, GOT, LINKEDIT, SIGNATURE = 0x1000, 0x5000, 0x6000, 0x7000, 0x8000      # file offsets
SIGNATURE_SIZE = 0x3000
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


def executable(plain=b'good', hidden=b'good', slots=(0, 1), register=16, subtype=0, unsigned=False, extra=b''):
    """The bytes before the signature: a header page, four code pages (`plain` starts the first, which stays open, `hidden`
    the third, which the store encrypts), a page of stubs, the GOT (two slots for one symbol), linker data. unsigned: as
    Xcode leaves it with CODE_SIGNING_ALLOWED=NO (no LC_CODE_SIGNATURE, __LINKEDIT ends the file). extra: one more load
    command."""
    def section(name, segment_name, off, size):
        return struct.pack('<16s16s2Q8I', name, segment_name, BASE + off, size, off, 0, 0, 0, 0, 0, 0, 0)

    def segment(name, off, size, *sections):
        return struct.pack('<2I16s4Q4I', 0x19, 72 + 80 * len(sections), name, BASE + off, size, off, size, 5, 5,
                           len(sections), 0) + b''.join(sections)
    stubs = b''.join(stub(i, s, register) for i, s in enumerate(slots))
    commands = [segment(b'__TEXT', 0, GOT, section(b'__text', b'__TEXT', TEXT, STUBS - TEXT),
                        section(b'__stubs', b'__TEXT', STUBS, len(stubs))),
                segment(b'__DATA_CONST', GOT, PAGE, section(b'__got', b'__DATA_CONST', GOT, 16)),
                segment(b'__LINKEDIT', LINKEDIT, PAGE + (0 if unsigned else SIGNATURE_SIZE)),
                struct.pack('<4I', 0x80000034, 16, LINKEDIT, 64),                       # LC_DYLD_CHAINED_FIXUPS
                struct.pack('<6I', 0x2C, 24, ENCRYPTED[0] * PAGE, len(ENCRYPTED) * PAGE, 0, 0),     # LC_ENCRYPTION_INFO_64
                struct.pack('<2I', 0x1B, 24) + b'U' * 16] + ([extra] if extra else []) + \
               ([] if unsigned else [struct.pack('<4I', 0x1D, 16, SIGNATURE, SIGNATURE_SIZE)])    # LC_CODE_SIGNATURE
    header = struct.pack('<8I', 0xfeedfacf, 0x100000c, subtype, 2, len(commands), sum(map(len, commands)), 0, 0)
    nops = b'\x1f\x20\x03\xd5' * (PAGE // 4)
    imports = struct.pack('<7I', 0, 0, 28, 32, 1, 1, 0) + struct.pack('<I', 1) + b'_f\0'
    pages = [header + b''.join(commands), plain + nops[len(plain):], nops, hidden + nops[len(hidden):], nops, stubs,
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


def universal(*parts):
    """A universal file of (subtype in the table, slice) pairs."""
    table = struct.pack('>2I', 0xcafebabe, len(parts)); body = b''; at = 0x4000
    for subtype, b in parts:
        table += struct.pack('>5I', 0x100000c, subtype, at + len(body), len(b), 14)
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

    def run_tool(self, *argv):
        """(exit code, output) of the command line."""
        tool.STORES_SEEN.clear(); tool.DEVELOPER_TEAMS.clear(); tool.ZIP_LINKS.clear()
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

    # other code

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

    def test_rim_colour_brighter_than_its_alpha_fails(self):
        self.assertIn('not a valid premultiplied colour', self.why(self.disc(rim_colour=(200, 0, 0))))


if __name__ == '__main__':
    unittest.main(warnings='ignore')
