#!/usr/bin/env python3
"""Ad-hoc sign every bundle in the IPA with the entitlements sideload tools read.

The unsigned CI build disables Bazel signing, so the app and its extensions carry
no entitlements at all. TrollStore/AltStore/etc. read the app group list from the
binaries, so without it the app cannot find its shared container and hangs on
launch. Ad-hoc signing each bundle with its application identifier and the shared
app group fixes this.
"""
import plistlib
import subprocess
import sys
import tempfile
from pathlib import Path

ipa = Path(sys.argv[1])
team_id = sys.argv[2]


def run(args, capture=False):
    print('+ ' + ' '.join(map(str, args)), flush=True)
    return subprocess.run(
        list(map(str, args)), check=True,
        stdout=subprocess.PIPE if capture else None
    ).stdout


def sideload_entitlements(bundle_id, group):
    return {
        'application-identifier': team_id + '.' + bundle_id,
        'com.apple.developer.team-identifier': team_id,
        'com.apple.security.application-groups': [group],
    }


def nested_code(bundle):
    code = [
        path for path in bundle.rglob('*')
        if path.suffix == '.framework' or (path.suffix == '.dylib' and path.is_file())
    ]
    return sorted(code, key=lambda path: len(path.parts), reverse=True)


def sign(path, entitlements=None, work=None):
    args = ['codesign', '--force', '--sign', '-', '--timestamp=none']
    if entitlements is not None:
        target = work / (path.name.replace('/', '_') + '.entitlements')
        target.write_bytes(plistlib.dumps(entitlements))
        args += ['--entitlements', target, '--generate-entitlement-der']
    run(args + [path])


def embedded_entitlements(path):
    output = run(['codesign', '-d', '--entitlements', '-', '--xml', path], capture=True)
    return plistlib.loads(output) if output else {}


with tempfile.TemporaryDirectory() as temporary:
    work = Path(temporary)
    root = work / 'ipa'
    run(['ditto', '-x', '-k', ipa, root])
    apps = list((root / 'Payload').glob('*.app'))
    if len(apps) != 1:
        raise ValueError('IPA must contain exactly one main application')
    app = apps[0]
    bundle_id = plistlib.loads((app / 'Info.plist').read_bytes())['CFBundleIdentifier']
    group = 'group.' + bundle_id
    plugins = sorted((app / 'PlugIns').glob('*.appex'))

    # Deepest code first so every container is signed after the code inside it.
    for code in nested_code(app):
        sign(code)
    signed = {}
    for plugin in plugins:
        plugin_id = plistlib.loads((plugin / 'Info.plist').read_bytes())['CFBundleIdentifier']
        signed[plugin] = sideload_entitlements(plugin_id, group)
        sign(plugin, signed[plugin], work)
    signed[app] = sideload_entitlements(bundle_id, group)
    sign(app, signed[app], work)

    for bundle, expected in signed.items():
        actual = embedded_entitlements(bundle).get('com.apple.security.application-groups')
        if actual != [group]:
            raise ValueError('App group entitlement not embedded: ' + str(bundle) + ' -> ' + repr(actual))

    try:
        run(['codesign', '--verify', '--deep', app])
    except subprocess.CalledProcessError:
        print('warning: ad-hoc signature did not verify on host (expected for unsigned CI)', flush=True)

    rebuilt = work / 'rebuilt.ipa'
    run(['ditto', '-c', '-k', '--norsrc', root, rebuilt])
    ipa.write_bytes(rebuilt.read_bytes())
    print('Embedded entitlements into %d extensions + main app (group=%s)' % (len(plugins), group), flush=True)
