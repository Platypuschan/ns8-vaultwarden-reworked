#!/usr/bin/env python3
"""Build the production recipe with an external Cargo cache, no pin changes.

Podman build volumes are not committed: copy the resulting binary into the
builder layer before the final COPY. The repository Containerfile is untouched.
"""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[2]
SCRATCH = Path(tempfile.gettempdir())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--tag', required=True)
    parser.add_argument('--race-hooks', action='store_true', help='TEST ONLY: pause refresh writes using owned /data files')
    args = parser.parse_args()
    cache = Path(os.environ.get('VW_DEVICE_BUILD_CACHE', str(SCRATCH/'vw-device-build-cache')))
    for subdir in ['target', 'registry']:
        (cache/subdir).mkdir(parents=True, exist_ok=True)
    context = Path(tempfile.mkdtemp(prefix='vw-device-build-', dir=SCRATCH))
    for path in (REPO/'prototype/vaultwarden').iterdir():
        if path.is_file():
            shutil.copy2(path, context/path.name)
    recipe = (context/'Containerfile').read_text()
    if args.race_hooks:
        source = context/'fixture-source'
        upstream = os.environ.get('VW_UPSTREAM_SOURCE')
        if upstream:
            subprocess.run(['git', 'clone', '--shared', upstream, str(source)], check=True, capture_output=True)
        else:
            pin = re.search(r'git fetch --depth=1 origin ([0-9a-f]{40})', recipe)
            if pin is None:
                raise ValueError('Production source pin missing')
            source.mkdir()
            subprocess.run(['git', 'init', str(source)], check=True, capture_output=True)
            subprocess.run(['git', 'fetch', '--depth=1', 'https://github.com/dani-garcia/vaultwarden.git', pin[1]], cwd=source, check=True, capture_output=True)
            subprocess.run(['git', 'checkout', '--detach', 'FETCH_HEAD'], cwd=source, check=True, capture_output=True)
        for patch in ['deny-api-key-sso-only.patch', 'ns8-devices.patch', 'ns8-session-generation.patch']:
            subprocess.run(['git', 'apply', str(context/patch)], cwd=source, check=True)
        copies = []
        for module, seam, label in [
            ('src/auth.rs', '    // Save to update `updated_at`.', 'auth'),
            ('src/api/identity.rs', '            // Save to update `device.updated_at` to track usage and toggle new status', 'identity'),
        ]:
            path = source/module
            text = path.read_text()
            assert text.count(seam) >= 1
            hook = '''
        // TEST-ONLY deterministic interleaving; absent from production sources.
        if std::path::Path::new("/data/hold-LABEL").exists() {
            std::fs::write("/data/reached-LABEL", b"reached").unwrap();
            for _ in 0..3000 {
                if !std::path::Path::new("/data/hold-LABEL").exists() { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }
'''.replace('LABEL', label)
            (context/(label+'.fixture.rs')).write_text(text.replace(seam, hook+seam, 1))
            copies.append('COPY '+label+'.fixture.rs /src/'+module)
        recipe = recipe.replace('RUN cargo build --locked', '\n'.join(copies)+'\nRUN cargo build --locked')
    recipe = recipe.replace('RUN cargo build --locked --profile release-low --features sqlite', 'ENV CARGO_TARGET_DIR=/cargo-target\nRUN cargo build --locked --profile release-low --features sqlite && cp /cargo-target/release-low/vaultwarden /src/vaultwarden-built')
    recipe = recipe.replace('/src/target/release-low/vaultwarden /vaultwarden', '/src/vaultwarden-built /vaultwarden')
    (context/'Containerfile').write_text(recipe)
    subprocess.run(['podman', 'build', '-v', str(cache/'target')+':/cargo-target', '-v', str(cache/'registry')+':/usr/local/cargo/registry', '-t', args.tag, '-f', str(context/'Containerfile'), str(context)], check=True)
    print('BUILD_CONTEXT='+str(context))


if __name__ == '__main__':
    main()
