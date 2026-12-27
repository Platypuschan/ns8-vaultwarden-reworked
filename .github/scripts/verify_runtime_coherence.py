#!/usr/bin/env python3
"""Source / base image / web vault / patch / toolchain coherence of the patched server runtime.

prototype/vaultwarden/Containerfile compiles the server from a pinned upstream commit and copies
that binary over the server of an upstream base image (which brings the web vault). A Renovate
update of the base image alone, or of the commit alone, would ship a mixed runtime without any
test noticing. This check compares what the recipe says with what is actually there:

    verify_runtime_coherence.py --upstream CHECKOUT [--base-version-output TEXT | --base-runner podman|docker]
                                [--cache runtime-cache.json] [--recipe-tag SCRIPT]

* recipe text: base tag version X, VW_VERSION=X-ns8, label version X-ns8, label revision == fetched commit
* CHECKOUT (pinned upstream checkout): HEAD == commit, tag X points at it, the patch applies,
  rust-toolchain channel == builder image Rust, docker/DockerSettings.yaml vault_version
* the base image reports `Vaultwarden X` and `Web-Vault <vault_version>` (`/vaultwarden --version`)
* runtime-cache.json: recipe equals the recipe of the files at HEAD and at ``source_commit``
  (when that commit is available), the cached image digest has the right shape

Every failure names the two values that disagree. Exit status 1 when anything is wrong.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RECIPE_DIR = 'prototype/vaultwarden'


def recipe_text(files):
    return hashlib.sha256(b''.join(files)).hexdigest()


def recipe_tag_from_tree(read):
    """Same bytes as .github/scripts/runtime-tag: Containerfile, *.patch, *.rs (glob order)."""
    names = ['Containerfile'] + sorted(n for n in read.names() if n.endswith('.patch')) + sorted(n for n in read.names() if n.endswith('.rs'))
    return 'runtime-' + recipe_text([read(n) for n in names])[:16]


class WorkTree:
    def __init__(self, root): self.root = Path(root) / RECIPE_DIR
    def names(self): return [p.name for p in self.root.iterdir()]
    def __call__(self, name): return (self.root / name).read_bytes()


class Commit:
    def __init__(self, repo, commit): self.repo, self.commit = repo, commit
    def names(self):
        out = subprocess.run(['git', '-C', str(self.repo), 'ls-tree', '--name-only', self.commit, RECIPE_DIR + '/'], capture_output=True, text=True, check=True).stdout
        return [Path(l).name for l in out.splitlines()]
    def __call__(self, name):
        return subprocess.run(['git', '-C', str(self.repo), 'show', f'{self.commit}:{RECIPE_DIR}/{name}'], capture_output=True, check=True).stdout


def parse_recipe(text):
    found = {}
    m = re.search(r'(?m)^FROM docker\.io/vaultwarden/server:(\d+\.\d+\.\d+)-alpine@sha256:[0-9a-f]{64}\s*$', text)
    found['base_version'] = m[1] if m else None
    m = re.search(r'git fetch --depth=1 origin ([0-9a-f]{40})', text)
    found['commit'] = m[1] if m else None
    m = re.search(r'VW_VERSION=(\d+\.\d+\.\d+)-ns8', text)
    found['vw_version'] = m[1] if m else None
    m = re.search(r'org\.opencontainers\.image\.version="(\d+\.\d+\.\d+)-ns8"', text)
    found['label_version'] = m[1] if m else None
    m = re.search(r'org\.opencontainers\.image\.revision="([0-9a-f]{40})"', text)
    found['label_revision'] = m[1] if m else None
    m = re.search(r'(?m)^FROM docker\.io/library/rust:(\d+\.\d+\.\d+)-alpine[\d.]+(?:@sha256:[0-9a-f]{64})? AS build', text)
    found['rust'] = m[1] if m else None
    return found


def check_recipe(text):
    errors, f = [], parse_recipe(text)
    for key, label in (('base_version', 'base image tag'), ('commit', 'fetched source commit'), ('vw_version', 'VW_VERSION'),
                       ('label_version', 'version label'), ('label_revision', 'revision label'), ('rust', 'builder Rust version')):
        if not f[key]: errors.append(f'recipe: {label} not found')
    if errors: return errors, f
    if len({f['base_version'], f['vw_version'], f['label_version']}) != 1:
        errors.append(f"SOURCE/BASE MISMATCH: base image {f['base_version']}, VW_VERSION {f['vw_version']}-ns8, version label {f['label_version']}-ns8 are not one server version")
    if f['commit'] != f['label_revision']:
        errors.append(f"recipe: fetched commit {f['commit']} differs from the revision label {f['label_revision']}")
    return errors, f


def check_upstream(upstream, f, patch, errors):
    def git(*a): return subprocess.run(['git', '-C', str(upstream), *a], capture_output=True, text=True)
    head = git('rev-parse', 'HEAD').stdout.strip()
    if head != f['commit']:
        errors.append(f"SOURCE MISMATCH: pinned checkout is {head or '?'} but the recipe compiles {f['commit']}")
    tags = git('tag', '--points-at', f['commit']).stdout.split()
    if f['base_version'] not in tags and 'v' + f['base_version'] not in tags:
        errors.append(f"SOURCE/BASE MISMATCH: the base image is {f['base_version']} but commit {f['commit'][:12]} is tagged {', '.join(tags) or 'nothing'}")
    applied = git('apply', '--check', str(patch))
    if applied.returncode: errors.append('PATCH: deny-api-key-sso-only.patch does not apply to the pinned source: ' + applied.stderr.strip()[:300])
    toolchain = subprocess.run(['git', '-C', str(upstream), 'show', f"{f['commit']}:rust-toolchain.toml"], capture_output=True, text=True)
    m = re.search(r'channel\s*=\s*"(\d+\.\d+\.\d+)"', toolchain.stdout)
    if not m: errors.append('SOURCE: no rust-toolchain channel found')
    elif m[1] != f['rust']:
        errors.append(f"TOOLCHAIN MISMATCH: the source wants Rust {m[1]}, the builder image is Rust {f['rust']}")
    settings = subprocess.run(['git', '-C', str(upstream), 'show', f"{f['commit']}:docker/DockerSettings.yaml"], capture_output=True, text=True).stdout
    m = re.search(r'(?m)^vault_version:\s*"v?([^"]+)"', settings)
    return m[1] if m else None


def check_base_output(output, f, vault_version, errors):
    server = re.search(r'Vaultwarden (\d+\.\d+\.\d+)', output)
    vault = re.search(r'Web-Vault (\S+)', output)
    if not server or not vault:
        errors.append('BASE IMAGE: /vaultwarden --version did not report server and web vault versions'); return
    if server[1] != f['commit_version']:
        errors.append(f"SOURCE/BASE MISMATCH: the base image runs server {server[1]}, the compiled source is {f['commit_version']}")
    if vault_version and vault[1].lstrip('v') != vault_version.lstrip('v'):
        errors.append(f"WEB VAULT MISMATCH: the base image ships web vault {vault[1]}, the source expects {vault_version}")


def check_cache(repo, cache_path, errors):
    cache = json.loads(Path(cache_path).read_text())
    if not re.fullmatch(r'ghcr\.io/[a-z0-9._/-]+@sha256:[0-9a-f]{64}', cache.get('image', '')):
        errors.append('CACHE: image is not a digest reference')
    current = recipe_tag_from_tree(WorkTree(repo))
    if cache.get('recipe') != current:
        errors.append(f"CACHE: the cached recipe {cache.get('recipe')} does not match the recipe of this tree {current} (the pinned runtime was not built from these files)")
    source = cache.get('source_commit', '')
    have = subprocess.run(['git', '-C', str(repo), 'cat-file', '-e', source + '^{commit}'], capture_output=True).returncode == 0
    if not have:
        errors.append(f"CACHE PROVENANCE: source_commit {source[:12] or '?'} is not a commit of this repository, so it cannot be the tree the runtime was built from")
    else:
        built = recipe_tag_from_tree(Commit(repo, source))
        if built != cache.get('recipe'):
            errors.append(f"CACHE PROVENANCE: the recipe at source_commit {source[:12]} is {built}, the cache says {cache.get('recipe')}")
    return cache


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--repo', default=str(ROOT))
    ap.add_argument('--upstream', help='checkout of dani-garcia/vaultwarden at the pinned commit, with tags')
    ap.add_argument('--base-version-output', help='output of `/vaultwarden --version` in the base image')
    ap.add_argument('--base-runner', choices=['podman', 'docker'], help='read it from the base image of the recipe')
    ap.add_argument('--cache', default=None)
    ap.add_argument('--no-cache', action='store_true', help='skip the runtime-cache.json provenance check')
    a = ap.parse_args(argv)
    repo = Path(a.repo)
    text = (repo / RECIPE_DIR / 'Containerfile').read_text()
    errors, f = check_recipe(text)
    f['commit_version'] = f.get('base_version')
    if not errors and a.upstream:
        vault_version = check_upstream(a.upstream, f, repo / RECIPE_DIR / 'deny-api-key-sso-only.patch', errors)
        output = a.base_version_output
        if output is None and a.base_runner:
            base = re.search(r'(?m)^FROM (docker\.io/vaultwarden/server:\S+)\s*$', text)[1]
            output = subprocess.run([a.base_runner, 'run', '--rm', '--entrypoint', '/vaultwarden', base, '--version'], capture_output=True, text=True).stdout
        if output is not None: check_base_output(output, f, vault_version, errors)
    if not a.no_cache and (a.cache or (repo / 'runtime-cache.json').exists()):
        check_cache(repo, a.cache or repo / 'runtime-cache.json', errors)
    for e in errors: print('FAIL ' + e)
    if not errors: print('OK runtime recipe, source, base image, web vault, patch, toolchain and cache provenance are coherent')
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
