#!/usr/bin/env python3
"""Binding scan policy: decide from Trivy JSON reports whether an image may be promoted.

    scan_policy.py --policy .github/trivy-policy.json REPORT.json [REPORT.json ...]

A finding blocks when its severity is in ``fail_severities``, it has a fix (``ignore_unfixed``)
and no valid exception covers it. An exception needs ``id``, ``reason`` and ``expires`` (a date);
it never covers a finding after it expires, and a malformed exception makes the whole policy invalid.
An empty or unreadable report, one that does not name the scanned artifact, or one without any scanned
target (an empty result entry is not a target), fails; two reports of the same image count once and fail: "no findings" must
mean "scanned", not "not scanned". Exit status 0 only when every report passes.

Every report is bound to the docker-archive that was scanned (``--image-archive``) and to the scan that was
run (``--scan-evidence``, written by ``scan-image``: scanner list, archive sha256, Trivy version and the
metadata of the vulnerability database the scan downloaded). The report alone cannot prove vulnerability
coverage - a secret-only scan of an OS image and a vulnerability scan without findings look the same - so a
report passes only when the evidence names exactly the ``vuln`` scanner, carries the digest of THIS archive,
the sha256 of the unchanged bytes of THIS report (so a report of another scan, a secret-only report or one with
findings removed does not pair with it), the report's Trivy version and a database that is no older than 14 days.
The report's Metadata must also name THIS archive (ImageID, DiffIDs, layers), with or without results. This
binds a report to the run that made it; it does not protect against a job that may write all of its inputs.

A library copied out of a distribution package into the scratch NS8 module (policy: ``bundled_components``) is not
excused: every archive with an ``imageroot/`` tree must carry it together with the Debian package records of the
build stage (``var/lib/dpkg/status.d``, md5sums, OS release) and a provenance record; the file bytes, those records,
the image architecture and the package that THIS report names (os-pkgs, supported release, same source and versions)
must agree. The rest of such a module still has to pass the package-free payload proof below, results or not.

A payload image without any detectable package (the scratch NS8 module: only files) legitimately yields
a Trivy report WITHOUT results. That is accepted only when the archive itself proves the payload is
package-free: the layer bytes hash to the DiffIDs, every file lies below ``imageroot/`` or ``ui/``, and there is no
package database, OS release file, language manifest/lockfile or archive of code. The report's ImageID must be the
sha256 of the archive's image configuration, its DiffIDs / Layers / rootfs must equal the archive's layers, and
Metadata.Size must be positive. An OS runtime (or anything else) that merely lost its Results fails, and
``Results: [{}]`` never passes.
"""
import argparse
import datetime
import json
import gzip
import hashlib
import io
import os
import re
import sys
import tarfile


def load_policy(path, today):
    policy = json.load(open(path))
    errors = []
    severities = policy.get('fail_severities')
    if not severities or not set(severities) <= {'UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'}:
        errors.append('policy: fail_severities must be a non-empty list of Trivy severities')
    exceptions = {}
    for entry in policy.get('exceptions', []):
        try:
            if not entry['id'].strip() or not entry['reason'].strip():
                raise KeyError('id/reason empty')
            expires = datetime.date.fromisoformat(entry['expires'])
        except (KeyError, ValueError, AttributeError, TypeError) as exc:
            errors.append(f'policy: invalid exception {entry!r}: {exc}')
            continue
        if expires < today:
            errors.append(f"policy: the exception for {entry['id']} expired on {expires}")
        else:
            exceptions[(entry['id'], entry.get('package'))] = entry
    if 'payload_exceptions' in policy:
        errors.append('policy: payload_exceptions are not supported; a bundled binary needs a bundled_components package inventory')
    policy['_components'] = []
    for entry in policy.get('bundled_components', []):
        if not isinstance(entry, dict) or not all(isinstance(entry.get(k), str) and entry[k].startswith('imageroot/') for k in ('path', 'provenance')) \
                or not all(isinstance(entry.get(k), str) and re.fullmatch(r'[a-z0-9][a-z0-9+.-]+', entry[k]) for k in ('package', 'source')):
            errors.append(f'policy: invalid bundled component {entry!r}')
        else:
            policy['_components'].append(entry)
    return policy, exceptions, errors


SHA = re.compile(r'sha256:[0-9a-f]{64}')


def archive_identity(path):
    """(ImageID, layer DiffIDs) of a docker-archive, from the archive itself; raises ValueError."""
    try:
        with tarfile.open(path) as tar:
            manifest = json.load(tar.extractfile('manifest.json'))
            if not isinstance(manifest, list) or len(manifest) != 1:
                raise ValueError('the archive must hold exactly one image')
            config_bytes = tar.extractfile(manifest[0]['Config']).read()
    except (OSError, KeyError, TypeError, AttributeError, tarfile.TarError, json.JSONDecodeError) as exc:
        raise ValueError(f'image archive unreadable ({type(exc).__name__})')
    try:
        diff_ids = json.loads(config_bytes)['rootfs']['diff_ids']
    except (KeyError, TypeError, json.JSONDecodeError):
        raise ValueError('the archive configuration names no layers')
    if not isinstance(diff_ids, list) or not diff_ids or not all(isinstance(d, str) and SHA.fullmatch(d) for d in diff_ids):
        raise ValueError('the archive holds no layer')
    return 'sha256:' + hashlib.sha256(config_bytes).hexdigest(), diff_ids


PAYLOAD_ROOTS = ('imageroot', 'ui')
# files that make Trivy detect packages (or that identify an OS): a payload holding them is not "package-free"
FORBIDDEN_NAMES = {
    'installed', 'status', 'os-release', 'alpine-release', 'debian_version', 'redhat-release', 'lsb-release', 'package.json', 'package-lock.json',
    'yarn.lock', 'pnpm-lock.yaml', 'npm-shrinkwrap.json', 'requirements.txt', 'pipfile.lock', 'poetry.lock', 'pyproject.toml', 'uv.lock', 'go.mod', 'go.sum',
    'cargo.lock', 'cargo.toml', 'gemfile.lock', 'composer.lock', 'pom.xml', 'build.gradle', 'gradle.lockfile', 'packages.lock.json', 'mix.lock', 'pubspec.lock',
    'metadata', 'pkg-info', 'conan.lock', 'bun.lock', 'deps.json',
}
FORBIDDEN_SUFFIXES = ('.jar', '.war', '.ear', '.par', '.gem', '.whl', '.egg', '.nupkg', '.rpm', '.deb', '.apk', '.so', '.ko', '.exe', '.dll')
FORBIDDEN_DIRS = ('lib/apk', 'var/lib/dpkg', 'var/lib/rpm', 'usr/lib/sysimage', 'var/lib/pacman', 'node_modules', 'site-packages', 'dist-packages', 'vendor/bundle')
ELF_MAGIC = b'\x7fELF'


def archive_layers(path):
    """[(layer name, bytes)] and config bytes of a docker-archive holding exactly one image; ValueError otherwise."""
    try:
        with tarfile.open(path) as tar:
            manifest = json.load(tar.extractfile('manifest.json'))
            if not isinstance(manifest, list) or len(manifest) != 1:
                raise ValueError('the archive must hold exactly one image')
            config = tar.extractfile(manifest[0]['Config']).read()
            layers = [(name, tar.extractfile(name).read()) for name in manifest[0]['Layers']]
    except (OSError, KeyError, TypeError, AttributeError, tarfile.TarError, json.JSONDecodeError) as exc:
        raise ValueError(f'image archive unreadable ({type(exc).__name__})')
    return config, layers


def archive_files(archive):
    """({path: [bytes of every layer that writes it]}, image configuration) of the regular files of a docker-archive."""
    config, layers = archive_layers(archive)
    files = {}
    for _, blob in layers:
        raw = gzip.decompress(blob) if blob[:2] == b'\x1f\x8b' else blob
        with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
            for m in tar.getmembers():
                path = m.name.lstrip('./').rstrip('/')
                if not path.startswith(('imageroot/', 'etc/', 'var/lib/dpkg/')):
                    continue    # only the module's files and package records; a runtime's content is not kept
                if m.isreg():
                    files.setdefault(path, []).append(tar.extractfile(m).read())
                elif not m.isdir():
                    files.setdefault(path, []).append(None)    # link or special file: never a component file
    return files, json.loads(config)


def component_problems(report, component, files, config):
    """One bundled library: bytes, Debian package records, provenance and the scanner's package must agree."""
    path, name, package = component['path'], component['source'], component['package']
    status_path = f'var/lib/dpkg/status.d/{package}'
    needed = (path, component['provenance'], status_path, status_path + '.md5sums', 'etc/os-release')
    missing = [p for p in needed if len(files.get(p, [])) != 1 or files[p][0] is None]
    if missing:
        return [f'{package}: the module must hold each of these exactly once as a regular file: {", ".join(missing)}']
    data, provenance_bytes, status_bytes, md5sums, os_release = (files[p][0] for p in needed)
    try:
        provenance = json.loads(provenance_bytes)
        status = dict(line.split(': ', 1) for line in status_bytes.decode().splitlines() if ': ' in line and not line.startswith(' '))
        release = dict(line.split('=', 1) for line in os_release.decode().splitlines() if '=' in line)
        release = {k: v.strip('"') for k, v in release.items()}
        # "Source: name (version)"; the version is only written when it differs from the binary version
        source = re.fullmatch(r'(\S+)(?: \((\S+)\))?', status['Source'])
        recorded = {'package': status['Package'], 'version': status['Version'], 'source': source[1],
                    'source_version': source[2] or status['Version'], 'architecture': status['Architecture']}
        claimed = {k: provenance[k] for k in recorded}
        distribution, sha256 = provenance['distribution'], provenance['file']['sha256']
        listed = [digest for digest, _, installed in (line.partition('  ') for line in md5sums.decode().splitlines())
                  if re.fullmatch(r'usr/lib/[^/]+/' + re.escape(os.path.basename(path)), installed)]
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        return [f'{package}: unreadable package records or provenance ({type(exc).__name__})']
    problems = []
    if recorded != claimed or recorded['package'] != package or recorded['source'] != name or status.get('Status') != 'install ok installed':
        problems.append(f'{package}: the dpkg status record and the provenance do not describe the same installed package of source {name}')
    if recorded['architecture'] != config.get('architecture'):
        problems.append(f"{package}: package architecture {recorded['architecture']} is not the image architecture {config.get('architecture')}")
    if release.get('ID') != 'debian' or not release.get('VERSION_ID') or not isinstance(distribution, dict) \
            or (distribution.get('id'), distribution.get('version_id')) != ('debian', release.get('VERSION_ID')):
        problems.append(f'{package}: OS release and provenance do not name the same Debian release')
    if provenance['file'].get('path') != path or sha256 != hashlib.sha256(data).hexdigest():
        problems.append(f'{package}: sha256 of {path} differs from the provenance record')
    if listed != [hashlib.md5(data).hexdigest()]:
        problems.append(f'{package}: {path} is not the file listed in the md5sums of the Debian package')

    # the scanner itself must have recognized exactly this package in a release that still gets security updates
    metadata = report.get('Metadata') if isinstance(report.get('Metadata'), dict) else {}
    scanned_os = metadata.get('OS') if isinstance(metadata.get('OS'), dict) else {}
    if scanned_os.get('EOSL'):
        problems.append(f"{package}: Debian {scanned_os.get('Name')} is past its end of support; the scan cannot cover it")
    if scanned_os.get('Family') != 'debian' or str(scanned_os.get('Name', '')).split('.')[0] != release.get('VERSION_ID'):
        problems.append(f'{package}: the scanner did not detect the Debian release of the package records')

    def version(entry, prefix):
        value = str(entry.get(prefix + 'Version'))
        if entry.get(prefix + 'Release'):
            value += '-' + str(entry[prefix + 'Release'])
        return f"{entry[prefix + 'Epoch']}:{value}" if entry.get(prefix + 'Epoch') else value

    seen = [{'package': p.get('Name'), 'version': version(p, ''), 'source': p.get('SrcName'),
             'source_version': version(p, 'Src'), 'architecture': p.get('Arch')}
            for r in report.get('Results') or [] if isinstance(r, dict) and r.get('Class') == 'os-pkgs' and r.get('Type') == 'debian'
            for p in r.get('Packages') or [] if isinstance(p, dict)]
    if seen != [recorded]:
        problems.append(f"{package}: the vulnerability scan does not list exactly {package} {recorded['version']} (source {name})")
    return problems


def module_content(archive):
    """(files, configuration) of an archive with an imageroot/ tree (the NS8 module), else None; unreadable
    archives are None too: identity_problems refuses them."""
    try:
        files, config = archive_files(archive)
    except (ValueError, OSError, TypeError, tarfile.TarError):
        return None
    return (files, config) if any(p.startswith('imageroot/') for p in files) else None


def module_problems(report, archive, content, components):
    """The NS8 module: its bundled libraries are inventoried and scanned, everything else is package-free payload.
    Other images (the runtime) are decided by their scan results alone."""
    files, config = content
    problems, allowed = [], {'etc/os-release', 'etc/debian_version'}
    for component in components:
        problems += component_problems(report, component, files, config)
        status_path = f"var/lib/dpkg/status.d/{component['package']}"
        allowed |= {component['path'], component['provenance'], status_path, status_path + '.md5sums'}
    return problems + payload_problems(archive, allowed)


def payload_problems(archive, allowed_files=()):
    """The archive's bytes prove a package-free NS8 payload: layer hashes, file inventory, no packages/binaries.
    ``allowed_files`` are the inventoried component files that module_problems verifies itself."""
    allowed_dirs = {'/'.join(f.split('/')[:i]) for f in allowed_files for i in range(1, len(f.split('/')))}
    try:
        config, layers = archive_layers(archive)
        diff_ids = json.loads(config)['rootfs']['diff_ids']
    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        return [f'the archive cannot be inspected: {exc}']
    if len(layers) != len(diff_ids):
        return ['the archive has a different number of layers than its configuration names']
    problems = []
    for (name, blob), diff_id in zip(layers, diff_ids):
        raw = gzip.decompress(blob) if blob[:2] == b'\x1f\x8b' else blob
        if 'sha256:' + hashlib.sha256(raw).hexdigest() != diff_id:
            problems.append(f'layer {name} does not hash to its DiffID {diff_id}')
            continue
        try:
            members = tarfile.open(fileobj=io.BytesIO(raw)).getmembers()
            tar = tarfile.open(fileobj=io.BytesIO(raw))
        except tarfile.TarError as exc:
            problems.append(f'layer {name} is not a readable tar ({type(exc).__name__})'); continue
        for m in members:
            path = m.name.lstrip('./').rstrip('/')
            if not path:
                continue
            parts = path.split('/')
            lower = path.lower()
            if '..' in parts or m.name.startswith('/'):
                problems.append(f'unsafe path {m.name!r}'); continue
            if (m.isreg() and path in allowed_files) or (m.isdir() and path in allowed_dirs):
                continue    # the component files and their parent directories, verified against each other
            if parts[0] not in PAYLOAD_ROOTS:
                problems.append(f'{path} is outside the payload roots {PAYLOAD_ROOTS}: this is not a package-free payload image')
                continue
            if m.issym() or m.islnk():
                target = m.linkname
                resolved = os.path.normpath(os.path.join(os.path.dirname(path), target)) if m.issym() else os.path.normpath(target.lstrip('/'))
                if target.startswith('/') or resolved.startswith('..') or resolved.split('/')[0] not in PAYLOAD_ROOTS:
                    problems.append(f'{path} links to {target}, outside the payload')
                continue
            if not (m.isreg() or m.isdir()):
                problems.append(f'{path} is a special file'); continue
            if parts[-1].lower() in FORBIDDEN_NAMES or lower.endswith(FORBIDDEN_SUFFIXES) or any(f'/{d}/' in f'/{lower}/' for d in FORBIDDEN_DIRS):
                problems.append(f'{path} is a package database, language manifest or code archive that Trivy would have to report on')
                continue
            if m.isreg() and m.size >= 4:
                head = tar.extractfile(m).read(4)
                if head == ELF_MAGIC:
                    problems.append(f'{path} is a compiled binary')
    return problems[:20]


def evidence_problems(path, report, report_bytes, archive, today):
    """The scan evidence written by scan-image names this scan: vuln scanner, this archive, this Trivy, a current database."""
    try:
        evidence = json.load(open(path))
    except (OSError, ValueError) as exc:
        return [f'the scan evidence is unreadable ({exc})']
    if not isinstance(evidence, dict):
        return ['the scan evidence is not an object']
    problems = []
    if evidence.get('scanners') != ['vuln']:
        problems.append(f"the scan did not run exactly the vulnerability scanner (scanners: {evidence.get('scanners')!r}); secret-only or unknown coverage is not a vulnerability scan")
    try:
        with open(archive, 'rb') as fh:
            digest = hashlib.file_digest(fh, 'sha256').hexdigest()
    except OSError as exc:
        return problems + [f'the archive cannot be read ({exc})']
    if evidence.get('archive_sha256') != digest:
        problems.append('the scan evidence belongs to another archive')
    report_digest = evidence.get('report_sha256')
    if not isinstance(report_digest, str) or not re.fullmatch(r'[0-9a-f]{64}', report_digest):
        problems.append('the scan evidence does not bind the report bytes (report_sha256)')
    elif report_digest != hashlib.sha256(report_bytes).hexdigest():
        problems.append('the report is not the one this scan produced (report_sha256 differs): changed, trimmed or paired with another scan')
    version = (report.get('Trivy') or {}).get('Version')
    if not isinstance(version, str) or not version or evidence.get('trivy_version') != version:
        problems.append('the scan evidence and the report name different Trivy versions')
    db = evidence.get('db')
    try:
        if not isinstance(db, dict):
            raise ValueError('no database metadata')
        updated = datetime.datetime.fromisoformat(str(db['UpdatedAt']).replace('Z', '+00:00')).date()
        datetime.datetime.fromisoformat(str(db['DownloadedAt']).replace('Z', '+00:00'))
        if not db.get('Version'):
            raise ValueError('no database version')
        if (today - updated).days > 14:
            problems.append(f'the vulnerability database is from {updated}, older than 14 days')
        elif (updated - today).days > 1:
            problems.append(f'the vulnerability database date {updated} is in the future')
    except (KeyError, ValueError, TypeError) as exc:
        problems.append(f'the scan evidence has no valid vulnerability database metadata ({exc})')
    return problems


def identity_problems(report, archive, payload=True):
    """Evidence that Trivy really processed THIS archive's layers. Required for EVERY report, with or without
    results; the package-free payload proof is added only for a report without results (``payload``)."""
    if archive is None:
        return ['no --image-archive binding the report to the scanned image']
    try:
        image_id, diff_ids = archive_identity(archive)
    except ValueError as exc:
        return [str(exc)]
    meta = report.get('Metadata')
    if not isinstance(meta, dict):
        return ['the report has no Metadata']
    problems = []
    if meta.get('ImageID') != image_id:
        problems.append('Metadata.ImageID is not the image configuration digest of the scanned archive')
    if meta.get('DiffIDs') != diff_ids:
        problems.append('Metadata.DiffIDs are not the layers of the scanned archive')
    layers = meta.get('Layers')
    if not isinstance(layers, list) or [l.get('DiffID') if isinstance(l, dict) else None for l in layers] != diff_ids:
        problems.append('Metadata.Layers are not the layers of the scanned archive')
    rootfs = ((meta.get('ImageConfig') or {}).get('rootfs') or {}).get('diff_ids') if isinstance(meta.get('ImageConfig'), dict) else None
    if rootfs != diff_ids:
        problems.append('Metadata.ImageConfig.rootfs does not match the scanned archive')
    if not isinstance(meta.get('Size'), int) or isinstance(meta.get('Size'), bool) or meta['Size'] <= 0:
        problems.append('Metadata.Size is not positive')
    if not isinstance((report.get('Trivy') or {}).get('Version'), str) or not report['Trivy']['Version']:
        problems.append('the report names no Trivy version')
    if payload:
        problems += payload_problems(archive)
    return problems


def report_problems(report, archive=None, components=()):
    """A report is evidence of a scan only if it names the scanned artifact and every result names the
    scanned target and its class. An empty entry, such as ``{"Results": [{}]}``, is not a scan."""
    problems = []
    module = module_content(archive) if components and archive is not None else None
    if module:
        problems += module_problems(report, archive, module, components)
    if report.get('ArtifactType') != 'container_image':
        problems.append('ArtifactType is not container_image')
    if not isinstance(report.get('ArtifactName'), str) or not report['ArtifactName'].strip():
        problems.append('ArtifactName is missing')
    artifact_id = report.get('ArtifactID')
    if not isinstance(artifact_id, str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', artifact_id):
        problems.append('ArtifactID is missing or not a sha256 digest')
    results = report.get('Results')
    if results:    # results do not excuse the identity: a foreign report must not pass because it names some target
        problems += [f'the report is not of the scanned archive: {p}' for p in identity_problems(report, archive, payload=False)]
    if 'Results' not in report or results is None or results == []:
        # a payload without any detectable package: acceptable only with the proven archive identity
        found = identity_problems(report, archive, payload=not module)    # a module's payload is checked above
        problems += [f'the report contains no scanned target: {p}' for p in found]
        return problems
    if not isinstance(results, list):
        problems.append('the report contains no scanned target')
        return problems
    for index, result in enumerate(results):
        if not isinstance(result, dict) or not isinstance(result.get('Target'), str) or not result['Target'].strip() \
                or not isinstance(result.get('Class'), str) or not result['Class'].strip():
            problems.append(f'result {index} names no scanned target and class')
            continue
        vulnerabilities = result.get('Vulnerabilities')
        if vulnerabilities is not None and not (
                isinstance(vulnerabilities, list)
                and all(isinstance(v, dict) and v.get('VulnerabilityID') and v.get('Severity') for v in vulnerabilities)):
            problems.append(f"result {index} ({result['Target']}) has malformed vulnerabilities")
    return problems


def evaluate(report, policy, exceptions):
    blocking, scanned = [], 0
    if not report.get('Results'):
        scanned = 1    # accepted by report_problems only with the archive-bound image identity
    for result in report.get('Results') or []:
        if not isinstance(result, dict) or not result.get('Target') or not result.get('Class'):
            continue
        scanned += 1
        for vuln in result.get('Vulnerabilities') or []:
            if vuln.get('Severity') not in policy['fail_severities']:
                continue
            if policy.get('ignore_unfixed', True) and not vuln.get('FixedVersion'):
                continue
            key = (vuln['VulnerabilityID'], vuln.get('PkgName'))
            if key in exceptions or (vuln['VulnerabilityID'], None) in exceptions:
                continue
            blocking.append(f"{vuln['VulnerabilityID']} {vuln.get('Severity')} {vuln.get('PkgName')} {vuln.get('InstalledVersion')} -> {vuln.get('FixedVersion')} ({result.get('Target')})")
    return blocking, scanned


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--policy', required=True)
    ap.add_argument('--today', help='ISO date (tests)')
    ap.add_argument('--image-archive', action='append', default=[],
                    help='docker-archive that was scanned; repeat once per report, in the same order')
    ap.add_argument('--scan-evidence', action='append', default=[],
                    help='evidence written by scan-image; repeat once per report, in the same order')
    ap.add_argument('reports', nargs='+')
    a = ap.parse_args(argv)
    today = datetime.date.fromisoformat(a.today) if a.today else datetime.date.today()
    policy, exceptions, errors = load_policy(a.policy, today)
    if a.image_archive and len(a.image_archive) != len(a.reports):
        print('BLOCK --image-archive must be given once per report'); return 1
    if not a.image_archive or len(a.scan_evidence) != len(a.reports):
        print('BLOCK every report needs its --image-archive and its --scan-evidence'); return 1
    seen = {}
    for path, archive, evidence in zip(a.reports, a.image_archive, a.scan_evidence):
        try:
            report_bytes = open(path, 'rb').read()
            report = json.loads(report_bytes)
        except (OSError, ValueError) as exc:
            errors.append(f'{path}: report unreadable ({exc})'); continue
        if not isinstance(report, dict) or report.get('SchemaVersion') is None:
            errors.append(f'{path}: not a Trivy report'); continue
        problems = report_problems(report, archive, policy['_components']) + evidence_problems(evidence, report, report_bytes, archive, today)
        if problems:
            errors += [f'{path}: invalid scan evidence: {p}' for p in problems]
            continue
        identity = report['ArtifactID']
        if identity in seen:
            errors.append(f'{path}: scans the same image as {seen[identity]}; every report must be a different image')
        seen[identity] = path
        if not errors or 'policy:' not in ''.join(errors):
            blocking, scanned = evaluate(report, policy, exceptions)
            if not scanned:
                errors.append(f'{path}: the report contains no scanned target')
            errors += [f'{path}: {line}' for line in blocking]
    for line in errors: print('BLOCK ' + line)
    if not errors: print('OK scan policy: no blocking finding in %d report(s)' % len(a.reports))
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
