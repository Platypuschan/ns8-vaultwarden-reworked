#!/usr/bin/env python3
"""Binding scan policy: decide from Trivy JSON reports whether an image may be promoted.

    scan_policy.py --policy .github/trivy-policy.json REPORT.json [REPORT.json ...]

A finding blocks when its severity is in ``fail_severities``, it has a fix (``ignore_unfixed``)
and no valid exception covers it. An exception needs ``id``, ``reason`` and ``expires`` (a date);
it never covers a finding after it expires, and a malformed exception makes the whole policy invalid.
An empty or unreadable report, one that does not name the scanned artifact, or one without any scanned
target (an empty result entry is not a target), fails; two reports of the same image count once and fail: "no findings" must
mean "scanned", not "not scanned". Exit status 0 only when every report passes.

A payload image without any detectable package (the scratch NS8 module: only files) legitimately yields
a Trivy report WITHOUT results. That is accepted for a report only when ``--image-archive`` binds it to the
docker-archive that was scanned: the report's ImageID must be the sha256 of that archive's image
configuration, its DiffIDs / Layers / rootfs must equal the archive's layers, and Metadata.Size must be
positive. No other report without results passes, and ``Results: [{}]`` never does.
"""
import argparse
import datetime
import json
import hashlib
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


def identity_problems(report, archive):
    """Evidence that Trivy really processed THIS archive's layers, for a report without results."""
    if archive is None:
        return ['no result and no --image-archive binding it to the scanned image']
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
    return problems


def report_problems(report, archive=None):
    """A report is evidence of a scan only if it names the scanned artifact and every result names the
    scanned target and its class. An empty entry, such as ``{"Results": [{}]}``, is not a scan."""
    problems = []
    if report.get('ArtifactType') != 'container_image':
        problems.append('ArtifactType is not container_image')
    if not isinstance(report.get('ArtifactName'), str) or not report['ArtifactName'].strip():
        problems.append('ArtifactName is missing')
    artifact_id = report.get('ArtifactID')
    if not isinstance(artifact_id, str) or not re.fullmatch(r'sha256:[0-9a-f]{64}', artifact_id):
        problems.append('ArtifactID is missing or not a sha256 digest')
    results = report.get('Results')
    if 'Results' not in report or results is None or results == []:
        # a payload without any detectable package: acceptable only with the proven archive identity
        found = identity_problems(report, archive)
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
    ap.add_argument('reports', nargs='+')
    a = ap.parse_args(argv)
    today = datetime.date.fromisoformat(a.today) if a.today else datetime.date.today()
    policy, exceptions, errors = load_policy(a.policy, today)
    if a.image_archive and len(a.image_archive) != len(a.reports):
        print('BLOCK --image-archive must be given once per report'); return 1
    archives = a.image_archive or [None] * len(a.reports)
    seen = {}
    for path, archive in zip(a.reports, archives):
        try:
            report = json.load(open(path))
        except (OSError, ValueError) as exc:
            errors.append(f'{path}: report unreadable ({exc})'); continue
        if not isinstance(report, dict) or report.get('SchemaVersion') is None:
            errors.append(f'{path}: not a Trivy report'); continue
        problems = report_problems(report, archive)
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
