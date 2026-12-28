# 0007: Server source, base image, web vault and cache provenance belong together

Status: implemented on `fix/production-versions-provenance` (not released; metadata and CI only, the runtime recipe and its pinned digest are unchanged).

`prototype/vaultwarden/Containerfile` compiles the server from a pinned upstream commit and copies the
binary over the server of `docker.io/vaultwarden/server:X-alpine`, which brings the web vault. Renovate
tracks only the base image. A base image update alone therefore never upgraded the server, but looked like
a server upgrade.

- `.github/scripts/verify_runtime_coherence.py` compares what the recipe says with what exists: base tag,
  `VW_VERSION`, labels and the fetched commit; the upstream tag of that commit; the patch (`git apply --check`);
  the Rust channel of the source against the builder image; `vault_version` of the source against the
  `Web-Vault` the base image reports (`/vaultwarden --version`); and `runtime-cache.json` (recipe equals the
  recipe of this tree and of `source_commit`, which must be a commit of this repository).
  Each failure names the two values that disagree.
- It runs in `prototype.yml` (every push) and in `runtime-cache.yml` before a rebuilt runtime is published.
- Renovate PRs for the base image carry the label `vaultwarden-server-coordinated-update`, are not merged
  automatically and say that commit, `VW_VERSION`, labels and patch must be updated with them.
- `runtime-cache.json` recorded `source_commit` from `$GITHUB_SHA`, which is not the commit that was checked
  out when the run was started through `workflow_dispatch`. It now records `git rev-parse HEAD`. The value of
  the published cache (`5ac4810…`) is not a commit of this repository; the build log shows `7f07d6f…`, whose
  recipe hash is exactly the cached `runtime-15e7126cceb50c61`. The file now says `7f07d6f…`.

A real runtime change (new commit/base) still needs the locked build, the protocol tests against the pinned IdP and
the admin bridge tests; this change does not alter the runtime and does not claim a new release.
