# Application-device sessions in the IdP account console

## Scope

Show Vaultwarden's registered app devices separately from Keycloak SSO sessions,
with the last known server-recorded device activity and an explicit
single-device revocation action. The timestamp is updated by login, token
refresh, and some device/push-management writes; it is not an exact sync time.
Do not prolong SSO sessions, change MFA policy,
or represent stored device metadata as a live presence signal. Offline vault
copies cannot be remotely revoked.

## Identity and trust boundary

The account-console request is authenticated by Keycloak. The resource derives
the realm issuer and immutable user subject itself; neither is accepted from a
browser request. The runtime resolves the exact existing Vaultwarden SSO link
`issuer + '/' + subject`, never email or display name.

The consuming module registers an optional `app_devices_url` through the
existing caller-owned `register-client` action. The only allowed path is
`/identity/ns8/devices`, over HTTPS on an exact registered callback origin, with
no URL credentials, nonstandard port, query or fragment. Both registration and
the request-time proxy must validate it. Missing configuration means no bridge;
`null` unregisters it. Existing unrelated client attributes and custom account
themes are preserved.

The narrow bridge credential is the lowercase hexadecimal HMAC-SHA256 of
`ns8-app-devices-v1`, keyed by the OIDC client secret. This derivation prevents
the bridge credential from disclosing the primary client secret; it is not an
admin token and authorizes no vault-content or general administration API.
Keycloak derives it server-side; Vaultwarden receives it through its private
managed environment. No administrative, OIDC-client or Vaultwarden-user
credential reaches account-page JavaScript. HTTPS certificate verification and
redirect refusal are mandatory; raw backend errors and arbitrary response
fields must not cross the account boundary.

## Bridge contract

`POST /identity/ns8/devices`, authenticated solely with `X-NS8-Devices`:

- List body: `issuer`, `subject`, `operation: "list"`.
- Revoke body: the same identity, `operation: "revoke"`, `device_id`.
- List response: `devices`, each with `id`, `name`, `type`, `createdAt`,
  `lastActiveAt`, and `status: "registered"`.
- Successful revoke response: `revoked: true`, `device_id`.
- Missing/foreign device: 404; no email fallback and no account-wide deauth.

List only successfully authenticated device records, not incomplete login
attempts. Device names/types are client-supplied labels, not hardware identity.
A browser session and native app on the same tablet may remain separate entries.

## Revocation correctness

Single-device revocation must reject that device's existing access and refresh
tokens without resetting the user's security stamp or terminating other devices.
Tests must also cover in-flight refresh/device saves and later re-login using
the same device ID, so stale state cannot resurrect a revoked generation.
Existing generic logout-notification methods must not be mistaken for a targeted
logout: their device argument can designate an excluded/acting device.

## Supported notification configuration

The managed module enforces `PUSH_ENABLED=false`. Device revocation closes only
the target device's authenticated WebSocket connections. If an operator overrides
the managed configuration to enable an external push relay, single-device
revocation refuses with HTTP503 before changing any device record. Supporting
external relays requires durable targeted unenrollment/retry and registration-race
coverage; neither is implied by deleting a local device. There is no account-wide
push logout fallback.

## Rollout boundary

Implement and verify both runtimes before updating a user installation. Update
IdP first, then Vaultwarden so its existing prepare/update hook registers the
endpoint and projects the scoped credential. Keep release publication, module
update and feature acceptance explicit and separate. Existing third-party
account themes are not automatically overwritten; those need their own menu
integration or deliberate selection of the NS8 account theme.

## Verification

Require real locked runtime builds, negative authorization/ownership cases,
two-device access and refresh tests, race/re-login regressions, and the actual
Keycloak account-console menu/context in a native browser. A synthetic bridge
backend or local password login fixture alone does not establish combined
OIDC/mobile acceptance. Runtime cache recipe, immutable image reference and bare
module default must match a verified artifact; do not relabel an old cache.
