# Guardian authentication protection

## English

This module enforces SSO-only. Password authentication happens at the configured
IdP, not in the NS8 `prepare()` or `configure-module` actions. Configure the
optional Guardian event listener in that IdP module. Vaultwarden does not emit a
second event for the same IdP login and does not receive a Guardian source token.
No additional login proxy, LAPI credential or new dependency is introduced here.

The native read-only `get-auth-protection` action reports the configured IdP and
asks its `get-guardian-status` action for the **registration/configuration** state.
It checks the actual saved `SSO_ENABLED`/`SSO_ONLY` environment before associating
the module with IdP detection. It never submits a login or provisions a source.

- `idp_adapter_state`: `enabled`, `disabled`, or `unknown`. A missing/older IdP
  action, denied read permission, malformed reply or unavailable IdP is `unknown`.
- `local_event_producer` is false: there is deliberately no duplicate producer.
- `coverage_verified` is false: registration alone does not establish a working
  auth hook, correct proxy IP attribution, a CrowdSec decision, or packet drop.
- Only allowlisted status fields are returned. Source/admin/OIDC tokens and raw
  task errors are never copied to the result.

An unavailable Guardian integration never prevents ordinary Vaultwarden login.
The existing Guardian HTTP-login fallback is not disabled by source registration.
General HTTP attack detection remains independent. HTTP 400 is not a reliable
credential-failure signal: invalid refresh tokens and normal auth-flow errors can
also return 400. A future adapter for Vaultwarden-specific credential/MFA checks
requires typed runtime events and real positive/negative controls, not a generic
Python callback in module configuration or a blanket error-log parser.

Use the native `get-auth-protection` action of the existing Vaultwarden instance
through the cluster API with an empty JSON object as input. This is a status read,
not an installation or enrollment command. No source token is required by this
action.

## Deutsch

Vaultwarden bleibt SSO-only: Die Passwortprüfung findet im konfigurierten IdP
statt. Dort wird der optionale Guardian-Ereignisadapter eingerichtet. Dieses Modul
meldet denselben Versuch nicht nochmals und erhält keinen Guardian-Quelltoken.

Die neue native Leseaktion `get-auth-protection` zeigt die IdP-Zuordnung und fragt
dessen Registrierungsstatus ab. Sie prüft zuvor die gespeicherten SSO-only-Werte.
`enabled` bedeutet ausschließlich eingerichtet, nicht Ende-zu-Ende abgenommen.
Bei älterem IdP, fehlender Berechtigung oder Fehlern lautet der Zustand `unknown`;
die normale Anmeldung wird dadurch nicht blockiert. Geheimnisse und rohe
Fehlermeldungen werden nicht ausgegeben.

Der bisherige HTTP-Login-Fallback von Guardian bleibt erhalten. Weder jeder
HTTP-400-Fehler noch eine NS8-Konfigurationsaktion ist ein verlässliches
Passwortfehler-Ereignis. Zusätzliche Vaultwarden-eigene Ereignisse benötigen einen
gezielt geprüften Runtime-Hook; ein solcher Hook wird hier bewusst nicht simuliert.
