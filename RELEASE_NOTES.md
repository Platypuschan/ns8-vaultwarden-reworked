# 0.2.0 – Stable

Erste stabile Version der 0.2-Reihe. Das Modul entspricht funktional 0.2.0-rc.4; die Änderungen der Release Candidates stehen darunter.

- Vaultwarden 1.38.0 auf Alpine. Gegenüber 0.1.6 entfallen die Anwendungsgeräte (Geräteschnittstelle, Einzelwiderruf).
- Benötigt `idp-reworked` 0.2.0-rc.1 oder neuer; den IdP zuerst aktualisieren.
- Bestehende Instanzen behalten ihre Daten.

# 0.2.0-rc.4 – Scan-Gate, libargon2 aus Debian 13, Widerrufsstatus

- Die gebündelte `libargon2.so.1` stammt jetzt aus Debian 13 (glibc ab 2.34) statt Debian 11 und liegt zusammen mit den Debian-Paketangaben im Image, damit der Scanner sie als Paket prüft.
- Der Widerrufsstatus (`get-configuration` → `revocation`) zeigt `stale_after_seconds`, `seconds_since_last_success` und `enforcement_guaranteed`. Solange Widerrufsläufe scheitern, ist kein zeitlich begrenzter Gruppenwiderruf zugesichert (siehe `docs/INSTALL-IDP.md`).
- Unter SSO_ONLY wird die Standard-Seite `/recover-2fa` abgewiesen; der unterstützte Weg ist die Operator-Aktion `manage-user` mit `remove-2fa`.
- Veröffentlichung nur noch nach Trivy-Richtlinie (behebbare HIGH/CRITICAL sperren); vorhandene Versions-Tags werden nicht überschrieben. Herkunft von Server-Quellstand, Basisimage, Web-Vault und Runtime-Cache wird geprüft.

# 0.2.0-rc.3 – Alpine-Runtime, UI-Abhängigkeiten

- Der Vaultwarden-Server läuft auf dem Alpine-Image (musl-Build der unveränderten Patches) statt auf Debian, plus aktuelle Alpine-Sicherheitsupdates. Die Datenbank (SQLite) und alle Einstellungen bleiben unverändert.
- UI: `tar` 8.2.1 und `semver` 7.8.6 (Sicherheitsmeldungen der Build-Abhängigkeiten).

# 0.2.0-rc.2 – Vaultwarden 1.38.0

- Server auf Vaultwarden 1.38.0 (Quellstand d9c15a5, Basisimage mit Web-Vault 1.38.0, Rust 1.100.1); API-Key-Sperre und native NS8-Adminseiten auf den neuen Stand übertragen.
- UI-Abhängigkeiten (`@carbon/icons-vue`, `axios`).
- Trivy-Analyse (Code scanning) für Server- und Modul-Image in der Prerelease-Pipeline.

# 0.2.0-rc.1 – Neuaufbau: nur benötigte Funktionen

- **Entfallen:** Anwendungsgeräte (Geräteschnittstelle `/identity/ns8/devices`, Einzelwiderruf, Session-Generation samt Datenbankmigration, `app_devices_url`, `NS8_DEVICE_API_SECRET`, zugehörige CI-Jobs und Tests). Der Server trägt nur noch zwei Änderungen am Upstream-Stand: die API-Key-Sperre im SSO-only-Modus und die nativen NS8-Adminseiten.
- **Bleibt:** Client-Gruppenregel, Widerruf-Timer, Guardian-Anbindung, Backup/Restore, angemeldete Geräte bleiben vom IdP-Sitzungsende unabhängig.
- **Update:** Bestehende Instanzen behalten ihre Daten; die frühere Tabelle `ns8_device_revocations` bleibt ungenutzt in der Datenbank. Benötigt IdP 0.2.0-rc.1 oder neuer.
- Altstand als Tag `legacy-0.1.7-rc.2`.

# Vorbereitung 0.1.7-rc.2 – Geräteübersicht und Einzelwiderruf

Noch kein veröffentlichtes Release und keine Rolloutfreigabe. Benötigt den passenden IdP-Build mit Anwendungsgeräte-Unterstützung (Vorbereitung 0.1.4-rc.6); der geprüfte unveränderliche Testkandidat ist in IDP_IMAGE gepinnt. Die frühere Mindestangabe IdP rc.4 reicht für diese Erweiterung nicht.

- Vaultwarden meldet registrierte Geräte über eine eng begrenzte serverseitige Schnittstelle an die native IdP-Kontoseite **Anwendungsgeräte**. Anmeldung und letzte bekannte Aktivität bleiben von den Keycloak-SSO-Sitzungen getrennt; die MFA-Policy wird nicht verändert.
- Ein Gerät lässt sich gezielt widerrufen, ohne andere Geräte oder die IdP-Sitzung abzumelden. Alte Zugriffs-/Refresh-Tokens bleiben auch nach Neustart und erneuter Anmeldung mit derselben Gerätekennung ungültig. Überlappende Refresh-Vorgänge dürfen widerrufene Sitzungen nicht wiederherstellen.
- Nur WebSocket-Verbindungen des betroffenen Geräts werden beendet. Externe Push-Relays bleiben in der verwalteten Konfiguration deaktiviert; ein nicht unterstützter Override verweigert den Einzelwiderruf vor Datenänderung.
- Anzeigenamen sind Unicode-sicher begrenzt; Gerätekennungen werden nicht verändert. Bestehende Geräteanmeldungen bleiben beim Update grundsätzlich erhalten.
- Bestehende Worker-Zugangsdatenverwaltung und administrative NS8-Zugänge bleiben unverändert. Neue Runtime basiert weiter auf Vaultwarden 1.37.5 und dem vorhandenen gesperrten API-Key-Gerätelogin im SSO-only-Modus.

Prüfstand: lokale Units/Syntax, echter locked Runtimebuild, Geräteberechtigung/Altbestand-Upgrade, gezielter Widerruf, Neustart, Wiederanmeldung, deterministische Refresh-Races und WebSocket-Isolation erfolgreich. Der kombinierte native IdP-/PostgreSQL-/TLS-/Vaultwarden-Browsertest besteht auch gegen die veröffentlichten unveränderlichen Runtimekandidaten. Vollständige Hosted-/NS8-Abnahme bleibt separat; keine physische Android- oder vollständige Restore-Abnahme behauptet.

Bei später freigegebener Aktualisierung zuerst IdP, danach die vorhandene Vaultwarden-Instanz aktualisieren. Offline-Tresorkopien können nicht serverseitig gelöscht werden. Geräteeinträge zeigen bekannte Anmeldungen, keine garantierte Live-Präsenz.
