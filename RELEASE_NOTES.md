# Vorbereitung 0.1.7-rc.2 – Geräteübersicht und Einzelwiderruf

Noch kein veröffentlichtes Release und keine Rolloutfreigabe. Benötigt den passenden IdP-Build mit Anwendungsgeräte-Unterstützung (Vorbereitung 0.1.4-rc.6); der geprüfte unveränderliche Testkandidat ist in IDP_IMAGE gepinnt. Die frühere Mindestangabe IdP rc.4 reicht für diese Erweiterung nicht.

- Vaultwarden meldet registrierte Geräte über eine eng begrenzte serverseitige Schnittstelle an die native IdP-Kontoseite **Anwendungsgeräte**. Anmeldung und letzte bekannte Aktivität bleiben von den Keycloak-SSO-Sitzungen getrennt; die MFA-Policy wird nicht verändert.
- Ein Gerät lässt sich gezielt widerrufen, ohne andere Geräte oder die IdP-Sitzung abzumelden. Alte Zugriffs-/Refresh-Tokens bleiben auch nach Neustart und erneuter Anmeldung mit derselben Gerätekennung ungültig. Überlappende Refresh-Vorgänge dürfen widerrufene Sitzungen nicht wiederherstellen.
- Nur WebSocket-Verbindungen des betroffenen Geräts werden beendet. Externe Push-Relays bleiben in der verwalteten Konfiguration deaktiviert; ein nicht unterstützter Override verweigert den Einzelwiderruf vor Datenänderung.
- Anzeigenamen sind Unicode-sicher begrenzt; Gerätekennungen werden nicht verändert. Bestehende Geräteanmeldungen bleiben beim Update grundsätzlich erhalten.
- Bestehende Worker-Zugangsdatenverwaltung und administrative NS8-Zugänge bleiben unverändert. Neue Runtime basiert weiter auf Vaultwarden 1.37.5 und dem vorhandenen gesperrten API-Key-Gerätelogin im SSO-only-Modus.

Prüfstand: lokale Units/Syntax, echter locked Runtimebuild, Geräteberechtigung/Altbestand-Upgrade, gezielter Widerruf, Neustart, Wiederanmeldung, deterministische Refresh-Races und WebSocket-Isolation erfolgreich. Der kombinierte native IdP-/PostgreSQL-/TLS-/Vaultwarden-Browsertest besteht auch gegen die veröffentlichten unveränderlichen Runtimekandidaten. Vollständige Hosted-/NS8-Abnahme bleibt separat; keine physische Android- oder vollständige Restore-Abnahme behauptet.

Bei später freigegebener Aktualisierung zuerst IdP, danach die vorhandene Vaultwarden-Instanz aktualisieren. Offline-Tresorkopien können nicht serverseitig gelöscht werden. Geräteeinträge zeigen bekannte Anmeldungen, keine garantierte Live-Präsenz.
