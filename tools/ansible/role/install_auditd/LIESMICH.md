# Ansible-Rolle für Auditd

Diese Rolle installiert und konfiguriert [Auditd](https://linux.die.net/man/8/auditd) auf Debian-, SUSE- und RHEL-Systemen. Zusätzlich werden die neuesten [ndaal auditd-Regeln](https://gitlab.com/ndaal_open_source/ndaal_public_auditd/-/raw/main/dataset/audit_best_practices.rules) konfiguriert.

## Auditd (Audit-Daemon)

Auditd ist ein Linux-basiertes Software-Dienstprogramm, das Audit- und Überwachungsfunktionen für Systemaktivitäten bereitstellt. Es protokolliert Ereignisse wie Dateizugriffe, Prozessausführungen, Benutzeranmeldungen/-abmeldungen und Konfigurationsänderungen. Benutzerdefinierte Regeln können ebenfalls für die Überwachung und Aufzeichnung von Protokollen definiert werden, um die Sicherheit, Compliance und Vorfalluntersuchung zu unterstützen.

## Audit-Regeln

Die neuesten Best-Practice-Audit-Regeln von ndaal werden von dieser Rolle aus dem [ndaal public auditd repository](https://gitlab.com/ndaal_open_source/ndaal_public_auditd/-/raw/main/dataset/audit_best_practices.rules) abgerufen.

Die Referenzvariable `auditd_rules` kann in der Datei `/var/main.yml` angepasst werden, um auf eine andere Regeldatei zu verweisen.

## Beispiel-Playbook

Für das Standardverhalten der Rolle (d.h. Installation und Konfiguration von auditd mit den neuesten Regeln) verwenden Sie sie wie folgt in Ansible-Playbooks:

```yaml
- hosts: linux
  become: true
  become_method: sudo
  roles:
    - Ansible_Role_Auditd
```

## Anforderungen

Diese Rolle hat keine Anforderungen und/oder Abhängigkeiten.

## Tests

Umfassende Tests sind in der Datei `tests/test.yml` enthalten. Diese Tests überprüfen:

- Installation des Auditd-Pakets
- Service-Status (läuft und aktiviert)
- Vorhandensein der Audit-Regeldatei
- Korrekte Ladung der Audit-Regeln

Molecule-Tests werden auch bereitgestellt, um die Rolle gegen die folgenden Plattformen zu testen:

- Debian 11, 12, 13
- AlmaLinux 8, 9, 10 (für RHEL-Kompatibilität)

## Unterstützte Plattformen

Diese Rolle wurde auf den folgenden Betriebssystemen getestet und funktioniert bekanntermaßen:

- **Debian**
  - 11 (Bullseye)
  - 12 (Bookworm)
  - 13 (Trixie)
- **Enterprise Linux (RHEL-basiert)**:
  - 7
  - 8
  - 9
  - 10
- **SUSE**:
  - SLES 15

## Mitwirkung

Jeder Beitrag zur Verbesserung der Rolle ist willkommen.

- [Raphael Habereder](Raphael.Habereder@bamf.bund.de)
- [Pierre Gronau](pierre.gronau@ndaal.eu) / ndaal Gesellschaft für Sicherheit in der Informationstechnik mbH & Co KG in Köln
- [Ayesha Shafqat](ayesha.shafqat@ndaal.eu) / ndaal Gesellschaft für Sicherheit in der Informationstechnik mbH & Co KG in Köln
