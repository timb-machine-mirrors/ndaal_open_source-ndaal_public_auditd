# Ansible-Rolle für Auditd

Diese Rolle installiert und konfiguriert [Auditd](https://linux.die.net/man/8/auditd) auf Debian-, SUSE- und RHEL-Systemen. Sie implementiert Sicherheits-Best-Practices und konfiguriert die neuesten Auditd-Regeln aus dem [ndaal Best-Practices-Repository](https://gitlab.com/ndaal_open_source/ndaal_public_auditd/-/raw/main/dataset/audit_best_practices.rules).

## Auditd (Audit-Daemon)

Auditd ist ein Linux-basiertes Software-Dienstprogramm, das umfassende System-Audit- und Überwachungsfunktionen bietet. Es protokolliert verschiedene Systemereignisse, darunter:
- Dateizugriff und -änderungen
- Prozessausführung
- Benutzerauthentifizierung (Login/Logout)
- Systemkonfigurationsänderungen
- Sicherheitsrelevante Ereignisse
- Systemaufrufe

Die Protokolle können für Sicherheitsüberwachung, Compliance-Auditing und Vorfalluntersuchung verwendet werden.

## Funktionen

- Betriebssystemfamilien-spezifische Installation (Debian, RHEL, SUSE)
- Umfassende Auditd-Konfigurationsverwaltung
- Automatische Bereitstellung von Audit-Regeln
- Syslog-Weiterleitungsunterstützung
- Konfigurationssicherung
- Systemd-Dienstverwaltung
- Grub-Konfiguration für Kernel-Audit-Parameter

## Konfiguration

### Audit-Regeln
Standardmäßig ruft die Rolle die neuesten Best-Practice-Audit-Regeln aus dem [ndaal-Repository](https://gitlab.com/ndaal_open_source/ndaal_public_auditd/-/raw/main/dataset/audit_best_practices.rules) ab.

Um benutzerdefinierte Regeln zu verwenden, ändern Sie die Variable `auditd_rules` in Ihrem Playbook oder in `vars/main.yml`.

### Hauptkonfigurationsoptionen

Wichtige Variablen, die konfiguriert werden können (Standardwerte werden angezeigt):

```yaml
auditd_log_file: "/var/log/audit/audit.log"
auditd_log_format: "RAW"
auditd_max_log_file: 8
auditd_max_log_file_action: "keep_logs"
auditd_space_left_action: "syslog"
auditd_admin_space_left_action: "suspend"
auditd_disk_full_action: "suspend"
```

Siehe `defaults/main/auditd.yml` für alle verfügbaren Optionen.

## Beispiel-Playbook

Grundlegende Verwendung:
```yaml
- hosts: servers
  become: true
  roles:
    - install_auditd
```

Mit benutzerdefinierter Konfiguration:
```yaml
- hosts: servers
  become: true
  vars:
    auditd_max_log_file: 16
    auditd_space_left_action: "email"
  roles:
    - install_auditd
```

## Anforderungen

- Ansible 2.9 oder höher
- Root/Sudo-Zugriff auf Zielmaschinen
- Unterstützte Betriebssysteme: Debian 11.x, SLES 15.x, RHEL 8.x

## Tests

Die Rolle enthält:
- Molecule-Tests für automatisierte Tests
- Umfassende Playbook-Tests (test.yml)
- Idempotenz-Tests

## Roadmap

- Unterstützung für weitere Linux-Distributionen
- Erweiterte Anpassung der Audit-Regeln
- Integration mit SIEM-Systemen
- Leistungsoptimierungsoptionen
- Container-spezifische Audit-Konfigurationen
