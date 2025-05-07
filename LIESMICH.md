# Linux Audit Daemon (Auditd) Best Practices und Deployment

Dieses Repository bietet umfassende Best Practices für die Konfiguration und Bereitstellung des Linux Audit Daemon (Auditd), einschließlich eines umfangreichen Satzes sicherheitsorientierter Audit-Regeln und einer Ansible-Rolle für die automatisierte Bereitstellung.

## Übersicht

Auditd ist ein leistungsfähiges Linux-Auditing-System, das umfassende System-Überwachungs- und Protokollierungsfunktionen bietet. Es wurde entwickelt, um sicherheitsrelevante Ereignisse zu verfolgen und ist essentiell für:

- Sicherheitsüberwachung und Bedrohungserkennung
- Compliance-Auditing (PCI-DSS, NISPOM, FISMA, STIG)
- Vorfallsuntersuchung und Forensik
- Systemverhaltensanalyse

### Hauptfunktionen

- Überwachung von Dateizugriffen und -änderungen
- Prozessausführungsüberwachung
- Benutzerauthentifizierungsprotokollierung
- Erkennung von Systemkonfigurationsänderungen
- Aufzeichnung sicherheitsrelevanter Ereignisse
- System-Call-Auditing

## Best Practices für Audit-Regeln

Unsere umfassenden Audit-Regeln (`/ndaal/audit_best_practices.rules`) sind darauf ausgelegt, verschiedene Sicherheitsstandards und Best Practices zu erfüllen, darunter:

- PCI DSS Compliance-Anforderungen
- NISPOM Compliance-Richtlinien
- STIG Sicherheitsrichtlinien
- Branchen-Best-Practices aus verschiedenen Quellen

### Abgedeckte Hauptbereiche

1. **Systemzugriffsüberwachung**
   - Benutzerauthentifizierungsereignisse
   - Versuche zur Rechteerweiterung
   - Zugriff auf sensible Dateien

2. **Dateisystem-Auditing**
   - Änderungen an Systembinärdateien
   - Änderungen an Konfigurationsdateien
   - Zugriff auf sensible Verzeichnisse

3. **Sicherheitsereignisse**
   - System-Call-Überwachung
   - Berechtigungsänderungen
   - Sicherheitsrelevante Befehle

4. **Systemkonfiguration**
   - Änderungen an der Audit-Konfiguration
   - Systemzeitänderungen
   - Netzwerkkonfigurationsänderungen

## Installationsmethoden

### Manuelle Installation

1. **Auditd installieren**:
   ```bash
   # Debian/Ubuntu
   sudo apt-get install auditd audispd-plugins

   # RHEL/CentOS
   sudo yum install audit audit-libs

   # SUSE
   sudo zypper install audit
   ```

2. **Audit-Regeln konfigurieren**:
   ```bash
   # Backup der bestehenden Regeln
   sudo cp /etc/audit/rules.d/audit.rules /etc/audit/rules.d/audit.rules.bak

   # Kopieren unserer Best-Practice-Regeln
   sudo cp ndaal/audit_best_practices.rules /etc/audit/rules.d/audit.rules

   # Auditd neustarten
   sudo service auditd restart
   ```

3. **Installation überprüfen**:
   ```bash
   sudo auditctl -l    # Alle Regeln auflisten
   sudo auditctl -s    # Status prüfen
   ```

### Automatisierte Bereitstellung (Ansible)

Unsere Ansible-Rolle (`/tools/ansible/role/install_auditd`) bietet eine automatisierte Bereitstellung mit folgenden Funktionen:

- Betriebssystemspezifische Installation (Debian, RHEL, SUSE)
- Umfassende Auditd-Konfigurationsverwaltung
- Automatische Bereitstellung von Audit-Regeln
- Syslog-Forwarding-Unterstützung
- Konfigurationssicherung
- Systemd-Service-Management
- Grub-Konfiguration für Kernel-Audit-Parameter

## Konfiguration

### Audit-Regeln
Standardmäßig ruft die Rolle die neuesten Best-Practice-Audit-Regeln aus dem [ndaal-Repository](https://gitlab.com/ndaal_open_source/ndaal_public_auditd/-/raw/main/dataset/audit_best_practices.rules) ab.

Um benutzerdefinierte Regeln zu verwenden, modifizieren Sie die Variable `auditd_rules` in Ihrem Playbook oder in `vars/main.yml`.

### Hauptkonfigurationsoptionen

Wichtige Variablen, die konfiguriert werden können (Standardwerte gezeigt):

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
- Root/sudo-Zugriff auf Zielmaschinen
- Unterstützte Betriebssysteme: Debian 11.x, SLES 15.x, RHEL 8.x

## Tests

Die Rolle enthält:
- Molecule-Tests für automatisiertes Testen
- Umfassende Playbook-Tests (test.yml)
- Idempotenz-Tests

## Roadmap

- Unterstützung für weitere Linux-Distributionen
- Erweiterte Audit-Regel-Anpassung
- Integration mit SIEM-Systemen
- Leistungsoptimierungsoptionen
- Container-spezifische Audit-Konfigurationen

Molecule-Tests werden auch für privilegierte Debian-Container bereitgestellt.

## Mitwirkung

Jeder Beitrag zur Verbesserung der Rolle ist willkommen.

- [Raphael Habereder](Raphael.Habereder@bamf.bund.de)
- [Pierre Gronau](pierre.gronau@ndaal.eu) / ndaal Gesellschaft für Sicherheit in der Informationstechnik mbH & Co KG in Köln
- [Ayesha Shafqat](ayesha.shafqat@ndaal.eu) / ndaal Gesellschaft für Sicherheit in der Informationstechnik mbH & Co KG in Köln
