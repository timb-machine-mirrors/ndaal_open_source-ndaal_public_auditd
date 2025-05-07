# Linux Audit Daemon (Auditd) Best Practices and Deployment

This repository provides comprehensive best practices for Linux Audit Daemon (Auditd) configuration and deployment, including an extensive set of security-focused audit rules and an Ansible role for automated deployment.

## Overview

Auditd is a powerful Linux auditing system that provides comprehensive system monitoring and logging capabilities. It is designed to track security-relevant events and is essential for:

- Security monitoring and threat detection
- Compliance auditing (PCI-DSS, NISPOM, FISMA, STIG)
- Incident investigation and forensics
- System behavior analysis

### Key Features

- File access and modifications tracking
- Process execution monitoring
- User authentication logging
- System configuration change detection
- Security-relevant event recording
- System call auditing

## Audit Rules Best Practices

Our comprehensive audit rules (`/ndaal/audit_best_practices.rules`) are designed to meet various security standards and best practices, including:

- PCI DSS compliance requirements
- NISPOM compliance guidelines
- STIG security guidelines
- Industry best practices from multiple sources

### Key Areas Covered

1. **System Access Monitoring**
   - User authentication events
   - Privilege escalation attempts
   - Access to sensitive files

2. **File System Auditing**
   - Changes to system binaries
   - Modifications to configuration files
   - Access to sensitive directories

3. **Security Events**
   - System call monitoring
   - Privilege modifications
   - Security-relevant commands

4. **System Configuration**
   - Changes to audit configuration
   - System time modifications
   - Network configuration changes

## Installation Methods

### Manual Installation

1. **Install Auditd**:
   ```bash
   # Debian/Ubuntu
   sudo apt-get install auditd audispd-plugins

   # RHEL/CentOS
   sudo yum install audit audit-libs

   # SUSE
   sudo zypper install audit
   ```

2. **Configure Audit Rules**:
   ```bash
   # Backup existing rules
   sudo cp /etc/audit/rules.d/audit.rules /etc/audit/rules.d/audit.rules.bak

   # Copy our best practice rules
   sudo cp ndaal/audit_best_practices.rules /etc/audit/rules.d/audit.rules

   # Restart auditd
   sudo service auditd restart
   ```

3. **Verify Installation**:
   ```bash
   sudo auditctl -l    # List all rules
   sudo auditctl -s    # Check status
   ```

### Automated Deployment (Ansible)

Our Ansible role (`/tools/ansible/role/install_auditd`) provides automated deployment with the following features:

- OS-family specific installation (Debian, RHEL, SUSE)
- Comprehensive auditd configuration management
- Automatic audit rules deployment
- Syslog forwarding support
- Configuration backup
- Systemd service management
- Grub configuration for kernel audit parameters

## Configuration

### Audit Rules
By default, the role fetches the latest best-practice audit rules from [ndaal's repository](https://gitlab.com/ndaal_open_source/ndaal_public_auditd/-/raw/main/dataset/audit_best_practices.rules). 

To use custom rules, modify the `auditd_rules` variable in your playbook or in `vars/main.yml`.

### Main Configuration Options

Key variables that can be configured (defaults shown):

```yaml
auditd_log_file: "/var/log/audit/audit.log"
auditd_log_format: "RAW"
auditd_max_log_file: 8
auditd_max_log_file_action: "keep_logs"
auditd_space_left_action: "syslog"
auditd_admin_space_left_action: "suspend"
auditd_disk_full_action: "suspend"
```

See `defaults/main/auditd.yml` for all available options.

## Example Playbook

Basic usage:
```yaml
- hosts: servers
  become: true
  roles:
    - install_auditd
```

With custom configuration:
```yaml
- hosts: servers
  become: true
  vars:
    auditd_max_log_file: 16
    auditd_space_left_action: "email"
  roles:
    - install_auditd
```

## Requirements

- Ansible 2.9 or higher
- Root/sudo access on target machines
- Supported OS: Debian 11.x, SLES 15.x, RHEL 8.x

## Testing

The role includes:
- Molecule tests for automated testing
- Comprehensive playbook tests (test.yml)
- Idempotence tests

## Roadmap

- Support for additional Linux distributions
- Enhanced audit rule customization
- Integration with SIEM systems
- Performance optimization options
- Container-specific audit configurations

Molecule testing is also provided for privileged debian containers.

## Contributions

Any contribution to improve the role is welcome.

- [Raphael Habereder](Raphael.Habereder@bamf.bund.de)
- [Pierre Gronau](pierre.gronau@ndaal.eu) / ndaal Gesellschaft für Sicherheit in der Informationstechnik mbH & Co KG in Cologne
- [Ayesha Shafqat](ayesha.shafqat@ndaal.eu) / ndaal Gesellschaft für Sicherheit in der Informationstechnik mbH & Co KG in Cologne
