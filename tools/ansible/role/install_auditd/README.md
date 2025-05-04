# Ansible Role for Auditd

This role installs and configures [Auditd](https://linux.die.net/man/8/auditd) on Debian, SUSE, and RHEL machines. It implements security best practices and configures the latest auditd rules from [ndaal's best practices repository](https://gitlab.com/ndaal_open_source/ndaal_public_auditd/-/raw/main/dataset/audit_best_practices.rules).

## Auditd (Audit Daemon)

Auditd is a Linux-based software utility that provides comprehensive system auditing and monitoring capabilities. It logs various system events including:
- File access and modifications
- Process execution
- User authentication (login/logout)
- System configuration changes
- Security-relevant events
- System calls

The logs can be used for security monitoring, compliance auditing, and incident investigation.

## Features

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
