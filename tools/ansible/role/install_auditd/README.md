# Ansible Role for Auditd

This role will install and configure [Auditd](https://linux.die.net/man/8/auditd) on Debian, SUSE, and RHEL machines. Additionally, it will also configure the latest [ndaal auditd rules](https://gitlab.com/ndaal_open_source/ndaal_public_auditd/-/raw/main/dataset/audit_best_practices.rules).

## Auditd (Audit Daemon)

Auditd is a Linux-based software utility that provides auditing and monitoring capabilities for system activities. It logs events like file access, process execution, user login/logout, and configuration changes. Custom rules can also be defined for monitoring and recording logs to aid in security, compliance, and incident investigation.

## Audit Rules

The latest best-practice audit rules from ndaal are fetched by this role from the [ndaal public auditd repository](https://gitlab.com/ndaal_open_source/ndaal_public_auditd/-/raw/main/dataset/audit_best_practices.rules).

However, the reference variable `auditd_rules` can be changed in the `/var/main.yml` file to reference the rules file of your choice.

## Example Playbook

For default behavior of role (i.e., to install and configure auditd with the latest rules), use it as follows in ansible playbooks:

```yaml
- hosts: linux
  become: true
  become_method: sudo
  roles:
    - Ansible_Role_Auditd
```

## Requirements

This role has no requirements and/or dependencies.

## Testing

Comprehensive tests are included in the `tests/test.yml` file. These tests verify:

- Auditd package installation
- Service status (running and enabled)
- Presence of audit rules file
- Proper loading of audit rules

Molecule testing is also provided to test the role against the following platforms:

- Debian 11, 12, 13
- AlmaLinux 8, 9, 10 (for RHEL compatibility)

## Supported Platforms

This role has been tested and is known to work on the following operating systems:

- **Debian**
  - 11 (Bullseye)
  - 12 (Bookworm)
  - 13 (Trixie)
- **Enterprise Linux (RHEL-based)**:
  - 7
  - 8
  - 9
  - 10
- **SUSE**:
  - SLES 15

## Contributions

Any contribution to improve the role is welcome.

- [Raphael Habereder](Raphael.Habereder@bamf.bund.de)
- [Pierre Gronau](pierre.gronau@ndaal.eu) / ndaal Gesellschaft für Sicherheit in der Informationstechnik mbH & Co KG in Cologne
- [Ayesha Shafqat](ayesha.shafqat@ndaal.eu) / ndaal Gesellschaft für Sicherheit in der Informationstechnik mbH & Co KG in Cologne
