#!/usr/bin/env bash
# ==============================================================================
# SECURE AND ROBUST AUDITD TEST SCRIPT - ENHANCED VERSION
# ==============================================================================
# Author: Pierre Gronau <Pierre.Gronau@ndaal.eu>
# Copyright 2025
# License: All content is licensed under the terms of the <Apache 2.0>
# Tested on: Debian 12.x; Debian 13.x;macOS Sequoia (Intel/ARM)
# ==============================================================================

# ==============================================================================
# COMPREHENSIVE SCRIPT DESCRIPTION
# ==============================================================================
#
# This script provides a comprehensive testing framework for Linux audit daemon 
# (auditd) rules and system security monitoring capabilities. It performs 
# extensive validation, testing, and analysis of audit configurations across
# multiple Linux distributions and architectures.
#
# PRIMARY FUNCTIONS:
# ==================
# 
# 1. AUDIT RULE VALIDATION & TESTING
#    - Validates syntax and compatibility of audit rules files
#    - Tests individual rules for proper loading and functionality
#    - Performs cross-platform compatibility checks (32-bit/64-bit)
#    - Analyzes rule coverage and effectiveness
#    - Generates detailed reports on rule performance
#
# 2. SYSTEM SECURITY ASSESSMENT
#    - Evaluates current audit configuration status
#    - Tests file system monitoring capabilities
#    - Validates process execution tracking
#    - Checks network activity monitoring
#    - Assesses privilege escalation detection
#
# 3. COMPREHENSIVE RULE ANALYSIS
#    - Extracts and categorizes audit key types (-F key= values)
#    - Counts architecture-specific rules (b32/b64)
#    - Identifies rules without architecture specifications
#    - Analyzes log usage patterns and key effectiveness
#    - Calculates usage statistics and coverage percentages
#
# 4. MULTI-PLATFORM SUPPORT
#    - Supports Debian/Ubuntu (apt-based systems)
#    - Supports RHEL/CentOS/Fedora (dnf/yum-based systems)
#    - Handles both systemd and legacy init systems
#    - Adapts to different audit daemon configurations
#    - Cross-platform binary and package testing
#
# 5. SECURITY TESTING CAPABILITIES
#    - EICAR test file creation and detection
#    - Malware simulation and response testing
#    - File operation monitoring validation
#    - User activity tracking verification
#    - System call auditing effectiveness
#
# 6. PACKAGE & DEPENDENCY MANAGEMENT
#    - Automated installation of required audit packages
#    - Dependency resolution and compatibility checking
#    - Package manager detection and adaptation
#    - Security tool installation and configuration
#
# 7. PERFORMANCE & LOAD TESTING
#    - High-volume file operation testing
#    - Audit log generation and analysis
#    - System performance impact assessment
#    - Rule efficiency evaluation
#    - Resource utilization monitoring
#
# 8. DETAILED REPORTING & ANALYTICS
#    - Comprehensive test result summaries
#    - Rule effectiveness statistics
#    - Key usage analysis with percentages
#    - Architecture-specific rule distribution
#    - Before/after comparison metrics
#    - Success rate calculations and trending
#
# ADVANCED FEATURES:
# ==================
#
# • INTELLIGENT RULE PARSING: Uses robust awk-based parsing to extract
#   audit rule components, avoiding shell injection vulnerabilities
#
# • KEY USAGE ANALYTICS: Searches actual audit logs to determine which
#   defined keys are generating events, providing usage percentages
#
# • ARCHITECTURE AWARENESS: Automatically detects and handles 32-bit
#   and 64-bit rule variations for comprehensive coverage
#
# • SECURITY HARDENING: Implements strict error handling, secure temp
#   file creation, privilege dropping, and input sanitization
#
# • CROSS-DISTRIBUTION COMPATIBILITY: Adapts behavior based on detected
#   Linux distribution and available package managers
#
# • REAL-TIME MONITORING: Provides live feedback during testing with
#   detailed progress indicators and status updates
#
# • COMPREHENSIVE CLEANUP: Ensures proper cleanup of test artifacts,
#   temporary files, and system modifications
#
# SECURITY CONSIDERATIONS:
# ========================
#
# • All temporary files created with restrictive permissions (600)
# • Input sanitization prevents directory traversal attacks
# • Privilege dropping when possible for non-privileged operations
# • Secure handling of sensitive audit configuration data
# • Protection against shell injection in rule parsing
# • Safe cleanup procedures to prevent information leakage
#
# OUTPUT & REPORTING:
# ===================
#
# The script generates multiple types of output:
# - Real-time console logging with color-coded status indicators
# - Detailed CSV reports for programmatic analysis
# - Comprehensive final reports with statistics and recommendations
# - Audit log analysis with key usage patterns
# - Performance metrics and system impact assessments
#
# USAGE SCENARIOS:
# ================
#
# • Security Compliance Auditing: Validate audit configurations meet
#   regulatory requirements (PCI DSS, HIPAA, SOX, etc.)
#
# • Penetration Testing: Verify audit detection capabilities during
#   security assessments and red team exercises
#
# • System Hardening: Ensure proper audit rule deployment and
#   effectiveness in production environments
#
# • Incident Response: Test audit log generation for forensic
#   investigation capabilities and evidence collection
#
# • DevSecOps Integration: Automated testing of audit configurations
#   in CI/CD pipelines and infrastructure as code deployments
#
# TECHNICAL REQUIREMENTS:
# =======================
#
# • Linux system with audit daemon support (auditd)
# • Bash 4.0+ with standard POSIX utilities
# • Root privileges for audit rule manipulation
# • Network connectivity for package installation (optional)
# • Sufficient disk space for test files and logs
#
# The script is designed to be both a standalone security testing tool
# and a component in larger security automation frameworks, providing
# detailed insights into audit system effectiveness and compliance.
#
# ==============================================================================

# Enable strict mode for security and robustness
set -o errexit  # Exit on error
set -o errtrace # Exit on error in functions
set -o nounset  # Exit on undefined variables
set -o pipefail # Exit on pipe failures
# set -o xtrace # Uncomment for debugging

# Set safe field separator
# nosemgrep: ifs-tampering
IFS=$'\n\t'

umask 077

# ==============================================================================
# GLOBAL CONSTANTS AND READONLY VARIABLES
# ==============================================================================

# Script name and path for better logging
declare -g SCRIPT_NAME
SCRIPT_NAME="$(basename "${0}")"
readonly SCRIPT_NAME
printf "Info: Current SCRIPT_NAME: %s\n" "${SCRIPT_NAME}"

declare -g SCRIPT_PATH
SCRIPT_PATH="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")" > /dev/null 2>&1 && pwd -P)"
readonly SCRIPT_PATH
printf "Info:  ✅ Current SCRIPT_PATH: %s\n" "${SCRIPT_PATH}"

declare -g SCRIPT_PATH_WITH_NAME
SCRIPT_PATH_WITH_NAME="${SCRIPT_PATH}/${SCRIPT_NAME}"
readonly SCRIPT_PATH_WITH_NAME
printf "Info:  ✅ Current SCRIPT_PATH_WITH_NAME: %s\n" "${SCRIPT_PATH_WITH_NAME}"

declare -g VERSION
VERSION="0.5.147"
readonly VERSION
printf "Info:  ✅ Current VERSION: %s\n" "${VERSION}"

# Configurable load test iterations (override with env LOAD_TEST_ITERS)
declare -g LOAD_TEST_ITERS
LOAD_TEST_ITERS="${LOAD_TEST_ITERS:-1000}"

# Toggle load test execution (override with env RUN_LOAD_TEST)
declare -g RUN_LOAD_TEST
RUN_LOAD_TEST="${RUN_LOAD_TEST:-true}"

# Platform detection
declare -g PLATFORM
PLATFORM="$(uname -s)"
readonly PLATFORM
printf "Info:  ✅ Current PLATFORM: %s\n" "${PLATFORM}"

# Date and time
declare -g TIMESTAMP
TIMESTAMP="$(date -u +"%Y-%m-%dT%H:%M:%S%z")"
readonly TIMESTAMP

declare -g DIRDATE
DIRDATE="$(date +"%Y-%m-%d")"
readonly DIRDATE
printf "Info:  ✅ Current DIRDATE: %s\n" "${DIRDATE}"

# Runtime options (can be modified via command line)
declare -g DRY_RUN
DRY_RUN="${DRY_RUN:-false}"

# Skip cleanup trap for certain modes (help/version) or when requested
declare -g SKIP_CLEANUP
SKIP_CLEANUP="${SKIP_CLEANUP:-false}"
printf "Info:  ✅ Current SKIP_CLEANUP: %s\n" "${SKIP_CLEANUP}"

declare -g BACKUP_CONFIGS
BACKUP_CONFIGS="${BACKUP_CONFIGS:-true}"

# Package workflow flags
declare -g INCLUDE_PACKAGE_TESTS
INCLUDE_PACKAGE_TESTS="${INCLUDE_PACKAGE_TESTS:-false}"

declare -g DRY_RUN_PACKAGE_TESTS
DRY_RUN_PACKAGE_TESTS="${DRY_RUN_PACKAGE_TESTS:-false}"

# Non-destructive test toggles (defaults true)
declare -g RUN_AUDITCTL_TESTS
RUN_AUDITCTL_TESTS="${RUN_AUDITCTL_TESTS:-true}"

declare -g RUN_SYSTEMD_SAFE_TESTS
RUN_SYSTEMD_SAFE_TESTS="${RUN_SYSTEMD_SAFE_TESTS:-true}"

declare -g RUN_BOOT_READ_TESTS
RUN_BOOT_READ_TESTS="${RUN_BOOT_READ_TESTS:-true}"

declare -g RUN_INTEGRITY_TESTS
RUN_INTEGRITY_TESTS="${RUN_INTEGRITY_TESTS:-true}"

declare -g RUN_SSH_TESTS
RUN_SSH_TESTS="${RUN_SSH_TESTS:-true}"

# Additional non-destructive read-only toggles (defaults true)
declare -g RUN_JOURNAL_READ_TESTS
RUN_JOURNAL_READ_TESTS="${RUN_JOURNAL_READ_TESTS:-true}"

declare -g RUN_SUDOERS_TESTS
RUN_SUDOERS_TESTS="${RUN_SUDOERS_TESTS:-true}"

declare -g RUN_PAM_READ_TESTS
RUN_PAM_READ_TESTS="${RUN_PAM_READ_TESTS:-true}"

declare -g RUN_FIREWALL_READ_TESTS
RUN_FIREWALL_READ_TESTS="${RUN_FIREWALL_READ_TESTS:-true}"

declare -g RUN_SYSCTL_READ_TESTS
RUN_SYSCTL_READ_TESTS="${RUN_SYSCTL_READ_TESTS:-true}"

declare -g RUN_CRON_READ_TESTS
RUN_CRON_READ_TESTS="${RUN_CRON_READ_TESTS:-true}"

declare -g RUN_KERNEL_CMDLINE_TESTS
RUN_KERNEL_CMDLINE_TESTS="${RUN_KERNEL_CMDLINE_TESTS:-true}"

declare -g RUN_LOGROTATE_TESTS
RUN_LOGROTATE_TESTS="${RUN_LOGROTATE_TESTS:-true}"

declare -g RUN_SSH_CONFIG_READ_TESTS
RUN_SSH_CONFIG_READ_TESTS="${RUN_SSH_CONFIG_READ_TESTS:-true}"

declare -g RUN_NET_MOUNT_READ_TESTS
RUN_NET_MOUNT_READ_TESTS="${RUN_NET_MOUNT_READ_TESTS:-true}"

# Process test runtime toggles (can be overridden by CLI or env)
declare -g RUN_PROCESS_TESTS
RUN_PROCESS_TESTS="${RUN_PROCESS_TESTS:-true}"

declare -g RUN_PROCESS_INJECTION
RUN_PROCESS_INJECTION="${RUN_PROCESS_INJECTION:-true}"

declare -g RUN_PROCESS_MEMDUMP
RUN_PROCESS_MEMDUMP="${RUN_PROCESS_MEMDUMP:-true}"

declare -g RUN_PROCESS_SIGNALS
RUN_PROCESS_SIGNALS="${RUN_PROCESS_SIGNALS:-true}"

declare -g RUN_PROCESS_PRIORITY
RUN_PROCESS_PRIORITY="${RUN_PROCESS_PRIORITY:-true}"

# Only run process tests (skip non-process sections)
declare -g RUN_ONLY_PROCESS_TESTS
RUN_ONLY_PROCESS_TESTS="${RUN_ONLY_PROCESS_TESTS:-false}"

# FS/Creds/Timing test toggles (defaults true)
declare -g RUN_FS_TESTS
RUN_FS_TESTS="${RUN_FS_TESTS:-true}"

declare -g RUN_CREDS_TESTS
RUN_CREDS_TESTS="${RUN_CREDS_TESTS:-true}"

declare -g RUN_TIME_TESTS
RUN_TIME_TESTS="${RUN_TIME_TESTS:-true}"

# FS subtest toggles
declare -g RUN_FS_HARDLINK
RUN_FS_HARDLINK="${RUN_FS_HARDLINK:-true}"

declare -g RUN_FS_SYMLINK
RUN_FS_SYMLINK="${RUN_FS_SYMLINK:-true}"

declare -g RUN_FS_PERMS
RUN_FS_PERMS="${RUN_FS_PERMS:-true}"

declare -g RUN_FS_XATTR
RUN_FS_XATTR="${RUN_FS_XATTR:-true}"

declare -g RUN_FS_TRUNC
RUN_FS_TRUNC="${RUN_FS_TRUNC:-true}"

# Credential subtest toggles
declare -g RUN_CREDS_SHADOW
RUN_CREDS_SHADOW="${RUN_CREDS_SHADOW:-true}"

declare -g RUN_CREDS_DUMP
RUN_CREDS_DUMP="${RUN_CREDS_DUMP:-true}"

declare -g RUN_CREDS_KERB
RUN_CREDS_KERB="${RUN_CREDS_KERB:-true}"

declare -g RUN_CREDS_SUDO
RUN_CREDS_SUDO="${RUN_CREDS_SUDO:-true}"

# Timing subtest toggles
declare -g RUN_TIME_CLOCK
RUN_TIME_CLOCK="${RUN_TIME_CLOCK:-true}"

declare -g RUN_TIME_SCHEDULE
RUN_TIME_SCHEDULE="${RUN_TIME_SCHEDULE:-true}"

declare -g RUN_TIME_SERVICE
RUN_TIME_SERVICE="${RUN_TIME_SERVICE:-true}"

# Cron-based schedule tests (separate toggle to scale as script grows)
declare -g RUN_CRON_TESTS
RUN_CRON_TESTS="${RUN_CRON_TESTS:-true}"

declare -g INTERACTIVE_MODE
INTERACTIVE_MODE="${INTERACTIVE_MODE:-false}"

declare -g KEEP_MISSING_PATHS
KEEP_MISSING_PATHS="${KEEP_MISSING_PATHS:-false}"

# Log clearing default (can be disabled with --no-clear-logs)
declare -g CLEAR_LOGS
CLEAR_LOGS="${CLEAR_LOGS:-true}"

# Rust crates to optionally install for Rust tests
declare -ag RUST_CRATES=(
    "sha1sum"       # SHA-1 checksums
    "sha256sum"     # SHA-256 checksums
    "sha512sum"     # SHA-512 checksums
    "sha3sum"       # SHA-3 checksums
    "k12sum"        # K12 checksums
    "twox-hash-cli" # TwoX hash checksums
    "b2sum"         # B2 checksums
    "b3sum"         # B3 checksums
    "crc32sum"      # CRC32 checksums
    "crc32csum"     # CRC32/CRC32C checksums
    "base64-cli"    # Base64 encoding/decoding
    "csum"          # Multi-algorithm checksums
    "ripgrep"       # ripgrep
    "fd" "fd-find"  # fd
    "bat"           # bat (better cat)
    "exa" "eza"     # exa/eza (better ls)
    "tokei"         # code statistics
    "hyperfine"     # benchmarking
    "bandwhich"     # network utilization
    "bottom" "btm"  # system monitor
    "dust"          # disk usage
    "procs"         # process viewer
    "sd"            # string replacer
    "hexyl"         # hex viewer
    "xh"            # HTTP client
    "zoxide"        # better cd
    "starship"      # prompt
    "alacritty"     # terminal
    "nu"            # nushell
    "just"          # command runner
    "mdbook"        # book generator
    "cargo-watch"   # file watcher
    "cargo-edit"    # cargo subcommands
    "cargo-audit"   # security audit
    "sccache"       # compiler cache
    "gping"         # ping with graph
    "delta"         # diff viewer
    "gitui"         # git TUI
    "lsd"           # ls deluxe
    "mcfly"         # shell history
    "pastel"        # color manipulation
    "tealdeer"      # tldr client
    "ytop" "zenith" # system monitors
)

declare -g RESTORE_POINT_DIR
RESTORE_POINT_DIR="/var/backups/auditd_test_${TIMESTAMP//[:-]/}"

# Test configuration
declare -g TEST_USER_502
TEST_USER_502="audittest502"
readonly TEST_USER_502

declare -g TEST_GROUP_502
TEST_GROUP_502="audittest502"
readonly TEST_GROUP_502

declare -g TEST_UID_502
TEST_UID_502="502"
readonly TEST_UID_502

declare -g TEST_USER_1002
TEST_USER_1002="audittest1002"
readonly TEST_USER_1002

declare -g TEST_GROUP_1002
TEST_GROUP_1002="audittest1002"
readonly TEST_GROUP_1002

declare -g TEST_UID_1002
TEST_UID_1002="1002"
readonly TEST_UID_1002

# Modified - just declare, don't initialize yet:
declare RESTORE_POINT_DIR
RESTORE_POINT_DIR="/var/backups/auditd_test_${TIMESTAMP//[:-]/}"

# Platform-specific settings
declare -g HOMEDIR
if [[ "${PLATFORM}" == "Darwin" ]]; then
    HOMEDIR="Users"
else
    HOMEDIR="home"
fi
readonly HOMEDIR

# Logging configuration
declare -g LOG_DIR
LOG_DIR="/${HOMEDIR}/${SUDO_USER:-$(whoami)}"

# Ensure log directory exists
if ! mkdir -p -v "${LOG_DIR}" 2> /dev/null; then
    LOG_DIR="/tmp"
    printf "Warning: ⚠️  Using /tmp for log file due to permission issues\n"
fi

declare -g LOG_FILE
# LOG_FILE will be initialized in the main function after TEMP_DIR is created
# LOG_FILE="${LOG_DIR}/auditd_test_report_${TIMESTAMP//[:-]/}.log"

# URLs and paths
declare -g RULES_URL
# RULES_URL="https://raw.githubusercontent.com/Neo23x0/auditd/refs/heads/master/audit.rules"
RULES_URL="https://gitlab.com/ndaal_open_source/ndaal_public_auditd/-/raw/main/dataset/audit_best_practices.rules"

readonly RULES_URL

# Reporting counters (these will be modified, so not readonly)
declare -gA REPORT=(
    [executed_total]=0
    [recognized_total]=0
    [unrecognized_total]=0
    [skipped_total]=0
    [directories_tested]=0
    [backups_created]=0
    [configs_modified]=0
    [rules_tested]=0
    [rules_successful]=0
    [rules_failed]=0
    [rules_tested_first_pass]=0
    [rules_successful_first_pass]=0
    [rules_failed_first_pass]=0
    [rules_tested_second_pass]=0
    [rules_successful_second_pass]=0
    [rules_failed_second_pass]=0
    [edge_case_tests]=0
    [failure_scenario_tests]=0
    [platform_edge_case_tests]=0
    [process_tests_total]=0
    [process_injection_tests]=0
    [process_memdump_tests]=0
    [process_signal_tests]=0
    [process_priority_tests]=0
)

# Define the EICAR test string
# shellcheck disable=SC2016
declare -g input_string
input_string='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
readonly input_string

# Define the EICAR file name
declare -g eicar_file
eicar_file="eicar.txt"
readonly eicar_file

# Set comprehensive resource limits for security and stability
set_resource_limits() {
	printf "%s\n" "Info: Setting resource limits for security and stability..."

	local limit_errors
	limit_errors=0

	local critical_errors
	critical_errors=0

	local file_size_limit
	file_size_limit=1000000    # ~488MB in 512-byte blocks

	local virtual_mem_limit
	virtual_mem_limit=4194304  # 4GB in KB

	local physical_mem_limit
	physical_mem_limit=2097152 # 2GB in KB (may not be supported)

	local max_processes
	max_processes=2500         # Only apply if current limit is >10000

	local max_open_files
	max_open_files=1024

	local cpu_time_limit
	cpu_time_limit=300 # 5 minutes in seconds

	local core_dump_limit
	core_dump_limit=0  # Disabled

	# Detect platform for better error handling
	local platform
	platform="$(uname -s 2>/dev/null || printf "unknown")"
	printf "Info:  ✅ Detected platform: %s\n" "${platform}"

	# File size limit in kilobytes. 1000000 KB = 1 GB

	if ulimit -f "${file_size_limit}" >/dev/null 2>&1; then
		printf "Info:  ✅ File size limit set to %s (512-byte blocks)\n" "${file_size_limit}"
	else
		printf "%s\n" "Warning: ⚠️  Could not set file size limit. This may require 'sudo' privileges."
		limit_errors=$((limit_errors + 1))
		critical_errors=$((critical_errors + 1))
	fi

	# Virtual memory limit - 2GB in KB (skip on macOS where it always fails)
	if [[ "${platform}" == "Darwin" ]]; then
		printf "%s\n" "Info:  ✅ Virtual memory limit not available on macOS (platform limitation)"
	else
		# Only try on non-macOS systems
		if ulimit -v "${virtual_mem_limit}" >/dev/null 2>&1; then
			printf "Info:  ✅ Virtual memory limit set to %s KB (2GB)\n" "${virtual_mem_limit}"
		else
			printf "%s\n" "Warning: ⚠️  Could not set virtual memory limit"
			limit_errors=$((limit_errors + 1))
		fi
	fi

	# Physical memory limit - 1GB in KB (often not supported)
	if ulimit -m "${physical_mem_limit}" >/dev/null 2>&1; then
		printf "Info:  ✅ Physical memory limit set to %s KB (1GB)\n" "${physical_mem_limit}"
	else
		printf "%s\n" "Info:  ✅ Physical memory limit not supported on this system (this is normal)"
	fi

	# Maximum number of processes - be smart about current limits
	local current_process_limit
	current_process_limit="$(ulimit -u 2>/dev/null || printf "unlimited")"

	if [[ "${current_process_limit}" == "unlimited" ]]; then
		# Apply our limit if currently unlimited
		if ulimit -u "${max_processes}" >/dev/null 2>&1; then
			printf "Info:  ✅ Max processes limit set to %s (was unlimited)\n" "${max_processes}"
		else
			printf "%s\n" "Warning: ⚠️  Could not set process limit"
			limit_errors=$((limit_errors + 1))
			critical_errors=$((critical_errors + 1))
		fi
	elif [[ "${current_process_limit}" -gt 10000 ]] 2>/dev/null; then
		# Only restrict if current limit is very high (>1000)
		if ulimit -u "${max_processes}" >/dev/null 2>&1; then
			printf "Info:  ✅ Max processes limit reduced from %s to %s\n" "${current_process_limit}" "${max_processes}"
		else
			printf "%s\n" "Warning: ⚠️  Could not set process limit"
			limit_errors=$((limit_errors + 1))
			critical_errors=$((critical_errors + 1))
		fi
	else
		# Current limit is reasonable, don't change it
		printf "Info:  ✅ Max processes limit already reasonable: %s (not changing)\n" "${current_process_limit}"
	fi

	# Maximum number of open files (may need higher privileges on some systems)
	if ulimit -n "${max_open_files}" >/dev/null 2>&1; then
		printf "Info:  ✅ Max open files limit set to %s\n" "${max_open_files}"
	else
		# Try a lower value that's more likely to work
		local lower_files_limit
		lower_files_limit=256
		if ulimit -n "${lower_files_limit}" >/dev/null 2>&1; then
			printf "Info:  ✅ Max open files set to %s (reduced from %s due to system limits)\n" "${lower_files_limit}" "${max_open_files}"
		else
			printf "%s\n" "Warning: ⚠️  Could not set open files limit"
			limit_errors=$((limit_errors + 1))
		fi
	fi

	# CPU time limit - 5 minutes
	if ulimit -t "${cpu_time_limit}" >/dev/null 2>&1; then
		printf "Info:  ✅ CPU time limit set to %s seconds (5 minutes)\n" "${cpu_time_limit}"
	else
		printf "%s\n" "Warning: ⚠️  Could not set CPU time limit"
		limit_errors=$((limit_errors + 1))
		critical_errors=$((critical_errors + 1))
	fi

	# Disable core dumps for security
	if ulimit -c "${core_dump_limit}" >/dev/null 2>&1; then
		printf "Info:  ✅ Core dumps disabled (size: %s)\n" "${core_dump_limit}"
	else
		printf "%s\n" "Warning: ⚠️  Could not disable core dumps"
		limit_errors=$((limit_errors + 1))
	fi

	# Summary of current limits with better formatting
	printf "\n%s\n" "Info: Current resource limits summary:"

	# Show readable format with error handling
	show_limit_summary() {
		local file_size_raw
		file_size_raw="$(ulimit -f 2>/dev/null || printf "error")"

		local vm_raw
		vm_raw="$(ulimit -v 2>/dev/null || printf "error")"

		local phys_mem_raw
		phys_mem_raw="$(ulimit -m 2>/dev/null || printf "error")"

		local cpu_raw
		cpu_raw="$(ulimit -t 2>/dev/null || printf "error")"

		local process_raw
		process_raw="$(ulimit -u 2>/dev/null || printf "error")"

		local files_raw
		files_raw="$(ulimit -n 2>/dev/null || printf "error")"

		local core_raw
		core_raw="$(ulimit -c 2>/dev/null || printf "error")"

		# File size
		if [[ "${file_size_raw}" == "unlimited" ]]; then
			printf "  %-20s: %s\n" "File size" "unlimited"
		elif [[ "${file_size_raw}" != "error" ]] && [[ "${file_size_raw}" -gt 0 ]] 2>/dev/null; then
			printf "  %-20s: %s MB\n" "File size" "$((file_size_raw / 2048))"
		else
			printf "  %-20s: %s\n" "File size" "error/unavailable"
		fi

		# Virtual memory
		if [[ "${vm_raw}" == "unlimited" ]]; then
			printf "  %-20s: %s\n" "Virtual memory" "unlimited"
		elif [[ "${vm_raw}" != "error" ]] && [[ "${vm_raw}" -gt 0 ]] 2>/dev/null; then
			printf "  %-20s: %s GB\n" "Virtual memory" "$((vm_raw / 1048576))"
		else
			printf "  %-20s: %s\n" "Virtual memory" "error/unavailable"
		fi

		# Physical memory
		if [[ "${phys_mem_raw}" == "unlimited" ]]; then
			printf "  %-20s: %s\n" "Physical memory" "unlimited"
		elif [[ "${phys_mem_raw}" != "error" ]] && [[ "${phys_mem_raw}" -gt 0 ]] 2>/dev/null; then
			printf "  %-20s: %s GB\n" "Physical memory" "$((phys_mem_raw / 1048576))"
		else
			printf "  %-20s: %s\n" "Physical memory" "not supported"
		fi

		# Simple values
		printf "  %-20s: %s\n" "Max processes" "${process_raw}"
		printf "  %-20s: %s\n" "Max open files" "${files_raw}"
		printf "  %-20s: %s seconds\n" "CPU time" "${cpu_raw}"
		printf "  %-20s: %s\n" "Core dump size" "${core_raw}"
	}

	show_limit_summary

	# Show detailed limits only if VERBOSE_MODE is set
	if [[ "${VERBOSE_MODE:-0}" == "1" ]]; then
		printf "\n%s\n" "Info:  ✅ Detailed limits (ulimit -a):"
		ulimit -a 2>/dev/null || printf "%s\n" "  ulimit -a not available"
	fi

	# Provide platform-specific guidance
	if [[ "${platform}" == "Darwin" ]]; then
		printf "\n%s\n" "Info:  ✅ macOS Platform Notes:"
		printf "%s\n" "     - Virtual memory limits cannot be modified (system restriction)"
		printf "%s\n" "     - Some limits may require 'sudo' or system configuration changes"
		printf "%s\n" "     - Physical memory limits are not supported"
		printf "%s\n" "     - Process limits are only reduced if currently excessive (>1000)"
	fi

	# Warn based on critical errors (ignore expected platform limitations)
	if [[ "${critical_errors}" -gt 2 ]]; then
		printf "\n%s\n" "Warning: ⚠️  Multiple critical resource limits failed to set. Script may be vulnerable to resource exhaustion."
		printf "%s\n" "Warning: ⚠️  Consider running with elevated privileges or adjusting system limits."
		return 1
	elif [[ "${critical_errors}" -gt 0 ]]; then
		printf "\n%s\n" "Info:  ✅ Some resource limits failed to set, but continuing with available protections."
	fi

	if [[ "${limit_errors}" -gt 0 ]]; then
		printf "Info:  ✅ Total limit warnings: %s (includes expected platform limitations)\n" "${limit_errors}"
	fi

	printf "%s\n\n" "Info:  ✅ Resource limits configuration completed."

	# Success case
	return 0
}

#set_resource_limits

# ==============================================================================
# CRON UTILITIES (scalable helpers)
# ==============================================================================

cron_need_sudo() {
    if [[ "${EUID}" -ne 0 ]] && command -v "sudo" > /dev/null 2>&1; then
        printf "%s\n" "sudo"
    else
        printf "%s\n" ""
    fi
}

cron_install_helper() {
    # $1 = helper_path
    local helper_path
    helper_path="${1}"

    local SUDO
    SUDO=$(cron_need_sudo)

    local content
    content=$(
        cat << EOS
#!/usr/bin/env bash
set -o errexit
set -o nounset
set -o pipefail
IFS=$'\n\t'
TS=$(date -u +"%Y%m%dT%H%M%SZ")
OUT="/tmp/tree_${TS}.log"
if command -v "tree" >/dev/null 2>&1; then
  timeout 60 tree -L 2 -n -x -a / >"${OUT}" 2>&1 || true
else
  timeout 60 find / -maxdepth 2 -xdev -print >"${OUT}" 2>&1 || true
fi
exit 0
EOS
    )
    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would write ${helper_path} and chmod +x"
    else
        printf "%s" "${content}" | ${SUDO} tee "${helper_path}" > /dev/null || true
        ${SUDO} chmod 0755 "${helper_path}" 2>&1 || true
    fi
}

cron_write_cron_d() {
    # $1 = cron_d_file, $2 = helper_path, $3 = audit_key, $4 = minute
    local cron_d_file
    cron_d_file="${1}"

    local helper_path
    helper_path="${2}"

    local audit_key
    audit_key="${3}"

    local minute
    minute="${4}"

    local SUDO
    SUDO=$(cron_need_sudo)

    local content
    content="# Managed by test_auditd_rules.sh\n"
    content+="# ${audit_key}\n"
    content+="${minute} * * * * root ${helper_path} # hourly ${audit_key}\n"
    content+="${minute} 0 * * * root ${helper_path} # daily ${audit_key}\n"
    content+="${minute} 0 * * 0 root ${helper_path} # weekly ${audit_key}\n"
    content+="${minute} 0 1 * * root ${helper_path} # monthly ${audit_key}\n"
    log_message "Info:  ✅ Writing /etc/cron.d entries to ${cron_d_file} (minute=${minute})"
    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would write ${cron_d_file}"
    else
        printf "%b" "${content}" | ${SUDO} tee "${cron_d_file}" > /dev/null || true
    fi
}

cron_trigger_helper() {
    # ${1} = helper_path
    local helper_path
    helper_path="${1}"

    log_message "Info:  ✅ Triggering helper ${helper_path}"
    if [[ "${DRY_RUN}" != "true" ]]; then
        "${helper_path}" 2>&1 || true
    fi
}

cron_check_key() {
    # ${1} = audit_key
    local audit_key
    audit_key="${1}"

    log_message "Info:  ✅ Checking audit logs for key ${audit_key}"
    if [[ -f "/var/log/audit/audit.log" ]]; then
        if grep -F "${audit_key}" "/var/log/audit/audit.log" > /dev/null 2>&1; then
            log_message "Info:  ✅ FOUND in /var/log/audit/audit.log: ${audit_key}"
        fi
    fi
    if command -v "journalctl" > /dev/null 2>&1; then
        if journalctl -q -o short-iso 2> /dev/null | grep -F "${audit_key}" > /dev/null 2>&1; then
            log_message "Info:  ✅ FOUND in journalctl: ${audit_key}"
        fi
    fi
}

cron_cleanup() {
    # ${1} = cron_d_file
    local cron_d_file
    cron_d_file="${1}"

    local SUDO
    SUDO=$(cron_need_sudo)

    log_message "Info:  ✅ Cleaning up cron.d entries"
    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would remove ${cron_d_file}"
    else
        ${SUDO} rm -f -v "${cron_d_file}" 2>&1 || true
    fi
}

# ==============================================================================
# COMMAND LINE ARGUMENT PARSING
# ==============================================================================

display_help() {
    printf "Info:  ✅ Usage: %s [OPTIONS]\n\n" "${SCRIPT_NAME}"
    printf "Info:  ✅ Secure Auditd Test Script v%s\n\n" "${VERSION}"
    printf "Info:  ✅ OPTIONS:\n"
    printf "      --help, -h                        Show this help message\n"
    printf "      --version, -V                     Show version information and exit\n"
    printf "      --verbose, -v                     Enable verbose mode (detailed debug output)\n"
    printf "      --dry-run                         Run in simulation mode without making changes\n"
    printf "      --load-test                       Enable load test (override env RUN_LOAD_TEST)\n"
    printf "      --no-load-test                    Disable load test\n"
    printf "      --iters N                         Set load test iterations (overrides LOAD_TEST_ITERS)\n"
    printf "      --skip-backup                     Skip configuration backup (not recommended)\n"
    printf "      --backup-dir DIR                  Specify custom backup directory\n"
    printf "      --interactive                     Enable interactive mode with confirmations\n"
    printf "      --no-clear-logs                   Do not rotate/vacuum journals or truncate audit log (default is to clear)\n"
    printf "      --keep-missing-paths              Keep audit rules for non-existent paths\n"
    printf "      --skip-rule-testing               Skip individual audit rule validation\n"
    printf "      --skip-packages                   Skip package installation tests\n"
    printf "      --skip-shells                     Skip shell installation tests\n"
    printf "      --skip-services                   Skip service restart tests\n"
    printf "      --include-package-tests           Run package manager workflow tests (list/update/clean/install)\n"
    printf "      --dry-run-package-tests           Skip the install step in package workflow tests (safe audit validation)\n"
    printf "      --skip-auditctl-tests             Skip auditctl lifecycle read-only tests\n"
    printf "      --skip-systemd-safe-tests         Skip systemd unit safe verification tests\n"
    printf "      --skip-boot-read-tests            Skip boot artifacts read-only checks\n"
    printf "      --skip-integrity-tests            Skip integrity checks in TEMP_DIR\n"
    printf "      --skip-ssh-tests                  Skip SSH key file touch tests in TEMP_DIR\n"
    printf "      --skip-journal-read-tests         Skip journald read-only checks\n"
    printf "      --skip-sudoers-tests              Skip sudoers validation read-only checks\n"
    printf "      --skip-pam-read-tests             Skip PAM config read-only checks\n"
    printf "      --skip-firewall-read-tests        Skip firewall rules read-only checks\n"
    printf "      --skip-sysctl-read-tests          Skip sysctl read-only checks\n"
    printf "      --skip-cron-read-tests            Skip cron/anacron read-only checks\n"
    printf "      --skip-kernel-cmdline-tests       Skip kernel cmdline read-only checks\n"
    printf "      --skip-logrotate-tests            Skip logrotate config dry-run checks\n"
    printf "      --skip-ssh-config-tests           Skip SSH config read-only checks\n"
    printf "      --skip-net-mount-read-tests       Skip network/mounts read-only checks\n"
    printf "\nInfo:  ✅ Safety: Using -h/--help only prints this message and exits. No tests, cleanup, or system changes are executed.\n"
    printf "\nInfo:  ✅ Process Test Controls:\n"
    printf "        --skip-process-tests            Skip all process behavior tests\n"
    printf "        --only-process-tests            Only run process behavior tests (skip others)\n"
    printf "        --skip-injection                Skip process injection tests (gdb/ptrace)\n"
    printf "        --skip-memdump                  Skip memory dump tests (gcore,/proc/<pid>/mem)\n"
    printf "        --skip-signals                  Skip signal tests (SIGSTOP/SIGCONT)\n"
    printf "        --skip-priority                 Skip priority tests (nice/renice/ionice)\n"
    printf "\nInfo:  ✅ Note: Process tests prompt for confirmation at runtime before execution.\n"
    printf "\nInfo:  ✅ File System Test Controls:\n"
    printf "        --skip-fs-tests                 Skip all file system tests\n"
    printf "        --skip-fs-hardlink              Skip hard link create/delete test\n"
    printf "        --skip-fs-symlink               Skip symlink manipulation test\n"
    printf "        --skip-fs-perms                 Skip permission/ownership change test\n"
    printf "        --skip-fs-xattr                 Skip extended attributes test\n"
    printf "        --skip-fs-trunc                 Skip file truncation test\n"
    printf "\nInfo:  ✅ Credential Test Controls:\n"
    printf "        --skip-creds-tests              Skip all credential tests\n"
    printf "        --skip-creds-shadow             Skip password hash access test\n"
    printf "        --skip-creds-dump               Skip credential dumping simulation\n"
    printf "        --skip-creds-kerb               Skip Kerberos ticket access test\n"
    printf "        --skip-creds-sudo               Skip sudo token manipulation test\n"
    printf "\nInfo:  ✅ Timing Test Controls:\n"
    printf "        --skip-time-tests               Skip all timing-related tests\n"
    printf "        --skip-time-clock               Skip system time modification check\n"
    printf "        --skip-time-schedule            Skip scheduled job manipulation simulation\n"
    printf "        --skip-time-service             Skip service restart timing simulation\n"
    printf "\nInfo:  ✅ Examples:\n"
    printf "          %s --help                                           Print help only; perform no actions or cleanup\n" "${SCRIPT_NAME}"
    printf "          %s --dry-run                                        Test without making changes\n" "${SCRIPT_NAME}"
    printf "          %s --no-load-test                                   Disable load test section\n" "${SCRIPT_NAME}"
    printf "          %s --load-test --iters 500                          Enable load test with 500 iterations\n" "${SCRIPT_NAME}"
    printf "          %s --interactive                                    Run with confirmations\n" "${SCRIPT_NAME}"
    printf "          %s --skip-packages                                  Skip package installations\n" "${SCRIPT_NAME}"
    printf "          %s --only-process-tests                             Run only process behavior tests\n" "${SCRIPT_NAME}"
    printf "          %s --skip-process-tests                             Skip all process behavior tests\n" "${SCRIPT_NAME}"
    printf "          %s --skip-injection --skip-memdump                  Skip specific process sub-tests\n" "${SCRIPT_NAME}"
    printf "          %s --include-package-tests --dry-run-package-tests  Run package workflows but skip installs\n" "${SCRIPT_NAME}"
    printf "          %s --skip-rule-testing                              Skip individual audit rule testing\n" "${SCRIPT_NAME}"
    printf "          %s --skip-backup                                    Skip configuration backup\n" "${SCRIPT_NAME}"
    printf "          %s --backup-dir /path/to/dir                        Use custom backup directory\n" "${SCRIPT_NAME}"
    printf "          %s --keep-missing-paths                             Keep audit rules for non-existent paths\n" "${SCRIPT_NAME}"
    printf "          %s --skip-clear-logs                                Skip log clearing before tests\n" "${SCRIPT_NAME}"
    printf "\n"
}

# ==============================================================================
# RUST INSTALLATION AND CRATE SETUP
# ==============================================================================

install_rust_toolchain() {
    log_message "Info:  ✅ === Installing Rust toolchain ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would install apt deps: curl build-essential gcc make"
        log_message "Info:  ✅ DRY RUN: Would run rustup installer and source ~/.cargo/env"
        return 0
    fi

    if [[ "${PLATFORM}" != "Linux" ]]; then
        log_message "Info:  ✅ Non-Linux platform; skipping Rust toolchain installation"
        return 0
    fi

    # Prefer apt for Debian/Ubuntu
    if check_command "apt-get"; then
        if [[ "${EUID}" -ne 0 ]] && check_command sudo; then SUDO=sudo; else SUDO=""; fi
        ${SUDO} apt-get update -y || true
        ${SUDO} apt-get install -y curl build-essential gcc make || true
    else
        log_message "Warning: ⚠️  apt not available; skipping system package install for Rust prerequisites"
    fi

    # Install rustup (idempotent)
    if check_command "curl"; then
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y || true
        # shellcheck source=/dev/null
        if [[ -f "${HOME}/.cargo/env" ]]; then
            # shellcheck disable=SC1090
            source "${HOME}/.cargo/env"
        fi
        if check_command "rustc"; then
            log_message "Info:  ✅ $(rustc -V 2> /dev/null)"
            REPORT[rust_toolchain_installed]=$((${REPORT[rust_toolchain_installed]:-0} + 1))
        else
            log_message "Warning: ⚠️  rustc not found after installation attempt"
        fi
    else
        log_message "Error: ❌ curl not available to fetch rustup installer"
    fi
}

install_rust_crates() {
    log_message "Info:  ✅ === Installing Rust crates ==="

    # Ensure cargo in PATH
    if [[ -f "${HOME}/.cargo/env" ]]; then
        # shellcheck disable=SC1090
        source "${HOME}/.cargo/env"
    fi

    if ! check_command cargo; then
        log_message "Warning: ⚠️  cargo not found; skipping crate installation"
        return 0
    fi

    local installed
    installed=0

    if [[ "${DRY_RUN}" == "true" ]]; then
        local crate
        for crate in "${RUST_CRATES[@]}"; do
            log_message "Info:  ✅ DRY RUN: Would run 'cargo install ${crate}'"
        done
        return 0
    fi

    local crate
    for crate in "${RUST_CRATES[@]}"; do
        if cargo install "${crate}" > /dev/null 2>&1; then
            installed=$((installed + 1))
            log_message "Info:  ✅ Installed crate: ${crate}"
        else
            log_message "Warning: ⚠️  Failed to install crate: ${crate} (may already be installed)"
        fi
    done

    rm -f -r -v /tmp/cargo-install*

    REPORT[rust_crates_installed]=$((${REPORT[rust_crates_installed]:-0} + installed))
    log_message "Info:  ✅ Rust crates installation complete (installed: ${installed})"

}

# ==============================================================================
# LOG CLEARING (OPTIONAL)
# ==============================================================================

clear_logs_before_tests() {
    log_message "Info:  ✅ === Clearing logs before tests ==="

    local did_any=0

    # Journald vacuum (Linux/systemd only)
    if [[ "${PLATFORM}" == "Linux" ]] && check_command "journalctl"; then
        if [[ "${DRY_RUN}" == "true" ]]; then
            log_message "Info:  ✅ DRY RUN: Would run 'journalctl --rotate' and '--vacuum-time=1s'"
        else
            journalctl --rotate 2>&1 || true
            journalctl --vacuum-time=1s 2>&1 || true
        fi
        did_any=1
    else
        log_message "Info:  ✅ journalctl not available or non-Linux; skipping journal vacuum"
    fi

    # Truncate audit log if present (Linux)
    if [[ -f "/var/log/audit/audit.log" ]]; then
        if [[ "${DRY_RUN}" == "true" ]]; then
            log_message "Info:  ✅ DRY RUN: Would truncate /var/log/audit/audit.log"
        else
            : > /var/log/audit/audit.log 2>&1 || true
        fi
        did_any=1
    fi

    # Generic log locations (best effort, non-destructive)
    if [[ -d "/var/log" ]]; then
        # Optionally clear rotated audit logs as well (keep files, empty content)
        if [[ "${DRY_RUN}" == "true" ]]; then
            log_message "Info:  ✅ DRY RUN: Would empty rotated audit logs /var/log/audit/audit.log.* if present"
        else
            find /var/log/audit -type f -name 'audit.log.*' -exec sh -c ': > "$1"' _ {} \; 2>&1 || true
        fi
    fi

    if [[ "${did_any}" -eq 1 ]]; then
        REPORT[logs_cleared]=$((${REPORT[logs_cleared]:-0} + 1))
    fi

    log_message "Info:  ✅ Log clearing step completed"
}

# Function to display version
display_version() {
    printf "%s Info:  ✅ version %s\n" "${SCRIPT_NAME}" "${VERSION}"
    printf "Info:  ✅ Copyright 2025 ndaal Gesellschaft für Sicherheit in der Informationstechnik mbH & Co KG\n"
    printf "Info:  ✅ Licensed under the Apache License, Version 2.0\n"
    printf "\nInfo:  ✅ Platform: %s\n" "$(uname -s)"
    printf "Info:  ✅ Bash version: %s\n" "${BASH_VERSION}"

    # Show dependency status
    printf "\nInfo:  ✅ Dependency Status:\n"
    local deps
    deps=(
        "git"
        "git-lfs"
        "wget"
        "curl"
        "tokei"
        "tree"
        "sha512sum"
        "sha3sum"
        "file"
        "stat"
        "python3"
        "pip"
        "pip3"
    )
    for dep in "${deps[@]}"; do
        if command -v "${dep}" > /dev/null 2>&1; then
            printf "  ✓ %s: Available\n" "${dep}"
        else
            printf "  ✗ %s: Missing\n" "${dep}"
        fi
    done

    local optional_deps=(
        "parallel"
        "shellcheck"
        "shfmt"
        "gitleaks"
        "b2sum"
        "b3sum"
        "k12sum"
        "md5sum"
        "sha1sum"
        "sha3sum"
        "twoxhash"
        "crc32csum"
        "crc32csum"
        "csum"
        "jq"
        "brotli"
        "rg"
        "wcurl"
    )
    printf "\nInfo:  ✅ Optional Dependencies:\n"
    for dep in "${optional_deps[@]}"; do
        if command -v "${dep}" > /dev/null 2>&1; then
            printf "  ✓ %s: Available\n" "${dep}"
        else
            printf "  - %s: Not installed\n" "${dep}"
        fi
    done
}

parse_arguments() {
    while [[ $# -gt 0 ]]; do
        case "${1}" in
            -h | --help)
                SKIP_CLEANUP="true"
                display_help
                exit 0
                ;;
            -V | --version)
                SKIP_CLEANUP="true"
                display_version
                printf "%s v%s\n" "${SCRIPT_NAME}" "${VERSION}"
                exit 0
                ;;
            -v | --verbose)
                VERBOSE_MODE="true"
                printf "Info: Verbose mode enabled\n"
                set -o xtrace # Enable detailed debug output
                shift
                ;;
            --dry-run)
                SKIP_CLEANUP="true"
                DRY_RUN=true
                printf "Info: DRY RUN mode enabled - no changes will be made\n"
                shift
                ;;
            --load-test)
                RUN_LOAD_TEST="true"
                printf "Info: Load test enabled\n"
                shift
                ;;
            --no-load-test)
                RUN_LOAD_TEST="false"
                printf "Info: Load test disabled\n"
                shift
                ;;
            --iters)
                if [[ $# -lt 2 ]]; then printf "Error: ❌ --iters requires a value\n" >&2; exit 2; fi
                case "$2" in
                    ''|*[!0-9]*) printf "Error: ❌ --iters must be a non-negative integer\n" >&2; exit 2 ;;
                    *) LOAD_TEST_ITERS="$2" ;;
                esac
                printf "Info: Load test iterations set to %s\n" "${LOAD_TEST_ITERS}"
                shift 2
                ;;
            --skip-backup)
                BACKUP_CONFIGS="false"
                printf "Warning: ⚠️  Configuration backup disabled\n"
                shift
                ;;
            --backup-dir)
                CUSTOM_BACKUP_DIR="${2}" # Store in temporary variable
                printf "Info: Using custom backup directory: %s\n" "${CUSTOM_BACKUP_DIR}"
                shift 2
                ;;
            --interactive)
                INTERACTIVE_MODE=true
                printf "Info: Interactive mode enabled\n"
                shift
                ;;
            --no-clear-logs)
                CLEAR_LOGS="false"
                printf "Info: Will NOT clear logs before tests (override default)\n"
                shift
                ;;
            --keep-missing-paths)
                KEEP_MISSING_PATHS="true"
                printf "Info: Will keep audit rules for non-existent paths\n"
                shift
                ;;
            --skip-rule-testing)
                export SKIP_RULE_TESTING="true"
                printf "Info: Individual audit rule testing will be skipped\n"
                shift
                ;;
            --skip-packages)
                export RUN_PACKAGE_TESTS="false"
                printf "Info: Package installation tests will be skipped\n"
                shift
                ;;
            --skip-shells)
                export RUN_SHELL_TESTS="false"
                printf "Info: Shell installation tests will be skipped\n"
                shift
                ;;
            --skip-services)
                export RUN_SERVICE_TESTS="false"
                printf "Info: Service restart tests will be skipped\n"
                shift
                ;;
            --skip-process-tests)
                RUN_PROCESS_TESTS="false"
                printf "Info: Skipping all process behavior tests\n"
                shift
                ;;
            --only-process-tests)
                RUN_ONLY_PROCESS_TESTS="true"
                printf "Info: Running only process behavior tests (non-process sections will be skipped)\n"
                shift
                ;;
            --include-package-tests)
                INCLUDE_PACKAGE_TESTS="true"
                printf "Info: Will run package manager workflow tests\n"
                shift
                ;;
            --dry-run-package-tests)
                DRY_RUN_PACKAGE_TESTS="true"
                printf "Info: Package workflow tests will skip installs (dry-run)\n"
                shift
                ;;
            --skip-injection)
                RUN_PROCESS_INJECTION="false"
                printf "Info: Skipping process injection tests\n"
                shift
                ;;
            --skip-memdump)
                RUN_PROCESS_MEMDUMP="false"
                printf "Info: Skipping memory dump tests\n"
                shift
                ;;
            --skip-signals)
                RUN_PROCESS_SIGNALS="false"
                printf "Info: Skipping process signal tests\n"
                shift
                ;;
            --skip-priority)
                RUN_PROCESS_PRIORITY="false"
                printf "Info: Skipping process priority tests\n"
                shift
                ;;
            # ===== FS/Creds/Timing flags =====
            --skip-fs-tests)
                RUN_FS_TESTS="false"
                printf "Info: Skipping file system tests\n"
                shift
                ;;
            --skip-fs-hardlink)
                RUN_FS_HARDLINK="false"
                printf "Info: Skipping FS hardlink tests\n"
                shift
                ;;
            --skip-fs-symlink)
                RUN_FS_SYMLINK="false"
                printf "Info: Skipping FS symlink tests\n"
                shift
                ;;
            --skip-fs-perms)
                RUN_FS_PERMS="false"
                printf "Info: Skipping FS permission/ownership tests\n"
                shift
                ;;
            --skip-fs-xattr)
                RUN_FS_XATTR="false"
                printf "Info: Skipping FS extended attributes tests\n"
                shift
                ;;
            --skip-fs-trunc)
                RUN_FS_TRUNC="false"
                printf "Info: Skipping FS truncation tests\n"
                shift
                ;;
            --skip-creds-tests)
                RUN_CREDS_TESTS="false"
                printf "Info: Skipping credential tests\n"
                shift
                ;;
            --skip-creds-shadow)
                RUN_CREDS_SHADOW="false"
                printf "Info: Skipping credential password-hash access tests\n"
                shift
                ;;
            --skip-creds-dump)
                RUN_CREDS_DUMP="false"
                printf "Info: Skipping credential dumping simulation\n"
                shift
                ;;
            --skip-creds-kerb)
                RUN_CREDS_KERB="false"
                printf "Info: Skipping Kerberos ticket access tests\n"
                shift
                ;;
            --skip-creds-sudo)
                RUN_CREDS_SUDO="false"
                printf "Info: Skipping sudo token manipulation tests\n"
                shift
                ;;
            --skip-time-tests)
                RUN_TIME_TESTS="false"
                printf "Info: Skipping timing tests\n"
                shift
                ;;
            --skip-time-clock)
                RUN_TIME_CLOCK="false"
                printf "Info: Skipping system time modification check\n"
                shift
                ;;
            --skip-time-schedule)
                RUN_TIME_SCHEDULE="false"
                printf "Info: Skipping scheduled job manipulation simulation\n"
                shift
                ;;
            --skip-time-service)
                RUN_TIME_SERVICE="false"
                printf "Info: Skipping service restart timing simulation\n"
                shift
                ;;
            # ===== Non-destructive suites (skip flags) =====
            --skip-auditctl-tests)
                RUN_AUDITCTL_TESTS="false"
                printf "Info: Skipping auditctl lifecycle read-only tests\n"
                shift
                ;;
            --skip-systemd-safe-tests)
                RUN_SYSTEMD_SAFE_TESTS="false"
                printf "Info: Skipping systemd unit safe verification tests\n"
                shift
                ;;
            --skip-boot-read-tests)
                RUN_BOOT_READ_TESTS="false"
                printf "Info: Skipping boot artifacts read-only checks\n"
                shift
                ;;
            --skip-integrity-tests)
                RUN_INTEGRITY_TESTS="false"
                printf "Info: Skipping integrity checks in TEMP_DIR\n"
                shift
                ;;
            --skip-ssh-tests)
                RUN_SSH_TESTS="false"
                printf "Info: Skipping SSH key file touch tests in TEMP_DIR\n"
                shift
                ;;
            --skip-journal-read-tests)
                RUN_JOURNAL_READ_TESTS="false"
                printf "Info: Skipping journald read-only checks\n"
                shift
                ;;
            --skip-sudoers-tests)
                RUN_SUDOERS_TESTS="false"
                printf "Info: Skipping sudoers validation read-only checks\n"
                shift
                ;;
            --skip-pam-read-tests)
                RUN_PAM_READ_TESTS="false"
                printf "Info: Skipping PAM config read-only checks\n"
                shift
                ;;
            --skip-firewall-read-tests)
                RUN_FIREWALL_READ_TESTS="false"
                printf "Info: Skipping firewall rules read-only checks\n"
                shift
                ;;
            --skip-sysctl-read-tests)
                RUN_SYSCTL_READ_TESTS="false"
                printf "Info: Skipping sysctl read-only checks\n"
                shift
                ;;
            --skip-cron-read-tests)
                RUN_CRON_READ_TESTS="false"
                printf "Info: Skipping cron/anacron read-only checks\n"
                shift
                ;;
            --skip-kernel-cmdline-tests)
                RUN_KERNEL_CMDLINE_TESTS="false"
                printf "Info: Skipping kernel cmdline read-only checks\n"
                shift
                ;;
            --skip-logrotate-tests)
                RUN_LOGROTATE_TESTS="false"
                printf "Info: Skipping logrotate config dry-run checks\n"
                shift
                ;;
            --skip-ssh-config-tests)
                RUN_SSH_CONFIG_READ_TESTS="false"
                printf "Info: Skipping SSH config read-only checks\n"
                shift
                ;;
            --skip-net-mount-read-tests)
                RUN_NET_MOUNT_READ_TESTS="false"
                printf "Info: Skipping network/mounts read-only checks\n"
                shift
                ;;
            *)
                printf "Error: ❌ Unknown option: %s\n" "${1}"
                display_help
                exit 1
                ;;
        esac
    done
}

# ==============================================================================
# PREREQUISITE CHECKS
# ==============================================================================

check_prerequisites() {
    local available_space
    local min_required_space=1048576 # 1GB in KB

    printf "=== Checking Prerequisites ===\n"

    # Check disk space
    available_space="$(df /var/log | awk 'NR==2 {print $4}')"
    if [[ "${available_space}" -lt "${min_required_space}" ]]; then
        printf "Warning: ⚠️  Low disk space in /var/log (available: %s KB)\n" "${available_space}"
        if [[ "${INTERACTIVE_MODE}" == "true" ]]; then
            printf "Continue anyway? (y/N): "
            read -r response
            if [[ ! "${response}" =~ ^[Yy]$ ]]; then
                printf "Error: ❌ Aborting due to insufficient disk space\n"
                exit 1
            fi
        fi
    fi

    # Check if running in container
    if [[ -f /.dockerenv ]] || [[ -f /run/.containerenv ]]; then
        printf "Error: ❌ Running in container environment - some features may not work\n"
        printf "          Auditd kernel features may be limited\n"
    fi

    # Check for systemd on Linux
    if [[ "${PLATFORM}" == "Linux" ]]; then
        if ! command -v "systemctl" > /dev/null 2>&1; then
            printf "Warning: ⚠️  systemd not found - service management will be limited\n"
        fi
    fi

    return 0
}

# ==============================================================================
# BACKUP AND RESTORE FUNCTIONS
# ==============================================================================

create_restore_point() {
    if [[ "${BACKUP_CONFIGS}" != "true" ]]; then
        printf "Info: Skipping backup (--skip-backup specified)\n"
        return 0
    fi

    printf "Info:  ✅ === Creating Restore Point ===\n"
    printf "Info:  ✅ Backup directory: %s\n" "${RESTORE_POINT_DIR}"

    if [[ "${DRY_RUN}" == "true" ]]; then
        printf "Info:  ✅ DRY RUN: Would create backup in %s\n" "${RESTORE_POINT_DIR}"
        return 0
    fi

    # Create backup directory
    if ! mkdir -p -v "${RESTORE_POINT_DIR}"; then
        printf "Error: ❌ Failed to create backup directory\n"
        return 1
    fi

    # Backup audit configurations
    local -a config_files=(
        "/etc/audit/auditd.conf"
        "/etc/audit/audit.rules"
        "/etc/systemd/journald.conf"
    )

    for file in "${config_files[@]}"; do
        if [[ -f "${file}" ]]; then
            printf "Info: Backing up %s\n" "${file}"
            cp -p -v "${file}" "${RESTORE_POINT_DIR}/" 2> /dev/null || printf "Warning: ⚠️  Could not backup %s\n" "${file}"
            REPORT[backups_created]=$((REPORT[backups_created] + 1))
        fi
    done

    # Backup rules.d directory
    if [[ -d "/etc/audit/rules.d" ]]; then
        printf "Info:  ✅ Backing up /etc/audit/rules.d/\n"
        cp -r -p -v "/etc/audit/rules.d" "${RESTORE_POINT_DIR}/" 2>&1 || true
    fi

    # Save current audit rules
    if command -v "auditctl" > /dev/null 2>&1; then
        printf "Info:  ✅ Saving current loaded audit rules\n"
        auditctl -l > "${RESTORE_POINT_DIR}/current_rules.txt" 2>&1 || true
    fi

    # Create restore script
    cat > "${RESTORE_POINT_DIR}/restore.sh" << 'RESTORE_SCRIPT'
#!/usr/bin/env bash
# Restore script for auditd configuration
set -e
BACKUP_DIR="$(dirname "${BASH_SOURCE[0]}")"
printf "Restoring configurations from %s\n" "${BACKUP_DIR}"

for file in auditd.conf audit.rules; do
    if [[ -f "${BACKUP_DIR}/${file}" ]]; then
        printf "Restoring /etc/audit/%s\n" "${file}"
        cp -p -v "${BACKUP_DIR}/${file}" "/etc/audit/${file}"
    fi
done

if [[ -f "${BACKUP_DIR}/journald.conf" ]]; then
    printf "Restoring /etc/systemd/journald.conf\n"
    cp -p -v "${BACKUP_DIR}/journald.conf" "/etc/systemd/journald.conf"
fi

if [[ -d "${BACKUP_DIR}/rules.d" ]]; then
    printf "Restoring /etc/audit/rules.d/\n"
    rm -f -r -v "/etc/audit/rules.d.old" 2>/dev/null || true
    mv -v "/etc/audit/rules.d" "/etc/audit/rules.d.old" 2>/dev/null || true
    cp -r -p -v "${BACKUP_DIR}/rules.d" "/etc/audit/"
fi

if command -v "systemctl" >/dev/null 2>&1; then
    systemctl daemon-reload
    systemctl restart auditd 2>/dev/null || true
fi

printf "Restoration complete\n"
RESTORE_SCRIPT

    chmod -v +x "${RESTORE_POINT_DIR}/restore.sh"

    printf "Info:  ✅ Restore point created successfully\n"
    printf "Info:  ✅ To restore: sudo %s/restore.sh\n" "${RESTORE_POINT_DIR}"

    return 0
}

# ==============================================================================
# CORE UTILITY FUNCTIONS
# ==============================================================================

# Enhanced logging function with timestamp
log_message() {
    local message
    local log_timestamp

    message="${1}"
    log_timestamp="$(date -u +"%Y-%m-%dT%H:%M:%S%z")"

    printf "[%s] %s\n" "${log_timestamp}" "${message}" | tee -a "${LOG_FILE}"
}

# Confirmation prompt for interactive mode
confirm_action() {
    local prompt="${1}"
    local response

    if [[ "${INTERACTIVE_MODE}" != "true" ]]; then
        return 0
    fi

    printf "%s (y/N): " "${prompt}"
    read -r response

    if [[ "${response}" =~ ^[Yy]$ ]]; then
        return 0
    else
        return 1
    fi
}

# Function to check if a command exists
check_command() {
    local cmd
    local error_msg

    cmd="${1}"

    if ! command -v "${cmd}" > /dev/null 2>&1; then
        error_msg="Error: ❌ Required command '${cmd}' not found. Please install it and try again."
        log_message "${error_msg}"
        return 1
    fi

    log_message "Info:  ✅ Command '${cmd}' found: $(command -v "${cmd}")"
    return 0
}

# Find available UID
find_available_uid() {
    local start_uid
    start_uid="${1:-1000}"

    local max_uid
    max_uid=$((start_uid + 1000)) # Add upper limit

    local max_attempts
    max_attempts=100

    local attempts
    attempts=0

    while [[ "${attempts}" -lt "${max_attempts}" ]] && [[ "${start_uid}" -lt "${max_uid}" ]]; do
        if ! getent passwd "${start_uid}" > /dev/null 2>&1; then
            printf "%s" "${start_uid}"
            return 0
        fi
        start_uid=$((start_uid + 1))
        attempts=$((attempts + 1))
    done

    printf "Error: ❌ Could not find available UID after %d attempts\n" "${max_attempts}" >&2
    return 1
}

# Function to execute commands with optional user context
execute_as_user() {
    local user
    user="${1}"

    local -a cmd_array
    cmd_array=("$@")

    shift

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would execute as ${user}: ${cmd_array[*]}"
        return 0
    fi

    if [[ "${user}" == "root" ]] || [[ "${user}" == "${USER:-root}" ]]; then
        # Execute directly as current user
        "${cmd_array[@]}"
    else
        # Execute as specified user using sudo
        if check_command "sudo"; then
            sudo -u "${user}" "${cmd_array[@]}"
        else
            log_message "Error: ❌ sudo not available, cannot execute as user ${user}"
            return 1
        fi
    fi
}

# Cross-platform directory creation with automatic permissions checking and adjustment
create_directory() {
    local dir
    dir="${1}"

    local perms
    perms="${2:-755}"

    printf "Info:  ✅ Directory will be %s\n" "${dir}"

    # Validate input
    if [[ -z "${dir}" ]]; then
        printf "Error: ❌ Directory path cannot be empty\n" >&2
        return 1
    fi

    # If directory already exists, we're done
    if [[ -d "${dir}" ]]; then
        printf "Info:  ✅ Directory %s already exists. No creation needed.\n" "${dir}"
        return 0
    fi

    # Function to create directory path recursively with permission fixing
    create_path_recursively() {
        local target_path="${1}"
        local target_perms="${2:-755}"

        # If we've reached root or current directory, stop
        if [[ "${target_path}" == "/" ]] || [[ "${target_path}" == "." ]] || [[ -z "${target_path}" ]]; then
            return 0
        fi

        # If this directory already exists and is writable, we're good
        if [[ -d "${target_path}" && -w "${target_path}" ]]; then
            return 0
        fi

        # If this directory exists but isn't writable, try to fix it
        if [[ -d "${target_path}" && ! -w "${target_path}" ]]; then
            printf "Info:  ✅ Fixing permissions for existing directory: %s\n" "${target_path}"

            # Get current permissions for logging
            local current_perms
            if stat --version > /dev/null 2>&1; then
                current_perms="$(stat -c "%A %a" "${target_path}" 2> /dev/null || printf "unknown")"
            else
                current_perms="$(stat -f "%Sp %Mp" "${target_path}" 2> /dev/null || printf "unknown")"
            fi
            printf "Info:  ✅ Current permissions for %s: %s\n" "${target_path}" "${current_perms}"

            # Try to fix permissions
            if chmod -v "${target_perms}" "${target_path}" 2> /dev/null; then
                printf "Info:  ✅ Successfully adjusted permissions for %s to %s\n" "${target_path}" "${target_perms}"

                # Verify the fix worked
                if [[ -w "${target_path}" ]]; then
                    printf "Info:  ✅ Write permission confirmed for %s\n" "${target_path}"
                    return 0
                else
                    printf "Warning: ⚠️  Permission fix didn't grant write access to %s\n" "${target_path}"
                fi
            else
                printf "Warning: ⚠️  Failed to adjust permissions for %s\n" "${target_path}"
            fi
        fi

        # If directory doesn't exist, ensure parent exists first
        local parent_path
        parent_path="$(dirname "${target_path}")"

        # Recursively ensure parent exists and is writable
        if ! create_path_recursively "${parent_path}" "${target_perms}"; then
            printf "Error: ❌ Failed to create/fix parent path: %s\n" "${parent_path}" >&2
            return 1
        fi

        # Now try to create this directory
        printf "Info: Creating directory: %s\n" "${target_path}"
        if mkdir -v "${target_path}" 2> /dev/null; then
            printf "Info:  ✅ Successfully created directory: %s\n" "${target_path}"

            # Set permissions on newly created directory
            if chmod -v "${target_perms}" "${target_path}" 2> /dev/null; then
                printf "Info:  ✅ Set permissions %s on %s\n" "${target_perms}" "${target_path}"
            else
                printf "Warning: ⚠️  Failed to set permissions on %s\n" "${target_path}"
            fi

            return 0
        else
            printf "Error: ❌ Failed to create directory: %s\n" "${target_path}" >&2
            return 1
        fi
    }

    # Use the recursive function to create the full path
    printf "Info: Creating directory path recursively...\n"
    if ! create_path_recursively "${dir}" "${perms}"; then
        printf "Error: ❌ Failed to create directory path: %s\n" "${dir}" >&2
        return 1
    fi

    # Final verification
    if [[ ! -d "${dir}" ]]; then
        printf "Error: ❌ Directory was not created: %s\n" "${dir}" >&2
        return 1
    fi

    if [[ ! -w "${dir}" ]]; then
        printf "Error: ❌ Directory is not writable: %s\n" "${dir}" >&2
        return 1
    fi

    # Get final permissions for logging
    local final_perms
    if stat --version > /dev/null 2>&1; then
        final_perms="$(stat -c "%A %a" "${dir}" 2> /dev/null || printf "unknown")"
    else
        final_perms="$(stat -f "%Sp %Mp" "${dir}" 2> /dev/null || printf "unknown")"
    fi
    printf "Info:  ✅ Final permissions for %s: %s\n" "${dir}" "${final_perms}"

    # Placeholder file test
    printf "Info:  ✅ Testing directory write access...\n"
    if touch "${dir}placeholder.txt" 2> /dev/null; then
        printf "Info:  ✅ placeholder.txt created and will be removed from %s\n" "${dir}"
        if rm -f -v "${dir}placeholder.txt" 2> /dev/null; then
            printf "Info:  ✅ placeholder.txt successfully removed\n"
        else
            printf "Warning: ⚠️  Failed to remove placeholder.txt from %s\n" "${dir}"
        fi
    else
        printf "Error: ❌ Failed to create test file in %s\n" "${dir}" >&2
        return 1
    fi

    printf "Info:  ✅ Directory creation completed successfully: %s\n" "${dir}"

    # Success case
    return 0
}

# Enhanced platform detection
detect_platform() {
    local platform
    platform="$(uname -s)"

    case "${platform}" in
        Linux*) PLATFORM="Linux" ;;
        Darwin*) PLATFORM="Darwin" ;;
        CYGWIN*) PLATFORM="Cygwin" ;;
        MINGW*) PLATFORM="MinGW" ;;
        FreeBSD*) PLATFORM="FreeBSD" ;;
        *)
            log_message "WARNING: Unknown platform: ${platform}"
            PLATFORM="Unknown"
            ;;
    esac

    readonly PLATFORM
    printf "Info: Detected platform: %s\n" "${PLATFORM}"
}

# Cross-platform command detection
detect_platform_commands() {
    local -a required_commands
    local -a optional_commands
    local cmd

    # Commands required on all platforms
    required_commands=(
        "bash" "date" "printf" "tee" "mkdir" "chmod"
        "rm" "mv" "cp" "touch" "cat" "grep" "find"
        "whoami" "id" "groups"
    )

    log_message "Info:  ✅ === Checking required commands ==="
    for cmd in "${required_commands[@]}"; do
        if ! check_command "${cmd}"; then
            log_message "FATAL: Missing required command: ${cmd}"
            exit 1
        fi
    done

    # Platform-specific commands
    if [[ "${PLATFORM}" == "Linux" ]]; then
        optional_commands=(
            "systemctl" "journalctl" "auditctl" "augenrules"
            "wget" "curl" "sudo" "useradd" "userdel"
            "groupadd" "groupdel" "getent" "sysctl" "tree"
            "aureport" "ausearch" "diff"
        )
    elif [[ "${PLATFORM}" == "Darwin" ]]; then
        optional_commands=(
            "brew" "curl" "sudo" "dscl" "dseditgroup" "tree" "diff"
        )
    else
        log_message "WARNING: Unsupported platform: ${PLATFORM}"
        return 1
    fi

    log_message "Info:  ✅ === Checking platform-specific commands ==="
    for cmd in "${optional_commands[@]}"; do
        if check_command "${cmd}"; then
            log_message "Info:  ✅ Optional command '${cmd}' available"
        else
            log_message "Warning: ⚠️  Optional command '${cmd}' not available"
        fi
    done
}

# Cleanup function
cleanup_on_exit() {
    # Skip cleanup for --dry-run or when help/version was requested
    if [[ "${DRY_RUN}" == "true" ]] || [[ "${SKIP_CLEANUP:-false}" == "true" ]]; then
        printf "[%s] %s\n" "$(date -u +"%Y-%m-%dT%H:%M:%S%z")" "Info:  ✅ Skipping cleanup_on_exit (dry-run/help/version)"
        return 0
    fi

    printf "\n%s\n" "--- Cleanup is running ---"

    # The TEMP_DIR trap will handle cleanup of all temporary files
    # But we still need to clean up any hardcoded paths that might exist
    shopt -s nullglob

    # Guard LOG_FILE to avoid unbound errors on early exits (e.g., --help / --version)
    if [[ -n "${LOG_FILE:-}" ]]; then
        printf "Info: Current LOG_FILE: %s\n" "${LOG_FILE}"
        cp -f -p -v "${LOG_FILE}" /home/vagrant/ 2>&1 || true
        rm -f -v "${LOG_FILE}" 2>&1 || true
    fi
    sudo rm -f -v ./*.tmp /tmp/server.sock 2>&1 || true
    sudo rm -f -v ./tmp/aurules.* 2>&1 || true
    sudo rm -f -v .audit_best_practices_* 2>&1 || true
    sudo rm -f -v .audit_rules_* 2>&1 || true
    sudo rm -f -r -v /tmp/cargo-install* 2>&1 || true
    sudo rm -f -v /tmp/tmp.* 2>&1 || true
	sudo rm -f -v /tmp/tree_* 2>&1 || true
	sudo rm -f -v /tmp/systemd-private-* 2>&1 || true
	sudo rm -f -v /tmp/.X11* 2>&1 || true
	sudo rm -f -v /tmp/.XIM* 2>&1 || true
	sudo rm -f -v /tmp/.ICE* 2>&1 || true
	sudo rm -f -v /tmp/.fon* 2>&1 || true
    sudo rm -f -r -v /tmp/.[!.]* /tmp/..?* /tmp/* 2>&1 || true
    #sudo rm -rf /tmp/.* /tmp/* 2>&1 || true

    shopt -u nullglob 2>&1 || true

    # Check if arrays are defined before using them
    if [[ -v "TEST_USER_502" ]] && [[ -v "TEST_USER_1002" ]]; then
        # Platform-specific user cleanup
        if [[ "${PLATFORM}" == "Linux" ]]; then
            cleanup_linux_users
        elif [[ "${PLATFORM}" == "Darwin" ]]; then
            cleanup_macos_users
        fi
    fi

    printf "%s\n" "--- Cleanup finished ---"
}

# Function to create secure temporary files with restrictive permissions
create_temp_file() {
    local suffix
    suffix="${1:-}"

    local temp_file
    temp_file="$(mktemp "${TEMP_DIR}/auditd_temp_${suffix}_XXXXXX")"

    chmod 600 "${temp_file}" 2>&1 || true
    printf "%s\n" "${temp_file}"
}

# Function to run commands with dropped privileges when possible
run_with_dropped_privileges() {
    local user
    user="${1:-nobody}"

    shift

    local cmd
    cmd=("$@")

    # Only attempt to drop privileges if we're running as root
    if [[ "${EUID}" -eq 0 ]] && check_command "sudo"; then
        log_message "Info: Running command with dropped privileges as ${user}"
        sudo -u "${user}" "${cmd[@]}" 2> /dev/null || {
            log_message "Warning: Failed to run with dropped privileges, running as root"
            "${cmd[@]}"
        }
    else
        "${cmd[@]}"
    fi
}

# Function to sanitize directory paths and prevent directory traversal
sanitize_directory_path() {
    local input_path
    input_path="${1:-}"

    local sanitized_path

    # Check if input is empty
    if [[ -z "${input_path}" ]]; then
        printf ""
        return 0
    fi

    # Resolve the absolute path
    if sanitized_path="$(realpath "${input_path}" 2> /dev/null)"; then
        # Check if path is within allowed directories
        # Allow paths under /var/backups, /tmp, or within TEMP_DIR
        if [[ "${sanitized_path}" == /var/backups/* ]] ||
            [[ "${sanitized_path}" == /tmp/* ]] ||
            [[ "${sanitized_path}" == "${TEMP_DIR}"* ]]; then
            printf "%s\n" "${sanitized_path}"
            return 0
        else
            log_message "Warning: Path '${input_path}' is not in an allowed directory, using default"
            printf ""
            return 1
        fi
    else
        log_message "Warning: Invalid path '${input_path}', using default"
        printf ""
        return 1
    fi
}

# Enhanced error handler with context
error_handler() {
    local line_number
    line_number="${1}"

    local error_code
    error_code="${2}"

    local last_command
    last_command="${3}"

    local error_timestamp
    error_timestamp="$(date -u +"%Y-%m-%dT%H:%M:%S%z")"

    local error_message

    case "${error_code}" in
        1) error_message="General error" ;;
        126) error_message="Command invoked cannot execute (permission problem)" ;;
        127) error_message="Command not found" ;;
        130) error_message="Script terminated by Control-C" ;;
        *) error_message="Unknown error" ;;
    esac

    printf "\n[%s] FATAL ERROR: %s in %s at line %s (exit code: %s)\n" \
        "${error_timestamp}" "${error_message}" "${SCRIPT_NAME}" "${line_number}" "${error_code}" >&2
    printf "[%s] FATAL ERROR: Failed command was: %s\n" "${error_timestamp}" "${last_command}" >&2

    cleanup_on_exit
    exit "${error_code}"
}

# Linux-specific user cleanup
cleanup_linux_users() {
    local -a users_to_remove
    users_to_remove=("${TEST_USER_502}" "${TEST_USER_1002}")

    local -a groups_to_remove
    groups_to_remove=("${TEST_GROUP_502}" "${TEST_GROUP_1002}")

    local user
    local group

    for user in "${users_to_remove[@]}"; do
        if id -u "${user}" > /dev/null 2>&1; then
            printf "Info:  ✅ Removing test user %s...\n" "${user}"
            if [[ "${DRY_RUN}" != "true" ]]; then
                userdel -r "${user}" 2>&1 || true
            fi
        fi
    done

    for group in "${groups_to_remove[@]}"; do
        if getent group "${group}" > /dev/null 2>&1; then
            printf "Info:  ✅ Removing test group %s...\n" "${group}"
            if [[ "${DRY_RUN}" != "true" ]]; then
                groupdel "${group}" 2>&1 || true
            fi
        fi
    done
}

# macOS-specific user cleanup
cleanup_macos_users() {
    local -a users_to_remove
    users_to_remove=("${TEST_USER_502}" "${TEST_USER_1002}")

    local user

    for user in "${users_to_remove[@]}"; do
        if dscl . -list /Users | grep -q "^${user}$"; then
            printf "Info:  ✅ Removing test user %s...\n" "${user}"
            if [[ "${DRY_RUN}" != "true" ]]; then
                dscl . -delete "/Users/${user}" 2>&1 || true
            fi
        fi
    done
}

# Set up signal traps
trap 'error_handler "${LINENO}" "$?" "${BASH_COMMAND}"' ERR
trap 'cleanup_on_exit' EXIT INT TERM

# Check bash version for associative array support
if [[ "${BASH_VERSINFO[0]}" -lt 4 ]]; then
    log_message "Error: ❌ This script requires Bash 4.0 or higher for associative arrays"
    exit 1
fi
# ==============================================================================
# SYSTEM PREPARATION FUNCTIONS
# ==============================================================================

# Cross-platform clock synchronization
synchronize_system_clock() {
    local sync_status

    log_message "Info:  ✅ === Synchronizing system clock ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would synchronize system clock"
        return 0
    fi

    if [[ "${PLATFORM}" == "Linux" ]]; then
        if check_command "timedatectl"; then
            log_message "Info:  ✅ Using timedatectl for clock synchronization"
            timedatectl set-ntp true || log_message "Warning: Failed to enable NTP"
            sleep 5

            sync_status="$(timedatectl status | grep "System clock synchronized" 2>&1 || true)"
            if [[ -n "${sync_status}" ]] && [[ "${sync_status}" == *"yes"* ]]; then
                log_message "Info:  ✅ SUCCESS: System clock synchronized"
            else
                log_message "Warning: ⚠️  Could not confirm clock synchronization"
            fi
        fi
    elif [[ "${PLATFORM}" == "Darwin" ]]; then
        log_message "Info: macOS handles time synchronization automatically"
        if check_command "sntp"; then
            sntp -sS 3.pool.ntp.org 2> /dev/null || log_message "Warning: ⚠️  Failed to sync with time server"
        fi
    fi
}

# Linux-specific package installation
install_linux_packages() {
    local -a packages
    local package_manager
    local pkg

    log_message "Info:  ✅ === Installing Linux packages ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would install Linux packages"
        return 0
    fi

    # Base packages needed on all Linux systems
    packages=(
        "chrony"
        "logrotate"
        "sudo"
        "wget"
        "curl"
        "tree"
        "ca-certificates"
        "fail2ban"
        "nmap"
        "gitleaks"
        "yara"
        "uname"
        "hostname"
        "hostnamectl"
        "lshw"
        "pciutils"
        "lsblk"
        "lsscsi"
        "usbutils"
        "util-linux"
        "lscpu"
        "lspci"
        "lsusb"
        "dmidecode"
        "hwinfo"
        "inxi"
        "brotli"
        "lzma"
        "lzip"
        "plzip"
        "lrzip"
        "rzip"
        "lha"
        "zoo"
        "arc"
        "zstd"
        "lz4"
        "arj"
        "lzop"
        "zpaq"
        "zopfli"
        "pixz"
        "squashfs"
        "cpio"
        "upx"
        "rust"
        "vim"
        "neovim"
        "nano"
        "emacs"
        "exiftool"
        "expand"
        "genisoimage"
        "hexdump"
        "lwp-download"
        "lwp-request"
        "split"
        "strings"
        "cfg2html"
        "net-tools"
        "podman"
        "podman-machine"
        "netavark aardvark-dns"
        "podman-docker"
        "virtualbox"
    )

    if check_command "apt-get"; then
        package_manager="apt"
        packages+=(
            "apt-transport-https"
            "auditd"
            "audispd-plugins"
            "python3-pip"
            "golang"
            "ruby-full"
            "xz-utils"
            "zoo"
            "autoremove"
            "autoclean"
            "isc-dhcp-server"
        )

        log_message "Info:  ✅ Updating package list..."
        apt-get update -y > /dev/null 2>&1 || log_message "Warning: ⚠️  apt-get update had issues"

        log_message "Info:  ✅ Installing packages with apt..."
        # Install packages one by one to identify any issues
        for pkg in "${packages[@]}"; do
            if ! dpkg -l | grep -q "^ii.*${pkg}"; then
                log_message "Info:  ✅ Installing ${pkg}..."
                apt-get install -y "${pkg}" > /dev/null 2>&1 || log_message "Warning: ⚠️  Failed to install ${pkg}"
            fi
        done

    elif check_command "dnf"; then
        package_manager="dnf"
        packages+=(
            "audit"
            "audit-libs"
            "python3-pip"
            "epel-release"
            "golang"
            "ruby"
            "xz"
            "dhcp-server"
        )

        log_message "Info:  ✅ Installing packages with dnf..."
        for pkg in "${packages[@]}"; do
            dnf install -y "${pkg}" > /dev/null 2>&1 || log_message "Warning: ⚠️  Failed to install ${pkg}"
        done

    elif check_command "yum"; then
        package_manager="yum"
        packages+=(
            "audit"
            "audit-libs"
            "python3-pip"
            "epel-release"
            "golang"
            "ruby"
            "xz"
        )

        log_message "Info:  ✅ Installing packages with yum..."
        for pkg in "${packages[@]}"; do
            yum install -y "${pkg}" > /dev/null 2>&1 || log_message "Warning: ⚠️  Failed to install ${pkg}"
        done
    else
        log_message "Error: ❌ No supported package manager found"
        return 1
    fi

    log_message "Info:  ✅ SUCCESS: Package installation completed using ${package_manager}"

    # Verify critical packages
    for cmd in wget curl auditctl; do
        if ! check_command "${cmd}"; then
            log_message "WARNING: ${cmd} still not available after package installation"
        fi
    done
}

# macOS-specific package installation
install_macos_packages() {
    log_message "Info:  ✅ === Checking macOS dependencies ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would check macOS dependencies"
        return 0
    fi

    if check_command "brew"; then
        log_message "Info:  ✅ Homebrew available for package management"
        # Install tree if not available
        if ! check_command "tree"; then
            log_message "Info:  ✅ Installing tree via Homebrew..."
            brew install tree 2>&1 || true
        fi
    else
        log_message "Info:  ✅ Homebrew not available, using system defaults"
    fi

    log_message "Info:  ✅ SUCCESS: macOS dependencies checked"
}

# Cross-platform dependency installation
install_dependencies() {
    if confirm_action "Install system dependencies?"; then
        case "${PLATFORM}" in
            "Linux")
                install_linux_packages
                ;;
            "Darwin")
                install_macos_packages
                ;;
            *)
                log_message "Error: ❌ Unsupported platform: ${PLATFORM}"
                return 1
                ;;
        esac
    else
        log_message "Info:  ✅ Skipping dependency installation"
    fi
}

# Diagnose auditd issues
diagnose_auditd_issues() {
    local service

    log_message "Info:  ✅ === Diagnosing auditd issues ==="

    # Check if auditd is installed
    if ! check_command "auditctl"; then
        log_message "Error: ❌ auditd is not installed"
        return 1
    fi

    # Check if audit log directory exists
    if [[ ! -d "/var/log/audit" ]]; then
        log_message "Info:  ✅ Creating /var/log/audit directory"
        if [[ "${DRY_RUN}" != "true" ]]; then
            mkdir -p -v "/var/log/audit"
            chmod -v 750 "/var/log/audit"
            chgrp adm "/var/log/audit" 2>&1 || true
        fi
    fi

    # Check systemd dependencies
    if check_command "systemctl"; then
        log_message "Info:  ✅ Checking auditd dependencies..."
        systemctl list-dependencies auditd.service --all 2>&1 | head -20 || true

        log_message "Info:  ✅ Checking which dependencies failed..."
        systemctl status auditd.service --no-pager 2>&1 | grep -i "dependency" 2>&1 || true

        log_message "Info:  ✅ Checking failed units..."
        systemctl --failed 2>&1 || true

        # Check specific common dependencies
        log_message "Info:  ✅ Checking common auditd dependencies..."
        for service in systemd-tmpfiles-setup.service local-fs.target; do
            if ! systemctl is-active "${service}" > /dev/null 2>&1; then
                log_message "Warning: ⚠️  ${service} is not active, trying to start..."
                if [[ "${DRY_RUN}" != "true" ]]; then
                    systemctl start "${service}" 2>&1 || true
                fi
            fi
        done

        # Try to fix common issues
        log_message "Info:  ✅ Attempting to fix common auditd issues..."

        if [[ "${DRY_RUN}" != "true" ]]; then
            # Reload systemd daemon
            systemctl daemon-reload

            # Reset failed state
            systemctl reset-failed auditd.service 2>&1 || true
            systemctl reset-failed 2>&1 || true
        fi

        # Check if audit is disabled in kernel
        if [[ -f /proc/cmdline ]]; then
            if grep -q "audit=0" /proc/cmdline; then
                log_message "Warning: ⚠️  Audit is disabled in kernel cmdline (audit=0)"
            fi
        fi

        # Check audit kernel module
        if check_command "lsmod"; then
            if ! lsmod | grep -q "^audit"; then
                log_message "Info:  ✅ Audit kernel module not loaded, attempting to load..."
                if [[ "${DRY_RUN}" != "true" ]]; then
                    modprobe audit 2> /dev/null || log_message "Warning: ⚠️  Could not load audit module"
                fi
            fi
        fi
    fi
}

# Compare loaded rules with rules file
compare_audit_rules() {
    local rules_file
    rules_file="${1}"

    local loaded_rules_file
    loaded_rules_file="$(create_temp_file "loaded_rules")"

    local clean_rules_file
    clean_rules_file="$(create_temp_file "clean_rules")"

    local diff_count

    log_message "=== Comparing loaded audit rules with rules file ==="

    if check_command "auditctl" && check_command "diff"; then
        # Get currently loaded rules
        log_message "Info:  ✅ Getting currently loaded audit rules..."
        auditctl -l > "${loaded_rules_file}" 2> /dev/null || {
            log_message "Warning: ⚠️  Failed to get loaded audit rules"
            return 1
        }

        # Clean the rules file - remove ALL comment lines and empty lines
        log_message "Info:  ✅ Cleaning rules file for comparison..."
        grep -v '^[[:space:]]*#' "${rules_file}" | grep -v '^[[:space:]]*$' > "${clean_rules_file}" 2>&1 || true

        loaded_count="$(wc -l < "${loaded_rules_file}" 2> /dev/null || printf "0\n")"
        clean_count="$(wc -l < "${clean_rules_file}" 2> /dev/null || printf "0\n")"

        log_message "Info:  ✅ Loaded rules: ${loaded_count}, Configuration rules (non-comment): ${clean_count}"

        # Show sample of cleaned rules for verification
        log_message "Info:  ✅ Sample of cleaned configuration rules (first 5):"
        head -5 "${clean_rules_file}" | tee -a "${LOG_FILE}"

        # Calculate difference
        diff_count=0
        if [[ "${clean_count}" -gt "${loaded_count}" ]]; then
            diff_count=$((clean_count - loaded_count))
        else
            diff_count=$((loaded_count - clean_count))
        fi

        # Only show diff if files are reasonably sized
        if [[ "${diff_count}" -gt 1000 ]]; then
            log_message "Warning: ⚠️  Large difference in rule counts (${clean_count} configured vs ${loaded_count} loaded)"
            log_message "Info:  ✅ Showing first 10 loaded rules:"
            head -10 "${loaded_rules_file}" | tee -a "${LOG_FILE}"
        else
            log_message "Info:  ✅ Differences between configured and loaded rules (first 50 lines):"
            if diff -u "${clean_rules_file}" "${loaded_rules_file}" 2>&1 | head -50; then
                log_message "Info:  ✅ Rules are identical"
            else
                log_message "Warning: ⚠️  Rules differ from configuration"
            fi
        fi
    else
        log_message "Info:  ✅ diff or auditctl not available for rule comparison"
    fi
}

# Clean and validate audit rules - simplified version
# FIX 2: Enhanced clean_audit_rules function with better architecture handling
clean_audit_rules() {
    local input_file
    input_file="${1}"

    local output_file
    output_file="${2}"

    local filtered_input
    filtered_input="$(create_temp_file "filtered_rules")"

    local valid_rules
    valid_rules=0

    local invalid_rules
    invalid_rules=0

    local total_rules
    total_rules=0

    local arch
    arch="$(uname -m)"

    local date_stamp
    date_stamp="$(date)"

    log_message "Info:  ✅ Cleaning and validating audit rules..."
    log_message "Info:  ✅ System architecture: ${arch}"

    # Filter out problematic rules first
    filter_problematic_rules "${input_file}" "${filtered_input}"

    # Clear output file
    : > "${output_file}"

    # Add header
    {
        printf "# Cleaned audit rules - generated by script\n"
        printf "# Original file: %s\n" "${input_file}"
        printf "# Date: %s\n" "${date_stamp}"
        printf "# Architecture: %s\n" "${arch}"
        printf "\n"
    } >> "${output_file}"

    while IFS= read -r line; do
        # Skip empty lines
        if [[ -z "${line}" ]]; then
            printf "%s\n" "${line}" >> "${output_file}"
            continue
        fi

        # Keep comments as-is
        if [[ "${line}" =~ ^[[:space:]]*# ]]; then
            printf "%s\n" "${line}" >> "${output_file}"
            continue
        fi

        # Only process lines starting with "-"
        if [[ ! "${line}" =~ ^[[:space:]]*- ]]; then
            continue
        fi

        total_rules=$((total_rules + 1))

        # CRITICAL FIX: Architecture filtering
        # Skip 32-bit rules on 64-bit systems
        if [[ "${arch}" == "x86_64" ]]; then
            if [[ "${line}" =~ arch=b32 ]]; then
                printf "# REMOVED (32-bit rule on 64-bit system): %s\n" "${line}" >> "${output_file}"
                invalid_rules=$((invalid_rules + 1))
                continue
            fi
        else
            # Skip 64-bit rules on 32-bit systems
            if [[ "${line}" =~ arch=b64 ]]; then
                printf "# REMOVED (64-bit rule on 32-bit system): %s\n" "${line}" >> "${output_file}"
                invalid_rules=$((invalid_rules + 1))
                continue
            fi
        fi

        # Convert old syntax to new field syntax
        local converted_line="${line}"

        # Convert -k to -F key=
        if [[ "${line}" =~ [[:space:]]-k[[:space:]] ]] || [[ "${line}" =~ [[:space:]]-k$ ]]; then
            converted_line=$(printf "%s" "${converted_line}" | sed 's/\([[:space:]]\)-k[[:space:]]\+/\1-F key=/g;s/\([[:space:]]\)-k$/\1-F key=/')
        fi

        # Convert -p to -F perm=
        if [[ "${converted_line}" =~ [[:space:]]-p[[:space:]] ]]; then
            converted_line=$(printf "%s" "${converted_line}" | sed 's/\([[:space:]]\)-p[[:space:]]\+/\1-F perm=/g')
        fi

        # Use the converted line
        line="${converted_line}"

        # Check for file watch rules and validate paths
        local filepath
        filepath=""

        case "${line}" in
            *"-w "*)
                filepath=$(printf "%s" "${line}" | sed 's/.*-w[[:space:]]*//;s/[[:space:]].*//')
                ;;
            *"path="*)
                filepath=$(printf "%s" "${line}" | sed 's/.*path=//;s/[[:space:]].*//')
                ;;
            *"dir="*)
                filepath=$(printf "%s" "${line}" | sed 's/.*dir=//;s/[[:space:]].*//')
                # Try to create the directory if it doesn't exist
                if [[ -n "${filepath}" ]] && [[ ! -d "${filepath}" ]]; then
                    mkdir -p "${filepath}" 2>&1 || true
                fi
                ;;
        esac

        if [[ -n "${filepath}" ]]; then
            if [[ -e "${filepath}" ]] || [[ "${KEEP_MISSING_PATHS}" == "true" ]] || [[ "${filepath}" == *"*"* ]]; then
                printf "%s\n" "${line}" >> "${output_file}"
                valid_rules=$((valid_rules + 1))
            else
                printf "# REMOVED (path not found): %s\n" "${line}" >> "${output_file}"
                invalid_rules=$((invalid_rules + 1))
            fi
        else
            # Keep syscall rules
            printf "%s\n" "${line}" >> "${output_file}"
            valid_rules=$((valid_rules + 1))
        fi
    done < "${filtered_input}"

    log_message "Info:  ✅ Rule validation complete - Valid: ${valid_rules}, Invalid: ${invalid_rules}, Total: ${total_rules}"

    # Return success if we have any valid rules
    if [[ "${valid_rules}" -gt 0 ]]; then
        return 0
    else
        return 1
    fi
}

# Create minimal fallback ruleset
create_minimal_audit_rules() {
    local rules_file
    rules_file="${1}"

    log_message "Info: Creating minimal fallback audit ruleset..."

    {
        printf "%s\n" "# Minimal audit rules for basic monitoring"
        printf "%s\n" "# Generated by auditd test script"
        printf "%s\n" "-D"
        printf "%s\n" "-b 8192"
        printf "%s\n" "-r 1000" # Rate limit to 1000 messages/second
        printf "%s\n" "--backlog_wait_time 60000"
        printf "%s\n" "-f 1"
        printf "%s\n" ""
        printf "%s\n" "# Basic authentication monitoring"
        printf "%s\n" "-w /etc/passwd -F perm=wa -F key=passwd_changes"
        printf "%s\n" "-w /etc/shadow -F perm=wa -F key=shadow_changes"
        printf "%s\n" "-w /etc/group -F perm=wa -F key=group_changes"
        printf "%s\n" "-w /etc/sudoers -F perm=wa -F key=sudoers_changes"
        printf "%s\n" "-w /etc/sudoers.d/ -F perm=wa -F key=sudoers_changes"
        printf "%s\n" ""
        printf "%s\n" "# SSH configuration"
        printf "%s\n" "-w /etc/ssh/sshd_config -F perm=wa -F key=sshd_config_changes"
        printf "%s\n" ""
        printf "%s\n" "# System calls - command execution (MITRE ATT&CK T1059)"
        printf "%s\n" "-a always,exit -F arch=b64 -S execve -F key=T1059_CommandLine_Interface"
        printf "%s\n" ""
        printf "%s\n" "# Network connections (MITRE ATT&CK T1043)"
        printf "%s\n" "-a always,exit -F arch=b64 -S connect,accept,bind -F key=T1043_Commonly_Used_Port"
        printf "%s\n" ""
        printf "%s\n" "# File operations (MITRE ATT&CK T1070.004)"
        printf "%s\n" "-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F key=T1070.004_Indicator_Removal_File_Deletion"
        printf "%s\n" ""
        printf "%s\n" "# Data access (MITRE ATT&CK T1005)"
        printf "%s\n" "-a always,exit -F arch=b64 -S open,openat -F exit=-EACCES -F key=T1005_Data_From_Local_System"
        printf "%s\n" "-a always,exit -F arch=b64 -S open,openat -F exit=-EPERM -F key=T1005_Data_From_Local_System"
        printf "%s\n" ""
        printf "%s\n" "# Privilege escalation (MITRE ATT&CK T1548)"
        printf "%s\n" "-a always,exit -F arch=b64 -S setuid,setgid,setreuid,setregid -F key=T1548_Abuse_Elevation_Control_Mechanism"
        printf "%s\n" ""
        printf "%s\n" "# Process tracking (MITRE ATT&CK T1057)"
        printf "%s\n" "-a always,exit -F arch=b64 -S kill -F key=T1057_Process_Discovery"
        printf "%s\n" ""
        printf "%s\n" "# Service operations (MITRE ATT&CK T1489 and T1543.002)"
        printf "%s\n" "-a always,exit -F arch=b64 -S init_module,delete_module -F key=T1543.002_Systemd_Service"
        printf "%s\n" ""
        printf "%s\n" "# Software deployment (MITRE ATT&CK T1072)"
        printf "%s\n" "-w /usr/bin/apt -F perm=x -F key=T1072_Software_Deployment_Tools"
        printf "%s\n" "-w /usr/bin/apt-get -F perm=x -F key=T1072_Software_Deployment_Tools"
        printf "%s\n" "-w /usr/bin/dpkg -F perm=x -F key=T1072_Software_Deployment_Tools"
        printf "%s\n" "-w /usr/bin/yum -F perm=x -F key=T1072_Software_Deployment_Tools"
        printf "%s\n" "-w /usr/bin/dnf -F perm=x -F key=T1072_Software_Deployment_Tools"
        printf "%s\n" "-w /usr/bin/rpm -F perm=x -F key=T1072_Software_Deployment_Tools"
        printf "%s\n" ""
        printf "%s\n" "# Make configuration immutable (must be last)"
        printf "%s\n" "# -e 2"
    } > "${rules_file}"

    log_message "Info:  ✅ Minimal ruleset created with essential monitoring rules (using -F perm= and -F key= syntax)"
}

# Filter out problematic audit rules that are known to cause syntax errors
# This function now properly handles all problematic rule patterns
filter_problematic_rules() {
    local input_file
    input_file="${1}"

    local output_file
    output_file="${2}"

    if [[ ! -f "${input_file}" ]]; then
        log_message "Error: ❌ Input file ${input_file} does not exist"
        return 1
    fi

    log_message "Info:  ✅ Filtering out known problematic rules from ${input_file}..."

    # Create filtered rules file with comprehensive filtering
    # Fix missing -a flags and filter out problematic patterns
    cat "${input_file}" |
        # First, fix rules missing the -a flag
        sed -E 's/^[[:space:]]*(always,exit[[:space:]])/-a \1/g' |
        sed -E 's/^[[:space:]]*(always,exclude[[:space:]])/-a \1/g' |
        # Filter out rules with -C field comparisons (not supported in all versions)
        grep -v -E "^\s*-a\s+always,exit\s+.*-C\s+" |
        # Filter out rules with msgtype in exclude rules
        grep -v -E "^\s*-a\s+always,exclude\s+.*msgtype=" |
        # Fix any remaining rules without -a flag
        sed -E 's/^[[:space:]]*(always,[a-z]+)([[:space:]]|$)/-a \1\2/g' |
        # Remove duplicate spaces
        sed -E 's/[[:space:]]+/ /g' |
        # Filter out unsupported syscalls
        grep -v -E "fexecve|semop|semtimedop|execveat" |
        # Filter out unsupported fields
        grep -v -E "obj_user|obj_role|obj_type|proto|socket" > "${output_file}" 2>&1 || true

    local original_count
    original_count=$(grep "^\s*-" "${input_file}" 2> /dev/null | wc -l)

    local filtered_count
    filtered_count=$(grep "^\s*-" "${output_file}" 2> /dev/null | wc -l)

    log_message "Info:  ✅ Filtered rules - Original: ${original_count}, After filtering: ${filtered_count}"
}

# Test individual audit rules and categorize errors
# FIX 3: Fixed test_individual_audit_rules function to handle SIGPIPE
test_individual_audit_rules() {
    local rules_file
    rules_file="${1}"

    local line

    local rule_number
    rule_number=0

    local total_rules
    total_rules=0

    local successful_rules
    successful_rules=0

    local failed_rules
    failed_rules=0

    local output

    local error_type

    local test_results_file
    test_results_file="$(create_temp_file "test_results")"

    local successful_rules_file
    if [[ -n "${2:-}" ]]; then
        successful_rules_file="${2}"
    else
        successful_rules_file="$(create_temp_file "successful_rules")"
    fi

    # Error counters
    local errors_rule_exists
    errors_rule_exists=0

    local errors_syscall_unknown
    errors_syscall_unknown=0

    local errors_field_unknown
    errors_field_unknown=0

    local errors_permission_denied
    errors_permission_denied=0

    local errors_invalid_syntax
    errors_invalid_syntax=0

    local errors_arch_mismatch
    errors_arch_mismatch=0

    local errors_bad_keyword
    errors_bad_keyword=0

    local errors_other
    errors_other=0

    # Associative array to track unique error messages
    declare -A unique_errors

    log_message "Info:  ✅ ==============================================================================="
    log_message "Info:  ✅ === INDIVIDUAL AUDIT RULE TESTING ==="
    log_message "Info:  ✅ ==============================================================================="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test individual audit rules"
        return 0
    fi

    if ! check_command "auditctl"; then
        log_message "Error: ❌ auditctl not available, skipping individual rule testing"
        return 1
    fi

    # Flush all existing rules
    log_message "Info:  ✅ Flushing all existing audit rules..."
    auditctl -D 2>&1 | tee -a "${LOG_FILE}" 2>&1 || true

    # Clear test results files
    : > "${test_results_file}"
    : > "${successful_rules_file}"

    # Add header to successful rules file
    {
        printf "# Audit rules that passed individual testing\n"
        printf "# Generated: %s\n" "$(date)"
        printf "# Source: %s\n" "${rules_file}"
        printf "\n"
    } > "${successful_rules_file}"

    log_message "Info:  ✅ Testing individual rules from ${rules_file}..."

    # Get system architecture once (normalized)
    local current_arch
    case "$(uname -m)" in
        x86_64 | amd64) current_arch="x86_64" ;;
        i386 | i686) current_arch="i386" ;;
        aarch64 | arm64) current_arch="arm64" ;;
        *) current_arch="$(uname -m)" ;;
    esac

    # Read rules file and test each rule
    while IFS= read -r line; do
        # Keep comments and empty lines in successful rules file for context
        if [[ -z "${line}" ]] || [[ "${line}" =~ ^[[:space:]]*# ]]; then
            printf "%s\n" "${line}" >> "${successful_rules_file}"
            continue
        fi

        # Only process lines starting with "-"
        if [[ ! "${line}" =~ ^[[:space:]]*- ]]; then
            continue
        fi

        # Skip architecture-specific rules that don't match current system
        #if [[ "${current_arch}" == "x86_64" ]] && [[ "${line}" =~ arch=b32 ]]; then
        #	log_message "Info:  ✅ SKIPPED: 32-bit rule on 64-bit system"
        #	printf "# SKIPPED (32-bit on 64-bit): %s\n" "${line}" >>"${successful_rules_file}"
        #	continue
        #fi

        if [[ "${current_arch}" != "x86_64" ]] && [[ "${line}" =~ arch=b64 ]]; then
            log_message "Info:  ✅ SKIPPED: 64-bit rule on 32-bit system"
            printf "# SKIPPED (64-bit on 32-bit): %s\n" "${line}" >> "${successful_rules_file}"
            continue
        fi

        rule_number=$((rule_number + 1))
        total_rules=$((total_rules + 1))

        # Test the rule and capture output
        output="$(auditctl ${line} 2>&1)" 2>&1 || true

        # Check if rule was successful or failed
        if [[ -z "${output}" ]] || [[ "${output}" =~ ^"No rules" ]]; then
            # Rule added successfully
            successful_rules=$((successful_rules + 1))
            printf "%s\n" "${line}" >> "${successful_rules_file}"
        else
            # Rule failed - categorize the error
            failed_rules=$((failed_rules + 1))

            # Track unique error message
            unique_errors["${output}"]=$((${unique_errors["${output}"]:-0} + 1))

            # Categorize error type
            case "${output}" in
                *"Rule exists"*)
                    error_type="RULE_EXISTS"
                    errors_rule_exists=$((errors_rule_exists + 1))
                    ;;
                *"Syscall name unknown"*)
                    error_type="SYSCALL_UNKNOWN"
                    errors_syscall_unknown=$((errors_syscall_unknown + 1))
                    ;;
                *"Field"*"unknown"*)
                    error_type="FIELD_UNKNOWN"
                    errors_field_unknown=$((errors_field_unknown + 1))
                    ;;
                *"Permission denied"*)
                    error_type="PERMISSION_DENIED"
                    errors_permission_denied=$((errors_permission_denied + 1))
                    ;;
                *"bad keyword"*)
                    error_type="BAD_KEYWORD"
                    errors_bad_keyword=$((errors_bad_keyword + 1))
                    ;;
                *"Invalid argument"*)
                    error_type="INVALID_SYNTAX"
                    errors_invalid_syntax=$((errors_invalid_syntax + 1))
                    ;;
                *"arch"*)
                    error_type="ARCH_MISMATCH"
                    errors_arch_mismatch=$((errors_arch_mismatch + 1))
                    ;;
                *)
                    error_type="OTHER"
                    errors_other=$((errors_other + 1))
                    ;;
            esac

            printf "# FAILED (%s): %s\n" "${error_type}" "${line}" >> "${successful_rules_file}"
        fi

        # Clear the rule after testing to avoid "Rule exists" errors
        auditctl -D 2>&1 || true

        # Progress indicator every 100 rules
        if [[ $((rule_number % 100)) -eq 0 ]]; then
            log_message "Info:  ✅ Progress: Tested ${rule_number} rules..."
        fi

    done < "${rules_file}"

    # Generate summary report
    log_message "Info:  ✅ ==============================================================================="
    log_message "Info:  ✅ === INDIVIDUAL RULE TEST SUMMARY ==="
    log_message "Info:  ✅ ==============================================================================="
    log_message "Info:  ✅ Total Rules Tested:        ${total_rules}"

    local success_pct
    success_pct=0

    local fail_pct
    fail_pct=0

    if [[ "${total_rules}" -gt 0 ]]; then
        success_pct=$((successful_rules * 100 / total_rules))
        fail_pct=$((failed_rules * 100 / total_rules))
    fi
    log_message "Info:  ✅ Successful Rules:          ${successful_rules} (${success_pct}%)"
    log_message "Info:  ✅ Failed Rules:              ${failed_rules} (${fail_pct}%)"
    log_message "Info:  ✅ -------------------------------------------------------------------------------"
    log_message "Info:  ✅ ERROR BREAKDOWN:"
    log_message "Info:  ✅   Rule Already Exists:     ${errors_rule_exists}"
    log_message "Info:  ✅   Unknown Syscall:         ${errors_syscall_unknown}"
    log_message "Info:  ✅   Unknown Field:           ${errors_field_unknown}"
    log_message "Info:  ✅   Permission Denied:       ${errors_permission_denied}"
    log_message "Info:  ✅   Invalid Syntax:          ${errors_invalid_syntax}"
    log_message "Info:  ✅   Architecture Mismatch:   ${errors_arch_mismatch}"
    log_message "Info:  ✅   Bad Keyword Errors:      ${errors_bad_keyword}"
    log_message "Info:  ✅   Other Errors:            ${errors_other}"
    log_message "Info:  ✅ ==============================================================================="

    # Use a while loop instead of piping to head
    log_message "UNIQUE ERROR MESSAGES:"
    local count
    count=0

    for error_msg in "${!unique_errors[@]}"; do
        if [[ ${count} -lt 50 ]]; then
            log_message "  - ${error_msg}"
            count=$((count + 1))
        else
            break
        fi
    done
    log_message "==============================================================================="

    # Store results in report
    REPORT[rules_tested]="${total_rules}"
    REPORT[rules_successful]="${successful_rules}"
    REPORT[rules_failed]="${failed_rules}"

    # Flush rules again after testing
    log_message "Info: Flushing test rules..."
    auditctl -D 2>&1 | tee -a "${LOG_FILE}" 2>&1 || true

    return 0
}

# Create more robust minimal fallback ruleset for 64-bit systems
create_minimal_audit_rules() {
    local rules_file
    rules_file="${1}"

    local arch
    arch="$(uname -m)"

    log_message "Info: Creating minimal fallback audit ruleset for ${arch}..."

    {
        printf "# Minimal audit rules for basic monitoring\n"
        printf "# Generated by auditd test script\n"
        printf "# Architecture: %s\n" "${arch}"
        printf "-D\n"
        printf "-b 8192\n"
        printf "-r 1000\n" # Rate limit to 1000 messages/second
        printf "--backlog_wait_time 60000\n"
        printf "-f 1\n"
        printf "\n"
        printf "# Basic authentication monitoring\n"
        printf "-w /etc/passwd -F perm=wa -F key=passwd_changes\n"
        printf "-w /etc/shadow -F perm=wa -F key=shadow_changes\n"
        printf "-w /etc/group -F perm=wa -F key=group_changes\n"
        printf "-w /etc/sudoers -F perm=wa -F key=sudoers_changes\n"
        printf "-w /etc/sudoers.d/ -F perm=wa -F key=sudoers_changes\n"
        printf "\n"
        printf "# SSH configuration\n"
        printf "-w /etc/ssh/sshd_config -F perm=wa -F key=sshd_config_changes\n"
        printf "\n"

        # Only add architecture-specific syscall rules if on 64-bit
        if [[ "${arch}" == "x86_64" ]]; then
            printf "# System calls for 64-bit systems\n"
            printf "-a always,exit -F arch=b64 -S execve -F key=command_execution\n"
            printf "-a always,exit -F arch=b64 -S connect,accept,bind -F key=network_connections\n"
            printf "-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F key=file_deletion\n"
            printf "-a always,exit -F arch=b64 -S open,openat -F exit=-EACCES -F key=access_denied\n"
            printf "-a always,exit -F arch=b64 -S open,openat -F exit=-EPERM -F key=permission_denied\n"
            printf "-a always,exit -F arch=b64 -S setuid,setgid,setreuid,setregid -F key=privilege_escalation\n"
            printf "-a always,exit -F arch=b64 -S kill -F key=process_termination\n"
            printf "-a always,exit -F arch=b64 -S init_module,delete_module -F key=kernel_modules\n"
        else
            printf "# System calls for 32-bit systems\n"
            printf "-a always,exit -F arch=b32 -S execve -F key=command_execution\n"
            printf "-a always,exit -F arch=b32 -S connect,accept,bind -F key=network_connections\n"
            printf "-a always,exit -F arch=b32 -S unlink,unlinkat,rename,renameat -F key=file_deletion\n"
            printf "-a always,exit -F arch=b32 -S open,openat -F exit=-EACCES -F key=access_denied\n"
            printf "-a always,exit -F arch=b32 -S open,openat -F exit=-EPERM -F key=permission_denied\n"
            printf "-a always,exit -F arch=b32 -S setuid,setgid,setreuid,setregid -F key=privilege_escalation\n"
            printf "-a always,exit -F arch=b32 -S kill -F key=process_termination\n"
            printf "-a always,exit -F arch=b32 -S init_module,delete_module -F key=kernel_modules\n"
        fi

        printf "\n"
        printf "# Software deployment monitoring\n"
        printf "-w /usr/bin/apt -F perm=x -F key=apt_execution\n"
        printf "-w /usr/bin/apt-get -F perm=x -F key=apt_get_execution\n"
        printf "-w /usr/bin/dpkg -F perm=x -F key=dpkg_execution\n"
        printf "-w /usr/bin/yum -F perm=x -F key=yum_execution\n"
        printf "-w /usr/bin/dnf -F perm=x -F key=dnf_execution\n"
        printf "-w /usr/bin/rpm -F perm=x -F key=rpm_execution\n"
        printf "\n"
        printf "# Make configuration immutable (must be last)\n"
        printf "# -e 2\n"
    } > "${rules_file}"

    log_message "✅ Minimal ruleset created with essential monitoring rules for ${arch}"
}

# Linux auditd configuration with enhanced logging
configure_linux_auditd() {
    local auditd_conf
    auditd_conf="/etc/audit/auditd.conf"

    local journald_conf
    journald_conf="/etc/systemd/journald.conf"

    local temp_rules_file
    temp_rules_file="$(create_temp_file "best_practices")"

    local original_rules_file
    original_rules_file="$(create_temp_file "original_rules_retest")"

    local temp_rules_file
    temp_rules_file="$(create_temp_file "best_practices_retest")"

    local rules_file_dest
    rules_file_dest="/etc/audit/audit.rules"

    local audit_rules_dir
    audit_rules_dir="/etc/audit/rules.d"

    local file_size
    local line_count
    local file
    local backup_name
    local total_rules
    local loaded_count
    local installed_size
    local installed_lines
    local rule_count_a
    local rule_count_w
    local rule_count_d
    local attempt
    local max_attempts
    local error_count

    local error_threshold
    error_threshold=4500 # Maximum acceptable errors

    local non_comment_lines

    local current_rules_file
    current_rules_file="$(create_temp_file "current_loaded")"

    local diff_output_file
    diff_output_file="$(create_temp_file "rules_diff")"

    original_rules_file="$(create_temp_file "original_rules")" # Keep original copy
    cleaned_rules_file="$(create_temp_file "cleaned_rules")"

    log_message "Info:  ✅ === Configuring Linux auditd ==="

    if ! confirm_action "Configure auditd settings?"; then
        log_message "Info:  ✅ Skipping auditd configuration"
        return 0
    fi

    # Check if audit directory exists
    if [[ ! -d "/etc/audit" ]]; then
        log_message "Info:  ✅ Creating /etc/audit directory"
        if [[ "${DRY_RUN}" != "true" ]]; then
            mkdir -p -v "/etc/audit"
        fi
    fi

    # Create rules.d directory if it doesn't exist
    if [[ ! -d "${audit_rules_dir}" ]]; then
        log_message "Info:  ✅ Creating ${audit_rules_dir} directory"
        if [[ "${DRY_RUN}" != "true" ]]; then
            mkdir -p -v "${audit_rules_dir}"
        fi
    fi

    # Capture current loaded rules BEFORE making any changes
    log_message "Info:  ✅ === Capturing Current Active Audit Rules ==="
    if check_command "auditctl"; then
        log_message "Info:  ✅ Getting currently loaded audit rules..."
        auditctl -l > "${current_rules_file}" 2> /dev/null || {
            log_message "Warning: ⚠️  Failed to get current audit rules"
            printf "No rules\n" > "${current_rules_file}"
        }

        local current_rules_count
        current_rules_count="$(wc -l < "${current_rules_file}" 2> /dev/null || printf "0\n")"

        log_message "Info:  ✅ Currently loaded rules count: ${current_rules_count}"

        # Log first 20 lines of current rules
        log_message "Info:  ✅ Sample of currently loaded rules (first 20 lines):"
        head -20 "${current_rules_file}" 2> /dev/null | tee -a "${LOG_FILE}" 2>&1 || true
        log_message "==============================================================================="
        # Compute baseline counts for rules starting with -a containing -F dir=/-F path= by arch (b32/b64)
        # a: -a ... -F dir= ... -F arch=b32
        # b: -a ... -F dir= ... -F arch=b64
        # e: -a ... -F path= ... -F arch=b32
        # f: -a ... -F path= ... -F arch=b64
        if [[ -f "${current_rules_file}" ]]; then
            local __a __b __e __f
            __a=$(awk '/^[[:space:]]*-a/ && /-F dir=/ && /-F arch=b32/ && !/^[[:space:]]*#/ {count++} END {print count+0}' "${current_rules_file}" 2>/dev/null)
            __b=$(awk '/^[[:space:]]*-a/ && /-F dir=/ && /-F arch=b64/ && !/^[[:space:]]*#/ {count++} END {print count+0}' "${current_rules_file}" 2>/dev/null)
            __e=$(awk '/^[[:space:]]*-a/ && /-F path=/ && /-F arch=b32/ && !/^[[:space:]]*#/ {count++} END {print count+0}' "${current_rules_file}" 2>/dev/null)
            __f=$(awk '/^[[:space:]]*-a/ && /-F path=/ && /-F arch=b64/ && !/^[[:space:]]*#/ {count++} END {print count+0}' "${current_rules_file}" 2>/dev/null)
            REPORT[initial_dir_b32]="${__a:-0}"
            REPORT[initial_dir_b64]="${__b:-0}"
            REPORT[initial_path_b32]="${__e:-0}"
            REPORT[initial_path_b64]="${__f:-0}"
            log_message "Info:  ✅ Baseline counts captured (before flushing): dir b32=${REPORT[initial_dir_b32]:-0}, dir b64=${REPORT[initial_dir_b64]:-0}, path b32=${REPORT[initial_path_b32]:-0}, path b64=${REPORT[initial_path_b64]:-0}"
            
            # Extract and analyze -F key= information from rules starting with -a
            local __keys_file __no_arch_file
            __keys_file="$(create_temp_file "audit_keys")"
            __no_arch_file="$(create_temp_file "no_arch_rules")"
            
            # Extract all -F key= values from rules starting with -a
            awk '/^[[:space:]]*-a/ && !/^[[:space:]]*#/ && /-F[[:space:]]+key=/ {
                match($0, /-F[[:space:]]+key=([^[:space:]]+)/, arr)
                if (arr[1]) print arr[1]
            }' "${current_rules_file}" 2> /dev/null | sort -u > "${__keys_file}" || true
            
            # Find rules starting with -a but without arch=b32 or arch=b64
            awk '/^[[:space:]]*-a/ && !/^[[:space:]]*#/ && !/arch=b32/ && !/arch=b64/ {print}' "${current_rules_file}" 2> /dev/null > "${__no_arch_file}" || true
            
            # Count unique keys and no-arch rules
            local __unique_keys_count __no_arch_count
            __unique_keys_count=$(wc -l < "${__keys_file}" 2> /dev/null | tr -d ' ')
            __no_arch_count=$(wc -l < "${__no_arch_file}" 2> /dev/null | tr -d ' ')
            
            REPORT[initial_unique_keys]="${__unique_keys_count:-0}"
            REPORT[initial_no_arch_rules]="${__no_arch_count:-0}"
            
            # Store the actual keys and no-arch rules for later display
            if [[ -f "${__keys_file}" ]]; then
                REPORT[initial_keys_list]="$(cat "${__keys_file}" 2> /dev/null | tr '\n' ',' | sed 's/,$//')"
            fi
            if [[ -f "${__no_arch_file}" ]]; then
                REPORT[initial_no_arch_list]="$(head -10 "${__no_arch_file}" 2> /dev/null | tr '\n' '|' | sed 's/|$//')"
            fi
            
            log_message "Info:  ✅ Key analysis (before flushing): unique keys=${REPORT[initial_unique_keys]:-0}, no-arch rules=${REPORT[initial_no_arch_rules]:-0}"
            
            # Clean up temp files
            rm -f "${__keys_file}" "${__no_arch_file}" 2> /dev/null || true
        fi
    fi

    # Check and clean existing audit.rules files
    log_message "Info:  ✅ Checking existing audit.rules files..."
    for file in "${rules_file_dest}" "${audit_rules_dir}/audit.rules" "${audit_rules_dir}/99-finalize.rules" "${audit_rules_dir}"/*.rules; do
        if [[ -f "${file}" ]]; then
            file_size="$(stat -c%s "${file}" 2> /dev/null || printf "0\n")"
            line_count="$(wc -l < "${file}" 2> /dev/null || printf "0\n")"
            log_message "Info:  ✅ Existing ${file}: ${file_size} bytes, ${line_count} lines"

            # Check if file is corrupted (too large - over 15000 lines or duplicated content)
            if [[ ${line_count} -gt 15000 ]]; then
                log_message "Warning: ⚠️  ${file} appears corrupted (${line_count} lines > 15000). Backing up and removing..."
                backup_name="${file}.corrupted.$(date +%Y%m%d_%H%M%S)"
                if [[ "${DRY_RUN}" != "true" ]]; then
                    mv -v "${file}" "${backup_name}" 2>&1 || true
                fi
                log_message "Info:  ✅ Corrupted file backed up to: ${backup_name}"

                # Show first signs of corruption for debugging
                log_message "Info:  ✅ First 10 lines of corrupted file:"
                head -10 "${backup_name}" 2> /dev/null | tee -a "${LOG_FILE}" 2>&1 || true
            elif [[ ${file_size} -eq 0 ]]; then
                log_message "Warning: ⚠️  ${file} is empty, removing..."
                if [[ "${DRY_RUN}" != "true" ]]; then
                    rm -f -v "${file}"
                fi
            fi
        fi
    done

    # Clean up any temporary download files from previous runs
    if [[ "${DRY_RUN}" != "true" ]]; then
        rm -f -v "${temp_rules_file}" 2>&1 || true
        rm -f -v "${original_rules_file}" 2>&1 || true
        rm -f -v "${cleaned_rules_file}" 2>&1 || true
        rm -f -v "${current_rules_file}" 2>&1 || true
    fi

    # Download audit rules
    log_message "Info:  ✅ Downloading audit rules..."
    log_message "Info:  ✅ Source URL: ${RULES_URL}"
    if [[ "${DRY_RUN}" != "true" ]]; then
        rm -f -v "${temp_rules_file}" 2>&1 || true
    fi

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would download audit rules from ${RULES_URL}"
    elif check_command "wget"; then
        log_message "Info:  ✅ Using wget with secure options to download audit rules..."
        wget --secure-protocol=auto \
            --https-only \
            --continue \
            --verbose \
            --tries=10 \
            --check-certificate \
            -O "${temp_rules_file}" \
            "${RULES_URL}" 2>&1 | tee -a "${LOG_FILE}" || {
            log_message "Error: ❌ Failed to download audit rules with wget"
            # Try with curl as fallback
            if check_command "curl"; then
                log_message "Info: Attempting download with curl as fallback..."
                curl --ssl-reqd \
                    --retry 10 \
                    --retry-delay 2 \
                    --connect-timeout 30 \
                    --max-time 300 \
                    --progress-bar \
                    --fail \
                    --location \
                    -o "${temp_rules_file}" \
                    "${RULES_URL}" 2>&1 | tee -a "${LOG_FILE}" || {
                    log_message "Error: ❌ Failed to download audit rules with curl"
                    return 1
                }
            else
                return 1
            fi
        }
    elif check_command "curl"; then
        log_message "Info:  ✅ Using curl with secure options to download audit rules..."
        log_message "Info:  ✅ Source URL: ${RULES_URL}"
        curl --ssl-reqd \
            --retry 10 \
            --retry-delay 2 \
            --connect-timeout 30 \
            --max-time 300 \
            --progress-bar \
            --fail \
            --location \
            -o "${temp_rules_file}" \
            "${RULES_URL}" 2>&1 | tee -a "${LOG_FILE}" || {
            log_message "Error: ❌ Failed to download audit rules with curl"
            return 1
        }
    else
        log_message "Error: ❌ Neither wget nor curl available for downloading rules"
        return 1
    fi

    # SAVE ORIGINAL RULES BEFORE ANY CLEANING
    if [[ "${DRY_RUN}" != "true" ]] && [[ -f "${temp_rules_file}" ]]; then
        log_message "Info:  ✅ Saving original rules before cleaning..."
        cp -f -p -v "${temp_rules_file}" "${original_rules_file}"
    fi

    # Verify downloaded file (skip in dry run)
    if [[ "${DRY_RUN}" != "true" ]] && [[ -f "${temp_rules_file}" ]]; then
        file_size="$(stat -c%s "${temp_rules_file}" 2> /dev/null || printf "0\n")"
        line_count="$(wc -l < "${temp_rules_file}" 2> /dev/null || printf "0\n")"
        log_message "Info:  ✅ Downloaded rules file: ${file_size} bytes, ${line_count} lines"

        # Check file size (adjusted for larger files - up to 1MB)
        if [[ ${file_size} -lt 1000 ]]; then
            log_message "Error: ❌ Downloaded file too small (${file_size} bytes)"
            return 1
        elif [[ ${file_size} -gt 1048576 ]]; then
            log_message "Warning: ⚠️  Downloaded file very large (${file_size} bytes, >1MB)"
        fi

        # Check line count (adjusted to allow up to 15000 lines)
        if [[ ${line_count} -lt 10 ]]; then
            log_message "Error: ❌ Downloaded rules file too small (${line_count} lines)"
            return 1
        elif [[ ${line_count} -gt 25000 ]]; then
            log_message "Error: ❌ Downloaded rules file appears invalid (${line_count} lines, >15000)"
            return 1
        fi

        # Check for HTML error pages (GitLab might return HTML on error)
        if head -n 5 "${temp_rules_file}" | grep -qi "<!DOCTYPE\|<html\|404\|error\|gitlab"; then
            log_message "Error: ❌ Downloaded file appears to be an HTML error page"
            log_message "Info:  ✅ First 20 lines of downloaded file:"
            head -20 "${temp_rules_file}" | tee -a "${LOG_FILE}"
            return 1
        fi

        # Check for valid audit rule syntax (should have -a, -w, or -D lines)
        # Account for possible leading whitespace
        if ! grep -q '^[[:space:]]*-[aAwD]' "${temp_rules_file}"; then
            log_message "Error: ❌ Downloaded file doesn't contain valid audit rules"
            log_message "Info:  ✅ First 10 lines of file:"
            head -10 "${temp_rules_file}" | tee -a "${LOG_FILE}"
            return 1
        fi

        # Count different types of rules for verification (excluding comments)
        rule_count_a="$(grep -c '^[[:space:]]*-a' "${temp_rules_file}" 2> /dev/null || printf "0\n")"
        rule_count_w="$(grep -c '^[[:space:]]*-w' "${temp_rules_file}" 2> /dev/null || printf "0\n")"
        rule_count_d="$(grep -c '^[[:space:]]*-D' "${temp_rules_file}" 2> /dev/null || printf "0\n")"
        log_message "Info:  ✅ Rule counts: -a rules: ${rule_count_a}, -w rules: ${rule_count_w}, -D rules: ${rule_count_d}"

        # Count actual non-comment lines for accurate comparison
        non_comment_lines="$(awk '!/^[[:space:]]*#/ && !/^[[:space:]]*$/ && NF > 0' "${temp_rules_file}" | wc -l)"
        log_message "Info:  ✅ Total non-comment lines: ${non_comment_lines}"

        # Show sample of downloaded rules for verification
        log_message "Info:  ✅ Sample of downloaded audit rules (first 15 valid rules):"
        awk '!/^[[:space:]]*#/ && !/^[[:space:]]*$/ && NF > 0 {print; n++} n==15 {exit}' "${temp_rules_file}" | tee -a "${LOG_FILE}"

        log_message "Info:  ✅ Downloaded rules file validation passed"
    elif [[ "${DRY_RUN}" != "true" ]]; then
        log_message "Error: ❌ Failed to download rules file"
        return 1
    fi

    # Clean and validate audit rules (skip in dry run)
    if [[ "${DRY_RUN}" != "true" ]]; then
        log_message "Info:  ✅ Cleaning audit rules for system compatibility..."
        if clean_audit_rules "${temp_rules_file}" "${cleaned_rules_file}"; then
            log_message "Info:  ✅ Audit rules cleaned successfully"
            # Use cleaned rules
            cp -f -p -v "${cleaned_rules_file}" "${temp_rules_file}"
        else
            log_message "Warning: ⚠️  Too many invalid rules detected, using minimal ruleset"
            create_minimal_audit_rules "${temp_rules_file}"
        fi

        # TEST INDIVIDUAL RULES BEFORE BULK LOADING (FIRST PASS)
        log_message "Info:  ✅ ==============================================================================="
        log_message "Info:  ✅ === TESTING INDIVIDUAL AUDIT RULES (FIRST PASS - BEFORE PACKAGE INSTALLATION) ==="
        log_message "Info:  ✅ ==============================================================================="

        if [[ "${SKIP_RULE_TESTING:-false}" == "true" ]]; then
            log_message "Info:  ✅ Skipping individual rule testing (--skip-rule-testing specified)"
        elif [[ "${SKIP_INDIVIDUAL_RULE_TESTING:-false}" == "true" ]]; then
            log_message "Info:  ✅ Skipping individual rule testing (too many errors detected previously)"
        elif confirm_action "Test each audit rule individually to identify failures (first pass)?"; then
            test_individual_audit_rules "${temp_rules_file}"

            # Store first pass results
            REPORT[rules_tested_first_pass]="${REPORT[rules_tested]:-0}"
            REPORT[rules_successful_first_pass]="${REPORT[rules_successful]:-0}"
            REPORT[rules_failed_first_pass]="${REPORT[rules_failed]:-0}"

            # Check if too many rules failed
            if [[ -n "${REPORT[rules_failed]}" ]] && [[ -n "${REPORT[rules_tested]}" ]]; then
                local failure_rate
                if [[ "${REPORT[rules_tested]}" -gt 0 ]]; then
                    failure_rate=$(((REPORT[rules_failed] * 100) / REPORT[rules_tested]))
                    if [[ "${failure_rate}" -gt 50 ]]; then
                        log_message "Warning: ⚠️  High failure rate (${failure_rate}%) detected in first pass"
                        log_message "Info:  ✅ This is expected - many paths don't exist yet"
                        log_message "Info:  ✅ Rules will be re-tested after package installation"
                    fi
                fi
            fi
        else
            log_message "Info:  ✅ Skipping individual rule testing (first pass)"
        fi

        # LOG THE COMPLETE AUDIT RULES FILE BEFORE INJECTION
        log_message "Info:  ✅ ==============================================================================="
        log_message "Info:  ✅ === AUDIT RULES TO BE INJECTED (Complete File) ==="
        log_message "Info:  ✅ ==============================================================================="
        log_message "Info:  ✅ File path: ${temp_rules_file}"
        log_message "Info:  ✅ File size: $(stat -c%s "${temp_rules_file}" 2> /dev/null || printf "unknown\n") bytes"
        log_message "Info:  ✅ Total lines: $(wc -l < "${temp_rules_file}" 2> /dev/null || printf "unknown\n")"
        log_message "Info:  ✅ Non-comment lines: $(grep -v '^[[:space:]]*#' "${temp_rules_file}" | grep -v '^[[:space:]]*$' | wc -l 2> /dev/null || printf "unknown\n")"
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        log_message "Info:  ✅ === BEGIN AUDIT RULES FILE ==="
        cat "${temp_rules_file}" >> "${LOG_FILE}" 2> /dev/null || log_message "Error: ❌ Could not read rules file"
        log_message "Info:  ✅ === END AUDIT RULES FILE ==="
        log_message "Info:  ✅ ==============================================================================="
    fi

    # Install audit rules
    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would install audit rules to ${rules_file_dest}"
    else
        log_message "Info:  ✅ Installing audit rules..."
        rm -f -v "${rules_file_dest}" "${audit_rules_dir}/audit.rules" 2>&1 || true
        cp -f -p -v "${temp_rules_file}" "${rules_file_dest}"
        cp -f -p -v "${temp_rules_file}" "${audit_rules_dir}/audit.rules"

        # Verify installation
        log_message "Info:  ✅ Verifying installed rules..."
        for file in "${rules_file_dest}" "${audit_rules_dir}/audit.rules"; do
            if [[ -f "${file}" ]]; then
                installed_size="$(stat -c%s "${file}" 2> /dev/null || printf "0\n")"
                installed_lines="$(wc -l < "${file}" 2> /dev/null || printf "0\n")"
                log_message "Info:  ✅ Installed ${file}: ${installed_size} bytes, ${installed_lines} lines"

                # Set proper permissions
                chmod -v 640 "${file}" 2>&1 || true
                chown -v root:root "${file}" 2>&1 || true
            else
                log_message "Error: ❌ Failed to install ${file}"
            fi
        done
    fi

    # Configure auditd.conf
    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would configure ${auditd_conf}"
    else
        log_message "Info:  ✅ Configuring auditd.conf..."
        REPORT[configs_modified]=$((REPORT[configs_modified] + 1))
        cat > "${auditd_conf}" << 'EOF'
log_file = /var/log/audit/audit.log
log_format = RAW
log_group = root
priority_boost = 4
flush = incremental_async
freq = 50
num_logs = 5
name_format = none
max_log_file = 8
max_log_file_action = keep_logs
verify_email = yes
action_mail_acct = root
space_left = 75
space_left_action = syslog
admin_space_left = 50
admin_space_left_action = suspend
disk_full_action = suspend
disk_error_action = suspend
tcp_listen_queue = 5
tcp_max_per_addr = 1
use_libwrap = yes
tcp_client_max_idle = 0
transport = TCP
enable_krb5 = no
krb5_principal = auditd
distribute_network = no
q_depth = 2000
overflow_action = syslog
max_restarts = 10
plugin_dir = /etc/audit/plugins.d
end_of_event_timeout = 30
EOF
    fi

    # Configure journald.conf
    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would configure ${journald_conf}"
    else
        log_message "Info:  ✅ Configuring journald.conf..."
        REPORT[configs_modified]=$((REPORT[configs_modified] + 1))
        cat > "${journald_conf}" << 'EOF'
[Journal]
Storage=persistent
Compress=yes
Seal=yes
ForwardToSyslog=yes
ForwardToKMsg=yes
ForwardToConsole=yes
ForwardToWall=yes
ReadKernel=yes
Audit=yes
EOF
    fi

    # Diagnose issues before attempting restart
    diagnose_auditd_issues

    if [[ "${DRY_RUN}" != "true" ]]; then
        # Generate audit rules if augenrules is available
        if check_command "augenrules"; then
            log_message "Info:  ✅ Generating audit rules with augenrules..."
            augenrules --load 2>&1 || log_message "Warning: ⚠️  augenrules failed"
        fi

        # Load audit rules manually if auditctl is available
        if check_command "auditctl"; then
            log_message "Info:  ✅ Loading audit rules with auditctl..."
            auditctl -D 2>&1 || true

            # Test loading rules and count errors
            log_message "Info:  ✅ Testing audit rules for errors..."
            error_count="$(auditctl -R "${rules_file_dest}" 2>&1 | grep -c "error" || printf "0\n")"

            if [[ ${error_count} -gt ${error_threshold} ]]; then
                log_message "Error: ❌ Too many errors (${error_count}) when loading rules"
                log_message "Info:  ✅ Falling back to minimal ruleset..."

                # Create and load minimal ruleset
                create_minimal_audit_rules "${rules_file_dest}"
                cp -f -p -v "${rules_file_dest}" "${audit_rules_dir}/audit.rules"

                # Clear and reload with minimal rules
                auditctl -D 2>&1 || true
                auditctl -R "${rules_file_dest}" 2>&1 | tee -a "${LOG_FILE}" || log_message "Warning: ⚠️  Some rules failed to load"
            else
                log_message "Info:  ✅ Audit rules loaded with ${error_count} errors (acceptable)"
            fi

            # Show status
            log_message "Info:  ✅ Audit subsystem status after loading rules:"
            auditctl -s 2>&1 | tee -a "${LOG_FILE}" 2>&1 || true

            # Show loaded rules count
            loaded_count="$(auditctl -l 2> /dev/null | wc -l || printf "0\n")"
            log_message "Info:  ✅ Successfully loaded ${loaded_count} rules"
        fi

        # Restart services
        log_message "Info:  ✅ Restarting services..."
        if check_command "systemctl"; then
            systemctl daemon-reload
            systemctl restart systemd-journald

            # Try to start auditd
            log_message "Info:  ✅ Starting auditd service..."
            systemctl stop auditd 2>&1 || true
            sleep 2

            if systemctl start auditd 2> /dev/null; then
                log_message "Info:  ✅ SUCCESS: auditd service started successfully"
            else
                log_message "Warning: ⚠️  auditd service failed to start"
                log_message "Info:  ✅ This is often normal - kernel audit subsystem is still active"
                log_message "Info:  ✅ Checking if kernel audit is working..."

                if auditctl -s 2> /dev/null | grep -q "enabled 1"; then
                    log_message "Info:  ✅ Kernel audit subsystem is enabled and working"
                else
                    log_message "Error: ❌ Kernel audit subsystem is not enabled"
                fi
            fi

            # Show final status
            log_message "Info:  ✅ Final audit system status:"
            systemctl status auditd --no-pager 2>&1 | head -20 || true
        fi
    fi

    # Clean up temporary files
    if [[ "${DRY_RUN}" != "true" ]]; then
        rm -f -v "${current_rules_file}" "${diff_output_file}" 2>&1 || true
    fi

    log_message "Info:  ✅ SUCCESS: Linux auditd configuration completed"
}

# Function to clean package manager cache and history
cleanup_package_manager() {
    local package_manager
    package_manager="${1}"

    case "${package_manager}" in
        "-apt"|"-dpkg"|"-debian"|"-ubuntu"|"apt"|"dpkg"|"debian"|"ubuntu")
            printf "Info: Using apt package manager\n"
            printf "Info: Cleaning apt cache and history\n"
            sudo apt-get clean 2>&1 || true
            sudo apt-get autoclean 2>&1 || true
            sudo apt-get autoremove 2>&1 || true
            sudo rm -r -f -v /var/lib/apt/lists/* 2>&1 || true
            ;;
        "-apk"|"apk")
            printf "Info: Using apk package manager\n"
            printf "Info: Cleaning apk cache and history\n"
            sudo apk cache clean 2>&1 || true
            sudo rm -f -r -v /var/cache/apk/* 2>&1 || true
            sudo apk autoremove 2>&1 || true
            sudo apk fix 2>&1 || true
            ;;
        "-pacman"|"-arch"|"pacman"|"arch")
            printf "Info: Using pacman package manager\n"
            printf "Info: Updating package database\n"
            sudo pacman -Sy 2>&1 || true
            printf "Info: Removing orphaned packages\n"
            sudo pacman -Rns "$(pacman -Qtdq)" 2>&1 || true
            printf "Info: Cleaning pacman cache\n"
            sudo pacman -Scc --noconfirm 2>&1 || true
            printf "Info: Removing old cached versions\n"
            sudo paccache -r 2>&1 || true
            sudo paccache -rk1 2>&1 || true
            printf "Info: Cleaning unused sync databases\n"
            sudo pacman -Sc --noconfirm 2>&1 || true
            ;;
        "-zypper"|"-suse"|"-opensuse"|"zypper"|"suse"|"opensuse")
            printf "Info: Using zypper package manager\n"
            printf "Info: Cleaning zypper cache\n"
            sudo zypper clean -a 2>&1 || true
            printf "Info: Removing old kernels\n"
            sudo zypper purge-kernels -y 2>&1 || true
            printf "Info: Removing orphaned packages\n"
            { sudo zypper packages --orphaned | awk '{print $4}' | sudo xargs zypper remove -y; } 2>&1 || true
            printf "Info: Cleaning up old repository data\n"
            sudo zypper clean --all 2>&1 || true
            printf "Info: Removing unneeded dependencies\n"
            sudo zypper rm -u 2>&1 || true
            ;;
        "-brew"|"-mac"|"-macos"|"-osx"|"brew"|"mac"|"macos"|"osx")
            printf "Info: Using Homebrew package manager\n"
            printf "Info: Cleaning Homebrew cache\n"
            brew cleanup -s 2>&1 || true
            printf "Info: Removing old versions of installed formulae\n"
            brew cleanup --prune=all 2>&1 || true
            printf "Info: Removing stale lock files and outdated downloads\n"
            brew cleanup --prune-prefix 2>&1 || true
            printf "Info: Checking Homebrew for potential problems\n"
            brew doctor 2>&1 || true
            ;;
        "-dnf"|"dnf")
            printf "Info: Using dnf package manager\n"
            printf "Info: Cleaning dnf cache\n"
            sudo dnf clean all 2>&1 || true
            printf "Info: Removing old kernels\n"
            sudo dnf remove "$(dnf repoquery --installonly --latest-limit=-2 -q)" 2>&1 || true
            printf "Info: Removing unused dependencies\n"
            sudo dnf autoremove -y 2>&1 || true
            printf "Info: Cleaning up temporary files\n"
            sudo dnf clean dbcache expire-cache metadata 2>&1 || true
            ;;
        "-rpm"|"rpm")
            printf "Info: Using rpm package manager\n"
            printf "Info: Cleaning rpm cache\n"
            sudo rpm --rebuilddb 2>&1 || true
            printf "Info: Verifying rpm database\n"
            sudo rpm -qa --qf '%{name}-%{version}-%{release}.%{arch}\n' | sort > /tmp/rpm_list
            sudo rpm -Va --nofiles --nodigest | sort > /tmp/rpm_verify
            printf "Info: Cleaning up temporary files\n"
            sudo rm -f -v /var/lib/rpm/__db* 2>&1 || true
            ;;
        "-yum"|"yum")
            printf "Info: Using yum package manager\n"
            printf "Info: Cleaning yum cache\n"
            sudo yum clean all 2>&1 || true
            printf "Info: Removing old kernels\n"
            sudo package-cleanup --oldkernels --count=2 -y 2>&1 || true
            printf "Info: Removing unused dependencies\n"
            sudo yum autoremove -y 2>&1 || true
            printf "Info: Cleaning up temporary files\n"
            sudo yum clean headers packages metadata dbcache 2>&1 || true
            ;;
        "-xbps"|"-void"|"xbps"|"void")
            printf "Info: Using xbps package manager\n"
            printf "Info: Cleaning xbps cache\n"
            sudo xbps-remove -O 2>&1 || true
            printf "Info: Removing orphaned packages\n"
            sudo xbps-remove -o 2>&1 || true
            printf "Info: Syncing package database\n"
            sudo xbps-install -S 2>&1 || true
            ;;
        "-pisi"|"-solus"|"pisi"|"solus")
            printf "Info: Using pisi package manager\n"
            printf "Info: Cleaning pisi cache\n"
            sudo pisi delete-cache 2>&1 || true
            printf "Info: Removing orphaned packages\n"
            sudo pisi remove-orphans 2>&1 || true
            printf "Info: Checking system consistency\n"
            sudo pisi check 2>&1 || true
            ;;
        "-nix"|"-nixos"|"nix"|"nixos")
            printf "Info: Using nix package manager\n"
            printf "Info: Cleaning nix cache\n"
            sudo nix-collect-garbage -d 2>&1 || true
            printf "Info: Optimizing nix store\n"
            sudo nix-store --optimize 2>&1 || true
            printf "Info: Removing old generations\n"
            sudo nix-env --delete-generations old 2>&1 || true
            ;;
        "-yay"|"yay")
            printf "Info: Using yay package manager\n"
            printf "Info: Cleaning yay cache\n"
            yay -Scc --noconfirm 2>&1 || true
            printf "Info: Removing orphaned packages\n"
            yay -Yc --noconfirm 2>&1 || true
            printf "Info: Syncing package database\n"
            yay -Syy 2>&1 || true
            ;;
        "-equo"|"-sabayon"|"equo"|"sabayon")
            printf "Info: Using equo package manager\n"
            printf "Info: Cleaning equo cache\n"
            sudo equo cleanup 2>&1 || true
            printf "Info: Removing orphaned packages\n"
            sudo equo depclean 2>&1 || true
            printf "Info: Checking system integrity\n"
            sudo equo rescue check 2>&1 || true
            ;;
        "-aurman"|"aurman")
            printf "Info: Using aurman package manager\n"
            printf "Info: Cleaning aurman cache\n"
            aurman -Scc --noconfirm 2>&1 || true
            printf "Info: Removing orphaned packages\n"
            aurman -Yc --noconfirm 2>&1 || true
            printf "Info: Syncing package database\n"
            aurman -Syy 2>&1 || true
            ;;
        "-flatpak"|"flatpak")
            printf "Info: Using flatpak package manager\n"
            printf "Info: Cleaning flatpak unused runtimes\n"
            flatpak uninstall --unused -y 2>&1 || true
            printf "Info: Removing old flatpak versions\n"
            flatpak uninstall --older-than=6months -y 2>&1 || true
            printf "Info: Cleaning flatpak cache\n"
            flatpak repair --user 2>&1 || true
            ;;
        "-snap"|"snap")
            printf "Info: Using snap package manager\n"
            printf "Info: Cleaning snap cache\n"
            sudo snap set system refresh.retain=2 2>&1 || true
            sudo snap set system autorefresh.metered=hold 2>&1 || true
            printf "Info: Removing disabled snaps\n"
            { snap list --all | awk '/disabled/{print $1, $3}' | while read snapname revision; do sudo snap remove "$snapname" --revision="$revision"; done; } 2>&1 || true
            ;;
        "-cargo"|"-rust"|"cargo"|"rust")
            printf "Info: Using cargo package manager\n"
            printf "Info: Cleaning cargo cache\n"
            cargo cache -a 2>&1 || true
            printf "Info: Removing old cargo registry index\n"
            cargo cache --autoclean 2>&1 || true
            ;;
        "-portage"|"portage")
            printf "Info: Using portage package manager\n"
            printf "Info: Cleaning portage cache\n"
            sudo eclean distfiles 2>&1 || true
            printf "Info: Removing unused dependencies\n"
            sudo emerge --depclean 2>&1 || true
            printf "Info: Cleaning package database\n"
            sudo emaint --fix all 2>&1 || true
            ;;
        "-paludis"|"paludis")
            printf "Info: Using paludis package manager\n"
            printf "Info: Cleaning paludis cache\n"
            sudo paludis --clean 2>&1 || true
            printf "Info: Removing unused packages\n"
            sudo cave purge 2>&1 || true
            ;;
        "-conary"|"conary")
            printf "Info: Using conary package manager\n"
            printf "Info: Cleaning conary cache\n"
            sudo conary remove --old 2>&1 || true
            printf "Info: Syncing repositories\n"
            sudo conary sync 2>&1 || true
            printf "Info: Verifying system integrity\n"
            sudo conary verify 2>&1 || true
            ;;
        "-slackpkg"|"-slackware"|"slackpkg"|"slackware")
            printf "Info: Using slackpkg package manager\n"
            printf "Info: Cleaning slackpkg cache\n"
            sudo slackpkg clean-system 2>&1 || true
            printf "Info: Removing old packages\n"
            sudo slackpkg remove-old 2>&1 || true
            printf "Info: Cleaning package lists\n"
            sudo rm -rf /var/lib/slackpkg/* 2>&1 || true
            ;;
        "-zeroinstall"|"zeroinstall")
            printf "Info: Using zeroinstall package manager\n"
            printf "Info: Cleaning zeroinstall cache\n"
            0install store purge 2>&1 || true
            printf "Info: Removing old implementations\n"
            0install store optimise 2>&1 || true
            printf "Info: Updating catalogs\n"
            0install update --all 2>&1 || true
            ;;
        "-pip"|"-pip3"|"pip"|"pip3")
            printf "Info: Using pip package manager\n"
            printf "Info: Cleaning pip cache\n"
            { pip cache purge; } 2>&1 || true
            printf "Info: Removing unused dependencies\n"
            { pip-autoremove; } 2>&1 || true
            printf "Info: Upgrading outdated packages\n"
            { pip list --outdated --format=freeze | grep -v '^\-e' | cut -d = -f 1 | xargs -n1 pip install -U; } 2>&1 || true
            ;;
        "-pkg"|"-freebsd"|"pkg"|"freebsd")
            printf "Info: Using FreeBSD pkg package manager\n"
            printf "Info: Cleaning pkg cache\n"
            { sudo pkg clean -a; } 2>&1 || true
            sudo pkg autoremove -y 2>&1 || true
            printf "Info: Cleaning pkg database\n"
            sudo pkg clean -y 2>&1 || true
            printf "Info: Auditing installed packages\n"
            sudo pkg audit -F 2>&1 || true
            ;;
        "-opkg"|"opkg")
            printf "Info: Using opkg package manager\n"
            printf "Info: Cleaning opkg cache\n"
            sudo opkg clean 2>&1 || true
            printf "Info: Removing unused packages\n"
            { sudo opkg list-installed | cut -d ' ' -f 1 | xargs opkg find-owner; } 2>&1 || true
            printf "Info: Updating package lists\n"
            sudo opkg update 2>&1 || true
            ;;
        "-pkg_add"|"-openbsd"|"pkg_add"|"openbsd")
            printf "Info: Using OpenBSD pkg_add package manager\n"
            printf "Info: Cleaning pkg_add cache\n"
            sudo pkg_delete -a 2>&1 || true
            printf "Info: Cleaning package cache\n"
            sudo rm -rf /var/db/pkg.pkgdb 2>&1 || true
            printf "Info: Updating package database\n"
            sudo pkg_add -u 2>&1 || true
            ;;
        "-pkgin"|"pkgin")
            printf "Info: Using NetBSD pkgin package manager\n"
            printf "Info: Cleaning pkgin cache\n"
            sudo pkgin clean 2>&1 || true
            printf "Info: Removing unused dependencies\n"
            sudo pkgin autoremove 2>&1 || true
            printf "Info: Updating package database\n"
            sudo pkgin update 2>&1 || true
            printf "Info: Cleaning package cache\n"
            sudo pkgin clean 2>&1 || true
            ;;
        "-ipkg"|"ipkg")
            printf "Info: Using ipkg package manager\n"
            printf "Info: Cleaning ipkg cache\n"
            sudo ipkg clean 2>&1 || true
            printf "Info: Updating package lists\n"
            sudo ipkg update 2>&1 || true
            printf "Info: Removing unused packages\n"
            { sudo ipkg list-installed | cut -d ' ' -f 1 | xargs ipkg find-owner; } 2>&1 || true
            ;;
        "-swupd"|"-clear"|"swupd"|"clear")
            printf "Info: Using Clear Linux swupd package manager\n"
            printf "Info: Cleaning swupd cache\n"
            sudo swupd clean --all 2>&1 || true
            printf "Info: Checking system files\n"
            sudo swupd verify --fix 2>&1 || true
            printf "Info: Removing unused bundles\n"
            sudo swupd bundle-remove --orphans 2>&1 || true
            printf "Info: Optimizing disk space\n"
            sudo swupd clean --dry-run 2>&1 || true
            ;;
        "-guix"|"guix")
            printf "Info: Using GNU Guix package manager\n"
            printf "Info: Cleaning Guix cache\n"
            guix gc 2>&1 || true
            printf "Info: Removing unused generations\n"
            guix gc --delete-generations=1m 2>&1 || true
            printf "Info: Optimizing store\n"
            guix gc --optimize 2>&1 || true
            printf "Info: Verifying store consistency\n"
            guix gc --verify 2>&1 || true
            ;;
        "-tazpkg"|"-slitaz"|"tazpkg"|"slitaz")
            printf "Info: Using SliTaz tazpkg package manager\n"
            printf "Info: Cleaning tazpkg cache\n"
            sudo tazpkg clean-cache 2>&1 || true
            printf "Info: Cleaning package lists\n"
            sudo rm -rf /var/lib/tazpkg/installed/* 2>&1 || true
            printf "Info: Rebuilding package database\n"
            sudo tazpkg recharge 2>&1 || true
            ;;
        "-kiss"|"kiss")
            printf "Info: Using KISS Linux package manager\n"
            printf "Info: Cleaning KISS cache\n"
            sudo kiss clean 2>&1 || true
            printf "Info: Removing build directories\n"
            rm -rf /var/cache/kiss/build/* 2>&1 || true
            printf "Info: Cleaning downloaded sources\n"
            rm -rf /var/cache/kiss/sources/* 2>&1 || true
            ;;
        "-npm"|"npm")
            printf "Info: Using Node.js package manager\n"
            printf "Info: Cleaning npm cache\n"
            npm cache clean --force 2>&1 || true
            printf "Info: Removing unused packages\n"
            npm prune 2>&1 || true
            printf "Info: Auditing packages\n"
            npm audit fix 2>&1 || true
            printf "Info: Deduplicating dependencies\n"
            npm dedupe 2>&1 || true
            ;;
        "-gem"|"-ruby"|"gem"|"ruby")
            printf "Info: Using Ruby gem package manager\n"
            printf "Info: Cleaning gem cache\n"
            gem cleanup 2>&1 || true
            printf "Info: Removing old versions\n"
            gem cleanup --dryrun 2>&1 || true
            printf "Info: Updating system gems\n"
            gem update --system 2>&1 || true
            printf "Info: Removing dead gemspecs\n"
            rm -rf ~/.gem/specs 2>&1 || true
            ;;
        "-composer"|"-php"|"composer"|"php")
            printf "Info: Using PHP Composer package manager\n"
            printf "Info: Cleaning Composer cache\n"
            composer clear-cache 2>&1 || true
            printf "Info: Removing unused packages\n"
            composer dump-autoload --optimize 2>&1 || true
            printf "Info: Validating composer.json\n"
            composer validate 2>&1 || true
            printf "Info: Removing old packages from vendor\n"
            composer install --optimize-autoloader --no-dev 2>&1 || true
            ;;
        "-h"|"-help"|"--help")
            printf "Hint: Select an argument to clean the cache for a specific package manager.\n"
            ;;
        *)
            printf "Note: Select an argument to clean the cache for a specific package manager.\n"
            ;;
    esac

    printf "Info: Package manager cache cleaned for '%s'.\n" "${package_manager}"

    # Success case
    return 0
}

# Function to install packages
install_packages() {
    local package_manager
    package_manager="${1}"

    shift

    local packages
    packages=("$@")

    case "${package_manager}" in
        "-apt"|"-dpkg"|"-debian"|"-ubuntu"|"apt"|"dpkg"|"debian"|"ubuntu")
            printf "Info: Using apt package manager\n"
            printf "Info: Installing packages ...\n"
            export LC_ALL=C.UTF-8
            export LANG=C.UTF-8
            sudo apt-get install -y "${packages[@]}" 2>&1 || true
            ;;
        "-apk"|"apk")
            printf "Info: Using apk package manager\n"
            printf "Info: Updating system\n"
            sudo apk update 2>&1 || true
            sudo apk add --no-cache "${packages[@]}" 2>&1 || true
            ;;
        "-pacman"|"-arch"|"pacman"|"arch")
            printf "Info: Using pacman package manager\n"
            printf "Info: Installing packages ...\n"
            sudo pacman -Sy "${packages[@]}" 2>&1 || true
            ;;
        "-zypper"|"-suse"|"-opensuse"|"zypper"|"suse"|"opensuse")
            printf "Info: Using zypper package manager\n"
            printf "Info: Installing packages ...\n"
            sudo zypper install -y "${packages[@]}" 2>&1 || true
            ;;
        "-brew"|"-mac"|"-macos"|"-osx"|"brew"|"mac"|"macos"|"osx")
            printf "Info: Using Homebrew package manager\n"
            printf "Info: Installing packages ...\n"
            brew install "${packages[@]}" 2>&1 || true
            ;;
        "-dnf"|"dnf")
            printf "Info: Using dnf package manager\n"
            printf "Info: Installing packages ...\n"
            sudo dnf install -y "${packages[@]}" 2>&1 || true
            ;;
        "-rpm"|"rpm")
            printf "Info: Using rpm package manager\n"
            printf "Info: Installing packages ...\n"
            rpm -ivh --quiet "${packages[@]}" 2>&1 || true
            ;;
        "-yum"|"yum")
            printf "Info: Using yum package manager\n"
            printf "Info: Installing packages ...\n"
            sudo yum install -y "${packages[@]}" 2>&1 || true
            ;;
        "-xbps"|"-void"|"xbps"|"void")
            printf "Info: Using xbps package manager\n"
            printf "Info: Installing packages ...\n"
            sudo xbps-install -Sy "${packages[@]}" 2>&1 || true
            ;;
        "-pisi"|"-solus"|"pisi"|"solus")
            printf "Info: Using pisi package manager\n"
            printf "Info: Installing packages ...\n"
            sudo pisi install "${packages[@]}" 2>&1 || true
            ;;
        "-nix"|"-nixos"|"nix"|"nixos")
            printf "Info: Using nix package manager\n"
            printf "Info: Installing packages ...\n"
            sudo nix-env -i "${packages[@]}" 2>&1 || true
            ;;
        "-yay"|"yay")
            printf "Info: Using yay package manager\n"
            printf "Info: Installing packages ...\n"
            sudo yay -S "${packages[@]}" 2>&1 || true
            ;;
        "-equo"|"-sabayon"|"equo"|"sabayon")
            printf "Info: Using equo package manager\n"
            printf "Info: Installing packages ...\n"
            sudo equo i "${packages[@]}" 2>&1 || true
            ;;
        "-aurman"|"aurman")
            printf "Info: Using aurman package manager\n"
            printf "Info: Installing packages ...\n"
            aurman --sync --noedit --noconfirm "${packages[@]}" 2>&1 || true
            ;;
        "-flatpak"|"flatpak")
            printf "Info: Using flatpak package manager\n"
            printf "Info: Installing packages ...\n"
            flatpak install flathub -y "${packages[@]}" 2>&1 || true
            ;;
        "-snap"|"snap")
            printf "Info: Using snap package manager\n"
            printf "Info: Installing packages ...\n"
            sudo snap install "${packages[@]}" 2>&1 || true
            ;;
        "-cargo"|"-rust"|"cargo"|"rust")
            printf "Info: Using cargo package manager\n"
            printf "Info: Installing packages ...\n"
            cargo install "${packages[@]}" 2>&1 || true
            ;;
        "-portage"|"portage")
            printf "Info: Using portage package manager\n"
            printf "Info: Installing packages ...\n"
            sudo emerge -v "${packages[@]}" 2>&1 || true
            ;;
        "-paludis"|"paludis")
            printf "Info: Using paludis package manager\n"
            printf "Info: Installing packages ...\n"
            sudo cave resolve "${packages[@]}" -x 2>&1 || true
            ;;
        "-conary"|"conary")
            printf "Info: Using conary package manager\n"
            printf "Info: Installing packages ...\n"
            sudo conary update "${packages[@]}" 2>&1 || true
            ;;
        "-slackpkg"|"-slackware"|"slackpkg"|"slackware")
            printf "Info: Using slackpkg package manager\n"
            printf "Info: Installing packages ...\n"
            sudo slackpkg install -y "${packages[@]}" 2>&1 || true
            ;;
        "-zeroinstall"|"zeroinstall")
            printf "Info: Using zeroinstall package manager\n"
            printf "Info: Installing packages ...\n"
            0install add "${packages[@]}" 2>&1 || true
            ;;
        "-pip"|"-pip3"|"pip"|"pip3")
            printf "Info: Using pip package manager\n"
            printf "Info: Installing packages ...\n"
            pip3 install "${packages[@]}" 2>&1 || true
            ;;
        "-pkg"|"-freebsd"|"pkg"|"freebsd")
            printf "Info: Using FreeBSD pkg package manager\n"
            printf "Info: Installing packages ...\n"
            sudo pkg install -y "${packages[@]}" 2>&1 || true
            ;;
        "-opkg"|"opkg")
            printf "Info: Using opkg package manager\n"
            printf "Info: Installing packages ...\n"
            sudo opkg install "${packages[@]}" 2>&1 || true
            ;;
        "-pkg_add"|"-openbsd"|"pkg_add"|"openbsd")
            printf "Info: Using OpenBSD pkg_add package manager\n"
            printf "Info: Installing packages ...\n"
            sudo pkg_add "${packages[@]}" 2>&1 || true
            ;;
        "-pkgin"|"pkgin")
            printf "Info: Using NetBSD pkgin package manager\n"
            printf "Info: Installing packages ...\n"
            sudo pkgin install "${packages[@]}" 2>&1 || true
            ;;
        "-ipkg"|"ipkg")
            printf "Info: Using ipkg package manager\n"
            printf "Info: Installing packages ...\n"
            sudo ipkg install "${packages[@]}" 2>&1 || true
            ;;
        "-swupd"|"-clear"|"swupd"|"clear")
            printf "Info: Using Clear Linux swupd package manager\n"
            printf "Info: Installing packages ...\n"
            sudo swupd bundle-add "${packages[@]}" 2>&1 || true
            ;;
        "-guix"|"guix")
            printf "Info: Using GNU Guix package manager\n"
            printf "Info: Installing packages ...\n"
            guix install "${packages[@]}" 2>&1 || true
            ;;
        "-tazpkg"|"-slitaz"|"tazpkg"|"slitaz")
            printf "Info: Using SliTaz tazpkg package manager\n"
            printf "Info: Installing packages ...\n"
            sudo tazpkg get-install "${packages[@]}" 2>&1 || true
            ;;
        "-kiss"|"kiss")
            printf "Info: Using KISS Linux package manager\n"
            printf "Info: Installing packages ...\n"
            sudo kiss install "${packages[@]}" 2>&1 || true
            ;;
        "-npm"|"npm")
            printf "Info: Using Node.js package manager\n"
            printf "Info: Installing packages ...\n"
            npm install -g "${packages[@]}" 2>&1 || true
            ;;
        "-gem"|"-ruby"|"gem"|"ruby")
            printf "Info: Using Ruby gem package manager\n"
            printf "Info: Installing packages ...\n"
            gem install "${packages[@]}" 2>&1 || true
            ;;
        "-composer"|"-php"|"composer"|"php")
            printf "Info: Using PHP Composer package manager\n"
            printf "Info: Installing packages ...\n"
            composer require "${packages[@]}" 2>&1 || true
            ;;
        "-h"|"-help"|"--help")
            printf "Hint: Select some argument to use a package manager and install the requirements like -apt, -zypper, -dnf, -rpm, -arch, -xbps, -pisi, -nix, -yay, -equo, -pip, -flatpak, -snap, -brew, -cargo, -pkg, -opkg, -pkg_add, -pkgin, -swupd, -guix, -tazpkg, -kiss, -npm, -gem, -composer etc.\n"
            ;;
        *)
            printf "Note: Select some argument to use a package manager and install the requirements like -apt, -zypper, -dnf, -rpm, -arch, -xbps, -pisi, -nix, -yay, -equo, -pip, -flatpak, -snap, -brew, -cargo, -pkg, -opkg, -pkg_add, -pkgin, -swupd, -guix, -tazpkg, -kiss, -npm, -gem, -composer etc.\n"
            ;;
    esac

    # Success case
    return 0
}

# Function to update packages on a VM based on its package manager
update_packages() {
    local package_manager
    package_manager="${1:-}"

    case "${package_manager}" in
        "-apt"|"-dpkg"|"-debian"|"-ubuntu"|"apt"|"dpkg"|"debian"|"ubuntu")
            printf "Info: Using apt package manager\n"
            printf "Info: Updating system\n"
            sudo apt update 2>&1 || true
            sudo apt upgrade -y 2>&1 || true
            ;;
        "-apk"|"apk")
            printf "Info: Using apk package manager\n"
            printf "Info: Updating system\n"
            sudo apk info 2>&1 || true
            sudo apk update 2>&1 || true
            sudo apk upgrade --available --latest 2>&1 || true
            ;;
        "-pacman"|"-arch"|"pacman"|"arch")
            printf "Info: Using pacman package manager\n"
            printf "Info: Updating system\n"
            sudo pacman -Syu --noconfirm 2>&1 || true
            ;;
        "-zypper"|"-suse"|"-opensuse"|"zypper"|"suse"|"opensuse")
            printf "Info: Using zypper package manager\n"
            printf "Info: Updating system\n"
            sudo zypper lr 2>&1 || true
            sudo zypper mr -d repo-backports-update 2>&1 || true
            sudo zypper mr -d repo-update-non-oss 2>&1 || true
            sudo zypper lr 2>&1 || true
            sudo zypper ref 2>&1 || true
            sudo zypper update -y 2>&1 || true
            ;;
        "-brew"|"-mac"|"-macos"|"-osx"|"brew"|"mac"|"macos"|"osx")
            printf "Info: Using Homebrew package manager\n"
            printf "Info: Updating system\n"
            brew update 2>&1 || true
            brew upgrade 2>&1 || true
            ;;
        "-dnf"|"dnf")
            printf "Info: Using dnf package manager\n"
            printf "Info: Updating system\n"
            sudo dnf upgrade --refresh -y 2>&1 || true
            ;;
        "-rpm"|"rpm")
            printf "Info: Using rpm package manager\n"
            printf "Info: Updating system\n"
            sudo yum update -y 2>&1 || true
            ;;
        "-yum"|"yum")
            printf "Info: Using yum package manager\n"
            printf "Info: Updating system\n"
            sudo yum update -y 2>&1 || true
            ;;
        "-xbps"|"-void"|"xbps"|"void")
            printf "Info: Using xbps package manager\n"
            printf "Info: Updating system\n"
            sudo xbps-install -Su 2>&1 || true
            ;;
        "-pisi"|"-solus"|"pisi"|"solus")
            printf "Info: Using pisi package manager\n"
            printf "Info: Updating system\n"
            sudo eopkg upgrade -y 2>&1 || true
            ;;
        "-nix"|"-nixos"|"nix"|"nixos")
            printf "Info: Using nix package manager\n"
            printf "Info: Updating system\n"
            sudo nix-channel --update 2>&1 || true
            sudo nix-env -u '*' 2>&1 || true
            ;;
        "-yay"|"yay")
            printf "Info: Using yay package manager\n"
            printf "Info: Updating system\n"
            yay -Syu --noconfirm 2>&1 || true
            ;;
        "-equo"|"-sabayon"|"equo"|"sabayon")
            printf "Info: Using equo package manager\n"
            printf "Info: Updating system\n"
            sudo equo update -y 2>&1 || true
            sudo equo upgrade -y 2>&1 || true
            ;;
        "-aurman"|"aurman")
            printf "Info: Using aurman package manager\n"
            printf "Info: Updating system\n"
            aurman -Syu --noconfirm 2>&1 || true
            ;;
        "-flatpak"|"flatpak")
            printf "Info: Using flatpak package manager\n"
            printf "Info: Updating system\n"
            flatpak update -y 2>&1 || true
            ;;
        "-snap"|"snap")
            printf "Info: Using snap package manager\n"
            printf "Info: Updating system\n"
            sudo snap refresh 2>&1 || true
            ;;
        "-cargo"|"-rust"|"cargo"|"rust")
            printf "Info: Using cargo package manager\n"
            printf "Info: Updating system\n"
            cargo install cargo-update 2>&1 || true
            { cargo install --list | grep -E '^[a-z0-9_-]+ v[0-9.]+:$' | cut -f1 -d' ' | xargs -r cargo install; } 2>&1 || true
            ;;
        "-portage"|"portage")
            printf "Info: Using portage package manager\n"
            printf "Info: Updating system\n"
            sudo emerge -uDN @world --quiet-build=y 2>&1 || true
            ;;
        "-paludis"|"paludis")
            printf "Info: Using paludis package manager\n"
            printf "Info: Updating system\n"
            sudo cave resolve world -cx 2>&1 || true
            ;;
        "-conary"|"conary")
            printf "Info: Using conary package manager\n"
            printf "Info: Updating system\n"
            sudo conary updateall --yes 2>&1 || true
            ;;
        "-slackpkg"|"-slackware"|"slackpkg"|"slackware")
            printf "Info: Using slackpkg package manager\n"
            printf "Info: Updating system\n"
            sudo rm -f -v /var/lock/slackpkg.* 2>&1 || true
            sudo slackpkg update 2>&1 || true
            sudo slackpkg upgrade-all 2>&1 || true
            sudo slackpkg upgrade-all -batch=on -default_answer=y 2>&1 || true
            ;;
        "-zeroinstall"|"zeroinstall")
            printf "Info: Using zeroinstall package manager\n"
            printf "Info: Updating system\n"
            0install update --all 2>&1 || true
            ;;
        "-pip"|"-pip3"|"pip"|"pip3")
            printf "Info: Using pip package manager\n"
            printf "Info: Upgrading pip\n"
            pip3 install --upgrade pip 2>&1 || true
            printf "Info: Installing/upgrading extractcode\n"
            pip3 install --upgrade 'extractcode[full]' 2>&1 || true
            ;;
        "-pkg"|"-freebsd"|"pkg"|"freebsd")
            printf "Info: Using FreeBSD pkg package manager\n"
            printf "Info: Updating system\n"
            sudo pkg update 2>&1 || true
            sudo pkg upgrade -y 2>&1 || true
            ;;
        "-opkg"|"opkg")
            printf "Info: Using opkg package manager\n"
            printf "Info: Updating system\n"
            sudo opkg update 2>&1 || true
            sudo opkg upgrade 2>&1 || true
            ;;
        "-pkg_add"|"-openbsd"|"pkg_add"|"openbsd")
            printf "Info: Using OpenBSD pkg_add package manager\n"
            printf "Info: Updating system\n"
            sudo pkg_add -u 2>&1 || true
            sudo pkg_add -U 2>&1 || true
            ;;
        "-pkgin"|"pkgin")
            printf "Info: Using NetBSD pkgin package manager\n"
            printf "Info: Updating system\n"
            sudo pkgin update 2>&1 || true
            sudo pkgin upgrade 2>&1 || true
            ;;
        "-ipkg"|"ipkg")
            printf "Info: Using ipkg package manager\n"
            printf "Info: Updating system\n"
            sudo ipkg update 2>&1 || true
            sudo ipkg upgrade 2>&1 || true
            ;;
        "-swupd"|"-clear"|"swupd"|"clear")
            printf "Info: Using Clear Linux swupd package manager\n"
            printf "Info: Updating system\n"
            sudo swupd update 2>&1 || true
            ;;
        "-guix"|"guix")
            printf "Info: Using GNU Guix package manager\n"
            printf "Info: Updating system\n"
            guix pull 2>&1 || true
            guix package -u 2>&1 || true
            ;;
        "-tazpkg"|"-slitaz"|"tazpkg"|"slitaz")
            printf "Info: Using SliTaz tazpkg package manager\n"
            printf "Info: Updating system\n"
            sudo tazpkg recharge 2>&1 || true
            sudo tazpkg upgrade 2>&1 || true
            ;;
        "-kiss"|"kiss")
            printf "Info: Using KISS Linux package manager\n"
            printf "Info: Updating system\n"
            kiss update 2>&1 || true
            kiss upgrade 2>&1 || true
            ;;
        "-npm"|"npm")
            printf "Info: Using Node.js package manager\n"
            printf "Info: Updating system\n"
            npm update -g 2>&1 || true
            npm audit fix 2>&1 || true
            ;;
        "-gem"|"-ruby"|"gem"|"ruby")
            printf "Info: Using Ruby gem package manager\n"
            printf "Info: Updating system\n"
            gem update --system 2>&1 || true
            gem update 2>&1 || true
            ;;
        "-composer"|"-php"|"composer"|"php")
            printf "Info: Using PHP Composer package manager\n"
            printf "Info: Updating system\n"
            composer self-update 2>&1 || true
            composer update 2>&1 || true
            ;;
        "-h"|"-help"|"--help")
            printf "Hint: Select some argument to use a package manager and install the requirements like -apt, -zypper, -dnf, -rpm, -arch, -xbps, -pisi, -nix, -yay, -equo, -pip, -flatpak, -snap, -brew, -cargo etc.\n"
            ;;
        *)
            printf "Warning: Unsupported package manager '%s'. Skipping update.\n" "${package_manager}"
            ;;
    esac

    printf "Info: Packages updated using '%s'.\n" "${package_manager}"

    # Success case
    return 0
}

# Function to list installed packages
list_packages() {
    local package_manager
    package_manager="${1:-}"

    # Run listing in a subshell to avoid leaking env vars
    (
        # Prevent wrapping/paging and locale/pager artifacts
        PAGER=cat
        LESS='-F -X -S'
        COLUMNS=2000
        LANG=C
        LC_ALL=C
        TERM=dumb
        export PAGER LESS COLUMNS LANG LC_ALL TERM

        case "${package_manager}" in
        # APT - https://wiki.debian.org/Apt
        "-apt"|"-dpkg"|"-debian"|"-ubuntu"|"apt"|"dpkg"|"debian"|"ubuntu")
            printf "Info: Using apt package manager\n"
            printf "Info: List installed packages\n"
            APT_CONFIGURE_COLOR="-o APT::Color=0"
            apt ${APT_CONFIGURE_COLOR} -qq list --installed 2>/dev/null || true
            dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\n' 2>&1 || true
            ;;
        # APK - https://wiki.alpinelinux.org/wiki/Alpine_Linux_package_management
        "-apk"|"apk")
            printf "Info: Using apk package manager\n"
            printf "Info: List installed packages\n"
            apk info 2>&1 || true
            ;;
        # Pacman - https://wiki.archlinux.org/title/pacman
        "-pacman"|"-arch"|"pacman"|"arch")
            printf "Info: Using pacman package manager\n"
            printf "Info: List installed packages\n"
            pacman --color=never -Q 2>&1 || true
            ;;
        # Zypper - https://en.opensuse.org/Portal:Zypper
        "-zypper"|"-suse"|"-opensuse"|"zypper"|"suse"|"opensuse")
            printf "Info: Using zypper package manager\n"
            printf "Info: List installed packages\n"
            zypper --no-color packages --installed-only 2>&1 || true
            ;;
        # Homebrew - https://docs.brew.sh
        "-brew"|"-mac"|"-macos"|"-osx"|"brew"|"mac"|"macos"|"osx")
            printf "Info: Using Homebrew package manager\n"
            printf "Info: List installed packages\n"
            HOMEBREW_NO_COLOR=1 brew list --versions 2>&1 || true
            HOMEBREW_NO_COLOR=1 brew list --cask --versions 2>&1 || true
            ;;
        # DNF - https://dnf.readthedocs.io
        "-dnf"|"dnf")
            printf "Info: Using dnf package manager\n"
            printf "Info: List installed packages\n"
            dnf --color=never -q --setopt=auto_progress=false list installed 2>&1 || true
            dnf --color=never -q --setopt=auto_progress=false history userinstalled 2>&1 || true
            ;;
        # RPM - https://rpm.org/documentation.html
        "-rpm"|"rpm")
            printf "Info: Using rpm package manager\n"
            printf "Info: List installed packages\n"
            rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}.%{ARCH}\n' 2>&1 || true
            rpm -qa --qf '%{INSTALLTIME}\t%{NAME}\t%{VERSION}-%{RELEASE}.%{ARCH}\n' 2>&1 || true
            ;;
        # YUM - http://yum.baseurl.org/wiki/Guides.html
        "-yum"|"yum")
            printf "Info: Using yum package manager\n"
            printf "Info: List installed packages\n"
            yum -q list installed 2>&1 || true
            ;;
        # XBPS - https://docs.voidlinux.org/xbps/index.html
        "-xbps"|"-void"|"xbps"|"void")
            printf "Info: Using xbps package manager\n"
            printf "Info: List installed packages\n"
            xbps-query -l 2>&1 || true
            ;;
        # Pisi - https://wiki.pisilinux.org/wiki/Package_Management
        "-pisi"|"-solus"|"pisi"|"solus")
            printf "Info: Using pisi package manager\n"
            printf "Info: List installed packages\n"
            eopkg list-installed 2>&1 || true
            ;;
        # Nix - https://nixos.org/manual/nix/stable
        "-nix"|"-nixos"|"nix"|"nixos")
            printf "Info: Using nix package manager\n"
            printf "Info: List installed packages\n"
            nix-env -q 2>&1 || true
            ;;
        # Yay - https://github.com/Jguer/yay#usage
        "-yay"|"yay")
            printf "Info: Using yay package manager\n"
            printf "Info: List installed packages\n"
            yay --color never -Q 2>&1 || true
            ;;
        # Equo - https://www.sabayon.org/download
        "-equo"|"-sabayon"|"equo"|"sabayon")
            printf "Info: Using equo package manager\n"
            printf "Info: List installed packages\n"
            equo query list installed 2>&1 || true
            ;;
        # Aurman - https://github.com/polygamma/aurman#usage
        "-aurman"|"aurman")
            printf "Info: Using aurman package manager\n"
            printf "Info: List installed packages\n"
            aurman -Q 2>&1 || true
            ;;
        # Flatpak - https://docs.flatpak.org
        "-flatpak"|"flatpak")
            printf "Info: Using flatpak package manager\n"
            printf "Info: List installed packages\n"
            flatpak list --columns=application,branch,version,arch 2>&1 || true
            ;;
        # Snap - https://snapcraft.io/docs
        "-snap"|"snap")
            printf "Info: Using snap package manager\n"
            printf "Info: List installed packages\n"
            snap list --all 2>&1 || true
            ;;
        # Cargo - https://doc.rust-lang.org/cargo/
        "-cargo"|"-rust"|"cargo"|"rust")
            printf "Info: Using cargo package manager\n"
            printf "Info: List installed packages\n"
            cargo install --list 2>&1 || true
            ;;
        # Portage - https://wiki.gentoo.org/wiki/Portage
        "-portage"|"portage")
            printf "Info: Using portage package manager\n"
            printf "Info: List installed packages\n"
            qlist -I 2>&1 || true
            ;;
        # Paludis - https://paludis.exherbo.org/
        "-paludis"|"paludis")
            printf "Info: Using paludis package manager\n"
            printf "Info: List installed packages\n"
            cave show installed-slots 2>&1 || true
            ;;
        # Conary - http://wiki.rpath.com/wiki/Conary
        "-conary"|"conary")
            printf "Info: Using conary package manager\n"
            printf "Info: List installed packages\n"
            conary query 2>&1 || true
            ;;
        # Slackpkg - https://docs.slackware.com/slackware:slackpkg
        "-slackpkg"|"-slackware"|"slackpkg"|"slackware")
            printf "Info: Using slackpkg package manager\n"
            printf "Info: List installed packages\n"
            find /var/log/packages -type f 2>&1 || true
            { slackpkg search * | grep -v "uninstalled"; } 2>&1 || true
            { /usr/sbin/slackpkg search * | grep -v "uninstalled"; } 2>&1 || true
            slackpkg info * 2>&1 || true
            /usr/sbin/slackpkg info * 2>&1 || true
            ;;
        # Zero Install - https://docs.0install.net/
        "-zeroinstall"|"zeroinstall")
            printf "Info: Using zeroinstall package manager\n"
            printf "Info: List installed packages\n"
            0install list 2>&1 || true
            ;;
        # Pip - https://pip.pypa.io/en/stable/
        "-pip"|"-pip3"|"pip"|"pip3")
            printf "Info: Using pip package manager\n"
            printf "Info: List installed packages\n"
            pip3 list --format=freeze 2>&1 || true
            ;;
        # FreeBSD pkg - https://www.freebsd.org/cgi/man.cgi?query=pkg&sektion=8
        "-pkg"|"-freebsd"|"pkg"|"freebsd")
            printf "Info: Using FreeBSD pkg package manager\n"
            printf "Info: List installed packages\n"
            pkg info 2>&1 || true
            ;;
        # OPKG - https://openwrt.org/docs/guide-user/additional-software/opkg
        "-opkg"|"opkg")
            printf "Info: Using opkg package manager\n"
            printf "Info: List installed packages\n"
            opkg list-installed 2>&1 || true
            ;;
        # OpenBSD pkg_add - https://man.openbsd.org/pkg_info.1
        "-pkg_add"|"-openbsd"|"pkg_add"|"openbsd")
            printf "Info: Using OpenBSD pkg_add package manager\n"
            printf "Info: List installed packages\n"
            pkg_info -A 2>&1 || true
            ;;
        # NetBSD pkgin - https://pkgin.net/
        "-pkgin"|"pkgin")
            printf "Info: Using NetBSD pkgin package manager\n"
            printf "Info: List installed packages\n"
            pkgin list 2>&1 || true
            ;;
        # IPKG - https://git.yoctoproject.org/ipkg-utils/
        "-ipkg"|"ipkg")
            printf "Info: Using ipkg package manager\n"
            printf "Info: List installed packages\n"
            ipkg list_installed 2>&1 || true
            ;;
        # Clear Linux swupd - https://www.clearlinux.org/clear-linux-documentation/guides/clear/swupd.html#updates
        "-swupd"|"-clear"|"swupd"|"clear")
            printf "Info: Using Clear Linux swupd package manager\n"
            printf "Info: List installed packages\n"
            swupd bundle-list -all 2>&1 || true
            ;;
        # GNU Guix - https://guix.gnu.org/manual/en/html_node/Invoking-guix-package.html
        "-guix"|"guix")
            printf "Info: Using GNU Guix package manager\n"
            printf "Info: List installed packages\n"
            guix package --list-installed 2>&1 || true
            ;;
        # SliTaz Tazpkg - http://doc.slitaz.org/en:handbook:packages
        "-tazpkg"|"-slitaz"|"tazpkg"|"slitaz")
            printf "Info: Using SliTaz tazpkg package manager\n"
            printf "Info: List installed packages\n"
            tazpkg list 2>&1 || true
            ;;
        # KISS Linux - https://k1ss.org/package-manager
        "-kiss"|"kiss")
            printf "Info: Using KISS Linux package manager\n"
            printf "Info: List installed packages\n"
            kiss list 2>&1 || true
            ;;
        # NPM - https://docs.npmjs.com/
        "-npm"|"npm")
            printf "Info: Using Node.js package manager\n"
            printf "Info: List installed packages\n"
            npm list -g --depth=0 --color=false --silent --no-fund --no-audit 2>&1 || true
            ;;
        # RubyGems - https://guides.rubygems.org/
        "-gem"|"-ruby"|"gem"|"ruby")
            printf "Info: Using Ruby gem package manager\n"
            printf "Info: List installed packages\n"
            gem list --no-verbose --no-plugins 2>&1 || true
            ;;
        # PHP Composer - https://getcomposer.org/doc/
        "-composer"|"-php"|"composer"|"php")
            printf "Info: Using PHP Composer package manager\n"
            printf "Info: List installed packages\n"
            composer show --installed --no-ansi --no-interaction --quiet 2>&1 || true
            ;;
        "-h"|"-help"|"--help")
            printf "Hint: Select some argument to list installed packages using a package manager like -apt, -zypper, -dnf, -rpm, -arch, -xbps, -pisi, -nix, -yay, -equo, -pip, -flatpak, -snap, -brew, -cargo, -pkg, -opkg, -pkg_add, -pkgin, -swupd, -guix, -tazpkg, -kiss, -npm, -gem, -composer etc.\n"
            ;;
        *)
            printf "Warning: Unsupported package manager '%s'. Cannot list packages.\n" "${package_manager}"
            ;;
        esac

        printf "Info: Finished listing packages for '%s'.\n" "${package_manager}"
        exit 0
    )

    # Success case
    return 0
}

# Function to remove packages
remove_packages() {
    local package_manager
    package_manager="${1}"

    shift

    local packages
    packages=("$@")

    case "${package_manager}" in
        "-apt"|"-dpkg"|"-debian"|"-ubuntu"|"apt"|"dpkg"|"debian"|"ubuntu")
            printf "Info: Using apt package manager\n"
            printf "Info: Removing packages ...\n"
            export LC_ALL=C.UTF-8
            export LANG=C.UTF-8
            sudo apt-get remove -y "${packages[@]}" 2>&1 || true
            ;;
        "-apk"|"apk")
            printf "Info: Using apk package manager\n"
            printf "Info: Removing packages ...\n"
            sudo apk del "${packages[@]}" 2>&1 || true
            ;;
        "-pacman"|"-arch"|"pacman"|"arch")
            printf "Info: Using pacman package manager\n"
            printf "Info: Removing packages ...\n"
            sudo pacman -R "${packages[@]}" 2>&1 || true
            ;;
        "-zypper"|"-suse"|"-opensuse"|"zypper"|"suse"|"opensuse")
            printf "Info: Using zypper package manager\n"
            printf "Info: Removing packages ...\n"
            sudo zypper remove -y "${packages[@]}" 2>&1 || true
            ;;
        "-brew"|"-mac"|"-macos"|"-osx"|"brew"|"mac"|"macos"|"osx")
            printf "Info: Using Homebrew package manager\n"
            printf "Info: Removing packages ...\n"
            brew uninstall "${packages[@]}" 2>&1 || true
            ;;
        "-dnf"|"dnf")
            printf "Info: Using dnf package manager\n"
            printf "Info: Removing packages ...\n"
            sudo dnf remove -y "${packages[@]}" 2>&1 || true
            ;;
        "-rpm"|"rpm")
            printf "Info: Using rpm package manager\n"
            printf "Info: Removing packages ...\n"
            rpm -e "${packages[@]}" 2>&1 || true
            ;;
        "-yum"|"yum")
            printf "Info: Using yum package manager\n"
            printf "Info: Removing packages ...\n"
            sudo yum remove -y "${packages[@]}" 2>&1 || true
            ;;
        "-xbps"|"-void"|"xbps"|"void")
            printf "Info: Using xbps package manager\n"
            printf "Info: Removing packages ...\n"
            sudo xbps-remove -R "${packages[@]}" 2>&1 || true
            ;;
        "-pisi"|"-solus"|"pisi"|"solus")
            printf "Info: Using pisi package manager\n"
            printf "Info: Removing packages ...\n"
            sudo pisi remove "${packages[@]}" 2>&1 || true
            ;;
        "-nix"|"-nixos"|"nix"|"nixos")
            printf "Info: Using nix package manager\n"
            printf "Info: Removing packages ...\n"
            sudo nix-env -e "${packages[@]}" 2>&1 || true
            ;;
        "-yay"|"yay")
            printf "Info: Using yay package manager\n"
            printf "Info: Removing packages ...\n"
            sudo yay -R "${packages[@]}" 2>&1 || true
            ;;
        "-equo"|"-sabayon"|"equo"|"sabayon")
            printf "Info: Using equo package manager\n"
            printf "Info: Removing packages ...\n"
            sudo equo rm "${packages[@]}" 2>&1 || true
            ;;
        "-aurman"|"aurman")
            printf "Info: Using aurman package manager\n"
            printf "Info: Removing packages ...\n"
            aurman -R --noconfirm "${packages[@]}" 2>&1 || true
            ;;
        "-flatpak"|"flatpak")
            printf "Info: Using flatpak package manager\n"
            printf "Info: Removing packages ...\n"
            flatpak uninstall -y "${packages[@]}" 2>&1 || true
            ;;
        "-snap"|"snap")
            printf "Info: Using snap package manager\n"
            printf "Info: Removing packages ...\n"
            sudo snap remove "${packages[@]}" 2>&1 || true
            ;;
        "-cargo"|"-rust"|"cargo"|"rust")
            printf "Info: Using cargo package manager\n"
            printf "Info: Removing packages ...\n"
            cargo uninstall "${packages[@]}" 2>&1 || true
            ;;
        "-portage"|"portage")
            printf "Info: Using portage package manager\n"
            printf "Info: Removing packages ...\n"
            sudo emerge -C "${packages[@]}" 2>&1 || true
            ;;
        "-paludis"|"paludis")
            printf "Info: Using paludis package manager\n"
            printf "Info: Removing packages ...\n"
            sudo cave uninstall "${packages[@]}" -x 2>&1 || true
            ;;
        "-conary"|"conary")
            printf "Info: Using conary package manager\n"
            printf "Info: Removing packages ...\n"
            sudo conary erase "${packages[@]}" 2>&1 || true
            ;;
        "-slackpkg"|"-slackware"|"slackpkg"|"slackware")
            printf "Info: Using slackpkg package manager\n"
            printf "Info: Removing packages ...\n"
            sudo slackpkg remove -y "${packages[@]}" 2>&1 || true
            ;;
        "-zeroinstall"|"zeroinstall")
            printf "Info: Using zeroinstall package manager\n"
            printf "Info: Removing packages ...\n"
            0install remove "${packages[@]}" 2>&1 || true
            ;;
        "-pip"|"-pip3"|"pip"|"pip3")
            printf "Info: Using pip package manager\n"
            printf "Info: Removing packages ...\n"
            pip3 uninstall -y "${packages[@]}" 2>&1 || true
            ;;
        "-pkg"|"-freebsd"|"pkg"|"freebsd")
            printf "Info: Using FreeBSD pkg package manager\n"
            printf "Info: Removing packages ...\n"
            sudo pkg delete -y "${packages[@]}" 2>&1 || true
            ;;
        "-opkg"|"opkg")
            printf "Info: Using opkg package manager\n"
            printf "Info: Removing packages ...\n"
            sudo opkg remove "${packages[@]}" 2>&1 || true
            ;;
        "-pkg_add"|"-openbsd"|"pkg_add"|"openbsd")
            printf "Info: Using OpenBSD pkg_add package manager\n"
            printf "Info: Removing packages ...\n"
            sudo pkg_delete "${packages[@]}" 2>&1 || true
            ;;
        "-pkgin"|"pkgin")
            printf "Info: Using NetBSD pkgin package manager\n"
            printf "Info: Removing packages ...\n"
            sudo pkgin remove "${packages[@]}" 2>&1 || true
            ;;
        "-ipkg"|"ipkg")
            printf "Info: Using ipkg package manager\n"
            printf "Info: Removing packages ...\n"
            sudo ipkg remove "${packages[@]}" 2>&1 || true
            ;;
        "-swupd"|"-clear"|"swupd"|"clear")
            printf "Info: Using Clear Linux swupd package manager\n"
            printf "Info: Removing packages ...\n"
            sudo swupd bundle-remove "${packages[@]}" 2>&1 || true
            ;;
        "-guix"|"guix")
            printf "Info: Using GNU Guix package manager\n"
            printf "Info: Removing packages ...\n"
            guix package -r "${packages[@]}" 2>&1 || true
            ;;
        "-tazpkg"|"-slitaz"|"tazpkg"|"slitaz")
            printf "Info: Using SliTaz tazpkg package manager\n"
            printf "Info: Removing packages ...\n"
            sudo tazpkg remove "${packages[@]}" 2>&1 || true
            ;;
        "-kiss"|"kiss")
            printf "Info: Using KISS Linux package manager\n"
            printf "Info: Removing packages ...\n"
            sudo kiss remove "${packages[@]}" 2>&1 || true
            ;;
        "-npm"|"npm")
            printf "Info: Using Node.js package manager\n"
            printf "Info: Removing packages ...\n"
            npm uninstall -g "${packages[@]}" 2>&1 || true
            ;;
        "-gem"|"-ruby"|"gem"|"ruby")
            printf "Info: Using Ruby gem package manager\n"
            printf "Info: Removing packages ...\n"
            gem uninstall "${packages[@]}" 2>&1 || true
            ;;
        "-composer"|"-php"|"composer"|"php")
            printf "Info: Using PHP Composer package manager\n"
            printf "Info: Removing packages ...\n"
            composer remove "${packages[@]}" 2>&1 || true
            ;;
        "-h"|"-help"|"--help")
            printf "Hint: Select an argument to remove packages with a package manager like -apt, -zypper, -dnf, -rpm, -arch, -xbps, -pisi, -nix, -yay, -equo, -pip, -flatpak, -snap, -brew, -cargo, -pkg, -opkg, -pkg_add, -pkgin, -swupd, -guix, -tazpkg, -kiss, -npm, -gem, -composer etc.\n"
            ;;
        *)
            printf "Note: Select an argument to remove packages with a package manager like -apt, -zypper, -dnf, -rpm, -arch, -xbps, -pisi, -nix, -yay, -equo, -pip, -flatpak, -snap, -brew, -cargo, -pkg, -opkg, -pkg_add, -pkgin, -swupd, -guix, -tazpkg, -kiss, -npm, -gem, -composer etc.\n"
            ;;
    esac

    # Success case
    return 0
}

compress_zip() {
    if check_command "zip"; then
        log_message "Info:  ✅ zip command found."
        zip -j "${dir}EICAR_compressed_testfile_zip.zip" "${dir}${eicar_file}" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_zip.zip"
        zip -fz "${dir}EICAR_compressed_testfile_zip.zip64" "${dir}${eicar_file}" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_zip.zip64"
        zip -fz "${dir}EICAR_compressed_testfile_zip.packed.zip64" "${dir}${eicar_file}" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_zip.packed.zip64"
    else
        log_message "Error: ❌ zip command not found. Skipping zip compression."
    fi
}

# Function: compress_7zip
# Description: Compresses the EICAR test file using 7-Zip format
# Dependencies: 7z (p7zip)
# Output: EICAR_compressed_testfile_7zip.7z
# Options: a (add)
# Note: Uses LZMA2 compression by default
compress_7zip() {
    if check_command "7z"; then
        7z a "${dir}EICAR_compressed_testfile_7zip.7z" "${dir}${eicar_file}" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_7zip.7z"
    else
        log_message "Error: ❌ 7z command not found. Skipping 7-Zip compression."
    fi
}

# Function: compress_lha
# Description: Compresses the EICAR test file using LHA format
# Dependencies: lha
# Output: EICAR_compressed_testfile_lha.lzh
# Options: a (add)
# Note: Uses LHarc compression
compress_lha() {
    if check_command "lha"; then
        lha a "${dir}EICAR_compressed_testfile_lha.lzh" "${dir}${eicar_file}" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_lha.lzh"
    else
        log_message "Error: ❌ lha command not found. Skipping lha compression."
    fi
}

# Function: compress_gzip
# Description: Compresses the EICAR test file using gzip format
# Dependencies: gzip
# Output: EICAR_compressed_testfile_gzip.gz
# Options: -c (write to stdout)
# Note: Uses DEFLATE algorithm
compress_gzip() {
    if check_command "gzip"; then
        gzip -c "${dir}${eicar_file}" > "${dir}EICAR_compressed_testfile_gzip.gz" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_gzip.gz"
    else
        log_message "Error: ❌ gzip command not found. Skipping gzip compression."
    fi
}

# Function: compress_bzip2
# Description: Compresses the EICAR test file using bzip2 format
# Dependencies: bzip2
# Output: EICAR_compressed_testfile_bzip2.bz2
# Options: -c (write to stdout)
# Note: Uses Burrows-Wheeler block sorting
compress_bzip2() {
    if check_command "bzip2"; then
        bzip2 -c "${dir}${eicar_file}" > "${dir}EICAR_compressed_testfile_bzip2.bz2" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_bzip2.bz2"
    else
        log_message "Error: ❌ bzip2 command not found. Skipping bzip2 compression."
    fi
}

compress_xz() {
    if check_command "xz"; then
        xz -c "${dir}${eicar_file}" > "${dir}EICAR_compressed_testfile_xz.xz" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_xz.xz"
    else
        log_message "Error: ❌ xz command not found. Skipping xz compression."
    fi
}

compress_tar() {
    if check_command "tar"; then
        tar -cvf "${dir}EICAR_compressed_testfile_tar.tar" "${dir}${eicar_file}" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_tar.tar"
    else
        log_message "Error: ❌ tar command not found. Skipping tar compression."
    fi
}

compress_rar() {
    if check_command "rar"; then
        rar a "${dir}EICAR_compressed_testfile_rar.rar" "${dir}${eicar_file}" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_rar.rar"
    else
        log_message "Error: ❌ rar command not found. Skipping rar compression."
    fi
}

compress_zoo() {
    if check_command "zoo"; then
        zoo a "${dir}EICAR_compressed_testfile_zoo.zoo" "${dir}${eicar_file}" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_zoo.zoo"
    else
        log_message "Error: ❌ zoo command not found. Skipping zoo compression."
    fi
}

compress_arc() {
    if check_command "arc"; then
        # Use a short-named temp copy to avoid interactive truncation prompts
        local src_file
        src_file="${dir}${eicar_file}"

        local short_src
        short_src="${dir}a.tmp"

        cp -f -p -v "${src_file}" "${short_src}" 2>&1 || true
        # Pipe a default answer to suppress any remaining prompts
        printf "%s\n" "n" | arc a "${dir}EICAR_compressed_testfile_arc.arc" "${short_src}" 2>&1 || true
        rm -f -v "${short_src}" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_arc.arc"
    else
        log_message "Error: ❌ arc command not found. Skipping arc compression."
    fi
}

compress_zstd() {
    if check_command "zstd"; then
        zstd -c "${dir}${eicar_file}" > "${dir}EICAR_compressed_testfile_zstd.zst" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_zstd.zst"
    else
        log_message "Error: ❌ zstd command not found. Skipping zstd compression."
    fi
}

compress_lz4() {
    if check_command "lz4"; then
        lz4 -c "${dir}${eicar_file}" > "${dir}EICAR_compressed_testfile_lz4.lz4" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_lz4.lz4"
    else
        log_message "Error: ❌ lz4 command not found. Skipping lz4 compression."
    fi
}

compress_lzma() {
    if check_command "lzma"; then
        lzma -c "${dir}${eicar_file}" > "${dir}EICAR_compressed_testfile_lzma.lzma" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_lzma.lzma"
    else
        log_message "Error: ❌ lzma command not found. Skipping lzma compression."
    fi
}

compress_lzip() {
    if check_command "lzip"; then
        lzip -c "${dir}${eicar_file}" > "${dir}EICAR_compressed_testfile_lzip.lz" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_lzip.lz"
    else
        log_message "Error: ❌ lzip command not found. Skipping lzip compression."
    fi
}

compress_lrzip() {
    if check_command "lrzip"; then
        lrzip -o "${dir}EICAR_compressed_testfile_lrzip.lrz" "${dir}${eicar_file}" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_lrzip.lrz"
    else
        log_message "Error: ❌ lrzip command not found. Skipping lrzip compression."
    fi
}

compress_rzip() {
    if check_command "rzip"; then
        rzip -k "${dir}${eicar_file}" 2>&1 || true
        mv "${dir}${eicar_file}" "${dir}EICAR_compressed_testfile_rzip.rz" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_rzip.rz"
    else
        log_message "Error: ❌ rzip command not found. Skipping rzip compression."
    fi
}

compress_arj() {
    if check_command "arj"; then
        arj a "${dir}EICAR_compressed_testfile_arj.arj" "${dir}${eicar_file}" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_arj.arj"
    else
        log_message "Error: ❌ arj command not found. Skipping arj compression."
    fi
}

compress_lzop() {
    if check_command "lzop"; then
        lzop -c "${dir}${eicar_file}" > "${dir}EICAR_compressed_testfile_lzop.lzo" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_lzop.lzo"
    else
        log_message "Error: ❌ lzop command not found. Skipping lzop compression."
    fi
}

compress_zpaq() {
    if check_command "zpaq"; then
        zpaq add "${dir}EICAR_compressed_testfile_zpaq.zpaq" "${dir}${eicar_file}" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_zpaq.zpaq"
    else
        log_message "Error: ❌ zpaq command not found. Skipping zpaq compression."
    fi
}

compress_squashfs() {
    if check_command "mksquashfs"; then
        mksquashfs "${dir}${eicar_file}" "${dir}EICAR_compressed_testfile_squashfs.squashfs" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_squashfs.squashfs"
    else
        log_message "Error: ❌ mksquashfs command not found. Skipping squashfs compression."
    fi
}

compress_cpio() {
    if check_command "cpio"; then
        printf "%s" "${dir}${eicar_file}" | cpio -ov > "${dir}EICAR_compressed_testfile_cpio.cpio" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_cpio.cpio"
    else
        log_message "Error: ❌ cpio command not found. Skipping cpio compression."
    fi
}

compress_brotli() {
    if check_command "brotli"; then
        brotli -c "${dir}${eicar_file}" > "${dir}EICAR_compressed_testfile_brotli.br" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_brotli.br"
    else
        log_message "Error: ❌ brotli command not found. Skipping brotli compression."
    fi
}

compress_zopfli() {
    if check_command "zopfli"; then
        zopfli "${dir}${eicar_file}" 2>&1 || true
        mv "${dir}${eicar_file}.gz" "${dir}EICAR_compressed_testfile_zopfli.gz" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_zopfli.gz"
    else
        log_message "Error: ❌ zopfli command not found. Skipping zopfli compression."
    fi
}

compress_lzham() {
    if check_command "lzham"; then
        lzham compress "${dir}${eicar_file}" "${dir}EICAR_compressed_testfile_lzham.lzham" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_lzham.lzham"
    else
        log_message "Error: ❌ lzham command not found. Skipping lzham compression."
    fi
}

compress_7zip_lzham() {
    if check_command "7z"; then
        if 7z -m0=LZHAM -mx=8 a "${dir}EICAR_compressed_testfile_7zip_lzham.7z" "${dir}${eicar_file}" 2>&1 | grep -q "ERROR"; then
            printf "7-Zip LZHAM compression failed. Falling back to standard LZMA."
            7z a "${dir}EICAR_compressed_testfile_7zip_lzma.7z" "${dir}${eicar_file}" 2>&1 || true
            log_message "Info:  ✅ Created EICAR_compressed_testfile_7zip_lzma.7z (using standard LZMA)"
        else
            log_message "Info:  ✅ Created EICAR_compressed_testfile_7zip_lzham.7z"
        fi
    else
        log_message "Error: ❌ 7z command not found. Skipping 7-Zip LZHAM/LZMA compression."
    fi
}

compress_lzfse() {
    if check_command "lzfse"; then
        lzfse -encode -i "${dir}${eicar_file}" -o "${dir}EICAR_compressed_testfile_lzfse.lzfse" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_lzfse.lzfse"
    else
        log_message "Error: ❌ lzfse command not found. Skipping lzfse compression."
    fi
}

compress_lzjb() {
    if check_command "lzjb"; then
        lzjb < "${dir}${eicar_file}" > "${dir}EICAR_compressed_testfile_lzjb.lzjb" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_lzjb.lzjb"
    else
        log_message "Error: ❌ lzjb command not found. Skipping lzjb compression."
    fi
}

compress_lzrw() {
    if check_command "lzrw"; then
        lzrw -e "${dir}${eicar_file}" "${dir}EICAR_compressed_testfile_lzrw.lzrw" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_lzrw.lzrw"
    else
        log_message "Error: ❌ lzrw command not found. Skipping lzrw compression."
    fi
}

compress_lzss() {
    if check_command "lzss"; then
        lzss e "${dir}${eicar_file}" "${dir}EICAR_compressed_testfile_lzss.lzss" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_lzss.lzss"
    else
        log_message "Error: ❌ lzss command not found. Skipping lzss compression."
    fi
}

compress_deflate64() {
    if check_command "zip"; then
        if zip -v | grep -q "Zip 3.0" && zip -v | grep -q "deflate64"; then
            zip -Z deflate64 "${dir}EICAR_compressed_testfile_deflate64.zip" "${dir}${eicar_file}" 2>&1 || true
            log_message "Info:  ✅ Created EICAR_compressed_testfile_deflate64.zip"
        else
            printf "zip doesn't support deflate64. Using standard deflate instead."
            zip -9 "${dir}EICAR_compressed_testfile_deflate_max.zip" "${dir}${eicar_file}" 2>&1 || true
            if unzip -l "${dir}EICAR_compressed_testfile_deflate_max.zip" | grep -q "stored"; then
                log_message "Info:  ✅ Created EICAR_compressed_testfile_deflate_max.zip (file stored without compression due to small size)"
            else
                log_message "Info:  ✅ Created EICAR_compressed_testfile_deflate_max.zip (using standard deflate)"
            fi
        fi
    else
        log_message "Error: ❌ zip command not found. Skipping deflate64/deflate compression."
    fi
}

compress_pigz() {
    if check_command "pigz"; then
        pigz -c "${dir}${eicar_file}" > "${dir}EICAR_compressed_testfile_pigz.gz" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_pigz.gz"
    else
        log_message "Error: ❌ pigz command not found. Skipping pigz compression."
    fi
}

compress_pixz() {
    if check_command "pixz"; then
        pixz < "${dir}${eicar_file}" > "${dir}EICAR_compressed_testfile_pixz.xz" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_pixz.xz"
    else
        log_message "Error: ❌ pixz command not found. Skipping pixz compression."
    fi
}

compress_plzip() {
    if check_command "plzip"; then
        plzip -c "${dir}${eicar_file}" > "${dir}EICAR_compressed_testfile_plzip.lz" 2>&1 || true
        log_message "Info:  ✅ Created EICAR_compressed_testfile_plzip.lz"
    else
        log_message "Error: ❌ plzip command not found. Skipping plzip compression."
    fi
}

collect_platform_information() {
    # lshw: single check with detailed sections
    if check_command "lshw"; then
        log_message "Info:  🧭 lshw version"
        lshw -version >> "${LOG_FILE}" 2>&1 || true
        log_message "Info:  ✅ Collecting full hardware inventory via lshw"
        lshw >> "${LOG_FILE}"
        log_message "Info:  ✅ Collecting system class via lshw -C system"
        lshw -C system >> "${LOG_FILE}"
        log_message "Info:  ✅ Collecting memory class via lshw -C memory"
        lshw -C memory >> "${LOG_FILE}"
        log_message "Info:  ✅ Collecting multimedia class via lshw -C multimedia"
        lshw -C multimedia >> "${LOG_FILE}"
    else
        log_message "Error: ❌ lshw command not found. Skipping lshw data collection."
    fi

    if check_command "dmidecode"; then
        log_message "Info:  🧭 dmidecode version"
        dmidecode --version >> "${LOG_FILE}" 2>&1 || true
        log_message "Info:  ✅ Collecting BIOS/system info via dmidecode -t system"
        dmidecode -t system >> "${LOG_FILE}"
    else
        log_message "Error: ❌ dmidecode command not found. Skipping dmidecode data collection."
    fi

    if check_command "dmidecode"; then
        log_message "Info:  ✅ Collecting BIOS summary via dmidecode -t bios"
        dmidecode -t bios >> "${LOG_FILE}"
    else
        log_message "Error: ❌ dmidecode command not found. Skipping dmidecode data collection."
    fi

    if check_command "lscpu"; then
        log_message "Info:  🧭 lscpu version"
        lscpu --version >> "${LOG_FILE}" 2>&1 || true
        log_message "Info:  ✅ Collecting CPU info via lscpu"
        lscpu >> "${LOG_FILE}"
    else
        log_message "Error: ❌ lscpu command not found. Skipping lscpu data collection."
    fi

    if check_command "lspci"; then
        log_message "Info:  🧭 lspci version"
        lspci -V >> "${LOG_FILE}" 2>&1 || true
        log_message "Info:  ✅ Collecting PCI summary via lspci"
        lspci >> "${LOG_FILE}"
    else
        log_message "Error: ❌ lspci command not found. Skipping lspci data collection."
    fi

    if check_command "lspci"; then
        log_message "Info:  ✅ Collecting detailed PCI info via lspci -v"
        lspci -v >> "${LOG_FILE}"
    else
        log_message "Error: ❌ lspci command not found. Skipping lspci data collection."
    fi

    if check_command "lsusb"; then
        log_message "Info:  🧭 lsusb version"
        lsusb --version >> "${LOG_FILE}" 2>&1 || true
        log_message "Info:  ✅ Collecting USB device list via lsusb"
        #lsusb >> "${LOG_FILE}"
    else
        log_message "Error: ❌ lsusb command not found. Skipping lsusb data collection."
    fi

    if check_command "lsscsi"; then
        log_message "Info:  🧭 lsscsi version"
        lsscsi --version >> "${LOG_FILE}" 2>&1 || true
        log_message "Info:  ✅ Collecting SCSI/SATA devices via lsscsi"
        lsscsi >> "${LOG_FILE}"
    else
        log_message "Error: ❌ lsscsi command not found. Skipping lsscsi data collection."
    fi

    if check_command "lsblk"; then
        log_message "Info:  🧭 lsblk version"
        lsblk --version >> "${LOG_FILE}" 2>&1 || true
        log_message "Info:  ✅ Collecting block device list via lsblk"
        lsblk >> "${LOG_FILE}"
    else
        log_message "Error: ❌ lsblk command not found. Skipping lsblk data collection."
    fi
}

# ==============================================================================
# USER MANAGEMENT FUNCTIONS
# ==============================================================================

# Linux user creation
create_linux_users() {
    local -a users_data
    local user_info
    local username
    local groupname
    local uid
    local user_home
    local actual_uid

    log_message "=== Creating Linux test users ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would create Linux test users"
        return 0
    fi

    users_data=(
        "${TEST_USER_502}:${TEST_GROUP_502}:${TEST_UID_502}"
        "${TEST_USER_1002}:${TEST_GROUP_1002}:${TEST_UID_1002}"
    )

    for user_info in "${users_data[@]}"; do
        IFS=':' read -r username groupname uid <<< "${user_info}"
        user_home="/${HOMEDIR}/${username}"

        # Check if UID is available
        if getent passwd "${uid}" > /dev/null 2>&1; then
            log_message "Warning: ⚠️  UID ${uid} is already in use, finding alternative..."
            actual_uid="$(find_available_uid "${uid}")"
            if [[ -z "${actual_uid}" ]]; then
                log_message "ERROR: Could not find available UID for ${username}"
                continue
            fi
            uid="${actual_uid}"
            log_message "Info: Using UID ${uid} for ${username}"
        fi

        # Create group
        if ! getent group "${groupname}" > /dev/null 2>&1; then
            log_message "Info:  ✅ Creating group: ${groupname}"
            groupadd "${groupname}"
        fi

        # Create user
        if ! id -u "${username}" > /dev/null 2>&1; then
            log_message "Info: Creating user: ${username} with UID ${uid}"
            if useradd -m -u "${uid}" -g "${groupname}" -d "${user_home}" "${username}"; then
                log_message "Info:  ✅ SUCCESS: User ${username} created"
                # Ensure home directory has correct permissions
                if [[ -d "${user_home}" ]]; then
                    chown -v "${username}:${groupname}" "${user_home}"
                    chmod -v 755 "${user_home}"
                fi
            else
                log_message "⚠️  Warning: ⚠️  Could not create user ${username} with UID ${uid}"
            fi
        else
            log_message "Info: User ${username} already exists"
        fi
    done
}

# macOS user creation
create_macos_users() {
    local -a users_data
    local user_info
    local username
    local uid
    local user_home

    log_message "=== Creating macOS test users ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would create macOS test users"
        return 0
    fi

    users_data=(
        "${TEST_USER_502}:${TEST_UID_502}"
        "${TEST_USER_1002}:${TEST_UID_1002}"
    )

    for user_info in "${users_data[@]}"; do
        IFS=':' read -r username uid <<< "${user_info}"
        user_home="/Users/${username}"

        if ! dscl . -list /Users | grep -q "^${username}$"; then
            log_message "Info: Creating macOS user: ${username} with UID ${uid}"

            # Create user
            dscl . -create "/Users/${username}"
            dscl . -create "/Users/${username}" UserShell /bin/bash
            dscl . -create "/Users/${username}" RealName "${username}"
            dscl . -create "/Users/${username}" UniqueID "${uid}"
            dscl . -create "/Users/${username}" PrimaryGroupID 20
            dscl . -create "/Users/${username}" NFSHomeDirectory "${user_home}"

            # Create home directory
            mkdir -p -v "${user_home}"
            chown -v "${username}:staff" "${user_home}"

            log_message "Info:  ✅ SUCCESS: macOS user ${username} created"
        else
            log_message "Info:  ✅ User ${username} already exists"
        fi
    done
}

# Cross-platform user setup
setup_test_users() {
    if confirm_action "Create test users?"; then
        case "${PLATFORM}" in
            "Linux")
                create_linux_users
                ;;
            "Darwin")
                create_macos_users
                ;;
            *)
                log_message "ERROR: Unsupported platform for user creation: ${PLATFORM}"
                return 1
                ;;
        esac
    else
        log_message "Info:  ✅ Skipping test user creation"
    fi
}

# The script continues with all the testing functions, maintaining the same
# improvements throughout:
# - All variables use "${VAR}" format with quotes
# - All echo replaced with printf
# - All applicable commands use verbose mode (-v)
# - DRY_RUN support added where appropriate
# - Interactive confirmations where needed

# ==============================================================================
# DIRECTORY INSPECTION FUNCTIONS
# ==============================================================================

# Get all testable directories from root
get_testable_directories() {
    local -a directories
    local dir
    local max_depth
    max_depth=25 # Limit depth to avoid too many directories

    local count
    count=0

    log_message "Info: Finding testable directories from / (max depth: ${max_depth})..."

    # Use find to get directories, but filter out special filesystems
    while IFS= read -r dir; do
        # Skip special filesystems and non-writable directories
        if [[ "${dir}" =~ ^/(proc|sys|dev|run|snap|boot/efi|root/.ssh) ]]; then
            continue
        fi
        if [[ -w "${dir}" ]]; then
            directories+=("${dir}")
            count=$((count + 1))
            if [[ ${count} -ge 500 ]]; then
                break
            fi
        fi
    done < <(find / -maxdepth "${max_depth}" -type d 2>&1 || true)

    printf "%s\n" "${directories[@]}"
}

# Show directory structure
show_directory_structure() {
    log_message "=== Directory Structure Analysis ==="

    if check_command "tree"; then
        log_message "Info: Showing directory tree for /tmp and /${HOMEDIR}..."
        tree -d -L 3 /tmp 2> /dev/null | head -50 || true
        tree -d -L 3 "/${HOMEDIR}" 2> /dev/null | head -50 || true

        log_message "Info: Showing root directory structure (level 1)..."
        tree -d -L 1 / 2>&1 || true
    else
        log_message "Info: Using find to show directory structure..."
        find /tmp -maxdepth 3 -type d 2> /dev/null | head -50 || true
        find "/${HOMEDIR}" -maxdepth 3 -type d 2> /dev/null | head -50 || true
        find / -maxdepth 1 -type d 2>&1 || true
    fi
}

# ==============================================================================
# AUDIT TESTING FUNCTIONS
# ==============================================================================

# Record action for testing
record_test_action() {
    local description
    description="${1}"

    log_message "Info:  ✅  --- ACTION: ${description} ---"
    REPORT[executed_total]=$((REPORT[executed_total] + 1))
}

# Check audit log (Linux only)
check_audit_log() {
    local search_key
    search_key="${1}"

    local start_time
    start_time="${2}"

    local found_event

    if [[ "${PLATFORM}" != "Linux" ]]; then
        log_message "Info:  ✅ Skipping audit check on non-Linux platform"
        REPORT[skipped_total]=$((REPORT[skipped_total] + 1))
        return 0
    fi

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would check for audit event with key '${search_key}'"
        return 0
    fi

    # Try multiple methods to check for audit events
    found_event=false

    # Method 1: Check journalctl
    if check_command "journalctl"; then
        if journalctl --since "${start_time}" -q 2> /dev/null | grep -q "key=\"${search_key}\""; then
            found_event=true
        fi
    fi

    # Method 2: Check audit.log directly
    if [[ "${found_event}" == "false" ]] && [[ -r "/var/log/audit/audit.log" ]]; then
        if grep -q "key=\"${search_key}\"" /var/log/audit/audit.log 2> /dev/null; then
            found_event=true
        fi
    fi

    # Method 3: Check using ausearch if available
    if [[ "${found_event}" == "false" ]] && check_command "ausearch"; then
        if ausearch -k "${search_key}" --start "${start_time}" 2> /dev/null | grep -q "${search_key}"; then
            found_event=true
        fi
    fi

    if [[ "${found_event}" == "true" ]]; then
        log_message "Info:  ✅ RECOGNIZED: Found audit event with key '${search_key}'"
        REPORT[recognized_total]=$((REPORT[recognized_total] + 1))
    else
        log_message "Error: ❌ NOT RECOGNIZED: No audit event found for key '${search_key}'"
        REPORT[unrecognized_total]=$((REPORT[unrecognized_total] + 1))
    fi
}

# Check audit log for file-specific events
check_audit_log_for_file() {
    local file_path
    file_path="${1}"

    local start_time
    start_time="${2}"

    local found_event
    found_event=false

    if [[ "${PLATFORM}" != "Linux" ]]; then
        log_message "Info:  ✅ Skipping audit check on non-Linux platform"
        REPORT[skipped_total]=$((REPORT[skipped_total] + 1))
        return 0
    fi

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would check for audit event for file '${file_path}'"
        return 0
    fi

    # Try multiple methods to check for file-specific audit events

    # Method 1: Check using ausearch with file path
    if check_command "ausearch"; then
        if ausearch -f "${file_path}" --start "${start_time}" 2> /dev/null | grep -q "${file_path}"; then
            found_event=true
        fi
    fi

    # Method 2: Check journalctl for the file path
    if [[ "${found_event}" == "false" ]] && check_command "journalctl"; then
        if journalctl --since "${start_time}" -q 2> /dev/null | grep -q "name=\"${file_path}\""; then
            found_event=true
        fi
    fi

    # Method 3: Check audit.log directly for the file path
    if [[ "${found_event}" == "false" ]] && [[ -r "/var/log/audit/audit.log" ]]; then
        # Look for entries with this file path (audit logs show paths in name= field)
        if grep -E "name=\"?${file_path}\"?" /var/log/audit/audit.log 2> /dev/null | tail -100 | grep -q "${file_path}"; then
            found_event=true
        fi
    fi

    # Method 4: Check for file path with ausearch in recent events
    if [[ "${found_event}" == "false" ]] && check_command "ausearch"; then
        # Try without time restriction to see if file is being audited at all
        if ausearch -f "${file_path}" 2> /dev/null | tail -10 | grep -q "${file_path}"; then
            found_event=true
            log_message "Info:  ✅ Found audit event for '${file_path}' (not time-restricted)"
        fi
    fi

    if [[ "${found_event}" == "true" ]]; then
        log_message "Info:  ✅ RECOGNIZED: Found audit event for file '${file_path}'"
        REPORT[recognized_total]=$((REPORT[recognized_total] + 1))
    else
        log_message "Info:  ⚠️  NOT RECOGNIZED: No audit event found for file '${file_path}'"
        REPORT[unrecognized_total]=$((REPORT[unrecognized_total] + 1))
    fi
}

create_common_home_directories() {

    # root - The superuser account, always present on Linux systems with home directory at /root (not /home/root)
    create_directory "/root"

    # Regular system service users that sometimes get home directories:
    # nobody - Used for unprivileged operations (home: /nonexistent or /var/empty)
    create_directory "/var/empty"
    create_directory "/nonexistent"

    # www-data (Debian/Ubuntu) or apache (RHEL/CentOS) - Web server user
    create_directory "/var/www/html"
    create_directory "/var/www"
    create_directory "/home/www-data"
    
    # mysql - Database server user
    create_directory "/home/mysql"
    
    # postgres - PostgreSQL database user
    create_directory "/home/postgres"

    # Context-specific users like vagrant:

    # vagrant - Created specifically in Vagrant virtual machines (home: /home/vagrant)
    
    # The "vagrant" user you mentioned is indeed a special case - 
    # it's specifically created by Vagrant with:
    # Home directory at /home/vagrant
    # Passwordless sudo privileges
    # SSH key authentication pre-configured
    # Often UID 1000 (first regular user)
    create_directory "/home/vagrant"

    # ubuntu - Default user on Ubuntu cloud images and AWS EC2 Ubuntu instances
    create_directory "/home/ubuntu"
    
    # ec2-user - Default user on Amazon Linux AMIs
    create_directory "/home/ec2-user"
    
    # centos - Default user on CentOS cloud images
    create_directory "/home/centos"
    
    # cloud-user - Common on various cloud images
    create_directory "/home/cloud-user"
    
    # pi - Default user on Raspberry Pi OS
    create_directory "/home/pi"
}

count_test_read_file_with_T1083_File_and_Directory_Discovery() {
    record_test_action "Read test file in ${dir} with gtfobins technique"
    check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
    tested_count=$((tested_count + 1))
    record_test_action "Read test file in ${dir} with gtfobins technique"
    check_audit_log "T1083_File_and_Directory_Discovery" "${timestamp}"
    tested_count=$((tested_count + 1))
}

count_test_copy_file_with_T1005_Data_From_Local_System() {
    record_test_action "Copying or moving test file in ${SCRIPT_PATH}"
    check_audit_log "T1005_Data_From_Local_System" "${timestamp}"
    tested_count=$((tested_count + 1))
}

count_test_removing_file_with_T1005_Data_From_Local_System() {
    record_test_action "Removing test file in ${SCRIPT_PATH}"
    check_audit_log "T1005_Data_From_Local_System" "${timestamp}"
    tested_count=$((tested_count + 1))
}

count_test_read_file_with_binaries() {
    record_test_action "Read test file in ${dir} with gtfobins technique"
    check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
    tested_count=$((tested_count + 1))
    record_test_action "Read test file in ${dir} with gtfobins technique"
    check_audit_log "binaries" "${timestamp}"
    tested_count=$((tested_count + 1))
}

# Perform load test in SCRIPT_PATH: repeated cp/mv/rm with T1005 counting
perform_load_test_in_script_path() {
    local timestamp

    local test_file
    test_file="${base_dir}auditd_load_test.tmp"

    local start_ts
    local end_ts

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would perform LOAD TEST in ${SCRIPT_PATH} for ${LOAD_TEST_ITERS} iterations"
        return 0
    fi

    # Ensure base dir ends with '/'
    local base_dir
    base_dir="${SCRIPT_PATH%/}/"

    touch "${test_file}" 2> /dev/null || {
        log_message "Warning: ⚠️  Could not create load test file in ${SCRIPT_PATH}, using temp"
        test_file="$(create_temp_file "load_test")"
    }
    chmod 600 "${test_file}" 2>&1 || true

    log_message "Info:  ✅ Starting LOAD TEST in ${SCRIPT_PATH} (${LOAD_TEST_ITERS} iterations)"
    start_ts="$(date +%s)"

    local i
    # Batch counters locally for performance; update REPORT after loop
    local copies
    copies=0

    local moves
    moves=0

    local deletes
    deletes=0

    local iters
    iters=0

    # Detect if Bash builtin time formatting is supported; fallback to external date if not
    local use_builtin_ts=0 _ts
    if printf -v _ts '%(%T)T' -1 2> /dev/null; then
        use_builtin_ts=1
    fi
    for ((i=1; i<=LOAD_TEST_ITERS; i++)); do
        if (( use_builtin_ts )); then printf -v timestamp '%(%T)T' -1; else timestamp="$(date +%T)"; fi
        cp -f -p -v "${test_file}" "${test_file}.backup" 2>&1 || true
        count_test_copy_file_with_T1005_Data_From_Local_System
        copies=$((copies + 1))

        if (( use_builtin_ts )); then printf -v timestamp '%(%T)T' -1; else timestamp="$(date +%T)"; fi
        mv -f -v  "${test_file}.backup"  "${test_file}.backup.move" 2>&1 || true
        count_test_copy_file_with_T1005_Data_From_Local_System
        moves=$((moves + 1))

        if (( use_builtin_ts )); then printf -v timestamp '%(%T)T' -1; else timestamp="$(date +%T)"; fi
        rm -f -v "${test_file}.backup.move" 2>&1 || true
        count_test_removing_file_with_T1005_Data_From_Local_System
        deletes=$((deletes + 1))

        iters=$((iters + 1))

        log_message "Info:  ✅ Iteration ${iters} in ${SCRIPT_PATH}"

    done
    # Update REPORT counters once
    REPORT[load_test_copies]=$(( ${REPORT[load_test_copies]:-0} + copies ))
    REPORT[load_test_moves]=$(( ${REPORT[load_test_moves]:-0} + moves ))
    REPORT[load_test_deletes]=$(( ${REPORT[load_test_deletes]:-0} + deletes ))
    REPORT[load_test_iterations]=$(( ${REPORT[load_test_iterations]:-0} + iters ))
    LOAD_TEST_DONE="true"
    end_ts="$(date +%s)"
    # Store elapsed seconds and total ops
    REPORT[load_test_start_ts]="${start_ts}"
    REPORT[load_test_end_ts]="${end_ts}"
    if [[ -n "${start_ts}" && -n "${end_ts}" && ${end_ts} -ge ${start_ts} ]]; then
        REPORT[load_test_elapsed_secs]=$(( end_ts - start_ts ))
    else
        REPORT[load_test_elapsed_secs]=0
    fi
    REPORT[load_test_ops_total]=$(( ${REPORT[load_test_copies]:-0} + ${REPORT[load_test_moves]:-0} + ${REPORT[load_test_deletes]:-0} ))
    log_message "Info:  ✅ LOAD TEST complete"
}

test_file_read() {
    local binary
    binary="${1}"

    local cmd
    cmd="${2}"
    
    # Set timestamp for this test
    timestamp="$(date +%T)"

log_message "Info:  ✅ Test ${cmd}"

    # Execute the file reading command using bash -c to handle complex commands
    # This is safer than eval as it creates a new shell context
    bash -c "$cmd" 2>&1 || true
    
    # Call the counting functions
    count_test_read_file_with_T1083_File_and_Directory_Discovery
    count_test_read_file_with_binaries
}

# Test operations in all existing directories from root
test_all_directories() {
    local -a test_dirs
    local dir
    local test_file
    local timestamp

    local tested_count
    tested_count=0

    local max_dirs
    max_dirs=5000 # Limit to avoid excessive testing

    local dirs_tested
    dirs_tested=0

    log_message "=== Testing operations in ALL existing directories from / ==="


    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test directory operations"
        return 0
    fi

    # Get testable directories
    mapfile -t test_dirs < <(get_testable_directories)

    log_message "Info:  ✅ Found ${#test_dirs[@]} testable directories (testing up to ${max_dirs})"
    # Show a preview of the first 20 directories to be tested for debugging purposes
    for d in "${test_dirs[@]:0:20}"; do
        log_message "cQueue dir: ${d}"
    done

    # Track reasons for skipped directories
    local skipped_not_dir
    skipped_not_dir=0

    local skipped_not_writable
    skipped_not_writable=0

    for dir in "${test_dirs[@]}"; do
        # Limit based on number of directories tested, not total actions
        if [[ ${dirs_tested} -ge ${max_dirs} ]]; then
            log_message "Info:  ✅ Reached maximum directory test limit (${max_dirs})"
            break
        fi

        if [[ -d "${dir}" ]] && [[ -w "${dir}" ]]; then
            log_message "Info:  ✅ Testing in directory: ${dir}"

            printf "Info:  ✅ Current dir: %s\n" "${dir}"

            timestamp="$(date +%T)"
            # Create test file in the specific directory being tested with secure naming
            # Ensure a single slash between directory and filename, default to '/'
            local dir_prefix
            dir_prefix="${dir:-/}"
            dir_prefix="${dir_prefix%/}"
            [[ -z "${dir_prefix}" ]] && dir_prefix="/"
            test_file="${dir_prefix}/auditd_test.tmp"
            # Ensure the file is created securely with restrictive permissions
            touch "${test_file}" 2> /dev/null && chmod 600 "${test_file}" || {
                log_message "Warning: ⚠️  Could not create test file in ${dir}, using secure temp directory"
                test_file="$(create_temp_file "dir_test_${dir//\//_}")"
            }
            record_test_action "Create test file in ${dir}"
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            tested_count=$((tested_count + 1))
            # Count this directory as tested once at the first successful action
            dirs_tested=$((dirs_tested + 1))

            # Ensure LOAD TEST runs only once in SCRIPT_PATH and only if enabled
            if [[ "${RUN_LOAD_TEST}" == "true" && "${LOAD_TEST_DONE:-false}" != "true" ]]; then
                perform_load_test_in_script_path
            fi

            timestamp="$(date +%T)"
            cp -f -p -v "${test_file}" "${test_file}.backup"
            record_test_action "Create a copy of ${test_file} named ${test_file}.backup in ${dir}"
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            cat "${test_file}"
            record_test_action "Read test file in ${dir}"
            check_audit_log "T1083_File_and_Directory_Discovery" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            tail "${test_file}" 2>&1 || true
            record_test_action "Read test file in ${dir}"
            check_audit_log "T1083_File_and_Directory_Discovery" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            head "${test_file}" 2>&1 || true
            record_test_action "Read test file in ${dir}"
            check_audit_log "T1083_File_and_Directory_Discovery" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            awk "{print}" "${test_file}" 2>&1 || true
            record_test_action "Read test file in ${dir}"
            check_audit_log "T1083_File_and_Directory_Discovery" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            sed -n "p" "${test_file}" 2>&1 || true
            record_test_action "Read test file in ${dir}"
            check_audit_log "T1083_File_and_Directory_Discovery" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            sed -i '$a\## this is an auditd test' "${test_file}" 2>&1 || true
            record_test_action "Modify test file in ${dir}"
            check_audit_log "T1083_File_and_Directory_Discovery" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            awk '1; END{print "## this is an auditd test"}' "${test_file}" 2>&1 || true
            record_test_action "Modify test file in ${dir}"
            check_audit_log "T1083_File_and_Directory_Discovery" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            tar -cf "${test_file}.backup.tar" "${test_file}.backup"
            record_test_action "tar of ${test_file}.backup in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))

            # TAR - Create tar archive
            if check_command "tar" > /dev/null 2>&1; then
                timestamp="$(date +%T)"
                tar -cf "${test_file}.tar" "${test_file}" 2>&1 || true
                record_test_action "tar archive of ${test_file} in ${dir}"
                check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
                tested_count=$((tested_count + 1))
                rm -f -v "${test_file}.tar" 2>&1 || true
            fi

            # GZIP - Compress with gzip
            if check_command "gzip" > /dev/null 2>&1; then
                timestamp="$(date +%T)"
                cp -f -p -v "${test_file}" "${test_file}.togzip" 2>&1 || true
                printf "%s\n" "n" | gzip "${test_file}.togzip" 2>&1 || true
                record_test_action "gzip compression of ${test_file} in ${dir}"
                check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
                tested_count=$((tested_count + 1))
                rm -f -v "${test_file}.togzip.gz" 2>&1 || true
            fi

            # BZIP2 - Compress with bzip2
            if check_command "bzip2" > /dev/null 2>&1; then
                timestamp="$(date +%T)"
                cp -f -p -v "${test_file}" "${test_file}.tobz2" 2>&1 || true
                printf "%s\n" "n" | bzip2 "${test_file}.tobz2" 2>&1 || true
                record_test_action "bzip2 compression of ${test_file} in ${dir}"
                check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
                tested_count=$((tested_count + 1))
                rm -f -v "${test_file}.tobz2.bz2" 2>&1 || true
            fi

            # ZIP - Create zip archive
            if check_command "zip" > /dev/null 2>&1; then
                timestamp="$(date +%T)"
                printf "%s\n" "n" | zip -q "${test_file}.zip" "${test_file}" 2>&1 || true
                record_test_action "zip archive of ${test_file} in ${dir}"
                check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
                tested_count=$((tested_count + 1))
                rm -f -v "${test_file}.zip" 2>&1 || true
            fi

            # XZ - Compress with xz (command for xz-utils package)
            if check_command "xz" > /dev/null 2>&1; then
                timestamp="$(date +%T)"
                cp -f -p -v "${test_file}" "${test_file}.toxz" 2>&1 || true
                printf "%s\n" "n" | xz "${test_file}.toxz" 2>&1 || true
                record_test_action "xz compression of ${test_file} in ${dir}"
                check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
                tested_count=$((tested_count + 1))
                rm -f -v "${test_file}.toxz.xz" 2>&1 || true
            fi

            # 7Z - Create 7zip archive (p7zip package provides 7z command)
            if check_command "7z" > /dev/null 2>&1; then
                timestamp="$(date +%T)"
                printf "%s\n" "n" | 7z a -bd "${test_file}.7z" "${test_file}" 2>&1 || true
                record_test_action "7z archive of ${test_file} in ${dir}"
                check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
                tested_count=$((tested_count + 1))
                rm -f -v "${test_file}.7z" 2>&1 || true
            elif check_command p7zip > /dev/null 2>&1; then
                # Alternative command name
                printf "%s\n" "n" | p7zip "${test_file}" 2>&1 || true
                record_test_action "p7zip compression of ${test_file} in ${dir}"
                check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
                tested_count=$((tested_count + 1))
                rm -f -v "${test_file}.7z" 2>&1 || true
            fi

            # RZIP - Compress with rzip
            if check_command "rzip" > /dev/null 2>&1; then
                timestamp="$(date +%T)"
                cp -f -p -v "${test_file}" "${test_file}.torz" 2>&1 || true
                rzip -k "${test_file}.torz" 2>&1 || true
                record_test_action "rzip compression of ${test_file} in ${dir}"
                check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
                tested_count=$((tested_count + 1))
                rm -f -v "${test_file}.torz.rz" 2>&1 || true
            fi

            # ARJ - Create arj archive
            if check_command "arj" > /dev/null 2>&1; then
                timestamp="$(date +%T)"
                printf "%s\n" "n" | arj a -y "${test_file}.arj" "${test_file}" 2>&1 || true
                record_test_action "arj archive of ${test_file} in ${dir}"
                check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
                tested_count=$((tested_count + 1))
                rm -f -v "${test_file}.arj" 2>&1 || true
            fi

            # DACT - Compress with dact
            if check_command "dact" > /dev/null 2>&1; then
                timestamp="$(date +%T)"
                cp -f -p -v "${test_file}" "${test_file}.todact" 2>&1 || true
                printf "%s\n" "n" | dact "${test_file}.todact" 2>&1 || true
                record_test_action "dact compression of ${test_file} in ${dir}"
                check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
                tested_count=$((tested_count + 1))
                rm -f -v "${test_file}.todact.dct" 2>&1 || true
            fi

            # ATOOL - Universal archive tool (if available, use it to create various formats)
            if check_command "atool" > /dev/null 2>&1; then
                timestamp="$(date +%T)"
                atool -a "${test_file}.atool.tar.gz" "${test_file}" 2>&1 || true
                record_test_action "atool archive creation of ${test_file} in ${dir}"
                check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
                tested_count=$((tested_count + 1))
                rm -f -v "${test_file}.atool.tar.gz" 2>&1 || true
            fi

            # Test extraction tools (these are primarily for extraction but we test their presence)

            # UNAR - Universal archive extractor (test by attempting to list contents)
            if check_command "unar" > /dev/null 2>&1; then
                # First create a test archive to extract
                if check_command "zip" > /dev/null 2>&1; then
                    timestamp="$(date +%T)"
                    zip -q "${test_file}.test.zip" "${test_file}" 2>&1 || true
                    unar -q -o "${dir}" "${test_file}.test.zip" 2>&1 || true
                    record_test_action "unar extraction test in ${dir}"
                    check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
                    tested_count=$((tested_count + 1))
                    rm -f -v "${test_file}.test.zip" 2>&1 || true
                fi
            fi

            # CABEXTRACT - Cabinet file extractor (test presence only)
            if check_command "cabextract" > /dev/null 2>&1; then
                timestamp="$(date +%T)"
                cabextract --version 2>&1 || true
                record_test_action "cabextract tool check in ${dir}"
                check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
                tested_count=$((tested_count + 1))
            fi

            # --- Combined tar + compression block ---
            if check_command "tar" > /dev/null 2>&1; then
                if check_command gzip > /dev/null 2>&1; then
                    timestamp="$(date +%T)"
                    tar -czf "${test_file}.tar.gz" "${test_file}" 2>&1 || true
                    record_test_action "tar.gz archive of ${test_file} in ${dir}"
                    check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
                    tested_count=$((tested_count + 1))
                    rm -f -v "${test_file}.tar.gz" 2>&1 || true
                fi

                # tar.bz2
                if check_command "bzip2" > /dev/null 2>&1; then
                    timestamp="$(date +%T)"
                    tar -cjf "${test_file}.tar.bz2" "${test_file}" 2>&1 || true
                    record_test_action "tar.bz2 archive of ${test_file} in ${dir}"
                    check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
                    tested_count=$((tested_count + 1))
                    rm -f -v "${test_file}.tar.bz2" 2>&1 || true
                fi

                # tar.xz
                if check_command "xz" > /dev/null 2>&1; then
                    timestamp="$(date +%T)"
                    tar -cJf "${test_file}.tar.xz" "${test_file}" 2>&1 || true
                    record_test_action "tar.xz archive of ${test_file} in ${dir}"
                    check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
                    tested_count=$((tested_count + 1))
                    rm -f -v "${test_file}.tar.xz" 2>&1 || true
                fi
            fi

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_zip
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_7zip
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_lha
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_gzip
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_bzip2
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_xz
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_tar
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_rar
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_zoo
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            #compress_arc
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_zstd
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_lz4
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_lzma
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_lzip
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_lrzip
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_rzip
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_arj
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_lzop
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_zpaq
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_squashfs
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_cpio
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_brotli
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            #compress_lzham
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_7zip_lzham
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_lzfse
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_lzjb
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_lzrw
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_lzss
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_deflate64
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_pigz
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_pixz
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir_prefix}/${eicar_file}"
            compress_plzip
            record_test_action "Compress ${eicar_file} in ${dir}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
            rm -f -v "${dir_prefix}/${eicar_file}" 2>&1 || true

            timestamp="$(date +%T)"
            printf "%s\n" "${input_string}" > "${dir}${eicar_file}"
            compress_zopfli

            timestamp="$(date +%T)"
            rm -f -v "${test_file}.backup"
            record_test_action "Remove ${test_file}.backup in ${dir}"
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            printf "this is a test" >> "${test_file}" 2>&1 || true
            record_test_action "Append text to test file in ${dir}"
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            tested_count=$((tested_count + 1))
            record_test_action "Append text to test file in ${dir}"
            check_audit_log "binaries" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            : > "${test_file}" 2>&1 || true
            record_test_action "Removing content of test file in ${dir}"
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            #alpine -F "${test_file}" 2>&1 || true
            count_test_read_file_with_T1083_File_and_Directory_Discovery

            timestamp="$(date +%T)"
            apache2ctl -c "${test_file}" 2>&1 || true
            count_test_read_file_with_binaries

            # Test all file reading commands
            test_file_read "7z" "7z l \"${test_file}\""
            #test_file_read "alpine" "alpine -F \"${test_file}\""
            test_file_read "apache2ctl" "apache2ctl -S -f \"${test_file}\""
            test_file_read "ar" "ar r x.ar \"${test_file}\"; ar p x.ar"
            test_file_read "arj" "arj p \"${test_file}\""
            test_file_read "arp" "arp -f \"${test_file}\""
            test_file_read "as" "as \"${test_file}\" -o /dev/null"
            test_file_read "ascii-xfr" "ascii-xfr -s \"${test_file}\""
            test_file_read "ascii85" "ascii85 \"${test_file}\" | ascii85 -d"
            test_file_read "aspell" "aspell --list < \"${test_file}\""
            test_file_read "atobm" "atobm \"${test_file}\" 2>&1 | grep -A100 '^'"
            test_file_read "awk" "awk '1' \"${test_file}\""
            test_file_read "base32" "base32 \"${test_file}\""
            test_file_read "base58" "base58 \"${test_file}\""
            test_file_read "base64" "base64 \"${test_file}\""
            test_file_read "basenc" "basenc --base64 \"${test_file}\""
            test_file_read "basez" "basez \"${test_file}\""
            #exit 0

            #test_file_read "bash" "bash -c \"cat \\\"${test_file}\\\"\""
            test_file_read "bc" "bc -s \"${test_file}\""
            test_file_read "bconsole" "bconsole -c \"${test_file}\""
            test_file_read "bridge" "bridge -b \"${test_file}\""
            test_file_read "busybox" "busybox cat \"${test_file}\""
            test_file_read "bzip2" "bzip2 -c \"${test_file}\" | bzip2 -d"
            test_file_read "c89" "c89 -x c -E \"${test_file}\""
            test_file_read "c99" "c99 -x c -E \"${test_file}\""
            test_file_read "cat" "cat \"${test_file}\""
            test_file_read "check_cups" "check_cups file://\"${test_file}\""
            test_file_read "check_log" "check_log -F \"${test_file}\" -O /dev/stdout"
            test_file_read "check_memory" "check_memory -F \"${test_file}\""
            test_file_read "check_raid" "check_raid -F \"${test_file}\""
            test_file_read "check_statusfile" "check_statusfile \"${test_file}\""
            test_file_read "clamscan" "clamscan \"${test_file}\""
            test_file_read "cmp" "cmp \"${test_file}\" /dev/null -b"
            test_file_read "column" "column \"${test_file}\""
            test_file_read "comm" "comm \"${test_file}\" /dev/null"
            test_file_read "cp" "cp \"${test_file}\" /dev/stdout"
            test_file_read "cpio" "echo \"${test_file}\" | cpio -o | cpio -idmv"
            test_file_read "csplit" "csplit \"${test_file}\" 1 -q; cat xx00"
            test_file_read "csvtool" "csvtool cat \"${test_file}\""
            test_file_read "cupsfilter" "cupsfilter -i text/plain -m text/plain \"${test_file}\""
            test_file_read "curl" "curl file://\"${test_file}\""
            test_file_read "cut" "cut -d '' -f1 \"${test_file}\""
            test_file_read "date" "date -f \"${test_file}\""
            test_file_read "dd" "dd if=\"${test_file}\""
            test_file_read "dialog" "dialog --textbox \"${test_file}\" 0 0"
            test_file_read "diff" "diff --line-format=%L /dev/null \"${test_file}\""
            test_file_read "dig" "dig -f \"${test_file}\""
            test_file_read "dmesg" "dmesg -F \"${test_file}\""
            test_file_read "docker" "docker run -v \"${test_file}\":\"${test_file}\" alpine cat \"${test_file}\""
            test_file_read "dosbox" "dosbox -c 'mount c /' -c \"type ${test_file}\""
            test_file_read "dotnet" "dotnet fsi --eval \"System.IO.File.ReadAllText @\\\"${test_file}\\\"\""
            test_file_read "easy_install" "easy_install -c \"${test_file}\""
            test_file_read "ed" "ed \"${test_file}\""
            test_file_read "elvish" "elvish -c \"cat \\\"${test_file}\\\"\""
            test_file_read "emacs" "emacs \"${test_file}\" --eval '(print (buffer-string))' -Q --batch"
            test_file_read "eqn" "eqn \"${test_file}\""
            test_file_read "espeak" "espeak -s 1 -f \"${test_file}\""
            test_file_read "ex" "ex \"${test_file}\" -c 'w /dev/stdout' -c 'q!'"
            test_file_read "exiftool" "exiftool -a \"${test_file}\""
            test_file_read "expand" "expand \"${test_file}\""
            test_file_read "expect" "expect \"${test_file}\""
            test_file_read "file" "file -f \"${test_file}\""
            test_file_read "fmt" "fmt \"${test_file}\""
            test_file_read "fold" "fold \"${test_file}\""
            test_file_read "fping" "fping < \"${test_file}\""
            test_file_read "gawk" "gawk '1' \"${test_file}\""
            test_file_read "gcc" "gcc -x c -E \"${test_file}\""
            test_file_read "gcore" "gcore -a -o /dev/stdout \$\$ | grep -C9999 '^'"
            test_file_read "gdb" "gdb -ex \"shell cat \\\"${test_file}\\\"\" -ex q"
            test_file_read "genisoimage" "genisoimage -q -o - \"${test_file}\""
            test_file_read "gimp" "gimp -idf --batch-interpreter python-fu-eval -b 'import sys; sys.stdout.write(open(\"${test_file}\").read());'"
            test_file_read "git" "git diff /dev/null \"${test_file}\""
            test_file_read "grep" "grep '' \"${test_file}\""
            test_file_read "gzip" "gzip -c \"${test_file}\" | gzip -d"
            test_file_read "hd" "hd \"${test_file}\""
            test_file_read "head" "head -c-0 \"${test_file}\""
            test_file_read "hexdump" "hexdump -C \"${test_file}\""
            test_file_read "highlight" "highlight -i \"${test_file}\""
            test_file_read "iconv" "iconv -f 8859_1 -t 8859_1 \"${test_file}\""
            test_file_read "ip" "ip -f \"${test_file}\" a"
            #test_file_read "irb" "irb -r \"${test_file}\""
            test_file_read "jjs" "echo 'print(readFully(\"${test_file}\"))' | jjs"
            test_file_read "join" "join -a2 /dev/null \"${test_file}\""
            test_file_read "jq" "jq -Rs . \"${test_file}\""
            #test_file_read "jrunscript" "jrunscript -e \"print(readFully('${test_file}'))\""
            #test_file_read "julia" "julia -e 'print(open(f->read(f, String), \"${test_file}\"))'"
            #test_file_read "ksh" "ksh -c \"cat \\\"${test_file}\\\"\""
            #test_file_read "ksshell" "ksshell -i \"${test_file}\""
            #test_file_read "latex" "latex --interaction=nonstopmode '\\documentclass{article}\\usepackage{verbatim}\\begin{document}\\verbatiminput{${test_file}}\\end{document}'"
            #test_file_read "latexmk" "latexmk -e '\\$latex=q/\\verbatiminput{${test_file}}\\stop/' x"
            #test_file_read "less" "less \"${test_file}\""
            
            #exit 0

            test_file_read "links" "links \"${test_file}\""
            test_file_read "look" "look '' \"${test_file}\""
            test_file_read "ltrace" "ltrace -F \"${test_file}\" /bin/true"
            test_file_read "lua" "lua -e 'print(io.open(\"${test_file}\"):read(\"*a\"))'"
            test_file_read "lwp-download" "lwp-download \"file://${test_file}\" /dev/stdout"
            test_file_read "lwp-request" "lwp-request \"file://${test_file}\""
            #test_file_read "man" "man \"${test_file}\""
            test_file_read "mawk" "mawk '1' \"${test_file}\""
            test_file_read "more" "more \"${test_file}\""
            test_file_read "mosquitto" "mosquitto -c \"${test_file}\" -v"
            test_file_read "msgattrib" "msgattrib -P \"${test_file}\""
            test_file_read "msgcat" "msgcat -P \"${test_file}\""
            test_file_read "msgconv" "msgconv -P \"${test_file}\""
            test_file_read "msgfilter" "msgfilter -P -i \"${test_file}\" sh -c cat"
            test_file_read "msgmerge" "msgmerge -P \"${test_file}\" /dev/null"
            test_file_read "msguniq" "msguniq -P \"${test_file}\""
            test_file_read "mtr" "mtr --raw -F \"${test_file}\""
            #test_file_read "nano" "nano \"${test_file}\""
            #exit 0
            test_file_read "nasm" "nasm -@ \"${test_file}\""
            test_file_read "nawk" "nawk '1' \"${test_file}\""
            test_file_read "neofetch" "neofetch --config \"${test_file}\""
            test_file_read "nft" "nft -f \"${test_file}\""
            test_file_read "nl" "nl \"${test_file}\""
            test_file_read "nm" "nm \"${test_file}\""
            #test_file_read "nmap" "nmap -iL \"${test_file}\""
            #test_file_read "node" "node -e \"fs=require('fs');console.log(fs.readFileSync('${test_file}').toString())\""
            #exit 0
            test_file_read "nroff" "nroff \"${test_file}\""
            test_file_read "ntpdate" "ntpdate -q \"${test_file}\""
            test_file_read "octave" "octave --eval 'printf(\"%s\\n\", fileread(\"${test_file}\"));'"
            test_file_read "od" "od \"${test_file}\""
            test_file_read "openssl" "openssl enc -in \"${test_file}\""
            test_file_read "openvpn" "openvpn --config \"${test_file}\""
            test_file_read "pandoc" "pandoc \"${test_file}\""
            test_file_read "paste" "paste \"${test_file}\""
            test_file_read "pax" "pax -w \"${test_file}\" | pax -r"
            test_file_read "pdflatex" "pdflatex '\\documentclass{article}\\usepackage{verbatim}\\begin{document}\\verbatiminput{${test_file}}\\end{document}'"
            #test_file_read "perl" "perl -ne 'print' \"${test_file}\""
            #test_file_read "pg" "pg \"${test_file}\""
            #test_file_read "php" "php -r \"readfile('${test_file}');\""
            test_file_read "pic" "pic \"${test_file}\""
            #test_file_read "pico" "pico \"${test_file}\""
            test_file_read "pip" "pip install -r \"${test_file}\" --dry-run"
            test_file_read "pr" "pr \"${test_file}\""
            test_file_read "ptx" "ptx \"${test_file}\""
            #test_file_read "puppet" "puppet filebucket -l diff \"${test_file}\" /dev/null"
            #test_file_read "python" "python -c \"print(open('${test_file}').read())\""
            test_file_read "rake" "rake -f \"${test_file}\""
            test_file_read "readelf" "readelf -a \"${test_file}\""
            test_file_read "red" "red \"${test_file}\""
            test_file_read "redcarpet" "redcarpet \"${test_file}\""
            test_file_read "rev" "rev \"${test_file}\""
            #test_file_read "ruby" "ruby -e \"puts File.read('${test_file}')\""
            test_file_read "run-mailcap" "run-mailcap --action=cat \"${test_file}\""
            #test_file_read "rview" "rview \"${test_file}\" -c ':p|q!'"
            #test_file_read "rvim" "rvim \"${test_file}\" -c ':p|q!'"
            test_file_read "sed" "sed '' \"${test_file}\""
            test_file_read "shuf" "shuf \"${test_file}\""
            test_file_read "socat" "socat -u \"FILE:${test_file}\" STDOUT"
            #test_file_read "soelim" "soelim \"${test_file}\""
            test_file_read "sort" "sort \"${test_file}\""
            #test_file_read "split" "split -l 9999999999 \"${test_file}\" && cat x*"
            #test_file_read "sqlite3" "sqlite3 << EOF
            #.open ${test_file}
            #SELECT * FROM sqlite_master WHERE type!='meta';
            #EOF"
            test_file_read "ss" "ss -a -F \"${test_file}\""
            #test_file_read "ssh" "ssh -F \"${test_file}\" localhost"
            test_file_read "ssh-keyscan" "ssh-keyscan -f \"${test_file}\""
            test_file_read "strings" "strings \"${test_file}\""
            test_file_read "sysctl" "sysctl -p \"${test_file}\""
            test_file_read "tac" "tac \"${test_file}\""
            test_file_read "tail" "tail -c+1 \"${test_file}\""
            test_file_read "tar" "tar xf \"${test_file}\" -O"
            test_file_read "tbl" "tbl \"${test_file}\""
            #test_file_read "terraform" "terraform console -state=\"${test_file}\""
            test_file_read "tic" "tic -C \"${test_file}\""
            test_file_read "tmux" "tmux load-buffer \"${test_file}\" \\; show-buffer"
            test_file_read "troff" "troff \"${test_file}\""
            test_file_read "ul" "ul \"${test_file}\""
            test_file_read "unzip" "unzip -p \"${test_file}\""
            test_file_read "uuencode" "uuencode \"${test_file}\" -"
            test_file_read "valgrind" "valgrind --tool=memcheck -- \"${test_file}\""
            #test_file_read "vdir" "vdir \"${test_file}\""
            #test_file_read "vim" "vim \"${test_file}\" -c ':p|q!'"
            #exit 0
            #test_file_read "vipe" "vipe \"${test_file}\""
            #test_file_read "vlock" "vlock \"${test_file}\""
            #test_file_read "vmstat" "vmstat -f \"${test_file}\""
            #test_file_read "vncserver" "vncserver -rfbauth \"${test_file}\""
            #test_file_read "vsort" "vsort \"${test_file}\""
            #test_file_read "vsplit" "vsplit \"${test_file}\""
            #test_file_read "vtop" "vtop \"${test_file}\""
            #test_file_read "vwait" "vwait \"${test_file}\""
            #test_file_read "w" "w \"${test_file}\""
            #exit 0
            #test_file_read "watch" "watch \"${test_file}\""
            #test_file_read "wc" "wc \"${test_file}\""
            #test_file_read "wget" "wget -O - \"${test_file}\""
            #test_file_read "whatis" "whatis \"${test_file}\""
            #test_file_read "who" "who \"${test_file}\""
            #test_file_read "whoami" "whoami \"${test_file}\""
            #test_file_read "write" "write \"${test_file}\""
            #test_file_read "xargs" "xargs \"${test_file}\""
            #test_file_read "xxd" "xxd \"${test_file}\""
            #test_file_read "yes" "yes \"${test_file}\""
            #test_file_read "zip" "zip -p \"${test_file}\""
            #test_file_read "zless" "zless \"${test_file}\""
            #test_file_read "zmore" "zmore \"${test_file}\""
            #test_file_read "zsh" "zsh -c \"cat \"${test_file}\"\""

            #exit 0

            timestamp="$(date +%T)"
            chmod 644 "${test_file}" 2>&1 || true
            record_test_action "Make a file readable and writable by the owner, and readable by everyone else: test file in ${dir}"
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            tested_count=$((tested_count + 1))
            record_test_action "Make a file readable and writable by the owner, and readable by everyone else: test file in ${dir}"
            check_audit_log "T1548.001_Abuse_Elevation_Control_Mechanism_Setuid_and_Setgid" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            chmod 755 "${test_file}" 2>&1 || true
            record_test_action "Make a file executable by everyone: test file in ${dir}"
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            tested_count=$((tested_count + 1))
            record_test_action "Make a file executable by everyone: test file in ${dir}"
            check_audit_log "T1548.001_Abuse_Elevation_Control_Mechanism_Setuid_and_Setgid" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            chmod u+x "${test_file}" 2>&1 || true
            record_test_action "Add execute permission for the user: test file in ${dir}"
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            tested_count=$((tested_count + 1))
            record_test_action "Add execute permission for the user: test file in ${dir}"
            check_audit_log "T1548.001_Abuse_Elevation_Control_Mechanism_Setuid_and_Setgid" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            chmod g+w "${test_file}" 2>&1 || true
            record_test_action "Add write permission for group: test file in ${dir}"
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            tested_count=$((tested_count + 1))
            record_test_action "Add write permission for group: test file in ${dir}"
            check_audit_log "T1548.001_Abuse_Elevation_Control_Mechanism_Setuid_and_Setgid" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            chmod o-r "${test_file}" 2>&1 || true
            record_test_action "Remove read permission for others: test file in ${dir}"
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            tested_count=$((tested_count + 1))
            record_test_action "Remove read permission for others: test file in ${dir}"
            check_audit_log "T1548.001_Abuse_Elevation_Control_Mechanism_Setuid_and_Setgid" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            chmod o-r "${test_file}" 2>&1 || true
            record_test_action "Remove read permission for others: test file in ${dir}"
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            tested_count=$((tested_count + 1))
            record_test_action "Remove read permission for others: test file in ${dir}"
            check_audit_log "T1548.001_Abuse_Elevation_Control_Mechanism_Setuid_and_Setgid" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            chown "${TEST_USER_502}" "${test_file}" 2>&1 || true
            record_test_action "owner to ${TEST_USER_502}: test file in ${dir}"
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            tested_count=$((tested_count + 1))
            record_test_action "owner to ${TEST_USER_502}: test file in ${dir}"
            check_audit_log "T1548.001_Abuse_Elevation_Control_Mechanism_Setuid_and_Setgid" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            chown "${TEST_USER_1002}" "${test_file}" 2>&1 || true
            record_test_action "owner to ${TEST_USER_502}: test file in ${dir}"
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            tested_count=$((tested_count + 1))
            record_test_action "owner to ${TEST_USER_502}: test file in ${dir}"
            check_audit_log "T1548.001_Abuse_Elevation_Control_Mechanism_Setuid_and_Setgid" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            mkdir -p -v "${dir_prefix}/test_auditd" 2>&1 || true
            record_test_action "Create directory test_auditd in ${dir}"
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            tree "${dir_prefix}" 2>&1 || true
            record_test_action "tree in ${dir}"
            check_audit_log "T1083_File_and_Directory_Discovery" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            tree "${dir_prefix}/test_auditd" 2>&1 || true
            record_test_action "tree in ${dir}"
            check_audit_log "T1083_File_and_Directory_Discovery" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            # Be robust if dir_prefix is empty for any reason
            ls -la "${dir_prefix:-/}" 2>&1 || true
            record_test_action "ls -la in ${dir}"
            check_audit_log "T1083_File_and_Directory_Discovery" "${timestamp}"
            tested_count=$((tested_count + 1))

            timestamp="$(date +%T)"
            rm -f -r -v "${dir_prefix}/test_auditd" 2>&1 || true
            record_test_action "Remove directory test_auditd in ${dir}"
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            tested_count=$((tested_count + 1))

        else
            # Track skip reasons for visibility
            if [[ ! -d "${dir}" ]]; then
                skipped_not_dir=$((skipped_not_dir + 1))
            elif [[ ! -w "${dir}" ]]; then
                skipped_not_writable=$((skipped_not_writable + 1))
            fi
            REPORT[skipped_total]=$((REPORT[skipped_total] + 1))
        fi
    done

    REPORT[directories_tested]=${dirs_tested}
    log_message "Info: Successfully tested ${dirs_tested} directories"
    log_message "Info: Skipped (not a directory): ${skipped_not_dir}"
    log_message "Info: Skipped (not writable):   ${skipped_not_writable}"
}

# Cross-platform file operations test
test_file_operations() {
    local test_user
    test_user="${1}"

    local test_dir
    local test_file
    local timestamp
    local user_home
    local user_group


    log_message "=== Testing file operations for user: ${test_user} ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test file operations for ${test_user}"
        return 0
    fi

    # Verify user exists before testing
    if [[ "${test_user}" != "root" ]]; then
        if ! id -u "${test_user}" > /dev/null 2>&1; then
            log_message "Warning: ⚠️  User ${test_user} does not exist, skipping tests"
            REPORT[skipped_total]=$((REPORT[skipped_total] + 5))
            return 0
        fi
    fi

    # Set test directory based on user
    if [[ "${test_user}" == "root" ]]; then
        test_dir="$(create_temp_file "test_root")"
    else
        # Ensure user home directory exists and is accessible
        user_home="/${HOMEDIR}/${test_user}"

        if [[ ! -d "${user_home}" ]]; then
            log_message "Info: Creating home directory for ${test_user}"
            mkdir -p -v "${user_home}"
            if [[ "${PLATFORM}" == "Linux" ]]; then
                # Get the actual group name for the user
                user_group="$(id -gn "${test_user}" 2> /dev/null || printf "%s\n" "${test_user}")"
                chown -v "${test_user}:${user_group}" "${user_home}" 2>&1 || true
            fi
        fi

        test_dir="${user_home}/auditd_test"
    fi

    test_file="${test_dir}/test_file.txt"

    # Create test directory
    timestamp="$(date +%T)"
    record_test_action "[${test_user}] Create test directory: ${test_dir}"
    if execute_as_user "${test_user}" mkdir -p -v "${test_dir}"; then
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
    else
        log_message "Warning: ⚠️  Failed to create directory for user ${test_user}"
        REPORT[skipped_total]=$((REPORT[skipped_total] + 1))
        return 0
    fi

    # Create test file
    timestamp="$(date +%T)"
    record_test_action "[${test_user}] Create test file: ${test_file}"
    if execute_as_user "${test_user}" touch "${test_file}"; then
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
    else
        log_message "Warning: ⚠️  Failed to create file for user ${test_user}"
        REPORT[skipped_total]=$((REPORT[skipped_total] + 1))
    fi

    # Write to file
    timestamp="$(date +%T)"
    record_test_action "[${test_user}] Write to file: ${test_file}"
    if execute_as_user "${test_user}" bash -c "printf 'Test content for auditd\\n' > '${test_file}'"; then
        check_audit_log "T1070.004_Indicator_Removal_File_Deletion" "${timestamp}"
    else
        log_message "Warning: ⚠️  Failed to write to file for user ${test_user}"
        REPORT[skipped_total]=$((REPORT[skipped_total] + 1))
    fi

    # Read from file
    timestamp="$(date +%T)"
    record_test_action "[${test_user}] Read from file: ${test_file}"
    if execute_as_user "${test_user}" cat "${test_file}" > /dev/null 2>&1; then
        check_audit_log "T1005_Data_From_Local_System" "${timestamp}"
    else
        log_message "Warning: ⚠️  Failed to read file for user ${test_user}"
        REPORT[skipped_total]=$((REPORT[skipped_total] + 1))
    fi

    # Remove file and directory
    timestamp="$(date +%T)"
    record_test_action "[${test_user}] Remove test file and directory"
    execute_as_user "${test_user}" rm -f -v "${test_file}" 2>&1 || true
    execute_as_user "${test_user}" rm -f -r -v "${test_dir}" 2>&1 || true
    check_audit_log "T1070.004_Indicator_Removal_File_Deletion" "${timestamp}"
}

# Network connectivity test
test_network_operations() {
    local timestamp

    log_message "=== Testing network operations ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test network operations"
        return 0
    fi

    # Test ping (if available)
    if check_command "ping"; then
        timestamp="$(date +%T)"
        record_test_action "[root] ICMP Request: ping -c 3 google.com"
        if ping -c 3 google.com > /dev/null 2>&1; then
            check_audit_log "T1043_Commonly_Used_Port" "${timestamp}"
        else
            log_message "Warning: ⚠️  Ping failed, network may be restricted"
            REPORT[skipped_total]=$((REPORT[skipped_total] + 1))
        fi
    else
        log_message "Info: ping command not available"
        REPORT[skipped_total]=$((REPORT[skipped_total] + 1))
    fi
}

# Test communication protocols with audit rules
# Tests various network protocols that could be used for covert communication
# or evasion of standard monitoring
# https://en.wikipedia.org/wiki/Stream_Control_Transmission_Protocol
# https://en.wikipedia.org/wiki/Datagram_Congestion_Control_Protocol
# https://en.wikipedia.org/wiki/UDP-Lite
# https://en.wikipedia.org/wiki/AppleTalk
# https://en.wikipedia.org/wiki/Netlink
# https://en.wikipedia.org/wiki/Resource_Reservation_Protocol
# https://en.wikipedia.org/wiki/IPsec
test_communication_protocols() {
    local test_count
    test_count=0

    local timestamp
    local temp_rules_file

    log_message "=== Testing Communication Protocols ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test communication protocols"
        return 0
    fi

    # Create temporary rules file for testing
    temp_rules_file="$(create_temp_file "comm_protocol_rules")"

    # Create audit rules for various communication protocols
    cat > "${temp_rules_file}" << 'EOF'
# Monitor SCTP (Stream Control Transmission Protocol) traffic
# https://en.wikipedia.org/wiki/Stream_Control_Transmission_Protocol
# QUIET - Rarely triggered
-a always,exit -F arch=b32 -S socket -F a2=132 -F key=sctp_traffic
-a always,exit -F arch=b64 -S socket -F a2=132 -F key=sctp_traffic

# Monitor DCCP (Datagram Congestion Control Protocol) traffic
# DCCP is a less common transport layer protocol. Its use on a server that
# doesn't explicitly require it can be a sign of a covert communication
# channel attempting to evade firewalls or monitoring focused on TCP/UDP.
# ==============================================================================
## https://en.wikipedia.org/wiki/Datagram_Congestion_Control_Protocol
# QUIET - Rarely triggered
-a always,exit -F arch=b32 -S socket -F a2=33 -F key=dccp_traffic
-a always,exit -F arch=b64 -S socket -F a2=33 -F key=dccp_traffic

# Monitor UDPLite (Lightweight User Datagram Protocol) traffic
# UDPLite is a variant of UDP that allows for partially damaged payloads,
# which is useful for some streaming media but highly unusual in most
# enterprise environments. Monitoring for it can detect non-standard or
# evasive C2 (Command and Control) channels.
# ==============================================================================
## https://en.wikipedia.org/wiki/UDP-Lite
# QUIET - Rarely triggered
-a always,exit -F arch=b32 -S socket -F a2=136 -F key=udplite_traffic
-a always,exit -F arch=b64 -S socket -F a2=136 -F key=udplite_traffic

# AppleTalk (legacy protocol, rarely used today)
## https://en.wikipedia.org/wiki/AppleTalk
## Usually Family: AF_APPLETALK = 16 (deprecated)
-a always,exit -F arch=b32 -S socket -F a2=16 -F key=appletalk_traffic
-a always,exit -F arch=b64 -S socket -F a2=16 -F key=appletalk_traffic

# Netlink
## https://en.wikipedia.org/wiki/Netlink
-a always,exit -F arch=b32 -S socket -F a2=16 -F key=netlink_traffic
-a always,exit -F arch=b64 -S socket -F a2=16 -F key=netlink_traffic

# RSVP (Resource Reservation Protocol)
## https://en.wikipedia.org/wiki/Resource_Reservation_Protocol
## Auditing RSVP traffic Unfortunately, the auditd kernel module doesn't natively
## support RSVP protocol filtering. RSVP is a control protocol that uses 
## IP protocol number 46, but auditd doesn't provide a specific filter for it.
##
## Workaround using IP protocol number One possible workaround is to use the 
## proto filter with the IP protocol number 46, which corresponds to RSVP:
##
-a always,exit -F arch=b32 -S socket -F a0=2 -F a1=3 -F key=rsvp_traffic
-a always,exit -F arch=b64 -S socket -F a0=2 -F a1=3 -F key=rsvp_traffic

# IPsec
## https://en.wikipedia.org/wiki/IPsec
-a always,exit -F arch=b32 -S socket -F a0=2 -F a1=2 -F key=ipsec_traffic
-a always,exit -F arch=b64 -S socket -F a0=2 -F a1=2 -F key=ipsec_traffic

## ESP (Protocol 50) - IPsec Encapsulating Security Payload
## MODERATE - Occasional legitimate use
-a always,exit -F arch=b32 -S socket -F a0=2 -F a1=3 -F a2=50 -F key=ipsec_esp
-a always,exit -F arch=b64 -S socket -F a0=2 -F a1=3 -F a2=50 -F key=ipsec_esp

## AH (Protocol 51) - IPsec Authentication Header
-a always,exit -F arch=b32 -S socket -F a0=2 -F a1=3 -F a2=51 -F key=ipsec_ah
-a always,exit -F arch=b64 -S socket -F a0=2 -F a1=3 -F a2=51 -F key=ipsec_ah

# ICMP (Protocol 1) - Internet Control Message Protocol noisy
-a always,exit -F arch=b32 -S socket -F a0=2 -F a1=3 -F a2=1 -F key=icmp_raw
-a always,exit -F arch=b64 -S socket -F a0=2 -F a1=3 -F a2=1 -F key=icmp_raw

# IGMP (Protocol 2) - Internet Group Management Protocol
-a always,exit -F arch=b32 -S socket -F a0=2 -F a1=3 -F a2=2 -F key=igmp
-a always,exit -F arch=b64 -S socket -F a0=2 -F a1=3 -F a2=2 -F key=igmp

# GRE (Protocol 47) - Generic Routing Encapsulation
# MODERATE - Occasional legitimate use
-a always,exit -F arch=b32 -S socket -F a0=2 -F a1=3 -F a2=47 -F key=gre_tunnel
-a always,exit -F arch=b64 -S socket -F a0=2 -F a1=3 -F a2=47 -F key=gre_tunnel

# OSPF (Protocol 89) - Open Shortest Path First
# MODERATE - Occasional legitimate use
-a always,exit -F arch=b32 -S socket -F a0=2 -F a1=3 -F a2=89 -F key=ospf_routing
-a always,exit -F arch=b64 -S socket -F a0=2 -F a1=3 -F a2=89 -F key=ospf_routing

# PIM (Protocol 103) - Protocol Independent Multicast
-a always,exit -F arch=b32 -S socket -F a0=2 -F a1=3 -F a2=103 -F key=pim_multicast
-a always,exit -F arch=b64 -S socket -F a0=2 -F a1=3 -F a2=103 -F key=pim_multicast

# VRRP (Protocol 112) - Virtual Router Redundancy Protocol
-a always,exit -F arch=b32 -S socket -F a0=2 -F a1=3 -F a2=112 -F key=vrrp
-a always,exit -F arch=b64 -S socket -F a0=2 -F a1=3 -F a2=112 -F key=vrrp

# L2TP (Protocol 115) - Layer 2 Tunneling Protocol
-a always,exit -F arch=b32 -S socket -F a0=2 -F a1=3 -F a2=115 -F key=l2tp_tunnel
-a always,exit -F arch=b64 -S socket -F a0=2 -F a1=3 -F a2=115 -F key=l2tp_tunnel

# PRODUCTION-READY COMBINED MONITORING
# Balances security detection with performance

# 1. Catch any non-root raw socket creation (medium priority alert)
-a always,exit -F arch=b32 -S socket -F a1=3 -F uid!=0 -F success=1 -F key=non_root_raw
-a always,exit -F arch=b64 -S socket -F a1=3 -F uid!=0 -F success=1 -F key=non_root_raw

# 2. High-priority monitoring for service accounts that should NEVER use raw sockets
-a always,exit -F arch=b32 -S socket -F a1=3 -F uid=33 -F key=CRITICAL_webserver_raw
-a always,exit -F arch=b64 -S socket -F a1=3 -F uid=33 -F key=CRITICAL_webserver_raw

-a always,exit -F arch=b32 -S socket -F a1=3 -F uid=27 -F key=CRITICAL_database_raw
-a always,exit -F arch=b64 -S socket -F a1=3 -F uid=27 -F key=CRITICAL_database_raw

# 3. Monitor packet socket creation by any non-root user (possible sniffer)
-a always,exit -F arch=b32 -S socket -F a0=17 -F uid!=0 -F key=ALERT_packet_sniffer
-a always,exit -F arch=b64 -S socket -F a0=17 -F uid!=0 -F key=ALERT_packet_sniffer

# 4. Detect unusual tunneling protocols by regular users
-a always,exit -F arch=b32 -S socket -F uid>=500 -F a0=2 -F a1=3 -F a2=47 -F key=user_gre_tunnel
-a always,exit -F arch=b64 -S socket -F uid>=500 -F a0=2 -F a1=3 -F a2=47 -F key=user_gre_tunnel

-a always,exit -F arch=b32 -S socket -F uid>=500 -F a0=2 -F a1=3 -F a2=4 -F key=user_ipip_tunnel
-a always,exit -F arch=b64 -S socket -F uid>=500 -F a0=2 -F a1=3 -F a2=4 -F key=user_ipip_tunnel
EOF

    if [[ "${PLATFORM}" == "Linux" ]] && check_command "auditctl"; then
        # Test loading the communication protocol rules
        timestamp="$(date +%T)"
        record_test_action "[root] Load communication protocol audit rules from: ${temp_rules_file}"
        auditctl -R "${temp_rules_file}" 2>&1 || true
        check_audit_log "T1043_Commonly_Used_Port" "${timestamp}"
        test_count=$((test_count + 1))

        # Test creating a raw socket (if possible)
        timestamp="$(date +%T)"
        record_test_action "[root] Create raw socket for protocol testing"
        # This is a simple test that might trigger some of our rules
        # We use a simple C program approach or Python if available
        if check_command "python3"; then
            python3 -c "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP); s.close()" 2>&1 || true
            check_audit_log "T1043_Commonly_Used_Port" "${timestamp}"
            test_count=$((test_count + 1))
        fi
    fi

    # Clean up
    rm -f -v "${temp_rules_file}" 2>&1 || true

    log_message "Info: Completed ${test_count} communication protocol tests"
    REPORT[edge_case_tests]=$((REPORT[edge_case_tests] + test_count))
}

# ==============================================================================
# ENHANCED TEST SCENARIOS - PACKAGE INSTALLATION
# ==============================================================================

# Package arrays with distribution-specific mappings
declare -gA PACKAGE_MAPPING # Use -g for global scope
declare -ga PACKAGES_COMPRESS_TOOLS
declare -ga SHELLS_TO_INSTALL

# Detect distribution type
detect_distribution() {
    if [[ -f /etc/os-release ]]; then
        . /etc/os-release
        case "${ID,,}" in
            debian | ubuntu | raspbian) distro="debian" ;;
            almalinux | alma | rocky | rhel | centos | fedora) distro="alma" ;;
            arch | manjaro) distro="arch" ;;   # Add Arch Linux
            suse | opensuse*) distro="suse" ;; # Add SUSE
            *) distro="${ID,,}" ;;
        esac
    fi

    printf "%s" "${distro}"
}

# Initialize package lists
init_package_lists() {
    log_message "=== Initializing package lists ==="

    # Base package list (common names)
    PACKAGES_COMPRESS_TOOLS=(
        "gnupg"
        "curl"
        "git"
        "tar"
        "bzip2"
        "zip"
        "gzip"
        "tar"
        "unar"
        "xz-utils"
        "bzip2"
        "7z"
        "7zip-standalone"
        "atool"
        "arc"
        "dact"
        "arj"
        "cabextract"
        "rzip"
        "p7zip"
        "net-tools"
        "tree"
        "lshw"
        "pciutils"
        "usbutils"
        "util-linux"
        "dmidecode"
        "jq"
        "python3"
        "autoconf"
        "automake"
        "make"
        "nmap"
        "fail2ban"
        "podman"
    )

    # Shells to install
    SHELLS_TO_INSTALL=(
        "dash"
        "mksh"
        "zsh"
        "fish"
        "tcsh"
        "ksh"
    )

    # Distribution-specific package name mappings
    # Format: PACKAGE_MAPPING["generic_name:distro"]="actual_package_name"

    # Debian/Ubuntu specific mappings
    PACKAGE_MAPPING["python3:debian"]="python3-full"
    PACKAGE_MAPPING["python3-pip:debian"]="python3-pip"
    PACKAGE_MAPPING["apache2:debian"]="apache2"
    PACKAGE_MAPPING["openldap:debian"]="slapd"
    PACKAGE_MAPPING["ldap-utils:debian"]="ldap-utils"
    PACKAGE_MAPPING["xz-utils:debian"]="xz-utils"
    PACKAGE_MAPPING["ssh-cron:debian"]="cron"
    PACKAGE_MAPPING["unattended-upgrades:debian"]="unattended-upgrades"
    PACKAGE_MAPPING["unar:debian"]="unar"
    PACKAGE_MAPPING["atool:debian"]="atool"
    PACKAGE_MAPPING["arc:debian"]="arc"
    PACKAGE_MAPPING["arj:debian"]="arj"
    PACKAGE_MAPPING["cabextract:debian"]="cabextract"
    PACKAGE_MAPPING["rzip:debian"]="rzip"
    PACKAGE_MAPPING["p7zip:debian"]="p7zip-full"
    PACKAGE_MAPPING["arptables:debian"]="arptables"
    PACKAGE_MAPPING["lsscsi:debian"]="lsscsi"
    PACKAGE_MAPPING["checksec:debian"]="checksec"
    PACKAGE_MAPPING["docker:debian"]="docker.io"
    PACKAGE_MAPPING["sssd:debian"]="sssd"
    PACKAGE_MAPPING["samba:debian"]="samba"
    PACKAGE_MAPPING["lynis:debian"]="lynis"
    PACKAGE_MAPPING["hwinfo:debian"]="hwinfo"
    PACKAGE_MAPPING["yq:debian"]="yq"
    PACKAGE_MAPPING["dirmngr:debian"]="dirmngr"
    PACKAGE_MAPPING["dact:debian"]="dact"
    PACKAGE_MAPPING["upx-ucl:debian"]="upx-ucl"

    # Alma/RHEL/Rocky specific mappings
    PACKAGE_MAPPING["python3:alma"]="python3"
    PACKAGE_MAPPING["python3-pip:alma"]="python3-pip"
    PACKAGE_MAPPING["apache2:alma"]="httpd"
    PACKAGE_MAPPING["openldap:alma"]="openldap-servers"
    PACKAGE_MAPPING["ldap-utils:alma"]="openldap-clients"
    PACKAGE_MAPPING["xz-utils:alma"]="xz"
    PACKAGE_MAPPING["ssh-cron:alma"]="cronie"
    PACKAGE_MAPPING["unattended-upgrades:alma"]="dnf-automatic"
    PACKAGE_MAPPING["unar:alma"]="unar"
    PACKAGE_MAPPING["atool:alma"]="atool"
    PACKAGE_MAPPING["cabextract:alma"]="cabextract"
    PACKAGE_MAPPING["rzip:alma"]="rzip"
    PACKAGE_MAPPING["p7zip:alma"]="p7zip"
    PACKAGE_MAPPING["arptables:alma"]="arptables"
    PACKAGE_MAPPING["lsscsi:alma"]="lsscsi"
    PACKAGE_MAPPING["docker:alma"]="docker-ce"
    PACKAGE_MAPPING["sssd:alma"]="sssd"
    PACKAGE_MAPPING["samba:alma"]="samba"
    PACKAGE_MAPPING["lynis:alma"]="lynis"
    PACKAGE_MAPPING["hwinfo:alma"]="hwinfo"
    PACKAGE_MAPPING["yq:alma"]="yq"
    PACKAGE_MAPPING["dirmngr:alma"]="gnupg2"
    PACKAGE_MAPPING["arc:alma"]=""      # Not available in standard repos
    PACKAGE_MAPPING["arj:alma"]=""      # Not available in standard repos
    PACKAGE_MAPPING["dact:alma"]=""     # Not available in standard repos
    PACKAGE_MAPPING["upx-ucl:alma"]=""  # Not available in standard repos
    PACKAGE_MAPPING["checksec:alma"]="" # Not available in standard repos
}

# Get the correct package name for the distribution
get_package_name() {
    local generic_name
    generic_name="${1}"

    local distro
    distro="${2}"

    local mapped_name

    local key
    key="${generic_name}:${distro}"

    # Safe check for key existence
    if [[ -v "PACKAGE_MAPPING[${key}]" ]]; then
        mapped_name="${PACKAGE_MAPPING[${key}]}"
    else
        mapped_name=""
    fi

    if [[ -n "${mapped_name}" ]]; then
        printf "%s" "${mapped_name}"
    else
        # Return the generic name if no mapping exists
        printf "%s" "${generic_name}"
    fi
}

# Test package installation with error resilience
test_package_installation() {
    local distro
    local package_manager
    local install_cmd
    local update_cmd
    local timestamp
    local package
    local actual_package

    local install_count
    install_count=0

    local skip_count
    skip_count=0

    local fail_count
    fail_count=0

    log_message "=== Testing Package Installation ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test package installation"
        return 0
    fi

    # Detect distribution
    distro="$(detect_distribution)"
    log_message "Info:  ✅ Detected distribution: ${distro}"

    # Initialize package lists
    init_package_lists

    # Set package manager based on distribution
    case "${distro}" in
        debian)
            package_manager="apt-get"
            update_cmd="sudo apt-get update"
            install_cmd="sudo apt-get install -y"

            if ! check_command "apt-get"; then
                log_message "Error: ❌ apt-get not found on Debian-based system"
                return 1
            fi
            ;;
        alma)
            if check_command "dnf"; then
                package_manager="dnf"
                update_cmd="sudo dnf makecache"
                install_cmd="sudo dnf install -y"
            elif check_command "yum"; then
                package_manager="yum"
                update_cmd="sudo yum makecache"
                install_cmd="sudo yum install -y"
            else
                log_message "Error: ❌ Neither dnf nor yum found on RHEL-based system"
                return 1
            fi
            ;;
        *)
            log_message "Warning: ⚠️  Unsupported distribution: ${distro}"
            REPORT[skipped_total]=$((REPORT[skipped_total] + 1))
            return 1
            ;;
    esac

    # Update package cache (continue on failure)
    log_message "Info:  ✅ Updating package cache with ${package_manager}..."
    timestamp="$(date +%T)"
    record_test_action "Info:  ✅ Update package cache: ${update_cmd}"
    ${update_cmd} > /dev/null 2>&1 || log_message "Warning: ⚠️  Failed to update package cache (continuing anyway)"
    check_audit_log "T1059_CommandLine_Interface" "${timestamp}"

    # Extended package list for testing
    local -a extended_packages
    extended_packages=(
        "${PACKAGES_COMPRESS_TOOLS[@]}"
        "test"
        "dirmngr"
        "ssh-cron"
        "unattended-upgrades"
        "unar"
        "xz-utils"
        "atool"
        "arc"
        "dact"
        "arj"
        "cabextract"
        "rzip"
        "p7zip"
        "arptables"
        "lsscsi"
        "checksec"
        "docker"
        "python3-pip"
        "sssd"
        "apache2"
        "openldap"
        "ldap-utils"
        "samba"
        "lynis"
        "hwinfo"
        "yq"
        "usbguard"
        "logwatch"
    )

    # Set non-interactive mode for Debian
    if [[ "${distro}" == "debian" ]]; then
        export DEBIAN_FRONTEND=noninteractive
    fi

    # Install packages (continue on individual failures)
    log_message "Info:  ✅ Installing packages..."
    for package in "${extended_packages[@]}"; do
        # Get the actual package name for this distribution
        actual_package="$(get_package_name "${package}" "${distro}")"

        printf "Info:  ✅ Current actual_package: %s\n" "${actual_package}"

        # Skip if package is not available for this distro
        if [[ -z "${actual_package}" ]]; then
            log_message "Info:  ✅ Package '${package}' not available for ${distro}, skipping"
            skip_count=$((skip_count + 1))
            continue
        fi

        # Check if package is already installed
        case "${distro}" in
            debian)
                if dpkg -l 2> /dev/null | grep -q "^ii.*${actual_package}"; then
                    log_message "Info:  ✅ Package '${actual_package}' already installed"
                    continue
                fi
                ;;
            alma)
                if rpm -q "${actual_package}" > /dev/null 2>&1; then
                    log_message "Info:  ✅ Package '${actual_package}' already installed"
                    continue
                fi
                ;;
        esac

        # Install the package (continue on failure)
        timestamp="$(date +%T)"
        record_test_action "Info:  ✅ Install package: ${actual_package}"

        printf "Info:  ✅ Current install_cmd: %s\n" "${install_cmd}"
        printf "Info:  ✅ Current actual_package: %s\n" "${actual_package}"

        #        if ${install_cmd} "${actual_package}" >/dev/null 2>&1; then
        if ${install_cmd} "${actual_package}"; then
            log_message "Info:  ✅ SUCCESS: Installed: ${actual_package}"
            install_count=$((install_count + 1))
            check_audit_log "T1072_Software_Deployment_Tools" "${timestamp}"
        else
            log_message "Warning: ⚠️  Failed to install: ${actual_package} (continuing anyway)"
            fail_count=$((fail_count + 1))
            REPORT[skipped_total]=$((REPORT[skipped_total] + 1))
        fi

        #sudo apt-get install -y "${actual_package}"

        # Add small delay to prevent overwhelming the system
        sleep 0.5
    done

    # Unset non-interactive mode
    if [[ "${distro}" == "debian" ]]; then
        unset DEBIAN_FRONTEND
    fi

    log_message "Info:  ✅ Package installation complete - Installed: ${install_count}, Failed: ${fail_count}, Skipped: ${skip_count}"

    # Update report counters
    REPORT[packages_installed]="${install_count}"

    return 0 # Always return success to continue script
}

# ==============================================================================
# SHELL INSTALLATION TEST SCENARIO
# ==============================================================================

test_shell_installation() {
    local distro
    local package_manager
    local install_cmd
    local timestamp
    local shell
    local shell_package

    local install_count
    install_count=0

    local skip_count
    skip_count=0

    log_message "Info:  ✅ === Testing Shell Installation ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test shell installation"
        return 0
    fi

    # Detect distribution
    distro="$(detect_distribution)"
    log_message "Info:  ✅ Detected distribution: ${distro}"

    # Initialize package lists if not already done
    if [[ ${#SHELLS_TO_INSTALL[@]} -eq 0 ]]; then
        init_package_lists
    fi

    # Set package manager
    case "${distro}" in
        debian)
            install_cmd="sudo apt-get install -y "
            #install_cmd="sudo apt-get install -y -q"
            if ! check_command "apt-get"; then
                log_message "Error: ❌ apt-get not found"
                return 1
            fi

            # Update package cache
            log_message "Info:  ✅ Updating package cache..."
            sudo apt-get update 2>&1 || true
            ;;
        alma)
            if check_command "dnf"; then
                install_cmd="sudo dnf install -y "
            elif check_command "yum"; then
                install_cmd="sudo yum install -y "
            else
                log_message "Error: ❌ No package manager found"
                return 1
            fi
            ;;
        *)
            log_message "Warning: ⚠️  Unsupported distribution for shell installation"
            return 1
            ;;
    esac

    # Shell package mappings
    declare -A SHELL_PACKAGES
    SHELL_PACKAGES["dash"]="dash"
    SHELL_PACKAGES["mksh"]="mksh"
    SHELL_PACKAGES["zsh"]="zsh"
    SHELL_PACKAGES["fish"]="fish"
    SHELL_PACKAGES["tcsh"]="tcsh"
    SHELL_PACKAGES["csh"]="tcsh" # csh is usually provided by tcsh package
    SHELL_PACKAGES["ksh"]="ksh"

    # Set non-interactive mode for Debian
    if [[ "${distro}" == "debian" ]]; then
        export DEBIAN_FRONTEND=noninteractive
    fi

    # Install shells (continue on failure)
    log_message "Info: Installing alternative shells..."
    for shell in "${!SHELL_PACKAGES[@]}"; do
        shell_package="${SHELL_PACKAGES[${shell}]}"

        # Skip if shell is already installed
        if command -v "${shell}" > /dev/null 2>&1; then
            log_message "Info:  ✅ Shell '${shell}' already installed"
            continue
        fi

        # Install the shell (continue on failure)
        timestamp="$(date +%T)"
        record_test_action "Info:  ✅ Install shell: ${shell_package}"

        if ${install_cmd} "${shell_package}" > /dev/null 2>&1; then
            log_message "Info:  ✅ SUCCESS: Installed shell: ${shell_package}"
            install_count=$((install_count + 1))
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"

            # Test shell execution
            timestamp="$(date +%T)"
            record_test_action "Info:  ✅ Test shell execution: ${shell}"
            if command -v "${shell}" > /dev/null 2>&1; then
                printf 'printf "Testing %s shell\\n"' "${shell}" | "${shell}" 2>&1 || true
                check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            fi
        else
            log_message "Warning: ⚠️  Failed to install shell: ${shell_package} (continuing anyway)"
            skip_count=$((skip_count + 1))
            REPORT[skipped_total]=$((REPORT[skipped_total] + 1))
        fi

        sleep 0.5
    done

    # Unset non-interactive mode
    if [[ "${distro}" == "debian" ]]; then
        unset DEBIAN_FRONTEND
    fi

    # List available shells
    log_message "Info:  ✅ Available shells on system:"
    if [[ -f /etc/shells ]]; then
        grep -v '^#' /etc/shells | while read -r shell_path; do
            if [[ -x "${shell_path}" ]]; then
                log_message "Info:  ✅    ✓ ${shell_path}"
            fi
        done
    fi

    log_message "Info:  ✅ Shell installation complete - Installed: ${install_count}, Skipped: ${skip_count}"

    # Update report counters
    REPORT[shells_installed]="${install_count}"

    return 0 # Always return success to continue script
}

# ==============================================================================
# SERVICE RESTART TEST SCENARIO
# ==============================================================================

test_service_restart_operations() {
    local service
    local timestamp

    local stop_count
    stop_count=0

    local start_count
    start_count=0

    local restart_count
    restart_count=0

    local skip_count
    skip_count=0

    local -a services_to_test
    local -a excluded_services

    local tested_services
    tested_services=0

    local max_services
    max_services=20

    local skip
    local excluded
    local service_status


    log_message "Info:  ✅ === Testing Service Restart Operations ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test service restart operations"
        return 0
    fi

    # Check if systemctl is available
    if ! check_command "systemctl"; then
        log_message "Warning: ⚠️  systemctl not available, skipping service tests"
        REPORT[skipped_total]=$((REPORT[skipped_total] + 1))
        return 0 # Return success to continue script
    fi

    # Services to exclude from restart testing
    excluded_services=(
        "ssh.service"
        "sshd.service"
        "auditd.service"
        "audit-rules.service"
        "systemd-" # Exclude all systemd internal services
        "dbus"
        "network"
        "NetworkManager"
    )

    # Get list of active services
    log_message "Info:  ✅ Getting list of active services..."

    # Get all active services
    while IFS= read -r service; do
        # Skip if service is in excluded list
        skip=false
        for excluded in "${excluded_services[@]}"; do
            if [[ "${service}" == *"${excluded}"* ]]; then
                skip=true
                break
            fi
        done

        if [[ "${skip}" == "false" ]]; then
            services_to_test+=("${service}")
        fi
    done < <(systemctl list-units --type=service --state=active --no-pager --no-legend 2> /dev/null | awk '{print $1}')

    log_message "Info:  ✅ Found ${#services_to_test[@]} services to test (excluding critical services)"

    # Test common services that are safe to restart
    local -a safe_services
    safe_services=(
        "cron.service"
        "crond.service"
        "rsyslog.service"
        "fail2ban.service"
        "apache2.service"
        "httpd.service"
        "nginx.service"
        "postfix.service"
        "ntp.service"
        "chronyd.service"
        "cups.service"
        "bluetooth.service"
        "docker.service"
        "podman.service"
        "firewalld.service"
        "ufw.service"
    )

    # Test safe services first (continue on failure)
    for service in "${safe_services[@]}"; do
        if [[ ${tested_services} -ge ${max_services} ]]; then
            log_message "Info:  ✅ Reached maximum service test limit (${max_services})"
            break
        fi

        # Check if service exists and is active
        if systemctl is-active "${service}" > /dev/null 2>&1; then
            log_message "Info:  ✅ Testing service: ${service}"

            # Test stop (continue on failure)
            timestamp="$(date +%T)"
            record_test_action "Stop service: ${service}"
            if systemctl stop "${service}" 2> /dev/null; then
                stop_count=$((stop_count + 1))
                check_audit_log "service_stop" "${timestamp}"
                sleep 1
            else
                log_message "Warning: ⚠️  Failed to stop ${service} (continuing anyway)"
                skip_count=$((skip_count + 1))
                continue
            fi

            # Test start (continue on failure)
            timestamp="$(date +%T)"
            record_test_action "Start service: ${service}"
            if systemctl start "${service}" 2> /dev/null; then
                start_count=$((start_count + 1))
                check_audit_log "service_start" "${timestamp}"
                sleep 1
            else
                log_message "Warning: ⚠️  Failed to start ${service} (continuing anyway)"
                skip_count=$((skip_count + 1))
            fi

            # Test restart (continue on failure)
            timestamp="$(date +%T)"
            record_test_action "Restart service: ${service}"
            if systemctl restart "${service}" 2> /dev/null; then
                restart_count=$((restart_count + 1))
                check_audit_log "service_restart" "${timestamp}"
            else
                log_message "Warning: ⚠️  Failed to restart ${service} (continuing anyway)"
                skip_count=$((skip_count + 1))
            fi

            tested_services=$((tested_services + 1))
            sleep 0.5
        fi
    done

    # Also test systemctl daemon-reload
    timestamp="$(date +%T)"
    record_test_action "Reload systemd daemon"
    systemctl daemon-reload 2>&1 || true
    check_audit_log "systemd_reload" "${timestamp}"

    # Test service status queries
    timestamp="$(date +%T)"
    record_test_action "Query service status"
    systemctl status --no-pager rsyslog 2>&1 || true
    check_audit_log "chkconfig_execution" "${timestamp}"

    # Test listing services
    timestamp="$(date +%T)"
    record_test_action "List all services"
    systemctl list-units --type=service --no-pager 2>&1 || true
    check_audit_log "chkconfig_execution" "${timestamp}"

    log_message "Info:  ✅ Service restart tests complete"
    log_message "Info:  ✅ Stopped: ${stop_count}, Started: ${start_count}, Restarted: ${restart_count}, Skipped: ${skip_count}"

    # Update report counters
    REPORT[services_tested]="${tested_services}"

    return 0 # Always return success to continue script
}

# Function to reload and re-test audit rules after package installation
reload_and_retest_audit_rules() {
    local original_rules_file

    local temp_rules_file
    temp_rules_file="$(create_temp_file "best_practices_retest")"

    local rules_file_dest
    rules_file_dest="/etc/audit/audit.rules"

    local audit_rules_dir
    audit_rules_dir="/etc/audit/rules.d"

    local cleaned_rules_file
    cleaned_rules_file="$(create_temp_file "cleaned_rules_retest")"

    local successful_rules_file
    successful_rules_file="$(create_temp_file "successful_rules_retest")"

    log_message "Info:  ✅ ==============================================================================="
    log_message "Info:  ✅ === RELOADING AND RE-TESTING AUDIT RULES AFTER PACKAGE INSTALLATION ==="
    log_message "Info:  ✅ ==============================================================================="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would reload and re-test audit rules"
        return 0
    fi

    # Locate previously saved 'original rules' from first pass within TEMP_DIR
    # Prefer the original (pre-clean) rules; fallback to cleaned rules if needed.
    local __found
    __found="$(ls -1t "${TEMP_DIR}"/auditd_temp_original_rules_* 2> /dev/null | head -n1 || true)"
    if [[ -n "${__found}" ]] && [[ -s "${__found}" ]]; then
        original_rules_file="${__found}"
    else
        __found="$(ls -1t "${TEMP_DIR}"/auditd_temp_cleaned_rules_* 2> /dev/null | head -n1 || true)"
        if [[ -n "${__found}" ]] && [[ -s "${__found}" ]]; then
            original_rules_file="${__found}"
        else
            log_message "Warning: ⚠️  Could not locate previously saved original or cleaned rules in ${TEMP_DIR}"
            log_message "Info:  ✅ Skipping second pass; no rules to test"
            return 1
        fi
    fi

    log_message "Info:  ✅ Using original rules file for re-testing: ${original_rules_file}"
    cp -f -p -v "${original_rules_file}" "${temp_rules_file}"

    local cleaned_rules_file
    cleaned_rules_file="$(create_temp_file "cleaned_second_pass")"

    log_message "Info:  ✅ Re-cleaning audit rules with updated system paths..."

    if clean_audit_rules "${temp_rules_file}" "${cleaned_rules_file}"; then
        log_message "Info:  ✅ Audit rules re-cleaned successfully"
        cp -f -p -v "${cleaned_rules_file}" "${temp_rules_file}"
    else
        log_message "Warning: ⚠️  Issues during re-cleaning, using rules as-is"
    fi

    # Test individual rules again (second pass)
    log_message "Info:  ✅ ==============================================================================="
    log_message "Info:  ✅ === TESTING INDIVIDUAL AUDIT RULES (SECOND PASS - AFTER PACKAGE INSTALLATION) ==="
    log_message "Info:  ✅ ==============================================================================="

    if [[ "${SKIP_INDIVIDUAL_RULE_TESTING:-false}" == "true" ]]; then
        log_message "Info:  ✅ Skipping individual rule testing (too many errors detected previously)"
    else
        local successful_rules_second_pass
        successful_rules_second_pass="$(create_temp_file "successful_rules_second_pass")"
        test_individual_audit_rules "${temp_rules_file}" "${successful_rules_second_pass}"
    fi

    # Store second pass results
    REPORT[rules_tested_second_pass]="${REPORT[rules_tested]:-0}"
    REPORT[rules_successful_second_pass]="${REPORT[rules_successful]:-0}"
    REPORT[rules_failed_second_pass]="${REPORT[rules_failed]:-0}"

    # Compare first and second pass results
    log_message "Info:  ✅ ==============================================================================="
    log_message "Info:  ✅ === AUDIT RULES TEST COMPARISON (FIRST PASS vs SECOND PASS) ==="
    log_message "Info:  ✅ ==============================================================================="

    local improvement=0
    if [[ "${REPORT[rules_successful_second_pass]:-0}" -gt "${REPORT[rules_successful_first_pass]:-0}" ]]; then
        improvement=$((REPORT[rules_successful_second_pass] - REPORT[rules_successful_first_pass]))
        log_message "Info:  ✅ IMPROVEMENT: ${improvement} additional rules now work after package installation!"
    fi

    log_message "Info:  ✅ FIRST PASS (Before Packages):"
    log_message "Info:  ✅   Rules Tested:     ${REPORT[rules_tested_first_pass]:-0}"
    log_message "Info:  ✅   Rules Successful: ${REPORT[rules_successful_first_pass]:-0}"
    log_message "Info:  ✅   Rules Failed:     ${REPORT[rules_failed_first_pass]:-0}"

    local first_pass_rate

    if [[ "${REPORT[rules_tested_first_pass]:-0}" -gt 0 ]]; then
        first_pass_rate_str=$(awk -v s="${REPORT[rules_successful_first_pass]:-0}" -v t="${REPORT[rules_tested_first_pass]:-0}" 'BEGIN{ if(t>0){ printf "%.2f", (s*100)/t } else { printf "0.00" } }')
        first_pass_rate_str=${first_pass_rate_str/./,}
        log_message "Info:  ✅   Success Rate:     ${first_pass_rate_str}%"
    fi

    log_message ""
    log_message "Info:  ✅ SECOND PASS (After Packages):"
    log_message "Info:  ✅   Rules Tested:     ${REPORT[rules_tested_second_pass]:-0}"
    log_message "Info:  ✅   Rules Successful: ${REPORT[rules_successful_second_pass]:-0}"
    log_message "Info:  ✅   Rules Failed:     ${REPORT[rules_failed_second_pass]:-0}"
    if [[ "${REPORT[rules_tested_second_pass]:-0}" -gt 0 ]]; then
        second_pass_rate_str=$(awk -v s="${REPORT[rules_successful_second_pass]:-0}" -v t="${REPORT[rules_tested_second_pass]:-0}" 'BEGIN{ if(t>0){ printf "%.2f", (s*100)/t } else { printf "0.00" } }')
        second_pass_rate_str=${second_pass_rate_str/./,}
        log_message "Info:  ✅   Success Rate:     ${second_pass_rate_str}%"
    fi

    log_message ""
    log_message "Info:  ✅ IMPROVEMENT:"
    log_message "Info:  ✅   Additional Working Rules: ${improvement}"
    log_message "Info:  ✅ ==============================================================================="

    # Install the improved rules if they're better
    if [[ "${improvement}" -gt 0 ]]; then
        if confirm_action "Install the improved audit rules with ${improvement} additional working rules?"; then
            log_message "Info:  ✅ Installing improved audit rules..."

            # Use the file produced by the second pass test (if any)
            if [[ -n "${successful_rules_second_pass:-}" ]] && [[ -s "${successful_rules_second_pass}" ]]; then
                cp -f -p -v "${successful_rules_second_pass}" "${rules_file_dest}"
                cp -f -p -v "${successful_rules_second_pass}" "${audit_rules_dir}/audit.rules"

                # Set proper permissions
                chmod -v 640 "${rules_file_dest}" 2>&1 || true
                chown -v root:root "${rules_file_dest}" 2>&1 || true
                chmod -v 640 "${audit_rules_dir}/audit.rules" 2>&1 || true
                chown -v root:root "${audit_rules_dir}/audit.rules" 2>&1 || true

                # Reload rules in kernel
                if check_command "auditctl"; then
                    log_message "Info: Loading improved rules into kernel..."
                    auditctl -D 2>&1 || true
                    auditctl -R "${rules_file_dest}" 2>&1 | tee -a "${LOG_FILE}" || log_message "Warning: ⚠️  Some rules failed to load"

                    local loaded_count
                    loaded_count="$(auditctl -l 2> /dev/null | wc -l || printf "0\n")"
                    log_message "Info:  ✅ Successfully loaded ${loaded_count} rules"
                fi

                log_message "Info:  ✅ SUCCESS: Improved audit rules installed"
            fi
        fi
    else
        log_message "Info:  ✅ No improvement in working rules after package installation"
    fi

    return 0
}

# Test binary execution with help and version flags
test_binary_help_version_flags() {
    local -a binary_dirs
    local -a binaries_to_test
    local binary
    local timestamp

    local tested_count
    tested_count=0

    local max_binaries
    max_binaries=2500 # Limit to avoid excessive testing

    local success_count
    success_count=0

    local fail_count
    fail_count=0

    local skip_count
    skip_count=0

    local output
    local binary_name

    log_message "Info:  ✅ === Testing Binary Help and Version Flags ==="


    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test binary help/version flags"
        return 0
    fi

    # Define directories to search for binaries
    binary_dirs=(
        "/usr/bin"
        "/usr/sbin"
        "/bin"
        "/sbin"
        "/usr/local/bin"
        "/usr/local/sbin"
        "/opt/bin"
        "/opt/sbin"
    )

    log_message "Info:  ✅ Searching for binaries in: ${binary_dirs[*]}"

    # Find binaries (limit the number to test)
    local find_cmd="find ${binary_dirs[*]} -maxdepth 1 -type f -executable 2>/dev/null"

    # Get list of binaries
    while IFS= read -r binary; do
        if [[ ${#binaries_to_test[@]} -ge ${max_binaries} ]]; then
            break
        fi
        # Skip if binary doesn't exist or isn't executable
        if [[ -x "${binary}" ]]; then
            binaries_to_test+=("${binary}")
        fi
    done < <(eval "${find_cmd}" | sort -u)

    log_message "Info:  ✅ Found ${#binaries_to_test[@]} binaries to test (testing up to ${max_binaries})"

    # Test each binary
    for binary in "${binaries_to_test[@]}"; do
        if [[ ${tested_count} -ge ${max_binaries} ]]; then
            log_message "Info:  ✅ Reached maximum binary test limit (${max_binaries})"
            break
        fi

        # Get binary name for logging
        binary_name="$(basename "${binary}")"

        # Skip certain dangerous or interactive binaries
        case "${binary_name}" in
            reboot | shutdown | poweroff | halt | init | systemctl | mount | umount | fdisk | mkfs* | fsck* | passwd | su | sudo | login | ssh | telnet | vi | vim | nano | emacs | less | more | man | top | htop)
                log_message "Info:  ✅ Skipping potentially dangerous/interactive binary: ${binary_name}"
                skip_count=$((skip_count + 1))
                continue
                ;;
        esac

        log_message "Info:  ✅ Testing binary: ${binary}"

        # Test -h flag
        timestamp="$(date +%T)"
        record_test_action "Info:  ✅ Execute ${binary_name} -h"
        if timeout 2 "${binary}" -h > /dev/null 2>&1; then
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            success_count=$((success_count + 1))
            log_message "Info:  ✅ SUCCESS: ${binary_name} -h executed successfully"

            check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
            success_count=$((success_count + 1))
            log_message "Info:  ✅ SUCCESS: ${binary_name} -h executed successfully"

            check_audit_log "binaries" "${timestamp}"
            success_count=$((success_count + 1))
            log_message "Info:  ✅ SUCCESS: ${binary_name} -h executed successfully"
        else
            # Some binaries return non-zero for help, which is ok
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            log_message "Info:  ✅ ${binary_name} -h returned non-zero (normal for some binaries)"

            check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
            log_message "Info:  ✅ ${binary_name} -h returned non-zero (normal for some binaries)"

            check_audit_log "binaries" "${timestamp}"
            log_message "Info:  ✅ ${binary_name} -h returned non-zero (normal for some binaries)"
        fi
        tested_count=$((tested_count + 1))

        # Test --help flag
        timestamp="$(date +%T)"
        record_test_action "Info:  ✅ Execute ${binary_name} --help"
        if timeout 2 "${binary}" --help > /dev/null 2>&1; then
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            success_count=$((success_count + 1))
            log_message "Info:  ✅ SUCCESS: ${binary_name} --help executed successfully"

            check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
            success_count=$((success_count + 1))
            log_message "Info:  ✅ SUCCESS: ${binary_name} -h executed successfully"

            check_audit_log "binaries" "${timestamp}"
            success_count=$((success_count + 1))
            log_message "Info:  ✅ SUCCESS: ${binary_name} -h executed successfully"
        else
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            log_message "Info:  ✅ ${binary_name} --help returned non-zero or not supported"

            check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
            log_message "Info:  ✅ ${binary_name} -h returned non-zero (normal for some binaries)"

            check_audit_log "binaries" "${timestamp}"
            log_message "Info:  ✅ ${binary_name} -h returned non-zero (normal for some binaries)"
        fi
        tested_count=$((tested_count + 1))

        # Test -V flag
        timestamp="$(date +%T)"
        record_test_action "Info:  ✅ Execute ${binary_name} -V"
        if timeout 2 "${binary}" -V > /dev/null 2>&1; then
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            success_count=$((success_count + 1))
            log_message "Info:  ✅ SUCCESS: ${binary_name} -V executed successfully"

            check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
            success_count=$((success_count + 1))
            log_message "Info:  ✅ SUCCESS: ${binary_name} -h executed successfully"

            check_audit_log "binaries" "${timestamp}"
            success_count=$((success_count + 1))
            log_message "Info:  ✅ SUCCESS: ${binary_name} -h executed successfully"
        else
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            log_message "Info:  ✅ ${binary_name} -V returned non-zero or not supported"

            check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
            log_message "Info:  ✅ ${binary_name} -h returned non-zero (normal for some binaries)"

            check_audit_log "binaries" "${timestamp}"
            log_message "Info:  ✅ ${binary_name} -h returned non-zero (normal for some binaries)"
        fi
        tested_count=$((tested_count + 1))

        # Test --version flag
        timestamp="$(date +%T)"
        record_test_action "Info:  ✅ Execute ${binary_name} --version"
        if timeout 2 "${binary}" --version > /dev/null 2>&1; then
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            success_count=$((success_count + 1))
            log_message "Info:  ✅ SUCCESS: ${binary_name} --version executed successfully"

            check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
            success_count=$((success_count + 1))
            log_message "Info:  ✅ SUCCESS: ${binary_name} -h executed successfully"

            check_audit_log "binaries" "${timestamp}"
            success_count=$((success_count + 1))
            log_message "Info:  ✅ SUCCESS: ${binary_name} -h executed successfully"
        else
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            log_message "Info:  ✅ ${binary_name} --version returned non-zero or not supported"

            check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
            log_message "Info:  ✅ ${binary_name} -h returned non-zero (normal for some binaries)"

            check_audit_log "binaries" "${timestamp}"
            log_message "Info:  ✅ ${binary_name} -h returned non-zero (normal for some binaries)"
        fi
        tested_count=$((tested_count + 1))

        # Add a small delay to avoid overwhelming the system
        sleep 0.1

        # Progress indicator every 25 binaries
        if [[ $((tested_count % 100)) -eq 0 ]]; then
            log_message "Info:  ✅ Progress: Tested ${tested_count} binary flags..."
        fi
    done

    # Update report counters
    REPORT[binary_tests]="${tested_count}"
    REPORT[binary_success]="${success_count}"
    REPORT[binary_skipped]="${skip_count}"

    log_message "Info: Binary help/version flag testing complete"
    log_message "Info: Tests run: ${tested_count}, Successful: ${success_count}, Skipped: ${skip_count}"
}

# Enhanced version with output capture and analysis
test_binary_help_version_with_analysis() {
    local -a binary_dirs
    local -a binaries_to_test
    local binary
    local timestamp

    local tested_count
    tested_count=0

    local max_binaries
    max_binaries=2500 # Limit for detailed analysis

    local help_supported
    help_supported=""

    local version_supported
    version_supported=""

    local output_file
    output_file="$(create_temp_file "binary_output")"

    local binary_name

    local results_file
    results_file="$(create_temp_file "binary_test_results")"

    log_message "Info:  ✅ === Testing Binary Help/Version Flags with Output Analysis ==="


    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test binary help/version flags with analysis"
        return 0
    fi

    # Define directories to search for binaries
    binary_dirs=(
        "/usr/bin"
        "/usr/sbin"
        "/bin"
        "/sbin"
        "/usr/local/bin"
        "/usr/local/sbin"
        "/snap/bin"
    )

    # Create results CSV header
    printf "Binary,Path,Help_Flag,Help_Long,Version_Flag,Version_Long\n" > "${results_file}"

    log_message "Info: Searching for binaries in: ${binary_dirs[*]}"

    # Find common binaries to test
    local -a common_binaries=(
        "ls" "grep" "awk" "sed" "find" "sort" "uniq" "head" "tail"
        "cat" "echo" "printf" "date" "cal" "bc" "expr" "test"
        "cp" "mv" "rm" "mkdir" "rmdir" "touch" "chmod" "chown"
        "tar" "gzip" "gunzip" "zip" "unzip" "bzip2" "xz"
        "ps" "kill" "jobs" "fg" "bg" "nohup" "nice" "renice"
        "df" "du" "free" "uptime" "who" "w" "id" "groups"
        "ping" "netstat" "ss" "ip" "ifconfig" "route" "traceroute"
        "curl" "wget" "ssh-keygen" "openssl" "base64" "md5sum" "sha256sum"
        "git" "make" "gcc" "python" "python3" "perl" "ruby" "node"
        "systemctl" "journalctl" "hostnamectl" "timedatectl" "localectl"
        "apt" "apt-get" "dpkg" "yum" "dnf" "rpm" "snap" "flatpak"
    )

    # Test common binaries first
    for binary_name in "${common_binaries[@]}"; do
        if [[ ${tested_count} -ge ${max_binaries} ]]; then
            break
        fi

        # Find the binary
        binary="$(which "${binary_name}" 2>&1 || true)"

        if [[ -z "${binary}" ]] || [[ ! -x "${binary}" ]]; then
            continue
        fi

        log_message "Info: Testing binary: ${binary_name} (${binary})"

        # Test -h flag
        timestamp="$(date +%T)"
        record_test_action "Execute ${binary_name} -h for help"
        if timeout 2 "${binary}" -h > "${output_file}" 2>&1; then
            if grep -q -i -E "(usage|help|option)" "${output_file}"; then
                help_supported="${help_supported}Y"
                log_message "Info:  ✅ ${binary_name} -h provides help"
            else
                help_supported="${help_supported}N"
            fi
        else
            if grep -q -i -E "(usage|help|option)" "${output_file}"; then
                help_supported="${help_supported}Y"
                log_message "Info:  ✅ ${binary_name} -h provides help (non-zero exit)"
            else
                help_supported="${help_supported}N"
            fi
        fi
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
        tested_count=$((tested_count + 1))

        check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
        tested_count=$((tested_count + 1))

        # Test --help flag
        timestamp="$(date +%T)"
        record_test_action "Execute ${binary_name} --help for help"
        if timeout 2 "${binary}" --help > "${output_file}" 2>&1; then
            if grep -q -i -E "(usage|help|option)" "${output_file}"; then
                help_supported="${help_supported},Y"
                log_message "Info:  ✅ ${binary_name} --help provides help"
            else
                help_supported="${help_supported},N"
            fi
        else
            if grep -q -i -E "(usage|help|option)" "${output_file}"; then
                help_supported="${help_supported},Y"
                log_message "Info:  ✅ ${binary_name} --help provides help (non-zero exit)"
            else
                help_supported="${help_supported},N"
            fi
        fi
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
        tested_count=$((tested_count + 1))

        check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
        tested_count=$((tested_count + 1))

        # Test -V flag
        timestamp="$(date +%T)"
        record_test_action "Execute ${binary_name} -V for version"
        if timeout 2 "${binary}" -V > "${output_file}" 2>&1; then
            if grep -q -i -E "(version|[0-9]+\.[0-9]+)" "${output_file}"; then
                version_supported="${version_supported}Y"
                log_message "Info:  ✅ ${binary_name} -V provides version"
            else
                version_supported="${version_supported}N"
            fi
        else
            if grep -q -i -E "(version|[0-9]+\.[0-9]+)" "${output_file}"; then
                version_supported="${version_supported}Y"
                log_message "Info:  ✅ ${binary_name} -V provides version (non-zero exit)"
            else
                version_supported="${version_supported}N"
            fi
        fi
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
        tested_count=$((tested_count + 1))

        check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
        tested_count=$((tested_count + 1))

        # Test --version flag
        timestamp="$(date +%T)"
        record_test_action "Execute ${binary_name} --version for version"
        if timeout 2 "${binary}" --version > "${output_file}" 2>&1; then
            if grep -q -i -E "(version|[0-9]+\.[0-9]+)" "${output_file}"; then
                version_supported="${version_supported},Y"
                log_message "Info:  ✅ ${binary_name} --version provides version"
            else
                version_supported="${version_supported},N"
            fi
        else
            if grep -q -i -E "(version|[0-9]+\.[0-9]+)" "${output_file}"; then
                version_supported="${version_supported},Y"
                log_message "Info:  ✅ ${binary_name} --version provides version (non-zero exit)"
            else
                version_supported="${version_supported},N"
            fi
        fi
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
        tested_count=$((tested_count + 1))

        check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
        tested_count=$((tested_count + 1))

        # Save results to CSV
        printf "%s,%s,%s,%s\n" "${binary_name}" "${binary}" "${help_supported}" "${version_supported}" >> "${results_file}"

        # Clean up output file
        rm -f -v "${output_file}"

        # Progress indicator
        if [[ $((tested_count % 40)) -eq 0 ]]; then
            log_message "Info:  ✅ Progress: Tested ${tested_count} binary flags..."
        fi
    done

    # Generate summary
    log_message "Info:  ✅ ==============================================================================="
    log_message "Info:  ✅ === BINARY HELP/VERSION TEST SUMMARY ==="
    log_message "Info:  ✅ ==============================================================================="
    log_message "Info:  ✅ Total binary flag tests: ${tested_count}"
    log_message "Info:  ✅ Results saved to: ${results_file}"

    # Show sample results
    log_message "Info:  ✅ Sample results (first 10 binaries):"
    head -11 "${results_file}" | column -t -s ',' | tee -a "${LOG_FILE}"

    log_message "Info:  ✅ ==============================================================================="

    # Update report counters
    REPORT[binary_tests]="${tested_count}"

    log_message "Info:  ✅ Binary help/version flag testing with analysis complete"
}

# Comprehensive binary test including Rust and modern tools
test_all_binaries_including_rust() {
    local -a binary_dirs
    local -a binaries_to_test=()
    local binary
    local timestamp
    local tested_count=0
    local success_count=0
    local skip_count=0
    local binary_name
    local dir

    log_message "Info:  ✅ === Testing All Binaries Including Rust/Go/Node/Python Tools ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test all binaries including modern tools"
        return 0
    fi

    # Standard system directories
    binary_dirs=(
        "/usr/bin"
        "/usr/sbin"
        "/bin"
        "/sbin"
        "/usr/local/bin"
        "/usr/local/sbin"
        "/opt/bin"
        "/opt/sbin"
        "/snap/bin"
    )

    # Add user-specific Rust/Cargo directories
    if [[ -d "${HOME}/.cargo/bin" ]]; then
        binary_dirs+=("${HOME}/.cargo/bin")
        log_message "Info:  ✅ Found Rust/Cargo binaries directory: ${HOME}/.cargo/bin"
    fi

    # Add other users' Cargo directories if running as root
    if [[ "${EUID}" -eq 0 ]]; then
        for user_home in /home/*; do
            if [[ -d "${user_home}/.cargo/bin" ]]; then
                binary_dirs+=("${user_home}/.cargo/bin")
                log_message "Info:  ✅ Found Rust/Cargo binaries for user: ${user_home}"
            fi
        done

        # Check root's cargo directory too
        if [[ -d "/root/.cargo/bin" ]]; then
            binary_dirs+=("/root/.cargo/bin")
        fi
    fi

    # Add Go binaries directory
    if [[ -d "${HOME}/go/bin" ]]; then
        binary_dirs+=("${HOME}/go/bin")
        log_message "Info:  ✅ Found Go binaries directory: ${HOME}/go/bin"
    fi
    if [[ -d "/usr/local/go/bin" ]]; then
        binary_dirs+=("/usr/local/go/bin")
    fi

    # Add Node.js/npm global binaries
    if [[ -d "${HOME}/.npm-global/bin" ]]; then
        binary_dirs+=("${HOME}/.npm-global/bin")
        log_message "Info:  ✅ Found npm global binaries: ${HOME}/.npm-global/bin"
    fi
    if [[ -d "/usr/local/lib/npm/bin" ]]; then
        binary_dirs+=("/usr/local/lib/npm/bin")
    fi

    # Add Python pip user binaries
    if [[ -d "${HOME}/.local/bin" ]]; then
        binary_dirs+=("${HOME}/.local/bin")
        log_message "Info:  ✅ Found Python user binaries: ${HOME}/.local/bin"
    fi

    # Add Ruby gems binaries
    if [[ -d "${HOME}/.gem/ruby/*/bin" ]]; then
        for gem_bin in ${HOME}/.gem/ruby/*/bin; do
            binary_dirs+=("${gem_bin}")
            log_message "Info:  ✅ Found Ruby gem binaries: ${gem_bin}"
        done
    fi

    # Add Homebrew directories (macOS/Linux)
    if [[ -d "/opt/homebrew/bin" ]]; then
        binary_dirs+=("/opt/homebrew/bin")
    fi
    if [[ -d "/home/linuxbrew/.linuxbrew/bin" ]]; then
        binary_dirs+=("/home/linuxbrew/.linuxbrew/bin")
    fi

    # Add Flatpak binaries
    if [[ -d "/var/lib/flatpak/exports/bin" ]]; then
        binary_dirs+=("/var/lib/flatpak/exports/bin")
    fi
    if [[ -d "${HOME}/.local/share/flatpak/exports/bin" ]]; then
        binary_dirs+=("${HOME}/.local/share/flatpak/exports/bin")
    fi

    # Add AppImage directory if exists
    if [[ -d "${HOME}/Applications" ]]; then
        binary_dirs+=("${HOME}/Applications")
    fi

    log_message "Info:  ✅ Searching for binaries in ${#binary_dirs[@]} directories..."

    # Find binaries in each directory
    local max_binaries
    max_binaries=2500

    for dir in "${binary_dirs[@]}"; do
        # Skip if directory doesn't exist
        if [[ ! -d "${dir}" ]]; then
            continue
        fi

        log_message "Info:  ✅ Searching in ${dir}"

        # Find executables in this directory
        while IFS= read -r binary; do
            if [[ ${#binaries_to_test[@]} -ge ${max_binaries} ]]; then
                break 2 # Break out of both loops
            fi
            # Add to array if it's actually executable
            if [[ -f "${binary}" ]] && [[ -x "${binary}" ]]; then
                binaries_to_test+=("${binary}")
            fi
        done < <(find "${dir}" -maxdepth 5 -type f -executable 2>&1 || true)
    done

    log_message "Info:  ✅ Found ${#binaries_to_test[@]} binaries to test"

    # Specifically test known Rust tools if found
    local -a rust_tools=(
        "cargo" "rustc" "rustup" "rustfmt" "cargo-clippy"
        "rg" "ripgrep"  # ripgrep
        "fd" "fd-find"  # fd
        "bat"           # bat (better cat)
        "exa" "eza"     # exa/eza (better ls)
        "tokei"         # code statistics
        "hyperfine"     # benchmarking
        "bandwhich"     # network utilization
        "bottom" "btm"  # system monitor
        "dust"          # disk usage
        "procs"         # process viewer
        "sd"            # string replacer
        "hexyl"         # hex viewer
        "xh"            # HTTP client
        "zoxide"        # better cd
        "starship"      # prompt
        "alacritty"     # terminal
        "nu"            # nushell
        "just"          # command runner
        "mdbook"        # book generator
        "cargo-watch"   # file watcher
        "cargo-edit"    # cargo subcommands
        "cargo-audit"   # security audit
        "sccache"       # compiler cache
        "gping"         # ping with graph
        "delta"         # diff viewer
        "gitui"         # git TUI
        "lsd"           # ls deluxe
        "mcfly"         # shell history
        "pastel"        # color manipulation
        "tealdeer"      # tldr client
        "ytop" "zenith" # system monitors
    )

    log_message "Info:  ✅ --- Testing Rust-based Tools Specifically ---"
    for tool_name in "${rust_tools[@]}"; do
        # Try to find the tool in our binary list
        for binary in "${binaries_to_test[@]}"; do
            if [[ "$(basename "${binary}")" == "${tool_name}" ]]; then
                log_message "Info:  ✅ Found Rust tool: ${tool_name} at ${binary}"

                # Test --version (most Rust tools support this)
                timestamp="$(date +%T)"
                record_test_action "Execute Rust tool ${tool_name} --version"
                if timeout 1 "${binary}" --version > /dev/null 2>&1; then
                    check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
                    success_count=$((success_count + 1))
                    log_message "Info:  ✅ Rust tool ${tool_name} --version works"

                    check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
                    success_count=$((success_count + 1))
                    log_message "Info:  ✅ Rust tool ${tool_name} --version works"
                else
                    check_audit_log "T1059_CommandLine_Interface" "${timestamp}"

                    check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
                fi
                tested_count=$((tested_count + 1))

                # Test --help
                timestamp="$(date +%T)"
                record_test_action "Execute Rust tool ${tool_name} --help"
                if timeout 1 "${binary}" --help > /dev/null 2>&1; then
                    check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
                    success_count=$((success_count + 1))
                    log_message "Info:  ✅ Rust tool ${tool_name} --help works"

                    check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
                    success_count=$((success_count + 1))
                    log_message "Info:  ✅ Rust tool ${tool_name} --version works"
                else
                    check_audit_log "T1059_CommandLine_Interface" "${timestamp}"

                    check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
                fi
                tested_count=$((tested_count + 1))

                break
            fi
        done
    done

    # Test remaining binaries
    log_message "Info:  ✅ --- Testing All Other Binaries ---"
    for binary in "${binaries_to_test[@]}"; do
        binary_name="$(basename "${binary}")"

        # Skip dangerous binaries
        case "${binary_name}" in
            reboot | shutdown | poweroff | halt | init | X | Xorg | xinit | startx)
                log_message "Info: Skipping potentially dangerous binary: ${binary_name}"
                skip_count=$((skip_count + 1))
                continue
                ;;
        esac

        # Skip if we already tested it as a Rust tool
        local already_tested=false
        for rust_tool in "${rust_tools[@]}"; do
            if [[ "${binary_name}" == "${rust_tool}" ]]; then
                already_tested=true
                break
            fi
        done

        if [[ "${already_tested}" == "true" ]]; then
            continue
        fi

        # Test the binary
        timestamp="$(date +%T)"
        record_test_action "Execute ${binary_name} --help"
        if timeout 1 "${binary}" --help > /dev/null 2>&1; then
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            success_count=$((success_count + 1))

            check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
            success_count=$((success_count + 1))
        else
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"

            check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
        fi
        tested_count=$((tested_count + 1))

        # Test version
        timestamp="$(date +%T)"
        record_test_action "Execute ${binary_name} --version"
        if timeout 1 "${binary}" --version > /dev/null 2>&1; then
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            success_count=$((success_count + 1))

            check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
            success_count=$((success_count + 1))
        else
            # Try -V for tools that use short version flag
            if timeout 1 "${binary}" -V > /dev/null 2>&1; then
                check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
                success_count=$((success_count + 1))

                check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
                success_count=$((success_count + 1))
            else
                check_audit_log "T1059_CommandLine_Interface" "${timestamp}"

                check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
            fi
        fi
        tested_count=$((tested_count + 1))

        # Progress indicator
        if [[ $((tested_count % 50)) -eq 0 ]]; then
            log_message "Info:  ✅ Progress: Tested ${tested_count} binary operations..."
        fi

        # Limit testing
        if [[ ${tested_count} -ge 250 ]]; then
            log_message "Info:  ✅ Reached test limit (1000 operations)"
            break
        fi
    done

    # Summary
    log_message "Info:  ✅ ==============================================================================="
    log_message "Info:  ✅ === BINARY TEST SUMMARY ==="
    log_message "Info:  ✅ ==============================================================================="
    log_message "Info:  ✅ Directories searched:     ${#binary_dirs[@]}"
    log_message "Info:  ✅ Binaries found:          ${#binaries_to_test[@]}"
    log_message "Info:  ✅ Tests executed:          ${tested_count}"
    log_message "Info:  ✅ Successful operations:   ${success_count}"
    log_message "Info:  ✅ Skipped (dangerous):     ${skip_count}"
    log_message "Info:  ✅ ==============================================================================="

    # Update report
    REPORT[binary_comprehensive_tests]="${tested_count}"
    REPORT[binary_comprehensive_success]="${success_count}"
    REPORT[binary_comprehensive_skipped]="${skip_count}"
}

# Function to specifically test Rust ecosystem tools
test_rust_ecosystem() {
    local tested_count
    tested_count=0

    local found_count
    found_count=0

    local timestamp

    log_message "Info:  ✅ === Testing Rust Ecosystem Tools ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test Rust ecosystem"
        return 0
    fi

    # Check if Rust is installed
    local cargo_path=""
    if [[ -f "${HOME}/.cargo/bin/cargo" ]]; then
        cargo_path="${HOME}/.cargo/bin/cargo"
    elif command -v "cargo" > /dev/null 2>&1; then
        cargo_path="$(which cargo)"
    fi

    if [[ -n "${cargo_path}" ]]; then
        log_message "Info: Found cargo at: ${cargo_path}"

        # Test cargo itself
        timestamp="$(date +%T)"
        "${cargo_path}" --version 2>&1 | head -1 | tee -a "${LOG_FILE}"
        record_test_action "Execute cargo --version"
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
        tested_count=$((tested_count + 1))

        record_test_action "Execute cargo --version"
        check_audit_log "T1068_Exploitation_for_Privilege_Escalation" "${timestamp}"
        tested_count=$((tested_count + 1))

        # List installed cargo binaries
        log_message "Info: Listing installed cargo binaries..."
        if [[ -d "${HOME}/.cargo/bin" ]]; then
            local rust_binary
            for rust_binary in "${HOME}/.cargo/bin"/*; do
                if [[ -x "${rust_binary}" ]]; then
                    local binary_name="$(basename "${rust_binary}")"
                    log_message "Info: Found Rust binary: ${binary_name}"
                    found_count=$((found_count + 1))

                    # Test it
                    timestamp="$(date +%T)"
                    if timeout 1 "${rust_binary}" --version > /dev/null 2>&1; then
                        record_test_action "Execute Rust binary ${binary_name} --version"
                        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
                        tested_count=$((tested_count + 1))
                    fi
                fi
            done
        fi
    else
        log_message "Info: Rust/Cargo not found on this system"
    fi

    log_message "Info: Rust ecosystem test complete - Found: ${found_count}, Tested: ${tested_count}"
    REPORT[rust_binaries_found]="${found_count}"
    REPORT[rust_binaries_tested]="${tested_count}"
}

# Focused test for specific binary categories
test_binary_categories() {
    local tested_count
    tested_count=0

    local timestamp
    local binary

    log_message "Info:  ✅ === Testing Binary Categories for Help/Version ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test binary categories"
        return 0
    fi

    # Test compression tools
    log_message "Info:  ✅ --- Testing Compression Tools ---"
    local -a compression_tools=("tar" "gzip" "bzip2" "xz" "zip" "7z" "rar" "unrar" "p7zip")
    for tool in "${compression_tools[@]}"; do
        binary="$(which "${tool}" 2>&1 || true)"
        if [[ -n "${binary}" ]] && [[ -x "${binary}" ]]; then
            timestamp="$(date +%T)"
            timeout 2 "${binary}" --version 2>&1 || true
            record_test_action "Test version flag for compression tool: ${tool}"
            check_audit_log "T1560_Archive_Collected_Data" "${timestamp}"
            tested_count=$((tested_count + 1))
        fi
    done

    # Test network tools
    log_message "Info:  ✅ --- Testing Network Tools ---"
    local -a network_tools=("ping" "netstat" "ss" "nmap" "tcpdump" "traceroute" "dig" "nslookup" "curl" "wget")
    for tool in "${network_tools[@]}"; do
        binary="$(which "${tool}" 2>&1 || true)"
        if [[ -n "${binary}" ]] && [[ -x "${binary}" ]]; then
            timestamp="$(date +%T)"
            timeout 2 "${binary}" --version > /dev/null 2>&1 || timeout 2 "${binary}" -V 2>&1 || true
            record_test_action "Test version flag for network tool: ${tool}"
            check_audit_log "T1043_Commonly_Used_Port" "${timestamp}"
            tested_count=$((tested_count + 1))
        fi
    done

    # Test system info tools
    log_message "Info:  ✅ --- Testing System Information Tools ---"

    local -a sysinfo_tools=(
        "uname"
        "hostname"
        "hostnamectl"
        "lscpu"
        "lspci"
        "lsusb"
        "dmidecode"
        "hwinfo"
        "inxi"
    )
    for tool in "${sysinfo_tools[@]}"; do
        binary="$(which "${tool}" 2>&1 || true)"
        if [[ -n "${binary}" ]] && [[ -x "${binary}" ]]; then
            timestamp="$(date +%T)"
            timeout 2 "${binary}" --version > /dev/null 2>&1 || timeout 2 "${binary}" -V 2>&1 || true
            record_test_action "Test version flag for system info tool: ${tool}"
            check_audit_log "T1082_System_Information_Discovery" "${timestamp}"
            tested_count=$((tested_count + 1))
        fi
    done

    # Test package managers
    log_message "Info:  ✅ --- Testing Package Managers ---"
    local -a package_managers=(
        "apt"
        "apt-get"
        "dpkg"
        "yum"
        "dnf"
        "rpm"
        "pacman"
        "zypper"
        "snap"
        "flatpak"
        "brew"
        "pip"
        "pip3"
        "npm"
        "cpan"
        "gem"
        "luarocks"
        "xbps"
        "ansible"
        "terraform"
        "tofu"
        "pulumi"
    )
    for tool in "${package_managers[@]}"; do
        binary="$(which "${tool}" 2>&1 || true)"
        if [[ -n "${binary}" ]] && [[ -x "${binary}" ]]; then
            timestamp="$(date +%T)"
            timeout 2 "${binary}" --version 2>&1 || true
            record_test_action "Test version flag for package manager: ${tool}"
            check_audit_log "T1072_Software_Deployment_Tools" "${timestamp}"
            tested_count=$((tested_count + 1))
        fi
    done

    # Update report
    REPORT[binary_category_tests]="${tested_count}"
    log_message "Info:  ✅ Binary category testing complete (${tested_count} tests)"
}

# Test end-to-end package manager workflows using existing helpers
test_package_manager_workflows() {
    local tested_count
    tested_count=0

    local timestamp

    # Broad set of managers; only those present/working on the system will have effect
    local -a managers=(
        "-apt" "-apk" "-pacman" "-zypper" "-brew" "-dnf" "-rpm" "-yum" "-xbps" "-pisi"
        "-nix" "-yay" "-equo" "-aurman" "-flatpak" "-snap" "-cargo" "-portage" "-paludis" "-conary"
        "-slackpkg" "-zeroinstall" "-pip" "-pkg" "-opkg" "-pkg_add" "-pkgin" "-ipkg" "-swupd" "-guix"
        "-tazpkg" "-kiss" "-npm" "-gem" "-composer"
    )

    # Candidate shells/tools to attempt installation; some may not exist for a given manager
    local -a pkgs=(
        "fish"
        "ginsh"
        "posh"
        "crush"
        "clush"
        "rbash"
        "tmux"
        "openjdk-11-jdk"
        "openjdk-17-jdk"
        "openjdk-21-jdk"
        "openjdk-24-jdk"
        )

    log_message "Info:  ✅ === Testing Package Manager Workflows (list/update/clean/install) ==="

    # Note: We do not fully skip workflows in global DRY_RUN.
    # Listing/updating/cleanup are generally safe to execute for audit coverage.
    # Use --dry-run-package-tests to skip installs selectively.

    local mgr
    for mgr in "${managers[@]}"; do
        log_message "Info:  ✅ Package manager workflow start: ${mgr}"

        # list_packages
        timestamp="$(date +%T)"
        list_packages "${mgr}" 2>&1 || true
        record_test_action "Package manager (${mgr}) list packages"
        check_audit_log "T1072_Software_Deployment_Tools" "${timestamp}"
        tested_count=$((tested_count + 1))

        # update_packages
        timestamp="$(date +%T)"
        update_packages "${mgr}" 2>&1 || true
        record_test_action "Package manager (${mgr}) update packages"
        check_audit_log "T1072_Software_Deployment_Tools" "${timestamp}"
        tested_count=$((tested_count + 1))

        # list_packages (post-update)
        timestamp="$(date +%T)"
        list_packages "${mgr}" 2>&1 || true
        record_test_action "Package manager (${mgr}) list packages (post-update)"
        check_audit_log "T1072_Software_Deployment_Tools" "${timestamp}"
        tested_count=$((tested_count + 1))

        # cleanup_package_manager
        timestamp="$(date +%T)"
        cleanup_package_manager "${mgr}" 2>&1 || true
        record_test_action "Package manager (${mgr}) cleanup cache/history"
        check_audit_log "T1072_Software_Deployment_Tools" "${timestamp}"
        tested_count=$((tested_count + 1))

        # list_packages (post-cleanup)
        timestamp="$(date +%T)"
        list_packages "${mgr}" 2>&1 || true
        record_test_action "Package manager (${mgr}) list packages (post-cleanup)"
        check_audit_log "T1072_Software_Deployment_Tools" "${timestamp}"
        tested_count=$((tested_count + 1))

        # install_packages (skippable via --dry-run-package-tests)
        if [[ "${DRY_RUN_PACKAGE_TESTS}" == "true" ]]; then
            log_message "Info:  ✅ DRY RUN (packages): Skipping installs for ${mgr}"
        else
            timestamp="$(date +%T)"
            install_packages "${mgr}" "${pkgs[@]}" 2>&1 || true
            record_test_action "Package manager (${mgr}) install packages: ${pkgs[*]}"
            check_audit_log "T1072_Software_Deployment_Tools" "${timestamp}"
            tested_count=$((tested_count + 1))
        fi

        log_message "Info:  ✅ Package manager workflow end: ${mgr}"
    done

    REPORT[package_manager_workflow_tests]=$((${REPORT[package_manager_workflow_tests]:-0} + tested_count))
    log_message "Info:  ✅ Package manager workflow testing complete (${tested_count} actions)"
}

# Function to test configuration file modifications with extensive file types
test_config_file_modifications_extended() {
    local test_count
    test_count=0

    local backup_count
    backup_count=0

    local restore_count
    restore_count=0

    local timestamp
    local config_file
    local backup_file

    local -a config_files
    config_files=()

    local -a backup_files
    backup_files=()

    local test_marker
    test_marker="# this is an auditd test"

    local max_files
    max_files=1500

    declare -A seen_files
    declare -A extension_counts

    log_message "Info:  ✅ === Testing Configuration File Modifications (Extended Types) ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test configuration file modifications"
        return 0
    fi

    # Comprehensive list of configuration file extensions
    local -a config_extensions=(
        # Classic config files
        "*.conf"   # Generic configuration
        "*.conf.*" # Versioned configs (e.g., .conf.bak)
        "*.cnf"    # MySQL/MariaDB style
        "*.cfg"    # Generic configuration
        "*.config" # .NET/generic config
        "*.cf"     # Configuration file
        "*.defs"

        # macOS/Apple
        "*.plist" # Property list files (macOS)

        # Data serialization formats used for config
        "*.ini"  # INI configuration files
        "*.yaml" # YAML configuration
        "*.yml"  # YAML configuration (short)
        "*.json" # JSON configuration
        "*.toml" # TOML configuration
        "*.xml"  # XML configuration

        # Programming language specific
        "*.properties" # Java properties
        "*.props"      # Properties files
        "*.env"        # Environment configuration
        "*.env.*"      # Environment variants (.env.local)
        ".env"         # Dotenv files
        "*.rb"         # Ruby config files
        "*.py"         # Python config files
        "*.js"         # JavaScript config files
        "*.php"        # PHP config files

        # Shell/Runtime configs
        "*.rc"      # Runtime configuration (.bashrc)
        "*.profile" # Shell profiles
        "*rc"       # Files ending in rc (vimrc)

        # System specific
        "*.rules"    # Rules files (audit.rules, iptables)
        "*.policy"   # Policy files (SELinux, AppArmor)
        "*.preset"   # Systemd presets
        "*.override" # Override configs

        # Systemd specific
        "*.service" # Systemd service files
        "*.socket"  # Systemd socket files
        "*.timer"   # Systemd timer files
        "*.mount"   # Systemd mount files
        "*.target"  # Systemd target files

        # Network configuration
        "*.netdev"       # Systemd network device
        "*.network"      # Systemd network
        "*.link"         # Systemd link files
        "*.nmconnection" # NetworkManager connections

        # Package management
        "*.list" # APT source lists
        "*.repo" # YUM/DNF repository files

        # Web server configs
        "*.htaccess" # Apache config
        "*.nginx"    # Nginx configs
        "*.vhost"    # Virtual host configs

        # Application specific
        "*.settings" # Settings files
        "*.prefs"    # Preferences
        "*.options"  # Options files
        "*.tfvars"   # Terraform variables
        "*.hcl"      # HashiCorp Configuration Language
    )

    # Define search paths with proper leading /
    local -a search_paths=(
        "/etc"
        "/etc/systemd/system"
        "/etc/systemd/user"
        "/etc/NetworkManager"
        "/etc/apache2"
        "/etc/nginx"
        "/etc/mysql"
        "/etc/postgresql"
        "/etc/ssh"
        "/etc/ssl"
        "/etc/pam.d"
        "/etc/security"
        "/etc/audit"
        "/etc/rsyslog.d"
        "/etc/logrotate.d"
        "/etc/cron.d"
        "/etc/sudoers.d"
        "/etc/modprobe.d"
        "/etc/sysctl.d"
        "/etc/udev/rules.d"
        "/etc/polkit-1"
        "/etc/dbus-1"
        "/etc/X11"
        "/usr/local/etc"
        "/opt/*/etc"
        "${HOME}"
        "${HOME}/.config"
        "${HOME}/.local/share"
    )

    # Special files without extensions (using absolute paths)
    local -a special_configs=(
        "/etc/passwd"
        "/etc/shadow"
        "/etc/group"
        "/etc/gshadow"
        "/etc/fstab"
        "/etc/crypttab"
        "/etc/hosts"
        "/etc/hostname"
        "/etc/resolv.conf"
        "/etc/nsswitch.conf"
        "/etc/sudoers"
        "/etc/exports"
        "/etc/aliases"
        "/etc/crontab"
        "/etc/inittab"
        "/etc/motd"
        "/etc/issue"
        "/etc/os-release"
        "/etc/environment"
        "/etc/locale.gen"
        "/etc/vconsole.conf"
        "/etc/machine-id"
        "/etc/shells"
        "/etc/protocols"
        "/etc/services"
        "/etc/ethers"
        "/etc/networks"
        "/etc/hosts.allow"
        "/etc/hosts.deny"
        "/etc/securetty"
        "/etc/login.defs"
        "/etc/adduser.conf"
        "/etc/deluser.conf"
        "/etc/subuid"
        "/etc/subgid"
        "${HOME}/.bashrc"
        "${HOME}/.bash_profile"
        "${HOME}/.profile"
        "${HOME}/.zshrc"
        "${HOME}/.vimrc"
        "${HOME}/.emacs"
        "${HOME}/.gitconfig"
        "${HOME}/.ssh/config"
        "${HOME}/.ssh/known_hosts"
        "${HOME}/.ssh/authorized_keys"
    )

    log_message "Info:  ✅ Searching for configuration files with extended patterns..."

    # First add special config files without extensions
    for config_file in "${special_configs[@]}"; do
        if [[ -f "${config_file}" ]] && [[ -r "${config_file}" ]]; then
            config_files+=("${config_file}")
            if [[ ${#config_files[@]} -ge ${max_files} ]]; then
                break
            fi
        fi
    done

    # Build find pattern for all extensions
    local find_pattern=""
    for ext in "${config_extensions[@]}"; do
        if [[ -z "${find_pattern}" ]]; then
            find_pattern="-name ${ext}"
        else
            find_pattern="${find_pattern} -o -name ${ext}"
        fi
    done

    # Search each path individually (safer than eval)
    for search_path in "${search_paths[@]}"; do
        [[ -d "${search_path}" ]] || continue

        # Use a simpler approach for each extension
        for ext in "conf" "cfg" "cnf" "config" "ini" "yaml" "yml" "json" "toml" "xml"; do
            if [[ ${#config_files[@]} -ge ${max_files} ]]; then
                break 2
            fi

            # Find files with this extension (avoiding head in pipeline)
            while IFS= read -r config_file; do
                if [[ ${#config_files[@]} -ge ${max_files} ]]; then
                    break
                fi
                if [[ -f "${config_file}" ]] && [[ -r "${config_file}" ]]; then
                    config_files+=("${config_file}")
                fi
            done < <(find "${search_path}" -maxdepth 2 -name "*.${ext}" -type f 2>&1 || true)
        done
    done

    # Alternative: Use a simpler, safer approach for common extensions
    for search_path in "${search_paths[@]}"; do
        [[ -d "${search_path}" ]] || continue

        # Search for each extension type
        for ext in "conf" "cfg" "cnf" "config" "ini" "yaml" "yml" "json" "toml" "xml" "plist"; do
            if [[ ${#config_files[@]} -ge ${max_files} ]]; then
                break 2
            fi

            # Find files with this extension
            while IFS= read -r config_file; do
                if [[ ${#config_files[@]} -ge ${max_files} ]]; then
                    break
                fi
                if [[ -f "${config_file}" ]] && [[ -r "${config_file}" ]]; then
                    config_files+=("${config_file}")
                fi
            done < <(find "${search_path}" -maxdepth 2 -name "*.${ext}" -type f 2> /dev/null | head -10)
        done
    done

    # Remove duplicates
    local -a unique_config_files=()
    local seen_file

    for config_file in "${config_files[@]}"; do
        if [[ -z "${seen_files[${config_file}]:-}" ]]; then # Fixed: Added :- to handle undefined keys
            seen_files["${config_file}"]=1
            unique_config_files+=("${config_file}")
        fi
    done
    config_files=("${unique_config_files[@]}")

    log_message "Info:  ✅ Found ${#config_files[@]} unique configuration files"

    # Group files by extension for reporting
    declare -A extension_counts
    for config_file in "${config_files[@]}"; do
        local extension="${config_file##*.}"
        if [[ "${config_file}" == *.* ]]; then
            extension_counts["${extension}"]=$((${extension_counts["${extension}"]:-0} + 1))
        else
            extension_counts["no_ext"]=$((${extension_counts["no_ext"]:-0} + 1))
        fi
    done

    # Report file types found
    log_message "Info:  ✅ --- Configuration File Types Found ---"
    for ext in "${!extension_counts[@]}"; do
        log_message "  .${ext}: ${extension_counts[${ext}]} files"
    done | sort

    # Show sample of files found
    log_message "Info:  ✅ --- Sample Configuration Files Found ---"
    for config_file in "${config_files[@]:0:10}"; do
        log_message "  ${config_file}"
    done

    # Test operations on a sample of files
    log_message "Info:  ✅ --- Testing File Operations ---"
    local test_sample=20 # Test only first 20 files

    for config_file in "${config_files[@]:0:${test_sample}}"; do
        # Skip critical files we shouldn't modify
        case "${config_file}" in
            /etc/passwd | /etc/shadow | /etc/gshadow | /etc/sudoers | /etc/fstab | /etc/hosts | /etc/hostname | /etc/crypttab | /etc/issue | */ssh*key*)
                log_message "Warning: ⚠️  Skipping critical file: ${config_file}"
                continue
                ;;
        esac

        timestamp="$(date +%T)"

        # Test READ
        log_message "Info:  ✅ Testing READ: ${config_file}"
        head -1 "${config_file}" 2>&1 || true
        check_audit_log_for_file "${config_file}" "${timestamp}"

        cat "${config_file}" 2>&1 || true
        check_audit_log_for_file "${config_file}" "${timestamp}"

        tail "${config_file}" 2>&1 || true
        check_audit_log_for_file "${config_file}" "${timestamp}"

        # Test WRITE (only if writable and safe)
        if [[ -w "${config_file}" ]] && [[ "${config_file}" != *".key" ]] && [[ "${config_file}" != *".pem" ]]; then
            backup_file="${config_file}.audittest.${$}"

            # Backup
            if cp -f -p -v "${config_file}" "${backup_file}" 2> /dev/null; then
                backup_files+=("${backup_file}")
                backup_count=$((backup_count + 1))

                # Modify
                timestamp="$(date +%T)"
                if printf "\n%s\n" "${test_marker}" >> "${config_file}" 2> /dev/null; then
                    test_count=$((test_count + 1))
                    log_message "Testing WRITE: ${config_file}"
                    check_audit_log_for_file "${config_file}" "${timestamp}"
                fi

                # Restore
                cp -f -p -v "${backup_file}" "${config_file}" 2> /dev/null && restore_count=$((restore_count + 1))
                rm -f -v "${backup_file}" 2> /dev/null
            fi
        fi
    done

    # Search for audit events using absolute paths
    log_message "Info:  ✅ --- Checking Audit Logs for Config Files ---"
    if check_command "ausearch"; then
        # Search for /etc/ modifications
        log_message "Info:  ✅ Recent /etc/ access:"
        ausearch -f /etc/ --start recent 2> /dev/null | head -10 | tee -a "${LOG_FILE}" 2>&1 || true

        # Search for specific config extensions
        for ext in "conf" "cfg" "cnf" "yaml" "json" "config"; do
            log_message "Info:  ✅ Searching for .${ext} file access:"
            ausearch --start recent 2> /dev/null | grep "\.${ext}" | head -5 | tee -a "${LOG_FILE}" 2>&1 || true
        done
    fi

    # Summary
    log_message "Info:  ✅ ==============================================================================="
    log_message "Info:  ✅ Extended Configuration File Test Summary:"
    log_message "Info:  ✅   Search Paths:          ${#search_paths[@]}"
    log_message "Info:  ✅   Total Files Found:     ${#config_files[@]}"
    log_message "Info:  ✅   File Types Found:      ${#extension_counts[@]}"
    log_message "Info:  ✅   Files Tested:          ${test_sample}"
    log_message "Info:  ✅   Files Modified:        ${test_count}"
    log_message "Info:  ✅   Files Backed Up:       ${backup_count}"
    log_message "Info:  ✅   Files Restored:        ${restore_count}"
    log_message "==============================================================================="

    # Update report
    REPORT[config_files_found]="${#config_files[@]}"
    REPORT[config_files_tested]="${test_sample}"
    REPORT[config_files_modified]="${test_count}"
}

# ==============================================================================
# PROCESS BEHAVIOR TESTS
# ==============================================================================

# Summarize prerequisites for process tests
check_process_test_prereqs() {
    log_message "Info:  ✅ -------------------------------------------------------------------------------"
    log_message "Info:  ✅ PROCESS TEST PREREQUISITES SUMMARY"
    log_message "Info:  ✅ -------------------------------------------------------------------------------"

    # Injection (gdb)
    if check_command "gdb"; then
        log_message "Info:  ✅ gdb: available (process injection test possible)"
    else
        log_message "Warning: ⚠️  gdb: NOT found; injection test will be skipped"
    fi

    # Memory dump (gcore or /proc/<pid>/mem on Linux)
    if check_command "gcore"; then
        log_message "Info:  ✅ gcore: available (memory dump via gcore possible)"
    else
        if [[ "${PLATFORM}" == "Linux" ]]; then
            log_message "Info:  ✅ gcore: NOT found; will fallback to /proc/<pid>/mem (Linux only)"
        else
            log_message "Warning: ⚠️  gcore: NOT found and non-Linux platform; memory dump test likely skipped"
        fi
    fi

    # Priority manipulation
    if check_command "nice"; then
        log_message "Info:  ✅ nice: available"
    else
        log_message "Warning: ⚠️  nice: NOT found; 'nice' subtest skipped"
    fi
    if check_command "renice"; then
        log_message "Info:  ✅ renice: available"
    else
        log_message "Warning: ⚠️  renice: NOT found; 'renice' subtest skipped"
    fi
    if check_command "ionice"; then
        log_message "Info:  ✅ ionice: available"
    else
        log_message "Info:  ✅ ionice: NOT available; IO priority subtest skipped"
    fi
}

# Test for process injection attempts (e.g., ptrace via gdb attach)
test_process_injection() {
    local timestamp
    local target_pid
    local test_count 
    test_count=0

    log_message "Info:  ✅ === Testing Process Injection Attempts (ptrace) ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would attempt gdb attach/detach to a benign process"
        return 0
    fi

    # Start a short-lived benign process to attach to
    sleep 5 &
    target_pid=$!

    timestamp="$(date +%T)"
    record_test_action "[root] Attempt ptrace attach/detach using gdb to PID ${target_pid}"

    if check_command "gdb"; then
        # Use batch mode to avoid interactive prompts
        gdb -q -batch -ex "attach ${target_pid}" -ex "detach" -ex "quit" 2>&1 || true
        check_audit_log "T1055_Process_Injection" "${timestamp}"
        test_count=$((test_count + 1))
    else
        log_message "Warning: ⚠️  gdb not found; skipping ptrace attach test"
    fi

    # Ensure the target process is cleaned up
    kill -TERM "${target_pid}" 2>&1 || true
    wait "${target_pid}" 2>&1 || true

    # Update report counters
    REPORT[process_injection_tests]=$((${REPORT[process_injection_tests]:-0} + test_count))
    REPORT[process_tests_total]=$((${REPORT[process_tests_total]:-0} + test_count))

    log_message "Info:  ✅ Completed ${test_count} process injection tests"
}

# Test for memory dumping attempts (e.g., gcore or reading /proc/<pid>/mem)
test_memory_dump_attempts() {
    local timestamp
    local target_pid
    local core_out

    local test_count
    test_count=0

    log_message "Info:  ✅ === Testing Memory Dump Attempts ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would attempt to dump process memory using gcore or /proc/<pid>/mem"
        return 0
    fi

    # Start a short-lived benign process to target
    sleep 5 &
    target_pid=$!

    if check_command "gcore"; then
        timestamp="$(date +%T)"
        record_test_action "[root] Attempt memory dump with gcore for PID ${target_pid}"
        core_out="$(create_temp_file "gcore")"
        gcore -o "${core_out}" "${target_pid}" 2>&1 || true
        check_audit_log "T1003_Credential_Dumping" "${timestamp}"
        test_count=$((test_count + 1))
        rm -f -v "${core_out}"* 2>&1 || true
    else
        # Fallback: attempt to touch /proc/<pid>/mem (Linux only)
        if [[ "${PLATFORM}" == "Linux" ]]; then
            timestamp="$(date +%T)"
            record_test_action "[root] Attempt read from /proc/${target_pid}/mem"
            dd if="/proc/${target_pid}/mem" of=/dev/null bs=1 count=0 status=none 2>&1 || true
            check_audit_log "T1003_Credential_Dumping" "${timestamp}"
            test_count=$((test_count + 1))
        else
            log_message "Info:  ✅ Skipping /proc mem access on non-Linux platform"
        fi
    fi

    # Cleanup
    kill -TERM "${target_pid}" 2>&1 || true
    wait "${target_pid}" 2>&1 || true

    # Update report counters
    REPORT[process_memdump_tests]=$((${REPORT[process_memdump_tests]:-0} + test_count))
    REPORT[process_tests_total]=$((${REPORT[process_tests_total]:-0} + test_count))

    log_message "Info:  ✅ Completed ${test_count} memory dump tests"
}

# Test for process suspension and resumption (SIGSTOP/SIGCONT)
test_process_signals() {
    local timestamp
    local target_pid

    local test_count
    test_count=0

    log_message "Info:  ✅ === Testing Process Signals (SIGSTOP/SIGCONT) ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would send SIGSTOP and SIGCONT to a benign process"
        return 0
    fi

    sleep 8 &
    target_pid=$!

    timestamp="$(date +%T)"
    record_test_action "[root] Send SIGSTOP to PID ${target_pid}"
    kill -STOP "${target_pid}" 2>&1 || true
    check_audit_log "T1057_Process_Signals" "${timestamp}"
    test_count=$((test_count + 1))

    timestamp="$(date +%T)"
    record_test_action "[root] Send SIGCONT to PID ${target_pid}"
    kill -CONT "${target_pid}" 2>&1 || true
    check_audit_log "T1057_Process_Signals" "${timestamp}"
    test_count=$((test_count + 1))

    # Cleanup
    kill -TERM "${target_pid}" 2>&1 || true
    wait "${target_pid}" 2>&1 || true

    # Update report counters
    REPORT[process_signal_tests]=$((${REPORT[process_signal_tests]:-0} + test_count))
    REPORT[process_tests_total]=$((${REPORT[process_tests_total]:-0} + test_count))

    log_message "Info:  ✅ Completed ${test_count} signal manipulation tests"
}

# Test for process priority manipulation (nice, renice, ionice)
test_process_priority_manipulation() {
    local timestamp
    local target_pid

    local test_count
    test_count=0

    log_message "Info:  ✅ === Testing Process Priority Manipulation (nice/renice/ionice) ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would adjust process priority with nice/renice/ionice"
        return 0
    fi

    sleep 10 &
    target_pid=$!

    if check_command "nice"; then
        timestamp="$(date +%T)"
        record_test_action "[root] Execute with adjusted priority via nice"
        nice -n 5 true 2>&1 || true
        check_audit_log "T1057_Process_Priority" "${timestamp}"
        test_count=$((test_count + 1))
    fi

    if check_command "renice"; then
        timestamp="$(date +%T)"
        record_test_action "[root] Adjust priority via renice for PID ${target_pid}"
        renice +10 -p "${target_pid}" 2>&1 || true
        check_audit_log "T1057_Process_Priority" "${timestamp}"
        test_count=$((test_count + 1))
    fi

    if check_command "ionice"; then
        timestamp="$(date +%T)"
        record_test_action "[root] Adjust IO priority via ionice for PID ${target_pid}"
        ionice -c2 -n7 -p "${target_pid}" 2>&1 || true
        check_audit_log "T1057_Process_Priority" "${timestamp}"
        test_count=$((test_count + 1))
    else
        log_message "Info:  ✅ ionice not available; skipping IO priority test"
    fi

    # Cleanup
    kill -TERM "${target_pid}" 2>&1 || true
    wait "${target_pid}" 2>&1 || true

    # Update report counters
    REPORT[process_priority_tests]=$((${REPORT[process_priority_tests]:-0} + test_count))
    REPORT[process_tests_total]=$((${REPORT[process_tests_total]:-0} + test_count))

    log_message "Info:  ✅ Completed ${test_count} process priority tests"
}

# ==============================================================================
# FILE SYSTEM / CREDENTIAL / TIMING TESTS (SEPARATE FUNCTIONS)
# ==============================================================================

# File System Tests
test_hard_link_creation_deletion() {
    local test_count
    test_count=0

    local src dst
    src="$(create_temp_file fs_src)" || return 0

    log_message "Info:  ✅ [FS] Hard link creation/deletion test starting"

    printf "%s\n" "sample" > "${src}" 2>&1 || true
    dst="${src}.hard"
    if command -v "ln" > /dev/null 2>&1; then
        ln "${src}" "${dst}" 2> /dev/null && {
            log_message "Info:  ✅ Created hard link ${dst}"
            test_count=$((test_count + 1))
        } || log_message "Warning: ⚠️  Could not create hard link (permissions/policy)"
        rm -f "${dst}" 2> /dev/null && log_message "Info:  ✅ Deleted hard link ${dst}" 2>&1 || true
    else
        log_message "Error: ❌ ln not available; skipping hard link test"
    fi
    log_message "Info:  ✅ [FS] Hard link test finished"
    REPORT[fs_hardlink_tests]=$((${REPORT[fs_hardlink_tests]:-0} + test_count))
    REPORT[fs_tests_total]=$((${REPORT[fs_tests_total]:-0} + test_count))
}

test_symlink_manipulation() {
    local test_count
    test_count=0

    local src lnk
    src="$(create_temp_file fs_symlink_src)" || return 0

    log_message "Info:  ✅ [FS] Symlink manipulation test starting"

    printf "%s\n" "data" > "${src}" 2>&1 || true
    lnk="${src}.lnk"
    if command -v "ln" > /dev/null 2>&1; then
        ln -s "${src}" "${lnk}" 2> /dev/null && {
            log_message "Info:  ✅ Created symlink ${lnk} -> ${src}"
            test_count=$((test_count + 1))
        } || log_message "Warning: ⚠️  Could not create symlink"
        # Update symlink to point to self (benign manipulation)
        rm -f "${lnk}" 2>&1 || true
        ln -s "${src}" "${lnk}" 2> /dev/null && {
            log_message "Info:  ✅ Re-created symlink ${lnk}"
            test_count=$((test_count + 1))
        } || true
        rm -f "${lnk}" 2>&1 || true
    else
        log_message "Error: ❌ ln not available; skipping symlink test"
    fi
    log_message "Info:  ✅ [FS] Symlink test finished"
    REPORT[fs_symlink_tests]=$((${REPORT[fs_symlink_tests]:-0} + test_count))
    REPORT[fs_tests_total]=$((${REPORT[fs_tests_total]:-0} + test_count))
}

test_file_permission_changes() {
    local test_count
    test_count=0

    local f
    f="$(create_temp_file fs_perm)" || return 0

    log_message "Info:  ✅ [FS] File permission/ownership change test starting"

    if command -v "chmod" > /dev/null 2>&1; then
        chmod 600 "${f}" 2> /dev/null && {
            log_message "Info:  ✅ chmod 600 applied"
            test_count=$((test_count + 1))
        } || true
        chmod 644 "${f}" 2> /dev/null && {
            log_message "Info:  ✅ chmod 644 applied"
            test_count=$((test_count + 1))
        } || true
    fi
    if command -v "chown" > /dev/null 2>&1; then
        if [[ "${EUID}" -eq 0 ]]; then
            chown root "${f}" 2> /dev/null && {
                log_message "Info:  ✅ chown root applied"
                test_count=$((test_count + 1))
            } || true
        else
            log_message "Warning: ⚠️  Not root; skipping chown"
        fi
    fi
    log_message "Info:  ✅ [FS] Permission/ownership test finished"
    REPORT[fs_perm_tests]=$((${REPORT[fs_perm_tests]:-0} + test_count))
    REPORT[fs_tests_total]=$((${REPORT[fs_tests_total]:-0} + test_count))
}

test_extended_attributes_modification() {
    local test_count
    test_count=0

    local f
    f="$(create_temp_file fs_xattr)" || return 0

    log_message "Info:  ✅ [FS] Extended attributes (xattr) modification test starting"

    if command -v "setfattr" > /dev/null 2>&1; then
        setfattr -n user.test -v "abc" "${f}" 2> /dev/null && {
            log_message "Info:  ✅ setfattr user.test=abc"
            test_count=$((test_count + 1))
        } || log_message "Warning: ⚠️  setfattr failed or not permitted"
        getfattr -d "${f}" 2> /dev/null | sed 's/^/      /' | tee -a "${LOG_FILE}" > /dev/null || true
        setfattr -x user.test "${f}" 2>&1 || true
    elif command -v "xattr" > /dev/null 2>&1; then
        xattr -w user.test abc "${f}" 2> /dev/null && {
            log_message "Info:  ✅ xattr user.test=abc"
            test_count=$((test_count + 1))
        } || log_message "Warning: ⚠️  xattr set failed"
        xattr -l "${f}" 2> /dev/null | sed 's/^/      /' | tee -a "${LOG_FILE}" > /dev/null || true
        xattr -d user.test "${f}" 2>&1 || true
    else
        log_message "Error: ❌ No xattr tool (setfattr/xattr); skipping"
    fi
    log_message "Info:  ✅ [FS] xattr test finished"
    REPORT[fs_xattr_tests]=$((${REPORT[fs_xattr_tests]:-0} + test_count))
    REPORT[fs_tests_total]=$((${REPORT[fs_tests_total]:-0} + test_count))
}

test_file_truncation() {
    local test_count
    test_count=0

    local f
    f="$(create_temp_file fs_trunc)" || return 0

    log_message "Info:  ✅ [FS] File truncation test starting"

    dd if=/dev/urandom of="${f}" bs=1k count=10 2> /dev/null || printf "%s\n" "data" > "${f}"
    : > "${f}" 2> /dev/null && {
        log_message "Info:  ✅ Truncated file ${f}"
        test_count=$((test_count + 1))
    } || log_message "Warning: ⚠️  Could not truncate file"
    log_message "Info:  ✅ [FS] Truncation test finished"
    REPORT[fs_trunc_tests]=$((${REPORT[fs_trunc_tests]:-0} + test_count))
    REPORT[fs_tests_total]=$((${REPORT[fs_tests_total]:-0} + test_count))
}

# Credential Tests
test_password_hash_access() {
    local test_count
    test_count=0

    local target

    log_message "Info:  ✅ [CREDS] Password hash access test starting"

    if [[ "${PLATFORM}" == "Linux" ]]; then
        target="/etc/shadow"
    else
        target="/etc/master.passwd"
    fi
    if [[ -r "${target}" ]]; then
        log_message "Warning: ⚠️  ${target} readable (unexpected on hardened systems)"
    else
        # Attempt read to trigger audit
        cat "${target}" > /dev/null 2>&1 || {
            log_message "Info:  ✅ Read attempt blocked for ${target}"
            test_count=$((test_count + 1))
        }
    fi
    log_message "Info:  ✅ [CREDS] Password hash access test finished"
    REPORT[cred_shadow_tests]=$((${REPORT[cred_shadow_tests]:-0} + test_count))
    REPORT[cred_tests_total]=$((${REPORT[cred_tests_total]:-0} + test_count))
}

test_credential_dumping_attempts() {
    local test_count
    test_count=0

    log_message "Info:  ✅ [CREDS] Credential dumping (memory scraping) simulation starting"

    # Safe simulation: enumerate own process maps where supported
    if [[ -r "/proc/$$/maps" ]]; then
        head -n 5 "/proc/$$/maps" 2> /dev/null | sed 's/^/      /' | tee -a "${LOG_FILE}" > /dev/null && test_count=$((test_count + 1)) || true
    else
        log_message "Info:  ✅ /proc maps not available; skipping detailed simulation"
    fi
    log_message "Info:  ✅ [CREDS] Credential dumping simulation finished"
    REPORT[cred_dump_tests]=$((${REPORT[cred_dump_tests]:-0} + test_count))
    REPORT[cred_tests_total]=$((${REPORT[cred_tests_total]:-0} + test_count))
}

test_kerberos_ticket_access() {
    local test_count
    test_count=0

    log_message "Info:  ✅ [CREDS] Kerberos ticket access test starting"

    if command -v "klist" > /dev/null 2>&1; then
        klist 2>&1 | sed 's/^/      /' | tee -a "${LOG_FILE}" > /dev/null && test_count=$((test_count + 1)) || true
    else
        log_message "Warning: ⚠️  klist not available; skipping"
    fi
    log_message "Info:  ✅ [CREDS] Kerberos ticket access test finished"
    REPORT[cred_kerb_tests]=$((${REPORT[cred_kerb_tests]:-0} + test_count))
    REPORT[cred_tests_total]=$((${REPORT[cred_tests_total]:-0} + test_count))
}

test_sudo_token_manipulation() {
    local test_count
    test_count=0

    log_message "Info:  ✅ [CREDS] Sudo token manipulation audit simulation starting"

    if command -v "sudo" > /dev/null 2>&1; then
        sudo -n -l > /dev/null 2>&1 || {
            log_message "Info:  ✅ sudo -n -l requires auth or is blocked (expected)"
            test_count=$((test_count + 1))
        }
    else
        log_message "Warning: ⚠️  sudo not available; skipping"
    fi
    log_message "Info:  ✅ [CREDS] Sudo token manipulation simulation finished"
    REPORT[cred_sudo_tests]=$((${REPORT[cred_sudo_tests]:-0} + test_count))
    REPORT[cred_tests_total]=$((${REPORT[cred_tests_total]:-0} + test_count))
}

# Timing Tests
test_system_time_modification() {
    local test_count
    test_count=0

    log_message "Info:  ✅ [TIME] System time modification check starting"

    # Do not modify time; just attempt a harmless read and log capability
    date '+%F %T %z' 2> /dev/null | sed 's/^/      /' | tee -a "${LOG_FILE}" > /dev/null && test_count=$((test_count + 1)) || true
    if command -v "timedatectl" > /dev/null 2>&1; then
        timedatectl status 2> /dev/null | sed 's/^/      /' | tee -a "${LOG_FILE}" > /dev/null && test_count=$((test_count + 1)) || true
    fi
    log_message "Info:  ✅ [TIME] System time modification check finished"
    REPORT[time_clock_tests]=$((${REPORT[time_clock_tests]:-0} + test_count))
    REPORT[time_tests_total]=$((${REPORT[time_tests_total]:-0} + test_count))
}

test_scheduled_job_manipulation() {
    local test_count
    test_count=0

    # Use integrated cron job approach similar to cron_audit_test.sh
    local AUDIT_KEY_CRON
    AUDIT_KEY_CRON="T1053.003_Scheduled_Task_Job_Cron"

    local HELPER_PATH
    HELPER_PATH="/usr/local/bin/tree_audit.sh"

    local CRON_D_FILE
    CRON_D_FILE="/etc/cron.d/tree_audit_jobs"

    local MINUTE_INITIAL
    MINUTE_INITIAL=7

    local MINUTE_UPDATED
    MINUTE_UPDATED=11

    log_message "Info:  ✅ [TIME] Scheduled job (cron/at) manipulation simulation starting"

    # Helper: determine sudo
    local SUDO=""
    if check_command "sudo" && [[ "${EUID}" -ne 0 ]]; then
        SUDO="sudo"
    fi

    # Install helper script if possible
    if [[ -w "/usr/local/bin" ]] || [[ -n "${SUDO}" ]]; then
        local helper_content
        helper_content=$(
            cat << 'EOS'
#!/usr/bin/env bash
set -o errexit
set -o nounset
set -o pipefail
IFS=$'\n\t'
TS=$(date -u +"%Y%m%dT%H%M%SZ")
OUT="/tmp/tree_${TS}.log"
if command -v "tree" >/dev/null 2>&1; then
  timeout 60 tree -L 2 -n -x -a / >"${OUT}" 2>&1 || true
else
  timeout 60 find / -maxdepth 2 -xdev -print >"${OUT}" 2>&1 || true
fi
exit 0
EOS
        )
        if [[ "${DRY_RUN}" == "true" ]]; then
            log_message "Info:  ✅ DRY RUN: Would write ${HELPER_PATH} and chmod +x"
        else
            printf "%s" "${helper_content}" | ${SUDO} tee "${HELPER_PATH}" > /dev/null || true
            ${SUDO} chmod 0755 "${HELPER_PATH}" 2>&1 || true
        fi
    else
        log_message "Warning: ⚠️  No permission to install helper; will only simulate"
    fi

    # Build cron.d content
    local cron_content
    cron_content="# Managed by test_auditd_rules.sh\n"
    cron_content+="# ${AUDIT_KEY_CRON}\n"
    cron_content+="${MINUTE_INITIAL} * * * * root ${HELPER_PATH} # hourly ${AUDIT_KEY_CRON}\n"
    cron_content+="${MINUTE_INITIAL} 0 * * * root ${HELPER_PATH} # daily ${AUDIT_KEY_CRON}\n"
    cron_content+="${MINUTE_INITIAL} 0 * * 0 root ${HELPER_PATH} # weekly ${AUDIT_KEY_CRON}\n"
    cron_content+="${MINUTE_INITIAL} 0 1 * * root ${HELPER_PATH} # monthly ${AUDIT_KEY_CRON}\n"

    # Write initial cron.d entries
    log_message "Info:  ✅ Writing /etc/cron.d entries to ${CRON_D_FILE} (minute=${MINUTE_INITIAL})"
    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would write ${CRON_D_FILE}"
    else
        printf "%b" "${cron_content}" | ${SUDO} tee "${CRON_D_FILE}" > /dev/null || true
    fi

    # Trigger helper once to simulate cron execution
    log_message "Info:  ✅ Triggering helper ${HELPER_PATH}"
    if [[ "${DRY_RUN}" != "true" ]]; then
        "${HELPER_PATH}" 2>&1 || true
    fi
    test_count=$((test_count + 1))

    # Check for audit key presence
    log_message "Info:  ✅ Checking audit logs for key ${AUDIT_KEY_CRON}"
    if [[ -f "/var/log/audit/audit.log" ]]; then
        if grep -F "${AUDIT_KEY_CRON}" "/var/log/audit/audit.log" > /dev/null 2>&1; then
            log_message "Info:  ✅ FOUND in /var/log/audit/audit.log: ${AUDIT_KEY_CRON}"
        fi
    fi
    if command -v "journalctl" > /dev/null 2>&1; then
        if journalctl -q -o short-iso 2> /dev/null | grep -F "${AUDIT_KEY_CRON}" > /dev/null 2>&1; then
            log_message "Info:  ✅ FOUND in journalctl: ${AUDIT_KEY_CRON}"
        fi
    fi

    # Update schedule to minute 11 and write again
    log_message "Info:  ✅ Updating cron schedule to minute ${MINUTE_UPDATED}"
    cron_content="# Managed by test_auditd_rules.sh\n"
    cron_content+="# ${AUDIT_KEY_CRON}\n"
    cron_content+="${MINUTE_UPDATED} * * * * root ${HELPER_PATH} # hourly ${AUDIT_KEY_CRON}\n"
    cron_content+="${MINUTE_UPDATED} 0 * * * root ${HELPER_PATH} # daily ${AUDIT_KEY_CRON}\n"
    cron_content+="${MINUTE_UPDATED} 0 * * 0 root ${HELPER_PATH} # weekly ${AUDIT_KEY_CRON}\n"
    cron_content+="${MINUTE_UPDATED} 0 1 * * root ${HELPER_PATH} # monthly ${AUDIT_KEY_CRON}\n"
    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would write ${CRON_D_FILE}"
    else
        printf "%b" "${cron_content}" | ${SUDO} tee "${CRON_D_FILE}" > /dev/null || true
    fi

    # Trigger helper again
    log_message "Info:  ✅ Triggering helper ${HELPER_PATH}"
    if [[ "${DRY_RUN}" != "true" ]]; then
        "${HELPER_PATH}" 2>&1 || true
    fi
    test_count=$((test_count + 1))

    # Cleanup cron.d file
    log_message "Info:  ✅ Cleaning up cron.d entries"
    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would remove ${CRON_D_FILE}"
    else
        ${SUDO} rm -f -v "${CRON_D_FILE}" 2>&1 || true
    fi

    log_message "Info:  ✅ [TIME] Scheduled job manipulation simulation finished"
    REPORT[time_schedule_tests]=$((${REPORT[time_schedule_tests]:-0} + test_count))
    REPORT[time_tests_total]=$((${REPORT[time_tests_total]:-0} + test_count))
}

test_service_restart_timing() {
    local test_count
    test_count=0

    log_message "Info:  ✅ [TIME] Service restart timing audit simulation starting"

    if command -v "systemctl" > /dev/null 2>&1; then
        log_message "Info:  ✅ Would restart a benign service for timing audit (skipped by default)"
        test_count=$((test_count + 1))
    else
        log_message "Info:  ✅ systemctl not available or non-Linux; skipping"
    fi
    log_message "Info:  ✅ [TIME] Service restart timing simulation finished"
    REPORT[time_service_tests]=$((${REPORT[time_service_tests]:-0} + test_count))
    REPORT[time_tests_total]=$((${REPORT[time_tests_total]:-0} + test_count))
}

# Non-destructive test suites

test_auditctl_lifecycle_safe() {
    log_message "Info:  ✅ [AUDITCTL] Lifecycle read-only checks starting"

    if [[ "${PLATFORM}" != "Linux" ]] || ! check_command auditctl; then
        log_message "Info:  ✅ auditctl not available or non-Linux; skipping"
        REPORT[skipped_total]=$((${REPORT[skipped_total]:-0} + 1))
        return 0
    fi

    record_test_action "auditctl status and list"
    auditctl -s 2>&1 || true
    auditctl -l 2>&1 || true
    log_message "Info:  ✅ [AUDITCTL] Completed"
}

test_systemd_unit_safe_verification() {
    log_message "Info:  ✅ [SYSTEMD] Unit safe verification starting"

    if ! check_command systemctl; then
        log_message "Info:  ✅ systemctl not available; skipping"
        REPORT[skipped_total]=$((${REPORT[skipped_total]:-0} + 1))
        return 0
    fi

    record_test_action "systemd list-unit-files and cat ssh.service (if present)"
    systemctl list-unit-files --no-legend --no-pager 2>&1 || true
    systemctl cat ssh.service 2>&1 || true
    log_message "Info:  ✅ [SYSTEMD] Completed"
}

test_boot_artifacts_readonly() {
    log_message "Info:  ✅ [BOOT] Read-only artifact checks starting"

    local paths=(
        "/etc/default/grub"
        "/boot/grub/grub.cfg"
        "/boot/grub2/grub.cfg"
        "/boot/efi/EFI"
    )
    local p 
    local ts

    for p in "${paths[@]}"; do
        if [[ -r "${p}" ]]; then
            ts="$(date +%T)"
            record_test_action "read ${p}"
            head -n 1 "${p}" 2>&1 || true
            check_audit_log_for_file "${p}" "${ts}"
        else
            log_message "Info:  ✅ ${p} not present/readable; skipping"
        fi
    done
    log_message "Info:  ✅ [BOOT] Completed"
}

test_integrity_checks_tempdir() {
    local f1
    f1="$(create_temp_file integ1)"

    local f2
    f2="$(create_temp_file integ2)"

    local ts

    log_message "Info:  ✅ [INTEGRITY] Checks in TEMP_DIR starting"

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would create files and compute hashes in ${TEMP_DIR}"
        return 0
    fi
    printf "alpha\n" > "${f1}"
    printf "beta\n" > "${f2}"
    ts="$(date +%T)"; record_test_action "sha512sum on temp files"; sha512sum "${f1}" 2>&1 || true; sha512sum "${f2}" 2>&1 || true; check_audit_log_for_file "${f1}" "${ts}"; check_audit_log_for_file "${f2}" "${ts}"
    printf "gamma\n" >> "${f1}"
    ts="$(date +%T)"; record_test_action "re-hash modified file"; sha512sum "${f1}" 2>&1 || true; check_audit_log_for_file "${f1}" "${ts}"
    log_message "Info:  ✅ [INTEGRITY] Completed (hashes computed)"
}

test_ssh_key_file_touches_tempdir() {
    local sshdir
    sshdir="${TEMP_DIR}/ssh"

    local ak
    ak="${sshdir}/authorized_keys"

    local ts

    log_message "Info:  ✅ [SSH] Key file touches in TEMP_DIR starting"

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would create ${ak}, append and truncate entries"
        return 0
    fi
    mkdir -p -m 700 "${sshdir}" 2>&1 || true
    : > "${ak}"
    chmod 600 "${ak}" 2>&1 || true
    ts="$(date +%T)"; record_test_action "append ssh authorized_keys entry (TEMP_DIR)"; printf "ssh-ed25519 AAAA... test@host\n" >> "${ak}"; check_audit_log_for_file "${ak}" "${ts}"
    ts="$(date +%T)"; record_test_action "truncate ssh authorized_keys (TEMP_DIR)"; : > "${ak}"; check_audit_log_for_file "${ak}" "${ts}"
    log_message "Info:  ✅ [SSH] Completed"
}

# Run all audit tests
run_audit_tests() {
    local -a test_users
    local user

    log_message "Info:  ✅ ==============================================================================="
    log_message "Info:  ✅ STARTING AUDIT TESTS"
    log_message "Info:  ✅ ==============================================================================="

    if ! confirm_action "Run audit tests?"; then
        log_message "Info:  ✅ Skipping audit tests"
        return 0
    fi

    # Unless only process tests are requested, run the standard pre-process sections
    if [[ "${RUN_ONLY_PROCESS_TESTS}" != "true" ]]; then
        # Show directory structure
        show_directory_structure

        # Test operations in ALL existing directories from root
        test_all_directories

        # Test file operations for different users
        test_users=("root")

        # Add test users only if sudo is available
        if check_command "sudo"; then
            test_users+=("${TEST_USER_502}" "${TEST_USER_1002}")
        else
            log_message "Warning: ⚠️  sudo not available, testing only with root user"
        fi

        for user in "${test_users[@]}"; do
            test_file_operations "${user}"
        done

        # Test with detailed analysis
        test_binary_help_version_with_analysis

        # Test specific binary categories
        test_binary_categories

        # Optional: package manager workflow tests
        if [[ "${INCLUDE_PACKAGE_TESTS}" == "true" ]]; then
            log_message "Info:  ✅ Running package manager workflow tests (flag enabled)"
            test_package_manager_workflows
        else
            log_message "Info:  ✅ Skipping package manager workflow tests (enable with --include-package-tests)"
        fi

        # Test all binaries including Rust and modern tools
        test_all_binaries_including_rust

        test_config_file_modifications_extended

        # Non-destructive suites (guarded)
        if [[ "${RUN_AUDITCTL_TESTS}" == "true" ]]; then
            test_auditctl_lifecycle_safe
        else
            log_message "Info:  ✅ Skipping auditctl lifecycle tests due to flag"
        fi

        if [[ "${RUN_SYSTEMD_SAFE_TESTS}" == "true" ]]; then
            test_systemd_unit_safe_verification
        else
            log_message "Info:  ✅ Skipping systemd unit safe verification due to flag"
        fi

        if [[ "${RUN_BOOT_READ_TESTS}" == "true" ]]; then
            test_boot_artifacts_readonly
        else
            log_message "Info:  ✅ Skipping boot artifacts read-only checks due to flag"
        fi

        if [[ "${RUN_INTEGRITY_TESTS}" == "true" ]]; then
            test_integrity_checks_tempdir
        else
            log_message "Info:  ✅ Skipping integrity checks due to flag"
        fi

        if [[ "${RUN_SSH_TESTS}" == "true" ]]; then
            test_ssh_key_file_touches_tempdir
        else
            log_message "Info:  ✅ Skipping SSH key file touches due to flag"
        fi

        # ------------------------------------------------------------------------------
        # Additional read-only suites (safe, non-destructive)
        # ------------------------------------------------------------------------------

        test_journal_read_only() {
            log_message "Info:  ✅ [JOURNAL] Read-only queries starting"
            if check_command "journalctl"; then
                record_test_action "journalctl --list-boots and -n 10"
                journalctl --list-boots 2>&1 || true
                journalctl -n 10 --no-pager 2>&1 || true
            else
                log_message "Info:  ✅ journalctl not available; skipping"
                REPORT[skipped_total]=$((${REPORT[skipped_total]:-0} + 1))
            fi
            log_message "Info:  ✅ [JOURNAL] Completed"
        }

        test_sudoers_validation_readonly() {
            log_message "Info:  ✅ [SUDOERS] Validation starting"
            local ts p
            if check_command visudo; then
                record_test_action "visudo -cf /etc/sudoers"
                visudo -cf /etc/sudoers 2>&1 || true
                if [[ -r "/etc/sudoers" ]]; then
                    ts="$(date +%T)"; head -n 1 /etc/sudoers 2>&1 || true; check_audit_log_for_file "/etc/sudoers" "${ts}"
                fi
                for p in /etc/sudoers.d/*; do
                    [[ -r "${p}" ]] || continue
                    ts="$(date +%T)"; record_test_action "visudo -cf ${p}"; visudo -cf "${p}" 2>&1 || true; head -n 1 "${p}" 2>&1 || true; check_audit_log_for_file "${p}" "${ts}"
                done
            else
                log_message "Info:  ✅ visudo not available; skipping"
                REPORT[skipped_total]=$((${REPORT[skipped_total]:-0} + 1))
            fi
            log_message "Info:  ✅ [SUDOERS] Completed"
        }

        test_pam_read_only() {
            log_message "Info:  ✅ [PAM] Read-only checks starting"
            local p ts
            if [[ -d "/etc/pam.d" ]]; then
                for p in /etc/pam.d/common-auth /etc/pam.d/sshd /etc/pam.d/system-auth; do
                    [[ -r "${p}" ]] || continue
                    ts="$(date +%T)"; record_test_action "read ${p}"; head -n 1 "${p}" 2>&1 || true; check_audit_log_for_file "${p}" "${ts}"
                done
            else
                log_message "Info:  ✅ /etc/pam.d not present; skipping"
                REPORT[skipped_total]=$((${REPORT[skipped_total]:-0} + 1))
            fi
            log_message "Info:  ✅ [PAM] Completed"
        }

        test_firewall_read_only() {
            log_message "Info:  ✅ [FIREWALL] Read-only checks starting"
            if check_command "nft"; then
                record_test_action "nft list ruleset"
                nft list ruleset 2>&1 || true
            elif check_command "iptables"; then
                record_test_action "iptables -S; ip6tables -S"
                iptables -S 2>&1 || true
                if check_command ip6tables; then ip6tables -S 2>&1 || true; fi
            else
                log_message "Info:  ✅ No firewall tooling found; skipping"
                REPORT[skipped_total]=$((${REPORT[skipped_total]:-0} + 1))
            fi
            log_message "Info:  ✅ [FIREWALL] Completed"
        }

        test_sysctl_read_only() {
            log_message "Info:  ✅ [SYSCTL] Read-only checks starting"
            local keys=(kernel.randomize_va_space fs.protected_hardlinks fs.protected_symlinks kernel.kptr_restrict)
            local k
            for k in "${keys[@]}"; do
                sysctl -n "$k" 2>&1 || true
            done
            if [[ -r "/etc/sysctl.conf" ]]; then
                local ts; ts="$(date +%T)"; record_test_action "read /etc/sysctl.conf"; head -n 1 /etc/sysctl.conf 2>&1 || true; check_audit_log_for_file "/etc/sysctl.conf" "${ts}"
            fi
            log_message "Info:  ✅ [SYSCTL] Completed"
        }

        test_cron_anacron_read_only() {
            log_message "Info:  ✅ [CRON] Read-only checks starting"
            local p ts
            for p in /etc/crontab /etc/anacrontab /etc/cron.d/*; do
                [[ -r "${p}" ]] || continue
                ts="$(date +%T)"; record_test_action "read ${p}"; head -n 1 "${p}" 2>&1 || true; check_audit_log_for_file "${p}" "${ts}"
            done
            log_message "Info:  ✅ [CRON] Completed"
        }

        test_kernel_cmdline_read_only() {
            log_message "Info:  ✅ [KERNEL] Cmdline read-only starting"
            if [[ -r "/proc/cmdline" ]]; then
                local ts; ts="$(date +%T)"; record_test_action "read /proc/cmdline"; cat /proc/cmdline 2>&1 || true; check_audit_log_for_file "/proc/cmdline" "${ts}"
            else
                log_message "Info:  ✅ /proc/cmdline not readable; skipping"
                REPORT[skipped_total]=$((${REPORT[skipped_total]:-0} + 1))
            fi
            log_message "Info:  ✅ [KERNEL] Completed"
        }

        test_logrotate_read_only() {
            log_message "Info:  ✅ [LOGROTATE] Dry-run starting"
            if check_command "logrotate"; then
                record_test_action "logrotate -d /etc/logrotate.conf"
                logrotate -d /etc/logrotate.conf 2>&1 || true
                if [[ -r "/etc/logrotate.conf" ]]; then
                    local ts; ts="$(date +%T)"; head -n 1 /etc/logrotate.conf 2>&1 || true; check_audit_log_for_file "/etc/logrotate.conf" "${ts}"
                fi
            else
                log_message "Info:  ✅ logrotate not available; skipping"
                REPORT[skipped_total]=$((${REPORT[skipped_total]:-0} + 1))
            fi
            log_message "Info:  ✅ [LOGROTATE] Completed"
        }

        test_ssh_config_read_only() {
            log_message "Info:  ✅ [SSH-CONFIG] Read-only starting"
            local p ts
            for p in /etc/ssh/sshd_config "${HOME}/.ssh/config"; do
                [[ -r "${p}" ]] || continue
                ts="$(date +%T)"; record_test_action "read ${p}"; head -n 1 "${p}" 2>&1 || true; check_audit_log_for_file "${p}" "${ts}"
            done
            if check_command "sshd"; then
                record_test_action "sshd -T (effective config)"
                sshd -T 2>&1 || true
            fi
            log_message "Info:  ✅ [SSH-CONFIG] Completed"
        }

        test_net_mounts_read_only() {
            log_message "Info:  ✅ [NET/MOUNTS] Read-only starting"
            if check_command ip; then
                record_test_action "ip -d link; ip route"
                ip -d link 2>&1 || true
                ip route 2>&1 || true
            fi
            if check_command "ss"; then
                record_test_action "ss -tuna"
                ss -tuna 2>&1 || true
            fi
            record_test_action "mount and findmnt"
            mount 2>&1 || true
            if check_command findmnt; then findmnt -A 2>&1 || true; fi
            log_message "Info:  ✅ [NET/MOUNTS] Completed"
        }

        # Additional read-only suites
        [[ "${RUN_JOURNAL_READ_TESTS}" == "true" ]] && test_journal_read_only || log_message "Info:  ✅ Skipping journald checks due to flag"
        [[ "${RUN_SUDOERS_TESTS}" == "true" ]] && test_sudoers_validation_readonly || log_message "Info:  ✅ Skipping sudoers checks due to flag"
        [[ "${RUN_PAM_READ_TESTS}" == "true" ]] && test_pam_read_only || log_message "Info:  ✅ Skipping PAM checks due to flag"
        [[ "${RUN_FIREWALL_READ_TESTS}" == "true" ]] && test_firewall_read_only || log_message "Info:  ✅ Skipping firewall checks due to flag"
        [[ "${RUN_SYSCTL_READ_TESTS}" == "true" ]] && test_sysctl_read_only || log_message "Info:  ✅ Skipping sysctl checks due to flag"
        [[ "${RUN_CRON_READ_TESTS}" == "true" ]] && test_cron_anacron_read_only || log_message "Info:  ✅ Skipping cron/anacron checks due to flag"
        [[ "${RUN_KERNEL_CMDLINE_TESTS}" == "true" ]] && test_kernel_cmdline_read_only || log_message "Info:  ✅ Skipping kernel cmdline checks due to flag"
        [[ "${RUN_LOGROTATE_TESTS}" == "true" ]] && test_logrotate_read_only || log_message "Info:  ✅ Skipping logrotate checks due to flag"
        [[ "${RUN_SSH_CONFIG_READ_TESTS}" == "true" ]] && test_ssh_config_read_only || log_message "Info:  ✅ Skipping SSH config checks due to flag"
        [[ "${RUN_NET_MOUNT_READ_TESTS}" == "true" ]] && test_net_mounts_read_only || log_message "Info:  ✅ Skipping network/mounts checks due to flag"

        # Or specifically test Rust ecosystem
        test_rust_ecosystem

        # Test network operations
        test_network_operations
    else
        log_message "Info:  ✅ Skipping non-process pre-test sections due to --only-process-tests"
    fi

    # ===========================================================================
    # PROCESS TESTS
    # ===========================================================================
    if [[ "${RUN_PROCESS_TESTS}" == "true" ]] && confirm_action "Run process behavior tests (injection, memory dump, signals, priority)?"; then
        check_process_test_prereqs
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        log_message "Info:  ✅ PROCESS TESTS: injection"
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        if [[ "${RUN_PROCESS_INJECTION}" == "true" ]]; then
            test_process_injection
        else
            log_message "Info:  ✅ Skipping injection tests due to flag"
        fi

        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        log_message "Info:  ✅ PROCESS TESTS: memory dump attempts"
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        if [[ "${RUN_PROCESS_MEMDUMP}" == "true" ]]; then
            test_memory_dump_attempts
        else
            log_message "Info:  ✅ Skipping memory dump tests due to flag"
        fi

        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        log_message "Info:  ✅ PROCESS TESTS: signals (SIGSTOP/SIGCONT)"
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        if [[ "${RUN_PROCESS_SIGNALS}" == "true" ]]; then
            test_process_signals
        else
            log_message "Info:  ✅ Skipping signal tests due to flag"
        fi

        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        log_message "Info:  ✅ PROCESS TESTS: priority manipulation (nice/renice/ionice)"
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        if [[ "${RUN_PROCESS_PRIORITY}" == "true" ]]; then
            test_process_priority_manipulation
        else
            log_message "Info:  ✅ Skipping process priority tests due to flag"
        fi
    else
        log_message "Info:  ✅ Skipping process behavior tests"
    fi

    # ===========================================================================
    # FILE SYSTEM TESTS
    # ===========================================================================
    if [[ "${RUN_ONLY_PROCESS_TESTS}" != "true" ]] && [[ "${RUN_FS_TESTS}" == "true" ]] && confirm_action "Run file system tests (hardlink, symlink, perms, xattr, trunc)?"; then
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        log_message "Info:  ✅ FILE SYSTEM TESTS"
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        [[ "${RUN_FS_HARDLINK}" == "true" ]] && test_hard_link_creation_deletion || log_message "Info:  ✅ Skipping FS hardlink tests due to flag"
        [[ "${RUN_FS_SYMLINK}" == "true" ]] && test_symlink_manipulation || log_message "Info:  ✅ Skipping FS symlink tests due to flag"
        [[ "${RUN_FS_PERMS}" == "true" ]] && test_file_permission_changes || log_message "Info:  ✅ Skipping FS permission/ownership tests due to flag"
        [[ "${RUN_FS_XATTR}" == "true" ]] && test_extended_attributes_modification || log_message "Info:  ✅ Skipping FS xattr tests due to flag"
        [[ "${RUN_FS_TRUNC}" == "true" ]] && test_file_truncation || log_message "Info:  ✅ Skipping FS truncation tests due to flag"
    else
        log_message "Info:  ✅ Skipping file system tests"
    fi

    # ===========================================================================
    # CREDENTIAL TESTS
    # ===========================================================================
    if [[ "${RUN_ONLY_PROCESS_TESTS}" != "true" ]] && [[ "${RUN_CREDS_TESTS}" == "true" ]] && confirm_action "Run credential tests (shadow access, dump sim, Kerberos, sudo)?"; then
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        log_message "Info:  ✅ CREDENTIAL TESTS"
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        [[ "${RUN_CREDS_SHADOW}" == "true" ]] && test_password_hash_access || log_message "Info:  ✅ Skipping credential password-hash access tests due to flag"
        [[ "${RUN_CREDS_DUMP}" == "true" ]] && test_credential_dumping_attempts || log_message "Info:  ✅ Skipping credential dumping simulation due to flag"
        [[ "${RUN_CREDS_KERB}" == "true" ]] && test_kerberos_ticket_access || log_message "Info:  ✅ Skipping Kerberos ticket access tests due to flag"
        [[ "${RUN_CREDS_SUDO}" == "true" ]] && test_sudo_token_manipulation || log_message "Info:  ✅ Skipping sudo token manipulation tests due to flag"
    else
        log_message "Info:  ✅ Skipping credential tests"
    fi

    # ===========================================================================
    # TIMING TESTS
    # ===========================================================================
    if [[ "${RUN_ONLY_PROCESS_TESTS}" != "true" ]] && [[ "${RUN_TIME_TESTS}" == "true" ]] && confirm_action "Run timing tests (system time, scheduled jobs, service restart timing)?"; then
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        log_message "Info:  ✅ TIMING TESTS"
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        [[ "${RUN_TIME_CLOCK}" == "true" ]] && test_system_time_modification || log_message "Info:  ✅ Skipping system time modification check due to flag"
        [[ "${RUN_TIME_SCHEDULE}" == "true" ]] && test_scheduled_job_manipulation || log_message "Info:  ✅ Skipping scheduled job manipulation simulation due to flag"
        [[ "${RUN_TIME_SERVICE}" == "true" ]] && test_service_restart_timing || log_message "Info:  ✅ Skipping service restart timing simulation due to flag"
    else
        log_message "Info:  ✅ Skipping timing tests"
    fi

    # Post-process sections (edge cases, failures, platform-specific) are skipped when only process tests are requested
    if [[ "${RUN_ONLY_PROCESS_TESTS}" != "true" ]]; then
        # ===========================================================================
        # EDGE CASE TESTS
        # ===========================================================================

        log_message "Info:  ✅ ==============================================================================="
        log_message "Info:  ✅ EDGE CASE TESTS"
        log_message "Info:  ✅ ==============================================================================="

        # Edge Case Tests: File Operations
        if confirm_action "Run file operation edge case tests?"; then
            test_file_operation_edge_cases
        else
            log_message "Info:  ✅ Skipping file operation edge case tests"
        fi

        # Edge Case Tests: Network Operations
        if confirm_action "Run network operation edge case tests?"; then
            test_network_operation_edge_cases
        else
            log_message "Info:  ✅ Skipping network operation edge case tests"
        fi

        # Edge Case Tests: Audit Rule Validation
        if confirm_action "Run audit rule validation edge case tests?"; then
            test_audit_rule_validation_edge_cases
        else
            log_message "Info:  ✅ Skipping audit rule validation edge case tests"
        fi

        # Edge Case Tests: Communication Protocols
        if confirm_action "Run communication protocol edge case tests?"; then
            test_communication_protocols
        else
            log_message "Info:  ✅ Skipping communication protocol edge case tests"
        fi

        # Edge Case Tests: Unused UID Ranges
        if confirm_action "Run unused UID range edge case tests?"; then
            test_unused_uid_ranges
        else
            log_message "Info:  ✅ Skipping unused UID range edge case tests"
        fi

        # ===========================================================================
        # FAILURE SCENARIO TESTS
        # ===========================================================================

        log_message "Info:  ✅ ==============================================================================="
        log_message "Info:  ✅ FAILURE SCENARIO TESTS"
        log_message "Info:  ✅ ==============================================================================="

        # Failure Scenario Tests: System Resource Limits
        if confirm_action "Run system resource failure scenario tests?"; then
            test_system_resource_failure_scenarios
        else
            log_message "Info:  ✅ Skipping system resource failure scenario tests"
        fi

        # Failure Scenario Tests: Permission Issues
        if confirm_action "Run permission failure scenario tests?"; then
            test_permission_failure_scenarios
        else
            log_message "Info:  ✅ Skipping permission failure scenario tests"
        fi

        # Failure Scenario Tests: Service Failures
        if confirm_action "Run service failure scenario tests?"; then
            test_service_failure_scenarios
        else
            log_message "Info:  ✅ Skipping service failure scenario tests"
        fi

        # ===========================================================================
        # PLATFORM-SPECIFIC EDGE CASES
        # ===========================================================================

        log_message "Info:  ✅ ==============================================================================="
        log_message "Info:  ✅ PLATFORM-SPECIFIC EDGE CASES"
        log_message "Info:  ✅ ==============================================================================="

        # Platform-Specific Edge Cases
        if [[ "${PLATFORM}" == "Linux" ]]; then
            if confirm_action "Run Linux-specific edge case tests?"; then
                test_linux_specific_edge_cases
            else
                log_message "Info:  ✅ Skipping Linux-specific edge case tests"
            fi
        elif [[ "${PLATFORM}" == "macOS" ]]; then
            if confirm_action "Run macOS-specific edge case tests?"; then
                test_macos_specific_edge_cases
            else
                log_message "Info:  ✅ Skipping macOS-specific edge case tests"
            fi
        fi
    else
        log_message "Info:  ✅ Skipping non-process post-test sections due to --only-process-tests"
    fi

    # ===========================================================================
    # ENHANCED TEST SCENARIOS (Package/Service installations that create paths)
    # ===========================================================================

    log_message "Info:  ✅ ==============================================================================="
    log_message "Info:  ✅ ENHANCED AUDIT TEST SCENARIOS"
    log_message "Info:  ✅ ==============================================================================="

    # Enhanced Test: Package Installation (creates new paths)
    if [[ "${RUN_PACKAGE_TESTS:-true}" == "true" ]]; then
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        log_message "Info:  ✅ ENHANCED TEST: PACKAGE INSTALLATION"
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        test_package_installation
    else
        log_message "Info:  ✅ Skipping package installation tests (RUN_PACKAGE_TESTS=false)"
    fi

    # Enhanced Test: Shell Installation (creates new executables)
    if [[ "${RUN_SHELL_TESTS:-true}" == "true" ]]; then
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        log_message "Info:  ✅ ENHANCED TEST: SHELL INSTALLATION"
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        test_shell_installation
    else
        log_message "Info:  ✅ Skipping shell installation tests (RUN_SHELL_TESTS=false)"
    fi

    # Enhanced Test: Service Restart Operations
    if [[ "${RUN_SERVICE_TESTS:-true}" == "true" ]]; then
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        log_message "Info:  ✅ ENHANCED TEST: SERVICE RESTART OPERATIONS"
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        test_service_restart_operations

        #exit 0

    else
        log_message "Info:  ✅ Skipping service restart tests (RUN_SERVICE_TESTS=false)"
    fi

    # ===========================================================================
    # RELOAD AND RE-TEST AUDIT RULES AFTER PACKAGE INSTALLATION
    # ===========================================================================

    if [[ "${PLATFORM}" == "Linux" ]]; then
        log_message "Info:  ✅ ==============================================================================="
        log_message "Info:  ✅ AUDIT RULE RE-TESTING AFTER SYSTEM CHANGES"
        log_message "Info:  ✅ ==============================================================================="

        if [[ "${SKIP_RULE_TESTING:-false}" == "true" ]]; then
            log_message "Info:  ✅ Skipping audit rule re-testing (--skip-rule-testing specified)"
        elif confirm_action "Re-test audit rules now that packages are installed?"; then
            reload_and_retest_audit_rules
        else
            log_message "Info:  ✅ Skipping audit rule re-testing"
        fi
    fi

    log_message "Info:  ✅ ==============================================================================="
    log_message "Info:  ✅ ALL AUDIT TESTS COMPLETED"
    log_message "Info:  ✅ ==============================================================================="
}

# ==============================================================================
# REPORTING FUNCTIONS
# ==============================================================================

# Test edge cases for file operations
test_file_operation_edge_cases() {
    local test_user
    local test_dir
    local test_file
    local timestamp
    local user_home
    local test_count=0
    local timestamp
    local test_user="root"
    local test_dir="$(create_temp_file "edge_case_test_dir")"
    local test_file="${test_dir}/edge_case_test_file.txt"

    log_message "Info:  ✅ === Testing File Operation Edge Cases ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test file operation edge cases"
        return 0
    fi

    # Create test directory
    mkdir -p -v "${test_dir}" 2>&1 || true

    # Edge Case 1: Test file operations with special characters in filename
    log_message "Info:  ✅ Testing file operations with special characters"
    local special_file="${test_dir}/file with spaces & symbols@#.txt"
    timestamp="$(date +%T)"
    record_test_action "[${test_user}] Create file with special characters: ${special_file}"
    if touch "${special_file}" 2> /dev/null; then
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
        test_count=$((test_count + 1))
        rm -f -v "${special_file}" 2>&1 || true
    fi

    # Edge Case 2: Test very long filename
    log_message "Info:  ✅ Testing file operations with very long filename"
    local long_filename="${test_dir}/$(printf 'a%.0s' {1..200}).txt" # 200 character filename
    timestamp="$(date +%T)"
    record_test_action "[${test_user}] Create file with long filename: ${long_filename}"
    if touch "${long_filename}" 2> /dev/null; then
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
        test_count=$((test_count + 1))
        rm -f -v "${long_filename}" 2>&1 || true
    fi

    # Edge Case 3: Test file operations with different permissions
    log_message "Info:  ✅ Testing file operations with different permissions"
    timestamp="$(date +%T)"
    record_test_action "[${test_user}] Create file with specific permissions: ${test_file}"
    if touch "${test_file}" 2> /dev/null; then
        chmod 755 "${test_file}" 2>&1 || true
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
        test_count=$((test_count + 1))

        # Test writing to read-only file
        chmod 444 "${test_file}" 2>&1 || true
        timestamp="$(date +%T)"
        record_test_action "[${test_user}] Attempt write to read-only file: ${test_file}"
        printf 'test content\n' >> "${test_file}" 2>&1 || true
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
        test_count=$((test_count + 1))

        # Restore write permissions
        chmod 644 "${test_file}" 2>&1 || true
    fi

    # Edge Case 4: Test operations on non-existent directory
    log_message "Info:  ✅ Testing operations on non-existent directory"
    local nonexistent_dir="${test_dir}/nonexistent/subdir"
    timestamp="$(date +%T)"
    record_test_action "[${test_user}] Attempt create file in non-existent directory: ${nonexistent_dir}"
    if touch "${nonexistent_dir}/file.txt" 2> /dev/null; then
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
        test_count=$((test_count + 1))
        rm -f -v "${nonexistent_dir}/file.txt" 2>&1 || true
    fi

    # Edge Case 5: Test file operations with symbolic links
    log_message "Info:  ✅ Testing file operations with symbolic links"
    local symlink_file="${test_dir}/symlink_test.txt"
    local target_file="${test_dir}/target_file.txt"
    timestamp="$(date +%T)"
    record_test_action "[${test_user}] Create symbolic link: ${symlink_file} -> ${target_file}"
    if touch "${target_file}" 2> /dev/null && ln -sf "${target_file}" "${symlink_file}" 2> /dev/null; then
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
        test_count=$((test_count + 1))

        # Test operations through symlink
        timestamp="$(date +%T)"
        record_test_action "[${test_user}] Write through symbolic link: ${symlink_file}"
        printf 'symlink content\n' > "${symlink_file}" 2>&1 || true
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
        test_count=$((test_count + 1))

        rm -f -v "${symlink_file}" "${target_file}" 2>&1 || true
    fi

    # Clean up
    rm -f -r -v "${test_dir}" 2>&1 || true

    log_message "Info:  ✅ Completed ${test_count} file operation edge case tests"
    REPORT[edge_case_tests]=$((REPORT[edge_case_tests] + test_count))
}

# Test edge cases for network operations
test_network_operation_edge_cases() {
    local timestamp
    local test_count=0

    log_message "Info:  ✅ === Testing Network Operation Edge Cases ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test network operation edge cases"
        return 0
    fi

    # Edge Case 1: Test connection to unreachable host
    log_message "Info:  ✅ Testing connection to unreachable host"
    timestamp="$(date +%T)"
    record_test_action "[root] Attempt connection to unreachable host: 192.0.2.1:9999"
    if check_command "nc" || check_command "netcat"; then
        local nc_cmd
        nc_cmd="$(which nc 2> /dev/null || which netcat 2> /dev/null || printf 'nc')"
        timeout 5 ${nc_cmd} -z 192.0.2.1 9999 2>&1 || true
        check_audit_log "T1043_Commonly_Used_Port" "${timestamp}"
        test_count=$((test_count + 1))
    fi

    # Edge Case 2: Test DNS resolution failure
    log_message "Info:  ✅ Testing DNS resolution failure"
    timestamp="$(date +%T)"
    record_test_action "[root] Attempt DNS resolution of non-existent domain: nonexistent.invalid.domain"
    if check_command "nslookup"; then
        timeout 5 nslookup nonexistent.invalid.domain 2>&1 || true
        check_audit_log "T1071.004_DNS" "${timestamp}"
        test_count=$((test_count + 1))
    fi

    # Edge Case 3: Test connection timeout
    log_message "Info:  ✅ Testing connection timeout"
    timestamp="$(date +%T)"
    record_test_action "[root] Attempt connection to blackhole IP: 192.0.2.1"
    if check_command "ping"; then
        timeout 5 ping -c 1 192.0.2.1 2>&1 || true
        check_audit_log "T1043_Commonly_Used_Port" "${timestamp}"
        test_count=$((test_count + 1))
    fi

    # Edge Case 4: Test connection to closed port
    log_message "Info:  ✅ Testing connection to closed port"
    timestamp="$(date +%T)"
    record_test_action "[root] Attempt connection to localhost:1 closed port"
    if check_command "nc" || check_command "netcat"; then
        local nc_cmd
        nc_cmd="$(which nc 2> /dev/null || which netcat 2> /dev/null || printf 'nc')"
        timeout 3 ${nc_cmd} -z localhost 1 2>&1 || true
        check_audit_log "T1043_Commonly_Used_Port" "${timestamp}"
        test_count=$((test_count + 1))
    fi

    log_message "Info:  ✅ Completed ${test_count} network operation edge case tests"
    REPORT[edge_case_tests]=$((REPORT[edge_case_tests] + test_count))
}

# Test edge cases for audit rule validation
test_audit_rule_validation_edge_cases() {
    local temp_rules_file
    local test_count=0

    log_message "Info:  ✅ === Testing Audit Rule Validation Edge Cases ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test audit rule validation edge cases"
        return 0
    fi

    # Create temporary rules file for testing
    temp_rules_file="$(create_temp_file "rule_edge_cases")"

    # Edge Case 1: Test malformed audit rules
    log_message "Info:  ✅ Testing malformed audit rules"
    cat > "${temp_rules_file}" << 'EOF'
# Malformed rule - missing key
-w /etc/passwd -F perm=rw

# Malformed rule - invalid syscall
-a always,exit -F arch=b64 -S invalid_syscall -F key=test_key

# Malformed rule - invalid field
-a always,exit -F invalid_field=value -F key=test_key

# Valid rule for comparison
-w /etc/shadow -F perm=rw -F key=shadow_access
EOF

    local has_auditctl_edge1
    has_auditctl_edge1="false"

    if check_command "auditctl"; then
        has_auditctl_edge1="true"
    fi
    if [[ "${PLATFORM}" == "Linux" ]] && [[ "${has_auditctl_edge1}" == "true" ]]; then
        timestamp="$(date +%T)"
        record_test_action "[root] Load malformed audit rules from: ${temp_rules_file}"
        auditctl -R "${temp_rules_file}" 2>&1 || true
        check_audit_log "T1562.006_Indicator_Blocking_File_Deletion" "${timestamp}"
        test_count=$((test_count + 1))
    fi

    # Edge Case 2: Test rules with non-existent paths
    log_message "Info: Testing audit rules with non-existent paths"
    cat > "${temp_rules_file}" << 'EOF'
# Rule with non-existent path
-w /nonexistent/path/that/does/not/exist -F perm=rw -F key=nonexistent_path

# Rule with non-existent directory
-w /tmp/nonexistent_directory/file.txt -F perm=rw -F key=nonexistent_dir
EOF

    local has_auditctl_edge2
    has_auditctl_edge2="false"

    if check_command "auditctl"; then
        has_auditctl_edge2="true"
    fi
    if [[ "${PLATFORM}" == "Linux" ]] && [[ "${has_auditctl_edge2}" == "true" ]]; then
        timestamp="$(date +%T)"
        record_test_action "[root] Load audit rules with non-existent paths from: ${temp_rules_file}"
        auditctl -R "${temp_rules_file}" 2>&1 || true
        check_audit_log "T1562.006_Indicator_Blocking_File_Deletion" "${timestamp}"
        test_count=$((test_count + 1))
    fi

    # Edge Case 3: Test duplicate rules
    log_message "Info: Testing duplicate audit rules"
    cat > "${temp_rules_file}" << 'EOF'
# Duplicate rules
-w /etc/passwd -F perm=rw -F key=passwd_access
-w /etc/passwd -F perm=rw -F key=passwd_access
-w /etc/group -F perm=rw -F key=group_access
-w /etc/group -F perm=rw -F key=group_access
EOF

    local has_auditctl_edge3
    has_auditctl_edge3="false"

    if check_command "auditctl"; then
        has_auditctl_edge3="true"
    fi
    if [[ "${PLATFORM}" == "Linux" ]] && [[ "${has_auditctl_edge3}" == "true" ]]; then
        timestamp="$(date +%T)"
        record_test_action "[root] Load duplicate audit rules from: ${temp_rules_file}"
        auditctl -R "${temp_rules_file}" 2>&1 || true
        check_audit_log "T1562.006_Indicator_Blocking_File_Deletion" "${timestamp}"
        test_count=$((test_count + 1))
    fi

    # Edge Case 4: Test rules with invalid permissions
    log_message "Info: Testing audit rules with invalid permissions"
    cat > "${temp_rules_file}" << 'EOF'
# Rule with invalid permission
-w /etc/hosts -F perm=invalid -F key=hosts_access

# Rule with mixed valid/invalid permissions
-w /etc/hostname -F perm=rwinvalid -F key=hostname_access
EOF

    local has_auditctl_edge4
    has_auditctl_edge4="false"

    if check_command "auditctl"; then
        has_auditctl_edge4="true"
    fi
    if [[ "${PLATFORM}" == "Linux" ]] && [[ "${has_auditctl_edge4}" == "true" ]]; then
        timestamp="$(date +%T)"
        record_test_action "[root] Load audit rules with invalid permissions from: ${temp_rules_file}"
        auditctl -R "${temp_rules_file}" 2>&1 || true
        check_audit_log "T1562.006_Indicator_Blocking_File_Deletion" "${timestamp}"
        test_count=$((test_count + 1))
    fi

    # Clean up
    rm -f -v "${temp_rules_file}" 2>&1 || true

    log_message "Info:  ✅ Completed ${test_count} audit rule validation edge case tests"
    REPORT[edge_case_tests]=$((REPORT[edge_case_tests] + test_count))
}

# Test failure scenarios for system resource limits
test_system_resource_failure_scenarios() {
    local test_count=0
    local timestamp

    log_message "Info:  ✅ === Testing System Resource Failure Scenarios ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test system resource failure scenarios"
        return 0
    fi

    # Failure Scenario 1: Test operations with low disk space simulation
    log_message "Info:  ✅ Testing low disk space scenario"
    local test_dir
    test_dir="$(create_temp_file "resource_test")"
    mkdir -p -v "${test_dir}" 2>&1 || true

    # Create a large file to simulate low disk space (but not too large)
    timestamp="$(date +%T)"
    record_test_action "[root] Create large file to simulate low disk space: ${test_dir}/large_file.txt"
    dd if=/dev/zero of="${test_dir}/large_file.txt" bs=1M count=10 2>&1 || true
    check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
    test_count=$((test_count + 1))

    # Try to write more when space is limited
    timestamp="$(date +%T)"
    record_test_action "[root] Attempt write operation with limited space"
    dd if=/dev/zero of="${test_dir}/more_data.txt" bs=1M count=100 2>&1 || true
    check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
    test_count=$((test_count + 1))

    # Clean up
    rm -f -r -v "${test_dir}" 2>&1 || true

    # Failure Scenario 2: Test memory exhaustion simulation
    log_message "Info:  ✅ Testing memory exhaustion scenario"
    timestamp="$(date +%T)"
    record_test_action "[root] Attempt memory intensive operation"
    # Use a subshell to limit impact
    (python3 -c 'import sys; a = []' 2>&1 || true) &
    check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
    test_count=$((test_count + 1))

    # Failure Scenario 3: Test high CPU usage
    log_message "Info:  ✅ Testing high CPU usage scenario"
    timestamp="$(date +%T)"
    record_test_action "[root] Attempt CPU intensive operation"
    # Simple CPU intensive task
    (
        yes > /dev/null 2>&1 &
        sleep 2
        killall yes 2>&1 || true
    ) &
    check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
    test_count=$((test_count + 1))

    log_message "Info:  ✅ Completed ${test_count} system resource failure scenario tests"
    REPORT[failure_scenario_tests]=$((REPORT[failure_scenario_tests] + test_count))
}

# Test failure scenarios for permission issues
test_permission_failure_scenarios() {
    local test_count=0
    local timestamp

    local test_dir
    test_dir="$(create_temp_file "permission_test")"

    log_message "Info:  ✅ === Testing Permission Failure Scenarios ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test permission failure scenarios"
        return 0
    fi

    # Create test directory
    mkdir -p -v "${test_dir}" 2>&1 || true

    # Failure Scenario 1: Test operations without proper permissions
    log_message "Info:  ✅ Testing permission denied scenarios"

    # Create a file and make it read-only
    touch "${test_dir}/readonly_file.txt" 2>&1 || true
    chmod 444 "${test_dir}/readonly_file.txt" 2>&1 || true

    timestamp="$(date +%T)"
    record_test_action "[root] Attempt write to read-only file"
    printf 'test\n' >> "${test_dir}/readonly_file.txt" 2>&1 || true
    check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
    test_count=$((test_count + 1))

    # Restore permissions for cleanup
    chmod 644 "${test_dir}/readonly_file.txt" 2>&1 || true

    # Failure Scenario 2: Test operations on directory without write permissions
    log_message "Info: Testing directory permission scenarios"
    chmod 555 "${test_dir}" 2>&1 || true

    timestamp="$(date +%T)"
    record_test_action "[root] Attempt create file in read-only directory"
    touch "${test_dir}/cant_create.txt" 2>&1 || true
    check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
    test_count=$((test_count + 1))

    # Restore permissions
    chmod 755 "${test_dir}" 2>&1 || true

    # Failure Scenario 3: Test operations with invalid user context
    log_message "Info:  ✅ Testing invalid user context scenarios"
    timestamp="$(date +%T)"
    record_test_action "[root] Attempt operation with non-existent user context"
    # Try to run command as non-existent user
    sudo -u nonexistent_user_12345 ls /tmp 2>&1 || true
    check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
    test_count=$((test_count + 1))

    # Clean up
    rm -f -r -v "${test_dir}" 2>&1 || true

    log_message "Info:  ✅ Completed ${test_count} permission failure scenario tests"
    REPORT[failure_scenario_tests]=$((REPORT[failure_scenario_tests] + test_count))
}

# Test failure scenarios for service failures
test_service_failure_scenarios() {
    local test_count=0
    local timestamp

    log_message "Info:  ✅ === Testing Service Failure Scenarios ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test service failure scenarios"
        return 0
    fi

    # Check if systemctl is available
    if ! check_command "systemctl"; then
        log_message "Info: systemctl not available, skipping service failure tests"
        return 0
    fi

    # Failure Scenario 1: Test service start failure
    log_message "Info:  ✅ Testing service start failure scenarios"
    timestamp="$(date +%T)"
    record_test_action "[root] Attempt start non-existent service"
    systemctl start nonexistent_service_12345.service 2>&1 || true
    check_audit_log "T1543.002_Systemd_Service" "${timestamp}"
    test_count=$((test_count + 1))

    # Failure Scenario 2: Test service stop failure
    log_message "Info:  ✅ Testing service stop failure scenarios"
    timestamp="$(date +%T)"
    record_test_action "[root] Attempt stop non-existent service"
    systemctl stop nonexistent_service_12345.service 2>&1 || true
    check_audit_log "T1489_Service_Stop" "${timestamp}"
    test_count=$((test_count + 1))

    # Failure Scenario 3: Test service restart failure
    log_message "Info:  ✅ Testing service restart failure scenarios"
    timestamp="$(date +%T)"
    record_test_action "[root] Attempt restart non-existent service"
    systemctl restart nonexistent_service_12345.service 2>&1 || true
    check_audit_log "T1543.002_Systemd_Service" "${timestamp}"
    test_count=$((test_count + 1))

    # Failure Scenario 4: Test service status failure
    log_message "Info:  ✅ Testing service status failure scenarios"
    timestamp="$(date +%T)"
    record_test_action "[root] Attempt status check of non-existent service"
    systemctl status nonexistent_service_12345.service 2>&1 || true
    check_audit_log "T1057_Process_Discovery" "${timestamp}"
    test_count=$((test_count + 1))

    log_message "Info:  ✅ Completed ${test_count} service failure scenario tests"
    REPORT[failure_scenario_tests]=$((REPORT[failure_scenario_tests] + test_count))
}

# Test platform-specific edge cases for Linux
test_linux_specific_edge_cases() {
    local test_count=0
    local timestamp

    log_message "Info:  ✅ === Testing Linux-Specific Edge Cases ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test Linux-specific edge cases"
        return 0
    fi

    # Edge Case 1: Test SELinux-related operations if SELinux is enabled
    if check_command "getenforce"; then
        local selinux_state
        selinux_state="$(getenforce 2>&1 || true)"

        if [[ "${selinux_state}" != "Disabled" ]]; then
            log_message "Info:  ✅ Testing SELinux-related operations"
            timestamp="$(date +%T)"
            record_test_action "[root] Check SELinux status"
            getenforce 2>&1 || true
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            test_count=$((test_count + 1))

            timestamp="$(date +%T)"
            record_test_action "[root] Attempt SELinux context change"
            # Try to change context (will likely fail without proper setup)
            chcon --reference=/etc/passwd /tmp 2>&1 || true
            check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
            test_count=$((test_count + 1))
        fi
    fi

    # Edge Case 2: Test AppArmor-related operations if AppArmor is available
    if check_command "apparmor_status"; then
        log_message "Info:  ✅ Testing AppArmor-related operations"
        timestamp="$(date +%T)"
        record_test_action "[root] Check AppArmor status"
        apparmor_status 2>&1 || true
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
        test_count=$((test_count + 1))
    fi

    # Edge Case 3: Test systemd-specific operations
    if check_command "systemctl"; then
        log_message "Info:  ✅ Testing systemd-specific operations"
        timestamp="$(date +%T)"
        record_test_action "[root] List systemd units"
        systemctl list-units --no-pager 2>&1 || true
        check_audit_log "T1057_Process_Discovery" "${timestamp}"
        test_count=$((test_count + 1))

        timestamp="$(date +%T)"
        record_test_action "[root] Check systemd service status"
        systemctl status systemd-journald.service --no-pager 2>&1 || true
        check_audit_log "T1057_Process_Discovery" "${timestamp}"
        test_count=$((test_count + 1))
    fi

    # Edge Case 4: Test package manager-specific operations
    if check_command "dpkg"; then
        log_message "Info:  ✅ Testing dpkg-specific operations"
        timestamp="$(date +%T)"
        record_test_action "[root] List installed packages with dpkg"
        dpkg -l | head -10 2>&1 || true
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
        test_count=$((test_count + 1))
    elif check_command "rpm"; then
        log_message "Info:  ✅ Testing rpm-specific operations"
        timestamp="$(date +%T)"
        record_test_action "[root] List installed packages with rpm"
        rpm -qa | head -10 2>&1 || true
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
        test_count=$((test_count + 1))
    fi

    log_message "Info:  ✅ Completed ${test_count} Linux-specific edge case tests"
    REPORT[platform_edge_case_tests]=$((REPORT[platform_edge_case_tests] + test_count))
}

# Test platform-specific edge cases for macOS
test_macos_specific_edge_cases() {
    local test_count=0
    local timestamp

    log_message "Info:  ✅ === Testing macOS-Specific Edge Cases ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test macOS-specific edge cases"
        return 0
    fi

    # Edge Case 1: Test Gatekeeper-related operations
    if check_command "spctl"; then
        log_message "Info:  ✅ Testing Gatekeeper-related operations"
        timestamp="$(date +%T)"
        record_test_action "[root] Check Gatekeeper status"
        spctl --status 2>&1 || true
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
        test_count=$((test_count + 1))
    fi

    # Edge Case 2: Test system integrity protection (SIP) status
    if check_command "csrutil"; then
        log_message "Info:  ✅ Testing SIP-related operations"
        timestamp="$(date +%T)"
        record_test_action "[root] Check SIP status"
        csrutil status 2>&1 || true
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
        test_count=$((test_count + 1))
    fi

    # Edge Case 3: Test launchctl operations
    if check_command "launchctl"; then
        log_message "Info:  ✅ Testing launchctl operations"
        timestamp="$(date +%T)"
        record_test_action "[root] List launchd services"
        launchctl list | head -10 2>&1 || true
        check_audit_log "T1057_Process_Discovery" "${timestamp}"
        test_count=$((test_count + 1))
    fi

    # Edge Case 4: Test system profiler operations
    if check_command "system_profiler"; then
        log_message "Info:  ✅ Testing system_profiler operations"
        timestamp="$(date +%T)"
        record_test_action "[root] Run system profiler"
        system_profiler SPHardwareDataType | head -5 2>&1 || true
        check_audit_log "T1059_CommandLine_Interface" "${timestamp}"
        test_count=$((test_count + 1))
    fi

    log_message "Info:  ✅ Completed ${test_count} macOS-specific edge case tests"
    REPORT[platform_edge_case_tests]=$((REPORT[platform_edge_case_tests] + test_count))
}

# Validate test results and edge case handling
validate_test_results() {
    local validation_issues=0
    local total_tests_run

    log_message "=== Validating Test Results ==="

    # Calculate total tests run
    total_tests_run=$((REPORT[recognized_total] + REPORT[unrecognized_total]))

    # Validation 1: Check if any tests were run
    if [[ ${total_tests_run} -eq 0 ]]; then
        log_message "Error: ❌ VALIDATION ERROR: No audit tests were executed"
        validation_issues=$((validation_issues + 1))
    else
        log_message "Info:  ✅ VALIDATION: ${total_tests_run} total tests executed"
    fi

    # Validation 2: Check success rate
    if [[ ${total_tests_run} -gt 0 ]]; then
        local success_rate_str
        success_rate_str=$(awk -v s="${REPORT[recognized_total]:-0}" -v t="${total_tests_run:-0}" 'BEGIN{ if(t>0){ printf "%.2f", (s*100)/t } else { printf "0.00" } }')
        success_rate_str=${success_rate_str/./,}

        # Compare using integer threshold (50%) while logging precise value
        local success_rate_int
        success_rate_int=$(((REPORT[recognized_total] * 100) / total_tests_run))

        if [[ ${success_rate_int} -lt 50 ]]; then
            log_message "Error: ❌ VALIDATION ERROR: Low success rate (${success_rate_str}%)"
            validation_issues=$((validation_issues + 1))
        else
            log_message "Info:  ✅ VALIDATION: Success rate is acceptable (${success_rate_str}%)"
        fi
    fi

    # Validation 3: Check edge case tests
    if [[ ${REPORT[edge_case_tests]} -eq 0 ]]; then
        log_message "Warning: ⚠️  VALIDATION: No edge case tests were executed"
    else
        log_message "Info:  ✅ VALIDATION: ${REPORT[edge_case_tests]} edge case tests executed"
    fi

    # Validation 4: Check failure scenario tests
    if [[ ${REPORT[failure_scenario_tests]} -eq 0 ]]; then
        log_message "Warning: ⚠️  VALIDATION: No failure scenario tests were executed"
    else
        log_message "Info:  ✅ VALIDATION: ${REPORT[failure_scenario_tests]} failure scenario tests executed"
    fi

    # Validation 5: Check platform edge case tests
    if [[ ${REPORT[platform_edge_case_tests]} -eq 0 ]]; then
        log_message "Warning: ⚠️  VALIDATION: No platform-specific edge case tests were executed"
    else
        log_message "Info:  ✅ VALIDATION: ${REPORT[platform_edge_case_tests]} platform-specific edge case tests executed"
    fi

    # Validation 6: Check for skipped actions
    if [[ ${REPORT[skipped_total]} -gt 0 ]]; then
        log_message "Warning: ⚠️  VALIDATION: ${REPORT[skipped_total]} actions were skipped"
    fi

    # Validation 7: Check auditd service status
    local has_systemctl_valid
    has_systemctl_valid="false"
    if check_command "systemctl"; then
        has_systemctl_valid="true"
    fi
    if [[ "${PLATFORM}" == "Linux" ]] && [[ "${has_systemctl_valid}" == "true" ]]; then
        if systemctl is-active auditd > /dev/null 2>&1; then
            log_message "Info:  ✅ VALIDATION: auditd service is running"
        else
            log_message "Error: ❌ VALIDATION ERROR: auditd service is NOT running"
            validation_issues=$((validation_issues + 1))
        fi
    fi

    # Summary
    if [[ ${validation_issues} -eq 0 ]]; then
        log_message "Info:  ✅ VALIDATION SUMMARY: All validations passed"
    else
        log_message "Error: ❌ VALIDATION SUMMARY: ${validation_issues} validation issues found"
    fi

    return "${validation_issues}"
}

# Test unused UID ranges with audit rules
# Tests audit rules for monitoring activity from unused or suspicious UID ranges
# https://systemd.io/UIDS-GIDS/
test_unused_uid_ranges() {
    local test_count=0
    local timestamp
    local temp_rules_file
    local test_user
    local test_uid
    local i

    log_message "=== Testing Unused UID Ranges ==="

    if [[ "${DRY_RUN}" == "true" ]]; then
        log_message "Info:  ✅ DRY RUN: Would test unused UID ranges"
        return 0
    fi

    # Create temporary rules file for testing
    temp_rules_file="$(create_temp_file "unused_uid_rules")"

    # Create audit rules for unused UID ranges
    cat > "${temp_rules_file}" << 'EOF'
## UID unused
### https://systemd.io/UIDS-GIDS/
### noisy
# -a always,exit -F arch=b32 -F "uid>=60578"-F "uid<=61183" -S all -F key=uid_range_60578_61183_activity
# -a always,exit -F arch=b64 -F "uid>=60578"-F "uid<=61183" -S all -F key=uid_range_60578_61183_activity

# -a always,exit -F arch=b32 -F "uid>=65520" -F "uid<=65533" -S all -F key=uid_range_65520_65533_activity
# -a always,exit -F arch=b64 -F "uid>=65520" -F "uid<=65533" -S all -F key=uid_range_65520_65533_activity

# -a always,exit -F arch=b32 -F "uid>=65536" -F "uid<=524287" -S all -F key=uid_range_65536_524287_activity
# -a always,exit -F arch=b64 -F "uid>=65536" -F "uid<=524287" -S all -F key=uid_range_65536_524287_activity

# -a always,exit -F arch=b32 -F "uid>=1879048192" -F "uid<=2147483647" -S all -F key=uid_range_1879048192_2147483647_activity
# -a always,exit -F arch=b64 -F "uid>=1879048192" -F "uid<=2147483647" -S all -F key=uid_range_1879048192_2147483647_activity

### Monitor when these UIDs are first used (account creation)
-a always,exit -F arch=b32 -S setuid -F "a0>=60578" -F "a0<=61183" -F key=uid_range_60578_61183_activity
-a always,exit -F arch=b64 -S setuid -F "a0>=60578" -F "a0<=61183" -F key=uid_range_60578_61183_activity

### Monitor execve from specific suspicious ranges only
-a always,exit -F arch=b32 -F "uid>=65520" -F "uid<=65533" -S execve -F key=uid_range_65520_65533_activity
-a always,exit -F arch=b64 -F "uid>=65520" -F "uid<=65533" -S execve -F key=uid_range_65520_65533_activity

### For very large ranges, monitor only critical operations
-a always,exit -F arch=b32 -F "uid>=1879048192" -F "uid<=2147483647" -S execve -S socket -F key=uid_range_1879048192_2147483647_activity
-a always,exit -F arch=b64 -F "uid>=1879048192" -F "uid<=2147483647" -S execve -S socket -F key=uid_range_1879048192_2147483647_activity
EOF

    if [[ "${PLATFORM}" == "Linux" ]] && check_command "auditctl"; then
        # Test loading the unused UID range rules
        timestamp="$(date +%T)"
        record_test_action "[root] Load unused UID range audit rules from: ${temp_rules_file}"
        auditctl -R "${temp_rules_file}" 2>&1 || true
        check_audit_log "T1078_Valid_Accounts" "${timestamp}"
        test_count=$((test_count + 1))

        # Test creating users in unused UID ranges
        # Create 50 randomized users from the 65520-65533 range (14 available UIDs)
        local base_uid
        base_uid=65520

        local max_uid
        max_uid=65533

        local available_uids
        available_uids=$((max_uid - base_uid + 1))

        local users_to_create
        users_to_create=50

        # If we have more users to create than available UIDs, limit to available UIDs
        if [[ ${users_to_create} -gt ${available_uids} ]]; then
            users_to_create=${available_uids}
        fi

        log_message "Info: Creating ${users_to_create} test users in UID range ${base_uid}-${max_uid}"

        for ((i = 1; i <= users_to_create; i++)); do
            # Calculate a UID in the range
            test_uid=$((base_uid + (i % available_uids)))
            test_user="testuser_uid${test_uid}_${i}"

            timestamp="$(date +%T)"
            record_test_action "[root] Create user ${test_user} with UID ${test_uid}"

            # Create user with specific UID
            if useradd -u "${test_uid}" -M -s /bin/false "${test_user}" 2> /dev/null; then
                check_audit_log "T1078_Valid_Accounts" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_60578_61183_activity" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_65520_65533_activity" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_65536_524287_activity" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_1879048192_2147483647_activity" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_60578_61183_activity" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_1879048192_2147483647_activity" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_1879048192_2147483647_activity" "${timestamp}"
                test_count=$((test_count + 1))

                # Test changing UID
                local new_uid=$((test_uid + 2))
                if [[ ${new_uid} -le ${max_uid} ]]; then
                    timestamp="$(date +%T)"
                    record_test_action "[root] Change UID of ${test_user} from ${test_uid} to ${new_uid}"
                    usermod -u "${new_uid}" "${test_user}" 2>&1 || true
                    check_audit_log "T1078_Valid_Accounts" "${timestamp}"
                    test_count=$((test_count + 1))
                    check_audit_log "uid_range_60578_61183_activity" "${timestamp}"
                    test_count=$((test_count + 1))
                    check_audit_log "uid_range_65520_65533_activity" "${timestamp}"
                    test_count=$((test_count + 1))
                    check_audit_log "uid_range_65536_524287_activity" "${timestamp}"
                    test_count=$((test_count + 1))
                    check_audit_log "uid_range_1879048192_2147483647_activity" "${timestamp}"
                    test_count=$((test_count + 1))
                    check_audit_log "uid_range_60578_61183_activity" "${timestamp}"
                    test_count=$((test_count + 1))
                    check_audit_log "uid_range_1879048192_2147483647_activity" "${timestamp}"
                    test_count=$((test_count + 1))
                    check_audit_log "uid_range_1879048192_2147483647_activity" "${timestamp}"
                    test_count=$((test_count + 1))
                fi

                # Test executing a command as the user
                timestamp="$(date +%T)"
                record_test_action "[root] Execute command as user ${test_user} (UID ${test_uid})"
                sudo -u "${test_user}" /bin/true 2>&1 || true
                check_audit_log "T1078_Valid_Accounts" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_60578_61183_activity" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_65520_65533_activity" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_65536_524287_activity" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_1879048192_2147483647_activity" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_60578_61183_activity" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_1879048192_2147483647_activity" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_1879048192_2147483647_activity" "${timestamp}"
                test_count=$((test_count + 1))

                # Remove the user
                timestamp="$(date +%T)"
                record_test_action "[root] Remove user ${test_user}"
                userdel "${test_user}" 2>&1 || true
                check_audit_log "T1078_Valid_Accounts" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_60578_61183_activity" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_65520_65533_activity" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_65536_524287_activity" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_1879048192_2147483647_activity" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_60578_61183_activity" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_1879048192_2147483647_activity" "${timestamp}"
                test_count=$((test_count + 1))
                check_audit_log "uid_range_1879048192_2147483647_activity" "${timestamp}"
                test_count=$((test_count + 1))
            fi
        done
    fi

    # Clean up
    rm -f -v "${temp_rules_file}" 2>&1 || true
    REPORT[edge_case_tests]=$((REPORT[edge_case_tests] + test_count))
}

# Extract directories from audit rules and create them
create_audit_rule_directories() {
    local rules_file
    local extracted_dirs_file
    local dir_count
    local created_count
    local failed_count
    
    log_message "Info:  ✅ === CREATING AUDIT RULE DIRECTORIES ==="
    
    # Look for the audit rules file in common locations
    if [[ -f "${SCRIPT_PATH}/ndaal/audit_best_practices.rules" ]]; then
        rules_file="${SCRIPT_PATH}/ndaal/audit_best_practices.rules"
    elif [[ -f "${SCRIPT_PATH}/dataset/audit_best_practices.rules" ]]; then
        rules_file="${SCRIPT_PATH}/dataset/audit_best_practices.rules"
    elif [[ -f "${SCRIPT_PATH}/example/audit_best_practices.rules" ]]; then
        rules_file="${SCRIPT_PATH}/example/audit_best_practices.rules"
    elif [[ -f "/etc/audit/rules.d/audit_best_practices.rules" ]]; then
        rules_file="/etc/audit/rules.d/audit_best_practices.rules"
    else
        log_message "Warning: ⚠️  No audit rules file found, skipping directory creation"
        return 0
    fi
    
    log_message "Info:  ✅ Using audit rules file: ${rules_file}"
    
    # Create temporary file to store extracted directories
    extracted_dirs_file="$(create_temp_file "extracted_dirs")"
    
    # Extract directories from rules starting with -a and containing -F dir=
    awk '/^[[:space:]]*-a/ && /-F dir=/ && !/^[[:space:]]*#/ {
        match($0, /-F dir=([^[:space:]]+)/, arr)
        if (arr[1]) {
            # Remove any trailing slashes and print unique directories
            gsub(/\/$/, "", arr[1])
            print arr[1]
        }
    }' "${rules_file}" 2>/dev/null | sort -u > "${extracted_dirs_file}" || true
    
    dir_count=$(wc -l < "${extracted_dirs_file}" 2>/dev/null | tr -d ' ')
    log_message "Info:  ✅ Found ${dir_count} unique directories in audit rules"
    
    if [[ "${dir_count}" -eq 0 ]]; then
        log_message "Info:  ✅ No directories to create from audit rules"
        rm -f "${extracted_dirs_file}" 2>/dev/null || true
        return 0
    fi
    
    # Show the directories that will be created (first 10 for brevity)
    log_message "Info:  ✅ Directories to create (showing first 10):"
    head -10 "${extracted_dirs_file}" 2>/dev/null | while IFS= read -r dir; do
        log_message "Info:  ✅   - ${dir}"
    done
    
    created_count=0
    failed_count=0
    
    # Create each directory using the existing create_directory function
    while IFS= read -r dir; do
        [[ -n "${dir}" ]] || continue
        
        log_message "Info:  ✅ Creating directory: ${dir}"
        
        if create_directory "${dir}"; then
            created_count=$((created_count + 1))
            log_message "Info:  ✅ Successfully created/verified: ${dir}"
        else
            failed_count=$((failed_count + 1))
            log_message "Warning: ⚠️  Failed to create directory: ${dir}"
        fi
    done < "${extracted_dirs_file}"
    
    # Clean up temporary file
    rm -f "${extracted_dirs_file}" 2>/dev/null || true
    
    # Report results
    log_message "Info:  ✅ === DIRECTORY CREATION SUMMARY ==="
    log_message "Info:  ✅ Total directories found: ${dir_count}"
    log_message "Info:  ✅ Successfully created/verified: ${created_count}"
    log_message "Info:  ✅ Failed to create: ${failed_count}"
    
    if [[ "${failed_count}" -gt 0 ]]; then
        log_message "Warning: ⚠️  Some directories could not be created - audit rules may not work properly"
        return 1
    else
        log_message "Info:  ✅ All audit rule directories successfully created/verified"
        return 0
    fi
}

# Generate detailed test validation report
generate_validation_report() {
    log_message "Info:  ✅ ==============================================================================="
    log_message "Info:  ✅ VALIDATION REPORT"
    log_message "Info:  ✅ ==============================================================================="

    # Run validation
    if validate_test_results; then
        log_message "Info:  ✅ Overall validation: PASSED"
    else
        log_message "❌ Overall validation: FAILED"
        log_message "Info:  ✅ Tip: Review the validation errors above and check system logs for details"
    fi

    # Additional validation details
    log_message "Info:  ✅ -------------------------------------------------------------------------------"
    log_message "Info:  ✅ VALIDATION DETAILS:"
    log_message "Info:  ✅   Edge Case Tests:        ${REPORT[edge_case_tests]:-0} executed"
    log_message "Info:  ✅   Process Tests (total):  ${REPORT[process_tests_total]:-0} executed"
    log_message "Info:  ✅     - Injection:          ${REPORT[process_injection_tests]:-0}"
    log_message "Info:  ✅     - Memory Dump:        ${REPORT[process_memdump_tests]:-0}"
    log_message "Info:  ✅     - Signals:            ${REPORT[process_signal_tests]:-0}"
    log_message "Info:  ✅     - Priority:           ${REPORT[process_priority_tests]:-0}"
    log_message "Info:  ✅   File System Tests:      ${REPORT[fs_tests_total]:-0} executed"
    log_message "Info:  ✅     - Hardlink:           ${REPORT[fs_hardlink_tests]:-0}"
    log_message "Info:  ✅     - Symlink:            ${REPORT[fs_symlink_tests]:-0}"
    log_message "Info:  ✅     - Perms/Ownership:    ${REPORT[fs_perm_tests]:-0}"
    log_message "Info:  ✅     - Extended Attrs:     ${REPORT[fs_xattr_tests]:-0}"
    log_message "Info:  ✅     - Truncation:         ${REPORT[fs_trunc_tests]:-0}"
    log_message "Info:  ✅   Credential Tests:       ${REPORT[cred_tests_total]:-0} executed"
    log_message "Info:  ✅     - Shadow Access:      ${REPORT[cred_shadow_tests]:-0}"
    log_message "Info:  ✅     - Dump Simulation:    ${REPORT[cred_dump_tests]:-0}"
    log_message "Info:  ✅     - Kerberos Access:    ${REPORT[cred_kerb_tests]:-0}"
    log_message "Info:  ✅     - Sudo Token:         ${REPORT[cred_sudo_tests]:-0}"
    log_message "Info:  ✅   Timing Tests:           ${REPORT[time_tests_total]:-0} executed"
    log_message "Info:  ✅     - Clock Check:        ${REPORT[time_clock_tests]:-0}"
    log_message "Info:  ✅     - Scheduling Sim:     ${REPORT[time_schedule_tests]:-0}"
    log_message "Info:  ✅     - Service Timing:     ${REPORT[time_service_tests]:-0}"
    log_message "Info:  ✅   Failure Scenario Tests: ${REPORT[failure_scenario_tests]:-0} executed"
    log_message "Info:  ✅   Platform Edge Cases:    ${REPORT[platform_edge_case_tests]:-0} executed"
    log_message "Info:  ✅   Actions Skipped:        ${REPORT[skipped_total]:-0}"
    log_message "Info:  ✅ -------------------------------------------------------------------------------"
}

# Generate audit reports
generate_audit_reports() {
    log_message "Info:  ✅ ==============================================================================="
    log_message "Info:  ✅ AUDIT REPORTS"
    log_message "Info:  ✅ ==============================================================================="

    if [[ "${PLATFORM}" == "Linux" ]] && check_command "aureport"; then
        log_message "Info:  ✅ === Successful Events Report ==="

        # Login attempts (successful only)
        aureport -l --success 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate success report"

        # File access events (successful only)
        aureport --file --success 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate success report"

        # User authentication (successful only)
        aureport --auth --success 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate success report"

        # System calls (successful only)
        aureport -s --success 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate success report"

        # Commands run (successful only)
        aureport -x --success 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate success report"

        # Integrity event report (successful only)
        aureport --integrity --success 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate success report"

        # Crypto report (successful only)
        aureport --crypto --success 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate success report"

        # Avc report (successful only)
        aureport --avc --success 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate success report"

        # Key report (successful only)
        aureport --key --success 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate success report"

        # Remote Host name report (successful only)
        aureport --host --success 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate success report"

        # Summary of successful events
        aureport --summary --success 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate success report"

        log_message "Info:  ✅ === Failed Events Report ==="

        # Login attempts (failed only)
        aureport -l --failed 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate failed report"

        # File access events (failed only)
        aureport --file --failed 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate failed report"

        # User authentication (failed only)
        aureport --auth --failed 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate failed report"

        # System calls (failed only)
        aureport -s --failed 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate failed report"

        # Commands run (failed only)
        aureport -x --failed 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate failed report"

        # Integrity event report (failed only)
        aureport --integrity --failed 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate failed report"

        # Crypto report (failed only)
        aureport --crypto --failed 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate failed report"

        # Avc report (failed only)
        aureport --avc --failed 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate failed report"

        # Key report (failed only)
        aureport --key --failed 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate failed report"

        # Remote Host name report (failed only)
        aureport --host --failed 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate failed report"

        # Summary of failed events
        aureport --summary --failed 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate failed report"

        log_message "Info:  ✅ === Executable Summary (Today) ==="
        aureport -ts today -te now -x --summary -i 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate failed report"

        log_message "Info:  ✅ === Syscall Summary (Today) ==="
        aureport -ts today -te now -s --summary -i 2>&1 | head -20 || log_message "Warning: ⚠️  Could not generate failed report"
    else
        log_message "Info:  ✅ aureport not available or not on Linux platform"
    fi
}

# Generate final report
generate_final_report() {
    local total_tests
    local success_rate

    # Final reload of audit rules and capture current active rules count
    if [[ "${PLATFORM}" == "Linux" ]] && check_command "auditctl"; then
        local __reload_ok
        __reload_ok=0
        local __reload_ok_augen
        __reload_ok_augen=0
        local __reload_ok_systemctl
        __reload_ok_systemctl=0
        if [[ "${DRY_RUN}" == "true" ]]; then
            log_message "Info:  ✅ DRY RUN: Would perform final rules reload before reporting"
            __reload_ok=1
        else
            # Try augenrules
            if check_command "augenrules"; then
                if augenrules --load 2>&1 | tee -a "${LOG_FILE}" > /dev/null; then
                    __reload_ok_augen=1
                fi
            fi
            # Try systemctl reload
            if check_command "systemctl"; then
                if systemctl reload auditd 2>&1 | tee -a "${LOG_FILE}" > /dev/null; then
                    __reload_ok_systemctl=1
                fi
            fi
            # Overall success if any succeeded
            if [[ "${__reload_ok_augen}" -eq 1 || "${__reload_ok_systemctl}" -eq 1 ]]; then
                __reload_ok=1
            fi
        fi

        # Record reload status and count currently active rules
        REPORT[final_rules_reload]="${__reload_ok}"
        REPORT[final_rules_reload_augenrules]="${__reload_ok_augen}"
        REPORT[final_rules_reload_systemctl]="${__reload_ok_systemctl}"
        # Allow a brief settle time before counting rules
        if [[ "${DRY_RUN}" != "true" ]]; then
            sleep 5
        fi
        REPORT[final_loaded_rules]="$(auditctl -l 2> /dev/null | wc -l || printf "0\n")"

        # Compute current counts from active rules (after final reload)
        # c: -a ... -F dir= ... -F arch=b32
        # d: -a ... -F dir= ... -F arch=b64
        # g: -a ... -F path= ... -F arch=b32
        # h: -a ... -F path= ... -F arch=b64
        local __c __d __g __h
        # Use auditctl -l snapshot for counting
        if auditctl -l > /dev/null 2>&1; then
            __c=$(auditctl -l 2> /dev/null | awk '/^[[:space:]]*-a/ && /-F dir=/ && /-F arch=b32/ && !/^[[:space:]]*#/ {count++} END {print count+0}')
            __d=$(auditctl -l 2> /dev/null | awk '/^[[:space:]]*-a/ && /-F dir=/ && /-F arch=b64/ && !/^[[:space:]]*#/ {count++} END {print count+0}')
            __g=$(auditctl -l 2> /dev/null | awk '/^[[:space:]]*-a/ && /-F path=/ && /-F arch=b32/ && !/^[[:space:]]*#/ {count++} END {print count+0}')
            __h=$(auditctl -l 2> /dev/null | awk '/^[[:space:]]*-a/ && /-F path=/ && /-F arch=b64/ && !/^[[:space:]]*#/ {count++} END {print count+0}')
        else
            __c=0; __d=0; __g=0; __h=0
        fi
        REPORT[current_dir_b32]="${__c:-0}"
        REPORT[current_dir_b64]="${__d:-0}"
        REPORT[current_path_b32]="${__g:-0}"
        REPORT[current_path_b64]="${__h:-0}"

        # Compute deltas: (a - c), (b - d), (e - g), (f - h)
        REPORT[delta_dir_b32]=$(( ${REPORT[initial_dir_b32]:-0} - ${REPORT[current_dir_b32]:-0} ))
        REPORT[delta_dir_b64]=$(( ${REPORT[initial_dir_b64]:-0} - ${REPORT[current_dir_b64]:-0} ))
        REPORT[delta_path_b32]=$(( ${REPORT[initial_path_b32]:-0} - ${REPORT[current_path_b32]:-0} ))
        REPORT[delta_path_b64]=$(( ${REPORT[initial_path_b64]:-0} - ${REPORT[current_path_b64]:-0} ))

        # Extract and analyze current -F key= information from active rules
        local __current_keys_file __current_no_arch_file
        __current_keys_file="$(create_temp_file "current_audit_keys")"
        __current_no_arch_file="$(create_temp_file "current_no_arch_rules")"
        
        # Extract all -F key= values from current active rules starting with -a
        auditctl -l 2> /dev/null | awk '/^[[:space:]]*-a/ && !/^[[:space:]]*#/ && /-F[[:space:]]+key=/ {
            match($0, /-F[[:space:]]+key=([^[:space:]]+)/, arr)
            if (arr[1]) print arr[1]
        }' | sort -u > "${__current_keys_file}" 2> /dev/null || true
        
        # Find current active rules starting with -a but without arch=b32 or arch=b64
        auditctl -l 2> /dev/null | awk '/^[[:space:]]*-a/ && !/^[[:space:]]*#/ && !/arch=b32/ && !/arch=b64/ {print}' > "${__current_no_arch_file}" 2> /dev/null || true
        
        # Count current unique keys and no-arch rules
        local __current_unique_keys_count __current_no_arch_count
        __current_unique_keys_count=$(wc -l < "${__current_keys_file}" 2> /dev/null | tr -d ' ')
        __current_no_arch_count=$(wc -l < "${__current_no_arch_file}" 2> /dev/null | tr -d ' ')
        
        REPORT[current_unique_keys]="${__current_unique_keys_count:-0}"
        REPORT[current_no_arch_rules]="${__current_no_arch_count:-0}"
        
        # Store the current keys and no-arch rules for display
        if [[ -f "${__current_keys_file}" ]]; then
            REPORT[current_keys_list]="$(tr '\n' ',' < "${__current_keys_file}" 2> /dev/null | sed 's/,$//')"
        fi
        if [[ -f "${__current_no_arch_file}" ]]; then
            REPORT[current_no_arch_list]="$(head -10 "${__current_no_arch_file}" 2> /dev/null | tr '\n' '|' | sed 's/|$//')"
        fi
        
        # Analyze key usage in audit logs
        local __keys_with_events=0 __total_key_events=0
        if [[ -f "${__current_keys_file}" ]] && [[ -s "${__current_keys_file}" ]] && check_command "ausearch"; then
            local __key_usage_file
            __key_usage_file="$(create_temp_file "key_usage")"
            
            while IFS= read -r key; do
                [[ -n "${key}" ]] || continue
                local __key_event_count
                # Search for events with this key in the last 24 hours
                __key_event_count=$(ausearch -k "${key}" --start today 2> /dev/null | grep -c "type=" 2> /dev/null || echo "0")
                if [[ "${__key_event_count}" -gt 0 ]]; then
                    __keys_with_events=$((__keys_with_events + 1))
                    __total_key_events=$((__total_key_events + __key_event_count))
                    printf '%s:%s\n' "${key}" "${__key_event_count}" >> "${__key_usage_file}"
                fi
            done < "${__current_keys_file}"
            
            # Calculate percentage of keys with events
            local __total_keys __key_usage_percentage
            __total_keys=$(wc -l < "${__current_keys_file}" 2> /dev/null | tr -d ' ')
            if [[ "${__total_keys}" -gt 0 ]]; then
                __key_usage_percentage=$(awk -v used="${__keys_with_events}" -v total="${__total_keys}" 'BEGIN{ printf "%.1f", (used*100)/total }')
            else
                __key_usage_percentage="0.0"
            fi
            
            REPORT[keys_with_events]="${__keys_with_events}"
            REPORT[total_key_events]="${__total_key_events}"
            REPORT[key_usage_percentage]="${__key_usage_percentage}"
            REPORT[total_defined_keys]="${__total_keys}"
            
            # Store top active keys (up to 10)
            if [[ -f "${__key_usage_file}" ]]; then
                REPORT[active_keys_list]="$(sort -t: -k2 -nr "${__key_usage_file}" 2> /dev/null | head -10 | cut -d: -f1 | tr '\n' ',' | sed 's/,$//')"
            fi
            
            rm -f "${__key_usage_file}" 2> /dev/null || true
        else
            REPORT[keys_with_events]="0"
            REPORT[total_key_events]="0"
            REPORT[key_usage_percentage]="0.0"
            REPORT[total_defined_keys]="${REPORT[current_unique_keys]:-0}"
        fi
        
        # Clean up temp files
        rm -f "${__current_keys_file}" "${__current_no_arch_file}" 2> /dev/null || true
    fi

    # Generate audit reports
    generate_audit_reports

    log_message "Info:  ✅ ==============================================================================="
    log_message "Info:  ✅ FINAL AUDIT TEST REPORT"
    log_message "Info:  ✅ ==============================================================================="
    log_message "Info:  ✅ Script Version:           ${VERSION}"
    log_message "Info:  ✅ Platform:                 ${PLATFORM}"
    log_message "Info:  ✅ Test Date:                ${TIMESTAMP}"
    log_message "Info:  ✅ Log File:                 ${LOG_FILE}"
    local __mode_line
    if [[ "${DRY_RUN}" == "true" ]]; then
        __mode_line="DRY RUN"
    else
        __mode_line="NORMAL"
    fi
    log_message "Info:  ✅ Mode:                     ${__mode_line}"
    log_message "Info:  ✅ -------------------------------------------------------------------------------"
    log_message "Info:  ✅ CONFIGURATION CHANGES:"
    log_message "Info:  ✅   Backups Created:        ${REPORT[backups_created]}"
    log_message "Info:  ✅   Configs Modified:       ${REPORT[configs_modified]}"
    log_message "Info:  ✅   Logs Cleared (runs):    ${REPORT[logs_cleared]:-0}"
    log_message "Info:  ✅ -------------------------------------------------------------------------------"
    log_message "Info:  ✅ AUDIT RULE VALIDATION:"

    # Include final reload status and active rules count
    if [[ "${PLATFORM}" == "Linux" ]] && check_command "auditctl"; then
        local __reload_status
        if [[ "${REPORT[final_rules_reload]:-0}" -eq 1 ]]; then
            __reload_status="yes"
        else
            __reload_status="no"
        fi
        log_message "Info:  ✅   Final Rules Reload:     ${__reload_status}"
        if [[ -n "${REPORT[final_rules_reload_augenrules]:-}" ]]; then
            local __augen_status
            if [[ "${REPORT[final_rules_reload_augenrules]:-0}" -eq 1 ]]; then __augen_status="yes"; else __augen_status="no"; fi
            log_message "Info:  ✅     - augenrules --load:  ${__augen_status}"
        fi
        if [[ -n "${REPORT[final_rules_reload_systemctl]:-}" ]]; then
            local __sys_status
            if [[ "${REPORT[final_rules_reload_systemctl]:-0}" -eq 1 ]]; then __sys_status="yes"; else __sys_status="no"; fi
            log_message "Info:  ✅     - systemctl reload:   ${__sys_status}"
        fi
        log_message "Info:  ✅   Active Rules (final):   ${REPORT[final_loaded_rules]:-0}"
        # Print dir/path arch counts and deltas
        if [[ -n "${REPORT[initial_dir_b32]:-}" || -n "${REPORT[current_dir_b32]:-}" ]]; then
            log_message "Info:  ✅   Dir rules b32:          before(a)=${REPORT[initial_dir_b32]:-0}  now(c)=${REPORT[current_dir_b32]:-0}  (a-c)=${REPORT[delta_dir_b32]:-0}"
            log_message "Info:  ✅   Dir rules b64:          before(b)=${REPORT[initial_dir_b64]:-0}  now(d)=${REPORT[current_dir_b64]:-0}  (b-d)=${REPORT[delta_dir_b64]:-0}"
            log_message "Info:  ✅   Path rules b32:         before(e)=${REPORT[initial_path_b32]:-0} now(g)=${REPORT[current_path_b32]:-0} (e-g)=${REPORT[delta_path_b32]:-0}"
            log_message "Info:  ✅   Path rules b64:         before(f)=${REPORT[initial_path_b64]:-0} now(h)=${REPORT[current_path_b64]:-0} (f-h)=${REPORT[delta_path_b64]:-0}"
            log_message "Info:  ✅   No-Arch rules:          before=${REPORT[initial_no_arch_rules]:-0}  now=${REPORT[current_no_arch_rules]:-0}  delta=$((${REPORT[initial_no_arch_rules]:-0} - ${REPORT[current_no_arch_rules]:-0}))"
            log_message "Info:  ✅   Unique Key types:       before=${REPORT[initial_unique_keys]:-0}  now=${REPORT[current_unique_keys]:-0}  delta=$((${REPORT[initial_unique_keys]:-0} - ${REPORT[current_unique_keys]:-0}))"
            log_message "Info:  ✅ -------------------------------------------------------------------------------"
            log_message "Info:  ✅ KEY ANALYSIS:"
            log_message "Info:  ✅   Unique Keys (initial):  ${REPORT[initial_unique_keys]:-0}"
            log_message "Info:  ✅   Unique Keys (current):  ${REPORT[current_unique_keys]:-0}"
            log_message "Info:  ✅   No-Arch Rules (initial): ${REPORT[initial_no_arch_rules]:-0}"
            log_message "Info:  ✅   No-Arch Rules (current): ${REPORT[current_no_arch_rules]:-0}"
            log_message "Info:  ✅ -------------------------------------------------------------------------------"
            log_message "Info:  ✅ KEY USAGE IN LOGS (today):"
            log_message "Info:  ✅   Total Defined Keys:     ${REPORT[total_defined_keys]:-0}"
            log_message "Info:  ✅   Keys with Events:       ${REPORT[keys_with_events]:-0}"
            log_message "Info:  ✅   Usage Percentage:       ${REPORT[key_usage_percentage]:-0.0}%"
            log_message "Info:  ✅   Total Key Events:       ${REPORT[total_key_events]:-0}"
            if [[ -n "${REPORT[active_keys_list]:-}" ]]; then
                log_message "Info:  ✅   Most Active Keys:       ${REPORT[active_keys_list]}"
            fi
            if [[ -n "${REPORT[current_keys_list]:-}" ]]; then
                log_message "Info:  ✅   Current Key Types:      ${REPORT[current_keys_list]}"
            fi
            if [[ -n "${REPORT[current_no_arch_list]:-}" ]]; then
                log_message "Info:  ✅   No-Arch Rules (sample): ${REPORT[current_no_arch_list]}"
            fi
        fi
    fi

    # Show first pass results
    if [[ "${REPORT[rules_tested_first_pass]:-0}" -gt 0 ]]; then
        log_message "Info:  ✅   First Pass (Before Package Installation):"
        log_message "Info:  ✅     Rules Tested:         ${REPORT[rules_tested_first_pass]:-0}"
        log_message "Info:  ✅     Rules Successful:     ${REPORT[rules_successful_first_pass]:-0}"
        log_message "Info:  ✅     Rules Failed:         ${REPORT[rules_failed_first_pass]:-0}"
        local first_pass_rate_str
        first_pass_rate_str=$(awk -v s="${REPORT[rules_successful_first_pass]:-0}" -v t="${REPORT[rules_tested_first_pass]:-0}" 'BEGIN{ if(t>0){ printf "%.2f", (s*100)/t } else { printf "0.00" } }')
        first_pass_rate_str=${first_pass_rate_str/./,}
        log_message "Info:  ✅     Success Rate:         ${first_pass_rate_str}%"
    fi

    # Show second pass results if available
    if [[ "${REPORT[rules_tested_second_pass]:-0}" -gt 0 ]]; then
        log_message ""
        log_message "Info:  ✅   Second Pass (After Package Installation):"
        log_message "Info:  ✅     Rules Tested:         ${REPORT[rules_tested_second_pass]:-0}"
        log_message "Info:  ✅     Rules Successful:     ${REPORT[rules_successful_second_pass]:-0}"
        log_message "Info:  ✅     Rules Failed:         ${REPORT[rules_failed_second_pass]:-0}"
        local second_pass_rate_str
        second_pass_rate_str=$(awk -v s="${REPORT[rules_successful_second_pass]:-0}" -v t="${REPORT[rules_tested_second_pass]:-0}" 'BEGIN{ if(t>0){ printf "%.2f", (s*100)/t } else { printf "0.00" } }')
        second_pass_rate_str=${second_pass_rate_str/./,}
        log_message "Info:  ✅     Success Rate:         ${second_pass_rate_str}%"

        # Show improvement
        local improvement
        improvement=$((REPORT[rules_successful_second_pass] - REPORT[rules_successful_first_pass]))
        if [[ "${improvement}" -gt 0 ]]; then
            log_message ""
            log_message "Info:  ✅ IMPROVEMENT:         +${improvement} rules after package installation"
        fi
    elif [[ "${REPORT[rules_tested]:-0}" -gt 0 ]]; then
        # Show single pass results (for backward compatibility)
        log_message "Info:  ✅   Rules Tested:           ${REPORT[rules_tested]:-0}"
        log_message "Info:  ✅   Rules Successful:       ${REPORT[rules_successful]:-0}"
        log_message "Info:  ✅   Rules Failed:           ${REPORT[rules_failed]:-0}"
        local rule_success_rate_str
        rule_success_rate_str=$(awk -v s="${REPORT[rules_successful]:-0}" -v t="${REPORT[rules_tested]:-0}" 'BEGIN{ if(t>0){ printf "%.2f", (s*100)/t } else { printf "0.00" } }')
        rule_success_rate_str=${rule_success_rate_str/./,}
        log_message "Info:  ✅   Rule Success Rate:      ${rule_success_rate_str}%"
    fi

    log_message "Info:  ✅ -------------------------------------------------------------------------------"
    log_message "Info:  ✅ TEST RESULTS:"
    log_message "Info:  ✅   Directories Tested:     ${REPORT[directories_tested]:-0}"
    log_message "Info:  ✅   Total Actions Executed: ${REPORT[executed_total]}"
    log_message "Info:  ✅   Events Recognized:      ${REPORT[recognized_total]}"
    log_message "Info:  ✅   Events Not Recognized:  ${REPORT[unrecognized_total]}"
    log_message "Info:  ✅   Actions Skipped:        ${REPORT[skipped_total]}"
    log_message "Info:  ✅   Edge Case Tests:        ${REPORT[edge_case_tests]:-0}"
    log_message "Info:  ✅   Failure Scenario Tests: ${REPORT[failure_scenario_tests]:-0}"
    log_message "Info:  ✅   Platform Edge Cases:    ${REPORT[platform_edge_case_tests]:-0}"
    log_message "Info:  ✅   Process Tests (total):  ${REPORT[process_tests_total]:-0}"
    log_message "Info:  ✅     - Injection:          ${REPORT[process_injection_tests]:-0}"
    log_message "Info:  ✅     - Memory Dump:        ${REPORT[process_memdump_tests]:-0}"
    log_message "Info:  ✅     - Signals:            ${REPORT[process_signal_tests]:-0}"
    log_message "Info:  ✅     - Priority:           ${REPORT[process_priority_tests]:-0}"
    log_message "Info:  ✅   File System Tests:      ${REPORT[fs_tests_total]:-0}"
    log_message "Info:  ✅     - Hardlink:           ${REPORT[fs_hardlink_tests]:-0}"
    log_message "Info:  ✅     - Symlink:            ${REPORT[fs_symlink_tests]:-0}"
    log_message "Info:  ✅     - Perms/Ownership:    ${REPORT[fs_perm_tests]:-0}"
    log_message "Info:  ✅     - Extended Attrs:     ${REPORT[fs_xattr_tests]:-0}"
    log_message "Info:  ✅     - Truncation:         ${REPORT[fs_trunc_tests]:-0}"
    log_message "Info:  ✅   Credential Tests:       ${REPORT[cred_tests_total]:-0}"
    log_message "Info:  ✅     - Shadow Access:      ${REPORT[cred_shadow_tests]:-0}"
    log_message "Info:  ✅     - Dump Simulation:    ${REPORT[cred_dump_tests]:-0}"
    log_message "Info:  ✅     - Kerberos Access:    ${REPORT[cred_kerb_tests]:-0}"
    log_message "Info:  ✅     - Sudo Token:         ${REPORT[cred_sudo_tests]:-0}"
    log_message "Info:  ✅   Timing Tests:           ${REPORT[time_tests_total]:-0}"
    log_message "Info:  ✅     - Clock Check:        ${REPORT[time_clock_tests]:-0}"
    log_message "Info:  ✅     - Scheduling Sim:     ${REPORT[time_schedule_tests]:-0}"
    log_message "Info:  ✅     - Service Timing:     ${REPORT[time_service_tests]:-0}"

    # LOAD TEST report
    if [[ ${REPORT[load_test_iterations]:-0} -gt 0 ]]; then
        log_message "Info:  ✅   Load Test:             Executed"
        log_message "Info:  ✅     - Iterations:        ${REPORT[load_test_iterations]:-0}"
        log_message "Info:  ✅     - Copies:            ${REPORT[load_test_copies]:-0}"
        log_message "Info:  ✅     - Moves:             ${REPORT[load_test_moves]:-0}"
        log_message "Info:  ✅     - Deletes:           ${REPORT[load_test_deletes]:-0}"

        # Elapsed time and throughput
        local lt_elapsed
        lt_elapsed=${REPORT[load_test_elapsed_secs]:-0}
        log_message "Info:  ✅     - Elapsed (s):       ${lt_elapsed}"
        log_message "Info:  ✅     - Ops Total:         ${REPORT[load_test_ops_total]:-0}"

        if [[ ${lt_elapsed} -gt 0 ]]; then
            local copies_per_s moves_per_s deletes_per_s total_per_s
            copies_per_s=$(awk -v n="${REPORT[load_test_copies]:-0}" -v e="${lt_elapsed}" 'BEGIN{ if(e>0){ printf "%.2f", n/e } else { printf "0.00" } }')
            moves_per_s=$(awk -v n="${REPORT[load_test_moves]:-0}" -v e="${lt_elapsed}" 'BEGIN{ if(e>0){ printf "%.2f", n/e } else { printf "0.00" } }')
            deletes_per_s=$(awk -v n="${REPORT[load_test_deletes]:-0}" -v e="${lt_elapsed}" 'BEGIN{ if(e>0){ printf "%.2f", n/e } else { printf "0.00" } }')
            total_per_s=$(awk -v n="${REPORT[load_test_ops_total]:-0}" -v e="${lt_elapsed}" 'BEGIN{ if(e>0){ printf "%.2f", n/e } else { printf "0.00" } }')

            copies_per_s=${copies_per_s/./,}
            moves_per_s=${moves_per_s/./,}
            deletes_per_s=${deletes_per_s/./,}
            total_per_s=${total_per_s/./,}

            log_message "Info:  ✅     - Copies/sec:        ${copies_per_s}"
            log_message "Info:  ✅     - Moves/sec:         ${moves_per_s}"
            log_message "Info:  ✅     - Deletes/sec:       ${deletes_per_s}"
            log_message "Info:  ✅     - Total ops/sec:     ${total_per_s}"
        fi
    else
        log_message "Info:  ✅   Load Test:             Skipped"
    fi

    total_tests=$((REPORT[recognized_total] + REPORT[unrecognized_total]))
    if [[ ${total_tests} -gt 0 ]]; then
        local success_rate_str
        success_rate_str=$(awk -v s="${REPORT[recognized_total]:-0}" -v t="${total_tests:-0}" 'BEGIN{ if(t>0){ printf "%.2f", (s*100)/t } else { printf "0.00" } }')
        success_rate_str=${success_rate_str/./,}
        log_message "Info:  ✅   Success Rate:             ${success_rate_str}%"
    else
        log_message "Info:  ✅   Success Rate:             N/A (no audit tests completed)"
    fi

    # Check if auditd is running
    if [[ "${PLATFORM}" == "Linux" ]]; then
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        log_message "Info:  ✅ Audit Service Status:"
        if check_command "systemctl"; then
            if systemctl is-active auditd > /dev/null 2>&1; then
                log_message "Info:  ✅ auditd is running"
            else
                log_message "❌ auditd is NOT running"
                log_message "Tip: Check 'journalctl -xe' for more details"
            fi
        fi
    fi

    if [[ "${BACKUP_CONFIGS}" == "true" ]] && [[ "${DRY_RUN}" != "true" ]]; then
        log_message "Info:  ✅ -------------------------------------------------------------------------------"
        log_message "Info:  ✅ RESTORE INFORMATION:"
        log_message "Info:  ✅   Backup Directory:       ${RESTORE_POINT_DIR}"
        log_message "Info:  ✅   To restore:            sudo ${RESTORE_POINT_DIR}/restore.sh"
    fi

    log_message "Info:  ✅ ==============================================================================="
}

# ==============================================================================
# MAIN EXECUTION FLOW
# ==============================================================================

main() {
    local num_rules
    local audit_enabled
    local file

    # Parse command-line arguments FIRST
    parse_arguments "$@"

    # Create secure temporary directory
    TEMP_DIR="$(mktemp -d)"
    trap 'rm -f -r -v "${TEMP_DIR}"' EXIT

    # Initialize LOG_FILE after TEMP_DIR is created
    LOG_FILE="${TEMP_DIR}/auditd_test_report_${TIMESTAMP//[:-]/}.log"

    # NOW set RESTORE_POINT_DIR based on parsed arguments
    if [[ -n "${CUSTOM_BACKUP_DIR:-}" ]]; then
        # Sanitize the custom backup directory to prevent directory traversal
        local sanitized_backup_dir
        sanitized_backup_dir="$(sanitize_directory_path "${CUSTOM_BACKUP_DIR}")"
        if [[ -n "${sanitized_backup_dir}" ]]; then
            RESTORE_POINT_DIR="${sanitized_backup_dir}"
        else
            RESTORE_POINT_DIR="/var/backups/auditd_test_${TIMESTAMP//[:-]/}"
        fi
    else
        RESTORE_POINT_DIR="/var/backups/auditd_test_${TIMESTAMP//[:-]/}"
    fi

    log_message "SECURE AUDITD TEST SCRIPT v${VERSION} - STARTING"
    log_message "==============================================================================="
    log_message "Platform: ${PLATFORM}"
    log_message "Script: ${SCRIPT_NAME}"
    log_message "Path: ${SCRIPT_PATH}"
    log_message "Timestamp: ${TIMESTAMP}"
    log_message "Date: ${DIRDATE}"
    local __start_mode
    if [[ "${DRY_RUN}" == "true" ]]; then
        __start_mode="DRY RUN"
    else
        __start_mode="NORMAL"
    fi
    log_message "Mode: ${__start_mode}"

    collect_platform_information

    # Check for root privileges
    if [[ "${EUID}" -ne 0 ]]; then
        log_message "Error: ❌ This script must be run with sudo or as root"
        exit 1
    fi

    # Check prerequisites
    check_prerequisites

    # Create restore point
    create_restore_point

    create_common_home_directories

    # Initial audit system check
    log_message "Info:  ✅ === Initial Audit System Check ==="
    if check_command "auditctl"; then
        log_message "Info:  ✅ Current audit status:"
        auditctl -s 2>&1 | tee -a "${LOG_FILE}" 2>&1 || true

        log_message "Info:  ✅ Number of loaded rules:"
        num_rules="$(auditctl -l 2> /dev/null | wc -l || printf "0\n")"
        log_message "Info:  ✅  Currently loaded: ${num_rules} rules"

        # Check if audit is enabled
        audit_enabled="$(auditctl -s 2> /dev/null | grep "^enabled" | awk '{print $2}' || printf "unknown\n")"
        if [[ "${audit_enabled}" == "1" ]]; then
            log_message "Info:  ✅  Audit subsystem is ENABLED"
        elif [[ "${audit_enabled}" == "0" ]]; then
            log_message "❌ Audit subsystem is DISABLED"
        else
            log_message "⚠️  Audit subsystem status: ${audit_enabled}"
        fi
    else
        log_message "Warning: ⚠️  auditctl command not found - auditd may not be installed"
    fi

    # Detect and verify commands
    detect_platform_commands

    # Synchronize system clock
    synchronize_system_clock

    # Install dependencies
    install_dependencies

    # Install Rust toolchain and crates prior to Rust tests
    if [[ "${INTERACTIVE_MODE}" == "true" ]]; then
        if confirm_action "Install Rust toolchain (rustup)?"; then
            install_rust_toolchain
        else
            log_message "Info:  ✅ Skipping Rust toolchain installation"
        fi
        if confirm_action "Install specified Rust crates via cargo?"; then
            install_rust_crates
        else
            log_message "Info:  ✅ Skipping Rust crate installation"
        fi
    else
        install_rust_toolchain
        install_rust_crates
    fi

    # Configure auditd (Linux only)
    if [[ "${PLATFORM}" == "Linux" ]]; then
        configure_linux_auditd
    else
        log_message "Info: Skipping auditd configuration on non-Linux platform"
    fi

    # Set up test users
    setup_test_users

    # Clear logs before running tests (default). In interactive mode, ask.
    if [[ "${CLEAR_LOGS}" != "false" ]]; then
        if [[ "${INTERACTIVE_MODE}" == "true" ]]; then
            if confirm_action "Clear journals and truncate audit logs before tests?"; then
                clear_logs_before_tests
            else
                log_message "Info:  ✅ Skipping pre-test log clearing"
            fi
        else
            clear_logs_before_tests
        fi
    fi


    # Run audit tests
    run_audit_tests

    collect_platform_information

    # Generate final report
    generate_final_report

    # Generate validation report
    generate_validation_report

    # Print completion info
    printf "Info:  ✅ Script completed successfully\n"
    printf "Info:  ✅ Script Name: %s\n" "${SCRIPT_NAME}"
    printf "Info:  ✅ Script Path: %s\n" "${SCRIPT_PATH}"
    printf "Info:  ✅ Version: %s\n" "${VERSION}"
    printf "Info:  ✅ Platform: %s\n" "${PLATFORM}"
    printf "Info:  ✅ Log File: %s\n" "${LOG_FILE}"
    local __end_mode
    if [[ "${DRY_RUN}" == "true" ]]; then
        __end_mode="DRY RUN"
    else
        __end_mode="NORMAL"
    fi
    printf "Info:  ✅ Mode: %s\n" "${__end_mode}"

    if [[ "${BACKUP_CONFIGS}" == "true" ]] && [[ "${DRY_RUN}" != "true" ]]; then
        printf "Info:  ✅ Restore Point: %s\n" "${RESTORE_POINT_DIR}"
    fi

    log_message "Info:  ✅ ==============================================================================="
    log_message "Info:  ✅ SCRIPT EXECUTION COMPLETED SUCCESSFULLY"
    log_message "Info:  ✅ ==============================================================================="
}

# ==============================================================================
# SCRIPT ENTRY POINT
# ==============================================================================

# Only run main if script is executed directly (not sourced)
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi

print_script_info() {
    local script_name
    local script_path
    local script_path_with_name

    script_name="$(basename "${0}")"
    script_path="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")" > /dev/null 2>&1 && pwd -P)"
    script_path_with_name="${script_path}/${script_name}"

    printf "Info:  ✅ script_name: %s\n" "${script_name}"
    printf "Info:  ✅ script_path: %s\n" "${script_path}"
    printf "Info:  ✅ script_path_with_name: %s\n" "${script_path_with_name}"
    printf "Info:  ✅ Script finished\n"
}

print_script_info

exit 0
