#!/usr/bin/env bash
#
# SPDX-License-Identifier: Apache-2.0
#
# Author: Pierre Gronau <Pierre.Gronau@ndaal.eu>
# Copyright 2025
# License: All content is licensed under the terms of the <Apache 2.0>
# Developed on: Debian 12.11x; macOS Sequoia x86 architecture
# Tested on: Debian 12.11x; macOS Sequoia x86 architecture
#
# Description:
# This script provides comprehensive repository management, security analysis, and automation
# for development projects. It streamlines DevOps workflows by automating security scanning,
# code quality checks, infrastructure validation, and repository maintenance tasks. The script
# is designed to work seamlessly across different infrastructure-as-code tools and maintain
# high security and quality standards throughout the development lifecycle.
#
# Core Functionality:
# 1. **Repository Management & Git Operations**:
#    - Enhanced Git operations with comprehensive Git LFS support
#    - Automated pull/push operations with conflict resolution
#    - Git LFS health monitoring and troubleshooting
#    - Repository structure analysis and documentation generation
#    - Automated cleanup of temporary and unwanted files
#
# 2. **Security Analysis & Compliance**:
#    - Infrastructure security scanning using Checkov for multiple frameworks
#    - Container security analysis with Hadolint for Dockerfiles
#    - Ansible playbook security validation with ansible-lint
#    - OpenSSF Scorecard security assessment
#    - SBOM (Software Bill of Materials) generation and vulnerability scanning
#    - Automated security policy and community health file creation
#
# 3. **Code Quality & Standards**:
#    - Shell script analysis and formatting using Shellcheck and shfmt
#    - SPDX license header management for compliance
#    - Comprehensive code statistics and file inventory using tokei
#    - File integrity verification through SHA-512 checksum generation
#    - Cross-platform compatibility (Debian/Ubuntu and macOS)
#
# 4. **Infrastructure-as-Code Support**:
#    - Multi-framework support: Ansible, Terraform, OpenTofu, Pulumi
#    - Automated configuration file generation for each framework
#    - Directory structure creation and maintenance
#    - Security scanning and compliance checking for IaC files
#    - Best practices enforcement through linting and validation
#
# 5. **Advanced Git LFS Integration**:
#    - Comprehensive LFS configuration with predefined tracking patterns
#    - Automatic LFS health checking and issue detection
#    - Enhanced troubleshooting and recovery for missing LFS objects
#    - Optimized tracking for SBOM files, security scan results, and artifacts
#    - Storage usage monitoring and reporting
#
# 6. **Error Handling & Reliability**:
#    - Advanced error trapping with detailed context and recovery suggestions
#    - Input validation and path traversal protection
#    - Comprehensive logging with timestamps and structured output
#    - Graceful degradation when optional tools are unavailable
#    - Cleanup operations with safety checks and verification
#
# 7. **Automation & CI/CD Integration**:
#    - Parallel processing support for performance optimization
#    - Multiple output formats for various CI/CD pipeline integrations
#    - Safe git operations with automatic conflict detection
#    - Configurable scan result management and artifact packaging
#    - Environment validation and dependency checking
#
# 8. **Compliance & Documentation**:
#    - Automated creation of community health files (CODE_OF_CONDUCT, SECURITY.md)
#    - Repository documentation generation (structure analysis, content summaries)
#    - License management and SPDX header compliance
#    - Vulnerability disclosure policy setup
#    - robots.txt and web compliance file management
#
# Supported Frameworks & Tools:
# - Git LFS for large file management
# - Ansible (with ansible-lint and ansible.cfg configuration)
# - Terraform (with security scanning)
# - OpenTofu (with security scanning)
# - Pulumi (with security scanning)
# - Docker/Podman (with Hadolint container scanning)
# - Checkov (infrastructure security scanning)
# - Shellcheck (shell script analysis)
# - shfmt (shell script formatting)
# - tokei (code statistics)
# - OpenSSF Scorecard (security assessment)
# - SBOM tools (syft, cyclonedx, spdx)
#
# Output Formats:
# - JSON, SARIF, XML, CLI text formats for security scan results
# - Structured reports for CI/CD integration
# - Human-readable summaries and detailed analysis
# - Checksums and integrity verification files
# - Comprehensive logging and audit trails
#
# Security Features:
# - Input validation and sanitization
# - Path traversal attack prevention
# - Safe file operations with verification
# - Secure download operations with certificate validation
# - Comprehensive error handling with security context
# - No elevation of privileges required
#
# Dependencies:
# Required: git, git-lfs, wget, curl, tokei, tree, shasum, sha512sum, sha3sum
# Framework-specific: ansible-lint, checkov, hadolint, scorecard, yamllint, 
#                    shellcheck, shfmt
# Optional: parallel, b2sum, b3sum, k12sum, md5sum, sha1sum, twoxhash,
#           crc32csum, crc32csum, csum
#
# Integrate separate script: create_checksums.sh
#
# Optioal: cofiguration file called checki_git.config
#
# Key options:
#
# -h, --help — show help and exit.
#
# -V, --version — display version and exit.
# 
# -c, --commit MESSAGE — custom commit message.
#
# -v, --verbose — enable verbose (debug) mode.
#
# -q, --quiet — suppress all console output.
#
# -l, --log FILE — save output to a log file.
#
# Enable strict mode
set -o errexit  # Exit on error
set -o errtrace # Exit on error in functions
set -o nounset  # Exit on undefined variables
set -o pipefail # Exit on pipe failures
# set -o xtrace # Uncomment for debugging

# Set safe field separator
# nosemgrep: ifs-tampering
IFS=$'\n\t'

# Color definitions
NC='\033[0m' # No Color
readonly NC

RED="\033[0;31m"
readonly RED

GREEN="\033[0;32m"
readonly GREEN

YELLOW="\033[1;33m"
readonly YELLOW

BLUE="\033[0;34m"
readonly BLUE

CYAN='\033[0;36m'
readonly CYAN

WHITE='\033[1;37m'
readonly WHITE

printf "${RED}Info:${NC} Current ${RED}RED${NC}: %s\n" "${RED}"
printf "${GREEN}Info:${NC} Current ${GREEN}GREEN${NC}: %s\n" "${GREEN}"
printf "${YELLOW}Info:${NC} Current ${YELLOW}YELLOW${NC}: %s\n" "${YELLOW}"
printf "${BLUE}Info:${NC} Current ${BLUE}BLUE${NC}: %s\n" "${BLUE}"
printf "${CYAN}Info:${NC} Current ${CYAN}CYAN${NC}: %s\n" "${CYAN}"
printf "${WHITE}Info:${NC} Current ${WHITE}WHITE${NC}: %s\n" "${WHITE}"
printf "${NC}Info:${NC} Current NC: %s\n\n" "${NC}"

# Script name and path for better logging
SCRIPT_NAME="$(basename "${0}")"
readonly SCRIPT_NAME
printf "Info: Current SCRIPT_NAME: %s\n" "${SCRIPT_NAME}"

SCRIPT_PATH="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd -P)"
readonly SCRIPT_PATH
printf "Info: Current SCRIPT_PATH: %s\n" "${SCRIPT_PATH}"

SCRIPT_PATH_WITH_NAME="${SCRIPT_PATH}/${SCRIPT_NAME}"
readonly SCRIPT_PATH_WITH_NAME
printf "Info: Current SCRIPT_PATH_WITH_NAME: %s\n" "${SCRIPT_PATH_WITH_NAME}"

# Initialize global variables for command line options
CUSTOM_COMMIT_MESSAGE=""
printf "Info: Current CUSTOM_COMMIT_MESSAGE: %s\n" "${CUSTOM_COMMIT_MESSAGE}"

VERBOSE_MODE="false"
printf "Info: Current VERBOSE_MODE: %s\n" "${VERBOSE_MODE}"

QUIET_MODE="false"
printf "Info: Current QUIET_MODE: %s\n" "${QUIET_MODE}"

LOG_FILE=""
printf "Info: Current LOG_FILE: %s\n" "${LOG_FILE}"

VERSION="0.7.152"
readonly VERSION
printf "Info: Current VERSION: %s\n" "${VERSION}"

# Function to display help
show_help() {
	cat <<EOF
Usage: ${SCRIPT_NAME} [OPTIONS]

DESCRIPTION:
    Comprehensive repository management, security analysis, and automation script
    for development projects. Streamlines DevOps workflows by automating security 
    scanning, code quality checks, infrastructure validation, and repository 
    maintenance tasks.

OPTIONS:
    -h, --help              Show this help message and exit
    -V, --version           Show version information and exit
    -c, --commit MESSAGE    Use custom commit message instead of default automated message
    -v, --verbose           Enable verbose mode (detailed debug output)
    -q, --quiet             Suppress all console output (quiet mode)
    -l, --log FILE          Write all output to specified log file

EXAMPLES:
    ${SCRIPT_NAME}                                         # Run with default settings
    ${SCRIPT_NAME} --verbose                               # Run with detailed debug output
    ${SCRIPT_NAME} -c "feat: add new feature"              # Run with custom commit message
    ${SCRIPT_NAME} --commit "fix: resolve bug" --verbose    # Custom commit with verbose output
    ${SCRIPT_NAME} --quiet                                 # Run silently with no console output
    ${SCRIPT_NAME} --log /path/to/logfile.log               # Log all output to file
    ${SCRIPT_NAME} --quiet --log output.log                # Silent mode with logging to file

FEATURES:
    • Repository Management & Git Operations with Git LFS support
    • Security Analysis & Compliance (Checkov, ansible-lint, Hadolint)
    • Code Quality & Standards (Shellcheck, shfmt, yamllint)
    • Infrastructure-as-Code Support (Ansible, Terraform, OpenTofu, Pulumi)
    • SBOM Generation and Vulnerability Scanning
    • OpenSSF Scorecard Security Assessment
    • Automated Documentation Generation
    • Optional a configuration file: checkin_git.config	

DEPENDENCIES:
    Required: git, git-lfs, wget, curl, tokei, tree, sha512sum, sha3sum
    Security: ansible-lint, checkov, hadolint, scorecard
    Optional: parallel (for performance optimization)

AUTHOR:
    Pierre Gronau <Pierre.Gronau@ndaal.eu>

LICENSE:
    Apache 2.0
EOF
}

# Function to display version
show_version() {
	printf "%s Info: version %s\n" "${SCRIPT_NAME}" "${VERSION}"
	printf "Info: Copyright 2025 ndaal Gesellschaft für Sicherheit in der Informationstechnik mbH & Co KG\n"
	printf "Info: Licensed under the Apache License, Version 2.0\n"
	printf "\nInfo: Platform: %s\n" "$(uname -s)"
	printf "Info: Bash version: %s\n" "${BASH_VERSION}"

	# Show dependency status
	printf "\nInfo: Dependency Status:\n"
	local deps=("git" "git-lfs" "wget" "curl" "tokei" "tree" "sha512sum" "sha3sum")
	for dep in "${deps[@]}"; do
		if command -v "${dep}" >/dev/null 2>&1; then
			printf "  ✓ %s: Available\n" "${dep}"
		else
			printf "  ✗ %s: Missing\n" "${dep}"
		fi
	done

	local optional_deps=(
		"ansible-lint"
		"checkov"
		"hadolint"
		"scorecard"
		"parallel"
		"yamllint"
		"shellcheck"
		"shfmt"
		"b2sum"
		"b3sum"
		"k12sum"
		"md5sum"
		"sha1sum"
		"twoxhash"
		"crc32csum"
		"crc32csum"
		"csum"
	)
	printf "\nInfo: Optional Dependencies:\n"
	for dep in "${optional_deps[@]}"; do
		if command -v "${dep}" >/dev/null 2>&1; then
			printf "  ✓ %s: Available\n" "${dep}"
		else
			printf "  - %s: Not installed\n" "${dep}"
		fi
	done
}

# Function to finalize logging (call at end of script)
finalize_logging() {
	if [[ -n "${LOG_FILE}" ]]; then
		local end_time
		end_time="$(date "+%Y-%m-%d %H:%M:%S")"

		# Add final log entry
		{
			printf "\nInfo: === Script Execution Summary ===\n"
			printf "Info: Script: %s\n" "${SCRIPT_NAME}"
			printf "Info: Version: %s\n" "${VERSION}"
			printf "Info: Completion Time: %s\n" "${end_time}"
			printf "Info: Final Status: SUCCESS\n"
			printf "Info: Log File: %s\n" "${LOG_FILE}"
			printf "Info: ============================\n"
		} >>"${LOG_FILE}" 2>/dev/null || true

		# If not in quiet mode, inform user where log was saved
		if [[ "${QUIET_MODE}" != "true" ]]; then
			printf "Info: Complete execution log saved to: %s\n" "${LOG_FILE}" >&2
		fi
	fi

	# Success case
	return 0
}

# Parse command line arguments
parse_arguments() {
	while [[ $# -gt 0 ]]; do
		case $1 in
		-h | --help)
			show_help
			exit 0
			;;
		-V | --version)
			show_version
			exit 0
			;;
		-c | --commit)
			if [[ -n "${2:-}" ]] && [[ "${2}" != -* ]]; then
				CUSTOM_COMMIT_MESSAGE="${2}"
				printf "Info: Using custom commit message: %s\n" "${CUSTOM_COMMIT_MESSAGE}"
				shift 2
			else
				printf "Error: ❌ --commit requires a commit message argument\n" >&2
				printf "Info: Usage: %s --commit \"your commit message\"\n" "${SCRIPT_NAME}" >&2
				exit 1
			fi
			;;
		-v | --verbose)
			VERBOSE_MODE="true"
			printf "Info: Verbose mode enabled\n"
			set -o xtrace # Enable detailed debug output
			shift
			;;
		-q | --quiet)
			QUIET_MODE="true"
			printf "Info: Quiet mode enabled\n"
			shift
			;;
		-l | --log)
			if [[ -n "${2:-}" ]] && [[ "${2}" != -* ]]; then
				LOG_FILE="${2}"
				printf "Info: Log file set to: %s\n" "${LOG_FILE}"
				shift 2
			else
				printf "Error: ❌ --log requires a log file path argument\n" >&2
				printf "Info: Usage: %s --log \"path/to/logfile.log\"\n" "${SCRIPT_NAME}" >&2
				exit 1
			fi
			;;
		-\?*)
			printf 'Warning: ⚠️  Unknown option (ignored): %s\n' "$1" >&2
			shift
			;;
		*)
			printf "Error: ❌ Unknown option: %s\n" "${1}" >&2
			printf "Info: Use --help for usage information.\n" >&2
			exit 1
			;;
		esac
	done
}

# Function to set up logging and output redirection
setup_logging() {
	# Validate log file path if provided
	if [[ -n "${LOG_FILE}" ]]; then
		# Check for path traversal attempts
		if [[ "${LOG_FILE}" == *".."* ]]; then
			printf "Error: ❌ Log file path contains unsafe components: %s\n" "${LOG_FILE}" >&2
			exit 1
		fi

		# Ensure log directory exists
		local log_dir="$(dirname "${LOG_FILE}")"
		if [[ ! -d "${log_dir}" ]]; then
			printf "Info: Creating log directory: %s\n" "${log_dir}"
			if ! mkdir -p -v "${log_dir}"; then
				printf "Error: ❌ Cannot create log directory: %s\n" "${log_dir}" >&2
				exit 1
			fi
		fi

		# Check if log file is writable
		if ! touch "${LOG_FILE}" 2>/dev/null; then
			printf "Error: ❌ Cannot write to log file: %s\n" "${LOG_FILE}" >&2
			exit 1
		fi

		# Clear the log file and add header
		{
			printf "Info: === Script Execution Log ===\n"
			printf "Info: Script: %s\n" "${SCRIPT_NAME}"
			printf "Info: Version: %s\n" "${VERSION}"
			printf "Info: Start Time: %s\n" "$(date "+%Y-%m-%dT%H:%M:%S")"
			printf "Info: Working Directory: %s\n" "${PWD}"
			printf "Info: Arguments: %s\n" "$*"
			printf "Info: Quiet Mode: %s\n" "${QUIET_MODE}"
			printf "Info: Verbose Mode: %s\n" "${VERBOSE_MODE}"
			printf "Info: ================================\n\n"
		} >"${LOG_FILE}"

		printf "Info: Log file initialized: %s\n" "${LOG_FILE}"
	fi

	# Set up output redirection based on mode
	if [[ -n "${LOG_FILE}" && "${QUIET_MODE}" == "true" ]]; then
		# Quiet mode with log file: redirect all output to log file only
		printf "Info: Redirecting all output to log file (quiet mode)\n"
		exec >>"${LOG_FILE}" 2>&1
	elif [[ -n "${LOG_FILE}" && "${QUIET_MODE}" != "true" ]]; then
		# Log file without quiet mode: output to both console and log file
		printf "Info: Enabling output to both console and log file\n"
		exec > >(tee -a "${LOG_FILE}") 2>&1
	elif [[ -z "${LOG_FILE}" && "${QUIET_MODE}" == "true" ]]; then
		# Quiet mode without log file: suppress all output
		printf "Info: Suppressing all console output (quiet mode)\n"
		exec >/dev/null 2>&1
	fi
	# If neither quiet nor log file specified, output normally to console
}

# Function to validate log file configuration
validate_log_configuration() {
	# Validate log file path if provided
	if [[ -n "${LOG_FILE}" ]]; then
		# Convert to absolute path for safety
		LOG_FILE="$(realpath "${LOG_FILE}" 2>/dev/null || echo "${LOG_FILE}")"

		# Additional security checks
		case "${LOG_FILE}" in
		*/dev/*)
			printf "Error: ❌ Log file cannot be in /dev directory: %s\n" "${LOG_FILE}" >&2
			exit 1
			;;
		*/proc/*)
			printf "Error: ❌ Log file cannot be in /proc directory: %s\n" "${LOG_FILE}" >&2
			exit 1
			;;
		*/sys/*)
			printf "Error: ❌ Log file cannot be in /sys directory: %s\n" "${LOG_FILE}" >&2
			exit 1
			;;
		esac

		# Check for write permissions to parent directory
		local log_dir="$(dirname "${LOG_FILE}")"
		if [[ ! -w "${log_dir}" ]] && [[ ! -w "${LOG_FILE}" ]]; then
			printf "Error: ❌ No write permission to log file or directory: %s\n" "${LOG_FILE}" >&2
			exit 1
		fi
	fi

	# Validate that quiet mode and verbose mode aren't both enabled
	if [[ "${QUIET_MODE}" == "true" && "${VERBOSE_MODE}" == "true" ]]; then
		printf "Error: ❌ Cannot enable both quiet mode and verbose mode simultaneously\n" >&2
		exit 1
	fi

	# Success case
	return 0
}

# Parse command line arguments
parse_arguments "$@"

# Validate configuration before setting up logging
validate_log_configuration

# Set up logging and output redirection
setup_logging "$@"

# Print configuration summary (will be affected by logging setup)
printf "\nInfo: Configuration Summary:\n"
printf "Info: Script Version: %s\n" "${VERSION}"
printf "Info: Verbose Mode: %s\n" "${VERBOSE_MODE}"
printf "Info: Quiet Mode: %s\n" "${QUIET_MODE}"
printf "Info: Log File: %s\n" "${LOG_FILE:-"(none)"}"
printf "Info: Custom Commit Message: %s\n" "${CUSTOM_COMMIT_MESSAGE:-"(using default)"}"
printf "\n"

# Enhanced error trapping function with more context and LFS-specific handling
# shellcheck disable=SC2317
error_handler() {
	local line_number
	line_number="${1}"

	local error_code
	error_code="${2}"

	local last_command
	last_command="${BASH_COMMAND}"

	local error_message

	local signal_number

	local timestamp
	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"

	# Map error codes to specific messages
	case "${error_code}" in
	1) error_message="General errors" ;;
	2) error_message="Misuse of shell builtins" ;;
	126) error_message="Command invoked cannot execute" ;;
	127) error_message="Command not found" ;;
	128) error_message="Invalid argument to exit" ;;
	130) error_message="Script terminated by Control-C (SIGINT signal)" ;;
	255) error_message="Exit status out of range" ;;
	*)
		if ((error_code >= 128)); then
			signal_number=$((error_code - 128))
			error_message="Fatal error signal ${signal_number} terminated the command"
		else
			error_message="Unknown error"
		fi
		;;
	esac

	# Display error with more context
	printf "[%s] ERROR: %s occurred in %s at line %s (error code: %s)\n" \
		"${timestamp}" "${error_message}" "${SCRIPT_NAME}" "${line_number}" "${error_code}"
	printf "[%s] ERROR: Failed command: %s\n" "${timestamp}" "${last_command}"

	# Check for LFS-related errors
	if [[ "${error_code}" -eq 128 && "${last_command}" == *"lfs"* ]]; then
		printf "[%s] LFS-specific error detected, attempting recovery...\n" "${timestamp}"

		# Try basic LFS recovery
		git lfs install --force 2>/dev/null || true
		git lfs pull 2>/dev/null || true

		printf "[%s] LFS recovery attempt completed\n" "${timestamp}"
	fi

	# Call cleanup function on error
	cleanup

	return "${error_code}"
}

# Set the error trap
trap 'error_handler "${LINENO}" "$?"' ERR

cleanup() {
	printf "\nInfo: Cleanup is running ...\n"
	# Additional cleanup tasks can be added here if needed
	shopt -s nullglob
	rm -f -v ./*.tmp 2>/dev/null || true
	shopt -u nullglob
	printf "Info: Cleanup finished ...\n"
	return 0
}

trap cleanup SIGINT SIGTERM SIGHUP EXIT

# Function to detect operating system and set home directory
detect_os() {
	local os_type
	local home_dir

	os_type="$(uname)"

	if [[ "${os_type}" == "Darwin" ]]; then
		home_dir="Users"
	elif [[ "${os_type}" == "Linux" ]]; then
		home_dir="home"
	else
		printf "Error: ❌ Unsupported operating system: %s\n" "${os_type}"
		exit 1
	fi

	readonly HOMEDIR="${home_dir}"
	printf "Info: Current HOMEDIR: %s\n" "${HOMEDIR}"

	# Success case
	return 0
}

detect_os

# Under Linux you use `home` under macOS `Users`
printf "Info: Current Home directory: %s\n" "${HOMEDIR}"

USERSCRIPT="cloud"
readonly USERSCRIPT
# Your user! In which context it SHOULD run
printf "Info: Current User script: %s\n" "${USERSCRIPT}"

# Detect OS using uname
OS="$(uname -s)"
case "${OS}" in
Linux*) SED_CMD='sed -i' ;;
Darwin*) SED_CMD='sed -i ""' ;; # macOS requires empty backup extension
*)
	printf 'Warning: ⚠️  Unsupported OS: %s\n' "${OS}"
	exit 1
	;;
esac
readonly SED_CMD
printf "Info: Current SED_CMD: %s\n" "${SED_CMD}"

DIRDATE="$(date +"%Y-%m-%d")"
readonly DIRDATE
printf "Info: Current date: %s\n" "${DIRDATE}"

DESTINATION="${SCRIPT_PATH}/"
printf "Info: Destination Directory: %s\n" "${DESTINATION}"

# cleanup prepared for remove
# EXECUTIONPATH="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd -P)"
# printf "Info: Current EXECUTIONPATH: %s\n" "${EXECUTIONPATH}"

# Define the path to the SBOM creation script
SBOM_CREATE="/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_public_sbom_creation_vulnerabilties_scan_with_bash/create_sbom_and_check_for_vulnerabilities.sh"
printf "Info: Current SBOM_CREATE: %s\n" "${SBOM_CREATE}"

SOURCE_CREATE_CHECKSUMS_SH="false"
readonly SOURCE_CREATE_CHECKSUMS_SH
printf "Info: Current SOURCE_CREATE_CHECKSUMS_SH: %s\n" "${SOURCE_CREATE_CHECKSUMS_SH}"

SOURCE_CREATE_CHECKSUMS_SH_FILE="${SCRIPT_PATH}/create_checksums.sh"
readonly SOURCE_CREATE_CHECKSUMS_SH_FILE
printf "Info: Current SOURCE_CREATE_CHECKSUMS_SH_FILE: %s\n" "${SOURCE_CREATE_CHECKSUMS_SH_FILE}"

SOURCE_CHECKIN_GIT_CONFIG="false"
readonly SOURCE_CHECKIN_GIT_CONFIG
printf "Info: Current SOURCE_CHECKIN_GIT_CONFIG: %s\n" "${SOURCE_CHECKIN_GIT_CONFIG}"

SOURCE_CHECKIN_GIT_CONFIG_FILE="${SCRIPT_PATH}/checkin_git.config"
readonly SOURCE_CHECKIN_GIT_CONFIG_FILE
printf "Info: Current SOURCE_CHECKIN_GIT_CONFIG_FILE: %s\n" "${SOURCE_CHECKIN_GIT_CONFIG_FILE}"

MAXIMUM_ALLOWED_CHARACTERS_FOR_SOURCING=150
readonly MAXIMUM_ALLOWED_CHARACTERS_FOR_SOURCING
printf "Info: Current MAXIMUM_ALLOWED_CHARACTERS_FOR_SOURCING: %s\n" "${MAXIMUM_ALLOWED_CHARACTERS_FOR_SOURCING}"

CREATE_BACKUP_CHECKIN_GIT_SH="true"
readonly CREATE_BACKUP_CHECKIN_GIT_SH
printf "Info: Current CREATE_BACKUP_CHECKIN_GIT_SH: %s\n" "${CREATE_BACKUP_CHECKIN_GIT_SH}"

REMOVE_EXISTING_BACKUP_CHECKIN_GIT_SH="false"
readonly REMOVE_EXISTING_BACKUP_CHECKIN_GIT_SH
printf "Info: Current REMOVE_EXISTING_BACKUP_CHECKIN_GIT_SH: %s\n" "${REMOVE_EXISTING_BACKUP_CHECKIN_GIT_SH}"

CREATE_BACKUP_CHECKIN_GIT_CONFIG="true"
readonly CREATE_BACKUP_CHECKIN_GIT_CONFIG
printf "Info: Current CREATE_BACKUP_CHECKIN_GIT_CONFIG: %s\n" "${CREATE_BACKUP_CHECKIN_GIT_CONFIG}"

REMOVE_EXISTING_BACKUP_CHECKIN_GIT_CONFIG="false"
readonly REMOVE_EXISTING_BACKUP_CHECKIN_GIT_CONFIG
printf "Info: Current REMOVE_EXISTING_BACKUP_CHECKIN_GIT_CONFIG: %s\n" "${REMOVE_EXISTING_BACKUP_CHECKIN_GIT_CONFIG}"

define_default_configuration_values_for_checkin_git_fall_back() {
	printf "Info: =========================================================================== %s\n"
	printf "Info: Current SOURCE_CHECKIN_GIT_CONFIG: %s\n" "${SOURCE_CHECKIN_GIT_CONFIG}"
	printf "Info: Defining default configuration values for checkin git as fall back %s\n\n"

	# License information for creating files
	DEFAULT_LICENSE="Apache-2.0"
	readonly DEFAULT_LICENSE
	printf "Info: Current DEFAULT_LICENSE: %s\n" "${DEFAULT_LICENSE}"

	# License information for creating files
	DEFAULT_LICENSE_COPYRIGHT_TEXT="2025 ndaal Gesellschaft für Sicherheit in der Informationstechnik mbH & Co KG, Cologne"
	readonly DEFAULT_LICENSE_COPYRIGHT_TEXT
	printf "Info: Current DEFAULT_LICENSE_COPYRIGHT_TEXT: %s\n" "${DEFAULT_LICENSE_COPYRIGHT_TEXT}"

	XARGS_MAX_JOBS=4
	readonly XARGS_MAX_JOBS
	printf "Info: Current XARGS_MAX_JOBS: %s\n" "${XARGS_MAX_JOBS}"

	SCAN_RESULTS_FILES_REMOVE=1
	readonly SCAN_RESULTS_FILES_REMOVE
	printf "Info: Current SCAN_RESULTS_FILES_REMOVE: %s\n" "${SCAN_RESULTS_FILES_REMOVE}"

	ANSIBLE_ROLES_DIR="${SCRIPT_PATH}/tools/ansible"
	readonly ANSIBLE_ROLES_DIR
	printf "Info: Current ANSIBLE_ROLES_DIR: %s\n" "${ANSIBLE_ROLES_DIR}"

	PULUMI_ROLES_DIR="${SCRIPT_PATH}/tools/pulumi"
	readonly PULUMI_ROLES_DIR
	printf "Info: Current PULUMI_ROLES_DIR: %s\n" "${PULUMI_ROLES_DIR}"

	TERRAFORM_ROLES_DIR="${SCRIPT_PATH}/tools/terraform"
	readonly TERRAFORM_ROLES_DIR
	printf "Info: Current TERRAFORM_ROLES_DIR: %s\n" "${TERRAFORM_ROLES_DIR}"

	OPENTOFU_ROLES_DIR="${SCRIPT_PATH}/tools/opentofu"
	readonly OPENTOFU_ROLES_DIR
	printf "Info: Current OPENTOFU_ROLES_DIR: %s\n" "${OPENTOFU_ROLES_DIR}"

	KEEP_EXISTING_GITIGNORE="true"
	readonly KEEP_EXISTING_GITIGNORE
	printf "Info: Current KEEP_EXISTING_GITIGNORE: %s\n" "${KEEP_EXISTING_GITIGNORE}"

	REMOVE_EXISTING_GITIGNORE="true"
	readonly REMOVE_EXISTING_GITIGNORE
	printf "Info: Current REMOVE_EXISTING_GITIGNORE: %s\n" "${REMOVE_EXISTING_GITIGNORE}"

	USE_ANSIBLE_GITIGNORE="true"
	readonly USE_ANSIBLE_GITIGNORE
	printf "Info: Current USE_ANSIBLE_GITIGNORE: %s\n" "${USE_ANSIBLE_GITIGNORE}"

	KEEP_EXISTING_GITATTRIBUTES="true"
	readonly KEEP_EXISTING_GITATTRIBUTES
	printf "Info: Current KEEP_EXISTING_GITATTRIBUTES: %s\n" "${KEEP_EXISTING_GITATTRIBUTES}"

	REMOVE_EXISTING_GITATTRIBUTES="true"
	readonly REMOVE_EXISTING_GITATTRIBUTES
	printf "Info: Current REMOVE_EXISTING_GITATTRIBUTES: %s\n" "${REMOVE_EXISTING_GITATTRIBUTES}"

	CREATE_GITATTRIBUTES="true"
	readonly CREATE_GITATTRIBUTES
	printf "Info: Current CREATE_GITATTRIBUTES: %s\n" "${CREATE_GITATTRIBUTES}"

	USE_GITATTRIBUTES="true"
	readonly USE_GITATTRIBUTES
	printf "Info: Current USE_GITATTRIBUTES: %s\n" "${USE_GITATTRIBUTES}"

	REMOVE_PRE_COMMIT_CONFIG_YAML="true"
	readonly REMOVE_PRE_COMMIT_CONFIG_YAML
	printf "Info: Current REMOVE_PRE_COMMIT_CONFIG_YAML: %s\n" "${REMOVE_PRE_COMMIT_CONFIG_YAML}"

	CREATE_PRE_COMMIT_CONFIG_YAML="true"
	readonly CREATE_PRE_COMMIT_CONFIG_YAML
	printf "Info: Current CREATE_PRE_COMMIT_CONFIG_YAML: %s\n" "${CREATE_PRE_COMMIT_CONFIG_YAML}"

	USE_PRE_COMMIT_CONFIG_YAML="true"
	readonly USE_PRE_COMMIT_CONFIG_YAML
	printf "Info: Current USE_PRE_COMMIT_CONFIG_YAML: %s\n" "${USE_PRE_COMMIT_CONFIG_YAML}"

	KEEP_EXISTING_ANSIBLE_CFG="true"
	readonly KEEP_EXISTING_ANSIBLE_CFG
	printf "Info: Current KEEP_EXISTING_ANSIBLE_CFG: %s\n" "${KEEP_EXISTING_ANSIBLE_CFG}"

	REMOVE_EXISTING_ANSIBLE_CFG="true"
	readonly REMOVE_EXISTING_ANSIBLE_CFG
	printf "Info: Current REMOVE_EXISTING_ANSIBLE_CFG: %s\n" "${REMOVE_EXISTING_ANSIBLE_CFG}"

	USE_ANSIBLE_CFG="true"
	readonly USE_ANSIBLE_CFG
	printf "Info: Current USE_ANSIBLE_CFG: %s\n" "${USE_ANSIBLE_CFG}"

	KEEP_EXISTING_ANSIBLE_LINT="true"
	readonly KEEP_EXISTING_ANSIBLE_LINT
	printf "Info: Current KEEP_EXISTING_ANSIBLE_LINT: %s\n" "${KEEP_EXISTING_ANSIBLE_LINT}"

	REMOVE_EXISTING_ANSIBLE_LINT="true"
	readonly REMOVE_EXISTING_ANSIBLE_LINT
	printf "Info: Current REMOVE_EXISTING_ANSIBLE_LINT: %s\n" "${REMOVE_EXISTING_ANSIBLE_LINT}"

	USE_ANSIBLE_LINT="true"
	readonly USE_ANSIBLE_LINT
	printf "Info: Current USE_ANSIBLE_LINT: %s\n" "${USE_ANSIBLE_LINT}"

	USE_TERRAFORM_GITIGNORE="true"
	readonly USE_TERRAFORM_GITIGNORE
	printf "Info: Current USE_TERRAFORM_GITIGNORE: %s\n" "${USE_TERRAFORM_GITIGNORE}"

	USE_OPENTOFU_GITIGNORE="true"
	readonly USE_OPENTOFU_GITIGNORE
	printf "Info: Current USE_OPENTOFU_GITIGNORE: %s\n" "${USE_OPENTOFU_GITIGNORE}"

	USE_PULUMI_GITIGNORE="true"
	readonly USE_PULUMI_GITIGNORE
	printf "Info: Current USE_PULUMI_GITIGNORE: %s\n" "${USE_PULUMI_GITIGNORE}"

	USE_SHELLCHECK="true"
	readonly USE_SHELLCHECK
	printf "Info: Current USE_SHELLCHECK: %s\n" "${USE_SHELLCHECK}"

	USE_SHFMT="true"
	readonly USE_SHFMT
	printf "Info: Current USE_SHFMT: %s\n" "${USE_SHFMT}"

	INSTALL_GIT_LFS="true"
	readonly INSTALL_GIT_LFS
	printf "Info: Current INSTALL_GIT_LFS: %s\n" "${INSTALL_GIT_LFS}"

	ADD_SPDX_LICENSE_HEADER="true"
	readonly ADD_SPDX_LICENSE_HEADER
	printf "Info: Current ADD_SPDX_LICENSE_HEADER: %s\n" "${ADD_SPDX_LICENSE_HEADER}"

	SET_KEEP_EMPTY_DIRECTORY="true"
	readonly SET_KEEP_EMPTY_DIRECTORY
	printf "Info: Current SET_KEEP_EMPTY_DIRECTORY: %s\n" "${SET_KEEP_EMPTY_DIRECTORY}"

	KEEP_EXISTING_GITLEAKS_TOML="true"
	readonly KEEP_EXISTING_GITLEAKS_TOML
	printf "Info: Current KEEP_EXISTING_GITLEAKS_TOML: %s\n" "${KEEP_EXISTING_GITLEAKS_TOML}"

	REMOVE_EXISTING_GITLEAKS_TOML="true"
	readonly REMOVE_EXISTING_GITLEAKS_TOML
	printf "Info: Current REMOVE_EXISTING_GITLEAKS_TOML: %s\n" "${REMOVE_EXISTING_GITLEAKS_TOML}"

	CREATE_GITLEAKS_TOML="true"
	readonly CREATE_GITLEAKS_TOML
	printf "Info: Current CREATE_GITLEAKS_TOML: %s\n" "${CREATE_GITLEAKS_TOML}"

	CREATE_TOKEI_REPORT="false"
	readonly CREATE_TOKEI_REPORT
	printf "Info: Current CREATE_TOKEI_REPORT: %s\n" "${CREATE_TOKEI_REPORT}"

	REMOVE_SHELLCHECKRC="true"
	readonly REMOVE_SHELLCHECKRC
	printf "Info: Current REMOVE_SHELLCHECKRC: %s\n" "${REMOVE_SHELLCHECKRC}"

	CREATE_SHELLCHECKRC="true"
	readonly CREATE_SHELLCHECKRC
	printf "Info: Current CREATE_SHELLCHECKRC: %s\n" "${CREATE_SHELLCHECKRC}"

	REMOVE_SEMGREPIGNORE="true"
	readonly REMOVE_SEMGREPIGNORE
	printf "Info: Current REMOVE_SEMGREPIGNORE: %s\n" "${REMOVE_SEMGREPIGNORE}"

	CREATE_SEMGREPIGNORE="true"
	readonly CREATE_SEMGREPIGNORE
	printf "Info: Current CREATE_SEMGREPIGNORE: %s\n" "${CREATE_SEMGREPIGNORE}"

	REMOVE_GITLEAKSIGNORE="true"
	readonly REMOVE_GITLEAKSIGNORE
	printf "Info: Current REMOVE_GITLEAKSIGNORE: %s\n" "${REMOVE_GITLEAKSIGNORE}"

	CREATE_GITLEAKSIGNORE="true"
	readonly CREATE_GITLEAKSIGNORE
	printf "Info: Current CREATE_GITLEAKSIGNORE: %s\n" "${CREATE_GITLEAKSIGNORE}"

	REMOVE_YAMLLINT="true"
	readonly REMOVE_YAMLLINT
	printf "Info: Current REMOVE_YAMLLINT: %s\n" "${REMOVE_YAMLLINT}"

	CREATE_YAMLLINT="true"
	readonly CREATE_YAMLLINT
	printf "Info: Current CREATE_YAMLLINT: %s\n" "${CREATE_YAMLLINT}"

	USE_YAMLLINT="true"
	readonly USE_YAMLLINT
	printf "Info: Current USE_YAMLLINT: %s\n" "${USE_YAMLLINT}"

	USE_YAMLLINT_STRICT="true"
	readonly USE_YAMLLINT_STRICT
	printf "Info: Current USE_YAMLLINT_STRICT: %s\n" "${USE_YAMLLINT_STRICT}"

	REMOVE_TERRAFORMRC="true"
	readonly REMOVE_TERRAFORMRC
	printf "Info: Current REMOVE_TERRAFORMRC: %s\n" "${REMOVE_TERRAFORMRC}"

	CREATE_TERRAFORMRC="true"
	readonly CREATE_TERRAFORMRC
	printf "Info: Current CREATE_TERRAFORMRC: %s\n" "${CREATE_TERRAFORMRC}"

	REMOVE_TERRAFORM_OVERRIDE="true"
	readonly REMOVE_TERRAFORM_OVERRIDE
	printf "Info: Current REMOVE_TERRAFORM_OVERRIDE: %s\n" "${REMOVE_TERRAFORM_OVERRIDE}"

	REMOVE_OPENTOFURC="true"
	readonly REMOVE_OPENTOFURC
	printf "Info: Current REMOVE_OPENTOFURC: %s\n" "${REMOVE_OPENTOFURC}"

	CREATE_OPENTOFURC="true"
	readonly CREATE_OPENTOFURC
	printf "Info: Current CREATE_OPENTOFURC: %s\n" "${CREATE_OPENTOFURC}"

	REMOVE_OPENTOFU_OVERRIDE="true"
	readonly REMOVE_OPENTOFU_OVERRIDE
	printf "Info: Current REMOVE_OPENTOFU_OVERRIDE: %s\n" "${REMOVE_OPENTOFU_OVERRIDE}"

	REMOVE_RENOVATE_JSON="true"
	readonly REMOVE_RENOVATE_JSON
	printf "Info: Current REMOVE_RENOVATE_JSON: %s\n" "${REMOVE_RENOVATE_JSON}"

	CREATE_RENOVATE_JSON="true"
	readonly CREATE_RENOVATE_JSON
	printf "Info: Current CREATE_RENOVATE_JSON: %s\n" "${CREATE_RENOVATE_JSON}"

	USE_RENOVATE_JSON="true"
	readonly USE_RENOVATE_JSON
	printf "Info: Current USE_RENOVATE_JSON: %s\n" "${USE_RENOVATE_JSON}"

	REMOVE_RENOVATE_JSON_LICENSE="true"
	readonly REMOVE_RENOVATE_JSON_LICENSE
	printf "Info: Current REMOVE_RENOVATE_JSON_LICENSE: %s\n" "${REMOVE_RENOVATE_JSON_LICENSE}"

	CREATE_RENOVATE_JSON_LICENSE="true"
	readonly CREATE_RENOVATE_JSON_LICENSE
	printf "Info: Current CREATE_RENOVATE_JSON_LICENSE: %s\n" "${CREATE_RENOVATE_JSON_LICENSE}"

	USE_RENOVATE_JSON_LICENSE="true"
	readonly USE_RENOVATE_JSON_LICENSE
	printf "Info: Current USE_RENOVATE_JSON_LICENSE: %s\n" "${USE_RENOVATE_JSON_LICENSE}"

	REMOVE_PROXY_CONFIG_JSON="true"
	readonly REMOVE_PROXY_CONFIG_JSON
	printf "Info: Current REMOVE_PROXY_CONFIG_JSON: %s\n" "${REMOVE_PROXY_CONFIG_JSON}"

	CREATE_PROXY_CONFIG_JSON="true"
	readonly CREATE_PROXY_CONFIG_JSON
	printf "Info: Current CREATE_PROXY_CONFIG_JSON: %s\n" "${CREATE_PROXY_CONFIG_JSON}"

	USE_PROXY_CONFIG_JSON="true"
	readonly USE_PROXY_CONFIG_JSON
	printf "Info: Current USE_PROXY_CONFIG_JSON: %s\n" "${USE_PROXY_CONFIG_JSON}"

	REMOVE_MEGA_LINTER_YML="true"
	readonly REMOVE_MEGA_LINTER_YML
	printf "Info: Current REMOVE_MEGA_LINTER_YML: %s\n" "${REMOVE_MEGA_LINTER_YML}"

	CREATE_MEGA_LINTER_YML="true"
	readonly CREATE_MEGA_LINTER_YML
	printf "Info: Current CREATE_MEGA_LINTER_YML: %s\n" "${CREATE_MEGA_LINTER_YML}"

	USE_MEGA_LINTER_YML="true"
	readonly USE_MEGA_LINTER_YML
	printf "Info: Current USE_MEGA_LINTER_YML: %s\n" "${USE_MEGA_LINTER_YML}"

	REMOVE_PYLINTRC="true"
	readonly REMOVE_PYLINTRC
	printf "Info: Current REMOVE_PYLINTRC: %s\n" "${REMOVE_PYLINTRC}"

	CREATE_PYLINTRC="true"
	readonly CREATE_PYLINTRC
	printf "Info: Current CREATE_PYLINTRC: %s\n" "${CREATE_PYLINTRC}"

	USE_PYLINTRC="true"
	readonly USE_PYLINTRC
	printf "Info: Current USE_PYLINTRC: %s\n" "${USE_PYLINTRC}"

	DO_GIT_PUSH_VERBOSE_FORCE="false"
	readonly DO_GIT_PUSH_VERBOSE_FORCE
	printf "Info: Current DO_GIT_PUSH_VERBOSE_FORCE: %s\n" "${DO_GIT_PUSH_VERBOSE_FORCE}"

	EXECUTE_GIT_SCRIPTS="true"
	readonly EXECUTE_GIT_SCRIPTS
	printf "Info: Current EXECUTE_GIT_SCRIPTS: %s\n" "${EXECUTE_GIT_SCRIPTS}"

	# https://git-scm.com/book/en/v2/Git-Tools-Signing-Your-Work
	DEFINE_GIT_USER_SIGNINGKEY="0A46826A!"
	readonly DEFINE_GIT_USER_SIGNINGKEY
	printf "Info: Current DEFINE_GIT_USER_SIGNINGKEY: %s\n" "${DEFINE_GIT_USER_SIGNINGKEY}"

	USE_GIT_USER_SIGNING="false"
	#readonly USE_GIT_USER_SIGNING
	printf "Info: Current USE_GIT_USER_SIGNING: %s\n" "${USE_GIT_USER_SIGNING}"

	REMOVE_WGET_LOG="true"
	readonly REMOVE_WGET_LOG
	printf "Info: Current REMOVE_WGET_LOG: %s\n" "${REMOVE_WGET_LOG}"

	EMPTYING_DIRECTORY_DOCUMENTATION_HADOLINT="true"
	readonly EMPTYING_DIRECTORY_DOCUMENTATION_HADOLINT
	printf "Info: Current EMPTYING_DIRECTORY_DOCUMENTATION_HADOLINT: %s\n" "${EMPTYING_DIRECTORY_DOCUMENTATION_HADOLINT}"

	DIRECTORY_DOCUMENTATION_HADOLINT="${SCRIPT_PATH}/documentation/hadolint"
	readonly DIRECTORY_DOCUMENTATION_HADOLINT
	printf "Info: Current DIRECTORY_DOCUMENTATION_HADOLINT: %s\n" "${DIRECTORY_DOCUMENTATION_HADOLINT}"

	EMPTYING_DIRECTORY_DOCUMENTATION_SHELLCHECK="true"
	readonly EMPTYING_DIRECTORY_DOCUMENTATION_SHELLCHECK
	printf "Info: Current EMPTYING_DIRECTORY_DOCUMENTATION_SHELLCHECK: %s\n" "${EMPTYING_DIRECTORY_DOCUMENTATION_SHELLCHECK}"

	DIRECTORY_DOCUMENTATION_SHELLCHECK="${SCRIPT_PATH}/documentation/shellcheck"
	readonly DIRECTORY_DOCUMENTATION_SHELLCHECK
	printf "Info: Current DIRECTORY_DOCUMENTATION_SHELLCHECK: %s\n" "${DIRECTORY_DOCUMENTATION_SHELLCHECK}"

	EMPTYING_DIRECTORY_DOCUMENTATION_SHFMT="true"
	readonly EMPTYING_DIRECTORY_DOCUMENTATION_SHFMT
	printf "Info: Current EMPTYING_DIRECTORY_DOCUMENTATION_SHFMT: %s\n" "${EMPTYING_DIRECTORY_DOCUMENTATION_SHFMT}"

	DIRECTORY_DOCUMENTATION_SHFMT="${SCRIPT_PATH}/documentation/shfmt"
	readonly DIRECTORY_DOCUMENTATION_SHFMT
	printf "Info: Current DIRECTORY_DOCUMENTATION_SHFMT: %s\n" "${DIRECTORY_DOCUMENTATION_SHFMT}"

	EMPTYING_DIRECTORY_DOCUMENTATION_YAMLLINT="true"
	readonly EMPTYING_DIRECTORY_DOCUMENTATION_YAMLLINT
	printf "Info: Current EMPTYING_DIRECTORY_DOCUMENTATION_YAMLLINT: %s\n" "${EMPTYING_DIRECTORY_DOCUMENTATION_YAMLLINT}"

	DIRECTORY_DOCUMENTATION_YAMLLINT="${SCRIPT_PATH}/documentation/yamllint"
	readonly DIRECTORY_DOCUMENTATION_YAMLLINT
	printf "Info: Current DIRECTORY_DOCUMENTATION_YAMLLINT: %s\n" "${DIRECTORY_DOCUMENTATION_YAMLLINT}"

	# for testing purpose
	test_var="false"
	printf "Info: Current test_var: %s\n\n" "${test_var}"

	printf "Info: Current SOURCE_CHECKIN_GIT_CONFIG: %s\n" "${SOURCE_CHECKIN_GIT_CONFIG}"
	printf "Info: End of defining default configuration values for checkin git as fall back %s\n"
	printf "Info: =========================================================================== %s\n"

	# Success case
	return 0
}

# testing purpose
#define_default_configuration_values_for_checkin_git_fall_back
#exit 0

# Function to detect bash version and platform
detect_environment() {
	local bash_major_version
	local platform

	# Get bash major version
	if [[ -n "${BASH_VERSION}" ]]; then
		bash_major_version="${BASH_VERSION%%.*}"
	else
		printf "Warning: ⚠️  Unable to determine bash version, assuming bash 3 compatibility mode\n" >&2
		bash_major_version="3"
	fi

	# Detect platform
	case "$(uname -s)" in
	Darwin*)
		platform="macOS"
		;;
	Linux*)
		platform="Linux"
		;;
	*)
		platform="Unknown"
		printf "Warning: ⚠️  Unknown platform detected, proceeding with caution\n" >&2
		;;
	esac

	printf "Info: Detected platform: %s\n" "${platform}"
	printf "Info: Detected bash version: %s.x\n" "${bash_major_version}"

	# Export for use by other functions and make them read-only
	export DETECTED_BASH_MAJOR="${bash_major_version}"
	export DETECTED_PLATFORM="${platform}"
	#readonly DETECTED_BASH_MAJOR
	#readonly DETECTED_PLATFORM

	# Success case
	return 0
}

detect_environment

# set readonly for specific variables if not set readonly
set_readonly() {
	local var_name
	var_name="${1}"

	# Colors are assumed already set: RED, YELLOW, NC (or set here if needed)
	# Example:
	# RED=$'\e[31m'; YELLOW=$'\e[33m'; NC=$'\e[0m'

	if [ -z "${var_name}" ]; then
		printf "Info: Usage: set_readonly <variable_name>\n" >&2
		return 1
	fi

	if ! declare -p "${var_name}" &>/dev/null; then
		printf "${RED}Error:${NC} Variable '%s' does not exist\n" "${var_name}" >&2
		return 1
	fi

	case "${DETECTED_BASH_MAJOR}" in
	3)
		# Bash 3: must parse readonly -p output
		if readonly -p | grep -E -q "^readonly ${var_name}[= ]"; then
			printf "${YELLOW}Warning:${NC} Variable '%s' is already readonly\n" "${var_name}" >&2
			return 0
		fi
		;;
	4 | 5)
		# Bash 4/5: readonly -p VAR returns 0 if readonly, 1 otherwise
		if readonly -p "${var_name}" &>/dev/null; then
			printf "${YELLOW}Warning:${NC} Variable '%s' is already readonly\n" "${var_name}" >&2
			return 0
		fi
		;;
	*)
		# Unknown bash: fallback to Bash 3 logic (safe fallback)
		if readonly -p | grep -E -q "^readonly ${var_name}[= ]"; then
			printf "${YELLOW}Warning:${NC} Variable '%s' is already readonly\n" "${var_name}" >&2
			return 0
		fi
		;;
	esac

	readonly "${var_name}"
	printf "Info: Variable '%s' has been set to readonly\n" "${var_name}"
	return 0
}

# Declare the array
readonly_variables=()

# Assign each element individually for Bash 3 compatibility
#readonly_variables[0]="SBOM_CREATE"
readonly_variables[1]="DEFAULT_LICENSE"
readonly_variables[2]="DEFAULT_LICENSE_COPYRIGHT_TEXT"
readonly_variables[3]="XARGS_MAX_JOBS"
readonly_variables[4]="SCAN_RESULTS_FILES_REMOVE"
readonly_variables[5]="ANSIBLE_ROLES_DIR"
readonly_variables[6]="PULUMI_ROLES_DIR"
readonly_variables[7]="TERRAFORM_ROLES_DIR"
readonly_variables[8]="OPENTOFU_ROLES_DIR"
readonly_variables[9]="KEEP_EXISTING_GITIGNORE"
readonly_variables[10]="REMOVE_EXISTING_GITIGNORE"
readonly_variables[11]="USE_ANSIBLE_GITIGNORE"
readonly_variables[12]="KEEP_EXISTING_GITATTRIBUTES"
readonly_variables[13]="REMOVE_EXISTING_GITATTRIBUTES"
readonly_variables[14]="CREATE_GITATTRIBUTES"
readonly_variables[15]="USE_GITATTRIBUTES"
readonly_variables[16]="REMOVE_PRE_COMMIT_CONFIG_YAML"
readonly_variables[17]="CREATE_PRE_COMMIT_CONFIG_YAML"
readonly_variables[18]="USE_PRE_COMMIT_CONFIG_YAML"
readonly_variables[19]="KEEP_EXISTING_ANSIBLE_CFG"
readonly_variables[20]="REMOVE_EXISTING_ANSIBLE_CFG"
readonly_variables[21]="USE_ANSIBLE_CFG"
readonly_variables[22]="KEEP_EXISTING_ANSIBLE_LINT"
readonly_variables[23]="REMOVE_EXISTING_ANSIBLE_LINT"
readonly_variables[24]="USE_ANSIBLE_LINT"
readonly_variables[25]="USE_TERRAFORM_GITIGNORE"
readonly_variables[26]="USE_OPENTOFU_GITIGNORE"
readonly_variables[27]="USE_PULUMI_GITIGNORE"
readonly_variables[28]="USE_SHELLCHECK"
readonly_variables[29]="USE_SHFMT"
readonly_variables[30]="INSTALL_GIT_LFS"
readonly_variables[31]="ADD_SPDX_LICENSE_HEADER"
readonly_variables[32]="SET_KEEP_EMPTY_DIRECTORY"
readonly_variables[33]="KEEP_EXISTING_GITLEAKS_TOML"
readonly_variables[34]="REMOVE_EXISTING_GITLEAKS_TOML"
readonly_variables[35]="CREATE_GITLEAKS_TOML"
readonly_variables[36]="CREATE_TOKEI_REPORT"
readonly_variables[37]="CREATE_BACKUP_CHECKIN_GIT_SH"
readonly_variables[38]="REMOVE_EXISTING_BACKUP_CHECKIN_GIT_SH"
readonly_variables[39]="REMOVE_SHELLCHECKRC"
readonly_variables[40]="CREATE_SHELLCHECKRC"
readonly_variables[41]="REMOVE_SEMGREPIGNORE"
readonly_variables[42]="CREATE_SEMGREPIGNORE"
readonly_variables[43]="REMOVE_GITLEAKSIGNORE"
readonly_variables[44]="CREATE_GITLEAKSIGNORE"
readonly_variables[45]="REMOVE_YAMLLINT"
readonly_variables[46]="CREATE_YAMLLINT"
readonly_variables[47]="USE_YAMLLINT"
readonly_variables[48]="USE_YAMLLINT_STRICT"
readonly_variables[49]="REMOVE_TERRAFORMRC"
readonly_variables[50]="CREATE_TERRAFORMRC"
readonly_variables[51]="REMOVE_TERRAFORM_OVERRIDE"
readonly_variables[52]="REMOVE_OPENTOFURC"
readonly_variables[53]="CREATE_OPENTOFURC"
readonly_variables[54]="REMOVE_OPENTOFU_OVERRIDE"
readonly_variables[55]="REMOVE_RENOVATE_JSON"
readonly_variables[56]="CREATE_RENOVATE_JSON"
readonly_variables[57]="USE_RENOVATE_JSON"
readonly_variables[58]="REMOVE_RENOVATE_JSON_LICENSE"
readonly_variables[59]="CREATE_RENOVATE_JSON_LICENSE"
readonly_variables[60]="USE_RENOVATE_JSON_LICENSE"
readonly_variables[61]="REMOVE_PROXY_CONFIG_JSON"
readonly_variables[62]="CREATE_PROXY_CONFIG_JSON"
readonly_variables[63]="USE_PROXY_CONFIG_JSON"
readonly_variables[64]="REMOVE_MEGA_LINTER_YML"
readonly_variables[65]="CREATE_MEGA_LINTER_YML"
readonly_variables[66]="USE_MEGA_LINTER_YML"
readonly_variables[67]="REMOVE_PYLINTRC"
readonly_variables[68]="CREATE_PYLINTRC"
readonly_variables[69]="USE_PYLINTRC"
readonly_variables[70]="DO_GIT_PUSH_VERBOSE_FORCE"
readonly_variables[71]="EXECUTE_GIT_SCRIPTS"
readonly_variables[72]="DEFINE_GIT_USER_SIGNINGKEY"
readonly_variables[73]="USE_GIT_USER_SIGNING"
readonly_variables[74]="SOURCE_CREATE_CHECKSUMS_SH"
readonly_variables[75]="SOURCE_CREATE_CHECKSUMS_SH_FILE"
readonly_variables[76]="SOURCE_CHECKIN_GIT_CONFIG"
readonly_variables[77]="SOURCE_CHECKIN_GIT_CONFIG_FILE"
readonly_variables[78]="CREATE_BACKUP_CHECKIN_GIT_CONFIG"
readonly_variables[79]="REMOVE_EXISTING_BACKUP_CHECKIN_GIT_CONFIG"
readonly_variables[80]="REMOVE_WGET_LOG"
readonly_variables[81]="EMPTYING_DIRECTORY_DOCUMENTATION_HADOLINT"
readonly_variables[82]="DIRECTORY_DOCUMENTATION_HADOLINT"
readonly_variables[83]="EMPTYING_DIRECTORY_DOCUMENTATION_SHELLCHECK"
readonly_variables[84]="DIRECTORY_DOCUMENTATION_SHELLCHECK"
readonly_variables[85]="EMPTYING_DIRECTORY_DOCUMENTATION_SHFMT"
readonly_variables[86]="DIRECTORY_DOCUMENTATION_SHFMT"
readonly_variables[87]="EMPTYING_DIRECTORY_DOCUMENTATION_YAMLLINT"
readonly_variables[88]="DIRECTORY_DOCUMENTATION_YAMLLINT"

readonly_variables[999]="test_var"

# Declare the array
false_true_variables=()

# Assign each element individually for Bash 3 compatibility
#false_true_variables[0]="SBOM_CREATE"
false_true_variables[9]="KEEP_EXISTING_GITIGNORE"
false_true_variables[10]="REMOVE_EXISTING_GITIGNORE"
false_true_variables[11]="USE_ANSIBLE_GITIGNORE"
false_true_variables[12]="KEEP_EXISTING_GITATTRIBUTES"
false_true_variables[13]="REMOVE_EXISTING_GITATTRIBUTES"
false_true_variables[14]="CREATE_GITATTRIBUTES"
false_true_variables[15]="USE_GITATTRIBUTES"
false_true_variables[16]="REMOVE_PRE_COMMIT_CONFIG_YAML"
false_true_variables[17]="CREATE_PRE_COMMIT_CONFIG_YAML"
false_true_variables[18]="USE_PRE_COMMIT_CONFIG_YAML"
false_true_variables[19]="KEEP_EXISTING_ANSIBLE_CFG"
false_true_variables[20]="REMOVE_EXISTING_ANSIBLE_CFG"
false_true_variables[21]="USE_ANSIBLE_CFG"
false_true_variables[22]="KEEP_EXISTING_ANSIBLE_LINT"
false_true_variables[23]="REMOVE_EXISTING_ANSIBLE_LINT"
false_true_variables[24]="USE_ANSIBLE_LINT"
false_true_variables[25]="USE_TERRAFORM_GITIGNORE"
false_true_variables[26]="USE_OPENTOFU_GITIGNORE"
false_true_variables[27]="USE_PULUMI_GITIGNORE"
false_true_variables[28]="USE_SHELLCHECK"
false_true_variables[29]="USE_SHFMT"
false_true_variables[30]="INSTALL_GIT_LFS"
false_true_variables[31]="ADD_SPDX_LICENSE_HEADER"
false_true_variables[32]="SET_KEEP_EMPTY_DIRECTORY"
false_true_variables[33]="KEEP_EXISTING_GITLEAKS_TOML"
false_true_variables[34]="REMOVE_EXISTING_GITLEAKS_TOML"
false_true_variables[35]="CREATE_GITLEAKS_TOML"
false_true_variables[36]="CREATE_TOKEI_REPORT"
false_true_variables[37]="CREATE_BACKUP_CHECKIN_GIT_SH"
false_true_variables[38]="REMOVE_EXISTING_BACKUP_CHECKIN_GIT_SH"
false_true_variables[39]="REMOVE_SHELLCHECKRC"
false_true_variables[40]="CREATE_SHELLCHECKRC"
false_true_variables[41]="REMOVE_SEMGREPIGNORE"
false_true_variables[42]="CREATE_SEMGREPIGNORE"
false_true_variables[43]="REMOVE_GITLEAKSIGNORE"
false_true_variables[44]="CREATE_GITLEAKSIGNORE"
false_true_variables[45]="REMOVE_YAMLLINT"
false_true_variables[46]="CREATE_YAMLLINT"
false_true_variables[47]="USE_YAMLLINT"
false_true_variables[48]="USE_YAMLLINT_STRICT"
false_true_variables[49]="REMOVE_TERRAFORMRC"
false_true_variables[50]="CREATE_TERRAFORMRC"
false_true_variables[51]="REMOVE_TERRAFORM_OVERRIDE"
false_true_variables[52]="REMOVE_OPENTOFURC"
false_true_variables[53]="CREATE_OPENTOFURC"
false_true_variables[54]="REMOVE_OPENTOFU_OVERRIDE"
false_true_variables[55]="REMOVE_RENOVATE_JSON"
false_true_variables[56]="CREATE_RENOVATE_JSON"
false_true_variables[57]="USE_RENOVATE_JSON"
false_true_variables[58]="REMOVE_RENOVATE_JSON_LICENSE"
false_true_variables[59]="CREATE_RENOVATE_JSON_LICENSE"
false_true_variables[60]="USE_RENOVATE_JSON_LICENSE"
false_true_variables[61]="REMOVE_PROXY_CONFIG_JSON"
false_true_variables[62]="CREATE_PROXY_CONFIG_JSON"
false_true_variables[63]="USE_PROXY_CONFIG_JSON"
false_true_variables[64]="REMOVE_MEGA_LINTER_YML"
false_true_variables[65]="CREATE_MEGA_LINTER_YML"
false_true_variables[66]="USE_MEGA_LINTER_YML"
false_true_variables[67]="REMOVE_PYLINTRC"
false_true_variables[68]="CREATE_PYLINTRC"
false_true_variables[69]="USE_PYLINTRC"
false_true_variables[70]="DO_GIT_PUSH_VERBOSE_FORCE"
false_true_variables[71]="EXECUTE_GIT_SCRIPTS"
false_true_variables[72]="DEFINE_GIT_USER_SIGNINGKEY"
false_true_variables[73]="USE_GIT_USER_SIGNING"
false_true_variables[78]="CREATE_BACKUP_CHECKIN_GIT_CONFIG"
false_true_variables[79]="REMOVE_EXISTING_BACKUP_CHECKIN_GIT_CONFIG"
false_true_variables[80]="REMOVE_WGET_LOG"
false_true_variables[81]="EMPTYING_DIRECTORY_DOCUMENTATION_HADOLINT"
false_true_variables[83]="EMPTYING_DIRECTORY_DOCUMENTATION_SHELLCHECK"
false_true_variables[85]="EMPTYING_DIRECTORY_DOCUMENTATION_SHFMT"
false_true_variables[87]="EMPTYING_DIRECTORY_DOCUMENTATION_YAMLLINT"

for var_name in "${false_true_variables[@]}"; do
	printf "Warning: ⚠️  %s variables should be false or true\n" "${var_name}"
done

validate_and_source() {
	# Define all variables first
	local script_path
	local script_name
	local max_size
	local file_size
	local first_line
	local checksum_file
	local checksum_result
	local expected_checksum
	local actual_checksum
	local checksum_line
	local checksum_filename
	local file_output
	local shebang_line
	local encoding_info
	local file_permissions
	local has_file_cmd
	local has_stat_cmd
	local has_realpath_cmd
	local initial_checksum
	local final_checksum
	local file_owner
	local shebang_count
	local mod_time
	local file_age
	local entropy
	local validation_start_time

	# Assign variables
	script_path="${1}"
	script_name="$(basename "${script_path}")"
	max_size="1048576" # 1MB limit
	file_size="0"
	first_line=""
	checksum_file="${script_path}.sha3-512"
	checksum_result=""
	expected_checksum=""
	actual_checksum=""
	checksum_line=""
	checksum_filename=""
	file_output=""
	shebang_line=""
	encoding_info=""
	file_permissions=""
	has_file_cmd=false
	has_stat_cmd=false
	has_realpath_cmd=false
	initial_checksum=""
	final_checksum=""
	file_owner=""
	shebang_count=0
	mod_time=""
	file_age=""
	entropy=""
	validation_start_time="$(date +%s)"

	# Cache command availability for performance (5. Performance Optimization)
	printf "${BLUE}Info:${NC} Caching command availability for performance\n"
	command -v "file" >/dev/null 2>&1 && has_file_cmd=true
	command -v "stat" >/dev/null 2>&1 && has_stat_cmd=true
	command -v "realpath" >/dev/null 2>&1 && has_realpath_cmd=true
	printf "Info: Available commands: file=%s, stat=%s, realpath=%s\n" "${has_file_cmd}" "${has_stat_cmd}" "${has_realpath_cmd}"

	# Overview of validation steps to be performed
	printf "${BLUE}Info:${NC} Starting comprehensive security validation with %d checks:\n" "27"
	printf "${BLUE}Info:${NC} 1. Caching command availability for performance\n"
	printf "${BLUE}Info:${NC} 2. Validating script path parameter\n"
	printf "${BLUE}Info:${NC} 3. Checking if file exists\n"
	printf "${BLUE}Info:${NC} 4. Validating file type (regular file)\n"
	printf "${BLUE}Info:${NC} 5. Checking for symbolic links\n"
	printf "${BLUE}Info:${NC} 6. Establishing file integrity baseline\n"
	printf "${BLUE}Info:${NC} 7. Checking filename for dangerous characters\n"
	printf "${BLUE}Info:${NC} 8. Validating filename character set (including backslash detection)\n"
	printf "${BLUE}Info:${NC} 9. Validating file permissions (must be 600)\n"
	printf "${BLUE}Info:${NC} 10. Validating file ownership\n"
	printf "${BLUE}Info:${NC} 11. Checking file modification time\n"
	printf "${BLUE}Info:${NC} 12. Checking file readability\n"
	printf "${BLUE}Info:${NC} 13. Checking if file is empty\n"
	printf "${BLUE}Info:${NC} 14. Validating file size limits (with progress indication)\n"
	printf "${BLUE}Info:${NC} 15. Checking for path traversal attacks\n"
	printf "${BLUE}Info:${NC} 16. Performing canonical path validation\n"
	printf "${BLUE}Info:${NC} 17. Validating MIME type (shell script detection)\n"
	printf "${BLUE}Info:${NC} 18. Checking for binary content\n"
	printf "${BLUE}Info:${NC} 19. Validating file encoding (UTF-8/ASCII required)\n"
	printf "${BLUE}Info:${NC} 20. Validating shebang line (including multiple shebang detection)\n"
	printf "${BLUE}Info:${NC} 21. Analyzing content entropy\n"
	printf "${BLUE}Info:${NC} 22. Scanning for dangerous shell constructs (with timeout protection)\n"
	printf "${BLUE}Info:${NC} 23. Scanning for dangerous system commands (with timeout protection)\n"
	printf "${BLUE}Info:${NC} 24. Validating shell script syntax and format\n"
	printf "${BLUE}Info:${NC} 25. Validating line length limits\n"
	printf "${BLUE}Info:${NC} 26. Performing cryptographic integrity verification\n"
	printf "${BLUE}Info:${NC} 27. Final file stability check and source execution\n"
	printf "\n"

	# 1. Check if path is provided
	printf "${BLUE}Info:${NC} [2/27] Validating script path parameter\n"
	if [ -z "${script_path}" ]; then
		printf "Error: ❌ No script path provided\n" >&2
		return 1
	fi

	# 2. Check if file exists
	printf "${BLUE}Info:${NC} [3/27] Checking if file exists\n"
	if [ ! -e "${script_path}" ]; then
		printf "Warning: ⚠️  %s not found - continuing without it\n" "${script_name}"
		return 0
	fi

	# 3. Check if it's a regular file (not directory, symlink, etc.)
	printf "${BLUE}Info:${NC} [4/27] Validating file type (regular file)\n"
	if [ ! -f "${script_path}" ]; then
		printf "Warning: ⚠️  %s is not a regular file - skipping\n" "${script_name}" >&2
		return 0
	fi

	# 3a. Check if file is a symlink (1. Security Enhancement)
	printf "${BLUE}Info:${NC} [5/27] Checking for symbolic links\n"
	if [[ -L "${script_path}" ]]; then
		printf "Error: ❌ %s is a symbolic link - refusing to source for security\n" "${script_name}" >&2
		return 1
	fi

	# 3b. File stability check - ensure file doesn't change during validation (12. Error Handling)
	printf "${BLUE}Info:${NC} [6/27] Establishing file integrity baseline\n"
	if command -v "sha256sum" >/dev/null 2>&1; then
		initial_checksum="$(sha256sum "${script_path}" 2>/dev/null | cut -d' ' -f1)"
		printf "Info: Initial file checksum: %s\n" "${initial_checksum}"
	else
		printf "Warning: ⚠️  sha256sum not available - skipping file stability check\n" >&2
	fi

	# 4. Filename security validation - check for dangerous characters
	printf "${BLUE}Info:${NC} [7/27] Checking filename for dangerous characters\n"
	if [[ "${script_path}" == *[\*\?\ ]* ]]; then
		printf "Error: ❌ Script path contains dangerous characters (wildcards/spaces): %s - refusing to source\n" "${script_path}" >&2
		return 1
	fi

	# 5. Filename character validation - only allow safe characters and reject backslashes
	printf "${BLUE}Info:${NC} [8/27] Validating filename character set (including backslash detection)\n"
	if [[ "${script_name}" == *\\* ]]; then
		printf "Error: ❌ Script filename contains backslashes: %s - refusing to source\n" "${script_name}" >&2
		return 1
	elif [[ ! "${script_name}" =~ ^[a-zA-Z0-9_.-]+$ ]]; then
		printf "Error: ❌ Script filename contains unsafe characters: %s - refusing to source\n" "${script_name}" >&2
		return 1
	fi

	# 6. Check file permissions (must be 600 for security)
	printf "${BLUE}Info:${NC} [9/27] Validating file permissions (must be 600)\n"
	if [ "${has_stat_cmd}" = true ]; then
		if [[ "$(uname)" == "Darwin" ]]; then
			# macOS/BSD stat
			file_permissions="$(stat -f%A "${script_path}" 2>/dev/null)"
		else
			# Linux/GNU stat
			file_permissions="$(stat -c%a "${script_path}" 2>/dev/null)"
		fi

		if [ -n "${file_permissions}" ]; then
			printf "Info: File permissions: %s\n" "${file_permissions}"
			if [ "${file_permissions}" != "600" ]; then
				printf "Error: ❌ %s has insecure permissions (%s) - must be 600 - refusing to source\n" "${script_name}" "${file_permissions}" >&2
				return 1
			else
				printf "Info: Permission validation: %s has secure permissions (600)\n" "${script_name}"
			fi
		else
			printf "Warning: ⚠️  Could not determine file permissions for %s - proceeding with caution\n" "${script_name}" >&2
		fi
	else
		printf "Warning: ⚠️  'stat' command not available - skipping permission check\n" >&2
	fi

	# 6a. File ownership validation (3. Security Enhancement)
	printf "${BLUE}Info:${NC} [10/27] Validating file ownership\n"
	if [ "${has_stat_cmd}" = true ]; then
		if [[ "$(uname)" == "Darwin" ]]; then
			file_owner="$(stat -f%Su "${script_path}" 2>/dev/null)"
		else
			file_owner="$(stat -c%U "${script_path}" 2>/dev/null)"
		fi

		if [ -n "${file_owner}" ]; then
			printf "Info: File owner: %s\n" "${file_owner}"
			if [[ "${file_owner}" != "$(whoami)" ]] && [[ "${file_owner}" != "root" ]]; then
				printf "Error: ❌ %s is owned by untrusted user: %s - refusing to source\n" "${script_name}" "${file_owner}" >&2
				return 1
			else
				printf "Info: Ownership validation: File owned by trusted user\n"
			fi
		else
			printf "Warning: ⚠️  Could not determine file ownership for %s - proceeding with caution\n" "${script_name}" >&2
		fi
	fi

	# 6b. File modification time check (7. Advanced Security)
	printf "${BLUE}Info:${NC} [11/27] Checking file modification time\n"
	if [ "${has_stat_cmd}" = true ]; then
		if [[ "$(uname)" == "Darwin" ]]; then
			mod_time="$(stat -f%m "${script_path}" 2>/dev/null)"
		else
			mod_time="$(stat -c%Y "${script_path}" 2>/dev/null)"
		fi

		if [ -n "${mod_time}" ]; then
			file_age="$(($(date +%s) - mod_time))"
			printf "Info: File age: %d seconds\n" "${file_age}"
			if [[ "${file_age}" -lt 60 ]]; then # Modified within last minute
				printf "Warning: ⚠️ %s was recently modified (%d seconds ago) - potential tampering\n" "${script_name}" "${file_age}" >&2
			fi
		fi
	fi

	# 7. Check if file is readable
	printf "${BLUE}Info:${NC} [12/27] Checking file readability\n"
	if [ ! -r "${script_path}" ]; then
		printf "Warning: ⚠️  %s is not readable - skipping\n" "${script_name}" >&2
		return 0
	fi

	# 8. Check if file is empty
	printf "${BLUE}Info:${NC} [13/27] Checking if file is empty\n"
	if [ ! -s "${script_path}" ]; then
		printf "Warning: ⚠️  %s is empty - skipping\n" "${script_name}" >&2
		return 0
	fi

	# 9. Check file size (prevent sourcing extremely large files)
	printf "${BLUE}Info:${NC} [14/27] Validating file size limits (with progress indication)\n"
	if [ "${has_stat_cmd}" = true ]; then
		# Linux/GNU stat
		file_size="$(stat -c%s "${script_path}" 2>/dev/null)" ||
			# macOS/BSD stat
			file_size="$(stat -f%z "${script_path}" 2>/dev/null)" || file_size="0"

		printf "Info: File size: %d bytes\n" "${file_size}"

		# Progress indication for large files (10. Usability Improvement)
		if [[ "${file_size}" -gt 100000 ]]; then # Files > 100KB
			printf "Info: Large file detected (%d bytes) - validation may take time...\n" "${file_size}"
		fi

		if [ "${file_size}" -gt "${max_size}" ]; then
			printf "Error: ❌ %s is too large (%d bytes) - refusing to source\n" "${script_name}" "${file_size}" >&2
			return 1
		fi
	fi

	# 10. Path traversal protection
	printf "${BLUE}Info:${NC} [15/27] Checking for path traversal attacks\n"
	case "${script_path}" in
	*../* | */../* | ../* | */..)
		printf "Error: ❌ %s contains unsafe path components - refusing to source\n" "${script_name}" >&2
		return 1
		;;
	esac

	# 10a. Additional Path Traversal check using realpath
	printf "${BLUE}Info:${NC} [16/27] Performing canonical path validation\n"
	if [ "${has_realpath_cmd}" = true ]; then
		local real_script_path
		real_script_path="$(realpath "${script_path}" 2>/dev/null)"
		local base_dir="${SCRIPT_PATH:-$(pwd)}"
		local real_base_dir
		real_base_dir="$(realpath "${base_dir}" 2>/dev/null)"

		if [ -n "${real_script_path}" ] && [ -n "${real_base_dir}" ]; then
			printf "Info: Canonical script path: %s\n" "${real_script_path}"
			printf "Info: Canonical base directory: %s\n" "${real_base_dir}"
			if [[ "${real_script_path}" != "${real_base_dir}/"* ]]; then
				printf "Error: ❌ Path escapes base directory (%s) - refusing to source\n" "${real_base_dir}" >&2
				printf "  Script path: %s\n" "${real_script_path}" >&2
				return 1
			else
				printf "Info: Path validation: Script is within allowed base directory\n"
			fi
		else
			printf "Warning: ⚠️  Could not resolve canonical paths - proceeding with caution\n" >&2
		fi
	else
		printf "Warning: ⚠️  'realpath' command not available - skipping canonical path check\n" >&2
	fi

	# 12. MIME type check using file command
	printf "${BLUE}Info:${NC} [17/27] Validating MIME type (shell script detection)\n"
	if [ "${has_file_cmd}" = true ]; then
		file_output="$(file --brief --mime-type "${script_path}" 2>/dev/null)"
		if [ -n "${file_output}" ]; then
			printf "Info: File MIME type: %s\n" "${file_output}"
			case "${file_output}" in
			"text/x-shellscript" | "application/x-shellscript" | "text/plain")
				printf "Info: MIME type validation: %s is recognized as a shell script\n" "${script_name}"
				;;
			*)
				printf "Error: ❌ %s is NOT a recognized shell script by MIME type: %s - refusing to source\n" "${script_name}" "${file_output}" >&2
				return 1
				;;
			esac
		else
			printf "Warning: ⚠️  Could not determine MIME type for %s - proceeding with caution\n" "${script_name}" >&2
		fi
	else
		printf "Warning: ⚠️  'file' command not available - skipping MIME type check\n" >&2
	fi

	# 12a. Binary content detection (2. Security Enhancement)
	printf "${BLUE}Info:${NC} [18/27] Checking for binary content\n"
	if grep -qP '\x00' "${script_path}" 2>/dev/null; then
		printf "Error: ❌ %s contains binary/null bytes - refusing to source\n" "${script_name}" >&2
		return 1
	else
		printf "Info: Binary check: No null bytes detected\n"
	fi

	# 13. UTF-8 encoding check
	printf "${BLUE}Info:${NC} [19/27] Validating file encoding (UTF-8/ASCII required)\n"
	if [ "${has_file_cmd}" = true ]; then
		encoding_info="$(file --brief --mime-encoding "${script_path}" 2>/dev/null)"
		if [ -n "${encoding_info}" ]; then
			printf "Info: File encoding: %s\n" "${encoding_info}"
			case "${encoding_info}" in
			"utf-8" | "us-ascii")
				printf "Info: Encoding validation: %s has valid UTF-8/ASCII encoding\n" "${script_name}"
				;;
			*)
				printf "Error: ❌ %s has non-UTF-8 encoding: %s - refusing to source\n" "${script_name}" "${encoding_info}" >&2
				return 1
				;;
			esac
		else
			printf "Warning: ⚠️  Could not determine encoding for %s - proceeding with caution\n" "${script_name}" >&2
		fi
	fi

	# 14. Enhanced shebang validation
	printf "${BLUE}Info:${NC} Validating shebang line (shell interpreter check)\n"

	# 14a. Multiple shebang detection (4. Security Enhancement)
	shebang_count="$(grep -c '^#!' "${script_path}" 2>/dev/null || echo 0)"
	if [[ "${shebang_count}" -gt 1 ]]; then
		printf "Error: ❌ %s contains multiple shebang lines (%d) - refusing to source\n" "${script_name}" "${shebang_count}" >&2
		return 1
	fi

	shebang_line="$(head -n1 "${script_path}" 2>/dev/null)"
	if [ -n "${shebang_line}" ]; then
		printf "Info: Shebang line: %s\n" "${shebang_line}"
		# Enhanced shebang check with regex pattern matching
		if printf "%s" "${shebang_line}" | grep -q -E '^#![[:space:]]*/(bin|usr/bin)/(sh|bash|zsh|dash|ksh)'; then
			printf "Info: Shebang validation: %s has valid shell shebang\n" "${script_name}"
		elif printf "%s" "${shebang_line}" | grep -q -E '^#![[:space:]]*/usr/bin/env[[:space:]]+(bash|sh|zsh|dash|ksh)'; then
			printf "Info: Shebang validation: %s has valid env shell shebang\n" "${script_name}"
		elif printf "%s" "${shebang_line}" | grep -q '^#!/'; then
			printf "Error: ❌ %s has shebang but is not a shell script: '%s' - refusing to source\n" "${script_name}" "${shebang_line}" >&2
			return 1
		else
			printf "Error: ❌ %s is missing a valid shell shebang: '%s' - refusing to source\n" "${script_name}" "${shebang_line}" >&2
			return 1
		fi
	else
		printf "Error: ❌ Could not read first line of %s - refusing to source\n" "${script_name}" >&2
		return 1
	fi

	# 14b. Content entropy analysis (8. Advanced Security)
	printf "${BLUE}Info:${NC} Analyzing content entropy\n"
	if command -v "fold" >/dev/null 2>&1; then
		entropy="$(cat "${script_path}" | tr -d '\n\r\t ' | fold -w1 | sort | uniq -c | wc -l 2>/dev/null || echo 0)"
		printf "Info: Content character diversity: %d unique characters\n" "${entropy}"
		if [[ "${entropy}" -gt 50 ]]; then # High character diversity
			printf "Warning: ⚠️ %s has high content entropy (%d) - possible obfuscation\n" "${script_name}" "${entropy}" >&2
		fi
	fi

	# 15. Content security validation - check for dangerous shell constructs
	printf "${BLUE}Info:${NC} Scanning for dangerous shell constructs\n"
	printf "Info: Checking for dangerous shell constructs...\n"

	# Timeout protection for expensive operations (11. Error Handling)
	if command -v "timeout" >/dev/null 2>&1; then
		if timeout 30s grep -E '(^|\s)(;|\||\$\(.*\)|\bexec\b|\beval\b)' "${script_path}" >/dev/null 2>&1; then
			printf "Error: ❌ %s contains dangerous shell constructs (;|exec|eval) - refusing to source\n" "${script_name}" >&2
			return 1
		fi
	else
		if grep -E '(^|\s)(;|\||\$\(.*\)|\bexec\b|\beval\b)' "${script_path}" >/dev/null 2>&1; then
			printf "Error: ❌ %s contains dangerous shell constructs (;|exec|eval) - refusing to source\n" "${script_name}" >&2
			return 1
		fi
	fi
	printf "Info: Content security: No dangerous shell constructs found in %s\n" "${script_name}"

	# 16. Dangerous commands validation - check for network/system commands
	printf "${BLUE}Info:${NC} Scanning for dangerous system commands\n"
	printf "Info: Checking for dangerous commands...\n"

	# Define array of dangerous commands and patterns (Bash 3/4/5 compatible)
	local dangerous_commands
	dangerous_commands=(
		# Network operations
		"wget"
		"curl"
		"ssh"
		"scp"
		"ftp"
		"sftp"
		"nc"
		"netcat"
		"telnet"
		# Code execution interpreters
		"python"
		"perl"
		"ruby"
		"node"
		"php"
		# System operations
		"chmod"
		"chown"
		"dd"
		"systemctl"
		"service"
		"init"
		"shutdown"
		"reboot"
		"crontab"
		"sudo"
		"passwd"
		# File operations (dangerous variants)
		"rm\\s+-rf"
		"rm\\s+-f"
		"mv"
		"unlink"
		"fsck\\s+-y"
		# Shell execution
		"eval"
		"exec"
		"source"
		# Process control
		"kill"
		"pkill"
		# Permission operations
		"setfacl"
		# History manipulation
		"history\\s+-c"
		# Export/environment manipulation
		"export\\s+PATH"
		"unset\\s+PATH"
	)

	# Define special patterns that need different handling (no \b prefix)
	local special_patterns
	special_patterns=(
		">\\s*/dev/"
		"\\$\\("
		"cat\\s+/etc/shadow"
		"cat\\s+/etc/passwd"
		"/dev/tcp"
		":\\(\\)\\{:\\|:&\\;\\}"
	)
	readonly dangerous_commands
	readonly special_patterns

	# Build grep pattern from arrays
	local pattern=""
	local first=true
	local cmd

	# Add word-boundary commands
	for cmd in "${dangerous_commands[@]}"; do
		if [ "${first}" = true ]; then
			pattern="\\b${cmd}"
			first=false
		else
			pattern="${pattern}|\\b${cmd}"
		fi
	done

	# Add special patterns (no word boundary)
	for cmd in "${special_patterns[@]}"; do
		if [ "${first}" = true ]; then
			pattern="${cmd}"
			first=false
		else
			pattern="${pattern}|${cmd}"
		fi
	done

	# Execute the check with timeout protection
	if command -v "timeout" >/dev/null 2>&1; then
		if timeout 30s grep -E "${pattern}" "${script_path}" >/dev/null 2>&1; then
			printf "Error: ❌ %s contains dangerous commands/patterns - refusing to source\n" "${script_name}" >&2
			return 1
		fi
	else
		if grep -E "${pattern}" "${script_path}" >/dev/null 2>&1; then
			printf "Error: ❌ %s contains dangerous commands/patterns - refusing to source\n" "${script_name}" >&2
			return 1
		fi
	fi
	printf "Info: Dangerous commands: No dangerous commands found in %s\n" "${script_name}"

	# 17. Variable format validation - ensure all non-comment lines are valid shell constructs
	printf "${BLUE}Info:${NC} Validating shell script syntax and format\n"
	printf "Info: Validating shell script format...\n"
	local invalid_lines=0
	local line_num=0

	while IFS= read -r line; do
		line_num=$((line_num + 1))
		# Skip empty lines and comments
		if [[ "${line}" =~ ^[[:space:]]*$ ]] || [[ "${line}" =~ ^[[:space:]]*# ]]; then
			continue
		fi
		# Check if line is a valid shell construct
		if printf "%s" "${line}" | grep -E '^\s*[a-zA-Z_][a-zA-Z0-9_]*\s*=' >/dev/null ||
			# Variable assignment
			printf "%s" "${line}" | grep -E '^\s*[a-zA-Z_][a-zA-Z0-9_]*\(\)\s*\{' >/dev/null ||
			# Function definition
			printf "%s" "${line}" | grep -E '^\s*readonly\s+[a-zA-Z_][a-zA-Z0-9_]*' >/dev/null ||
			# readonly statement
			printf "%s" "${line}" | grep -E '^\s*printf\s+' >/dev/null ||
			# printf statement
			printf "%s" "${line}" | grep -E '^\s*\}' >/dev/null ||
			# Closing brace
			printf "%s" "${line}" | grep -E '^\s*return\s+[0-9]+' >/dev/null; then # return statement
			continue
		else
			invalid_lines=$((invalid_lines + 1))
			if [ "${invalid_lines}" -eq 1 ]; then
				printf "Error: ❌ Line %d is not a valid shell construct:\n" "${line_num}" >&2
				printf "  Content: '%s'\n" "${line}" >&2
				printf "  Context: Expected variable assignment, function definition, readonly, printf, closing brace, or return statement\n" >&2
			elif [ "${invalid_lines}" -le 5 ]; then
				printf "Error: ❌ Line %d: '%s'\n" "${line_num}" "${line}" >&2
			fi
		fi
	done <"${script_path}"

	if [ "${invalid_lines}" -gt 0 ]; then
		if [ "${invalid_lines}" -gt 5 ]; then
			printf "Info: ... and %d more invalid lines (showing first 5)\n" "$((invalid_lines - 5))" >&2
		fi
		printf "Error: ❌ %s has %d invalid line(s) - must contain only variables, functions, readonly, printf, and comments - refusing to source\n" \
			"${script_name}" "${invalid_lines}" >&2
		return 1
	else
		printf "Info: Shell script format validation: All lines in %s are valid\n" "${script_name}"
	fi

	# 18. Check maximum characters per line
	printf "${BLUE}Info:${NC} Validating line length limits\n"
	if [ -n "${MAXIMUM_ALLOWED_CHARACTERS_FOR_SOURCING}" ] && [ "${MAXIMUM_ALLOWED_CHARACTERS_FOR_SOURCING}" -gt 0 ]; then
		printf "Info: Checking line lengths (max allowed: %s characters)...\n" "${MAXIMUM_ALLOWED_CHARACTERS_FOR_SOURCING}"
		local line_number=0
		local max_line_length=0
		local longest_line_number=0
		local current_line_length=0
		local lines_exceeding=0

		while IFS= read -r line || [ -n "${line}" ]; do
			line_number=$((line_number + 1))
			current_line_length=${#line}

			if [ "${current_line_length}" -gt "${max_line_length}" ]; then
				max_line_length="${current_line_length}"
				longest_line_number="${line_number}"
			fi

			if [ "${current_line_length}" -gt "${MAXIMUM_ALLOWED_CHARACTERS_FOR_SOURCING}" ]; then
				lines_exceeding=$((lines_exceeding + 1))
				if [ "${lines_exceeding}" -eq 1 ]; then
					printf "Error: ❌ Line %d exceeds maximum length (%d > %d characters)\n" \
						"${line_number}" "${current_line_length}" "${MAXIMUM_ALLOWED_CHARACTERS_FOR_SOURCING}" >&2
				fi
			fi
		done <"${script_path}"

		if [ "${lines_exceeding}" -gt 0 ]; then
			printf "Error: ❌ %s has %d line(s) exceeding %d characters (longest: line %d with %d chars) - refusing to source\n" \
				"${script_name}" "${lines_exceeding}" "${MAXIMUM_ALLOWED_CHARACTERS_FOR_SOURCING}" \
				"${longest_line_number}" "${max_line_length}" >&2
			return 1
		else
			printf "Info: Line length validation: All lines in %s are within limit (longest: %d characters)\n" \
				"${script_name}" "${max_line_length}"
		fi
	else
		printf "Info: Line length check: MAXIMUM_ALLOWED_CHARACTERS_FOR_SOURCING not set or invalid - skipping\n"
	fi

	# 19. SHA3-512 checksum validation
	printf "${BLUE}Info:${NC} Performing cryptographic integrity verification\n"
	if [ -f "${checksum_file}" ] && [ -r "${checksum_file}" ]; then
		printf "Info: Found checksum file: %s\n" "$(basename "${checksum_file}")"

		# Check if sha3sum command is available
		if ! command -v "sha3sum" >/dev/null 2>&1; then
			printf "Warning: ⚠️  sha3sum command not available - skipping checksum validation\n" >&2
		else
			# Read the expected checksum from the .sha3-512 file
			checksum_line="$(head -n1 "${checksum_file}" 2>/dev/null)"

			if [ -z "${checksum_line}" ]; then
				printf "Warning: ⚠️  Checksum file %s is empty - skipping validation\n" "$(basename "${checksum_file}")" >&2
			else
				# Extract checksum and filename from the checksum file
				# Format should be: "checksum  filename" or "checksum *filename"
				expected_checksum="$(printf "%s" "${checksum_line}" | cut -d' ' -f1)"
				checksum_filename="$(printf "%s" "${checksum_line}" | cut -d' ' -f2- | sed 's/^\*//g')"

				# Validate checksum format (SHA3-512 should be 128 hex characters)
				if [ "${#expected_checksum}" -ne 128 ]; then
					printf "Warning: ⚠️  Invalid SHA3-512 checksum format in %s - skipping validation\n" "$(basename "${checksum_file}")" >&2
				elif ! printf "%s" "${expected_checksum}" | grep -q '^[a-fA-F0-9]\{128\}$'; then
					printf "Warning: ⚠️  Invalid SHA3-512 checksum characters in %s - skipping validation\n" "$(basename "${checksum_file}")" >&2
				else
					# Calculate actual checksum
					printf "Info: Calculating SHA3-512 checksum for %s...\n" "${script_name}"
					actual_checksum="$(sha3sum -a 512 "${script_path}" 2>/dev/null | cut -d' ' -f1)"

					if [ -z "${actual_checksum}" ]; then
						printf "Warning: ⚠️  Failed to calculate checksum for %s - proceeding with caution\n" "${script_name}" >&2
					elif [ "${expected_checksum}" = "${actual_checksum}" ]; then
						printf "Info: Checksum validation successful for %s\n" "${script_name}"
					else
						printf "Error: ❌ Checksum mismatch for %s!\n" "${script_name}" >&2
						printf "  Expected: %s\n" "${expected_checksum}" >&2
						printf "  Actual:   %s\n" "${actual_checksum}" >&2
						printf "  File may be corrupted or modified - refusing to source\n" >&2
						return 1
					fi
				fi
			fi
		fi
	else
		printf "Info: No checksum file found (%s) - skipping checksum validation\n" "$(basename "${checksum_file}")"
	fi

	# 20. All validations passed - attempt to source the file
	printf "${BLUE}Info:${NC} All security checks passed - executing source operation\n"

	# Final file stability check (12. Error Handling)
	if [ -n "${initial_checksum}" ] && command -v "sha256sum" >/dev/null 2>&1; then
		final_checksum="$(sha256sum "${script_path}" 2>/dev/null | cut -d' ' -f1)"
		if [[ "${initial_checksum}" != "${final_checksum}" ]]; then
			printf "Error: ❌ %s was modified during validation - refusing to source\n" "${script_name}" >&2
			printf "  Initial: %s\n" "${initial_checksum}" >&2
			printf "  Final:   %s\n" "${final_checksum}" >&2
			return 1
		else
			printf "Info: File stability verified - no changes during validation\n"
		fi
	fi

	printf "Info: All security validations passed - attempting to source %s...\n" "${script_name}"
	if source "${script_path}" 2>/dev/null; then
		printf "Info: Successfully sourced %s\n" "${script_name}"

		# Validation summary (9. Usability Improvement)
		local validation_duration="$(($(date +%s) - validation_start_time))"
		printf "${GREEN}Info:${NC} Validation Summary for %s:\n" "${script_name}"
		printf "  ✓ File existence and type validation\n"
		printf "  ✓ Security validations (20+ checks passed)\n"
		printf "  ✓ Content format and syntax validation\n"
		printf "  ✓ All security requirements met\n"
		printf "  ✓ Validation completed in %d seconds\n" "${validation_duration}"
		printf "  ✓ File successfully sourced\n"

		return 0
	else
		printf "Error: ❌ Failed to source %s - file may have syntax errors\n" "${script_name}" >&2
		return 1
	fi
}

# Function to create backup of checkin_git.sh script
Function_Create_Backup_Checkin_Git() {
	local script_path
	script_path="${1:-${SCRIPT_PATH}}"
	local source_script
	source_script="${script_path}/checkin_git.sh"

	# Validate that script_path is set
	if [[ -z "${script_path}" ]]; then
		printf "Error: ❌ Script path not provided and SCRIPT_PATH not set.\n" >&2
		return 1
	fi

	# Check if CREATE_BACKUP_CHECKIN_GIT_SH is set to true
	if [[ "${CREATE_BACKUP_CHECKIN_GIT_SH}" != "true" ]]; then
		printf "Info: Checkin git script backup is disabled (CREATE_BACKUP_CHECKIN_GIT_SH != true)\n"
		return 0
	fi

	printf "Info: Starting checkin_git.sh backup process...\n"

	# Check if source script exists
	if [[ ! -f "${source_script}" ]]; then
		printf "Error: ❌ Source script not found: %s\n" "${source_script}" >&2
		return 1
	fi

	# Check if source script is readable
	if [[ ! -r "${source_script}" ]]; then
		printf "Error: ❌ Source script is not readable: %s\n" "${source_script}" >&2
		return 1
	fi

	# Generate timestamp
	local timestamp
	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")" || {
		printf "Error: ❌ Failed to generate timestamp.\n" >&2
		return 1
	}

	# Define backup filename
	local backup_script
	backup_script="${script_path}/checkin_git.sh_${timestamp}.backup"

	printf "Info: Creating backup of %s\n" "${source_script}"
	printf "Info: Backup will be saved as: %s\n" "${backup_script}"

	# Create backup with copy preserving attributes
	if cp -f -p -v "${source_script}" "${backup_script}"; then
		printf "Info: Successfully created backup: %s\n" "${backup_script}"

		# Verify backup was created and has content
		if [[ -f "${backup_script}" ]] && [[ -s "${backup_script}" ]]; then
			local source_size backup_size
			if command -v "wc" >/dev/null 2>&1; then
				source_size=$(wc -c <"${source_script}" 2>/dev/null || echo "unknown")
				backup_size=$(wc -c <"${backup_script}" 2>/dev/null || echo "unknown")
				printf "Info: Source size: %s bytes, Backup size: %s bytes\n" "${source_size}" "${backup_size}"

				# Verify sizes match
				if [[ "${source_size}" != "unknown" ]] && [[ "${backup_size}" != "unknown" ]] && [[ "${source_size}" == "${backup_size}" ]]; then
					printf "Info: Backup verification successful - sizes match\n"
				elif [[ "${source_size}" != "unknown" ]] && [[ "${backup_size}" != "unknown" ]]; then
					printf "Warning: ⚠️  Backup size mismatch - source: %s, backup: %s\n" "${source_size}" "${backup_size}" >&2
				fi
			fi

			# Show backup file permissions
			if command -v "ls" >/dev/null 2>&1; then
				printf "Info: Backup file details:\n"
				ls -la "${backup_script}" || printf "Warning: ⚠️  Could not display backup file details.\n" >&2
			fi
		else
			printf "Error: ❌ Backup file was not created or is empty: %s\n" "${backup_script}" >&2
			return 1
		fi
	else
		printf "Error: ❌ Failed to create backup of %s\n" "${source_script}" >&2
		return 1
	fi

	printf "Info: Checkin git script backup completed successfully.\n"

	# Success case
	return 0
}

# buggy needs refactoring
# Function to remove existing backup checkin_git.sh files
Function_Remove_Existing_Backup_Checkin_Git() {
	local script_path
	script_path="${1:-${SCRIPT_PATH}}"
	local pattern
	pattern="checkin_git_*.sh*" # Matches both .sh and .sh.backup files

	# Validate that script_path is set
	if [[ -z "${script_path}" ]]; then
		printf "Error: ❌ Script path not provided and SCRIPT_PATH not set.\n" >&2
		return 1
	fi

	# Check if directory exists
	if [[ ! -d "${script_path}" ]]; then
		printf "Error: ❌ Script directory does not exist: %s\n" "${script_path}" >&2
		return 1
	fi

	# Check if REMOVE_EXISTING_BACKUP_CHECKIN_GIT_SH is set to true
	if [[ "${REMOVE_EXISTING_BACKUP_CHECKIN_GIT_SH}" != "true" ]]; then
		printf "Info: Backup checkin git file removal is disabled (REMOVE_EXISTING_BACKUP_CHECKIN_GIT_SH != true)\n"
		return 0
	fi

	printf "Info: Starting removal of existing backup checkin_git files...\n"
	printf "Info: Searching in directory: %s\n" "${script_path}"
	printf "Info: Pattern: %s\n" "${pattern}"

	# Change to script directory to safely use glob patterns
	local original_pwd="${PWD}"
	if ! cd "${script_path}"; then
		printf "Error: ❌ Cannot change to directory: %s\n" "${script_path}" >&2
		return 1
	fi

	# Find backup files using array to handle spaces in filenames safely
	local backup_files=()
	local file_count=0

	# Use nullglob to handle case where no files match
	shopt -s nullglob
	backup_files=(${pattern})
	shopt -u nullglob

	file_count=${#backup_files[@]}

	if [[ ${file_count} -eq 0 ]]; then
		printf "Info: No backup checkin_git files found matching pattern: %s\n" "${pattern}"
		cd "${original_pwd}" || printf "Warning: ⚠️  Could not return to original directory\n" >&2
		return 0
	fi

	printf "Info: Found %d backup file(s) to remove:\n" "${file_count}"

	# List files that will be removed
	local file
	for file in "${backup_files[@]}"; do
		if [[ -f "${file}" ]]; then
			printf "  - %s/%s\n" "${script_path}" "${file}"
			if command -v "ls" >/dev/null 2>&1; then
				ls -la "${file}" | awk '{printf "    Size: %s bytes, Modified: %s %s %s\n", $5, $6, $7, $8}'
			fi
		fi
	done

	# Remove files with verbose output
	printf "Info: Removing backup files...\n"
	local removed_count=0
	local failed_count=0

	for file in "${backup_files[@]}"; do
		if [[ -f "${file}" ]]; then
			printf "Info: Removing: %s\n" "${file}"
			if rm -f -v "${file}"; then
				((removed_count++))
				printf "Info: Successfully removed: %s\n" "${file}"
			else
				((failed_count++))
				printf "Error: ❌ Failed to remove: %s\n" "${file}" >&2
			fi
		else
			printf "Warning: ⚠️  File no longer exists: %s\n" "${file}" >&2
		fi
	done

	# Return to original directory
	cd "${original_pwd}" || {
		printf "Warning: ⚠️  Could not return to original directory: %s\n" "${original_pwd}" >&2
	}

	# Report results
	printf "Info: Removal completed - Removed: %d, Failed: %d, Total found: %d\n" \
		"${removed_count}" "${failed_count}" "${file_count}"

	if [[ ${failed_count} -gt 0 ]]; then
		printf "Warning: ⚠️  Some files could not be removed.\n" >&2
		return 1
	fi

	printf "Info: All backup checkin_git files removed successfully.\n"

	# Success case
	return 0
}

Function_Remove_Existing_Backup_Checkin_Git
Function_Create_Backup_Checkin_Git

# Function to create backup of checkin_git.config
Function_Create_Backup_Checkin_Git_Config() {
	local script_path
	script_path="${1:-${SCRIPT_PATH}}"
	local source_script
	source_script="${script_path}/checkin_git.config"

	# Validate that script_path is set
	if [[ -z "${script_path}" ]]; then
		printf "Warning: ⚠️ Script path not provided and SCRIPT_PATH not set. Skipping backup creation.\n" >&2
		return 0 # Changed from return 1 to continue script execution
	fi

	# Check if CREATE_BACKUP_CHECKIN_GIT_CONFIG is set to true
	if [[ "${CREATE_BACKUP_CHECKIN_GIT_CONFIG}" != "true" ]]; then
		printf "Info: checkin_git.config backup is disabled (CREATE_BACKUP_CHECKIN_GIT_CONFIG != true)\n"
		return 0
	fi

	printf "Info: Starting checkin_git.config backup process...\n"

	# Check if source script exists - SKIP GRACEFULLY if not found
	if [[ ! -f "${source_script}" ]]; then
		printf "Info: checkin_git.config not found: %s (skipping backup - this is okay)\n" "${source_script}"
		printf "Info: Continuing script execution without creating backup.\n"
		return 0 # Changed from return 1 to continue script execution
	fi

	# Check if source script is readable
	if [[ ! -r "${source_script}" ]]; then
		printf "Warning: ⚠️ checkin_git.config is not readable: %s (skipping backup)\n" "${source_script}" >&2
		return 0 # Changed from return 1 to continue script execution
	fi

	# Generate timestamp
	local timestamp
	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")" || {
		printf "Warning: ⚠️ Failed to generate timestamp. Skipping backup.\n" >&2
		return 0 # Changed from return 1 to continue script execution
	}

	# Define backup filename
	local backup_script
	backup_script="${script_path}/checkin_git.config_${timestamp}.backup"

	printf "Info: Creating backup of %s\n" "${source_script}"
	printf "Info: Backup will be saved as: %s\n" "${backup_script}"

	# Create backup with copy preserving attributes
	if cp -f -p -v "${source_script}" "${backup_script}"; then
		printf "Info: Successfully created backup: %s\n" "${backup_script}"

		# Verify backup was created and has content
		if [[ -f "${backup_script}" ]] && [[ -s "${backup_script}" ]]; then
			local source_size backup_size
			if command -v "wc" >/dev/null 2>&1; then
				source_size=$(wc -c <"${source_script}" 2>/dev/null || echo "unknown")
				backup_size=$(wc -c <"${backup_script}" 2>/dev/null || echo "unknown")
				printf "Info: Source size: %s bytes, Backup size: %s bytes\n" "${source_size}" "${backup_size}"

				# Verify sizes match
				if [[ "${source_size}" != "unknown" ]] && [[ "${backup_size}" != "unknown" ]] && [[ "${source_size}" == "${backup_size}" ]]; then
					printf "Info: Backup verification successful - sizes match\n"
				elif [[ "${source_size}" != "unknown" ]] && [[ "${backup_size}" != "unknown" ]]; then
					printf "Warning: ⚠️ Backup size mismatch - source: %s, backup: %s\n" "${source_size}" "${backup_size}" >&2
				fi
			fi

			# Show backup file permissions
			if command -v "ls" >/dev/null 2>&1; then
				printf "Info: Backup file details:\n"
				ls -la "${backup_script}" || printf "Warning: ⚠️ Could not display backup file details.\n" >&2
			fi
		else
			printf "Warning: ⚠️ Backup file was not created or is empty: %s (continuing script)\n" "${backup_script}" >&2
			return 0 # Changed from return 1 to continue script execution
		fi
	else
		printf "Warning: ⚠️ Failed to create backup of %s (continuing script)\n" "${source_script}" >&2
		return 0 # Changed from return 1 to continue script execution
	fi

	printf "Info: checkin_git.config backup completed successfully.\n"

	# Success case
	return 0
}

# Function to remove existing backup checkin_git.config files
Function_Remove_Existing_Backup_Checkin_Git_Config() {
	local script_path
	script_path="${1:-${SCRIPT_PATH}}"
	local pattern
	pattern="checkin_git.config_*" # Matches backup .config files

	# Validate that script_path is set
	if [[ -z "${script_path}" ]]; then
		printf "Warning: ⚠️ Script path not provided and SCRIPT_PATH not set. Skipping backup removal.\n" >&2
		return 0 # Changed from return 1 to continue script execution
	fi

	# Check if directory exists
	if [[ ! -d "${script_path}" ]]; then
		printf "Warning: ⚠️ Script directory does not exist: %s. Skipping backup removal.\n" "${script_path}" >&2
		return 0 # Changed from return 1 to continue script execution
	fi

	# Check if REMOVE_EXISTING_BACKUP_CHECKIN_GIT_CONFIG is set to true
	if [[ "${REMOVE_EXISTING_BACKUP_CHECKIN_GIT_CONFIG}" != "true" ]]; then
		printf "Info: Backup checkin_git.config file removal is disabled (REMOVE_EXISTING_BACKUP_CHECKIN_GIT_CONFIG != true)\n"
		return 0
	fi

	printf "Info: Starting removal of existing backup checkin_git files...\n"
	printf "Info: Searching in directory: %s\n" "${script_path}"
	printf "Info: Pattern: %s\n" "${pattern}"

	# Change to script directory to safely use glob patterns
	local original_pwd="${PWD}"
	if ! cd "${script_path}"; then
		printf "Warning: ⚠️ Cannot change to directory: %s. Skipping backup removal.\n" "${script_path}" >&2
		return 0 # Changed from return 1 to continue script execution
	fi

	# Find backup files using array to handle spaces in filenames safely
	local backup_files=()
	local file_count=0

	# Use nullglob to handle case where no files match
	shopt -s nullglob
	backup_files=(${pattern})
	shopt -u nullglob
	file_count=${#backup_files[@]}

	if [[ ${file_count} -eq 0 ]]; then
		printf "Info: No backup checkin_git files found matching pattern: %s\n" "${pattern}"
		cd "${original_pwd}" || printf "Warning: ⚠️ Could not return to original directory\n" >&2
		return 0 # Successfully handled case with no files
	fi

	printf "Info: Found %d backup file(s) to remove:\n" "${file_count}"

	# List files that will be removed
	local file
	for file in "${backup_files[@]}"; do
		if [[ -f "${file}" ]]; then
			printf "  - %s/%s\n" "${script_path}" "${file}"
			if command -v "ls" >/dev/null 2>&1; then
				ls -la "${file}" | awk '{printf "    Size: %s bytes, Modified: %s %s %s\n", $5, $6, $7, $8}'
			fi
		fi
	done

	# Remove files with verbose output
	printf "Info: Removing backup files...\n"
	local removed_count=0
	local failed_count=0

	for file in "${backup_files[@]}"; do
		if [[ -f "${file}" ]]; then
			printf "Info: Removing: %s\n" "${file}"
			if rm -f -v "${file}"; then
				removed_count=$((removed_count + 1))
				printf "Info: Successfully removed: %s\n" "${file}"
			else
				failed_count=$((failed_count + 1))
				printf "Warning: ⚠️ Failed to remove: %s\n" "${file}" >&2
			fi
		else
			printf "Info: File no longer exists (already removed): %s\n" "${file}"
		fi
	done

	# Return to original directory
	cd "${original_pwd}" || {
		printf "Warning: ⚠️ Could not return to original directory: %s\n" "${original_pwd}" >&2
	}

	# Report results
	printf "Info: Removal completed - Removed: %d, Failed: %d, Total found: %d\n" \
		"${removed_count}" "${failed_count}" "${file_count}"

	# Changed behavior: Don't fail the script even if some files couldn't be removed
	if [[ ${failed_count} -gt 0 ]]; then
		printf "Warning: ⚠️ Some files could not be removed, but continuing script execution.\n" >&2
		# return 1  # Commented out - don't fail the script
	fi

	if [[ ${removed_count} -gt 0 ]]; then
		printf "Info: Successfully removed %d backup checkin_git.config file(s).\n" "${removed_count}"
	fi

	# Always return success to continue script execution
	return 0
}

Function_Remove_Existing_Backup_Checkin_Git_Config
Function_Create_Backup_Checkin_Git_Config

sourcing_create_checksums_sh() {
	if [ "${SOURCE_CREATE_CHECKSUMS_SH}" = "true" ]; then
		printf "[%s] Info: SOURCE_CREATE_CHECKSUMS_SH is enabled - proceeding with validation\n" "${SOURCE_CREATE_CHECKSUMS_SH}"
		validate_and_source "${SOURCE_CREATE_CHECKSUMS_SH_FILE}"
		return "${?}"
	else
		printf "[%s] Info: sourcing_create_checksums_sh is not executed"
		return 0
	fi
	# Success case
	return 0
}

showing_checksums_settings() {
	if [ "${SOURCE_CREATE_CHECKSUMS_SH}" = "true" ]; then
		printf "Info: Current CREATE_CHECKSUM_B2SUM: %s\n" "${CREATE_CHECKSUM_B2SUM}"
		printf "Info: Current CREATE_CHECKSUM_B3SUM: %s\n" "${CREATE_CHECKSUM_B3SUM}"
		printf "Info: Current CREATE_CHECKSUM_K12SUM: %s\n" "${CREATE_CHECKSUM_K12SUM}"
		printf "Info: Current CREATE_CHECKSUM_MD5SUM: %s\n" "${CREATE_CHECKSUM_MD5SUM}"
		printf "Info: Current CREATE_CHECKSUM_SHA1SUM: %s\n" "${CREATE_CHECKSUM_SHA1SUM}"
		printf "Info: Current CREATE_CHECKSUM_SHA256SUM: %s\n" "${CREATE_CHECKSUM_SHA256SUM}"
		printf "Info: Current CREATE_CHECKSUM_SHA3SUM: %s\n" "${CREATE_CHECKSUM_SHA3SUM}"
		printf "Info: Current CREATE_CHECKSUM_TWOX: %s\n" "${CREATE_CHECKSUM_TWOX}"
		printf "Info: Current CREATE_CHECKSUM_CRC8: %s\n" "${CREATE_CHECKSUM_CRC8}"
		printf "Info: Current CREATE_CHECKSUM_CRC16: %s\n" "${CREATE_CHECKSUM_CRC16}"
		printf "Info: Current CREATE_CHECKSUM_CRC32: %s\n" "${CREATE_CHECKSUM_CRC32}"
		printf "Info: Current CREATE_CHECKSUM_CRC32C: %s\n" "${CREATE_CHECKSUM_CRC32C}"
		printf "Info: Current CREATE_CHECKSUM_CRC64: %s\n" "${CREATE_CHECKSUM_CRC64}"
		printf "Info: Current CREATE_CHECKSUM_MD6128SUM: %s\n" "${CREATE_CHECKSUM_MD6128SUM}"
		printf "Info: Current CREATE_CHECKSUM_MD6256SUM: %s\n" "${CREATE_CHECKSUM_MD6256SUM}"
		printf "Info: Current CREATE_CHECKSUM_MD6512SUM: %s\n" "${CREATE_CHECKSUM_MD6512SUM}"
		printf "Info: Current CREATE_CHECKSUM_XOR8: %s\n" "${CREATE_CHECKSUM_XOR8}"
		printf "Info: Current CREATE_CHECKSUM_WHIRLPOOL: %s\n" "${CREATE_CHECKSUM_WHIRLPOOL}"
	fi
	# Success case
	return 0
}

executing_checksums_all_files() {
	if [ "${SOURCE_CREATE_CHECKSUMS_SH}" = "true" ]; then
		Function_Create_Checksums_for_all_Files
	fi
	# Success case
	return 0
}

sourcing_create_checksums_sh
showing_checksums_settings
executing_checksums_all_files

sourcing_checkin_git_config() {
	if [ "${SOURCE_CHECKIN_GIT_CONFIG}" = "true" ]; then
		printf "[%s] Info: SOURCE_CHECKIN_GIT_CONFIG is enabled - proceeding with validation\n" "${SOURCE_CHECKIN_GIT_CONFIG}"
		validate_and_source "${SOURCE_CHECKIN_GIT_CONFIG_FILE}"
		return "${?}"
	else
		printf "[%s] Info: sourcing_checkin_git_config is not executed"
		return 0
	fi

	# Success case
	return 0
}

executing_checkin_git_config() {
	if [ "${SOURCE_CHECKIN_GIT_CONFIG}" = "true" ]; then
		define_default_configuration_values_for_checkin_git
	fi
	# Success case
	return 0
}

sourcing_checkin_git_config
executing_checkin_git_config

#exit 0

executing_define_default_configuration_values_for_checkin_git_fall_back() {
	printf "Info: Checking if SOURCE_CHECKIN_GIT_CONFIG is true...\n"
	if [ "${SOURCE_CHECKIN_GIT_CONFIG}" != "true" ]; then
		printf "Info: SOURCE_CHECKIN_GIT_CONFIG is not true, using fallback configuration.\n"
		define_default_configuration_values_for_checkin_git_fall_back
	elif [ ! -f "${SOURCE_CHECKIN_GIT_CONFIG_FILE}" ]; then
		printf "Warning: ⚠️  SOURCE_CHECKIN_GIT_CONFIG_FILE not found (%s), using fallback configuration.\n" "${SOURCE_CHECKIN_GIT_CONFIG_FILE}"
		define_default_configuration_values_for_checkin_git_fall_back
	fi
	printf "Info: executed define_default_configuration_values_for_checkin_git_fall_back logic successfully.\n"

	# Success case
	return 0
}

executing_define_default_configuration_values_for_checkin_git_fall_back

for var_name in "${readonly_variables[@]}"; do
	set_readonly "${var_name}"
done

# for testing purpose
#set_readonly nonsense

# Function to check if a command is available
check_command() {
	local cmd
	cmd="${1}"

	if ! command -v "${1}" &>/dev/null; then
		printf "Error: ❌ %s is not installed or not in PATH. Please install it and try again.\n" "${1}" >&2
		return 1
	fi

	# Success case
	return 0
}

# Safe git add and commit function with logging support
safe_git_commit() {
	local file_path
	file_path="${1}"
	local commit_message
	commit_message="${2:-${CUSTOM_COMMIT_MESSAGE}}"

	# Use default message if no custom message is provided
	if [[ -z "${commit_message}" ]]; then
		local timestamp
		timestamp=$(date "+%Y-%m-%dT%H:%M:%S")
		commit_message="update: Automated commit at ${timestamp}"
	fi

	# Check if file exists
	if [[ ! -f "${file_path}" ]]; then
		printf "Warning: ⚠️  File does not exist, skipping commit: %s\n" "${file_path}" >&2
		return 0
	fi

	# Check if file has content
	if [[ ! -s "${file_path}" ]]; then
		printf "Warning: ⚠️  File is empty, skipping commit: %s\n" "${file_path}" >&2
		return 0
	fi

	# Try to add the file
	if ! git add "${file_path}" 2>/dev/null; then
		printf "Warning: ⚠️  Failed to add file to git: %s\n" "${file_path}" >&2
		return 0
	fi

	# Check if there are staged changes
	if git diff --cached --quiet; then
		printf "Info: No changes to commit for: %s\n" "${file_path}"
		return 0
	fi

	# Try to commit
	if ! git commit -m "${commit_message}" 2>/dev/null; then
		printf "Warning: ⚠️  Failed to commit: %s\n" "${commit_message}" >&2
		return 0
	fi

	printf "Info: Successfully committed: %s\n" "${file_path}"

	# Success case
	return 0
}

declare_git_user_signingkey() {
	if [[ "${USE_GIT_USER_SIGNING}" == "true" ]]; then

		git config --global user.signingkey "${DEFINE_GIT_USER_SIGNINGKEY}"

	fi

	# Success case
	return 0
}

remove_old_files() {
	local directory
	local days
	local timestamp
	local file_count
	local removed_count

	directory="${1}"
	days="${2}"
	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"

	# Check if correct number of parameters provided
	if [ $# -ne 2 ]; then
		printf "[%s] Error: Function requires exactly 2 parameters\n" "${timestamp}"
		printf "[%s] Usage: remove_old_files <directory> <days>\n" "${timestamp}"
		return 1
	fi

	# Check if directory parameter is provided
	if [ -z "${directory}" ]; then
		printf "[%s] Error: Directory parameter cannot be empty\n" "${timestamp}"
		return 1
	fi

	# Check if directory exists - skip if not found (return success to continue script)
	if [ ! -d "${directory}" ]; then
		printf "[%s] Directory '%s' does not exist - skipping removal\n" "${timestamp}" "${directory}"
		return 0
	fi

	# Check if days parameter is provided
	if [ -z "${days}" ]; then
		printf "[%s] Error: Days parameter cannot be empty\n" "${timestamp}"
		return 1
	fi

	# Validate days parameter is a positive integer
	if ! [[ "${days}" =~ ^[1-9][0-9]*$ ]]; then
		printf "[%s] Error: Days must be a positive natural number (1 or greater)\n" "${timestamp}"
		return 1
	fi

	# Check if days is within valid range (1-365)
	if [ "${days}" -lt 1 ] || [ "${days}" -gt 365 ]; then
		printf "[%s] Error: Days must be between 1 and 365\n" "${timestamp}"
		return 1
	fi

	# Count files that will be removed
	file_count=$(find "${directory}" -type f -mtime +"${days}" 2>/dev/null | wc -l)

	if [ "${file_count}" -eq 0 ]; then
		printf "[%s] No files older than %s days found in '%s'\n" "${timestamp}" "${days}" "${directory}"
		return 0
	fi

	printf "[%s] Found %s file(s) older than %s days in '%s'\n" "${timestamp}" "${file_count}" "${days}" "${directory}"
	printf "[%s] Starting removal process...\n" "${timestamp}"

	# Remove files older than specified days with verbose output
	find "${directory}" -type f -mtime +"${days}" -exec rm -f -v {} \; 2>/dev/null

	# Count removed files
	removed_count=$(find "${directory}" -type f -mtime +"${days}" 2>/dev/null | wc -l)

	if [ "${removed_count}" -eq 0 ]; then
		printf "[%s] Successfully removed %s file(s)\n" "${timestamp}" "${file_count}"
	else
		printf "[%s] Warning: Some files may not have been removed. %s files still match criteria\n" "${timestamp}" "${removed_count}"
	fi
}

# Example usage:
# remove_old_files "/path/to/directory" 30
# remove_old_files "/tmp" 7

#"${EMPTYING_DIRECTORY_DOCUMENTATION_HADOLINT}"

remove_old_files_hadolint() {
	if [[ "${EMPTYING_DIRECTORY_DOCUMENTATION_HADOLINT}" == "true" ]]; then
		printf "Info: Removing files\n"
		ls -la "${DIRECTORY_DOCUMENTATION_HADOLINT}" 2>/dev/null || true
		remove_old_files "${DIRECTORY_DOCUMENTATION_HADOLINT}" 1
		ls -la "${DIRECTORY_DOCUMENTATION_HADOLINT}" 2>/dev/null || true
	fi

	# Success case
	return 0
}

remove_old_files_shellcheck() {
	if [[ "${EMPTYING_DIRECTORY_DOCUMENTATION_SHELLCHECK}" == "true" ]]; then
		printf "Info: Removing files\n"
		ls -la "${DIRECTORY_DOCUMENTATION_SHELLCHECK}" 2>/dev/null || true
		remove_old_files "${DIRECTORY_DOCUMENTATION_SHELLCHECK}" 1
		ls -la "${DIRECTORY_DOCUMENTATION_SHELLCHECK}" 2>/dev/null || true
	fi

	# Success case
	return 0
}

remove_old_files_shfmt() {
	if [[ "${EMPTYING_DIRECTORY_DOCUMENTATION_SHFMT}" == "true" ]]; then
		printf "Info: Removing files\n"
		ls -la "${DIRECTORY_DOCUMENTATION_SHFMT}" 2>/dev/null || true
		remove_old_files "${DIRECTORY_DOCUMENTATION_SHFMT}" 1
		ls -la "${DIRECTORY_DOCUMENTATION_SHFMT}" 2>/dev/null || true
	fi

	# Success case
	return 0
}

remove_old_files_yamllint() {
	if [[ "${EMPTYING_DIRECTORY_DOCUMENTATION_YAMLLINT}" == "true" ]]; then
		printf "Info: Removing files\n"
		ls -la "${DIRECTORY_DOCUMENTATION_YAMLLINT}" 2>/dev/null || true
		remove_old_files "${DIRECTORY_DOCUMENTATION_YAMLLINT}" 1
		ls -la "${DIRECTORY_DOCUMENTATION_YAMLLINT}" 2>/dev/null || true
	fi

	# Success case
	return 0
}

remove_wget_log() {
	if [[ "${REMOVE_WGET_LOG}" == "true" ]]; then
		printf "Info: Removing wget-log files\n"
		ls -la "${SCRIPT_PATH}/wget-log."* 2>/dev/null || true
		rm -f -v "${SCRIPT_PATH}/wget-log."* 2>/dev/null || true
		ls -la "${SCRIPT_PATH}/wget-log."* 2>/dev/null || true
	fi

	# Success case
	return 0
}

remove_pylintrc() {
	if [[ "${REMOVE_PYLINTRC}" == "true" ]]; then
		local pylintrc_file
		pylintrc_file="${SCRIPT_PATH}/resources/pylintrc"
		if [[ -f "${pylintrc_file}" ]]; then
			rm -f -v "${pylintrc_file}"
			printf "Info: Removed %s\n" "${pylintrc_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${pylintrc_file}"
		fi
	fi

	# Success case
	return 0
}

remove_proxy_config_json() {
	if [[ "${REMOVE_PROXY_CONFIG_JSON}" == "true" ]]; then
		local proxy_config_json_file
		proxy_config_json_file="${SCRIPT_PATH}/proxy.config.json"
		if [[ -f "${proxy_config_json_file}" ]]; then
			rm -f -v "${proxy_config_json_file}"
			printf "Info: Removed %s\n" "${proxy_config_json_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${proxy_config_json_file}"
		fi
	fi

	# Success case
	return 0
}

remove_mega_linter_yml() {
	if [[ "${REMOVE_MEGA_LINTER_YML}" == "true" ]]; then
		local remove_mega_linter_yml
		remove_mega_linter_yml="${SCRIPT_PATH}/mega-linter.yml"
		if [[ -f "${remove_mega_linter_yml}" ]]; then
			rm -f -v "${remove_mega_linter_yml}"
			printf "Info: Removed %s\n" "${remove_mega_linter_yml}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${remove_mega_linter_yml}"
		fi
	fi

	# Success case
	return 0
}

remove_pre_commit_config_yaml() {
	if [[ "${REMOVE_PRE_COMMIT_CONFIG_YAML}" == "true" ]]; then
		local pre_commit_config_yaml_file
		pre_commit_config_yaml_file="${SCRIPT_PATH}/.pre-commit-config.yaml"
		if [[ -f "${pre_commit_config_yaml_file}" ]]; then
			rm -f -v "${pre_commit_config_yaml_file}"
			printf "Info: Removed %s\n" "${pre_commit_config_yaml_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${pre_commit_config_yaml_file}"
		fi
	fi

	# Success case
	return 0
}

remove_renovate_json_license() {
	if [[ "${REMOVE_RENOVATE_JSON_LICENSE}" == "true" ]]; then
		local renovate_file
		renovate_license_file="${SCRIPT_PATH}/renovate.json.license"
		if [[ -f "${renovate_license_file}" ]]; then
			rm -f -v "${renovate_license_file}"
			printf "Info: Removed %s\n" "${renovate_license_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${renovate_license_file}"
		fi
		renovate_license_file="${SCRIPT_PATH}/renovate.json5.license"
		if [[ -f "${renovate_license_file}" ]]; then
			rm -f -v "${renovate_file}"
			printf "Info: Removed %s\n" "${renovate_license_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${renovate_license_file}"
		fi
		renovate_file="${SCRIPT_PATH}/.renovaterc.license"
		if [[ -f "${renovate_license_file}" ]]; then
			rm -f -v "${renovate_license_file}"
			printf "Info: Removed %s\n" "${renovate_license_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${renovate_license_file}"
		fi
	fi

	# Success case
	return 0
}

remove_renovate_json() {
	if [[ "${REMOVE_RENOVATE_JSON}" == "true" ]]; then
		local renovate_file
		renovate_file="${SCRIPT_PATH}/renovate.json"
		if [[ -f "${renovate_file}" ]]; then
			rm -f -v "${renovate_file}"
			printf "Info: Removed %s\n" "${renovate_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${renovate_file}"
		fi
		renovate_file="${SCRIPT_PATH}/renovate.json5"
		if [[ -f "${renovate_file}" ]]; then
			rm -f -v "${renovate_file}"
			printf "Info: Removed %s\n" "${renovate_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${renovate_file}"
		fi
		renovate_file="${SCRIPT_PATH}/.renovaterc"
		if [[ -f "${renovate_file}" ]]; then
			rm -f -v "${renovate_file}"
			printf "Info: Removed %s\n" "${renovate_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${renovate_file}"
		fi
	fi

	# Success case
	return 0
}

remove_opentofu_override() {
	if [[ "${REMOVE_OPENTOFU_OVERRIDE}" == "true" ]]; then
		local opentofu_override_file
		opentofu_override_file="${SCRIPT_PATH}/override.tf"
		if [[ -f "${opentofu_override_file}" ]]; then
			rm -f -v "${opentofu_override_file}"
			printf "Info: Removed %s\n" "${opentofu_override_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${opentofu_override_file}"
		fi
		opentofu_override_file="${SCRIPT_PATH}/override.tf.json"
		if [[ -f "${opentofu_override_file}" ]]; then
			rm -f -v "${opentofu_override_file}"
			printf "Info: Removed %s\n" "${opentofu_override_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${opentofu_override_file}"
		fi
	fi

	# Success case
	return 0
}

remove_terraform_override() {
	if [[ "${REMOVE_TERRAFORM_OVERRIDE}" == "true" ]]; then
		local terraform_override_file
		terraform_override_file="${SCRIPT_PATH}/override.tofu"
		if [[ -f "${terraform_override_file}" ]]; then
			rm -f -v "${terraform_override_file}"
			printf "Info: Removed %s\n" "${terraform_override_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${terraform_override_file}"
		fi
		terraform_override_file="${SCRIPT_PATH}/override.tofu.json"
		if [[ -f "${terraform_override_file}" ]]; then
			rm -f -v "${terraform_override_file}"
			printf "Info: Removed %s\n" "${terraform_override_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${terraform_override_file}"
		fi
	fi

	# Success case
	return 0
}

remove_opentofurc() {
	if [[ "${REMOVE_OPENTOFURC}" == "true" ]]; then
		local opentofurc_file
		opentofurc_file="${SCRIPT_PATH}/.tofurc"
		if [[ -f "${opentofurc_file}" ]]; then
			rm -f -v "${opentofurc_file}"
			printf "Info: Removed %s\n" "${opentofurc_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${opentofurc_file}"
		fi
		opentofurc_file="${SCRIPT_PATH}/tofu.rc"
		if [[ -f "${opentofurc_file}" ]]; then
			rm -f -v "${opentofurc_file}"
			printf "Info: Removed %s\n" "${opentofurc_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${opentofurc_file}"
		fi
	fi

	# Success case
	return 0
}

remove_terraformrc() {
	if [[ "${REMOVE_TERRAFORMRC}" == "true" ]]; then
		local terraformrc_file
		terraformrc_file="${SCRIPT_PATH}/.terraformrc"
		if [[ -f "${terraformrc_file}" ]]; then
			rm -f -v "${terraformrc_file}"
			printf "Info: Removed %s\n" "${terraformrc_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${terraformrc_file}"
		fi
		terraformrc_file="${SCRIPT_PATH}/terraform.rc"
		if [[ -f "${terraformrc_file}" ]]; then
			rm -f -v "${terraformrc_file}"
			printf "Info: Removed %s\n" "${terraformrc_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${terraformrc_file}"
		fi
	fi

	# Success case
	return 0
}

remove_yamllint() {
	if [[ "${REMOVE_YAMLLINT}" == "true" ]]; then
		local yamllint_file
		yamllint_file="${SCRIPT_PATH}/.yamllint"
		if [[ -f "${yamllint_file}" ]]; then
			rm -f -v "${yamllint_file}"
			printf "Info: Removed %s\n" "${yamllint_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${yamllint_file}"
		fi
	fi

	# Success case
	return 0
}

remove_gitleaksignore() {
	if [[ "${REMOVE_GITLEAKSIGNORE}" == "true" ]]; then
		local gitleaksignore_file
		gitleaksignore_file="${SCRIPT_PATH}/.gitleaksignore"
		if [[ -f "${gitleaksignore_file}" ]]; then
			rm -f -v "${gitleaksignore_file}"
			printf "Info: Removed %s\n" "${gitleaksignore_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${gitleaksignore_file}"
		fi
	fi

	# Success case
	return 0
}

remove_semgrepignore() {
	if [[ "${REMOVE_SEMGREPIGNORE}" == "true" ]]; then
		local semgrepignore_file
		semgrepignore_file="${SCRIPT_PATH}/.semgrepignore"
		if [[ -f "${semgrepignore_file}" ]]; then
			rm -f -v "${semgrepignore_file}"
			printf "Info: Removed %s\n" "${semgrepignore_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${semgrepignore_file}"
		fi
	fi

	# Success case
	return 0
}

remove_shellcheckrc() {
	if [[ "${REMOVE_SHELLCHECKRC}" == "true" ]]; then
		local shellcheckrc_file
		shellcheckrc_file="${SCRIPT_PATH}/.shellcheckrc"
		if [[ -f "${shellcheckrc_file}" ]]; then
			rm -f -v "${shellcheckrc_file}"
			printf "Info: Removed %s\n" "${shellcheckrc_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${shellcheckrc_file}"
		fi
	fi

	# Success case
	return 0
}

remove_gitattributes() {
	if [[ "${REMOVE_EXISTING_GITATTRIBUTES}" == "true" ]]; then
		local gitattributes_file
		gitattributes_file="${SCRIPT_PATH}/.gitattributes"
		if [[ -f "${gitattributes_file}" ]]; then
			rm -f -v "${gitattributes_file}"
			printf "Info: Removed %s\n" "${gitattributes_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${gitattributes_file}"
		fi
	fi

	# Success case
	return 0
}

remove_gitignore() {
	if [[ "${REMOVE_EXISTING_GITIGNORE}" == "true" ]]; then
		local gitignore_file="${SCRIPT_PATH}/.gitignore"
		if [[ -f "${gitignore_file}" ]]; then
			rm -f -v "${gitignore_file}"
			printf "Info: Removed %s\n" "${gitignore_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${gitignore_file}"
		fi
	fi

	# Success case
	return 0
}

remove_ansible_cfg() {
	if [[ "${REMOVE_EXISTING_ANSIBLE_CFG}" == "true" ]]; then
		local ansible_cfg_file
		ansible_cfg_file="${SCRIPT_PATH}/ansible.cfg"
		if [[ -f "${ansible_cfg_file}" ]]; then
			rm -f -v "${ansible_cfg_file}"
			printf "Info: Removed %s\n" "${ansible_cfg_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${ansible_cfg_file}"
		fi
	fi

	# Success case
	return 0
}

remove_ansible_lint() {
	if [[ "${REMOVE_EXISTING_ANSIBLE_LINT}" == "true" ]]; then
		local ansible_lint_file
		ansible_lint_file="${SCRIPT_PATH}/.ansible-lint"
		if [[ -f "${ansible_lint_file}" ]]; then
			rm -f -v "${ansible_lint_file}"
			printf "Info: Removed %s\n" "${ansible_lint_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${ansible_lint_file}"
		fi
	fi

	# Success case
	return 0
}

remove_gitleaks_toml() {
	if [[ "${REMOVE_EXISTING_GITLEAKS_TOML}" == "true" ]]; then
		local gitleaks_toml_file
		gitleaks_toml_file="${SCRIPT_PATH}/.gitleaks.toml"
		if [[ -f "${gitleaks_toml_file}" ]]; then
			rm -f -v "${gitleaks_toml_file}"
			printf "Info: Removed %s\n" "${gitleaks_toml_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${gitleaks_toml_file}"
		fi
	fi
}

create_pylintrc() {
	local create_pylintrc
	create_pylintrc="${SCRIPT_PATH}/.pylintrc"
	printf "Info: Current create_pylintrc: %s\n" "${create_pylintrc}"
	if [[ "${CREATE_PYLINTRC}" == "true" ]]; then
		if [[ -f "${create_pylintrc}" ]]; then
			rm -f -v "${create_pylintrc}"
			printf "Info: Removed %s\n" "${create_pylintrc}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${create_pylintrc}"
		fi
		# Create the new proxy.config.json with the given content
		printf "Info: Create the new .pylintrc file with the given content %s\n"
		cat >"${create_pylintrc}" <<EOF
# SPDX-License-Identifier: ${DEFAULT_LICENSE}
# SPDX-FileCopyrightText: ${DEFAULT_LICENSE_COPYRIGHT_TEXT}
# .pylintrc

[MASTER]
ignore=venv,migrations,tests
init-hook='import sys; sys.path.append(".")'

[MESSAGES CONTROL]
disable=
    C0114,  # fehlendes Modul-Docstring
    C0115,  # fehlende Klassen-Docstring
    C0116,  # fehlende Methodendocstring
    R0903,  # zu wenige öffentliche Methoden in Klasse
    R0801,  # Duplizierter Code

[FORMAT]
max-line-length=100
indent-string='    '
good-names=i,j,k,ex,Run,_,df

[BASIC]
argument-naming-style=snake_case
variable-naming-style=snake_case
function-naming-style=snake_case
const-naming-style=UPPER_CASE

[TYPECHECK]
ignore-missing-imports=yes

[DESIGN]
max-args=6
max-locals=15
max-branches=10
max-statements=50

[REPORTS]
output-format=colorized
reports=no

[SIMILARITIES]
min-similarity-lines=10

[LOGGING]
logging-modules=logging

[EXCEPTIONS]
overgeneral-exceptions=Exception

[REFACTORING]
max-nested-blocks=5
EOF

		printf "Info: Created %s\n" "${create_pylintrc}"

		safe_git_commit "${create_pylintrc}" "Created .pylintrc"

	fi

	# Success case
	return 0
}

create_mega_linter_yml() {
	local create_mega_linter_yml
	create_mega_linter_yml="${SCRIPT_PATH}/mega-linter.yml"
	printf "Info: Current create_mega_linter_yml: %s\n" "${create_mega_linter_yml}"
	if [[ "${CREATE_PRE_COMMIT_CONFIG_YAML}" == "true" ]]; then
		if [[ -f "${create_mega_linter_yml}" ]]; then
			rm -f -v "${create_mega_linter_yml}"
			printf "Info: Removed %s\n" "${create_mega_linter_yml}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${create_mega_linter_yml}"
		fi
		# Create the new proxy.config.json with the given content
		printf "Info: Create the new mega-linter.yml file with the given content %s\n"
		cat >"${create_mega_linter_yml}" <<EOF
# SPDX-License-Identifier: ${DEFAULT_LICENSE}
# SPDX-FileCopyrightText: ${DEFAULT_LICENSE_COPYRIGHT_TEXT}
# mega-linter.yml
---
FLAVOR_SUGGESTIONS: false
SHOW_ELAPSED_TIME: true
APPLY_FIXES:
  - JSON_PRETTIER
  - MARKDOWN_MARKDOWNLINT
  - MARKDOWN_MARKDOWN_TABLE_FORMATTER
DISABLE_LINTERS:
  - COPYPASTE_JSCPD
  - PYTHON_PYLINT
  - PYTHON_BLACK
  - PYTHON_FLAKE8
  - PYTHON_ISORT
  - PYTHON_BANDIT
  - PYTHON_MYPY
  - PYTHON_PYRIGHT
  - PYTHON_RUFF
  - BASH_SHELLCHECK
  - YAML_YAMLLINT
  - REPOSITORY_GITLEAKS
  - REPOSITORY_SECRETLINT
  - REPOSITORY_TRIVY
  - REPOSITORY_DUSTILOCK
  - REPOSITORY_DEVSKIM
  - REPOSITORY_GIT_DIFF
  - REPOSITORY_SYFT
  - SPELL_CSPELL
  - RST_RSTCHECK
  - RST_RSTFMT
  - RST_RST_LINT
  - JSON_JSONLINT
  - GROOVY_NPM_GROOVY_LINT
  - TERRAFORM_TERRASCAN
  - TERRAFORM_CHECKOV
  - TERRAFORM_KICS
  - HTML_DJLINT
  - ANSIBLE_ANSIBLE_LINT
  - REPOSITORY_GRYPE
  - REPOSITORY_TRUFFLEHOG
  - POWERSHELL_POWERSHELL
EXCLUDED_DIRECTORIES:
  ["venv", ".eggs", "licenses", "virus_total_tool", "megalinter-reports"]
# yamllint disable-line rule:line-length
FILTER_REGEX_EXCLUDE: '(\.pylintrc|gitleaks_merged\.toml|bandit\.yml|black\.toml|\.isort\.cfg|pytest\.ini|\.yamllint|\.mega-linter\.yml|merge_.*_configs\.py|create_robots\.sh|check_python_compliance\.sh|check_license\.sh|global_gitleaks_config\.toml|global_yamllint|merged_yamllint|.*@tmp/.*)'
BASH_SHFMT_ARGUMENTS: -i 4 -bn -ci -fn
# yamllint disable-line rule:line-length
HTML_HTMLHINT_ARGUMENTS: --ignore="**/.git/**,**/.venv/**,**/venv/**,**/virus_total_tool/**,**/.eggs/**,**/licenses/**,**/megalinter-reports/**,**/repo_check_results/**,**/bomber.html"
JSON_ESLINT_PLUGIN_JSONC_ARGUMENTS: >
  --ignore-pattern '**/bomber*.json'
  --ignore-pattern '**/venv/**'
  --ignore-pattern '**/.eggs/**'
  --ignore-pattern '**/virus_total_tool/**'
  --ignore-pattern '**/megalinter-reports/**'
  --ignore-pattern '**/sbom.json'
  --ignore-pattern '**/repo_check_results/*.json'
JSON_PRETTIER_FILTER_REGEX_EXCLUDE: "(sbom.json|bomber)"
REPOSITORY_CHECKOV_ARGUMENTS: >
  --skip-path venv
  --skip-path .eggs
  --skip-path licenses
  --skip-path virus_total_tool
  --skip-check CKV_AZURE_10
  --skip-framework
  bitbucket_pipelines
  circleci_pipelines
  argo_workflows
  arm
  bicep
  cloudformation
  github_actions
  gitlab_ci
  kustomize
  openapi
  sca_package
  sca_image
  secrets
  serverless
SPELL_MISSPELL_FILTER_REGEX_EXCLUDE: 'sbom\.json'
ANSIBLE_ANSIBLE_LINT_ARGUMENTS: >
  -r ndaal_hardening_debian11/roles
SPELL_LYCHEE_ARGUMENTS: >
  --exclude-mail
  --require-https
  --accept 403
  --exclude "https://.*ndaal.eu/sitemap.xml"
  --exclude "https://[a-zA-Z0-9_-]*[^.][a-zA-Z]*/"
  --exclude "https://gitlab.com/.*/settings/integrations"
  --exclude-path sbom.json
REPOSITORY_KICS_ARGUMENTS: >
  --disable-secrets
REPOSITORY_SEMGREP_ARGUMENTS: >
  --config auto
EOF

		printf "Info: Created %s\n" "${create_mega_linter_yml}"

		safe_git_commit "${create_mega_linter_yml}" "Created mega-linter.yml"

	fi

	# Success case
	return 0
}

create_proxy_config_json() {
	local proxy_config_json_file
	proxy_config_json_file="${SCRIPT_PATH}/proxy.config.json"
	printf "Info: Current proxy_config_json_file: %s\n" "${proxy_config_json_file}"
	if [[ "${CREATE_PRE_COMMIT_CONFIG_YAML}" == "true" ]]; then
		if [[ -f "${proxy_config_json_file}" ]]; then
			rm -f -v "${proxy_config_json_file}"
			printf "Info: Removed %s\n" "${proxy_config_json_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${proxy_config_json_file}"
		fi
		# Create the new proxy.config.json with the given content
		printf "Info: Create the new proxy.config.json file with the given content %s\n"
		cat >"${proxy_config_json_file}" <<EOF
{
  "proxyUrl": "https://github.com",
  "cookieSecret": "cookie secret",
  "sessionMaxAgeHours": 12,
  "rateLimit": {
    "windowMs": 60000,
    "limit": 150
  },
  "tempPassword": {
    "sendEmail": false,
    "emailConfig": {}
  },
  "authorisedList": [
    {
      "project": "finos",
      "name": "git-proxy",
      "url": "https://github.com/finos/git-proxy.git"
    }
  ],
  "sink": [
    {
      "type": "fs",
      "params": {
        "filepath": "./."
      },
      "enabled": true
    },
    {
      "type": "mongo",
      "connectionString": "mongodb://localhost:27017/gitproxy",
      "options": {
        "useNewUrlParser": true,
        "useUnifiedTopology": true,
        "tlsAllowInvalidCertificates": false,
        "ssl": true
      },
      "enabled": false
    }
  ],
  "authentication": [
    {
      "type": "local",
      "enabled": true
    },
    {
      "type": "ActiveDirectory",
      "enabled": false,
      "adminGroup": "",
      "userGroup": "",
      "domain": "",
      "adConfig": {
        "url": "",
        "baseDN": "",
        "searchBase": "",
        "username": "",
        "password": ""
      }
    },
    {
      "type": "openidconnect",
      "enabled": false,
      "oidcConfig": {
        "issuer": "",
        "clientID": "",
        "clientSecret": "",
        "callbackURL": "",
        "scope": ""
      }
    }
  ],
  "api": {
    "github": {
      "baseUrl": "https://api.github.com"
    }
  },
  "commitConfig": {
    "author": {
      "email": {
        "local": {
          "block": ""
        },
        "domain": {
          "allow": ".*"
        }
      }
    },
    "message": {
      "block": {
        "literals": [],
        "patterns": []
      }
    },
    "diff": {
      "block": {
        "literals": [],
        "patterns": [],
        "providers": {}
      }
    }
  },
  "attestationConfig": {
    "questions": [
      {
        "label": "I am happy for this to be pushed to the upstream repository",
        "tooltip": {
          "text": "Are you happy for this contribution to be pushed upstream?",
          "links": []
        }
      }
    ]
  },
  "configurationSources": {
    "enabled": false,
    "reloadIntervalSeconds": 60,
    "merge": false,
    "sources": [
      {
        "type": "file",
        "enabled": false,
        "path": "./external-config.json"
      },
      {
        "type": "http",
        "enabled": false,
        "url": "http://config-service/git-proxy-config",
        "headers": {},
        "auth": {
          "type": "bearer",
          "token": ""
        }
      },
      {
        "type": "git",
        "enabled": false,
        "repository": "https://git-server.com/project/git-proxy-config",
        "branch": "main",
        "path": "git-proxy/config.json",
        "auth": {
          "type": "ssh",
          "privateKeyPath": "/path/to/.ssh/id_rsa"
        }
      }
    ]
  },
  "domains": {},
  "privateOrganizations": [],
  "urlShortener": "",
  "contactEmail": "",
  "csrfProtection": true,
  "plugins": [],
  "apiAuthentication": [
    {
      "type": "jwt",
      "enabled": false,
      "jwtConfig": {
        "authorityURL": "",
        "clientID": "",
        "expectedAudience": "",
        "roleMapping": {
          "admin": {
            "": ""
          }
        }
      }
    }
  ],
  "tls": {
    "enabled": false,
    "key": "certs/key.pem",
    "cert": "certs/cert.pem"
  },
  "uiRouteAuth": {
    "enabled": false,
    "rules": [
      {
        "pattern": "/dashboard/*",
        "adminOnly": false,
        "loginRequired": true
      },
      {
        "pattern": "/admin/*",
        "adminOnly": true,
        "loginRequired": true
      }
    ]
  }
}
EOF

		printf "Info: Created %s\n" "${proxy_config_json_file}"

		safe_git_commit "${proxy_config_json_file}" "Created proxy.config.json"

	fi

	# Success case
	return 0
}

create_pre_commit_config_yaml() {
	local pre_commit_config_yaml_file
	pre_commit_config_yaml_file="${SCRIPT_PATH}/.pre-commit-config.yaml"
	printf "Info: Current pre_commit_config_yaml_file: %s\n" "${pre_commit_config_yaml_file}"
	if [[ "${CREATE_PRE_COMMIT_CONFIG_YAML}" == "true" ]]; then
		if [[ -f "${pre_commit_config_yaml_file}" ]]; then
			rm -f -v "${pre_commit_config_yaml_file}"
			printf "Info: Removed %s\n" "${pre_commit_config_yaml_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${pre_commit_config_yaml_file}"
		fi
		# Create the new renovate.json.license with the given content
		printf "Info: Create the new renovate.json.license file with the given content %s\n"
		cat >"${pre_commit_config_yaml_file}" <<EOF
# SPDX-License-Identifier: ${DEFAULT_LICENSE}
# SPDX-FileCopyrightText: ${DEFAULT_LICENSE_COPYRIGHT_TEXT}
# .pre-commit-config.yaml
---
repos:
  - repo: https://github.com/pre-commit/pre-commit-hooks
    rev: v5.0.0
    hooks:
      - id: trailing-whitespace
      - id: end-of-file-fixer
      - id: check-yaml
      - id: debug-statements
      - id: double-quote-string-fixer
      - id: name-tests-test
      - id: requirements-txt-fixer

  - repo: https://github.com/asottile/setup-cfg-fmt
    rev: v2.8.0
    hooks:
      - id: setup-cfg-fmt

  - repo: https://github.com/asottile/reorder-python-imports
    rev: v3.15.0
    hooks:
      - id: reorder-python-imports

  - repo: https://github.com/asottile/add-trailing-comma
    rev: v3.2.0
    hooks:
      - id: add-trailing-comma

  - repo: https://github.com/asottile/pyupgrade
    rev: v3.20.0
    hooks:
      - id: pyupgrade
        args: [--py39-plus]

  - repo: https://github.com/hhatto/autopep8
    rev: v2.3.2
    hooks:
      - id: autopep8

  - repo: https://github.com/PyCQA/flake8
    rev: 7.3.0
    hooks:
      - id: flake8

  - repo: https://github.com/pre-commit/mirrors-mypy
    rev: v1.17.0
    hooks:
      - id: mypy
        additional_dependencies: [types-pyyaml]
        exclude: ^testing/resources/
EOF

		printf "Info: Created %s\n" "${pre_commit_config_yaml_file}"

		safe_git_commit "${pre_commit_config_yaml_file}" "Created .pre-commit-config.yaml"

	fi

	# Success case
	return 0
}

create_renovate_json_license() {
	local renovate_license_file
	renovate_license_file="${SCRIPT_PATH}/renovate.json.license"
	printf "Info: Current renovate_license_file: %s\n" "${renovate_license_file}"
	if [[ "${CREATE_RENOVATE_JSON_LICENSE}" == "true" ]]; then
		if [[ -f "${renovate_license_file}" ]]; then
			rm -f -v "${renovate_license_file}"
			printf "Info: Removed %s\n" "${renovate_license_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${renovate_license_file}"
		fi
		# Create the new renovate.json.license with the given content
		printf "Info: Create the new renovate.json.license file with the given content %s\n"
		cat >"${renovate_license_file}" <<EOF
# SPDX-License-Identifier: ${DEFAULT_LICENSE}
# SPDX-FileCopyrightText: ${DEFAULT_LICENSE_COPYRIGHT_TEXT}
# renovate.json.license
EOF
		printf "Info: Created %s\n" "${renovate_license_file}"

		safe_git_commit "${renovate_license_file}" "Created renovate.json.license"
	fi

	# Success case
	return 0
}

create_renovate_json() {
	local renovate_file
	renovate_file="${SCRIPT_PATH}/renovate.json"
	printf "Info: Current renovate_file: %s\n" "${renovate_file}"
	if [[ "${CREATE_RENOVATE_JSON}" == "true" ]]; then
		if [[ -f "${renovate_file}" ]]; then
			rm -f -v "${renovate_file}"
			printf "Info: Removed %s\n" "${renovate_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${renovate_file}"
		fi
		# Create the new renovate.json file with the given content
		printf "Info: Create the new renovate.json file with the given content %s\n"
		cat >"${renovate_file}" <<EOF
{
  "schedule": ["after 10pm every weekday", "before 5am every weekday", "every weekend"],
  "packageRules": [
    {
      "description": "Auto-merge all devDependencies except majors",
      "matchDepTypes": ["devDependencies"],
      "matchUpdateTypes": ["minor", "patch", "pin", "digest"],
      "automerge": true
    }
  ]
}
EOF
		printf "Info: Created %s\n" "${renovate_file}"

		safe_git_commit "${renovate_file}" "Created renovate.json"
	fi

	# Success case
	return 0
}

create_gitattributes() {
	local gitattributes_file
	gitattributes_file="${SCRIPT_PATH}/.gitattributes"
	printf "Info: Current gitattributes_file: %s\n" "${gitattributes_file}"
	if [[ "${CREATE_GITATTRIBUTES}" == "true" ]]; then
		if [[ -f "${gitattributes_file}" ]]; then
			rm -f -v "${gitattributes_file}"
			printf "Info: Removed %s\n" "${gitattributes_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${gitattributes_file}"
		fi
		# Create the new .gitattributes file with the given content
		printf "Info: Create the new .gitattributes file with the given content %s\n"
		cat >"${gitattributes_file}" <<EOF
# SPDX-License-Identifier: ${DEFAULT_LICENSE}
# SPDX-FileCopyrightText: ${DEFAULT_LICENSE_COPYRIGHT_TEXT}
# .gitattributes
# Automated generated by ndaal - Enhanced LFS Configuration

# SBOM files (Software Bill of Materials)
sbom.json                     filter=lfs diff=lfs merge=lfs -text
sbom_cyclonedx-json.json      filter=lfs diff=lfs merge=lfs -text
sbom_spdx-json_2.2.json       filter=lfs diff=lfs merge=lfs -text
sbom_spdx-tag-value_2.2.spdx  filter=lfs diff=lfs merge=lfs -text
sbom_spdx-tag-value_2.3.spdx  filter=lfs diff=lfs merge=lfs -text
sbom_syft-json.json           filter=lfs diff=lfs merge=lfs -text
*.spdx.json                   filter=lfs diff=lfs merge=lfs -text

# Security scan results
*.sarif                       filter=lfs diff=lfs merge=lfs -text
**/checkov/**/*.json          filter=lfs diff=lfs merge=lfs -text
**/checkov/**/*.xml           filter=lfs diff=lfs merge=lfs -text
ansible_scan_*.json           filter=lfs diff=lfs merge=lfs -text
ansible_scan_*.xml            filter=lfs diff=lfs merge=lfs -text
hadolint*.json                filter=lfs diff=lfs merge=lfs -text
hadolint*.sarif               filter=lfs diff=lfs merge=lfs -text

# Office documents
*.pdf   filter=lfs diff=lfs merge=lfs -text
*.doc  filter=lfs diff=lfs merge=lfs -text
*.docx  filter=lfs diff=lfs merge=lfs -text
*.xls  filter=lfs diff=lfs merge=lfs -text
*.xlsx  filter=lfs diff=lfs merge=lfs -text
*.ppt  filter=lfs diff=lfs merge=lfs -text
*.pptx  filter=lfs diff=lfs merge=lfs -text

# Images
*.png   filter=lfs diff=lfs merge=lfs -text
*.jpg   filter=lfs diff=lfs merge=lfs -text
*.jpeg  filter=lfs diff=lfs merge=lfs -text
*.gif   filter=lfs diff=lfs merge=lfs -text
*.tiff  filter=lfs diff=lfs merge=lfs -text
*.psd   filter=lfs diff=lfs merge=lfs -text

# Audio
*.mp3   filter=lfs diff=lfs merge=lfs -text
*.wav   filter=lfs diff=lfs merge=lfs -text
*.ogg   filter=lfs diff=lfs merge=lfs -text
*.flac  filter=lfs diff=lfs merge=lfs -text

# Video
*.mp4   filter=lfs diff=lfs merge=lfs -text
*.mov   filter=lfs diff=lfs merge=lfs -text
*.avi   filter=lfs diff=lfs merge=lfs -text
*.mkv   filter=lfs diff=lfs merge=lfs -text

# Fonts
*.ttf   filter=lfs diff=lfs merge=lfs -text
*.otf   filter=lfs diff=lfs merge=lfs -text

# Archive files
*.zip      filter=lfs diff=lfs merge=lfs -text
*.tar      filter=lfs diff=lfs merge=lfs -text
*.tar.gz   filter=lfs diff=lfs merge=lfs -text
*.tar.bz2  filter=lfs diff=lfs merge=lfs -text
*.gz       filter=lfs diff=lfs merge=lfs -text
*.7z       filter=lfs diff=lfs merge=lfs -text
*.dmg      filter=lfs diff=lfs merge=lfs -text
*.iso      filter=lfs diff=lfs merge=lfs -text

# Artifact files (version-specific patterns)
artifact-*.tar.gz             filter=lfs diff=lfs merge=lfs -text
EOF
		printf "Info: Created %s\n" "${gitattributes_file}"

		safe_git_commit "${gitattributes_file}" "Created .gitattributes"
	fi

	# Success case
	return 0
}

create_gitleaks_toml() {
	local gitleaks_toml_file
	gitleaks_toml_file="${SCRIPT_PATH}/.gitleaks.toml"
	printf "Info: Current gitleaks_toml_file: %s\n" "${gitleaks_toml_file}"
	if [[ "${CREATE_GITLEAKS_TOML}" == "true" ]]; then
		if [[ -f "${gitleaks_toml_file}" ]]; then
			rm -f -v "${gitleaks_toml_file}"
			printf "Info: Removed %s\n" "${gitleaks_toml_file}"
		else
			printf "Warning: ⚠️  File %s does not exist\n" "${gitleaks_toml_file}"
		fi
		# Create the new .gitleaks.toml file with the given content
		printf "Info: Create the new .gitleaks.toml file with the given content %s\n"
		cat >"${gitleaks_toml_file}" <<EOF
# SPDX-License-Identifier: ${DEFAULT_LICENSE}
# SPDX-FileCopyrightText: ${DEFAULT_LICENSE_COPYRIGHT_TEXT}
# .gitleaks.toml
#
#---------------------------------------------------------------------------#
# Authors: André Breuer, Pierre Gronau                                      #
# Created: 2024-02-01                                                       #
# Updated: 2025-07-18                                                       #
# This configuration is a global allowlist that extends the default         #
# GitLeaks ruleset found under:                                             #
#  https://github.com/zricethezav/gitleaks/blob/master/config/gitleaks.toml #
#                                                                           #
# License: Apache 2.0                                                       #
# Copyright (C) 2023, 2024 ndaal GmbH & Co KG, Cologe                       #
#---------------------------------------------------------------------------#

title = "ndaal gitleaks allowlist"

#---------------------------------------------------------------------------#
# State that this ruleset extends the default ruleset                       #
#---------------------------------------------------------------------------#

[extend]

useDefault = true

#---------------------------------------------------------------------------#
# Global allowlist for RegEx and Paths                                      #
#---------------------------------------------------------------------------#

[allowlist]
description = "global allowlist"
regexes = [
    '''(?:[a-zA-Z]*)(\.)?(?:[a-zA-Z]+)@ndaal.eu''',
    '''https:\/\/ndaal\.eu\/.*''',
    '''D1DE14AA6D1980BD3FB67BF5C706DFBCAC5EFA64''',
]
paths = ['''(\.)?gitleaks_.*\.toml''', '''security.txt''']
EOF
		printf "Info: Created %s\n" "${gitleaks_toml_file}"

		safe_git_commit "${gitleaks_toml_file}" "Created .gitleaks.toml"
	fi

	# Success case
	return 0
}

create_gitleaks_ignore() {
	local gitleaks_file_path
	gitleaks_file_path="${SCRIPT_PATH}/.gitleaksignore"

	if [ "${CREATE_GITLEAKSIGNORE}" = "true" ]; then
		# Remove existing file first
		rm -f -v "${gitleaks_file_path}"

		# Create the .gitleaksignore file with specified content
		cat >"${gitleaks_file_path}" <<EOF
# SPDX-License-Identifier: ${DEFAULT_LICENSE}
# SPDX-FileCopyrightText: ${DEFAULT_LICENSE_COPYRIGHT_TEXT}
# .gitleaksignore

[allowlist]
description = "repo specific whitelists"
regexes = [
    '''02f28018208d1c1e999daf4dd965e1e77ccec5b9''',
    '''UeVd9RK46yb4rxbWr_xwDqY8DJXYEhrlzYBE-nDmrPSH_1FNJApL5B4yjxtFOFHeTWG5gimjY8hGN9gC5awpEw==''',
    '''11c8f304eb91ab249386a2d929f28804e5''',
    '''112a1dfb4ac8209130c4b630efe824f589''',
    '''AKIAXZ2LLX5SDPAO4YOM''',
    '''security@ndaal.eu''',
    '''D1DE14AA6D1980BD3FB67BF5C706DFBCAC5EFA64''',
    '''iQIzBAEBCAAdFiEE0d4Uqm0ZgL0/tnv1xwbfvKxe+mQFAmJ5BG8ACgkQxwbfvKxe
+mQ+aRAAkzPW7DLBLr7omnZVQpG7G7PQljcTq15zoGSOm34uwp84q4daHOj5Y6l1
Us0MABFdbUhcDfAbkJXnFKtd2R99oLl+GegnDrB2/UPARMCdlExQfWiO2a8qEmEe
TxtX7EJVRWe26zF2xahqhiSN3+5YoGE1T3u4U0dCRimPaOs7eKXYJtzpIMof6wjt
dQyoXYEuYK3HmBx+IjIE/pZLKtLdeZXpEszUPv+HIsl461Jbce53amT+ggHZr7ho
ouH2RBvS87OARbZV3XqXnwF9GWf9xC3p9RZNb/PbMb3nXaUWSVD3UgXdeZVXazSh
b1xHxGwBv+IzTTMKJO1KHeHmNu9pG7VxDkhQNZ7OcIU8NSAr5c79H8rFtMuFk4mJ
matFaOUzPPWu0gtfirQRGevl0C1FlhEO8OGg7mV4ffNaJyVHY9kCvRQ5ZX9WO83p
LTu3mDfOq5leZXFk41YwBJChJFe7nCNPV6CG0aR4nsV53Fr81M9DCrnGc3V90/4X
BxqOO5jVe2LlDx9ff7krDgTWu+kHQxOUp64DTYfpZ5c6iROYdP4ZYPdXGAo9iOOS
HDijZxDEfBEJeudln+3QplBQz76K7mNGnlX20SEUJYy+5u9FpT9hr/NxB6iapSa/
PpzyrIfXdA2GuvoDGvic2BwDaGxCqoQxJwZ1uF2vGAt1B1OFFrM=
=7QMG'''
]
paths = [
]
EOF

		printf "Created %s\n" "${gitleaks_file_path}"

		safe_git_commit "${gitleaks_file_path}" "Created .gitleaksignore"
	else
		printf "CREATE_GITLEAKSIGNORE is not set to 'true', skipping .gitleaksignore creation\n"
	fi
}

create_semgrep_ignore() {
	local semgrep_file_path
	semgrep_file_path="${SCRIPT_PATH}/.semgrepignore"

	if [ "${CREATE_SEMGREPIGNORE}" = "true" ]; then
		# Remove existing file first
		rm -f -v "${semgrep_file_path}"

		# Create the .semgrepignore file with specified content
		cat >"${semgrep_file_path}" <<EOF
# SPDX-License-Identifier: ${DEFAULT_LICENSE}
# SPDX-FileCopyrightText: ${DEFAULT_LICENSE_COPYRIGHT_TEXT}
# .semgrepignore

# Common large paths
node_modules/
build/
dist/
vendor/
.env/
.venv/
.tox/
*.min.js
.npm/
.yarn/

# Common test paths
test/
tests/
*_test.go

# Semgrep rules folder
.semgrep

# Semgrep-action log folder
.semgrep_logs/

# files
.gitleaks.toml
.gitleaksignore
.gitignore
EOF

		printf "Info: Created %s\n" "${semgrep_file_path}"

		safe_git_commit "${semgrep_file_path}" "Created .semgrepignore"

	else
		printf "Warning: ⚠️  CREATE_SEMGREPSIGNORE is not set to 'true', skipping .semgrepignore creation\n"
	fi
}

create_shellcheckrc() {
	local shellcheckrc_file_path
	shellcheckrc_file_path="${SCRIPT_PATH}/.shellcheckrc"

	if [ "${CREATE_SHELLCHECKRC}" = "true" ]; then
		# Remove existing file first
		rm -f -v "${shellcheckrc_file_path}"

		# Create the .semgrepignore file with specified content
		cat >"${shellcheckrc_file_path}" <<EOF
# SPDX-License-Identifier: ${DEFAULT_LICENSE}
# SPDX-FileCopyrightText: ${DEFAULT_LICENSE_COPYRIGHT_TEXT}
# .shellcheckrc

# Add the script directory to the search path for source statements
source-path=SCRIPTDIR

# Enable all checks (inc. optional)
enable=all

# Disable some checks
#
# SC2250    require-variable-braces         optional
# disable=SC2250
EOF

		printf "Info: Created %s\n" "${shellcheckrc_file_path}"

		safe_git_commit "${shellcheckrc_file_path}" "Created .shellcheckrc"

	else
		printf "Warning: ⚠️  CREATE_SHELLCHECKRC is not set to 'true', skipping .shellcheckrc creation\n"
	fi
}

create_yamllint() {
	local yamllint_file_path
	yamllint_file_path="${SCRIPT_PATH}/.yamllint"

	if [ "${CREATE_YAMLLINT}" = "true" ]; then
		# Remove existing file first
		rm -f -v "${yamllint_file_path}"

		# Create the .semgrepignore file with specified content
		cat >"${yamllint_file_path}" <<EOF
# SPDX-License-Identifier: ${DEFAULT_LICENSE}
# SPDX-FileCopyrightText: ${DEFAULT_LICENSE_COPYRIGHT_TEXT}
# .yamllint
#
# YAML 1.2 conformity
---
yaml-files:
    - "*.yaml"
    - "*.yml"
    - ".yamllint"

ignore: |
    venv/
    virus_total_tool/
    vt_check/
    .mega-linter.yml
    merged-mega-linter.yml

rules:
  truthy:
    allowed-values: ["true", "True", "TRUE", "false", "False", "FALSE"]
  key-duplicates: enable
  quoted-strings:
    required: only-when-needed
  octal-values:
    forbid-implicit-octal: true
  empty-values:
    forbid-in-block-mappings: true
    forbid-in-flow-mappings: true
  anchors:
    forbid-duplicated-anchors: true
    forbid-unused-anchors: true
  indentation:
    spaces: consistent
  line-length:
    max: 120
    level: warning  # Optional, kann auch "error" sein
  new-line-at-end-of-file: enable
  trailing-spaces: enable
EOF

		printf "Info: Created %s\n" "${yamllint_file_path}"

		safe_git_commit "${yamllint_file_path}" "Created .yamllint"

	else
		printf "Warning: ⚠️  CREATE_YAMLLINT is not set to 'true', skipping .yamllint creation\n"
	fi
}

remove_pylintrc
remove_proxy_config_json
remove_mega_linter_yml
remove_pre_commit_config_yaml
remove_renovate_json_license
remove_renovate_json
remove_opentofu_override
remove_terraform_override
remove_opentofurc
remove_terraformrc
remove_yamllint
remove_gitleaksignore
remove_semgrepignore
remove_shellcheckrc
remove_gitattributes
remove_gitignore
remove_ansible_cfg
remove_ansible_lint
remove_gitleaks_toml
remove_wget_log

remove_old_files_hadolint
remove_old_files_shellcheck
remove_old_files_shfmt
remove_old_files_yamllint

#exit 0

create_pylintrc
create_proxy_config_json
create_mega_linter_yml
create_pre_commit_config_yaml
create_renovate_json_license
create_renovate_json
create_gitattributes
create_gitleaks_toml
create_gitleaks_ignore
create_semgrep_ignore
create_shellcheckrc
create_yamllint

declare_git_user_signingkey

#exit 0

# Function to analyze YAML files using yamllint - integrate this into your existing script
yamllint_analysis() {
	# Skip if USE_YAMLLINT is not set to true
	if [[ "${USE_YAMLLINT}" != true ]]; then
		printf "Info: yamllint analysis skipped (USE_YAMLLINT=%s)\n" "${USE_YAMLLINT:-unset}"
		return 0
	fi

	# Check if yamllint is available
	if ! command -v "yamllint" >/dev/null 2>&1; then
		printf "Error: ❌ yamllint is not installed or not in PATH\n" >&2
		printf "Error: ❌ Please install yamllint before running this function\n" >&2
		printf "Error: ❌ Install with: pip install yamllint\n" >&2
		return 1
	fi

	# Check if SCRIPT_PATH is set
	if [[ -z "${SCRIPT_PATH}" ]]; then
		printf "Error: ❌ SCRIPT_PATH environment variable is not set\n" >&2
		return 1
	fi

	# Check if SCRIPT_PATH directory exists
	if [[ ! -d "${SCRIPT_PATH}" ]]; then
		printf "Error: ❌ SCRIPT_PATH directory does not exist: %s\n" "${SCRIPT_PATH}" >&2
		return 1
	fi

	local timestamp
	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"

	local output_dir
	output_dir="${SCRIPT_PATH}/documentation/yamllint"

	# Display strict mode status if enabled
	if [[ "${USE_YAMLLINT_STRICT}" == true ]]; then
		printf "Info: yamllint strict mode enabled\n"
	fi

	# Create output directory if it doesn't exist
	if [[ ! -d "${output_dir}" ]]; then
		printf "Info: Creating output directory: %s\n" "${output_dir}"
		mkdir -p -v "${output_dir}" || {
			printf "Error: ❌ Failed to create output directory: %s\n" "${output_dir}" >&2
			return 1
		}
	fi

	# Search recursively for all *.yml and *.yaml files in SCRIPT_PATH
	printf "Info: Searching for YAML files in: %s\n" "${SCRIPT_PATH}"
	local yaml_files=()
	while IFS= read -r -d '' yamlfile; do
		yaml_files+=("$yamlfile")
	done < <(find "${SCRIPT_PATH}" -type f \( -name "*.yml" -o -name "*.yaml" \) -print0)

	if [[ ${#yaml_files[@]} -eq 0 ]]; then
		printf "Info: No YAML files found in: %s\n" "${SCRIPT_PATH}"
		return 0
	fi

	printf "Info: Found %d YAML file(s)\n" "${#yaml_files[@]}"

	# Create analysis reports for each file
	local report_file
	report_file="${output_dir}/yamllint_report_${timestamp}.txt"

	local valid_count
	valid_count=0

	local invalid_count
	invalid_count=0

	local error_count
	error_count=0

	local parsable_success
	parsable_success=0

	local json_success
	json_success=0

	local colored_success
	colored_success=0

	# Initialize report file
	{
		printf "Info: YAMLLINT Analysis Report - %s\n" "$(date)"
		printf "Info: =======================================\n\n"
		printf "Info: Script Path: %s\n" "${SCRIPT_PATH}"
		printf "Info: Output Directory: %s\n" "${output_dir}"
		printf "Info: Total YAML Files Found: %d\n" "${#yaml_files[@]}"
		printf "Info: Strict Mode: %s\n" "${USE_YAMLLINT_STRICT:-false}"
		printf "Info: Additional Reports: Parsable format, JSON format, Colored output\n\n"
	} >"${report_file}"

	# Check yamllint version and configuration
	local yamllint_version
	yamllint_version=$(yamllint --version 2>/dev/null | head -n1)
	printf "Info: Yamllint Version: %s\n\n" "${yamllint_version:-unknown}" >>"${report_file}"

	for yamlfile in "${yaml_files[@]}"; do
		printf "Info: Analyzing: %s\n" "${yamlfile}"

		# Create temporary file for output capture
		local temp_file
		local lint_status
		local lint_output
		temp_file=$(mktemp) || {
			printf "Error: ❌   ✗ Failed to create temp file for: %s\n" "${yamlfile}" >&2
			error_count=$((error_count + 1))
			continue
		}

		# Run yamllint on the file
		# Note: In strict mode, yamllint returns non-zero for warnings, but that's successful analysis
		# We need to prevent set -e from triggering on expected non-zero exit codes
		if [[ "${USE_YAMLLINT_STRICT}" == true ]]; then
			yamllint --strict "${yamlfile}" >"${temp_file}" 2>&1 || lint_status=$?
		else
			yamllint "${yamlfile}" >"${temp_file}" 2>&1 || lint_status=$?
		fi
		# If lint_status is not set, it means the command succeeded (exit code 0)
		lint_status=${lint_status:-0}

		# Read output from temp file
		lint_output=$(cat "${temp_file}" 2>/dev/null || echo "")
		rm -f "${temp_file}"

		# Process results - both 0 and non-zero are successful analysis
		if [[ ${lint_status} -eq 0 ]]; then
			printf "Info:   ✓ YAML file is valid\n"
			printf "Info: VALID: %s\n" "${yamlfile}" >>"${report_file}"
			if [[ -n "${lint_output}" ]]; then
				printf "Info: Notes:\n%s\n\n" "${lint_output}" >>"${report_file}"
			else
				printf "Info: No issues found\n\n" >>"${report_file}"
			fi
			valid_count=$((valid_count + 1))
		else
			printf "Warning: ⚠️  ✗ YAML file has issues\n"
			printf "INVALID: %s\n" "${yamlfile}" >>"${report_file}"
			printf "Info: Issues found:\n%s\n\n" "${lint_output}" >>"${report_file}"
			invalid_count=$((invalid_count + 1))
		fi
	done

	# Generate additional report formats
	printf "Info: Generating additional yamllint reports...\n"

	# Generate parsable format report
	local parsable_file
	parsable_file="${output_dir}/yamllint_parsable_${timestamp}.txt"
	printf "Info: Generating parsable format report...\n"
	# In strict mode, yamllint returns non-zero for warnings, but that's still successful analysis
	# We need to prevent set -e from triggering on expected non-zero exit codes
	if [[ "${USE_YAMLLINT_STRICT}" == true ]]; then
		yamllint --strict -f parsable "${yaml_files[@]}" >"${parsable_file}" 2>&1 || true
	else
		yamllint -f parsable "${yaml_files[@]}" >"${parsable_file}" 2>&1 || true
	fi
	if [[ -f "${parsable_file}" ]]; then
		printf "Info: Parsable report created successfully: %s\n" "${parsable_file}"
		parsable_success=1
		# If file is empty, add a note
		if [[ ! -s "${parsable_file}" ]]; then
			printf "Info: All YAML files passed yamllint validation - no issues found\n" >"${parsable_file}"
		fi
	else
		printf "Warning: ⚠️  Failed to create parsable report file\n" >&2
	fi

	# Generate JSON format report
	local json_file
	json_file="${output_dir}/yamllint_json_${timestamp}.json"
	printf "Info: Generating JSON format report...\n"
	# In strict mode, yamllint returns non-zero for warnings, but that's still successful analysis
	# We need to prevent set -e from triggering on expected non-zero exit codes
	if [[ "${USE_YAMLLINT_STRICT}" == true ]]; then
		yamllint --strict -f json "${yaml_files[@]}" >"${json_file}" 2>&1 || true
	else
		yamllint -f json "${yaml_files[@]}" >"${json_file}" 2>&1 || true
	fi
	if [[ -f "${json_file}" ]]; then
		printf "Info: JSON report created successfully: %s\n" "${json_file}"
		json_success=1
		# If file is empty (valid YAML), create proper empty JSON array
		if [[ ! -s "${json_file}" ]]; then
			printf "[]" >"${json_file}"
		fi
	else
		printf "Warning: ⚠️  Failed to create JSON report file\n" >&2
	fi

	# Generate colored output report (for human reading)
	local colored_file
	colored_file="${output_dir}/yamllint_colored_${timestamp}.txt"
	printf "Info: Generating colored output report...\n"
	# In strict mode, yamllint returns non-zero for warnings, but that's still successful analysis
	# We need to prevent set -e from triggering on expected non-zero exit codes
	if [[ "${USE_YAMLLINT_STRICT}" == true ]]; then
		yamllint --strict -f colored "${yaml_files[@]}" >"${colored_file}" 2>&1 || true
	else
		yamllint -f colored "${yaml_files[@]}" >"${colored_file}" 2>&1 || true
	fi
	if [[ -f "${colored_file}" ]]; then
		printf "Info: Colored report created successfully: %s\n" "${colored_file}"
		colored_success=1
		# If file is empty, add a note
		if [[ ! -s "${colored_file}" ]]; then
			printf "Info: All YAML files passed yamllint validation - no issues found\n" >"${colored_file}"
		fi
	else
		printf "Warning: ⚠️  Failed to create colored report file\n" >&2
	fi

	# Generate configuration info report
	local config_file
	config_file="${output_dir}/yamllint_config_${timestamp}.txt"
	printf "Info: Generating configuration info...\n"
	{
		printf "Info: YAMLLINT Configuration Information\n"
		printf "Info: ==================================\n\n"
		printf "Info: Version: %s\n" "${yamllint_version:-unknown}"
		printf "Info: Strict Mode: %s\n" "${USE_YAMLLINT_STRICT:-false}"
		printf "Info: Timestamp: %s\n\n" "$(date)"

		printf "Info: Default Configuration:\n"
		printf "Info: ----------------------\n"
		yamllint --print-config 2>/dev/null || printf "Info: Could not retrieve default configuration\n"
		printf "\n"

		printf "Info: Help Information:\n"
		printf "Info: ------------------\n"
		yamllint --help 2>/dev/null | head -20 | sed 's/^/Info: /' || printf "Info: Could not retrieve help information\n"
	} >"${config_file}"

	if [[ -f "${config_file}" ]]; then
		printf "Info: Configuration info saved: %s\n" "${config_file}"
	fi

	# Summary
	{
		printf "\nInfo: SUMMARY yamllint\n"
		printf "Info: =================\n"
		printf "Info: Total YAML files analyzed: %d\n" "${#yaml_files[@]}"
		printf "Info: Valid files: %d\n" "${valid_count}"
		printf "Info: Files with issues: %d\n" "${invalid_count}"
		printf "Info: Analysis errors: %d\n" "${error_count}"
		printf "\nInfo: Reports generated:\n"
		printf "Info: Main report: %s\n" "${report_file}"
		[[ ${parsable_success} -eq 1 ]] && printf "Info: Parsable format: %s\n" "${parsable_file}"
		[[ ${json_success} -eq 1 ]] && printf "Info: JSON format: %s\n" "${json_file}"
		[[ ${colored_success} -eq 1 ]] && printf "Info: Colored output: %s\n" "${colored_file}"
		printf "Info: Configuration info: %s\n" "${config_file}"
		printf "\nInfo: Main report saved to: %s\n" "${report_file}"
	} | tee -a "${report_file}"

	printf "\nInfo: yamllint analysis completed!\n"

	safe_git_commit "${config_file}" "Configuration info saved"
	safe_git_commit "${report_file}" "Created SUMMARY yamllint report"

	# Return appropriate exit code
	# Success if we found files to analyze OR generated any reports successfully
	if [[ ${#yaml_files[@]} -gt 0 ]] && [[ ${parsable_success} -eq 1 || ${json_success} -eq 1 || ${colored_success} -eq 1 ]]; then
		# Success if we found files and generated at least one report
		printf "Info: Operation completed successfully - analyzed %d YAML file(s)\n" "${#yaml_files[@]}"
		if [[ ${valid_count} -gt 0 ]]; then
			printf "Info: %d file(s) passed validation\n" "${valid_count}"
		fi
		if [[ ${invalid_count} -gt 0 ]]; then
			printf "Info: %d file(s) had validation issues (see report for details)\n" "${invalid_count}"
		fi
		if [[ ${error_count} -gt 0 ]]; then
			printf "Info: %d file(s) had analysis errors (see report for details)\n" "${error_count}"
		fi

		return 0
	elif [[ ${#yaml_files[@]} -eq 0 ]]; then
		# No files found - this was handled by early return, but just in case
		printf "Info: No YAML files found - skipping yamllint analysis\n"
		return 0
	else
		# Only fail if we found files but couldn't generate any reports at all
		printf "Error: ❌ Found %d YAML file(s) but failed to generate any reports\n" "${#yaml_files[@]}" >&2
		return 1
	fi
}

yamllint_analysis

# Function to generate tokei reports
Function_Generate_Tokei_Reports() {
	local script_path
	script_path="${1:-${SCRIPT_PATH}}"

	# Validate that script_path is set
	if [[ -z "${script_path}" ]]; then
		printf "Error: ❌ Script path not provided and SCRIPT_PATH not set.\n" >&2
		return 1
	fi

	# Check if CREATE_TOKEI_REPORT is set to true
	if [[ "${CREATE_TOKEI_REPORT}" != "true" ]]; then
		printf "Info: Tokei report generation is disabled (CREATE_TOKEI_REPORT != true)\n"
		return 0
	fi

	printf "Info: Starting tokei report generation...\n"

	# Check if tokei command is available
	printf "Info: Checking for tokei command...\n"
	if ! check_command "tokei"; then
		printf "Error: ❌ Cannot generate tokei reports - tokei not available.\n" >&2
		printf "Info: Please install tokei (https://github.com/XAMPPRocky/tokei) and try again.\n" >&2
		return 1
	fi

	# Show tokei version for debugging
	printf "Info: Tokei version information:\n"
	if ! tokei -V; then
		printf "Warning: ⚠️  Could not retrieve tokei version.\n" >&2
	fi

	# Define report files
	local content_summary
	content_summary="${script_path}/content_summary.txt"

	local content_long_list
	content_long_list="${script_path}/content_long_list.txt"

	# Generate content_summary.txt
	printf "Info: Updating content_summary.txt\n"
	if tokei --sort code --no-ignore-parent --no-ignore-vcs --no-ignore-dot >"${content_summary}"; then
		printf "Info: Successfully generated: %s\n" "${content_summary}"

		# Display the summary if file is not too large
		local file_size
		if command -v "wc" >/dev/null 2>&1; then
			file_size=$(wc -l <"${content_summary}" 2>/dev/null || echo "unknown")
			printf "Info: Summary contains %s lines\n" "${file_size}"

			# Show content if reasonable size (less than 50 lines)
			if [[ "${file_size}" != "unknown" ]] && [[ "${file_size}" -lt 50 ]]; then
				printf "Info: Content summary:\n"
				cat "${content_summary}" || {
					printf "Warning: ⚠️  Could not display content summary.\n" >&2
				}
			else
				printf "Info: Summary file is large (%s lines), skipping display\n" "${file_size}"
			fi
		else
			printf "Info: Displaying content summary:\n"
			cat "${content_summary}" || {
				printf "Warning: ⚠️  Could not display content summary.\n" >&2
			}
		fi
	else
		printf "Error: ❌ Failed to generate content_summary.txt.\n" >&2
		return 1
	fi

	# Generate content_long_list.txt
	printf "Info: Updating content_long_list.txt\n"
	if tokei --sort code --files --no-ignore-parent --no-ignore-vcs --no-ignore-dot >"${content_long_list}"; then
		printf "Info: Successfully generated: %s\n" "${content_long_list}"

		# Display file count and first few lines
		local file_size
		if command -v "wc" >/dev/null 2>&1; then
			file_size=$(wc -l <"${content_long_list}" 2>/dev/null || echo "unknown")
			printf "Info: Long list contains %s lines\n" "${file_size}"

			# Show first 20 lines if file exists
			if [[ -f "${content_long_list}" ]]; then
				printf "Info: First 20 lines of content_long_list.txt:\n"
				head -n 20 "${content_long_list}" 2>/dev/null || {
					printf "Warning: ⚠️  Could not display content long list preview.\n" >&2
				}
			fi
		else
			printf "Info: Displaying full content long list:\n"
			cat "${content_long_list}" || {
				printf "Warning: ⚠️  Could not display content long list.\n" >&2
			}
		fi
	else
		printf "Error: ❌ Failed to generate content_long_list.txt.\n" >&2
		return 1
	fi

	printf "Info: Tokei report generation completed successfully.\n"
	printf "Info: Reports saved to:\n"
	printf "  - Summary: %s\n" "${content_summary}"
	printf "  - Detailed: %s\n" "${content_long_list}"

	# Safe commits for generated files
	safe_git_commit "${content_summary}" "Created tokei SUMMARY report"
	safe_git_commit "${content_long_list}" "Created tokei detailed report"

	# Success case
	return 0
}

function run_shellcheck_analysis() {
	local timestamp
	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"

	local output_dir
	output_dir="${SCRIPT_PATH}/documentation/shellcheck"

	# Success tracking variables
	local json_success
	json_success=0

	local gcc_success
	gcc_success=0

	local checkstyle_success
	checkstyle_success=0

	local tty_success
	tty_success=0

	local diff_success
	diff_success=0

	local console_success
	console_success=0

	# Skip if USE_SHELLCHECK is not set to 1
	if [[ "${USE_SHELLCHECK}" != "true" ]]; then
		printf "Info: Shellcheck analysis skipped (USE_SHELLCHECK=%s)\n" "${USE_SHELLCHECK:-unset}"
		return 0
	fi

	# Check if shellcheck is available
	if ! command -v "shellcheck" >/dev/null 2>&1; then
		printf "Error: ❌ shellcheck is not installed or not in PATH\n" >&2
		printf "Please install shellcheck before running this function\n" >&2
		return 1
	fi

	# Validate SCRIPT_PATH
	if [[ -z "${SCRIPT_PATH}" ]]; then
		printf "Error: ❌ SCRIPT_PATH environment variable is not set\n" >&2
		return 1
	fi

	if [[ ! -d "${SCRIPT_PATH}" ]]; then
		printf "Error: ❌ SCRIPT_PATH directory does not exist: %s\n" "${SCRIPT_PATH}" >&2
		return 1
	fi

	# Create output directory
	if ! mkdir -p -v "${output_dir}"; then
		printf "Error: ❌ Failed to create output directory: %s\n" "${output_dir}" >&2
		return 1
	fi

	# Find all .sh files
	local sh_files
	mapfile -t sh_files < <(find "${SCRIPT_PATH}" -type f -name "*.sh" 2>/dev/null)

	if [[ ${#sh_files[@]} -eq 0 ]]; then
		printf "Warning: ⚠️  No .sh files found in %s\n" "${SCRIPT_PATH}" >&2
		return 0
	fi

	printf "Info: Found %d shell script(s) to analyze\n" "${#sh_files[@]}"
	printf "Info: Output directory: %s\n" "${output_dir}"

	# Define output files
	local json_file
	json_file="${output_dir}/shellcheck-report-${timestamp}.json"

	local gcc_file
	gcc_file="${output_dir}/shellcheck-report-${timestamp}.gcc"

	local checkstyle_file
	checkstyle_file="${output_dir}/shellcheck-report-${timestamp}.xml"

	local tty_file
	tty_file="${output_dir}/shellcheck-report-${timestamp}.tty"

	local diff_file
	diff_file="${output_dir}/shellcheck-report-${timestamp}.diff"

	local txt_file
	txt_file="${output_dir}/shellcheck-report-${timestamp}.txt"

	# Run JSON output
	printf "Info: Generating JSON report...\n"
	if shellcheck -f json "${sh_files[@]}" >"${json_file}" 2>/dev/null; then
		if [[ -f "${json_file}" && -s "${json_file}" ]]; then
			printf "Info: JSON report created successfully: %s\n" "${json_file}"
			json_success=1
		else
			printf "Warning: ⚠️  JSON file was not created or is empty\n" >&2
		fi
	else
		local exit_code
		exit_code=$?

		printf "Warning: ⚠️  shellcheck JSON generation failed (exit code: %d)\n" "${exit_code}" >&2
		# shellcheck returns non-zero when it finds issues, which is normal
		if [[ -f "${json_file}" && -s "${json_file}" ]]; then
			printf "Info: JSON report created despite warnings: %s\n" "${json_file}"
			json_success=1
		fi
	fi

	# Run GCC output
	printf "Info: Generating GCC format report...\n"
	if shellcheck -f gcc "${sh_files[@]}" >"${gcc_file}" 2>/dev/null; then
		if [[ -f "${gcc_file}" && -s "${gcc_file}" ]]; then
			printf "Info: GCC report created successfully: %s\n" "${gcc_file}"
			gcc_success=1
		else
			printf "Warning: ⚠️  GCC file was not created or is empty\n" >&2
		fi
	else
		local exit_code
		exit_code=$?

		printf "Warning: ⚠️  shellcheck GCC generation failed (exit code: %d)\n" "${exit_code}" >&2
		if [[ -f "${gcc_file}" && -s "${gcc_file}" ]]; then
			printf "Info: GCC report created despite warnings: %s\n" "${gcc_file}"
			gcc_success=1
		fi
	fi

	# Run CheckStyle output
	printf "Info: Generating CheckStyle XML report...\n"
	if shellcheck -f checkstyle "${sh_files[@]}" >"${checkstyle_file}" 2>/dev/null; then
		if [[ -f "${checkstyle_file}" && -s "${checkstyle_file}" ]]; then
			printf "Info: CheckStyle report created successfully: %s\n" "${checkstyle_file}"
			checkstyle_success=1
		else
			printf "Warning: ⚠️  CheckStyle file was not created or is empty\n" >&2
		fi
	else
		local exit_code
		exit_code=$?

		printf "Warning: ⚠️  shellcheck CheckStyle generation failed (exit code: %d)\n" "${exit_code}" >&2
		if [[ -f "${checkstyle_file}" && -s "${checkstyle_file}" ]]; then
			printf "Info: CheckStyle report created despite warnings: %s\n" "${checkstyle_file}"
			checkstyle_success=1
		fi
	fi

	# Run TTY output
	printf "Info: Generating TTY format report...\n"
	if shellcheck -f tty "${sh_files[@]}" >"${tty_file}" 2>/dev/null; then
		if [[ -f "${tty_file}" && -s "${tty_file}" ]]; then
			printf "Info: TTY report created successfully: %s\n" "${tty_file}"
			tty_success=1
		else
			printf "Warning: ⚠️  TTY file was not created or is empty\n" >&2
		fi
	else
		local exit_code
		exit_code=$?

		printf "Warning: ⚠️  shellcheck TTY generation failed (exit code: %d)\n" "${exit_code}" >&2
		if [[ -f "${tty_file}" && -s "${tty_file}" ]]; then
			printf "Info: TTY report created despite warnings: %s\n" "${tty_file}"
			tty_success=1
		fi
	fi

	# Run diff output
	printf "Info: Generating diff format report...\n"
	if shellcheck -f diff "${sh_files[@]}" >"${diff_file}" 2>/dev/null; then
		if [[ -f "${diff_file}" && -s "${diff_file}" ]]; then
			printf "Info: Diff report created successfully: %s\n" "${diff_file}"
			diff_success=1
		else
			printf "Warning: ⚠️  Diff file was not created or is empty\n" >&2
		fi
	else
		local exit_code
		exit_code=$?

		printf "Warning: ⚠️  shellcheck diff generation failed (exit code: %d)\n" "${exit_code}" >&2
		if [[ -f "${diff_file}" && -s "${diff_file}" ]]; then
			printf "Info: Diff report created despite warnings: %s\n" "${diff_file}"
			diff_success=1
		fi
	fi

	# Run default text output for comprehensive reporting
	printf "Info: Generating text report...\n"
	if shellcheck "${sh_files[@]}" >"${txt_file}" 2>/dev/null; then
		if [[ -f "${txt_file}" && -s "${txt_file}" ]]; then
			printf "Info: Text report created successfully: %s\n" "${txt_file}"
		else
			printf "Warning: ⚠️  Text file was not created or is empty\n" >&2
		fi
	else
		local exit_code
		exit_code=$?

		printf "Warning: ⚠️  shellcheck text generation failed (exit code: %d)\n" "${exit_code}" >&2
		if [[ -f "${txt_file}" && -s "${txt_file}" ]]; then
			printf "Info: Text report created despite warnings: %s\n" "${txt_file}"
		fi
	fi

	# Run console output for immediate feedback
	printf "Info: Running shellcheck console output...\n"
	if shellcheck "${sh_files[@]}"; then
		printf "Info: shellcheck console analysis completed successfully\n"
		console_success=1
	else
		local exit_code
		exit_code=$?

		case "${exit_code}" in
		1)
			printf "Info: shellcheck found linting issues (exit code: %d)\n" "${exit_code}"
			console_success=1 # This is normal - issues found but analysis succeeded
			;;
		2)
			printf "Warning: ⚠️  shellcheck encountered syntax errors (exit code: %d)\n" "${exit_code}" >&2
			;;
		3)
			printf "Warning: ⚠️  shellcheck encountered file access problems (exit code: %d)\n" "${exit_code}" >&2
			;;
		4)
			printf "Warning: ⚠️  shellcheck encountered unsupported shell dialect (exit code: %d)\n" "${exit_code}" >&2
			;;
		*)
			printf "Warning: ⚠️  shellcheck failed with unexpected exit code: %d\n" "${exit_code}" >&2
			;;
		esac
	fi

	# Summary
	printf "\nInfo: === Shellcheck Analysis Summary ===\n"
	printf "Info: Files analyzed: %d\n" "${#sh_files[@]}"
	printf "Info: Reports generated:\n"
	[[ ${json_success} -eq 1 ]] && printf "  ✓ JSON: %s\n" "${json_file}"
	[[ ${gcc_success} -eq 1 ]] && printf "  ✓ GCC: %s\n" "${gcc_file}"
	[[ ${checkstyle_success} -eq 1 ]] && printf "  ✓ CheckStyle: %s\n" "${checkstyle_file}"
	[[ ${tty_success} -eq 1 ]] && printf "  ✓ TTY: %s\n" "${tty_file}"
	[[ ${diff_success} -eq 1 ]] && printf "  ✓ Diff: %s\n" "${diff_file}"
	[[ -f "${txt_file}" && -s "${txt_file}" ]] && printf "  ✓ Text: %s\n" "${txt_file}"
	[[ ${console_success} -eq 1 ]] && printf "  ✓ Console output completed\n"

	local total_success=$((json_success + gcc_success + checkstyle_success + tty_success + diff_success))
	if [[ ${total_success} -gt 0 ]]; then
		printf "Info: Analysis completed with %d successful report(s)\n" "${total_success}"
		return 0
	else
		printf "Warning: ⚠️  No reports were generated successfully\n" >&2
		return 1
	fi

	# Success case
	return 0
}

run_shellcheck_analysis

# Function to format shell scripts using shfmt - integrate this into your existing script
shfmt_format() {
	# Skip if USE_SHFMT is not set to 1
	if [[ "${USE_SHFMT}" != "true" ]]; then
		printf "Info: shfmt analysis skipped (USE_SHFMT=%s)\n" "${USE_SHFMT:-unset}"
		return 0
	fi

	# Check if shfmt is available
	if ! command -v "shfmt" >/dev/null 2>&1; then
		printf "Error: ❌ shfmt is not installed or not in PATH\n" >&2
		printf "Error: ❌ Please install shfmt before running this function\n" >&2
		return 1
	fi

	# Check if SCRIPT_PATH is set
	if [[ -z "${SCRIPT_PATH}" ]]; then
		printf "Error: ❌ SCRIPT_PATH environment variable is not set\n" >&2
		return 1
	fi

	# Check if SCRIPT_PATH directory exists
	if [[ ! -d "${SCRIPT_PATH}" ]]; then
		printf "Error: ❌ SCRIPT_PATH directory does not exist: %s\n" "${SCRIPT_PATH}" >&2
		return 1
	fi

	local timestamp
	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"
	local output_dir
	output_dir="${SCRIPT_PATH}/documentation/shfmt"

	# Create output directory if it doesn't exist
	if [[ ! -d "${output_dir}" ]]; then
		printf "Info: Creating output directory: %s\n" "${output_dir}"
		mkdir -p -v "${output_dir}" || {
			printf "Error: ❌ Failed to create output directory: %s\n" "${output_dir}" >&2
			return 1
		}
	fi

	# Search recursively for all *.sh files in SCRIPT_PATH (excluding checkin_git.sh)
	printf "Info: Searching for shell scripts in: %s\n" "${SCRIPT_PATH}"
	local shell_scripts=()
	while IFS= read -r -d '' script; do
		shell_scripts+=("$script")
	done < <(find "${SCRIPT_PATH}" -name "*.sh" -type f ! -name "checkin_git.sh" -print0)

	if [[ ${#shell_scripts[@]} -eq 0 ]]; then
		printf "Info: No shell scripts found in: %s\n" "${SCRIPT_PATH}"
		return 0
	fi

	printf "Info: Found %d shell script(s)\n" "${#shell_scripts[@]}"

	# Create backup and format reports for each script
	local report_file
	report_file="${output_dir}/shfmt_report_${timestamp}.txt"

	local backup_count
	backup_count=0

	local format_count
	format_count=0

	local error_count
	error_count=0

	local diff_success
	diff_success=0

	local json_success
	json_success=0

	# Initialize report file
	{
		printf "Info: SHFMT Format Report - %s\n" "$(date)"
		printf "Info: ==================================\n\n"
		printf "Info: Script Path: %s\n" "${SCRIPT_PATH}"
		printf "Info: Output Directory: %s\n" "${output_dir}"
		printf "Info: Total Scripts Found: %d\n" "${#shell_scripts[@]}"
		printf "Info: Excluded: checkin_git.sh\n"
		printf "Info: Additional Reports: Diff format, JSON syntax tree\n\n"
	} >"${report_file}"

	for script in "${shell_scripts[@]}"; do
		printf "Info: Processing: %s\n" "${script}"

		# Create backup of each *.sh file with .backup extension
		local backup_file="${script}.backup"
		if cp "${script}" "${backup_file}"; then
			printf "Info:   ✓ Backup created: %s\n" "${backup_file}"
			backup_count=$((backup_count + 1))

			# Add to report
			printf "Info: BACKUP: %s -> %s\n" "${script}" "${backup_file}" >>"${report_file}"
		else
			printf "Error: ❌   ✗ Failed to create backup for: %s\n" "${script}" >&2
			printf "Error: ❌ Failed to backup %s\n" "${script}" >>"${report_file}"
			error_count=$((error_count + 1))
			continue
		fi

		# Check script before formatting (for report)
		local check_output
		local check_status
		local temp_file

		# Create temporary file for output capture
		temp_file=$(mktemp) || {
			printf "Error: ❌   ✗ Failed to create temp file for: %s\n" "${script}" >&2
			error_count=$((error_count + 1))
			continue
		}

		# Run shfmt check with proper error handling
		if shfmt -d "${script}" >"${temp_file}" 2>&1; then
			check_status=0
		else
			check_status=$?
		fi

		# Read output from temp file
		check_output=$(cat "${temp_file}" 2>/dev/null || echo "")

		rm -f -v "${temp_file}"

		if [[ ${check_status} -eq 0 ]]; then
			if [[ -z "${check_output}" ]]; then
				printf "Info:   ✓ Script already properly formatted\n"
				printf "Info: Status: %s - Already formatted\n" "${script}" >>"${report_file}"
			else
				printf "Info:   ! Script needs formatting\n"
				printf "Info: Status: %s - Needs formatting\n" "${script}" >>"${report_file}"
				printf "Info: Diff:\n%s\n" "${check_output}" >>"${report_file}"
			fi
		else
			printf "Warning: ⚠️  ✗ Script has syntax errors\n"
			printf "Error: ❌ %s - Syntax error: %s\n" "${script}" "${check_output}" >>"${report_file}"
			error_count=$((error_count + 1))
			continue
		fi

		# Format with shfmt -w (write changes to file)
		if shfmt -w "${script}" 2>/dev/null; then
			printf "Info:   ✓ Formatted successfully\n"
			printf "Info: formatted: %s\n" "${script}" >>"${report_file}"
			format_count=$((format_count + 1))
		else
			printf "Error: ❌   ✗ Failed to format: %s\n" "${script}" >&2
			printf "Error: ❌ Failed to format %s\n" "${script}" >>"${report_file}"
			error_count=$((error_count + 1))
		fi

		printf "\n" >>"${report_file}"
	done

	# Generate additional report formats
	printf "Info: Generating additional shfmt reports...\n"

	# Generate diff format report
	local diff_file
	diff_file="${output_dir}/shfmt_diff_${timestamp}.txt"

	printf "Info: Generating diff format report...\n"
	if shfmt -d "${shell_scripts[@]}" >"${diff_file}" 2>/dev/null; then
		if [[ -f "${diff_file}" && -s "${diff_file}" ]]; then
			printf "Info: Diff report created successfully: %s\n" "${diff_file}"
			diff_success=1
		else
			printf "Info: Diff file created but empty (all scripts properly formatted)\n"
			# Empty diff file is actually a good sign - means all scripts are properly formatted
			printf "All scripts are properly formatted - no differences found\n" >"${diff_file}"
			diff_success=1
		fi
	else
		local exit_code
		exit_code=$?

		printf "Warning: ⚠️  shfmt diff generation failed (exit code: %d)\n" "${exit_code}" >&2
		if [[ -f "${diff_file}" && -s "${diff_file}" ]]; then
			printf "Info: Diff report created despite warnings: %s\n" "${diff_file}"
			diff_success=1
		fi
	fi

	# Generate JSON syntax tree report
	local json_file
	json_file="${output_dir}/shfmt_json_${timestamp}.json"

	printf "Info: Generating JSON syntax tree report...\n"

	# Create JSON array structure for multiple files
	printf "[\n" >"${json_file}"
	local first_file
	first_file="true"

	for script in "${shell_scripts[@]}"; do
		if [[ "${first_file}" == "false" ]]; then
			printf ",\n" >>"${json_file}"
		fi

		printf "  {\n" >>"${json_file}"
		printf "    \"file\": \"%s\",\n" "${script}" >>"${json_file}"
		printf "    \"syntax_tree\": " >>"${json_file}"

		# Generate JSON for this specific file
		if shfmt -tojson "${script}" >>"${json_file}" 2>/dev/null; then
			printf "\n  }" >>"${json_file}"
			first_file=false
		else
			# If JSON generation fails, add error info
			printf "null,\n" >>"${json_file}"
			printf "    \"error\": \"Failed to generate JSON syntax tree\"\n" >>"${json_file}"
			printf "  }" >>"${json_file}"
			first_file=false
		fi
	done

	printf "\n]\n" >>"${json_file}"

	if [[ -f "${json_file}" && -s "${json_file}" ]]; then
		printf "Info: JSON syntax tree report created successfully: %s\n" "${json_file}"
		json_success=1
	else
		printf "Warning: ⚠️  JSON syntax tree file was not created or is empty\n" >&2
	fi

	# Summary
	{
		printf "\nInfo: SUMMAR shfmt\n"
		printf "Info: =============\n"
		printf "Info: Total scripts processed: %d\n" "${#shell_scripts[@]}"
		printf "Info: Backups created: %d\n" "${backup_count}"
		printf "Info: Scripts formatted: %d\n" "${format_count}"
		printf "Info: Errors encountered: %d\n" "${error_count}"
		printf "\nInfo: Reports generated:\n"
		printf "Info: Main report: %s\n" "${report_file}"
		[[ ${diff_success} -eq 1 ]] && printf "Info: Diff report: %s\n" "${diff_file}"
		[[ ${json_success} -eq 1 ]] && printf "Info: JSON syntax tree: %s\n" "${json_file}"
		printf "\nInfo: Report saved to: %s\n" "${report_file}"
	} | tee -a "${report_file}"

	printf "\nInfo: shfmt formatting completed!\n"

	safe_git_commit "${diff_file}" "Created DIFF shfmt report"
	safe_git_commit "${report_file}" "Created SUMMARY shfmt report"

	# Return appropriate exit code
	# Only return 1 for fatal errors that prevented the process from running
	# Individual script errors are expected and reported, but don't fail the entire operation
	if [[ ${format_count} -gt 0 || ${diff_success} -eq 1 || ${json_success} -eq 1 ]]; then
		# Success if we formatted some scripts OR generated reports successfully
		printf "Info: Operation completed successfully with %d script(s) formatted\n" "${format_count}"
		if [[ ${error_count} -gt 0 ]]; then
			printf "Info: %d script(s) had formatting issues (see report for details)\n" "${error_count}"
		fi
		return 0
	else
		# Only fail if we couldn't do anything useful at all
		printf "Error: ❌ No scripts were processed successfully and no reports generated\n" >&2
		return 1
	fi

	# Success case
	return 0
}

shfmt_format

# Function to add SPDX license headers to YAML files
# Usage: add_spdx_headers "MIT" "/path/to/ansible/roles"
add_spdx_headers() {
	local default_license
	default_license="${1:-}"

	local ansible_roles_dir
	ansible_roles_dir="${2:-}"

	if [[ "${ADD_SPDX_LICENSE_HEADER}" != "true" ]]; then
		printf "Info: SPDX header addition is disabled (ADD_SPDX_LICENSE_HEADER != true)\n"
		return 0
	fi

	if [[ -z "${default_license}" || -z "${ansible_roles_dir}" ]]; then
		printf "Usage: add_spdx_headers <license> <directory>\n"
		return 1
	fi

	if [[ ! -d "${ansible_roles_dir}" ]]; then
		printf "Info: Directory '%s' does not exist, skipping SPDX header addition\n" "${ansible_roles_dir}"
		return 0
	fi

	if [[ -z "${SED_CMD:-}" ]]; then
		printf "Error: ❌ SED_CMD not set. Run setup_sed_cmd first.\n"
		return 1
	fi

	local header
	header="# SPDX-License-Identifier: ${default_license}"

	local file

	while IFS= read -r -d '' file; do
		# Read first line
		local first_line
		first_line="$(head -n1 "${file}")"
		if [[ "${first_line}" =~ ^#\ SPDX-License-Identifier:\  ]]; then
			printf "Info: SPDX header already present in: %s\n" "${file}"
			continue
		fi

		# Insert SPDX header as the first line
		if [[ "$(uname -s)" == "Darwin" ]]; then
			sed -i '' "1i\\
${header}
" "${file}"
		else
			sed -i "1i\\
${header}
" "${file}"
		fi

		printf "Info: Added SPDX header to: %s\n" "${file}"
	done < <(find "${ansible_roles_dir}" -type f \( -iname "*.yml" -o -iname "*.yaml" \) -print0)

	printf "Info: SPDX header processing complete\n"

	# Success case
	return 0
}

add_spdx_headers "${DEFAULT_LICENSE}" "${ANSIBLE_ROLES_DIR}"

keep_empty_directories_with_gitkeep() {
	if [ "${SET_KEEP_EMPTY_DIRECTORY}" = "true" ]; then
		if [ ! -d "${SCRIPT_PATH}" ]; then
			printf "Directory '%s' does not exist.\n" "${SCRIPT_PATH}"
			return 1
		fi

		# Find empty directories
		while IFS= read -r -d '' dir; do
			# Create .gitkeep file in the empty directory
			printf "Info: Placing .gitkeep in empty directory: %s\n" "${dir}"
			touch "${dir}/.gitkeep"
		done < <(find "${SCRIPT_PATH}" -type d -empty -print0)

		printf "Info: Empty directory check and .gitkeep creation complete.\n"
	else
		printf "Info: SET_KEEP_EMPTY_DIRECTORY is not set to 'true', skipping operation.\n"
	fi
}

#exit 0

check_git_lfs() {
	# Check if git-lfs is available
	if ! command -v "git-lfs" >/dev/null 2>&1; then
		printf "Error: ❌ git-lfs is not installed or not in PATH\n" >&2
		printf "Info: Please install git-lfs before running this function\n" >&2
		return 1
	fi

	printf "Git LFS is available and ready to use\n"
	git-lfs version

	# Initialize git lfs for the current repository only if INSTALL_GIT_LFS=true
	if [ "${INSTALL_GIT_LFS}" = "true" ]; then
		printf "Info: Initializing Git LFS for this repository...\n"

		git lfs install

		git config lfs.locksverify true

		if [ $? -eq 0 ]; then
			printf "Info: Git LFS successfully initialized for this repository\n"
		else
			printf "Warning: ⚠️  Failed to initialize Git LFS for this repository\n" >&2
			return 1
		fi
	fi

	# Success case
	return 0
}

check_git_lfs

#exit 0

create_ansible_lint_config() {
	# Check if ANSIBLE_ROLES_DIR exists and .ansible-lint doesn't exist
	if [[ -d "${ANSIBLE_ROLES_DIR}" ]] && [[ ! -f "${SCRIPT_PATH}/.ansible-lint" ]]; then
		printf "Info: Creating .ansible-lint configuration file...\n"

		# Create the .ansible-lint file
		cat <<EOF >"${SCRIPT_PATH}/.ansible-lint"
# SPDX-License-Identifier: ${DEFAULT_LICENSE}
# SPDX-FileCopyrightText: ${DEFAULT_LICENSE_COPYRIGHT_TEXT}
# .ansible-lint
---
# Use the production profile for the most comprehensive linting
profile: production
# Exclude paths to ignore during linting
exclude_paths:
  - .cache/
  - .git/
  - tests/
  - molecule/
# Enable offline mode to improve performance
offline: true
# Enable strict mode for more rigorous checking
strict: true
# Use default rules
use_default_rules: true
# Enable specific opt-in rules
enable_list:
  - empty-string-compare
  - no-log-password
  - no-same-owner
  - yaml
# Warn on these rules instead of failing
warn_list:
  - experimental
  - role-name
# Skip specific rules
skip_list:
  - package-latest
# Enforce variable naming pattern
var_naming_pattern: "^[a-z_][a-z0-9_]*$"
# Set task name prefix
task_name_prefix: "{stem} | "
# Disable automatic fixes
write_list:
  - none
# Set maximum block depth
max_block_depth: 20
# Custom file identification
kinds:
  - yaml: "**/*.{yml,yaml}"
  - playbook: "**/playbooks/*.{yml,yaml}"
  - tasks: "**/tasks/*.{yml,yaml}"
  - handlers: "**/handlers/*.{yml,yaml}"
  - vars: "**/vars/*.{yml,yaml}"
  - meta: "**/meta/main.{yml,yaml}"
# Disable action validation as Ansible syntax check covers it
skip_action_validation: false
EOF

		# Check if the file was created successfully and can be displayed
		if [[ -f "${SCRIPT_PATH}/.ansible-lint" ]]; then
			printf "✓ .ansible-lint file created successfully at: %s\n" "${SCRIPT_PATH}/.ansible-lint"

			# Verify the file can be read with cat
			if cat "${SCRIPT_PATH}/.ansible-lint" >/dev/null 2>&1; then
				printf "Info: ✓ File verification: .ansible-lint can be read successfully\n"
				printf "Info: File contents preview:\n"
				printf "Info: ----------------------------------------\n"
				head -10 "${SCRIPT_PATH}/.ansible-lint"
				printf "Info: ----------------------------------------\n"
				printf "Info: ... (showing first 10 lines)\n"

				safe_git_commit "${SCRIPT_PATH}/.ansible-lint" "Created .ansible-lint"

				return 0
			else
				printf "Error: ❌ ✗ .ansible-lint file exists but cannot be read\n"
				return 1
			fi
		else
			printf "Error: ❌ ✗ Failed to create .ansible-lint file\n"
			return 1
		fi
	else
		# Provide informative messages about why the file wasn't created
		if [[ ! -d "${ANSIBLE_ROLES_DIR}" ]]; then
			printf "Warning: ⚠️  ℹ Skipping .ansible-lint creation: ANSIBLE_ROLES_DIR (%s) does not exist\n" "${ANSIBLE_ROLES_DIR}"
		fi

		if [[ -f "${SCRIPT_PATH}/.ansible-lint" ]]; then
			printf "Warning:ℹ Skipping .ansible-lint creation: File already exists at %s\n" "${SCRIPT_PATH}/.ansible-lint"
		fi

		return 0
	fi
}

create_ansible_lint_config

create_ansible_cfg_config() {
	# Check if ANSIBLE_ROLES_DIR exists and .ansible-lint doesn't exist
	if [[ -d "${ANSIBLE_ROLES_DIR}" ]] && [[ ! -f "${SCRIPT_PATH}/ansible.cfg" ]]; then
		printf "Info: Creating ansible.cfg configuration file...\n"

		# Create the .ansible-lint file
		cat <<EOF >"${SCRIPT_PATH}/ansible.cfg"
# SPDX-License-Identifier: ${DEFAULT_LICENSE}
# SPDX-FileCopyrightText: ${DEFAULT_LICENSE_COPYRIGHT_TEXT}
# ansible.cfg

[defaults]
roles_path = tools/ansible/role
EOF

		# Check if the file was created successfully and can be displayed
		if [[ -f "${SCRIPT_PATH}/ansible.cfg" ]]; then
			printf "✓ ansible.cfg file created successfully at: %s\n" "${SCRIPT_PATH}/ansible.cfg"

			# Verify the file can be read with cat
			if cat "${SCRIPT_PATH}/ansible.cfg" >/dev/null 2>&1; then
				printf "Info: ✓ File verification: ansible.cfg can be read successfully\n"
				printf "Info: File contents preview:\n"
				printf "Info: ----------------------------------------\n"
				head -10 "${SCRIPT_PATH}/ansible.cfg"
				printf "Info: ----------------------------------------\n"
				printf "Info: ... (showing first 10 lines)\n"

				safe_git_commit "${SCRIPT_PATH}/ansible.cfg" "Created ansible.cfg"

				return 0
			else
				printf "Error: ❌ ✗ ansible.cfg file exists but cannot be read\n"
				return 1
			fi
		else
			printf "Error: ❌ ✗ Failed to create ansible.cfg file\n"
			return 1
		fi
	else
		# Provide informative messages about why the file wasn't created
		if [[ ! -d "${ANSIBLE_ROLES_DIR}" ]]; then
			printf "Warning: ⚠️  ℹ Skipping ansible.cfg creation: ANSIBLE_ROLES_DIR (%s) does not exist\n" "${ANSIBLE_ROLES_DIR}"
		fi

		if [[ -f "${SCRIPT_PATH}/ansible.cfg" ]]; then
			printf "Warning:ℹ Skipping ansible.cfg creation: File already exists at %s\n" "${SCRIPT_PATH}/ansible.cfg"
		fi

		return 0
	fi
}

create_ansible_cfg_config

# Enhanced LFS verification and troubleshooting function
Function_Git_LFS_Comprehensive_Status() {
	printf "\nInfo: === Enhanced Git LFS Comprehensive Status Check ===\n"

	# Check if we're in a git repository
	if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
		printf "Error: ❌ Not in a git repository\n" >&2
		return 1
	fi

	# Check if git-lfs is installed
	if ! command -v "git-lfs" >/dev/null 2>&1; then
		printf "Error: ❌ git-lfs is not installed\n" >&2
		printf "Info: Install it with: brew install git-lfs (macOS) or apt install git-lfs (Ubuntu)\n" >&2
		return 1
	fi

	# Check LFS version and compatibility
	local lfs_version
	lfs_version=$(git lfs version 2>/dev/null | grep -oE "[0-9]+\.[0-9]+\.[0-9]+" | head -1 || printf "unknown")
	printf "Info: Git LFS version: %s\n" "${lfs_version}"

	# Check if LFS is initialized
	if [[ ! -f ".gitattributes" ]] || ! grep -q "filter=lfs" ".gitattributes" 2>/dev/null; then
		printf "Warning: ⚠️  Git LFS is not initialized or no tracking patterns found\n"
		printf "Info: Run Function_Create_Git_Attributes to set it up\n"
		return 1
	fi

	printf "Info: Git LFS is active in this repository\n\n"

	# === TRACKING VERIFICATION ===
	printf "Info: === 1. LFS Tracking Patterns Verification ===\n"
	if [[ -f ".gitattributes" ]]; then
		local lfs_patterns
		lfs_patterns="$(grep -c "filter=lfs" ".gitattributes" 2>/dev/null || printf "0")"
		printf "Found %s LFS tracking patterns:\n" "${lfs_patterns}"
		grep "filter=lfs" ".gitattributes" | sed 's/^/  /'
	else
		printf "Error: ❌ No .gitattributes file found\n" >&2
		return 1
	fi

	# === FILES STATUS ===
	printf "\nInfo: === 2. LFS Files Status ===\n"
	local lfs_files_output
	lfs_files_output=$(git lfs ls-files 2>/dev/null)

	if [[ -z "${lfs_files_output}" ]]; then
		printf "Info: No LFS files found in current checkout\n"
	else
		local total_files
		total_files=$(printf "%s\n" "${lfs_files_output}" | wc -l | tr -d ' ')

		printf "Total LFS files in current checkout: %s\n" "${total_files}"

		# Check for missing objects (indicated by -) - FIXED
		local missing_objects
		missing_objects=$(printf "%s\n" "${lfs_files_output}" | grep " -" || true)
		if [[ -n "${missing_objects}" ]]; then
			printf "\nWarnning: ⚠️  Warnning: Missing LFS objects detected:\n"
			printf "%s\n" "${missing_objects}" | sed "s/^/ /"
			printf "\nInfo: Run 'git lfs pull' to download missing objects\n"
		else
			printf "Info: ✅ All LFS objects are present locally\n"
		fi

		# Show first 10 files for reference
		printf "\nInfo: First 10 LFS files:\n"
		printf "%s\n" "${lfs_files_output}" | head -10 | sed "s/^/ /"

		if [[ "${total_files}" -gt 10 ]]; then
			printf "Info:  ... and %d more files\n" $((total_files - 10))
		fi
	fi

	# === STORAGE ANALYSIS ===
	printf "\nInfo: === 3. Storage Analysis ===\n"

	local lfs_files_with_size
	lfs_files_with_size=$(git lfs ls-files -s 2>/dev/null || true)

	if [[ -n "${lfs_files_with_size}" ]]; then
		# Calculate total size with proper validation
		local total_size_bytes
		total_size_bytes=$(printf "%s\n" "${lfs_files_with_size}" | awk '{if($2 ~ /^[0-9]+$/) sum+=$2} END {print sum+0}')

		# FIXED: Validate before any arithmetic operations
		local total_size_mb=0
		if [[ -n "${total_size_bytes}" && "${total_size_bytes}" =~ ^[0-9]+$ ]]; then
			total_size_mb=$((total_size_bytes / 1024 / 1024))
		fi

		printf "Info: Total LFS storage used: %d MB (%s bytes)\n" "${total_size_mb}" "${total_size_bytes:-0}"

		# Show largest files (top 5) - FIXED
		printf "\nInfo: Largest LFS files (top 5):\n"
		printf "%s\n" "${lfs_files_with_size}" | sort -k2 -nr | head -5 | while read -r line; do
			if [[ -n "$line" ]]; then
				local oid
				local size
				local file
				oid="$(printf "%s\n" "${line}" | awk "{print \$1}")"
				size="$(printf "%s\n" "${line}" | awk "{print \$2}")"
				file="$(printf "%s\n" "${line}" | awk "{print \$3}")"

				# FIXED: Validate size before arithmetic
				local size_mb=0
				if [[ -n "${size}" && "${size}" =~ ^[0-9]+$ ]]; then
					size_mb=$((size / 1024 / 1024))
				fi

				printf "Info:  %s - %d MB (%s)\n" "${file:-unknown}" "${size_mb}" "${oid:0:10}"
			fi
		done
	else
		printf "Info: No LFS files with size information available\n"
	fi

	# === CONFIGURATION CHECK ===
	printf "\nInfo: === 4. LFS Configuration Check ===\n"

	# Check for deprecated batch API setting
	local batch_setting
	batch_setting=$(git config --get lfs.batch 2>/dev/null || printf "unset")

	if [[ "${batch_setting}" == "false" ]]; then
		printf "Warning: ⚠️  Deprecated LFS batch API setting detected\n"
		printf "Info: Remove 'lfs.batch = false' from git config\n"
	else
		printf "Info: ✅ LFS batch API configuration: %s\n" "${batch_setting}"
	fi

	# Check LFS endpoint
	local lfs_url
	lfs_url=$(git config --get lfs.url 2>/dev/null || printf "default")

	printf "Info: LFS endpoint: %s\n" "${lfs_url}"

	# === ENVIRONMENT CHECK ===
	printf "\nInfo: === 5. LFS Environment ===\n"
	git lfs env 2>/dev/null | head -10 || printf "LFS environment unavailable\n"

	# === VERIFICATION SUMMARY ===
	printf "\nInfo: === 6. Verification Summary ===\n"

	local verification_score
	verification_score=0

	local total_checks
	total_checks=5

	# Check 1: LFS installed and working
	if command -v "git-lfs" >/dev/null 2>&1; then
		printf "Info: ✅ Git LFS installation: OK\n"
		verification_score=$((verification_score + 1))
	else
		printf "Error: ❌ Git LFS installation: FAILED\n"
	fi

	# Check 2: Tracking patterns exist
	if [[ -f ".gitattributes" ]] && grep -q "filter=lfs" ".gitattributes" 2>/dev/null; then
		printf "Info: ✅ LFS tracking patterns: OK\n"
		verification_score=$((verification_score + 1))
	else
		printf "Error: ❌ LFS tracking patterns: FAILED\n"
	fi

	# Check 3: No missing objects - FIXED
	if [[ -z "$(git lfs ls-files 2>/dev/null | grep " -" || true)" ]]; then
		printf "Info: ✅ LFS objects availability: OK\n"
		verification_score=$((verification_score + 1))
	else
		printf "Warning: ⚠️  LFS objects availability: SOME MISSING\n"
	fi

	# Check 4: No deprecated config - FIXED
	if [[ "$(git config --get lfs.batch 2>/dev/null)" != "false" ]]; then
		printf "Info: ✅ LFS configuration: OK\n"
		verification_score=$((verification_score + 1))
	else
		printf "Warning: ⚠️  LFS configuration: DEPRECATED SETTINGS\n"
	fi

	# Check 5: LFS environment accessible - FIXED
	if git lfs env >/dev/null 2>&1; then
		printf "Info: ✅ LFS environment: OK\n"
		verification_score=$((verification_score + 1))
	else
		printf "Error: ❌ LFS environment: FAILED\n"
	fi

	printf "\nOverall LFS Health Score: %d/%d\n" "${verification_score}" "${total_checks}"

	if [[ "${verification_score}" -eq "${total_checks}" ]]; then
		printf "🎉 Git LFS is fully operational!\n"
		return 0
	elif [[ "${verification_score}" -ge 3 ]]; then
		printf "Warning: ⚠️  Git LFS is mostly operational with some warnings\n"
		return 0
	else
		printf "Error: ❌ Git LFS has significant issues that need attention\n"
		return 1
	fi
}

# Enhanced LFS troubleshooting function
Function_Git_LFS_Troubleshoot() {
	printf "\nInfo: === Git LFS Troubleshooting ===\n"

	# Check if we're in a git repository
	if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
		printf "Error: ❌ Not in a git repository\n" >&2
		return 1
	fi

	printf "Running comprehensive LFS diagnostics...\n\n"

	# 1. Basic connectivity test
	printf "Info: 1. Testing LFS connectivity...\n"
	if git lfs env >/dev/null 2>&1; then
		printf "   Info: ✅ LFS environment accessible\n"
	else
		printf "   Error: ❌ LFS environment issues detected\n"
		printf "   Suggestion: Check network connectivity and credentials\n"
	fi

	# 2. Check for authentication issues
	printf "\nInfo: 2. Testing LFS authentication...\n"
	if git lfs ls-files >/dev/null 2>&1; then
		printf "   Info: ✅ LFS authentication working\n"
	else
		printf "   Error: ❌ LFS authentication failed\n"
		printf "   Suggestion: Check git credentials with 'git config --list | grep credential'\n"
	fi

	# 3. Check for missing objects and attempt recovery
	printf "\nInfo: 3. Checking for missing LFS objects...\n"
	local missing_objects
	missing_objects=$(git lfs ls-files 2>/dev/null | grep " -" || true)

	if [[ -n "${missing_objects}" ]]; then
		local missing_count
		missing_count=$(printf "%s\n" "${missing_objects}" | wc -l | tr -d ' ')
		printf "   ⚠️  Found %s missing objects\n" "${missing_count}"
		printf "   Info: Attempting to download missing objects...\n"

		if git lfs pull 2>/dev/null; then
			printf "   Info: ✅ Successfully downloaded missing objects\n"
		else
			printf "   Error: ❌ Failed to download missing objects\n"
			printf "   Suggestion: Check LFS storage quota and permissions\n"
		fi
	else
		printf "   Info: ✅ No missing objects detected\n"
	fi

	printf "\nInfo: === Troubleshooting Complete ===\n"

	# Success case
	return 0
}

# Integration function to add to existing workflow
Function_Git_LFS_Integration_Check() {
	printf "\nInfo: === Git LFS Integration Health Check ===\n"

	# Run comprehensive status check
	if ! Function_Git_LFS_Comprehensive_Status; then
		printf "\nInfo: 🔧 Running troubleshooting...\n"
		Function_Git_LFS_Troubleshoot
		return 1
	fi

	printf "\nInfo: ✅ Git LFS integration is healthy!\n"

	# Success case
	return 0
}

# ============================================================================
# END OF ENHANCED GIT LFS FUNCTIONS
# ============================================================================

# Input validation function for paths
validate_path() {
	local path
	path="${1}"

	local description
	description="${2}"

	local must_exist
	must_exist="${3:-false}"

	# Check if path is empty
	if [[ -z "${path}" ]]; then
		printf "Error: ❌ %s path cannot be empty\n" "${description}" >&2
		return 1
	fi

	# Check for path traversal attempts
	if [[ "${path}" == *".."* || "${path}" == *";"* || "${path}" == *"|"* || "${path}" == *">"* ]]; then
		printf "Error: ❌ %s path contains invalid characters\n" "${description}" >&2
		return 1
	fi

	# Check if path must exist but does not
	if [[ "${must_exist}" == "true" && ! -e "${path}" ]]; then
		printf "Error: ❌ %s path does not exist: %s\n" "${description}" "${path}" >&2
		return 1
	fi

	# Check if path is a directory when it should be
	if [[ "${must_exist}" == "dir" && ! -d "${path}" ]]; then
		printf "Error: ❌ %s is not a directory: %s\n" "${description}" "${path}" >&2
		return 1
	fi

	# Check if path is a file when it should be
	if [[ "${must_exist}" == "file" && ! -f "${path}" ]]; then
		printf "Error: ❌ %s is not a regular file: %s\n" "${description}" "${path}" >&2
		return 1
	fi

	# Check write permissions if needed
	if [[ "${must_exist}" == "writable" ]]; then
		if [[ ! -w "${path}" ]]; then
			printf "Error: ❌ %s path is not writable: %s\n" "${description}" "${path}" >&2
			return 1
		fi
	fi

	# Success case
	return 0
}

# Input validation for version strings
validate_version() {
	local version
	version="${1}"

	if [[ ! "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
		printf "Error: ❌ Invalid version format. Expected format: X.Y.Z (e.g., 1.2.3)\n" >&2
		return 1
	fi

	# Success case
	return 0
}

# Input validation for URLs
validate_url() {
	local url
	url="${1}"

	local description
	description="${2}"

	# Check if URL is empty
	if [[ -z "${url}" ]]; then
		printf "Error: ❌ %s URL cannot be empty\n" "${description}" >&2
		return 1
	fi

	# Basic URL format validation
	if [[ ! "${url}" =~ ^https?:// ]]; then
		printf "Error: ❌ %s must start with http:// or https://\n" "${description}" >&2
		return 1
	fi

	# Check for malicious URL patterns (basic check)
	if [[ "${url}" == *"javascript:"* || "${url}" == *"data:"* ]]; then
		printf "Error: ❌ %s contains potentially unsafe URL scheme\n" "${description}" >&2
		return 1
	fi

	# Success case
	return 0
}

# Input validation for commands/arguments
validate_command() {
	local cmd
	cmd="${1}"

	# Check for command injection attempts
	if [[ "${cmd}" == *";"* || "${cmd}" == *"|"* || "${cmd}" == *"&"* ||
		"${cmd}" == *">"* || "${cmd}" == *"<"* ]]; then
		printf "Error: ❌ Command contains potentially dangerous characters\n" >&2
		return 1
	fi

	# Success case
	return 0
}

# Validate environment variables
validate_environment() {
	# Check essential environment variables
	local essential_vars
	essential_vars=("SCRIPT_PATH" "HOMEDIR" "USERSCRIPT")

	for var in "${essential_vars[@]}"; do
		if [[ -z "${!var}" ]]; then
			printf "Error: ❌ Required environment variable %s is not set\n" "${var}" >&2
			return 1
		fi
	done

	# Validate specific paths
	validate_path "${SCRIPT_PATH}" "Script path" "dir" || return 1
	validate_path "${DESTINATION}" "Destination" "writable" || return 1

	# Validate version
	validate_version "${VERSION}" || return 1

	# Success case
	return 0
}

# Validate environment
validate_environment || exit 1

# Check for required commands
check_command "git" || exit 1
check_command "git-lfs" || exit 1
check_command "wget" || exit 1
check_command "curl" || exit 1
check_command "tokei" || exit 1
check_command "tree" || exit 1
check_command "sha512sum" || exit 1
check_command "sha3sum" || exit 1
# https://github.com/ansible/ansible-lint
check_command "ansible-lint" || exit 1
# https://github.com/bridgecrewio/checkov
check_command "checkov" || exit 1
# https://github.com/hadolint/hadolint
check_command "hadolint" || exit 1

# Cross-platform directory creation with automatic permissions checking and adjustment
create_directory() {
	local dir
	dir="${1}"
	local perms
	perms="${2:-755}"

	printf "Info: Directory will be %s\n" "${dir}"

	# Validate input
	if [[ -z "${dir}" ]]; then
		printf "Error: ❌ Directory path cannot be empty\n" >&2
		return 1
	fi

	# If directory already exists, we're done
	if [[ -d "${dir}" ]]; then
		printf "Info: Directory %s already exists. No creation needed.\n" "${dir}"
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
			printf "Info: Fixing permissions for existing directory: %s\n" "${target_path}"

			# Get current permissions for logging
			local current_perms
			if stat --version >/dev/null 2>&1; then
				current_perms="$(stat -c "%A %a" "${target_path}" 2>/dev/null || printf "unknown")"
			else
				current_perms="$(stat -f "%Sp %Mp" "${target_path}" 2>/dev/null || printf "unknown")"
			fi
			printf "Info: Current permissions for %s: %s\n" "${target_path}" "${current_perms}"

			# Try to fix permissions
			if chmod -v "${target_perms}" "${target_path}" 2>/dev/null; then
				printf "Info: Successfully adjusted permissions for %s to %s\n" "${target_path}" "${target_perms}"

				# Verify the fix worked
				if [[ -w "${target_path}" ]]; then
					printf "Info: Write permission confirmed for %s\n" "${target_path}"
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
		if mkdir "${target_path}" 2>/dev/null; then
			printf "Info: Successfully created directory: %s\n" "${target_path}"

			# Set permissions on newly created directory
			if chmod -v "${target_perms}" "${target_path}" 2>/dev/null; then
				printf "Info: Set permissions %s on %s\n" "${target_perms}" "${target_path}"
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
	if stat --version >/dev/null 2>&1; then
		final_perms="$(stat -c "%A %a" "${dir}" 2>/dev/null || printf "unknown")"
	else
		final_perms="$(stat -f "%Sp %Mp" "${dir}" 2>/dev/null || printf "unknown")"
	fi
	printf "Info: Final permissions for %s: %s\n" "${dir}" "${final_perms}"

	# Placeholder file test
	printf "Info: Testing directory write access...\n"
	if touch "${dir}/placeholder.txt" 2>/dev/null; then
		printf "Info: placeholder.txt created and will be removed from %s\n" "${dir}"
		if rm -f -v "${dir}/placeholder.txt" 2>/dev/null; then
			printf "Info: placeholder.txt successfully removed\n"
		else
			printf "Warning: ⚠️  Failed to remove placeholder.txt from %s\n" "${dir}"
		fi
	else
		printf "Error: ❌ Failed to create test file in %s\n" "${dir}" >&2
		return 1
	fi

	printf "Info: Directory creation completed successfully: %s\n" "${dir}"

	# Success case
	return 0
}

# For creating multiple directories:
create_directories() {
	local dirs
	dirs=(
		"${DESTINATION}.build"
		"${DESTINATION}.config"
		"${DESTINATION}dep"
		"${DESTINATION}documentation"
		"${DESTINATION}documentation/scorecard"
		"${DESTINATION}example"
		"${DESTINATION}res"
		"${DESTINATION}test"
		"${DESTINATION}tools"
	)

	for dir in "${dirs[@]}"; do
		create_directory "${dir}"
		printf "Info: %s\n" "${dir}"
	done

	# Success case
	return 0
}

# Create required directories
create_directories

# Not used Code at the moment

# Documentation directory
DOCUMENTATION_DIR="${SCRIPT_PATH}/documentation/pre-commit"
readonly DOCUMENTATION_DIR

# Function 1: Install pre-commit hooks
install_precommit() {
	local timestamp

	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"

	printf "[%s] Checking USE_PRE_COMMIT_CONFIG_YAML status...\n" "${timestamp}"

	if [ "${USE_PRE_COMMIT_CONFIG_YAML}" = "true" ]; then
		printf "✓ USE_PRE_COMMIT_CONFIG_YAML is true, proceeding with installation\n"
		install_precommit_impl
		return "${?}"
	else
		printf "✗ USE_PRE_COMMIT_CONFIG_YAML is not true (value: %s), skipping installation\n" "${USE_PRE_COMMIT_CONFIG_YAML:-unset}"
		log_precommit_operation "INSTALL_HOOKS" "SKIPPED_CONFIG_FALSE"
		return 0
	fi
}

# Implementation function for installing pre-commit hooks
install_precommit_impl() {
	local precommit_installed
	local install_result
	local timestamp

	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"

	printf "[%s] Checking if pre-commit is installed...\n" "${timestamp}"

	if command -v "pre-commit" >/dev/null 2>&1; then
		precommit_installed="true"
		printf "✓ Pre-commit is installed\n"

		# Set environment variable
		export USE_PRE_COMMIT_CONFIG_YAML=true
		printf "✓ Set USE_PRE_COMMIT_CONFIG_YAML=true\n"

		# Install pre-commit hooks
		printf "Installing pre-commit hooks...\n"
		pre-commit install --verbose
		install_result="${?}"

		if [ "${install_result}" -eq 0 ]; then
			printf "✓ Pre-commit hooks installed successfully\n"
			log_precommit_operation "INSTALL_HOOKS" "SUCCESS"
		else
			printf "✗ Failed to install pre-commit hooks\n"
			log_precommit_operation "INSTALL_HOOKS" "FAILED"
			return 1
		fi
	else
		precommit_installed="false"
		printf "✗ Pre-commit is not installed. Please install it first:\n"
		printf "pip install pre-commit\n"
		log_precommit_operation "INSTALL_HOOKS" "PRE_COMMIT_NOT_FOUND"
		return 1
	fi
}

# Function 2: Run pre-commit on all files
run_precommit() {
	local timestamp

	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"

	printf "[%s] Checking USE_PRE_COMMIT_CONFIG_YAML status...\n" "${timestamp}"

	if [ "${USE_PRE_COMMIT_CONFIG_YAML}" = "true" ]; then
		printf "✓ USE_PRE_COMMIT_CONFIG_YAML is true, proceeding with run\n"
		run_precommit_impl
		return "${?}"
	else
		printf "✗ USE_PRE_COMMIT_CONFIG_YAML is not true (value: %s), skipping run\n" "${USE_PRE_COMMIT_CONFIG_YAML:-unset}"
		log_precommit_operation "RUN_ALL_FILES" "SKIPPED_CONFIG_FALSE"
		return 0
	fi
}

# Implementation function for running pre-commit
run_precommit_impl() {
	local precommit_installed
	local clean_result
	local run_result
	local timestamp

	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"

	printf "[%s] Checking if pre-commit is installed...\n" "${timestamp}"

	if command -v pre-commit >/dev/null 2>&1; then
		precommit_installed="true"
		printf "✓ Pre-commit is installed\n"

		# Clean pre-commit cache
		printf "Cleaning pre-commit cache...\n"
		pre-commit clean --verbose
		clean_result="${?}"

		if [ "${clean_result}" -ne 0 ]; then
			printf "✗ Failed to clean pre-commit cache\n"
			log_precommit_operation "CLEAN_CACHE" "FAILED"
			return 1
		else
			log_precommit_operation "CLEAN_CACHE" "SUCCESS"
		fi

		# Run pre-commit on all files
		printf "Running pre-commit on all files...\n"
		pre-commit run --all-files --verbose
		run_result="${?}"

		if [ "${run_result}" -eq 0 ]; then
			printf "✓ Pre-commit checks completed successfully\n"
			log_precommit_operation "RUN_ALL_FILES" "SUCCESS"
		else
			printf "✗ Pre-commit checks failed\n"
			log_precommit_operation "RUN_ALL_FILES" "FAILED"
			return 1
		fi
	else
		precommit_installed="false"
		printf "✗ Pre-commit is not installed. Please install it first:\n"
		printf "pip install pre-commit\n"
		log_precommit_operation "RUN_ALL_FILES" "PRE_COMMIT_NOT_FOUND"
		return 1
	fi
}

# Function 3: Uninstall pre-commit hooks
uninstall_precommit() {
	local timestamp

	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"

	printf "[%s] Checking USE_PRE_COMMIT_CONFIG_YAML status...\n" "${timestamp}"

	if [ "${USE_PRE_COMMIT_CONFIG_YAML}" = "true" ]; then
		printf "✓ USE_PRE_COMMIT_CONFIG_YAML is true, proceeding with uninstallation\n"
		uninstall_precommit_impl
		return "${?}"
	else
		printf "✗ USE_PRE_COMMIT_CONFIG_YAML is not true (value: %s), skipping uninstallation\n" "${USE_PRE_COMMIT_CONFIG_YAML:-unset}"
		log_precommit_operation "UNINSTALL_HOOKS" "SKIPPED_CONFIG_FALSE"
		return 0
	fi
}

# Implementation function for uninstalling pre-commit hooks
uninstall_precommit_impl() {
	local precommit_installed
	local uninstall_result
	local timestamp

	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"

	printf "[%s] Checking if pre-commit is installed...\n" "${timestamp}"

	if command -v pre-commit >/dev/null 2>&1; then
		precommit_installed="true"
		printf "✓ Pre-commit is installed\n"

		# Set environment variable to false/unset
		export USE_PRE_COMMIT_CONFIG_YAML=false
		printf "✓ Set USE_PRE_COMMIT_CONFIG_YAML=false\n"

		# Uninstall pre-commit hooks
		printf "Uninstalling pre-commit hooks...\n"
		pre-commit uninstall --verbose
		uninstall_result="${?}"

		if [ "${uninstall_result}" -eq 0 ]; then
			printf "✓ Pre-commit hooks uninstalled successfully\n"
			log_precommit_operation "UNINSTALL_HOOKS" "SUCCESS"
		else
			printf "✗ Failed to uninstall pre-commit hooks\n"
			log_precommit_operation "UNINSTALL_HOOKS" "FAILED"
			return 1
		fi
	else
		precommit_installed="false"
		printf "✗ Pre-commit is not installed\n"
		log_precommit_operation "UNINSTALL_HOOKS" "PRE_COMMIT_NOT_FOUND"
		return 1
	fi
}

# Optional: Function to check pre-commit status
check_precommit_status() {
	local precommit_path
	local precommit_version
	local config_exists
	local hooks_installed
	local env_var_value
	local timestamp

	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"

	printf "[%s] Pre-commit status check:\n" "${timestamp}"
	printf "========================\n"

	if command -v pre-commit >/dev/null 2>&1; then
		precommit_path="$(which pre-commit)"
		precommit_version="$(pre-commit --version)"

		printf "✓ Pre-commit binary: %s\n" "${precommit_path}"
		printf "✓ Pre-commit version: %s\n" "${precommit_version}"

		if [ -f ".pre-commit-config.yaml" ]; then
			config_exists="true"
			printf "✓ Configuration file: .pre-commit-config.yaml found\n"
		else
			config_exists="false"
			printf "✗ Configuration file: .pre-commit-config.yaml not found\n"
		fi

		if [ -d ".git/hooks" ] && [ -f ".git/hooks/pre-commit" ]; then
			hooks_installed="true"
			printf "✓ Git hooks: Pre-commit hook is installed\n"
		else
			hooks_installed="false"
			printf "✗ Git hooks: Pre-commit hook is not installed\n"
		fi

		env_var_value="${USE_PRE_COMMIT_CONFIG_YAML:-'not set'}"
		printf "✓ USE_PRE_COMMIT_CONFIG_YAML: %s\n" "${env_var_value}"

		log_precommit_operation "STATUS_CHECK" "SUCCESS"
	else
		printf "✗ Pre-commit is not installed\n"
		log_precommit_operation "STATUS_CHECK" "PRE_COMMIT_NOT_FOUND"
	fi

	printf "✓ Documentation directory: %s\n" "${DOCUMENTATION_DIR}"

	if [ -d "${DOCUMENTATION_DIR}" ]; then
		printf "✓ Documentation directory exists\n"
	else
		printf "✗ Documentation directory does not exist (will be created on first operation)\n"
	fi
}

# Function to create pre-commit config directory with verbose output
create_precommit_config_dir() {
	local config_dir
	local timestamp
	local create_result

	config_dir=".pre-commit"
	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"

	printf "[%s] Creating pre-commit configuration directory...\n" "${timestamp}"

	create_directory "${config_dir}"
	create_result="${?}"

	if [ "${create_result}" -eq 0 ]; then
		printf "✓ Pre-commit configuration directory ready: %s\n" "${config_dir}"
		return 0
	else
		printf "✗ Failed to create pre-commit configuration directory: %s\n" "${config_dir}"
		return 1
	fi
}

# Function to create documentation directory
create_documentation_dir() {
	local timestamp
	local create_result

	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"

	printf "[%s] Creating documentation directory...\n" "${timestamp}"

	create_directory "${DOCUMENTATION_DIR}"
	create_result="${?}"

	if [ "${create_result}" -eq 0 ]; then
		printf "✓ Documentation directory ready: %s\n" "${DOCUMENTATION_DIR}"
		return 0
	else
		printf "✗ Failed to create documentation directory: %s\n" "${DOCUMENTATION_DIR}"
		return 1
	fi
}

# Function to log pre-commit operations
log_precommit_operation() {
	local operation
	local status
	local timestamp
	local log_file
	local log_entry

	operation="${1}"
	status="${2}"
	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"
	log_file="${DOCUMENTATION_DIR}/precommit-operations.log"
	log_entry="[${timestamp}] ${operation}: ${status}"

	# Ensure documentation directory exists
	create_documentation_dir

	printf "%s\n" "${log_entry}" >>"${log_file}"
	printf "✓ Operation logged to: %s\n" "${log_file}"
}

# Function to backup pre-commit config to documentation directory
backup_precommit_config() {
	local config_file
	local backup_file
	local timestamp
	local backup_result

	config_file=".pre-commit-config.yaml"
	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"
	backup_file="${DOCUMENTATION_DIR}/pre-commit-config.yaml.backup.${timestamp}"

	printf "[%s] Backing up pre-commit configuration...\n" "${timestamp}"

	# Ensure documentation directory exists
	create_documentation_dir

	if [ -f "${config_file}" ]; then
		cp -f -p -v "${config_file}" "${backup_file}"
		backup_result="${?}"

		if [ "${backup_result}" -eq 0 ]; then
			printf "✓ Pre-commit configuration backed up to: %s\n" "${backup_file}"
			log_precommit_operation "BACKUP_CONFIG" "SUCCESS"
		else
			printf "✗ Failed to backup pre-commit configuration\n"
			log_precommit_operation "BACKUP_CONFIG" "FAILED"
			return 1
		fi
	else
		printf "✗ Pre-commit configuration file not found: %s\n" "${config_file}"
		log_precommit_operation "BACKUP_CONFIG" "FILE_NOT_FOUND"
		return 1
	fi
}

# Function to save pre-commit status report
save_precommit_status_report() {
	local report_file
	local timestamp
	local precommit_path
	local precommit_version
	local config_exists
	local hooks_installed
	local env_var_value

	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"
	report_file="${DOCUMENTATION_DIR}/precommit-status-report.${timestamp}.txt"

	printf "[%s] Generating pre-commit status report...\n" "${timestamp}"

	# Ensure documentation directory exists
	create_documentation_dir

	# Generate report
	{
		printf "Pre-commit Status Report\n"
		printf "========================\n"
		printf "Generated: %s\n\n" "${timestamp}"

		if command -v "pre-commit" >/dev/null 2>&1; then
			precommit_path="$(which "pre-commit")"
			precommit_version="$(pre-commit --version)"

			printf "✓ Pre-commit binary: %s\n" "${precommit_path}"
			printf "✓ Pre-commit version: %s\n" "${precommit_version}"

			if [ -f ".pre-commit-config.yaml" ]; then
				config_exists="true"
				printf "✓ Configuration file: .pre-commit-config.yaml found\n"
			else
				config_exists="false"
				printf "✗ Configuration file: .pre-commit-config.yaml not found\n"
			fi

			if [ -d ".git/hooks" ] && [ -f ".git/hooks/pre-commit" ]; then
				hooks_installed="true"
				printf "✓ Git hooks: Pre-commit hook is installed\n"
			else
				hooks_installed="false"
				printf "✗ Git hooks: Pre-commit hook is not installed\n"
			fi

			env_var_value="${USE_PRE_COMMIT_CONFIG_YAML:-'not set'}"
			printf "✓ USE_PRE_COMMIT_CONFIG_YAML: %s\n" "${env_var_value}"
		else
			printf "✗ Pre-commit is not installed\n"
		fi

		printf "\nDocumentation Directory: %s\n" "${DOCUMENTATION_DIR}"
	} >"${report_file}"

	printf "✓ Status report saved to: %s\n" "${report_file}"
	log_precommit_operation "STATUS_REPORT" "SUCCESS"
}

# Function to create pre-commit documentation template
create_precommit_documentation() {
	local doc_file
	local timestamp

	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"
	doc_file="${DOCUMENTATION_DIR}/README.md"

	printf "[%s] Creating pre-commit documentation...\n" "${timestamp}"

	# Ensure documentation directory exists
	create_documentation_dir

	if [ ! -f "${doc_file}" ]; then
		{
			printf "# Pre-commit Configuration Documentation\n\n"
			printf "Generated: %s\n\n" "${timestamp}"
			printf "## Overview\n\n"
			printf "This directory contains documentation and logs for pre-commit operations.\n\n"
			printf "## Files\n\n"
			printf "- \`precommit-operations.log\`: Log of all pre-commit operations\n"
			printf "- \`pre-commit-config.yaml.backup.*\`: Backup files of pre-commit configurations\n"
			printf "- \`precommit-status-report.*.txt\`: Status reports generated by check functions\n\n"
			printf "## Functions Available\n\n"
			printf "- \`install_precommit\`: Install pre-commit hooks\n"
			printf "- \`run_precommit\`: Run pre-commit on all files\n"
			printf "- \`uninstall_precommit\`: Uninstall pre-commit hooks\n"
			printf "- \`check_precommit_status\`: Check current pre-commit status\n"
			printf "- \`backup_precommit_config\`: Backup configuration files\n"
			printf "- \`save_precommit_status_report\`: Generate detailed status report\n\n"
			printf "## Environment Variables\n\n"
			printf "- \`USE_PRE_COMMIT_CONFIG_YAML\`: Controls pre-commit configuration usage\n\n"
		} >"${doc_file}"

		printf "✓ Documentation created: %s\n" "${doc_file}"
		log_precommit_operation "CREATE_DOCUMENTATION" "SUCCESS"
	else
		printf "✓ Documentation already exists: %s\n" "${doc_file}"
	fi
}

# Usage examples:
# install_precommit                    # Checks USE_PRE_COMMIT_CONFIG_YAML=true before proceeding
# run_precommit                       # Checks USE_PRE_COMMIT_CONFIG_YAML=true before proceeding
# uninstall_precommit                 # Checks USE_PRE_COMMIT_CONFIG_YAML=true before proceeding
# install_precommit_impl              # Direct implementation (bypasses config check)
# run_precommit_impl                  # Direct implementation (bypasses config check)
# uninstall_precommit_impl            # Direct implementation (bypasses config check)
# check_precommit_status
# create_precommit_config_dir
# backup_precommit_config
# save_precommit_status_report
# create_precommit_documentation
# create_documentation_dir
# log_precommit_operation "CUSTOM_OPERATION" "STATUS"

# End: Not used Code at the moment

# Enhanced Git Pull function with comprehensive LFS support - ALL FIXES APPLIED
Function_Git_Pull_Repos() {
	printf "\nInfo: === Starting Enhanced Git Pull Operation with LFS ===\n"

	# Check if we're in a git repository
	if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
		printf "Error: ❌ Not in a git repository\n" >&2
		return 1
	fi

	# Check if Git LFS is initialized in this repository
	local lfs_enabled=false
	if [[ -f ".gitattributes" ]] && grep -q "filter=lfs" ".gitattributes" 2>/dev/null; then
		lfs_enabled=true
		printf "Info: Git LFS detected in repository\n"
	fi

	# Check remote connection
	if ! git fetch --dry-run >/dev/null 2>&1; then
		printf "Error: ❌ Cannot connect to remote repository\n" >&2
		return 1
	fi

	# Save current branch name (handle detached HEAD and empty repos gracefully)
	local current_branch
	if current_branch=$(git symbolic-ref --short HEAD 2>/dev/null); then
		printf "Info: Current branch: %s\n" "${current_branch}"
	elif current_branch=$(git rev-parse --short HEAD 2>/dev/null); then
		printf "Info: Detached HEAD at commit: %s\n" "${current_branch}"
		current_branch="HEAD"
	else
		printf "Info: Unable to determine current branch (possibly empty repository)\n"
		current_branch="main"
	fi

	# Check for local changes and stash if needed
	if git diff --quiet; then
		printf "Info: No local changes to stash\n"
	else
		printf "Info: Stashing local changes...\n"
		if ! git stash push -m "Auto-stash before pull"; then
			printf "Error: ❌ Failed to stash local changes\n" >&2
			return 1
		fi
	fi

	# Perform pull with detailed output
	printf "\nInfo: Pulling updates from remote...\n"
	if ! git pull --verbose --no-rebase; then
		printf "Error: ❌ Pull failed\n" >&2
		git stash pop >/dev/null 2>&1 || true
		return 1
	fi

	# Git LFS pull for large files
	if [[ "${lfs_enabled}" == "true" ]]; then
		printf "\nInfo: Pulling Git LFS objects...\n"
		if ! git lfs pull; then
			printf "Warning: ⚠️  Git LFS pull failed - checking status\n" >&2

			# Diagnostic check for LFS issues - FIXED
			local missing_objects
			missing_objects=$(git lfs ls-files 2>/dev/null | grep " -" || true)
			if [[ -n "${missing_objects}" ]]; then
				printf "Info: Found missing LFS objects, attempting recovery...\n"
				git lfs fetch --all || printf "Warning: ⚠️  LFS fetch failed\n"
			fi
		else
			printf "Info: Git LFS pull completed successfully\n"
		fi

		# Enhanced LFS status check - FIXED
		printf "\nInfo: Verifying LFS status after pull...\n"
		local lfs_files_count
		lfs_files_count=$(git lfs ls-files 2>/dev/null | wc -l | tr -d ' ')

		printf "Info: Repository contains %s LFS tracked files\n" "${lfs_files_count}"

		# Check for any missing objects - FIXED
		local missing_objects
		missing_objects=$(git lfs ls-files 2>/dev/null | grep " -" || true)

		local missing_count
		missing_count=0

		if [[ -n "${missing_objects}" ]]; then
			missing_count=$(printf "%s\n" "${missing_objects}" | wc -l | tr -d " ")
			missing_count=${missing_count:-0} # Default to 0 if empty
			printf "Warning: ⚠️  %s LFS objects are still missing after pull\n" "${missing_count}"
		else
			printf "Info: All LFS objects are present locally\n"
		fi
	fi

	# Restore stashed changes if any
	if git stash list | grep -q "Auto-stash before pull"; then
		printf "\nInfo: Restoring local changes...\n"
		if ! git stash pop; then
			printf "Warning: ⚠️  Could not automatically restore local changes\n" >&2
			printf "Info: Your changes are saved in the stash\n"
		fi
	fi

	printf "\nInfo: === Enhanced Git Pull Completed Successfully ===\n"

	# Success case
	return 0
}

# Enhanced Git Push function with comprehensive LFS verification - CUSTOM COMMIT MSG SUPPORT
Function_Git_Push_Repos() {
	printf "\nInfo: === Starting Enhanced Git Push Operation with LFS Verification ===\n"

	# Check if we're in a git repository
	if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
		printf "Error: ❌ Not in a git repository\n" >&2
		return 1
	fi

	# Check if Git LFS is initialized in this repository
	local lfs_enabled=false
	if [[ -f ".gitattributes" ]] && grep -q "filter=lfs" ".gitattributes" 2>/dev/null; then
		lfs_enabled=true
		printf "Info: Git LFS detected in repository\n"
	fi

	# Get current branch name safely
	local current_branch
	if current_branch=$(git symbolic-ref --short HEAD 2>/dev/null); then
		printf "Info: Current branch: %s\n" "${current_branch}"
	elif current_branch=$(git rev-parse --short HEAD 2>/dev/null); then
		printf "Info: Detached HEAD at commit: %s\n" "${current_branch}"
		current_branch="HEAD"
	else
		printf "Info: Unable to determine current branch (possibly empty repository)\n"
		current_branch="main"
	fi

	# Check for changes to commit
	if git diff --quiet && git diff --cached --quiet; then
		printf "Info: No changes to commit\n"
		return 0
	fi

	# Pre-commit LFS checks
	if [[ "${lfs_enabled}" == "true" ]]; then
		printf "\nInfo: Performing Git LFS pre-commit checks...\n"
		printf "Info: Checking for large files (>100MB) that should use LFS...\n"
		local large_files
		large_files=$(find . -type f -size +100M -not -path "./.git/*" 2>/dev/null || true)
		if [[ -n "${large_files}" ]]; then
			printf "Warning: ⚠️  Found large files that might need LFS tracking:\n"
			printf "%s\n" "${large_files}"
			printf "Info: Consider using 'git lfs track' for these file types\n"
		fi
		if [[ -f ".gitattributes" ]]; then
			printf "Info: Current LFS tracking patterns:\n"
			grep "filter=lfs" ".gitattributes" || printf "Info: No LFS patterns found in .gitattributes\n"
		fi
	fi

	# Stage changes with detailed output
	printf "\nInfo: Staging changes...\n"
	if ! git add --verbose -A; then
		printf "Error: ❌ Failed to stage changes\n" >&2
		return 1
	fi

	# Check if any LFS files are being committed
	if [[ "${lfs_enabled}" == "true" ]]; then
		printf "\nInfo: Checking for LFS files in commit...\n"
		local lfs_files_staged
		lfs_files_staged=$(git lfs ls-files --cached 2>/dev/null || true)
		if [[ -n "${lfs_files_staged}" ]]; then
			printf "Info: LFS files staged for commit:\n"
			printf "%s\n" "${lfs_files_staged}"
		else
			printf "Info: No LFS files staged for this commit\n"
		fi
	fi

	# --- PATCH: Use custom commit message if set, or fallback ---
	local commit_msg
	if [[ -n "${CUSTOM_COMMIT_MESSAGE:-}" ]]; then
		printf "Info: Using custom commit message: %s\n" "${CUSTOM_COMMIT_MESSAGE}"
		commit_msg="${CUSTOM_COMMIT_MESSAGE}"
	else
		local timestamp
		timestamp=$(date "+%Y-%m-%dT%H:%M:%S")
		commit_msg="update: Automated commit at ${timestamp}"
	fi

	# Commit changes
	printf "\nInfo: Committing changes...\n"
	if ! git commit -m "${commit_msg}"; then
		if ! git diff --cached --quiet; then
			printf "Error: ❌ Commit failed\n" >&2
			return 1
		fi
		# No error if there was nothing to commit
	fi

	# Pre-push LFS operations
	if [[ "${lfs_enabled}" == "true" ]]; then
		printf "\nInfo: Preparing Git LFS objects for push...\n"
		# Push LFS objects first (recommended workflow)
		if ! git lfs push --all origin "${current_branch}" 2>/dev/null; then
			printf "Warning: ⚠️  Git LFS push failed - will try with regular push\n" >&2
		else
			printf "Info: Git LFS objects pushed successfully\n"
		fi
		local lfs_status
		lfs_status=$(git lfs status 2>/dev/null || printf "LFS status unavailable")
		printf "Info: LFS status before push: %s\n" "${lfs_status}"
	fi

	# Push changes safely
	printf "\nInfo: Pushing to remote...\n"
	if ! git push --verbose; then
		printf "Error: ❌ Push failed. Try pulling latest changes first\n" >&2
		return 1
	fi

	# Post-push LFS verification
	if [[ "${lfs_enabled}" == "true" ]]; then
		printf "\nInfo: Verifying Git LFS push...\n"
		if git lfs ls-files >/dev/null 2>&1; then
			local lfs_count
			lfs_count=$(git lfs ls-files | wc -l | tr -d ' ')
			printf "Info: Repository contains %s LFS tracked files\n" "${lfs_count}"
		fi
		if command -v "git-lfs" >/dev/null 2>&1; then
			git lfs env 2>/dev/null | grep -E "(Endpoint|LFS)" | head -3 || true
		fi
	fi

	printf "\nInfo: === Enhanced Git Push Completed Successfully ===\n"

	# Success case
	return 0
}

Function_Git_Push_Repos_Last_Defence() {
	if [[ "${DO_GIT_PUSH_VERBOSE_FORCE}" == "true" ]]; then
		printf "Info: Current DO_GIT_PUSH_VERBOSE_FORCE: %s\n" "${DO_GIT_PUSH_VERBOSE_FORCE}"
		printf "Info: \n"
		printf "Info: Git Push to Repos enforcing\n"
		printf "Info: \n"
		git add --verbose -A || true
		git commit -m "${CUSTOM_COMMIT_MESSAGE}" || true
		git push origin HEAD:main || true
		git push --verbose --force || true
	fi

	# Success case
	return 0
}

# Enhanced git stash function with pre-checks
safe_git_stash() {
	local stash_message
	stash_message="${1:-Auto-stash before operation}"

	# Check if we're in a git repository
	if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
		printf "Error: ❌ Not in a git repository\n" >&2
		return 1
	fi

	# Check for index lock
	if [[ -f ".git/index.lock" ]]; then
		printf "Warning: ⚠️  Index lock detected, removing...\n" >&2
		rm -f -v ".git/index.lock" || {
			printf "Error: ❌ Could not remove index lock\n" >&2
			return 1
		}
	fi

	# Check if we're in a merge state
	if [[ -f ".git/MERGE_HEAD" ]]; then
		printf "Warning: ⚠️  Repository is in merge state, aborting merge...\n" >&2
		git merge --abort || {
			printf "Error: ❌ Could not abort merge\n" >&2
			return 1
		}
	fi

	# Check if there are any changes to stash
	if git diff --quiet && git diff --cached --quiet; then
		printf "Info: No changes to stash\n"
		return 0
	fi

	# Attempt to stash with retries
	local max_retries
	max_retries=3

	local retry_count
	retry_count=0

	while [[ ${retry_count} -lt ${max_retries} ]]; do
		if git stash push -m "${stash_message}" 2>/dev/null; then
			printf "Info: Successfully stashed changes\n"
			return 0
		fi

		retry_count=$((retry_count + 1))
		printf "Warning: ⚠️  Stash attempt %d failed, retrying...\n" "${retry_count}" >&2

		# Try to fix common issues between retries
		git reset --mixed HEAD >/dev/null 2>&1 || true
		sleep 1
	done

	printf "Error: ❌ Failed to stash after %d attempts\n" "${max_retries}" >&2
	return 1
}

# Enhanced git pull with comprehensive error handling
enhanced_git_pull() {
	printf "\nInfo: === Starting Enhanced Git Pull Operation ===\n"

	# Pre-flight checks
	if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
		printf "Error: ❌ Not in a git repository\n" >&2
		return 1
	fi

	# Check remote connectivity
	if ! git ls-remote --exit-code origin >/dev/null 2>&1; then
		printf "Error: ❌ Cannot connect to remote repository\n" >&2
		return 1
	fi

	# Get current branch safely
	local current_branch
	if current_branch=$(git symbolic-ref --short HEAD 2>/dev/null); then
		printf "Info: Current branch: %s\n" "${current_branch}"
	else
		printf "Warning: ⚠️  Detached HEAD state detected\n" >&2
		current_branch="HEAD"
	fi

	# Check for local changes and stash if needed
	local stash_created
	stash_created=false

	if ! git diff --quiet || ! git diff --cached --quiet; then
		printf "Info: Local changes detected, stashing...\n"
		if safe_git_stash "Auto-stash before pull $(date)"; then
			stash_created=true
		else
			printf "Error: ❌ Could not stash local changes\n" >&2
			return 1
		fi
	fi

	# Fetch first to check for conflicts
	printf "Info: Fetching from remote...\n"
	if ! git fetch origin; then
		printf "Error: ❌ Fetch failed\n" >&2
		return 1
	fi

	# Check if we can fast-forward
	local local_commit
	local_commit=$(git rev-parse HEAD)

	local remote_commit
	remote_commit=$(git rev-parse "origin/${current_branch}" 2>/dev/null || git rev-parse "origin/main" 2>/dev/null || echo "")

	local merge_base

	if [[ -n "${remote_commit}" ]]; then
		merge_base=$(git merge-base HEAD "${remote_commit}" 2>/dev/null || echo "")

		if [[ "${local_commit}" == "${remote_commit}" ]]; then
			printf "Info: Already up to date\n"
		elif [[ "${local_commit}" == "${merge_base}" ]]; then
			printf "Info: Can fast-forward merge\n"
		else
			printf "Warning: ⚠️  Non-fast-forward merge required\n"
		fi
	fi

	# Perform the pull
	printf "Info: Pulling changes...\n"
	if git pull --no-rebase origin "${current_branch}" 2>/dev/null ||
		git pull --no-rebase origin main 2>/dev/null; then
		printf "Info: Pull successful\n"
	else
		printf "Error: ❌ Pull failed\n" >&2

		# Restore stashed changes if we created them
		if [[ "${stash_created}" == "true" ]]; then
			printf "Info: Restoring stashed changes...\n"
			git stash pop || printf "Warning: ⚠️  Could not restore stashed changes\n" >&2
		fi
		return 1
	fi

	# Handle Git LFS if configured
	if [[ -f ".gitattributes" ]] && grep -q "filter=lfs" ".gitattributes" 2>/dev/null; then
		printf "Info: Git LFS detected, pulling LFS objects...\n"
		if ! git lfs pull; then
			printf "Warning: ⚠️  Git LFS pull failed\n" >&2
			# Don't fail the entire operation for LFS issues
		fi
	fi

	# Restore stashed changes if we created them
	if [[ "${stash_created}" == "true" ]]; then
		printf "Info: Restoring stashed changes...\n"
		if ! git stash pop; then
			printf "Warning: ⚠️  Could not automatically restore stashed changes\n" >&2
			printf "Info: Your changes are saved in the stash. Use 'git stash list' to see them.\n"
		fi
	fi

	printf "Info: === Enhanced Git Pull Completed ===\n"

	# Success case
	return 0
}

# Repository health check function
check_repo_health() {
	printf "\nInfo: === Repository Health Check ===\n"

	local health_score
	health_score=0

	local total_checks
	total_checks=6

	# Check 1: Git repository validity
	if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
		printf "✅ Git repository: Valid\n"
		health_score=$((health_score + 1))
	else
		printf "❌ Git repository: Invalid\n"
		return 1
	fi

	# Check 2: No index lock
	if [[ ! -f ".git/index.lock" ]]; then
		printf "✅ Index lock: None\n"
		health_score=$((health_score + 1))
	else
		printf "⚠️  Index lock: Present (will be removed)\n"
		rm -f -v ".git/index.lock"
	fi

	# Check 3: No merge conflicts
	if [[ ! -f ".git/MERGE_HEAD" ]]; then
		printf "✅ Merge state: Clean\n"
		health_score=$((health_score + 1))
	else
		printf "⚠️  Merge state: In progress\n"
	fi

	# Check 4: Remote connectivity
	if git ls-remote --exit-code origin >/dev/null 2>&1; then
		printf "✅ Remote access: Available\n"
		health_score=$((health_score + 1))
	else
		printf "⚠️  Remote access: Issues detected\n"
	fi

	# Check 5: Repository integrity
	if git fsck --quiet >/dev/null 2>&1; then
		printf "✅ Repository integrity: Good\n"
		health_score=$((health_score + 1))
	else
		printf "⚠️  Repository integrity: Issues detected\n"
	fi

	# Check 6: Git LFS (if configured)
	if [[ -f ".gitattributes" ]] && grep -q "filter=lfs" ".gitattributes" 2>/dev/null; then
		if command -v "git-lfs" >/dev/null 2>&1 && git lfs env >/dev/null 2>&1; then
			printf "✅ Git LFS: Healthy\n"
			health_score=$((health_score + 1))
		else
			printf "⚠️  Git LFS: Issues detected\n"
		fi
	else
		printf "ℹ️  Git LFS: Not configured\n"
		health_score=$((health_score + 1)) # Not an error if not used
	fi

	printf "\nHealth Score: %d/%d\n" "${health_score}" "${total_checks}"

	if [[ "${health_score}" -eq "${total_checks}" ]]; then
		printf "🎉 Repository is healthy!\n"
		return 0
	elif [[ "${health_score}" -ge $((total_checks - 1)) ]]; then
		printf "✅ Repository is mostly healthy\n"
		return 0
	else
		printf "⚠️  Repository needs attention\n"
		return 1
	fi
}

# New function to show Git LFS status and information
Function_Git_LFS_Status() {
	printf "\nInfo: === Git LFS Status ===\n"

	# Check if we're in a git repository
	if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
		printf "Error: ❌ Not in a git repository\n" >&2
		return 1
	fi

	# Check if git-lfs is installed
	if ! command -v "git-lfs" >/dev/null 2>&1; then
		printf "Warning: ⚠️  git-lfs is not installed\n" >&2
		return 1
	fi

	# Check if LFS is initialized
	if [[ ! -f ".gitattributes" ]] || ! grep -q "filter=lfs" ".gitattributes" 2>/dev/null; then
		printf "Info: Git LFS is not initialized in this repository\n"
		printf "Info: Run Function_Git_LFS_Init to set it up\n"
		return 0
	fi

	printf "Info: Git LFS is active in this repository\n\n"

	# Show LFS version
	printf "Info: === LFS Version ===\n"
	git lfs version 2>/dev/null || printf "LFS version unavailable\n"

	# Show tracked patterns
	printf "\nInfo: === LFS Tracked Patterns ===\n"
	if [[ -f ".gitattributes" ]]; then
		grep "filter=lfs" ".gitattributes" || printf "No LFS patterns found\n"
	else
		printf "No .gitattributes file found\n"
	fi

	# Show LFS files
	printf "\nInfo: === LFS Files (first 20) ===\n"
	git lfs ls-files 2>/dev/null | head -20 || printf "No LFS files found\n"

	# Show LFS status
	printf "\nInfo: === LFS Status ===\n"
	git lfs status 2>/dev/null || printf "LFS status unavailable\n"

	# Show LFS environment
	printf "\nInfo: === LFS Environment ===\n"
	git lfs env 2>/dev/null | head -10 || printf "LFS environment unavailable\n"

	# Show storage usage if available
	printf "\nInfo: === LFS Storage ===\n"

	local lfs_files_count
	lfs_files_count=$(git lfs ls-files 2>/dev/null | wc -l | tr -d ' ')

	printf "Total LFS files tracked: %s\n" "${lfs_files_count}"

	# Success case
	return 0
}

Function_Modify_Structure_Ansible() {
	printf "Info: Starting to modify structure_ansible.txt ...\n"

	# Define the file path
	file="${ANSIBLE_ROLES_DIR}/structure_ansible.txt"
	printf "Info: Current file: %s\n" "${file}"

	# Check if the file exists
	if [ -f "${file}" ]; then
		printf "Info: File found: %s\n" "${file}"

		# Remove the first line
		eval "${SED_CMD} '1d' \"\${file}\""
		printf "Info: Removed the first line of structure_ansible.txt.\n"

		# Insert the new first line and an empty line after it
		if [ "${OS}" = "Darwin" ]; then
			# BSD sed (macOS) requires a literal newline after the i\ command
			eval "${SED_CMD} '1i\\
…/tools/ansible/\\
' \"\${file}\""
		else
			# GNU sed (Linux) allows \n in the argument
			eval "${SED_CMD} '1i …/tools/ansible/\\
' \"\${file}\""
		fi
		printf "Info: Inserted new first line and empty line into structure_ansible.txt.\n"

		printf "Info: Modified structure_ansible.txt successfully.\n"
	else
		printf "Warning: ⚠️  File not found: %s\n" "${file}"
		return 1
	fi

	# Commit the structure_ansible.txt file
	if [ -f "structure_ansible.txt" ]; then
		git add "structure_ansible.txt"
		if git commit -m "Updated/created structure_ansible.txt"; then
			printf "Info: Successfully committed structure_ansible.txt\n"
		else
			printf "Error: ❌ Commit failed or no changes to commit\n"
		fi
	else
		printf "Warning: ⚠️  structure_ansible.txt file not found, skipping git operations\n"
	fi

	# Success case
	return 0
}

Function_Modify_Structure_OpenTofu() {
	printf "Info: Starting to modify structure_opentofu.txt ...\n"

	# Define the file path
	local file
	file="${OPENTOFU_ROLES_DIR}/structure_opentofu.txt"

	printf "Info: Current file: %s\n" "${file}"

	# Check if the file exists
	if [ -f "${file}" ]; then
		printf "Info: File found: %s\n" "${file}"

		# Remove the first line
		eval "${SED_CMD} '1d' \"\${file}\""
		printf "Info: Removed the first line of structure_opentofu.txt.\n"

		# Insert the new first line and an empty line after it
		if [ "${OS}" = "Darwin" ]; then
			# BSD sed (macOS) requires a literal newline after the i\ command
			eval "${SED_CMD} '1i\\
…/tools/opentofu/\\
' \"\${file}\""
		else
			# GNU sed (Linux) allows \n in the argument
			eval "${SED_CMD} '1i …/tools/opentofu/\\
' \"\${file}\""
		fi
		printf "Info: Inserted new first line and empty line into structure_opentofu.txt.\n"

		printf "Info: Modified structure_opentofu.txt successfully.\n"
	else
		printf "Warning: ⚠️  File not found: %s\n" "${file}"
		return 1
	fi

	# Safe commit for structure file
	safe_git_commit "${file}" "Updated/created structure_opentofu.txt"

	# Always proceed, never exit nonzero
	return 0
}

Function_Modify_Structure_Terraform() {
	printf "Info: Starting to modify structure_terraform.txt ...\n"

	# Define the file path
	local file
	file="${TERRAFORM_ROLES_DIR}/structure_terraform.txt"

	printf "Info: Current file: %s\n" "${file}"

	# Check if the file exists
	if [ -f "${file}" ]; then
		printf "Info: File found: %s\n" "${file}"

		# Remove the first line
		eval "${SED_CMD} '1d' \"\${file}\""
		printf "Info: Removed the first line of structure_terraform.txt.\n"

		# Insert the new first line and an empty line after it
		if [ "${OS}" = "Darwin" ]; then
			# BSD sed (macOS) requires a literal newline after the i\ command
			eval "${SED_CMD} '1i\\
…/tools/terraform/\\
' \"\${file}\""
		else
			# GNU sed (Linux) allows \n in the argument
			eval "${SED_CMD} '1i …/tools/terraform/\\
' \"\${file}\""
		fi
		printf "Info: Inserted new first line and empty line into structure_terraform.txt.\n"

		printf "Info: Modified structure_terraform.txt successfully.\n"
	else
		printf "Warning: ⚠️  File not found: %s\n" "${file}"
		return 1
	fi

	# Safe commit for structure file
	safe_git_commit "${file}" "Updated/created structure_terraform.txt"

	# Always proceed, never exit nonzero
	return 0
}

Function_Modify_Structure_Pulumi() {
	printf "Info: Starting to modify structure_pulumi.txt ...\n"

	# Define the file path
	local file
	file="${PULUMI_ROLES_DIR}/structure_pulumi.txt"

	printf "Info: Current file: %s\n" "${file}"

	# Check if the file exists
	if [ -f "${file}" ]; then
		printf "Info: File found: %s\n" "${file}"

		# Remove the first line
		eval "${SED_CMD} '1d' \"\${file}\""
		printf "Info: Removed the first line of structure_pulumi.txt.\n"

		# Insert the new first line and an empty line after it
		if [ "${OS}" = "Darwin" ]; then
			# BSD sed (macOS) requires a literal newline after the i\ command
			eval "${SED_CMD} '1i\\
…/tools/pulumi/\\
' \"\${file}\""
		else
			# GNU sed (Linux) allows \n in the argument
			eval "${SED_CMD} '1i …/tools/pulumi/\\
' \"\${file}\""
		fi
		printf "Info: Inserted new first line and empty line into structure_pulumi.txt.\n"

		printf "Info: Modified structure_pulumi.txt successfully.\n"
	else
		printf "Warning: ⚠️  File not found: %s\n" "${file}"
		return 1
	fi

	# Safe commit for structure file
	safe_git_commit "${file}" "Updated/created structure_pulumi.txt"

	# Always proceed, never exit nonzero
	return 0
}

# Analyze Ansible roles using Checkov security scanner
Function_Check_With_Checkov() {
	printf "\nInfo: === Starting Ansible Security Analysis with Checkov ===\n"

	# Check if checkov is available
	if ! command -v "checkov" >/dev/null 2>&1; then
		printf "Error: ❌ checkov is not installed. Please install it using:\n"
		printf "Info: pip install checkov\n"
		return 1
	fi

	# Define output directory for reports
	local CHECKOV_OUTPUT_DIR
	CHECKOV_OUTPUT_DIR="${SCRIPT_PATH}/documentation/security/checkov"
	readonly CHECKOV_OUTPUT_DIR
	printf "Info: Current CHECKOV_OUTPUT_DIR: %s\n" "${CHECKOV_OUTPUT_DIR}"

	DIRECTORY="${CHECKOV_OUTPUT_DIR}"
	printf "Info: %s\n" "${DIRECTORY}"

	create_directory "${DIRECTORY}"

	# Define Ansible roles directory
	if [ ! -d "${ANSIBLE_ROLES_DIR}" ]; then
		printf "Error: ❌ Ansible roles directory not found at %s\n" "${ANSIBLE_ROLES_DIR}"
		return 1
	fi

	printf "Info: Scanning Ansible roles in %s\n" "${ANSIBLE_ROLES_DIR}"

	# Run Checkov with various output formats
	local exit_code
	exit_code=0

	local timestamp
	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"

	# Define output files
	local json_file
	json_file="${CHECKOV_OUTPUT_DIR}/ansible_scan_${timestamp}.json"

	local txt_file
	txt_file="${CHECKOV_OUTPUT_DIR}/ansible_scan_${timestamp}.txt"

	local xml_file
	xml_file="${CHECKOV_OUTPUT_DIR}/ansible_scan_${timestamp}.xml"

	# JSON output (for automation)
	printf "\n--- Generating JSON Report ---\n"
	if checkov --quiet \
		--directory "${ANSIBLE_ROLES_DIR}" \
		--framework ansible \
		--output json \
		--output-file "${json_file}" 2>/dev/null; then
		printf "Info: JSON report generated successfully\n"
	else
		printf "Warning: ⚠️  Checkov found issues or failed to generate JSON report\n" >&2
		exit_code=1
	fi

	# CLI output (for human reading)
	printf "\n--- Generating CLI Report ---\n"
	if checkov --quiet \
		--directory "${ANSIBLE_ROLES_DIR}" \
		--framework ansible \
		--output cli \
		--output-file "${txt_file}" 2>/dev/null; then
		printf "Info: CLI report generated successfully\n"
	else
		printf "Warning: ⚠️  Checkov found issues or failed to generate CLI report\n" >&2
		exit_code=1
	fi

	# JUnit output (for CI integration)
	printf "\n--- Generating JUnit Report ---\n"
	if checkov --quiet \
		--directory "${ANSIBLE_ROLES_DIR}" \
		--framework ansible \
		--output junitxml \
		--output-file "${xml_file}" 2>/dev/null; then
		printf "Info: JUnit report generated successfully\n"
	else
		printf "Warning: ⚠️  Checkov found issues or failed to generate JUnit report\n" >&2
		exit_code=1
	fi

	# Display summary
	if [ ${exit_code} -eq 0 ]; then
		printf "\nInfo: === Ansible Security Analysis Completed: No Issues Found ===\n"
	else
		printf "\nInfo: === Ansible Security Analysis Completed: Issues Found ===\n"
		printf "Info: Reports are available in: %s\n" "${CHECKOV_OUTPUT_DIR}"
		printf "Info: Review the following files:\n"
		printf "Info: Text Report: ansible_scan_%s.txt\n" "${timestamp}"
		printf "Info: JSON Report: ansible_scan_%s.json\n" "${timestamp}"
		printf "Info: JUnit Report: ansible_scan_%s.xml\n" "${timestamp}"
	fi

	# Safe commits for generated files
	safe_git_commit "${txt_file}" "Created Checkov text report"
	safe_git_commit "${json_file}" "Created Checkov JSON report"
	safe_git_commit "${xml_file}" "Created Checkov XML report"

	return ${exit_code}
}

# Improved ansible-lint execution with proper error handling and validation
Function_Run_Ansible_Lint() {
	printf "Info: Starting ansible-lint analysis...\n"

	# Check if ansible-lint is available
	if ! command -v "ansible-lint" >/dev/null 2>&1; then
		printf "Error: ❌ ansible-lint is not installed or not in PATH\n" >&2
		printf "Info: Install with: pip install ansible-lint\n" >&2
		return 1
	fi

	# Validate required variables
	if [[ -z "${ANSIBLE_LINT_FILE}" ]]; then
		printf "Error: ❌ ANSIBLE_LINT_FILE variable is not set\n" >&2
		return 1
	fi

	# Validate path
	validate_path "$(dirname "${ANSIBLE_LINT_FILE}")" "Ansible lint output directory" "dir" || return 1

	# Generate timestamp once for consistency across all files
	local timestamp
	timestamp="$(date "+%Y-%m-%dT%H:%M:%S")"
	readonly timestamp
	printf "Info: Using timestamp: %s\n" "${timestamp}"

	# Define output files
	local sarif_file="${ANSIBLE_LINT_FILE}_${timestamp}.sarif"
	local txt_file="${ANSIBLE_LINT_FILE}_${timestamp}.txt"
	local json_file="${ANSIBLE_LINT_FILE}_${timestamp}.json"

	# Clean up any existing files from today
	printf "Info: Cleaning up existing ansible-lint files for %s\n" "${timestamp}"
	rm -f -v "${sarif_file}" "${txt_file}" "${json_file}"

	# Track success/failure for each format
	local sarif_success
	sarif_success=0

	local txt_success
	txt_success=0

	local json_success
	json_success=0

	local console_success
	console_success=0

	# Run SARIF output
	printf "Info: Generating SARIF report...\n"
	if ansible-lint --sarif-file="${sarif_file}" 2>/dev/null; then
		if [[ -f "${sarif_file}" && -s "${sarif_file}" ]]; then
			printf "Info: SARIF report created successfully: %s\n" "${sarif_file}"
			sarif_success=1
		else
			printf "Warning: ⚠️  SARIF file was not created or is empty\n" >&2
		fi
	else
		local exit_code=$?
		printf "Warning: ⚠️  ansible-lint SARIF generation failed (exit code: %d)\n" "${exit_code}" >&2
		# ansible-lint returns non-zero when it finds issues, which is normal
		if [[ -f "${sarif_file}" && -s "${sarif_file}" ]]; then
			printf "Info: SARIF report created despite warnings: %s\n" "${sarif_file}"
			sarif_success=1
		fi
	fi

	# Run TXT output
	printf "Info: Generating text report...\n"
	if ansible-lint -f full >"${txt_file}" 2>/dev/null; then
		if [[ -f "${txt_file}" && -s "${txt_file}" ]]; then
			printf "Info: Text report created successfully: %s\n" "${txt_file}"
			txt_success=1
		else
			printf "Warning: ⚠️  Text file was not created or is empty\n" >&2
		fi
	else
		local exit_code=$?
		printf "Warning: ⚠️  ansible-lint text generation failed (exit code: %d)\n" "${exit_code}" >&2
		if [[ -f "${txt_file}" && -s "${txt_file}" ]]; then
			printf "Info: Text report created despite warnings: %s\n" "${txt_file}"
			txt_success=1
		fi
	fi

	# Run JSON output
	printf "Info: Generating JSON report...\n"
	if ansible-lint -f json >"${json_file}" 2>/dev/null; then
		if [[ -f "${json_file}" && -s "${json_file}" ]]; then
			printf "Info: JSON report created successfully: %s\n" "${json_file}"
			json_success=1
		else
			printf "Warning: ⚠️  JSON file was not created or is empty\n" >&2
		fi
	else
		local exit_code
		exit_code=$?

		printf "Warning: ⚠️  ansible-lint JSON generation failed (exit code: %d)\n" "${exit_code}" >&2
		if [[ -f "${json_file}" && -s "${json_file}" ]]; then
			printf "Info: JSON report created despite warnings: %s\n" "${json_file}"
			json_success=1
		fi
	fi

	# Run console output for immediate feedback
	printf "Info: Running ansible-lint console output...\n"
	if ansible-lint -f full; then
		printf "Info: ansible-lint console analysis completed successfully\n"
		console_success=1
	else
		local exit_code=$?
		case "${exit_code}" in
		1)
			printf "Info: ansible-lint found linting issues (exit code: %d)\n" "${exit_code}"
			console_success=1 # This is normal - issues found but analysis succeeded
			;;
		2)
			printf "Warning: ⚠️  ansible-lint encountered errors (exit code: %d)\n" "${exit_code}" >&2
			;;
		*)
			printf "Warning: ⚠️  ansible-lint failed with unexpected exit code: %d\n" "${exit_code}" >&2
			;;
		esac
	fi

	# Validate output files and set appropriate permissions
	local files_created=0
	for file in "${sarif_file}" "${txt_file}" "${json_file}"; do
		if [[ -f "${file}" && -s "${file}" ]]; then
			# Set read permissions for generated reports
			chmod -v 644 "${file}" 2>/dev/null || {
				printf "Warning: ⚠️  Could not set permissions for %s\n" "${file}" >&2
			}
			files_created=$((files_created + 1))
		fi
	done

	# Summary report
	printf "\nInfo: === Ansible-Lint Analysis Summary ===\n"
	printf "Info: Timestamp: %s\n" "${timestamp}"
	printf "Info: Reports generated: %d/3\n" "${files_created}"
	printf "Info: Text report: %s\n" "$([ ${txt_success} -eq 1 ] && printf "✓ Success" || printf "✗ Failed")"
	printf "Info: SARIF report: %s\n" "$([ ${sarif_success} -eq 1 ] && printf "✓ Success" || printf "✗ Failed")"
	printf "Info: JSON report: %s\n" "$([ ${json_success} -eq 1 ] && printf "✓ Success" || printf "✗ Failed")"
	printf "Info: Console output: %s\n" "$([ ${console_success} -eq 1 ] && printf "✓ Success" || printf "✗ Failed")"

	# Safe commits for generated files
	safe_git_commit "${txt_file}" "Created ansible-lint text report"
	safe_git_commit "${sarif_file}" "Created ansible-lint SARIF report"
	safe_git_commit "${json_file}" "Created ansible-lint JSON report"

	# Check if at least one report was generated successfully
	if [[ ${files_created} -gt 0 ]]; then
		printf "Info: Ansible-lint analysis completed with %d report(s) generated\n" "${files_created}"
		return 0
	else
		printf "Error: ❌ No ansible-lint reports were generated successfully\n" >&2
		return 1
	fi
}

Function_Create_Default_Information_for_Repos() {
	# Define variables for paths
	local STRUCTURE_FILE="${ANSIBLE_ROLES_DIR}/structure_ansible.txt"
	printf "Info: %s\n" "${STRUCTURE_FILE}"

	local ANSIBLE_LINT_FILE="${ANSIBLE_ROLES_DIR}/ansible-lint_scan_result"
	printf "Info: %s\n" "${ANSIBLE_LINT_FILE}"
	rm -f -v "${ANSIBLE_LINT_FILE}"*

	# Check if the directory ${ANSIBLE_ROLES_DIR} exists
	if [ -d "${ANSIBLE_ROLES_DIR}" ]; then
		printf "Info: Updating structure_ansible.txt\n"

		# Generate directory structure and handle errors from 'tree'
		tree "${ANSIBLE_ROLES_DIR}" -o "${STRUCTURE_FILE}" || {
			printf "Error: ❌ Failed to generate structure_ansible.txt.\n" >&2
			return 1
		}

		# Check if the file structure_ansible.txt exists and display its contents
		if [ -f "${STRUCTURE_FILE}" ]; then
			cat "${STRUCTURE_FILE}"
			# Call modification function if the file exists
			Function_Modify_Structure_Ansible || {
				printf "Error: ❌ Function_Modify_Structure_Ansible failed.\n" >&2
				return 1
			}

			DIRECTORY="${ANSIBLE_ROLES_DIR}/graphs"
			printf "Info: %s\n" "${DIRECTORY}"

			create_directory "${DIRECTORY}"

			DIRECTORY="${ANSIBLE_ROLES_DIR}/playbooks"
			printf "Info: %s\n" "${DIRECTORY}"

			create_directory "${DIRECTORY}"

			DIRECTORY="${ANSIBLE_ROLES_DIR}/inventory"
			printf "Info: %s\n" "${DIRECTORY}"

			create_directory "${DIRECTORY}"

			printf "Info: Processing ansible-lint ...\n"

			Function_Run_Ansible_Lint

		else
			printf "Error: ❌ structure_ansible.txt does not exist.\n" >&2
			return 1
		fi
	else
		printf "Warning: ⚠️  Directory %s/tools/ansible not found. Skipping Ansible structure.\n" "${SCRIPT_PATH}" >&2
	fi

	local STRUCTURE_FILE="${OPENTOFU_ROLES_DIR}/structure_opentofu.txt"
	printf "Info: %s\n" "${STRUCTURE_FILE}"

	local OPENTOFU_LINT_FILE="${OPENTOFU_ROLES_DIR}/opentofu-lint_scan_result"
	printf "Info: %s\n" "${OPENTOFU_LINT_FILE}"
	rm -f -v "${OPENTOFU_LINT_FILE}"*

	# Check if the directory ${OPENTOFU_ROLES_DIR} exists
	if [ -d "${OPENTOFU_ROLES_DIR}" ]; then
		printf "Info: Updating structure_ansible.txt\n"

		# Generate directory structure and handle errors from 'tree'
		tree "${OPENTOFU_ROLES_DIR}" -o "${STRUCTURE_FILE}" || {
			printf "Error: ❌ Failed to generate structure_opentofu.txt.\n" >&2
			return 1
		}

		# Check if the file structure_ansible.txt exists and display its contents
		if [ -f "${STRUCTURE_FILE}" ]; then
			cat "${STRUCTURE_FILE}"
			# Call modification function if the file exists
			Function_Modify_Structure_OpenTofu || {
				printf "Error: ❌ Function_Modify_Structure_OpenTofu failed.\n" >&2
				return 1
			}

		else
			printf "Error: ❌ structure_opentofu.txt does not exist.\n" >&2
			return 1
		fi
	else
		printf "Warning: ⚠️  Directory %s/tools/opentofu not found. Skipping OpenTofu structure.\n" "${SCRIPT_PATH}" >&2
	fi

	local STRUCTURE_FILE="${TERRAFORM_ROLES_DIR}/structure_terraform.txt"
	printf "Info: %s\n" "${STRUCTURE_FILE}"

	local TERRAFORM_LINT_FILE="${TERRAFORM_ROLES_DIR}/terraform-lint_scan_result"
	printf "Info: %s\n" "${TERRAFORM_LINT_FILE}"
	rm -f -v "${TERRAFORM_LINT_FILE}"*

	# Check if the directory ${TERRAFORM_ROLES_DIR} exists
	if [ -d "${TERRAFORM_ROLES_DIR}" ]; then
		printf "Info: Updating structure_terraform.txt\n"

		# Generate directory structure and handle errors from 'tree'
		tree "${TERRAFORM_ROLES_DIR}" -o "${STRUCTURE_FILE}" || {
			printf "Error: ❌ Failed to generate structure_terraform.txt.\n" >&2
			return 1
		}

		# Check if the file structure_ansible.txt exists and display its contents
		if [ -f "${STRUCTURE_FILE}" ]; then
			cat "${STRUCTURE_FILE}"
			# Call modification function if the file exists
			Function_Modify_Structure_Terraform || {
				printf "Error: ❌ Function_Modify_Structure_Terraform failed.\n" >&2
				return 1
			}

		else
			printf "Error: ❌ structure_terraform.txt does not exist.\n" >&2
			return 1
		fi
	else
		printf "Warning: ⚠️  Directory %s/tools/terraform not found. Skipping OpenTofu structure.\n" "${SCRIPT_PATH}" >&2
	fi

	local STRUCTURE_FILE
	STRUCTURE_FILE="${PULUMI_ROLES_DIR}/structure_pulumi.txt"
	printf "Info: %s\n" "${STRUCTURE_FILE}"

	local PULUMI_LINT_FILE
	PULUMI_LINT_FILE="${PULUMI_ROLES_DIR}/pulumi-lint_scan_result"
	printf "Info: %s\n" "${PULUMI_LINT_FILE}"

	rm -f -v "${PULUMI_LINT_FILE}"*

	# Check if the directory ${PULUMI_ROLES_DIR} exists
	if [ -d "${PULUMI_ROLES_DIR}" ]; then
		printf "Info: Updating structure_pulumi.txt\n"

		# Generate directory structure and handle errors from 'tree'
		tree "${PULUMI_ROLES_DIR}" -o "${STRUCTURE_FILE}" || {
			printf "Error: ❌ Failed to generate structure_pulumi.txt.\n" >&2
			return 1
		}

		# Check if the file structure_ansible.txt exists and display its contents
		if [ -f "${STRUCTURE_FILE}" ]; then
			cat "${STRUCTURE_FILE}"
			# Call modification function if the file exists
			Function_Modify_Structure_Pulumi || {
				printf "Error: ❌ Function_Modify_Structure_Pulumi failed.\n" >&2
				return 1
			}

		else
			printf "Error: ❌ structure_pulumi.txt does not exist.\n" >&2
			return 1
		fi
	else
		printf "Warning: ⚠️  Directory %s/tools/pulumi not found. Skipping Pulumi structure.\n" "${SCRIPT_PATH}" >&2
	fi

	# Update structure.txt (global, not Ansible-specific)
	printf "Info: Updating structure.txt\n"
	tree -o "${SCRIPT_PATH}/structure.txt" || {
		printf "Error: ❌ Failed to generate structure.txt.\n" >&2
		return 1
	}
	cat "${SCRIPT_PATH}/structure.txt" || return 1

	Function_Generate_Tokei_Reports

	# Success case
	return 0
}

# Initialize repository with standard community health files and policies
Function_Create_Default_Files_for_Repos() {
	printf "Info: Create Default Files for Repos\n"

	# Validate URLs before downloading
	validate_url "https://ndaal.eu/.well-known/security.txt" "Security.txt URL" || return 1

	wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-file=/dev/null "https://ndaal.eu/.well-known/security.txt" || true

	# Validate file exists after download
	validate_path "security.txt" "Downloaded security.txt" "file" || {
		printf "Warning: ⚠️  Failed to download security.txt\n" >&2
	}

	cp -f -p -v "security.txt" "SECURITY.md"

	validate_url "https://gitlab.com/ndaal_open_source/ndaal_public_git_ignore/-/raw/main/.gitignore" "Gitignore URL" || return 1
	wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-file=/dev/null "https://gitlab.com/ndaal_open_source/ndaal_public_git_ignore/-/raw/main/.gitignore" || true

	printf "Info: Create CODE_OF_CONDUCT Files for Repos\n"

	validate_url "https://www.contributor-covenant.org/version/2/1/code_of_conduct/code_of_conduct.txt" "CODE_OF_CONDUCT.txt URL"
	wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-file=/dev/null --output-document "CODE_OF_CONDUCT.txt" "https://www.contributor-covenant.org/version/2/1/code_of_conduct/code_of_conduct.txt"

	validate_url "https://www.contributor-covenant.org/version/2/1/code_of_conduct/code_of_conduct.md" "CODE_OF_CONDUCT.md URL"
	wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-file=/dev/null --output-document "CODE_OF_CONDUCT.md" "https://www.contributor-covenant.org/version/2/1/code_of_conduct/code_of_conduct.md"

	validate_url "https://www.contributor-covenant.org/de/version/2/1/code_of_conduct/code_of_conduct.txt" "CODE_OF_CONDUCT_DE.txt URL"
	wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-file=/dev/null --output-document "CODE_OF_CONDUCT_DE.txt" "https://www.contributor-covenant.org/de/version/2/1/code_of_conduct/code_of_conduct.txt"

	validate_url "https://www.contributor-covenant.org/de/version/2/1/code_of_conduct/code_of_conduct.md" "CODE_OF_CONDUCT_DE.md URL"
	wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-file=/dev/null --output-document "CODE_OF_CONDUCT_DE.md" "https://www.contributor-covenant.org/de/version/2/1/code_of_conduct/code_of_conduct.md"

	printf "%s\n" "Info: Create robots.txt for Repos"
	validate_url "https://gitlab.com/vPierre/ndaal_public_robots_txt/-/raw/main/robots.txt" "robots.txt URL"
	wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-file=/dev/null --output-document "robots.txt" "https://gitlab.com/vPierre/ndaal_public_robots_txt/-/raw/main/robots.txt"
	wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-file=/dev/null --output-document "${DESTINATION}/documentation/robots.txt" "https://gitlab.com/vPierre/ndaal_public_robots_txt/-/raw/main/robots.txt"

	printf "%s\n" "Info: Create Vulnerability Disclosure Policy.md for Repos"
	wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-file=/dev/null --output-document "Vulnerability_Disclosure_Policy.md" "https://gitlab.com/vPierre/ndaal_public_vulnerability_disclosure_policy/-/raw/main/Vulnerability_Disclosure_Policy.md?ref_type=heads"

	printf "%s\n" "Info: Create License Files for Repos"
	wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-file=/dev/null "https://gitlab.com/vPierre/initial_laptop_setup/-/raw/main/LICENSE" || true

	printf "%s\n" "Info: Find files containing control characters and remove these control characters ..."

	# Remove control characters from .md and .txt files in current directory (non-recursive)
	for file in ./*.md ./*.txt; do
		if [ -f "${file}" ]; then
			eval "LC_ALL=C ${SED_CMD} 's/[[:cntrl:]]//g' \"${file}\""
		fi
	done

	printf "%s\n" "Info: Find files containing control characters ..."

	# Find files (non-recursive) that still contain control characters
	for file in ./*.md ./*.txt; do
		if [ -f "${file}" ]; then
			LC_ALL=C grep -q '[[:cntrl:]]' "${file}" && printf "%s\n" "${file}"
		fi
	done

	# Success case
	return 0
}

# Enhanced Function_Create_Git_Attributes with comprehensive LFS verification
Function_Create_Git_Attributes() {
	# Check if USE_GITATTRIBUTES is set to "true"
	if [[ "${USE_GITATTRIBUTES}" == "true" ]]; then
		# Define all local variables first
		local timestamp
		local gitattributes_file
		local lfs_patterns
		local missing_patterns
		local common_patterns
		local line_count
		local lfs_patterns_count
		local pattern

		# Assign values to variables
		timestamp="$(date +%Y%m%d_%H%M%S)"

		printf "Info: Starting enhanced .gitattributes creation process at %s...\n" "${timestamp}"

		# Validate SCRIPT_PATH is set and not empty
		if [[ -z "${SCRIPT_PATH:-}" ]]; then
			printf "Error: ❌ SCRIPT_PATH environment variable is not set\n" >&2
			return 1
		fi

		# Validate SCRIPT_PATH exists and is a directory
		validate_path "${SCRIPT_PATH}" "Script path" "dir" || return 1

		# Assign the target file path
		gitattributes_file="${SCRIPT_PATH}/.gitattributes"
		printf "Info: Target file: %s\n" "${gitattributes_file}"

		# Additional security: ensure we're not being tricked with path traversal
		if [[ "${gitattributes_file}" != "${SCRIPT_PATH}/.gitattributes" ]]; then
			printf "Error: ❌ Path validation failed - potential security issue\n" >&2
			return 1
		fi

		# Check if .gitattributes already exists
		if [[ -f "${gitattributes_file}" ]]; then
			printf "Info: .gitattributes already exists at %s\n" "${gitattributes_file}"

			# Check if it already contains LFS configuration
			if grep -q "filter=lfs" "${gitattributes_file}" 2>/dev/null; then
				printf "Info: Existing .gitattributes already contains Git LFS configuration\n"

				# Verification of existing configuration
				printf "Info: Verifying existing LFS configuration...\n"
				lfs_patterns=$(grep "filter=lfs" "${gitattributes_file}" | wc -l | tr -d ' ')
				printf "Info: Found %s LFS tracking patterns\n" "${lfs_patterns}"

				# Check if common patterns are missing
				missing_patterns=()
				common_patterns=("*.pdf" "*.zip" "*.tar.gz" "sbom*.json")

				for pattern in "${common_patterns[@]}"; do
					if ! grep -q "${pattern}.*filter=lfs" "${gitattributes_file}" 2>/dev/null; then
						missing_patterns+=("${pattern}")
					fi
				done

				if [[ "${#missing_patterns[@]}" -gt 0 ]]; then
					printf "Info: Updating .gitattributes with missing patterns...\n"
					for pattern in "${missing_patterns[@]}"; do
						printf "%s filter=lfs diff=lfs merge=lfs -text\n" "${pattern}" >>"${gitattributes_file}"
					done
				fi

				return 0
			else
				printf "Warning: ⚠️  Existing .gitattributes found but no LFS configuration detected\n"
				printf "Info: Backing up existing file and creating new one\n"
				cp -f -p -v "${gitattributes_file}" "${gitattributes_file}.backup.${timestamp}"
			fi
		fi

		# Check if the directory is writable
		if [[ ! -w "${SCRIPT_PATH}" ]]; then
			printf "Error: ❌ Cannot write to directory %s\n" "${SCRIPT_PATH}" >&2
			return 1
		fi

		# Create the enhanced .gitattributes file
		printf "Info: Creating enhanced .gitattributes with comprehensive LFS configuration...\n"

		cat >"${gitattributes_file}" <<EOF
# SPDX-License-Identifier: ${DEFAULT_LICENSE}
# SPDX-FileCopyrightText: ${DEFAULT_LICENSE_COPYRIGHT_TEXT}
# .gitattributes
# Automated generated by ndaal - Enhanced LFS Configuration

# SBOM files (Software Bill of Materials)
sbom.json                     filter=lfs diff=lfs merge=lfs -text
sbom_cyclonedx-json.json      filter=lfs diff=lfs merge=lfs -text
sbom_spdx-json_2.2.json       filter=lfs diff=lfs merge=lfs -text
sbom_spdx-tag-value_2.2.spdx  filter=lfs diff=lfs merge=lfs -text
sbom_spdx-tag-value_2.3.spdx  filter=lfs diff=lfs merge=lfs -text
sbom_syft-json.json           filter=lfs diff=lfs merge=lfs -text
*.spdx.json                   filter=lfs diff=lfs merge=lfs -text

# Security scan results
*.sarif                       filter=lfs diff=lfs merge=lfs -text
**/checkov/**/*.json          filter=lfs diff=lfs merge=lfs -text
**/checkov/**/*.xml           filter=lfs diff=lfs merge=lfs -text
ansible_scan_*.json           filter=lfs diff=lfs merge=lfs -text
ansible_scan_*.xml            filter=lfs diff=lfs merge=lfs -text
hadolint*.json                filter=lfs diff=lfs merge=lfs -text
hadolint*.sarif               filter=lfs diff=lfs merge=lfs -text

# Office documents
*.pdf   filter=lfs diff=lfs merge=lfs -text
*.doc  filter=lfs diff=lfs merge=lfs -text
*.docx  filter=lfs diff=lfs merge=lfs -text
*.xls  filter=lfs diff=lfs merge=lfs -text
*.xlsx  filter=lfs diff=lfs merge=lfs -text
*.ppt  filter=lfs diff=lfs merge=lfs -text
*.pptx  filter=lfs diff=lfs merge=lfs -text

# Images
*.png   filter=lfs diff=lfs merge=lfs -text
*.jpg   filter=lfs diff=lfs merge=lfs -text
*.jpeg  filter=lfs diff=lfs merge=lfs -text
*.gif   filter=lfs diff=lfs merge=lfs -text
*.tiff  filter=lfs diff=lfs merge=lfs -text
*.psd   filter=lfs diff=lfs merge=lfs -text

# Audio
*.mp3   filter=lfs diff=lfs merge=lfs -text
*.wav   filter=lfs diff=lfs merge=lfs -text
*.ogg   filter=lfs diff=lfs merge=lfs -text
*.flac  filter=lfs diff=lfs merge=lfs -text

# Video
*.mp4   filter=lfs diff=lfs merge=lfs -text
*.mov   filter=lfs diff=lfs merge=lfs -text
*.avi   filter=lfs diff=lfs merge=lfs -text
*.mkv   filter=lfs diff=lfs merge=lfs -text

# Fonts
*.ttf   filter=lfs diff=lfs merge=lfs -text
*.otf   filter=lfs diff=lfs merge=lfs -text

# Archive files
*.zip      filter=lfs diff=lfs merge=lfs -text
*.tar      filter=lfs diff=lfs merge=lfs -text
*.tar.gz   filter=lfs diff=lfs merge=lfs -text
*.tar.bz2  filter=lfs diff=lfs merge=lfs -text
*.gz       filter=lfs diff=lfs merge=lfs -text
*.7z       filter=lfs diff=lfs merge=lfs -text
*.dmg      filter=lfs diff=lfs merge=lfs -text
*.iso      filter=lfs diff=lfs merge=lfs -text

# Artifact files (version-specific patterns)
artifact-*.tar.gz             filter=lfs diff=lfs merge=lfs -text
EOF

		# Verify file creation and content
		if [[ ! -f "${gitattributes_file}" ]]; then
			printf "Error: ❌ Failed to create .gitattributes file\n" >&2
			return 1
		fi

		# Set appropriate permissions
		chmod -v 644 "${gitattributes_file}" || printf "Warning: ⚠️  Failed to set permissions for .gitattributes\n"

		# Comprehensive verification
		printf "\nInfo: Verifying .gitattributes configuration...\n"
		line_count=$(wc -l <"${gitattributes_file}" 2>/dev/null || printf "0")

		if [[ "${line_count}" -lt 40 ]]; then
			printf "Error: ❌ .gitattributes file appears incomplete (only %s lines)\n" "${line_count}" >&2
			return 1
		fi

		lfs_patterns_count=$(grep -c "filter=lfs" "${gitattributes_file}" 2>/dev/null || printf "0")
		printf "Info: Successfully configured %s LFS tracking patterns\n" "${lfs_patterns_count}"

		# Show sample configuration
		printf "Info: Sample LFS patterns configured:\n"
		grep "filter=lfs" "${gitattributes_file}" | head -5 | sed 's/^/  /'
		if [[ "${lfs_patterns_count}" -gt 5 ]]; then
			printf "  ... and %d more patterns\n" $((lfs_patterns_count - 5))
		fi

		# Immediate LFS initialization if not already done
		if ! git lfs version >/dev/null 2>&1; then
			printf "Warning: ⚠️  Git LFS not available - patterns configured but LFS not functional\n"
		else
			printf "Info: Initializing Git LFS for this repository...\n"
			git lfs install 2>/dev/null || printf "Warning: ⚠️  LFS install failed\n"

			# Verify LFS status
			printf "Info: Checking LFS status after configuration...\n"
			if git lfs env >/dev/null 2>&1; then
				printf "Success: Git LFS is properly configured\n"
			else
				printf "Warning: ⚠️  Git LFS configuration may have issues\n"
			fi
		fi

		# Commit the .gitattributes file
		if [ -f ".gitattributes" ]; then
			git add ".gitattributes"
			if git commit -m "Updated/created comprehensive Git LFS configuration"; then
				printf "Info: Successfully committed .gitattributes\n"
			else
				printf "Error: ❌ Commit failed or no changes to commit\n"
			fi
		else
			printf "Warning: ⚠️  .gitattributes file not found, skipping git operations\n"
		fi

		printf "\nInfo: Enhanced .gitattributes creation completed successfully\n"
		printf "Info: File location: %s\n" "${gitattributes_file}"
		printf "Info: Total LFS patterns: %s\n" "${lfs_patterns_count}"

		safe_git_commit "${gitattributes_file}" "Created .gitattributes"

		# Success case
		return 0
	else
		printf "Info: CREATE_GITATTRIBUTES is not set to 'true', skipping .gitattributes creation\n"
		return 0
	fi
}

Function_Remove_Unwished_Files() {
	printf "%s\n" "\nInfo: Remove Unwished Files"
	printf "%s\n" "Info: Currently, files with these extensions are considered temporary files:"
	printf "%s\n" "Info: thumbs.db, .bak, ~, .tmp, .temp, .DS_Store, .crdownload, .part, .cache, .dmp, .download, .partial,"
	printf "%s\n" "Info: .swp, .log, .old, .$$$, .wbk, .xlk, .~lock, .lck, .err, .chk, .sik, .crash, .temp$, .bup, .save"
	printf "%s\n" "Warning: ⚠️  Some of these files may be important for recovery or debugging."
	printf "%s\n\n" "Info: Always ensure you have backups before performing any mass deletion of files."

	printf "%s\n" "Info: remove .DS_Store (macOS desktop services store)"
	find "." -name ".DS_Store" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove thumbs.db and Thumbs.db (Windows thumbnail cache)"
	find "." -name "thumbs.db" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	find "." -name "Thumbs.db" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .crdownload (Chrome download temp files)"
	find "." -name ".crdownload" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .download (Generic download temp files)"
	find "." -name ".download" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .partial (Firefox/Mozilla partial download files)"
	find "." -name ".partial" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .cache (Generic cache files)"
	find "." -name ".cache" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .dmp (Memory dump files)"
	find "." -name ".dmp" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .tmp and .temp (Generic temporary files)"
	find "." -name ".tmp" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	find "." -name ".temp" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .bak (Generic backup files)"
	find "." -name ".bak" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .backup (Generic backup files)"
	find "." -name ".backup" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .log (Log files, use with caution)"
	find "." -name ".log" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .swp (Vim swap files)"
	find "." -name "*.swp" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .old (Old version files)"
	find "." -name "*.old" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .$$$ (Temporary files used by some programs)"
	find "." -name "*.$$$" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .wbk (Word backup files)"
	find "." -name "*.wbk" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .xlk (Excel backup files)"
	find "." -name "*.xlk" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .~lock (LibreOffice lock files)"
	find "." -name ".~lock*" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .lck (Generic lock files)"
	find "." -name "*.lck" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .err (Error log files)"
	find "." -name "*.err" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .chk (Checkpoint files)"
	find "." -name "*.chk" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .sik (Backup files used by some Adobe products)"
	find "." -name "*.sik" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .crash (Crash dump files)"
	find "." -name "*.crash" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .temp$ (Another variant of temp files)"
	find "." -name "*.temp$" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .bup (Backup files)"
	find "." -name "*.bup" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .save (Saved versions of files)"
	find "." -name "*.save" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .DocumentRevisions-V100 (macOS Files)"
	find "." -name ".DocumentRevisions-V100" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .fseventsd (macOS Files)"
	find "." -name ".fseventsd" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .Spotlight-V100 (macOS Files)"
	find "." -name ".Spotlight-V100" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .Trashes (macOS Files)"
	find "." -name ".Trashes" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .DocumentRevisions-V100 (macOS Files)"
	find "." -name ".DocumentRevisions-V100" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .TemporaryItems (macOS Files)"
	find "." -name ".TemporaryItems" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .VolumeIcon.icns (macOS Files)"
	find "." -name ".VolumeIcon.icns" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .com.apple.timemachine.donotpresent (macOS Files)"
	find "." -name ".com.apple.timemachine.donotpresent" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .AppleDouble (macOS Files)"
	find "." -name ".AppleDouble" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .LSOverride (macOS Files)"
	find "." -name ".LSOverride" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove ._ (macOS Files)"
	find "." -name "._" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	find . -name ".TemporaryItems" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .VolumeIcon.icns (macOS Files)"
	find "." -name ".VolumeIcon.icns" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .com.apple.timemachine.donotpresent (macOS Files)"
	find "." -name ".com.apple.timemachine.donotpresent" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .AppleDouble (macOS Files)"
	find "." -name ".AppleDouble" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove .LSOverride (macOS Files)"
	find "." -name ".LSOverride" -type f -print0 | xargs -0 rm -f 2>/dev/null || true
	printf "%s\n" "Info: remove ._ (macOS Files)"
	find "." -name "._" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "\nInfo: Removal process completed. Please review any error messages carefully.\n"

	# Success case
	return 0
}

# Optional: Function to test environment detection
test_environment() {
	printf "Info: === Environment Detection Test ===\n"
	detect_environment
	printf "Info: Bash version: %s\n" "${BASH_VERSION}"
	printf "Info: Detected major version: %s\n" "${DETECTED_BASH_MAJOR}"
	printf "Info: Platform: %s\n" "${DETECTED_PLATFORM}"
	printf "Info: uname -s: %s\n" "$(uname -s)"
	printf "Info: Environment variables readonly status:\n"
	printf "Info:   DETECTED_BASH_MAJOR: %s\n" "$(readonly -p | grep DETECTED_BASH_MAJOR >/dev/null && echo "Read-only" || echo "Writable")"
	printf "Info:   DETECTED_PLATFORM: %s\n" "$(readonly -p | grep DETECTED_PLATFORM >/dev/null && echo "Read-only" || echo "Writable")"

	# Test associative array support
	if [[ "${DETECTED_BASH_MAJOR}" -ge 4 ]]; then
		printf "Info: Associative arrays: Supported\n"
		declare -A test_array=([key]="value")
		readonly test_array
		printf "Info: Test array value: %s\n" "${test_array[key]}"
		printf "Info: Test array readonly status: %s\n" "$(readonly -p | grep test_array >/dev/null && echo "Read-only" || echo "Writable")"
	else
		printf "Warning: ⚠️  Associative arrays: Not supported\n"
	fi

	# Test parallel availability
	if command -v "parallel" >/dev/null 2>&1; then
		printf "Info: GNU Parallel: Available\n"
		printf "Info: Parallel version: %s\n" "$(parallel --version 2>/dev/null | head -n1 || echo 'Version detection failed')"
	else
		printf "Info: GNU Parallel: Not available\n"
	fi

	# Success case
	return 0
}

# Function to remove hash files of a specific type (bash 3 compatible)
remove_hash_files_by_type() {
	local file_pattern="${1}"
	local description="${2}"

	printf "Info: remove %s (%s)\n" "${file_pattern}" "${description}"

	# Count files first to provide feedback (cross-platform compatible)
	local file_count
	file_count=$(find "." -name "${file_pattern}" -type f 2>/dev/null | wc -l | tr -d ' ')

	if [ "${file_count}" -gt 0 ]; then
		printf "Info: Found %s %s files to remove\n" "${file_count}" "${file_pattern}"
		if find "." -name "${file_pattern}" -type f -print0 | xargs -0 rm -f 2>/dev/null; then
			printf "Info: Removed %s files\n" "${file_pattern}"
		else
			printf "Warning: ⚠️  Some %s files could not be removed\n" "${file_pattern}" >&2
			return 1
		fi
	else
		printf "Info: No %s files found\n" "${file_pattern}"
	fi

	# Success case
	return 0
}

# Modern bash function (bash 4+) with advanced features
Function_Remove_Hash_Files_Modern() {
	printf "%s\n" "Info: Removing hash and checksum files (modern bash mode)"
	printf "%s\n" "Warning: ⚠️  Some of these files may be important for verification or integrity checks."
	printf "%s\n" "Info: Always ensure you have backups before performing any mass deletion of files."
	printf "%s\n\n" ""

	# Define hash file types using associative array (bash 4+ feature)
	if [[ "${DETECTED_BASH_MAJOR}" -ge 4 ]]; then
		# Alternative: declare -Ar hash_types=(...) combines declaration and readonly
		declare -A hash_types=(
			["*.md4"]="MD4 hash files"
			["*.md5"]="MD5 hash files"
			["*.md6"]="MD6 hash files"
			["*.md6-128"]="MD6-128 hash files"
			["*.md6-256"]="MD6-256 hash files"
			["*.md6-512"]="MD6-512 hash files"
			["*.xor8"]="XOR8 hash files"
			["*.whirlpool"]="whirlpool hash files"
			["*.WHIRLPOOL"]="whirlpool hash files"
			["*.sha2-256"]="SHA2 256-bit hash files"
			["*.sha2-384"]="SHA2 384-bit hash files"
			["*.sha2-512"]="SHA2 512-bit hash files"
			["*.sha-3-512"]="SHA-3 512-bit hash files"
			["*.sha3-512"]="SHA-3 512-bit hash files"
			["*.sha512"]="SHA-512 hash files"
			["*.sha1"]="SHA-1 hash files"
			["*.sha256"]="SHA-256 hash files"
			["*.twoxhash"]="TwoX hash files"
			["*.k12"]="KangarooTwelve hash files"
			["*.blake2"]="BLAKE2 hash files"
			["*.blake2b"]="BLAKE2b hash files"
			["*.blake3"]="BLAKE3 hash files"
			["*.crc8"]="CRC8 checksum files"
			["*.crc16"]="CRC16 checksum files"
			["*.crc32"]="CRC32 checksum files"
			["*.crc32c"]="CRC32C checksum files"
			["*.crc64"]="CRC64 checksum files"
		)
		# Make the array read-only to prevent accidental modification
		readonly hash_types
	fi

	# Check if parallel is available
	if command -v "parallel" >/dev/null 2>&1; then
		printf "%s\n" "Info: Using GNU Parallel for parallel hash file removal (modern mode)"

		export -f remove_hash_files_by_type
		export PARALLEL_SHELL="/bin/bash"

		if [[ "${DETECTED_BASH_MAJOR}" -ge 4 ]]; then
			# Use associative array for bash 4+
			for pattern in "${!hash_types[@]}"; do
				printf "%s:%s\n" "${pattern}" "${hash_types[${pattern}]}"
			done | parallel -j+0 --will-cite --colsep ':' 'remove_hash_files_by_type {1} {2}'
		else
			# Fallback for bash 3 even in "modern" function
			Function_Remove_Hash_Files_Bash3
			return $?
		fi

		local parallel_exit_code=$?
		if [ ${parallel_exit_code} -ne 0 ]; then
			printf "Warning: ⚠️  Some hash files may not have been removed during parallel processing.\n" >&2
			return ${parallel_exit_code}
		else
			printf "Info: Parallel hash file removal completed successfully.\n"
		fi
	else
		printf "%s\n" "Info: GNU Parallel not found, using sequential processing"

		if [[ "${DETECTED_BASH_MAJOR}" -ge 4 ]]; then
			for pattern in "${!hash_types[@]}"; do
				remove_hash_files_by_type "${pattern}" "${hash_types[${pattern}]}"
			done
		else
			Function_Remove_Hash_Files_Bash3
			return $?
		fi

		printf "Info: Sequential hash file removal completed.\n"
	fi

	printf "%s\n" "Info: Hash file removal process finished."

	# Success case
	return 0
}

# Bash 3 compatible function
Function_Remove_Hash_Files_Bash3() {
	printf "%s\n" "Info: Removing hash and checksum files (bash 3 compatible mode)"
	printf "%s\n" "Warning: ⚠️  Some of these files may be important for verification or integrity checks."
	printf "%s\n" "Info: Always ensure you have backups before performing any mass deletion of files."
	printf "%s\n\n" ""

	# Check if parallel is available
	if command -v "parallel" >/dev/null 2>&1; then
		printf "%s\n" "Info: Using GNU Parallel for parallel hash file removal (bash 3 mode)"

		export -f remove_hash_files_by_type
		export PARALLEL_SHELL="/bin/bash"

		# Create temporary file with hash types (bash 3 compatible approach)
		local temp_file
		if [[ "${DETECTED_PLATFORM}" == "macOS" ]]; then
			# macOS doesn't have mktemp in the same location sometimes
			temp_file=$(mktemp -v /tmp/hash_types.XXXXXX 2>/dev/null || echo "/tmp/hash_types.$$")
		else
			temp_file=$(mktemp -v 2>/dev/null || echo "/tmp/hash_types.$$")
		fi

		# Write hash types to temp file
		cat >"${temp_file}" <<EOF
*.md4:MD4 hash files
*.md5:MD5 hash files
*.md6:MD6 hash files
*.md6-128:MD6-128 hash files
*.md6-256:MD6-256 hash files
*.md6-512:MD6-512 hash files
*.xor8:XOR8 hash files
*.whirlpool:whirlpool hash files
*.WHIRLPOOL:whirlpool hash files
*.sha2-256:SHA2 256-bit hash files
*.sha2-384:SHA2 384-bit hash files
*.sha2-512:SHA2 512-bit hash files
*.sha-3-512:SHA-3 512-bit hash files
*.sha3-512:SHA-3 512-bit hash files
*.sha512:SHA-512 hash files
*.sha1:SHA-1 hash files
*.sha256:SHA-256 hash files
*.twoxhash:TwoX hash files
*.k12:KangarooTwelve hash files
*.blake2:BLAKE2 hash files
*.blake2b:BLAKE2b hash files
*.blake3:BLAKE3 hash files
*.crc8:CRC8 checksum files
*.crc16:CRC16 checksum files
*.crc32:CRC32 checksum files
*.crc32c:CRC32C checksum files
*.crc64:CRC64 checksum files
EOF

		# Process all hash types in parallel
		cat "${temp_file}" | parallel -j+0 --will-cite --colsep ':' 'remove_hash_files_by_type {1} {2}'

		local parallel_exit_code=$?
		rm -f -v "${temp_file}" 2>/dev/null || true

		if [ ${parallel_exit_code} -ne 0 ]; then
			printf "Warning: ⚠️  Some hash files may not have been removed during parallel processing.\n" >&2
			return ${parallel_exit_code}
		else
			printf "Info: Parallel hash file removal completed successfully.\n"
		fi
	else
		printf "%s\n" "Info: GNU Parallel not found, using sequential processing"

		# Process each hash type sequentially (explicit calls for maximum compatibility)
		remove_hash_files_by_type "*.md4" "MD4 hash files" || return $?
		remove_hash_files_by_type "*.md5" "MD5 hash files" || return $?
		remove_hash_files_by_type "*.md6" "MD6 hash files" || return $?
		remove_hash_files_by_type "*.md6-128" "MD6-128 hash files" || return $?
		remove_hash_files_by_type "*.md6-256" "MD6-256 hash files" || return $?
		remove_hash_files_by_type "*.md6-512" "MD6-512 hash files" || return $?
		remove_hash_files_by_type "*.xor8" "XOR8 hash files" || return $?
		remove_hash_files_by_type "*.whirlpool" "whirlpool hash files" || return $?
		remove_hash_files_by_type "*.WHIRLPOOL" "whirlpool hash files" || return $?
		remove_hash_files_by_type "*.sha2-256" "SHA2 256-bit hash files" || return $?
		remove_hash_files_by_type "*.sha2-384" "SHA2 384-bit hash files" || return $?
		remove_hash_files_by_type "*.sha2-512" "SHA2 512-bit hash files" || return $?
		remove_hash_files_by_type "*.sha-3-512" "SHA-3 512-bit hash files" || return $?
		remove_hash_files_by_type "*.sha3-512" "SHA-3 512-bit hash files" || return $?
		remove_hash_files_by_type "*.sha512" "SHA-512 hash files" || return $?
		remove_hash_files_by_type "*.sha1" "SHA-1 hash files" || return $?
		remove_hash_files_by_type "*.sha256" "SHA-256 hash files" || return $?
		remove_hash_files_by_type "*.twoxhash" "TwoX hash files" || return $?
		remove_hash_files_by_type "*.k12" "KangarooTwelve hash files" || return $?
		remove_hash_files_by_type "*.blake2" "BLAKE2 hash files" || return $?
		remove_hash_files_by_type "*.blake2b" "BLAKE2b hash files" || return $?
		remove_hash_files_by_type "*.blake3" "BLAKE3 hash files" || return $?
		remove_hash_files_by_type "*.crc32" "CRC32 checksum files" || return $?

		printf "Info: Sequential hash file removal completed.\n"
	fi

	printf "%s\n" "Info: Hash file removal process finished."

	# Success case
	return 0
}

# Simple fallback function that mimics your original code exactly
Function_Remove_Hash_Files_Fallback() {
	printf "%s\n" "Info: Removing hash and checksum files (fallback mode)"
	printf "%s\n" "Warning: ⚠️  Some of these files may be important for verification or integrity checks."
	printf "%s\n" "Info: Always ensure you have backups before performing any mass deletion of files."
	printf "%s\n\n" ""

	# Your original code with minimal changes
	printf "%s\n" "Info: remove *.md5 (MD5 hash files)"
	find "." -name "*.md5" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.md6 (MD6 hash files)"
	find "." -name "*.md6" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.md6-128 (MD6-128 hash files)"
	find "." -name "*.md6-128" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.md6-256 (MD6-256 hash files)"
	find "." -name "*.md6-256" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.md6-512 (MD6-512 hash files)"
	find "." -name "*.md6-512" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.xor8 (whirlpool hash files)"
	find "." -name "*.xor8" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.whirlpool (whirlpool hash files)"
	find "." -name "*.whirlpool" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.whirlpool (whirlpool hash files)"
	find "." -name "*.WHIRLPOOL" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.sha2-256 (SHA-3 512-bit hash files)"
	find "." -name "*.sha2-256" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.sha2-384 (SHA-3 512-bit hash files)"
	find "." -name "*.sha2-384" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.sha2-512 (SHA-3 512-bit hash files)"
	find "." -name "*.sha2-512" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.sha-3-512 (SHA-3 512-bit hash files)"
	find "." -name "*.sha-3-512" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.sha3-512 (SHA-3 512-bit hash files)"
	find "." -name "*.sha3-512" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.sha512 (SHA-512 hash files)"
	find "." -name "*.sha512" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.sha1 (SHA-1 hash files)"
	find "." -name "*.sha1" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.sha256 (SHA-256 hash files)"
	find "." -name "*.sha256" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.twoxhash (TwoX hash files)"
	find "." -name "*.twoxhash" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.k12 (KangarooTwelve hash files)"
	find "." -name "*.k12" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.blake2 (BLAKE2 hash files)"
	find "." -name "*.blake2" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.blake2b (BLAKE2b hash files)"
	find "." -name "*.blake2b" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.blake3 (BLAKE3 hash files)"
	find "." -name "*.blake3" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.crc8 (CRC8 checksum files)"
	find "." -name "*.crc8" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.crc16 (CRC16 checksum files)"
	find "." -name "*.crc16" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.crc32 (CRC32 checksum files)"
	find "." -name "*.crc32" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.crc32c (CRC32C checksum files)"
	find "." -name "*.crc32c" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: remove *.crc64 (CRC64 checksum files)"
	find "." -name "*.crc64" -type f -print0 | xargs -0 rm -f 2>/dev/null || true

	printf "%s\n" "Info: Hash file removal process finished."

	# Success case
	return 0
}

# Main wrapper function that detects environment and calls appropriate function
Function_Remove_Hash_Files() {
	# Detect environment first
	detect_environment || {
		printf "Error: ❌ Failed to detect environment\n" >&2
		return 1
	}

	# Choose function based on bash version and capabilities
	local exit_code
	if [[ "${DETECTED_BASH_MAJOR}" -ge 4 ]]; then
		printf "Info: Using modern bash function (bash %s+)\n" "${DETECTED_BASH_MAJOR}"
		Function_Remove_Hash_Files_Modern
		exit_code=$?
	elif [[ "${DETECTED_BASH_MAJOR}" -eq 3 ]]; then
		printf "Info: Using bash 3 compatible function\n"
		Function_Remove_Hash_Files_Bash3
		exit_code=$?
	else
		printf "Warning: ⚠️  Unknown or very old bash version, using fallback mode\n" >&2
		Function_Remove_Hash_Files_Fallback
		exit_code=$?
	fi

	printf "Info: Hash removal completed with exit code: %d\n" "${exit_code}"
	return ${exit_code}
}

# Helper function to create checksums
create_checksum() {
	local file="${1}"
	sha512sum "${file}" | awk '{print $1}' >"${file}.sha512"

	# Success case
	return 0
}

# Function to generate SHA3-512 hash for a single file
generate_sha3_hash() {
	local file="${1}"

	# Check if file exists
	if [[ ! -f "${file}" ]]; then
		printf "Error: ❌ File '%s' does not exist.\n" "${file}" >&2
		return 1
	fi

	# Generate the hash file
	local hash_file="${file}.sha3-512"
	printf "Info: Generating SHA3-512 hash for '%s'...\n" "${file}"

	if sha3sum --algorithm 512 "${file}" | awk '{print $1}' >"${hash_file}"; then
		printf "Info: SHA3-512 hash successfully generated: '%s'\n" "${hash_file}"
		return 0
	else
		printf "Error: ❌ Failed to generate SHA3-512 hash for '%s'\n" "${file}" >&2
		return 1
	fi
}

Function_Create_Checksums_for_Scripts() {
	printf "%s\n" "Info: Create checksums files"

	# Check if sha3sum is available before proceeding
	printf "%s\n" "Info: Checking for sha3sum command availability..."
	if ! check_command "sha3sum"; then
		printf "Error: ❌ Cannot create SHA3-512 checksums - sha3sum not available.\n" >&2
		printf "Info: Please install sha3sum and try again.\n" >&2
		return 1
	fi

	printf "%s\n" "Info: sha3sum found, proceeding with SHA3-512 checksum creation..."

	# Create SHA3-512 checksums for .sh and .cfg files
	if check_command "parallel"; then
		printf "%s\n" "Info: Using GNU Parallel for parallel processing"

		# Export the function for parallel to use
		export -f generate_sha3_hash
		export -f check_command
		export PARALLEL_SHELL="/bin/bash"

		find "${DESTINATION}" -type f \( -name "*.sh" -o -name "*.cfg" \) -print0 |
			parallel -0 --will-cite -j+0 generate_sha3_hash

		parallel_exit_code=$?
		if [ ${parallel_exit_code} -ne 0 ]; then
			printf "Warning: ⚠️  Some files may have failed during parallel processing.\n" >&2
		fi
	else
		printf "%s\n" "Info: GNU Parallel not found, using sequential processing with xargs"

		# Use xargs with proper SHA3-512 generation
		find "${DESTINATION}" -type f \( -name "*.sh" -o -name "*.cfg" \) -print0 |
			xargs -0 -I {} -P "${XARGS_MAX_JOBS}" --max-chars=4096 bash -c '
            file="{}"
            if [[ -f "${file}" ]]; then
                printf "Info: Generating SHA3-512 hash for %s...\n" "${file}"
                if sha3sum --algorithm 512 "${file}" | awk "{print \$1}" > "${file}.sha3-512"; then
                    printf "Info: SHA3-512 hash successfully generated: %s.sha3-512\n" "${file}"
                else
                    printf "Error: ❌ Failed to generate SHA3-512 hash for %s\n" "${file}" >&2
                fi
            fi
        '

		xargs_exit_code=$?
		if [ ${xargs_exit_code} -ne 0 ]; then
			printf "Warning: ⚠️  Some files may have failed during sequential processing.\n" >&2
		fi
	fi

	printf "%s\n" "Info: SHA3-512 checksum creation completed."

	# Success case
	return 0
}

Function_Create_Checksums_for_Markdown() {
	printf "%s\n" "Info: Create checksums files for Markdown files"
	printf "%s\n" "Info: Processing directory: ${DESTINATION}"

	# Check if sha3sum is available before proceeding
	printf "%s\n" "Info: Checking for sha3sum command availability..."
	if ! check_command "sha3sum"; then
		printf "Error: ❌ Cannot create SHA3-512 checksums - sha3sum not available.\n" >&2
		printf "Info: Please install sha3sum and try again.\n" >&2
		return 1
	fi

	printf "%s\n" "Info: sha3sum found, proceeding with SHA3-512 checksum creation for Markdown files..."

	# Create SHA3-512 checksums for .md files
	if check_command "parallel"; then
		printf "%s\n" "Info: Using GNU Parallel for parallel processing"

		# Export the function for parallel to use
		export -f generate_sha3_hash
		export -f check_command
		export PARALLEL_SHELL="/bin/bash"

		find "${DESTINATION}" -type f -name "*.md" -print0 |
			parallel -0 --will-cite -j+0 generate_sha3_hash

		parallel_exit_code=$?
		if [ ${parallel_exit_code} -ne 0 ]; then
			printf "Warning: ⚠️  Some Markdown files may have failed during parallel processing.\n" >&2
		fi
	else
		printf "%s\n" "Info: GNU Parallel not found, using sequential processing with xargs"

		# Use xargs with proper SHA3-512 generation
		find "${DESTINATION}" -type f -name "*.md" -print0 |
			xargs -0 -I {} -P "${XARGS_MAX_JOBS}" --max-chars=4096 bash -c '
            file="{}"
            if [[ -f "${file}" ]]; then
                printf "Info: Generating SHA3-512 hash for %s...\n" "${file}"
                if sha3sum --algorithm 512 "${file}" | awk "{print \$1}" > "${file}.sha3-512"; then
                    printf "Info: SHA3-512 hash successfully generated: %s.sha3-512\n" "${file}"
                else
                    printf "Error: ❌ Failed to generate SHA3-512 hash for %s\n" "${file}" >&2
                fi
            fi
        '

		xargs_exit_code=$?
		if [ ${xargs_exit_code} -ne 0 ]; then
			printf "Warning: ⚠️  Some Markdown files may have failed during sequential processing.\n" >&2
		fi
	fi

	printf "%s\n" "Info: SHA3-512 checksum creation for Markdown files completed."

	# Success case
	return 0
}

Function_Remove_Hash_Files

Function_Create_Checksums_for_reStructuredText() {
	printf "%s\n" "Info: Create checksums files for reStructuredText files"
	printf "%s\n" "Info: Processing directory: ${DESTINATION}"

	# Check if sha3sum is available before proceeding
	printf "%s\n" "Info: Checking for sha3sum command availability..."
	if ! check_command "sha3sum"; then
		printf "Error: ❌ Cannot create SHA3-512 checksums - sha3sum not available.\n" >&2
		printf "Info: Please install sha3sum and try again.\n" >&2
		return 1
	fi

	printf "%s\n" "Info: sha3sum found, proceeding with SHA3-512 checksum creation for reStructuredText files..."

	# Create SHA3-512 checksums for .rst files
	if check_command "parallel"; then
		printf "%s\n" "Info: Using GNU Parallel for parallel processing"

		# Export the function for parallel to use
		export -f generate_sha3_hash
		export -f check_command
		export PARALLEL_SHELL="/bin/bash"

		find "${DESTINATION}" -type f -name "*.rst" -print0 |
			parallel -0 --will-cite -j+0 generate_sha3_hash

		parallel_exit_code=$?
		if [ ${parallel_exit_code} -ne 0 ]; then
			printf "Warning: ⚠️  Some Markdown files may have failed during parallel processing.\n" >&2
		fi
	else
		printf "%s\n" "Info: GNU Parallel not found, using sequential processing with xargs"

		# Use xargs with proper SHA3-512 generation
		find "${DESTINATION}" -type f -name "*.rst" -print0 |
			xargs -0 -I {} -P "${XARGS_MAX_JOBS}" --max-chars=4096 bash -c '
            file="{}"
            if [[ -f "${file}" ]]; then
                printf "Info: Generating SHA3-512 hash for %s...\n" "${file}"
                if sha3sum --algorithm 512 "${file}" | awk "{print \$1}" > "${file}.sha3-512"; then
                    printf "Info: SHA3-512 hash successfully generated: %s.sha3-512\n" "${file}"
                else
                    printf "Error: ❌ Failed to generate SHA3-512 hash for %s\n" "${file}" >&2
                fi
            fi
        '

		xargs_exit_code=$?
		if [ ${xargs_exit_code} -ne 0 ]; then
			printf "Warning: ⚠️  Some Markdown files may have failed during sequential processing.\n" >&2
		fi
	fi

	printf "%s\n" "Info: SHA3-512 checksum creation for reStructuredText files completed."

	# Success case
	return 0
}

# Helper function to create checksums
create_checksum() {
	local file="${1}"
	sha512sum "${file}" | awk '{print $1}' >"${file}.sha512"

	# Success case
	return 0
}

# Function to generate SHA3-512 hash for a single file
generate_sha3_hash() {
	local file="${1}"

	# Check if file exists
	if [[ ! -f "${file}" ]]; then
		printf "Error: ❌ File '%s' does not exist.\n" "${file}" >&2
		return 1
	fi

	# Generate the hash file
	local hash_file="${file}.sha3-512"
	printf "Info: Generating SHA3-512 hash for '%s'...\n" "${file}"

	if sha3sum --algorithm 512 "${file}" | awk '{print $1}' >"${hash_file}"; then
		printf "Info: SHA3-512 hash successfully generated: '%s'\n" "${hash_file}"
		return 0
	else
		printf "Error: ❌ Failed to generate SHA3-512 hash for '%s'\n" "${file}" >&2
		return 1
	fi
}

Function_Create_Checksums_for_Scripts() {
	printf "%s\n" "Info: Create checksums files"

	# Check if sha3sum is available before proceeding
	printf "%s\n" "Info: Checking for sha3sum command availability..."
	if ! check_command "sha3sum"; then
		printf "Error: ❌ Cannot create SHA3-512 checksums - sha3sum not available.\n" >&2
		printf "Info: Please install sha3sum and try again.\n" >&2
		return 1
	fi

	printf "%s\n" "Info: sha3sum found, proceeding with SHA3-512 checksum creation..."

	# Create SHA3-512 checksums for .sh and .cfg files
	if check_command "parallel"; then
		printf "%s\n" "Info: Using GNU Parallel for parallel processing"

		# Export the function for parallel to use
		export -f generate_sha3_hash
		export -f check_command
		export PARALLEL_SHELL="/bin/bash"

		find "${DESTINATION}" -type f \( -name "*.sh" -o -name "*.cfg" \) -print0 |
			parallel -0 --will-cite -j+0 generate_sha3_hash

		parallel_exit_code=$?
		if [ ${parallel_exit_code} -ne 0 ]; then
			printf "Warning: ⚠️  Some files may have failed during parallel processing.\n" >&2
		fi
	else
		printf "%s\n" "Info: GNU Parallel not found, using sequential processing with xargs"

		# Use xargs with proper SHA3-512 generation
		find "${DESTINATION}" -type f \( -name "*.sh" -o -name "*.cfg" \) -print0 |
			xargs -0 -I {} -P "${XARGS_MAX_JOBS}" --max-chars=4096 bash -c '
            file="{}"
            if [[ -f "${file}" ]]; then
                printf "Info: Generating SHA3-512 hash for %s...\n" "${file}"
                if sha3sum --algorithm 512 "${file}" | awk "{print \$1}" > "${file}.sha3-512"; then
                    printf "Info: SHA3-512 hash successfully generated: %s.sha3-512\n" "${file}"
                else
                    printf "Error: ❌ Failed to generate SHA3-512 hash for %s\n" "${file}" >&2
                fi
            fi
        '

		xargs_exit_code=$?
		if [ ${xargs_exit_code} -ne 0 ]; then
			printf "Warning: ⚠️  Some files may have failed during sequential processing.\n" >&2
		fi
	fi

	printf "%s\n" "Info: SHA3-512 checksum creation completed."

	# Success case
	return 0
}

Function_Create_Checksums_for_Markdown() {
	printf "%s\n" "Info: Create checksums files for Markdown files"
	printf "%s\n" "Info: Processing directory: ${DESTINATION}"

	# Check if sha3sum is available before proceeding
	printf "%s\n" "Info: Checking for sha3sum command availability..."
	if ! check_command "sha3sum"; then
		printf "Error: ❌ Cannot create SHA3-512 checksums - sha3sum not available.\n" >&2
		printf "Info: Please install sha3sum and try again.\n" >&2
		return 1
	fi

	printf "%s\n" "Info: sha3sum found, proceeding with SHA3-512 checksum creation for Markdown files..."

	# Create SHA3-512 checksums for .md files
	if check_command "parallel"; then
		printf "%s\n" "Info: Using GNU Parallel for parallel processing"

		# Export the function for parallel to use
		export -f generate_sha3_hash
		export -f check_command
		export PARALLEL_SHELL="/bin/bash"

		find "${DESTINATION}" -type f -name "*.md" -print0 |
			parallel -0 --will-cite -j+0 generate_sha3_hash

		parallel_exit_code=$?
		if [ ${parallel_exit_code} -ne 0 ]; then
			printf "Warning: ⚠️  Some Markdown files may have failed during parallel processing.\n" >&2
		fi
	else
		printf "%s\n" "Info: GNU Parallel not found, using sequential processing with xargs"

		# Use xargs with proper SHA3-512 generation
		find "${DESTINATION}" -type f -name "*.md" -print0 |
			xargs -0 -I {} -P "${XARGS_MAX_JOBS}" --max-chars=4096 bash -c '
            file="{}"
            if [[ -f "${file}" ]]; then
                printf "Info: Generating SHA3-512 hash for %s...\n" "${file}"
                if sha3sum --algorithm 512 "${file}" | awk "{print \$1}" > "${file}.sha3-512"; then
                    printf "Info: SHA3-512 hash successfully generated: %s.sha3-512\n" "${file}"
                else
                    printf "Error: ❌ Failed to generate SHA3-512 hash for %s\n" "${file}" >&2
                fi
            fi
        '

		xargs_exit_code=$?
		if [ ${xargs_exit_code} -ne 0 ]; then
			printf "Warning: ⚠️  Some Markdown files may have failed during sequential processing.\n" >&2
		fi
	fi

	printf "%s\n" "Info: SHA3-512 checksum creation for Markdown files completed."

	# Success case
	return 0
}

Function_Remove_Hash_Files

Function_Create_Checksums_for_reStructuredText() {
	printf "%s\n" "Info: Create checksums files for reStructuredText files"
	printf "%s\n" "Info: Processing directory: ${DESTINATION}"

	# Check if sha3sum is available before proceeding
	printf "%s\n" "Info: Checking for sha3sum command availability..."
	if ! check_command "sha3sum"; then
		printf "Error: ❌ Cannot create SHA3-512 checksums - sha3sum not available.\n" >&2
		printf "Info: Please install sha3sum and try again.\n" >&2
		return 1
	fi

	printf "%s\n" "Info: sha3sum found, proceeding with SHA3-512 checksum creation for reStructuredText files..."

	# Create SHA3-512 checksums for .rst files
	if check_command "parallel"; then
		printf "%s\n" "Info: Using GNU Parallel for parallel processing"

		# Export the function for parallel to use
		export -f generate_sha3_hash
		export -f check_command
		export PARALLEL_SHELL="/bin/bash"

		find "${DESTINATION}" -type f -name "*.rst" -print0 |
			parallel -0 --will-cite -j+0 generate_sha3_hash

		parallel_exit_code=$?
		if [ ${parallel_exit_code} -ne 0 ]; then
			printf "Warning: ⚠️  Some Markdown files may have failed during parallel processing.\n" >&2
		fi
	else
		printf "%s\n" "Info: GNU Parallel not found, using sequential processing with xargs"

		# Use xargs with proper SHA3-512 generation
		find "${DESTINATION}" -type f -name "*.rst" -print0 |
			xargs -0 -I {} -P "${XARGS_MAX_JOBS}" --max-chars=4096 bash -c '
            file="{}"
            if [[ -f "${file}" ]]; then
                printf "Info: Generating SHA3-512 hash for %s...\n" "${file}"
                if sha3sum --algorithm 512 "${file}" | awk "{print \$1}" > "${file}.sha3-512"; then
                    printf "Info: SHA3-512 hash successfully generated: %s.sha3-512\n" "${file}"
                else
                    printf "Error: ❌ Failed to generate SHA3-512 hash for %s\n" "${file}" >&2
                fi
            fi
        '

		xargs_exit_code=$?
		if [ ${xargs_exit_code} -ne 0 ]; then
			printf "Warning: ⚠️  Some Markdown files may have failed during sequential processing.\n" >&2
		fi
	fi

	printf "%s\n" "Info: SHA3-512 checksum creation for reStructuredText files completed."

	# Success case
	return 0
}

create_sbom() {
	local SBOM_CREATE="${1}" # Accept the script path as a parameter

	# Check if the script exists before executing
	if [ -f "${SBOM_CREATE}" ]; then
		printf "Info: Executing create_sbom_and_check_for_vulnerabilities.sh...\n"

		# Execute the script
		if ! bash "${SBOM_CREATE}" "${SCRIPT_PATH}"; then
			printf "Error: ❌ Failed to execute create_sbom_and_check_for_vulnerabilities.sh\n"
			return 1
		fi

		# Print the destination directory
		printf "Info: Destination Directory: %s\n" "${DESTINATION}"

		# Check if sbom.json exists in the DESTINATION directory
		if [ -f "${DESTINATION}/sbom.json" ]; then
			printf "Info: sbom.json exists in the destination directory: %s\n" "${DESTINATION}"
			# Success case
			return 0
		else
			printf "Warning: ⚠️  sbom.json does not exist in the destination directory: %s\n" "${DESTINATION}"
			return 1
		fi
	else
		printf "Error: ❌ create_sbom_and_check_for_vulnerabilities.sh does not exist at %s.\n" "${SBOM_CREATE}"
		return 1
	fi
}

clean_scan_results() {
	# Only proceed if removal is enabled
	if [[ "${SCAN_RESULTS_FILES_REMOVE:-0}" -eq 1 ]]; then
		# Store original directory for potential error recovery
		local original_dir="${PWD}"

		# Verify and change directory with error handling
		if ! cd "${SCRIPT_PATH:?Error: SCRIPT_PATH environment variable not set}"; then
			printf "Error: ❌ Failed to change to directory %s\n" "${SCRIPT_PATH}" >&2
			return 1
		fi
		printf "Info: Changed to directory: %s\n" "${SCRIPT_PATH}"

		# Find and delete files safely
		local files_to_remove=(sbom_scan_results_*.txt)

		# Check if any files exist before attempting removal
		if [[ "${#files_to_remove[@]}" -gt 0 ]] && [[ -e "${files_to_remove[0]}" ]]; then
			printf "Removing files:\n"
			# Use verbose deletion with confirmation
			if ! rm -f -v "${files_to_remove[@]}"; then
				printf "Error: ❌ Failed to remove some files\n" >&2
				cd "${original_dir}" || true # Attempt to return to original directory
				return 1
			fi
		else
			printf "Info: No files matching sbom_scan_results_*.txt found\n"
		fi

		# Return to original directory
		if ! cd "${original_dir}"; then
			printf "Error: ❌ Failed to return to original directory %s\n" "${original_dir}" >&2
			return 1
		fi
	else
		printf "Debug: File cleanup disabled (SCAN_RESULTS_FILES_REMOVE=%s)\n" "${SCAN_RESULTS_FILES_REMOVE:-unset}"
	fi

	# Success case
	return 0
}

package_sbom() {
	# Verify and change directory
	if ! cd "${SCRIPT_PATH:?Error: SCRIPT_PATH environment variable not set}"; then
		printf "Error: ❌ Failed to change to directory %s\n" "${SCRIPT_PATH}" >&2
		return 1
	fi
	printf "Info: Changed to directory: %s\n" "${SCRIPT_PATH}"

	# Check for SBOM file existence
	if [[ ! -f "sbom.json" ]]; then
		printf "Error: ❌ sbom.json not found in %s\n" "${PWD}" >&2
		return 1
	fi

	# Explicitly check if VERSION is set and non-empty
	local version
	if [[ -n "${VERSION}" ]]; then
		version="${VERSION}"
	else
		version="0.0.1"
	fi

	# Clean up any existing artifact files with safe removal
	printf "Info: Cleaning up existing artifact files...\n"
	find . -name "artifact-*.tar.gz*" -type f -exec rm -f -v {} \; 2>/dev/null || true

	local output_file="artifact-${version}.tar.gz.spdx.json"
	readonly output_file
	printf "Info: output_file: %s\n" "${output_file}"

	# Create archive with verification
	if ! tar -czf "${output_file}" "sbom.json"; then
		printf "Error: ❌ Failed to create archive %s\n" "${output_file}" >&2
		return 1
	fi

	# Verify result file
	if [[ ! -f "${output_file}" ]]; then
		printf "Error: ❌ Output file %s not created\n" "${output_file}" >&2
		return 1
	fi

	if [[ ! -r "${output_file}" ]]; then
		printf "Error: ❌ Output file %s is not readable\n" "${output_file}" >&2
		return 1
	fi

	# Verify file integrity
	if ! tar -tzf "${output_file}" >/dev/null 2>&1; then
		printf "Error: ❌ Created archive %s is corrupt\n" "${output_file}" >&2
		return 1
	fi

	printf "Info: Created valid archive %s (%s)\n" "${output_file}" "$(du -h "${output_file}" | cut -f1)"

	local OUTPUT_FILE_CLEAN_NAME="${output_file%.spdx.json}"
	readonly OUTPUT_FILE_CLEAN_NAME
	printf "Info: OUTPUT_FILE_CLEAN_NAME: %s\n" "${OUTPUT_FILE_CLEAN_NAME}"

	cp -f -p -v "${output_file}" "${OUTPUT_FILE_CLEAN_NAME}"

	# Verify output file
	if [[ ! -f "${SCRIPT_PATH}/${OUTPUT_FILE_CLEAN_NAME}" ]]; then
		printf "Error: ❌ Output file not copied\n" >&2
		return 1
	fi

	if [[ ! -r "${SCRIPT_PATH}/${OUTPUT_FILE_CLEAN_NAME}" ]]; then
		printf "Error: ❌ Output file is not readable\n" >&2
		return 1
	fi

	# Safe commit for package file
	safe_git_commit "${OUTPUT_FILE_CLEAN_NAME}" "Updated ${OUTPUT_FILE_CLEAN_NAME}"

	# Success case
	return 0
}

hadolint_lint_and_report() {
	local output_dir="${DESTINATION}documentation/hadolint"
	printf "Info: Directory is %s\n" "${output_dir}"
	create_directory "${output_dir}"

	# Find Dockerfiles safely
	local dockerfiles=()
	while IFS= read -r -d '' file; do
		dockerfiles+=("${file}")
	done < <(find . -type f -iname 'Dockerfile*' -print0)

	if [ "${#dockerfiles[@]}" -eq 0 ]; then
		printf "Info: No Dockerfiles found. Skipping Hadolint analysis.\n"
		return 0
	fi

	printf "Info: Found %d Dockerfile(s). Running Hadolint...\n" "${#dockerfiles[@]}"
	local container_engine=""

	# Try Podman first
	if command -v "podman" >/dev/null 2>&1; then
		if podman info >/dev/null 2>&1; then
			container_engine="podman"
			printf "Info: Using container engine: %s\n" "${container_engine}"
		else
			printf "Warning: ⚠️  Podman installed but cannot connect. Trying Docker...\n"
		fi
	fi

	# If Podman not usable, try Docker
	if [[ -z "${container_engine}" ]] && command -v "docker" >/dev/null 2>&1; then
		if docker info >/dev/null 2>&1; then
			container_engine="docker"
			printf "Info: Using container engine: %s\n" "${container_engine}"
		else
			printf "Warning: ⚠️  Docker installed but cannot connect. Skipping Hadolint analysis.\n"
		fi
	fi

	if [[ -z "${container_engine}" ]]; then
		printf "Warning: ⚠️  Neither Podman nor Docker is available or connectable. Skipping Hadolint analysis.\n"
		return 0
	fi

	# Define output files
	local txt_file="${output_dir}/hadolint.txt"
	local json_file="${output_dir}/hadolint.json"
	local sarif_file="${output_dir}/hadolint.sarif"

	# TTY output (aggregate all into one file)
	{
		for file in "${dockerfiles[@]}"; do
			printf "\nInfo: === Hadolint TTY Output for: %s ===\n" "${file}"
			if ! "${container_engine}" run --rm -i hadolint/hadolint hadolint --no-fail --no-color --verbose --format tty - <"${file}"; then
				printf "Warning: ⚠️  Hadolint failed for %s (TTY output)\n" "${file}"
			fi
		done
	} >"${txt_file}" || true

	# JSON output (all Dockerfiles in one report)
	if ! "${container_engine}" run --rm -i hadolint/hadolint hadolint --no-fail --no-color --verbose --format json "${dockerfiles[@]}" \
		>"${json_file}" 2>/dev/null; then
		printf "Warning: ⚠️  Hadolint failed to generate JSON report.\n"
	fi

	# SARIF output (all Dockerfiles in one report)
	if ! "${container_engine}" run --rm -i hadolint/hadolint hadolint --no-fail --no-color --verbose --format sarif "${dockerfiles[@]}" \
		>"${sarif_file}" 2>/dev/null; then
		printf "Warning: ⚠️  Hadolint failed to generate SARIF report.\n"
	fi

	printf "Info: Hadolint reports generated (if any):\n"
	printf "  - TTY:   %s\n" "${txt_file}"
	printf "  - SARIF: %s\n" "${sarif_file}"
	printf "  - JSON:  %s\n" "${json_file}"

	# Safe commits for generated files
	safe_git_commit "${txt_file}" "Created Hadolint text report"
	safe_git_commit "${sarif_file}" "Created Hadolint SARIF report"
	safe_git_commit "${json_file}" "Created Hadolint JSON report"

	# Success case
	return 0
}

hadolint_lint_and_report

# Run security analysis using OpenSSF Scorecard
run_scorecard() {
	# Configuration
	local SCORECARD_FILE="scorecard.md"
	local MIN_SCORECARD_VERSION="4.0.0" # Minimum required scorecard version
	local FORMATS=("default" "json" "probe")

	printf "\nInfo: === Starting Security Scorecard Analysis ===\n\n"
	printf "Info: Output will be saved to: %s\n" "${SCORECARD_FILE}"

	# Verify scorecard installation and version
	if ! command -v "scorecard" >/dev/null 2>&1; then
		printf "Error: ❌ scorecard command not found in PATH\n" >&2
		printf "Info: Please install OpenSSF Scorecard: https://github.com/ossf/scorecard#installation\n" >&2
		return 1
	fi

	# Check scorecard version
	local current_version
	current_version=$(scorecard --version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' || printf "0.0.0\n")
	printf "Info: Found scorecard version %s (minimum required: %s)\n" "${current_version}" "${MIN_SCORECARD_VERSION}"

	# Verify directory change
	if ! cd "${SCRIPT_PATH:?Error: SCRIPT_PATH not set}"; then
		printf "Error: ❌ Failed to change directory to %s\n" "${SCRIPT_PATH}" >&2
		return 1
	fi
	printf "Info: Changed to directory: %s\n" "${SCRIPT_PATH}"

	if [ -f "${SCRIPT_PATH}/scorecard.md" ]; then
		rm -f -v "${SCRIPT_PATH}/scorecard.md"
	fi

	if [ -f "${SCRIPT_PATH}/scorecard.txt" ]; then
		rm -f -v "${SCRIPT_PATH}/scorecard.txt"
	fi

	if [ -f "${SCORECARD_FILE}" ]; then
		rm -f -v "${SCORECARD_FILE}"
	fi

	# Run scorecard analysis with different output formats
	printf "\nInfo: Executing security analysis...\n"

	# Generate detailed report with all check details
	printf "\nInfo: === Generating Detailed Report ===\n"
	if ! scorecard --format default --local . --show-details --output "${SCORECARD_FILE}"; then
		printf "Error: ❌ Scorecard failed. Check Dockerfile syntax, especially for unpinned dependencies and formatting errors.\n"
		exit 1
	fi

	# Optional: Generate JSON for automation
	printf "\nInfo: === Generating JSON Data ===\n"
	scorecard --format json --local . --show-details --output "${SCRIPT_PATH}/documentation/scorecard/scorecard.json" || {
		printf "Warning: ⚠️  JSON report generation failed (non-critical)\n" >&2
	}

	# Display results in console (summary view)
	printf "\nInfo: === Console Output (Summary) ===\n"
	scorecard --format default --local . || {
		printf "Error: ❌ Failed to display summary\n" >&2
		# Don't return error here as we already have the detailed report
	}

	# Verify output file
	if [[ ! -f "${SCORECARD_FILE}" ]]; then
		printf "Error: ❌ Output file scorecard not created\n" >&2
		return 1
	fi

	if [[ ! -r "${SCORECARD_FILE}" ]]; then
		printf "Error: ❌ Output file scorecard is not readable\n" >&2
		return 1
	fi

	DIRECTORY="${DESTINATION}documentation"
	printf "Info: %s\n" "${DIRECTORY}"

	create_directory "${DIRECTORY}"

	DIRECTORY="${DESTINATION}documentation/scorecard"
	printf "Info: %s\n" "${DIRECTORY}"

	create_directory "${DIRECTORY}"

	if [ -f "${SCRIPT_PATH}/documentation/scorecard/${SCORECARD_FILE}" ]; then
		rm -f -v "${SCRIPT_PATH}/documentation/scorecard/${SCORECARD_FILE}"
	fi

	printf "Info: %s\n" "${SCRIPT_PATH}/${SCORECARD_FILE}"
	cp -f -p -v "${SCRIPT_PATH}/${SCORECARD_FILE}" "${SCRIPT_PATH}/documentation/scorecard/"

	# Verify output file
	if [[ ! -f "${SCRIPT_PATH}/documentation/scorecard/${SCORECARD_FILE}" ]]; then
		printf "Error: ❌ Output file scorecard not copied\n" >&2
		return 1
	fi

	if [[ ! -r "${SCRIPT_PATH}/documentation/scorecard/${SCORECARD_FILE}" ]]; then
		printf "Error: ❌ Output file scorecard is not readable\n" >&2
		return 1
	fi

	printf "Info: Scorecard operations completed\n"

	# Safe commits for generated files
	safe_git_commit "${SCRIPT_PATH}/documentation/scorecard/${SCORECARD_FILE}" "Created scorecard"

	# Success case
	return 0
}

# ============================================================================
# MAIN SCRIPT EXECUTION WITH LFS INTEGRATION AND ALL FIXES APPLIED
# ============================================================================

printf "Info: Want to change to the desired Directory: %s\n" "${DESTINATION}"
if [[ -z "${DESTINATION}" ]]; then
	printf "Error: ❌ DESTINATION not set\n" >&2
	exit 1
fi
if [[ ! -d "${DESTINATION}" ]]; then
	printf "Error: ❌ DESTINATION directory does not exist: %s\n" "${DESTINATION}" >&2
	exit 1
fi
if [[ "${DESTINATION}" == *".."* ]]; then
	printf "Error: ❌ Unsafe DESTINATION path: %s\n" "${DESTINATION}" >&2
	exit 1
fi
if ! cd "${DESTINATION}"; then
	printf "Error: ❌ Cannot change to DESTINATION: %s\n" "${DESTINATION}" >&2
	exit 1
fi
printf "Info: Changed to the desired Directory: %s\n" "${PWD}"

# Print a message indicating that a read-only array of required files is being defined
printf "Info: Defining a read-only array of required files:\n"

# Define a read-only array of required files
declare -r required_files=(
	"git_credential.sh"
	"git_config.sh"
)

setup_git_scripts() {
	# Check if git scripts should be executed
	if [ "${EXECUTE_GIT_SCRIPTS}" != "true" ]; then
		printf "Info: EXECUTE_GIT_SCRIPTS is not set to 'true'. Skipping git setup.\n"
		return 0
	fi

	printf "Info: Setting up git scripts...\n"

	# Check if the destination directory exists
	if [ -d "${DESTINATION}/tools" ]; then
		# Loop through the array and copy the files
		for file in "${required_files[@]}"; do
			if ! cp -f -p -v "/${HOMEDIR}/${USERSCRIPT}/repos/scripts/${file}" "${DESTINATION}/tools"; then
				printf "Warning: ⚠️  Failed to copy %s\n" "${file}"
			fi
		done
	else
		printf "Error: ❌ Directory %s/tools does not exist. Skipping file copy.\n" "${DESTINATION}"
	fi

	git --no-pager config --list

	# Check if the git_credential.sh script exists before executing
	if [ -f "${DESTINATION}/tools/git_credential.sh" ]; then
		printf "Info: Executing git_credential.sh...\n"
		if ! "${DESTINATION}/tools/git_credential.sh"; then
			printf "Warning: ⚠️  git_credential.sh execution failed\n"
		fi
	else
		printf "Error: ❌ git_credential.sh does not exist at %s.\n" "${DESTINATION}/tools/git_credential.sh"
	fi

	# Check if the git_config.sh script exists before executing
	if [ -f "${DESTINATION}/tools/git_config.sh" ]; then
		printf "Info: Executing git_config.sh...\n"
		if ! "${DESTINATION}/tools/git_config.sh"; then
			printf "Warning: ⚠️  git_config.sh execution failed\n"
		fi
	else
		printf "Error: ❌ git_config.sh does not exist at %s.\n" "${DESTINATION}/tools/git_config.sh"
	fi

	git --no-pager config --list

	# Success case
	return 0
}

# Call the function
setup_git_scripts

# Check if the destination directory exists
if [ -d "${DESTINATION}/tools" ]; then
	# Loop through the array and copy the files
	for file in "${required_files[@]}"; do
		cp -f -p -v "/${HOMEDIR}/${USERSCRIPT}/repos/scripts/${file}" "${DESTINATION}/tools" || true
	done
else
	printf "Error: ❌ Directory %s/tools does not exist. Skipping file copy.\n" "${DESTINATION}"
fi

git --no-pager config --list
# Check if the git_credential.sh script exists before executing
if [ -f "${DESTINATION}tools/git_credential.sh" ]; then
	printf "Info: Executing git_credential.sh...\n"
	"${DESTINATION}tools/git_credential.sh" || true
else
	printf "Error: ❌ git_credential.sh does not exist at %s.\n" "${DESTINATION}tools/git_credential.sh"
fi

# Check if the git_config.sh script exists before executing
if [ -f "${DESTINATION}tools/git_config.sh" ]; then
	printf "Info: Executing git_config.sh...\n"
	"${DESTINATION}tools/git_config.sh" || true
else
	printf "Error: ❌ git_config.sh does not exist at %s.\n" "${DESTINATION}tools/git_config.sh"
fi
git --no-pager config --list

# LFS Health Check After Git Configuration
printf "Info: Performing comprehensive Git LFS health check...\n"

# LFS health check function
check_lfs_health() {
	local health_score=0
	local total_checks=4

	printf "\nInfo: === Git LFS Health Check ===\n"

	# Check 1: LFS installed - FIXED
	if command -v "git-lfs" >/dev/null 2>&1; then
		printf "Info: ✅ Git LFS installation: OK\n"
		health_score=$((health_score + 1))
	else
		printf "Error: ❌ Git LFS installation: MISSING\n"
		printf "   Install with: brew install git-lfs (macOS) or apt install git-lfs (Ubuntu)\n"
	fi

	# Check 2: .gitattributes exists - FIXED
	if [[ -f ".gitattributes" ]] && grep -q "filter=lfs" ".gitattributes" 2>/dev/null; then
		printf "Info: ✅ LFS configuration: OK\n"
		health_score=$((health_score + 1))
	else
		printf "Warning: ⚠️  LFS configuration: MISSING (will be created)\n"
	fi

	# Check 3: LFS environment - FIXED
	if git lfs env >/dev/null 2>&1; then
		printf "Info: ✅ LFS environment: OK\n"
		health_score=$((health_score + 1))
	else
		printf "Warning: ⚠️  LFS environment: ISSUES DETECTED\n"
	fi

	# Check 4: No missing objects - FIXED
	local missing_objects
	missing_objects=$(git lfs ls-files 2>/dev/null | grep " -" || true)
	if [[ -z "${missing_objects}" ]]; then
		printf "Info: ✅ LFS objects: ALL PRESENT\n"
		health_score=$((health_score + 1))
	else
		local missing_count
		missing_count=$(printf "%s\n" "${missing_objects}" | wc -l | tr -d " ")
		printf "Warning: ⚠️  LFS objects: %s MISSING\n" "${missing_count}"
	fi

	printf "\nLFS Health Score: %d/%d\n" "${health_score}" "${total_checks}"

	if [[ "${health_score}" -ge 2 ]]; then
		printf "Info: ✅ Git LFS is healthy enough to proceed\n"
		return 0
	else
		printf "Warning: ⚠️  Git LFS needs attention but continuing...\n"
		# Changed: Don't return 1 here since we want to continue
		return 0
	fi
}

printf "Info: Want to change to the desired Directory: %s\n" "${SCRIPT_PATH}"
if [[ -z "${SCRIPT_PATH}" ]]; then
	printf "Error: ❌ SCRIPT_PATH not set\n" >&2
	exit 1
fi
if [[ ! -d "${SCRIPT_PATH}" ]]; then
	printf "Error: ❌ SCRIPT_PATH directory does not exist: %s\n" "${SCRIPT_PATH}" >&2
	exit 1
fi
if [[ "${SCRIPT_PATH}" == *".."* ]]; then
	printf "Error: ❌ Unsafe SCRIPT_PATH: %s\n" "${SCRIPT_PATH}" >&2
	exit 1
fi
if ! cd "${SCRIPT_PATH}"; then
	printf "Error: ❌ Cannot change to SCRIPT_PATH: %s\n" "${SCRIPT_PATH}" >&2
	exit 1
fi
printf "Info: Changed to the desired Directory: %s\n" "${PWD}"

# Run the health check with proper error handling
if ! check_lfs_health; then
	printf "Warning: ⚠️  LFS health check failed, but continuing with script execution...\n"
fi

# Run the repo health check
check_repo_health

# Run the lfs health check
check_lfs_health

# Enhanced Git Pull with LFS support and all fixes applied
#Function_Git_Pull_Repos
enhanced_git_pull

# LFS Integration Check after pull
printf "Info: Performing LFS integration check after pull...\n"
Function_Git_LFS_Integration_Check || printf "Warning: ⚠️  LFS integration issues detected but continuing...\n"

# Monitor LFS usage throughout the script
monitor_lfs_usage() {
	# Only proceed if Git LFS is configured
	if [[ ! -f ".gitattributes" ]] || ! grep -q "filter=lfs" ".gitattributes" 2>/dev/null; then
		return 0
	fi

	# Get basic LFS file count safely
	local lfs_files_count
	lfs_files_count=$(git lfs ls-files 2>/dev/null | wc -l | tr -d ' ' 2>/dev/null || printf "0")

	# Validate the count is numeric
	if [[ ! "$lfs_files_count" =~ ^[0-9]+$ ]]; then
		printf "Info: LFS Status - unable to determine file count\n"
		return 0
	fi

	# If no LFS files, report and exit
	if [[ "${lfs_files_count}" -eq 0 ]]; then
		printf "Info: LFS Status - 0 files tracked\n"
		return 0
	fi

	# Calculate storage using awk to completely avoid bash arithmetic issues
	local storage_info
	storage_info=$(git lfs ls-files -s 2>/dev/null | awk '
        BEGIN { 
            total_bytes = 0
            file_count = 0
        }
        # Only process lines with numeric size in field 2
        $2 ~ /^[0-9]+$/ { 
            total_bytes += $2
            file_count++
        }
        END { 
            # Calculate MB using floating point
            total_mb = total_bytes / 1024 / 1024
            printf "%.1f %d", total_mb, total_bytes
        }
    ' 2>/dev/null || printf "0.0 0")

	# Extract values safely
	local lfs_size_mb lfs_size_bytes
	read -r lfs_size_mb lfs_size_bytes <<<"${storage_info}"

	# Display status with validated values
	printf "Info: LFS Status - %s files, %s MB total\n" "${lfs_files_count}" "${lfs_size_mb:-0.0}"

	# Check for missing objects using safe counting
	local missing_count
	missing_count=$(git lfs ls-files 2>/dev/null | grep -c " -" 2>/dev/null || printf "0")

	# Validate missing count and report if needed
	if [[ "$missing_count" =~ ^[0-9]+$ ]] && [[ "${missing_count}" -gt 0 ]]; then
		printf "Warning: ⚠️  %s LFS objects are missing locally\n" "${missing_count}"
	fi
}

# Run LFS monitoring
monitor_lfs_usage

if [ -d "${SCRIPT_PATH}/.vagrant" ]; then
	printf "Warning: ⚠️  Removing directory: %s\n" "${SCRIPT_PATH}/.vagrant"
	rm -f -r -v "${SCRIPT_PATH}/.vagrant"
fi

if [ -d "${SCRIPT_PATH}/.ansible" ]; then
	printf "Warning: ⚠️  Removing directory: %s\n" "${SCRIPT_PATH}/.ansible"
	rm -f -r -v "${SCRIPT_PATH}/.ansible"
fi

# Run infrastructure security checks
printf "\nInfo: Running infrastructure security analysis...\n"

if [ -d "${ANSIBLE_ROLES_DIR}" ]; then
	Function_Check_With_Checkov
fi

if [ -d "${PULUMI_ROLES_DIR}" ]; then
	Function_Check_With_Checkov
fi

if [ -d "${TERRAFORM_ROLES_DIR}" ]; then
	Function_Check_With_Checkov
fi

if [ -d "${OPENTOFU_ROLES_DIR}" ]; then
	Function_Check_With_Checkov
fi

# Enhanced .gitattributes creation with LFS verification
Function_Create_Git_Attributes

Function_Create_Default_Files_for_Repos
Function_Remove_Unwished_Files
keep_empty_directories_with_gitkeep
Function_Remove_Hash_Files
Function_Create_Checksums_for_Scripts
Function_Create_Checksums_for_Markdown
Function_Create_Checksums_for_reStructuredText
Function_Create_Default_Information_for_Repos
git repack -a -d -f --depth=250 --window=250

# run_scorecard

clean_scan_results

# Call the function with the script path as an argument
create_sbom "${SBOM_CREATE}"

# Capture the return status
status="${?}"

# Optionally, you can handle the return status here
if [ "${status}" -eq 0 ]; then
	printf "Info: SBOM creation was successful.\n"
else
	printf "Error: ❌ SBOM creation failed.\n"
fi

package_sbom

# Enhanced Git Push with comprehensive LFS verification
Function_Git_Push_Repos
Function_Git_Push_Repos_Last_Defence

# Finalize logging before cleanup
finalize_logging

cleanup

print_script_info() {
	local script_name
	local script_path
	local script_path_with_name

	script_name="$(basename "${0}")"
	script_path="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd -P)"
	script_path_with_name="${script_path}/${script_name}"

	printf "Info: script_name: %s\n" "${script_name}"
	printf "Info: script_path: %s\n" "${script_path}"
	printf "Info: Script path with name: %s\n" "${script_path_with_name}"
	printf "Info: Script finished\n"
}

# Call the function
print_script_info

exit 0
