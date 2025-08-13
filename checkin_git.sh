#!/usr/bin/env bash
#
# Author: Pierre Gronau <Pierre.Gronau@ndaal.eu>
# Copyright 2025
# License: All content is licensed under the terms of the <Apache 2.0>
# Developed on: Debian 12.11x; macOS Sequoia x86 architecture
# Tested on: Debian 12.11x; macOS Sequoia x86 architecture
#
# Description:
# This script automates the management and security analysis of a repository.
# It is designed to streamline various tasks related to version control,
# security checks, and repository maintenance, ensuring that best practices
# are followed throughout the development lifecycle. The script includes
# functionalities for pulling updates from a remote repository, validating
# environment and paths, creating necessary directories, running security
# checks using Checkov, generating checksums for files, and creating default
# community health files. It is built to work seamlessly on both Debian and
# macOS systems, providing detailed logging and error handling throughout its execution.

# Key Features:
# 1. **Error Handling**:
#    - Implements strict error handling using `set -o errexit`, `set -o errtrace`,
#      `set -o nounset`, and `set -o pipefail` to ensure the script exits on errors
#      and provides detailed error messages with context.
#    - An enhanced error handler function captures error codes and line numbers,
#      providing meaningful feedback on what went wrong.

# 2. **Environment Validation**:
#    - Validates essential environment variables and paths before proceeding with
#      operations to ensure that the script runs in a suitable environment.
#    - Checks for the existence of required commands and tools, alerting the user
#      if any are missing.

# 3. **Directory Management**:
#    - Creates necessary directories for organizing files and outputs, ensuring
#      a clean and structured repository layout.
#    - Supports the creation of multiple directories in one go, enhancing efficiency.

# 4. **Security Analysis**:
#    - Utilizes Checkov, a security scanning tool, to perform security checks on
#      Ansible roles and other infrastructure as code (IaC) configurations.
#    - Generates detailed reports in various formats (JSON, CLI, JUnit) for
#      further analysis and integration into CI/CD pipelines.

# 5. **Checksum Generation**:
#    - Creates checksums for scripts and markdown files to ensure file integrity
#      and detect any unauthorized changes.
#    - Supports parallel processing for efficiency when generating checksums.

# 6. **Community Health Files**:
#    - Downloads and sets up essential community health files, including security
#      policies, code of conduct, and other documentation to promote best practices
#      in open-source projects.
#    - Ensures that the repository adheres to community standards and guidelines.

# 7. **Cross-Platform Compatibility**:
#    - Works on both Debian and macOS systems, adapting to the environment as needed
#      (e.g., handling differences in command-line tools and file paths).
#    - Provides informative logging messages to guide users through the script's
#      execution process.

# 8. **Enhanced Git LFS Support**:
#    - Comprehensive Git LFS integration with automatic health checking
#    - Pre-commit and post-push verification for LFS objects
#    - Automatic issue detection and recovery for missing LFS objects
#    - Enhanced tracking configuration for SBOM files and security scan results
#
<<<<<<< Updated upstream
# Author: Pierre Gronau <Pierre.Gronau@ndaal.eu>
# Copyright 2025
# License: All content is licensed under the terms of the <Apache 2.0>
# Developed on: Debian 12.11x; macOS Sequoia x86 architecture
# Tested on: Debian 12.11x; macOS Sequoia x86 architecture
#
||||||| Stash base
# Author: Pierre Gronau <Pierre.Gronau@ndaal.eu>
# Copyright 2025
# License: All content is licensed under the terms of the <Apache 2.0>
# Developed on: Debian 12.11x; macOS Sequoia x86 architecture
# Tested on: Debian 12.11x; macOS Sequoia x86 architecture
# Fixed: Arithmetic expressions and grep command issues resolved
#
=======
>>>>>>> Stashed changes
# Enable strict mode
set -o errexit  # Exit on error
set -o errtrace # Exit on error in functions
set -o nounset  # Exit on undefined variables
set -o pipefail # Exit on pipe failures
# set -o xtrace # Uncomment for debugging

# Set safe field separator
# nosemgrep: ifs-tampering
IFS=$'\n\t'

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

# Enhanced error trapping function with more context and LFS-specific handling
# shellcheck disable=SC2317
error_handler() {
    local line_number="${1}"
    local error_code="${2}"
    local last_command="${BASH_COMMAND}"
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
            if (( error_code >= 128 )); then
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

    # Success case
    return 0
}

# Set the error trap
trap 'error_handler "${LINENO}" "$?" "${BASH_COMMAND}"' ERR

cleanup() {
    trap - SIGINT SIGTERM SIGHUP ERR EXIT
    printf "%b\n" "\nInfo: Cleanup is running ...\n"
    # Additional cleanup tasks can be added here if needed
    rm -f -v ./*.tmp 2>/dev/null || true
    printf "%b\n" "\nInfo: Cleanup finished ...\n"

    # Success case
    return 0
}

trap cleanup SIGINT SIGTERM SIGHUP EXIT

if [[ "$(uname)" == "Darwin" ]]; then
    HOMEDIR="Users"
elif [[ "$(uname)" == "Linux" ]]; then
    HOMEDIR="home"
else
    printf "Error: Unsupported operating system: %s\n" "$(uname)"
    exit 1
fi
readonly HOMEDIR

# Under Linux you use `home` under macOS `Users`
printf "Info: Current Home directory: %s\n" "${HOMEDIR}"

USERSCRIPT="cloud"
readonly USERSCRIPT
# Your user! In which context it SHOULD run
printf "Info: Current User script: %s\n" "${USERSCRIPT}"

# Detect OS using uname
OS="$(uname -s)"
case "${OS}" in
  Linux*)   SED_CMD='sed -i' ;;
  Darwin*)  SED_CMD='sed -i ""' ;;  # macOS requires empty backup extension
  *)
    printf 'Warning: Unsupported OS: %s\n' "${OS}"
    exit 1
    ;;
esac
readonly SED_CMD
printf "Info: Current SED_CMD: %s\n" "${SED_CMD}"

DIRDATE="$(date +"%Y-%m-%d")"
readonly DIRDATE
printf "Info: Current date: %s\n" "${DIRDATE}"

<<<<<<< Updated upstream
VERSION="0.4.48"
||||||| Stash base
VERSION="0.4.41"
=======
VERSION="0.4.45"
>>>>>>> Stashed changes
readonly VERSION
printf "Info: Current VERSION: %s\n" "${VERSION}"

DESTINATION="${SCRIPT_PATH}/"
printf "Info: Destination Directory: %s\n" "${DESTINATION}"

EXECUTIONPATH="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd -P)"
printf "Info: Current EXECUTIONPATH: %s\n" "${EXECUTIONPATH}"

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

# Safe git add and commit function
safe_git_commit() {
    local file_path="${1}"
    local commit_message="${2}"
    
    # Check if file exists
    if [[ ! -f "${file_path}" ]]; then
        printf "Warning: File does not exist, skipping commit: %s\n" "${file_path}" >&2
        return 0
    fi
    
    # Check if file has content
    if [[ ! -s "${file_path}" ]]; then
        printf "Warning: File is empty, skipping commit: %s\n" "${file_path}" >&2
        return 0
    fi
    
    # Try to add the file
    if ! git add "${file_path}" 2>/dev/null; then
        printf "Warning: Failed to add file to git: %s\n" "${file_path}" >&2
        return 0
    fi
    
    # Check if there are staged changes
    if git diff --cached --quiet; then
        printf "Info: No changes to commit for: %s\n" "${file_path}"
        return 0
    fi
    
    # Try to commit
    if ! git commit -m "${commit_message}" 2>/dev/null; then
        printf "Warning: Failed to commit: %s\n" "${commit_message}" >&2
        return 0
    fi
    
    printf "Info: Successfully committed: %s\n" "${file_path}"

  # Success case
  return 0
}

# Enhanced LFS verification and troubleshooting function
Function_Git_LFS_Comprehensive_Status() {
    printf "\nInfo: === Enhanced Git LFS Comprehensive Status Check ===\n"

    # Check if we're in a git repository
    if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        printf "Error: Not in a git repository\n" >&2
        return 1
    fi

    # Check if git-lfs is installed
    if ! command -v "git-lfs" >/dev/null 2>&1; then
        printf "Error: git-lfs is not installed\n" >&2
        printf "Info: Install it with: brew install git-lfs (macOS) or apt install git-lfs (Ubuntu)\n" >&2
        return 1
    fi

    # Check LFS version and compatibility
    local lfs_version
    lfs_version=$(git lfs version 2>/dev/null | grep -oE "[0-9]+\.[0-9]+\.[0-9]+" | head -1 || printf "unknown")
    printf "Info: Git LFS version: %s\n" "${lfs_version}"

    # Check if LFS is initialized
    if [[ ! -f ".gitattributes" ]] || ! grep -q "filter=lfs" ".gitattributes" 2>/dev/null; then
        printf "Warning: Git LFS is not initialized or no tracking patterns found\n"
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
        printf "Error: No .gitattributes file found\n" >&2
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
        if [[ -n "$total_size_bytes" && "$total_size_bytes" =~ ^[0-9]+$ ]]; then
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
                if [[ -n "$size" && "$size" =~ ^[0-9]+$ ]]; then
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
        printf "Warning: ⚠️  WARNING: Deprecated LFS batch API setting detected\n"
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
    local verification_score=0
    local total_checks=5

    # Check 1: LFS installed and working - FIXED
    if command -v "git-lfs" >/dev/null 2>&1; then
        printf "Info: ✅ Git LFS installation: OK\n"
        verification_score=$((verification_score + 1))
    else
        printf "Error: ❌ Git LFS installation: FAILED\n"
    fi

    # Check 2: Tracking patterns exist - FIXED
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
        printf "Error: Not in a git repository\n" >&2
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
        printf "\n🔧 Running troubleshooting...\n"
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
  local path="${1}"
  local description="${2}"
  local must_exist="${3:-false}"

  # Check if path is empty
  if [[ -z "${path}" ]]; then
    printf "Error: %s path cannot be empty\n" "${description}" >&2
    return 1
  fi

  # Check for path traversal attempts
  if [[ "${path}" == *".."* || "${path}" == *";"* || "${path}" == *"|"* || "${path}" == *">"* ]]; then
    printf "Error: %s path contains invalid characters\n" "${description}" >&2
    return 1
  fi

  # Check if path must exist but does not
  if [[ "${must_exist}" == "true" && ! -e "${path}" ]]; then
    printf "Error: %s path does not exist: %s\n" "${description}" "${path}" >&2
    return 1
  fi

  # Check if path is a directory when it should be
  if [[ "${must_exist}" == "dir" && ! -d "${path}" ]]; then
    printf "Error: %s is not a directory: %s\n" "${description}" "${path}" >&2
    return 1
  fi

  # Check if path is a file when it should be
  if [[ "${must_exist}" == "file" && ! -f "${path}" ]]; then
    printf "Error: %s is not a regular file: %s\n" "${description}" "${path}" >&2
    return 1
  fi

  # Check write permissions if needed
  if [[ "${must_exist}" == "writable" ]]; then
    if [[ ! -w "${path}" ]]; then
      printf "Error: %s path is not writable: %s\n" "${description}" "${path}" >&2
      return 1
    fi
  fi

  # Success case
  return 0
}

# Input validation for version strings
validate_version() {
  local version="${1}"

  if [[ ! "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    printf "Error: Invalid version format. Expected format: X.Y.Z (e.g., 1.2.3)\n" >&2
    return 1
  fi

  # Success case
  return 0
}

# Input validation for URLs
validate_url() {
  local url="${1}"
  local description="${2}"

  # Check if URL is empty
  if [[ -z "${url}" ]]; then
    printf "Error: %s URL cannot be empty\n" "${description}" >&2
    return 1
  fi

  # Basic URL format validation
  if [[ ! "${url}" =~ ^https?:// ]]; then
    printf "Error: %s must start with http:// or https://\n" "${description}" >&2
    return 1
  fi

  # Check for malicious URL patterns (basic check)
  if [[ "${url}" == *"javascript:"* || "${url}" == *"data:"* ]]; then
    printf "Error: %s contains potentially unsafe URL scheme\n" "${description}" >&2
    return 1
  fi

  # Success case
  return 0
}

# Input validation for commands/arguments
validate_command() {
  local cmd="${1}"

  # Check for command injection attempts
  if [[ "${cmd}" == *";"* || "${cmd}" == *"|"* || "${cmd}" == *"&"* ||
        "${cmd}" == *">"* || "${cmd}" == *"<"* ]]; then
    printf "Error: Command contains potentially dangerous characters\n" >&2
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
      printf "Error: Required environment variable %s is not set\n" "${var}" >&2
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

# Validate arguments passed to the script
validate_arguments() {
  # If your script accepts arguments, validate them here
  local arg_count="${#}"

  # Example: If script should not have any arguments
  if [[ "${arg_count}" -gt 0 ]]; then
    printf "Error: This script does not accept arguments\n" >&2
    printf "Usage: %s\n" "${SCRIPT_NAME}" >&2
    return 1
  fi

  # Success case
  return 0
}

# Function to check if a command is available
check_command() {
    if ! command -v "${1}" &>/dev/null; then
        printf "Error: %s is not installed or not in PATH. Please install it and try again.\n" "${1}" >&2
        return 1
    fi

    # Success case
    return 0
}

# Validate environment and arguments
validate_environment || exit 1
validate_arguments "$@" || exit 1

# Check for required commands
check_command "git" || exit 1
check_command "git-lfs" || exit 1
check_command "wget" || exit 1
check_command "curl" || exit 1
check_command "tokei" || exit 1
check_command "tree" || exit 1
check_command "sha512sum" || exit 1
# https://github.com/ansible/ansible-lint
check_command "ansible-lint" || exit 1
# https://github.com/bridgecrewio/checkov
check_command "checkov" || exit 1
# https://github.com/hadolint/hadolint
check_command "hadolint" || exit 1

# Cross-platform directory creation with automatic permissions checking and adjustment
create_directory() {
    local dir="${1}"
    local perms="${2:-755}"
    
    printf "Info: Directory will be %s\n" "${dir}"
    
    # Validate input
    if [[ -z "${dir}" ]]; then
        printf "Error: Directory path cannot be empty\n" >&2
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
            if chmod "${target_perms}" "${target_path}" 2>/dev/null; then
                printf "Info: Successfully adjusted permissions for %s to %s\n" "${target_path}" "${target_perms}"
                
                # Verify the fix worked
                if [[ -w "${target_path}" ]]; then
                    printf "Info: Write permission confirmed for %s\n" "${target_path}"
                    return 0
                else
                    printf "Warning: Permission fix didn't grant write access to %s\n" "${target_path}"
                fi
            else
                printf "Warning: Failed to adjust permissions for %s\n" "${target_path}"
            fi
        fi
        
        # If directory doesn't exist, ensure parent exists first
        local parent_path
        parent_path="$(dirname "${target_path}")"
        
        # Recursively ensure parent exists and is writable
        if ! create_path_recursively "${parent_path}" "${target_perms}"; then
            printf "Error: Failed to create/fix parent path: %s\n" "${parent_path}" >&2
            return 1
        fi
        
        # Now try to create this directory
        printf "Info: Creating directory: %s\n" "${target_path}"
        if mkdir "${target_path}" 2>/dev/null; then
            printf "Info: Successfully created directory: %s\n" "${target_path}"
            
            # Set permissions on newly created directory
            if chmod "${target_perms}" "${target_path}" 2>/dev/null; then
                printf "Info: Set permissions %s on %s\n" "${target_perms}" "${target_path}"
            else
                printf "Warning: Failed to set permissions on %s\n" "${target_path}"
            fi
            
            return 0
        else
            printf "Error: Failed to create directory: %s\n" "${target_path}" >&2
            return 1
        fi
    }
    
    # Use the recursive function to create the full path
    printf "Info: Creating directory path recursively...\n"
    if ! create_path_recursively "${dir}" "${perms}"; then
        printf "Error: Failed to create directory path: %s\n" "${dir}" >&2
        return 1
    fi
    
    # Final verification
    if [[ ! -d "${dir}" ]]; then
        printf "Error: Directory was not created: %s\n" "${dir}" >&2
        return 1
    fi
    
    if [[ ! -w "${dir}" ]]; then
        printf "Error: Directory is not writable: %s\n" "${dir}" >&2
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
        if rm -f "${dir}/placeholder.txt" 2>/dev/null; then
            printf "Info: placeholder.txt successfully removed\n"
        else
            printf "Warning: Failed to remove placeholder.txt from %s\n" "${dir}"
        fi
    else
        printf "Error: Failed to create test file in %s\n" "${dir}" >&2
        return 1
    fi
    
    printf "Info: Directory creation completed successfully: %s\n" "${dir}"
    return 0
}

# For creating multiple directories:
create_directories() {
  local dirs=(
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
}

# Create required directories
create_directories

# Enhanced Git Pull function with comprehensive LFS support - ALL FIXES APPLIED
Function_Git_Pull_Repos() {
    printf "\nInfo: === Starting Enhanced Git Pull Operation with LFS ===\n"

    # Check if we're in a git repository
    if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        printf "Error: Not in a git repository\n" >&2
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
        printf "Error: Cannot connect to remote repository\n" >&2
        return 1
    fi

    # Save current branch name
    local current_branch
    current_branch=$(git symbolic-ref --short HEAD 2>/dev/null)
    printf "Info: Current branch: %s\n" "${current_branch}"

    # Check for local changes and stash if needed
    if git diff --quiet; then
        printf "Info: No local changes to stash\n"
    else
        printf "Info: Stashing local changes...\n"
        if ! git stash push -m "Auto-stash before pull"; then
            printf "Error: Failed to stash local changes\n" >&2
            return 1
        fi
    fi

    # Perform pull with detailed output
    printf "\nInfo: Pulling updates from remote...\n"
    if ! git pull --verbose --no-rebase; then
        printf "Error: Pull failed\n" >&2
        git stash pop >/dev/null 2>&1 || true
        return 1
    fi

    # Git LFS pull for large files
    if [[ "${lfs_enabled}" == "true" ]]; then
        printf "\nInfo: Pulling Git LFS objects...\n"
        if ! git lfs pull; then
            printf "Warning: Git LFS pull failed - checking status\n" >&2

            # ADD: Diagnostic check for LFS issues - FIXED
            local missing_objects
            missing_objects=$(git lfs ls-files 2>/dev/null | grep " -" || true)
            if [[ -n "${missing_objects}" ]]; then
                printf "Info: Found missing LFS objects, attempting recovery...\n"
                git lfs fetch --all || printf "Warning: LFS fetch failed\n"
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
        local missing_count=0
        if [[ -n "${missing_objects}" ]]; then
            missing_count=$(printf "%s\n" "${missing_objects}" | wc -l | tr -d " ")
            missing_count=${missing_count:-0}  # Default to 0 if empty
            printf "Warning: %s LFS objects are still missing after pull\n" "${missing_count}"
        else
            printf "Info: All LFS objects are present locally\n"
        fi
    fi

    # Restore stashed changes if any
    if git stash list | grep -q "Auto-stash before pull"; then
        printf "\nInfo: Restoring local changes...\n"
        if ! git stash pop; then
            printf "Warning: Could not automatically restore local changes\n" >&2
            printf "Info: Your changes are saved in the stash\n"
        fi
    fi

    printf "\nInfo: === Enhanced Git Pull Completed Successfully ===\n"
    return 0
}

# Enhanced Git Push function with comprehensive LFS verification - ALL FIXES APPLIED
Function_Git_Push_Repos() {
    printf "\nInfo: === Starting Enhanced Git Push Operation with LFS Verification ===\n"

    # Check if we're in a git repository
    if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        printf "Error: Not in a git repository\n" >&2
        return 1
    fi

    # Check if Git LFS is initialized in this repository
    local lfs_enabled=false
    if [[ -f ".gitattributes" ]] && grep -q "filter=lfs" ".gitattributes" 2>/dev/null; then
        lfs_enabled=true
        printf "Info: Git LFS detected in repository\n"
    fi

    # Check for changes to commit
    if git diff --quiet && git diff --cached --quiet; then
        printf "Info: No changes to commit\n"
        return 0
    fi

    # Pre-commit LFS checks
    if [[ "${lfs_enabled}" == "true" ]]; then
        printf "\nInfo: Performing Git LFS pre-commit checks...\n"

        # Check for large files that should be tracked by LFS
        printf "Info: Checking for large files (>100MB) that should use LFS...\n"
        local large_files
        large_files=$(find . -type f -size +100M -not -path "./.git/*" 2>/dev/null || true)

        if [[ -n "${large_files}" ]]; then
            printf "Warning: Found large files that might need LFS tracking:\n"
            printf "%s\n" "${large_files}"
            printf "Info: Consider using 'git lfs track' for these file types\n"
        fi

        # Show current LFS tracking patterns
        if [[ -f ".gitattributes" ]]; then
            printf "Info: Current LFS tracking patterns:\n"
            grep "filter=lfs" ".gitattributes" || printf "Info: No LFS patterns found in .gitattributes\n"
        fi
    fi

    # Stage changes with detailed output
    printf "\nInfo: Staging changes...\n"
    if ! git add --verbose -A; then
        printf "Error: Failed to stage changes\n" >&2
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

    # Generate meaningful commit message
    local timestamp
    timestamp=$(date "+%Y-%m-%dT%H:%M:%S")
    local commit_msg="update: Automated commit at ${timestamp}"

    # Commit changes
    printf "\nInfo: Committing changes...\n"
    if ! git commit -m "${commit_msg}"; then
        if ! git diff --cached --quiet; then
            printf "Error: Commit failed\n" >&2
            return 1
        fi
        # No error if there was nothing to commit
    fi

    # Pre-push LFS operations
    if [[ "${lfs_enabled}" == "true" ]]; then
        printf "\nInfo: Preparing Git LFS objects for push...\n"

        # Push LFS objects first (recommended workflow)
        if ! git lfs push --all origin "${current_branch:-main}" 2>/dev/null; then
            printf "Warning: Git LFS push failed - will try with regular push\n" >&2
            # Continue with regular push - it might work anyway
        else
            printf "Info: Git LFS objects pushed successfully\n"
        fi

        # Check LFS status before push
        local lfs_status
        lfs_status=$(git lfs status 2>/dev/null || printf "LFS status unavailable")
        printf "Info: LFS status before push: %s\n" "${lfs_status}"
    fi

    # Push changes safely
    printf "\nInfo: Pushing to remote...\n"
    if ! git push --verbose; then
        printf "Error: Push failed. Try pulling latest changes first\n" >&2
        return 1
    fi

    # Post-push LFS verification
    if [[ "${lfs_enabled}" == "true" ]]; then
        printf "\nInfo: Verifying Git LFS push...\n"

        # Verify LFS objects were pushed
        if git lfs ls-files >/dev/null 2>&1; then
            local lfs_count
            lfs_count=$(git lfs ls-files | wc -l | tr -d ' ')
            printf "Info: Repository contains %s LFS tracked files\n" "${lfs_count}"
        fi

        # Show LFS storage usage if available
        if command -v "git-lfs" >/dev/null 2>&1; then
            git lfs env 2>/dev/null | grep -E "(Endpoint|LFS)" | head -3 || true
        fi
    fi

    printf "\nInfo: === Enhanced Git Push Completed Successfully ===\n"
    return 0
}

# New function to initialize Git LFS in a repository
Function_Git_LFS_Init() {
    printf "\nInfo: === Initializing Git LFS ===\n"

    # Check if we're in a git repository
    if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        printf "Error: Not in a git repository\n" >&2
        return 1
    fi

    # Check if git-lfs is installed
    if ! command -v "git-lfs" >/dev/null 2>&1; then
        printf "Error: git-lfs is not installed\n" >&2
        printf "Info: Install it with: brew install git-lfs (macOS) or apt install git-lfs (Ubuntu)\n" >&2
        return 1
    fi

    # Initialize LFS in the repository
    printf "Info: Initializing Git LFS in repository...\n"
    if ! git lfs install; then
        printf "Error: Failed to initialize Git LFS\n" >&2
        return 1
    fi

    # Common file patterns to track with LFS
    local common_patterns=(
        "*.zip"
        "*.tar.gz"
        "*.tar.bz2"
        "*.7z"
        "*.dmg"
        "*.iso"
        "*.pdf"
        "*.docx"
        "*.pptx"
        "*.xlsx"
        "*.mp4"
        "*.mov"
        "*.avi"
        "*.mkv"
        "*.mp3"
        "*.wav"
        "*.flac"
        "*.png"
        "*.jpg"
        "*.jpeg"
        "*.tiff"
        "*.psd"
        "*.ai"
        "*.sketch"
    )

    printf "Info: Would you like to track common large file patterns? [y/N]: "
    read -r track_common

    if [[ "${track_common}" =~ ^[Yy]$ ]]; then
        printf "Info: Adding common file patterns to LFS tracking...\n"
        for pattern in "${common_patterns[@]}"; do
            printf "Info: Tracking pattern: %s\n" "${pattern}"
            git lfs track "${pattern}" 2>/dev/null || printf "Warning: Failed to track %s\n" "${pattern}"
        done

        # Add .gitattributes to git
        if [[ -f ".gitattributes" ]]; then
            git add .gitattributes
            printf "Info: Added .gitattributes to git\n"
        fi
    fi

    printf "Info: Git LFS initialization completed\n"
    printf "Info: Use 'git lfs track \"*.extension\"' to track specific file types\n"
    printf "Info: Use 'git lfs ls-files' to see currently tracked files\n"

    # Success case
    return 0
}

# New function to show Git LFS status and information
Function_Git_LFS_Status() {
    printf "\nInfo: === Git LFS Status ===\n"

    # Check if we're in a git repository
    if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        printf "Error: Not in a git repository\n" >&2
        return 1
    fi

    # Check if git-lfs is installed
    if ! command -v "git-lfs" >/dev/null 2>&1; then
        printf "Warning: git-lfs is not installed\n" >&2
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
    file="${SCRIPT_PATH}/tools/ansible/structure_ansible.txt"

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
        printf "Warning: File not found: %s\n" "${file}"
        return 1
    fi

    git add "structure_ansible.txt"
    git commit -m "Updated/created structure_ansible.txt"

    # Success case
    return 0
}

# Analyze Ansible roles using Checkov security scanner
Function_Check_With_Checkov() {
    printf "\nInfo: === Starting Ansible Security Analysis with Checkov ===\n"

    # Check if checkov is available
    if ! command -v "checkov" >/dev/null 2>&1; then
        printf "Error: checkov is not installed. Please install it using:\n"
        printf "Info: pip install checkov\n"
        return 1
    fi

    # Define output directory for reports
    local CHECKOV_OUTPUT_DIR="${SCRIPT_PATH}/documentation/security/checkov"
    readonly CHECKOV_OUTPUT_DIR
    printf "Info: Current CHECKOV_OUTPUT_DIR: %s\n" "${CHECKOV_OUTPUT_DIR}"

    DIRECTORY="${CHECKOV_OUTPUT_DIR}"
    printf "Info: %s\n" "${DIRECTORY}"

    create_directory "${DIRECTORY}"

    # Define Ansible roles directory
    if [ ! -d "${ANSIBLE_ROLES_DIR}" ]; then
        printf "Error: Ansible roles directory not found at %s\n" "${ANSIBLE_ROLES_DIR}"
        return 1
    fi

    printf "Info: Scanning Ansible roles in %s\n" "${ANSIBLE_ROLES_DIR}"

    # Run Checkov with various output formats
    local exit_code=0
    local timestamp
    timestamp="$(date +"%Y-%m-%d")"

    # Define output files
    local json_file="${CHECKOV_OUTPUT_DIR}/ansible_scan_${timestamp}.json"
    local txt_file="${CHECKOV_OUTPUT_DIR}/ansible_scan_${timestamp}.txt"
    local xml_file="${CHECKOV_OUTPUT_DIR}/ansible_scan_${timestamp}.xml"

    # JSON output (for automation)
    printf "\n--- Generating JSON Report ---\n"
    if checkov --quiet \
               --directory "${ANSIBLE_ROLES_DIR}" \
               --framework ansible \
               --output json \
               --output-file "${json_file}" 2>/dev/null; then
        printf "Info: JSON report generated successfully\n"
    else
        printf "Warning: Checkov found issues or failed to generate JSON report\n" >&2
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
        printf "Warning: Checkov found issues or failed to generate CLI report\n" >&2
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
        printf "Warning: Checkov found issues or failed to generate JUnit report\n" >&2
        exit_code=1
    fi

    # Display summary
    if [ ${exit_code} -eq 0 ]; then
        printf "\nInfo: === Ansible Security Analysis Completed: No Issues Found ===\n"
    else
        printf "\nInfo: === Ansible Security Analysis Completed: Issues Found ===\n"
        printf "Info: Reports are available in: %s\n" "${CHECKOV_OUTPUT_DIR}"
        printf "Info: Review the following files:\n"
        printf "Info: JSON Report: ansible_scan_%s.json\n" "${timestamp}"
        printf "Info: Text Report: ansible_scan_%s.txt\n" "${timestamp}"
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
        printf "Error: ansible-lint is not installed or not in PATH\n" >&2
        printf "Info: Install with: pip install ansible-lint\n" >&2
        return 1
    fi

    # Validate required variables
    if [[ -z "${ANSIBLE_LINT_FILE}" ]]; then
        printf "Error: ANSIBLE_LINT_FILE variable is not set\n" >&2
        return 1
    fi

    # Validate path
    validate_path "$(dirname "${ANSIBLE_LINT_FILE}")" "Ansible lint output directory" "dir" || return 1

    # Generate timestamp once for consistency across all files
    local timestamp
    timestamp="$(date +"%Y-%m-%d")"
    readonly timestamp
    printf "Info: Using timestamp: %s\n" "${timestamp}"

    # Define output files
    local sarif_file="${ANSIBLE_LINT_FILE}_${timestamp}.sarif"
    local txt_file="${ANSIBLE_LINT_FILE}_${timestamp}.txt"
    local json_file="${ANSIBLE_LINT_FILE}_${timestamp}.json"

    # Clean up any existing files from today
    printf "Info: Cleaning up existing ansible-lint files for %s\n" "${timestamp}"
    rm -f "${sarif_file}" "${txt_file}" "${json_file}"

    # Track success/failure for each format
    local sarif_success=0
    local txt_success=0
    local json_success=0
    local console_success=0

    # Run SARIF output
    printf "Info: Generating SARIF report...\n"
    if ansible-lint --sarif-file="${sarif_file}" 2>/dev/null; then
        if [[ -f "${sarif_file}" && -s "${sarif_file}" ]]; then
            printf "Info: SARIF report created successfully: %s\n" "${sarif_file}"
            sarif_success=1
        else
            printf "Warning: SARIF file was not created or is empty\n" >&2
        fi
    else
        local exit_code=$?
        printf "Warning: ansible-lint SARIF generation failed (exit code: %d)\n" "${exit_code}" >&2
        # ansible-lint returns non-zero when it finds issues, which is normal
        if [[ -f "${sarif_file}" && -s "${sarif_file}" ]]; then
            printf "Info: SARIF report created despite warnings: %s\n" "${sarif_file}"
            sarif_success=1
        fi
    fi

    # Run TXT output
    printf "Info: Generating text report...\n"
    if ansible-lint -f full > "${txt_file}" 2>/dev/null; then
        if [[ -f "${txt_file}" && -s "${txt_file}" ]]; then
            printf "Info: Text report created successfully: %s\n" "${txt_file}"
            txt_success=1
        else
            printf "Warning: Text file was not created or is empty\n" >&2
        fi
    else
        local exit_code=$?
        printf "Warning: ansible-lint text generation failed (exit code: %d)\n" "${exit_code}" >&2
        if [[ -f "${txt_file}" && -s "${txt_file}" ]]; then
            printf "Info: Text report created despite warnings: %s\n" "${txt_file}"
            txt_success=1
        fi
    fi

    # Run JSON output
    printf "Info: Generating JSON report...\n"
    if ansible-lint -f json > "${json_file}" 2>/dev/null; then
        if [[ -f "${json_file}" && -s "${json_file}" ]]; then
            printf "Info: JSON report created successfully: %s\n" "${json_file}"
            json_success=1
        else
            printf "Warning: JSON file was not created or is empty\n" >&2
        fi
    else
        local exit_code=$?
        printf "Warning: ansible-lint JSON generation failed (exit code: %d)\n" "${exit_code}" >&2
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
                console_success=1  # This is normal - issues found but analysis succeeded
                ;;
            2)
                printf "Warning: ansible-lint encountered errors (exit code: %d)\n" "${exit_code}" >&2
                ;;
            *)
                printf "Warning: ansible-lint failed with unexpected exit code: %d\n" "${exit_code}" >&2
                ;;
        esac
    fi

    # Validate output files and set appropriate permissions
    local files_created=0
    for file in "${sarif_file}" "${txt_file}" "${json_file}"; do
        if [[ -f "${file}" && -s "${file}" ]]; then
            # Set read permissions for generated reports
            chmod 644 "${file}" 2>/dev/null || {
                printf "Warning: Could not set permissions for %s\n" "${file}" >&2
            }
            files_created=$((files_created + 1))
        fi
    done

    # Summary report
    printf "\nInfo: === Ansible-Lint Analysis Summary ===\n"
    printf "Timestamp: %s\n" "${timestamp}"
    printf "Reports generated: %d/3\n" "${files_created}"
    printf "SARIF report: %s\n" "$([ ${sarif_success} -eq 1 ] && printf "✓ Success" || printf "✗ Failed")"
    printf "Text report: %s\n" "$([ ${txt_success} -eq 1 ] && printf "✓ Success" || printf "✗ Failed")"
    printf "JSON report: %s\n" "$([ ${json_success} -eq 1 ] && printf "✓ Success" || printf "✗ Failed")"
    printf "Console output: %s\n" "$([ ${console_success} -eq 1 ] && printf "✓ Success" || printf "✗ Failed")"

    # Safe commits for generated files
    safe_git_commit "${sarif_file}" "Created ansible-lint SARIF report"
    safe_git_commit "${txt_file}" "Created ansible-lint text report"
    safe_git_commit "${json_file}" "Created ansible-lint JSON report"

    # Check if at least one report was generated successfully
    if [[ ${files_created} -gt 0 ]]; then
        printf "Info: Ansible-lint analysis completed with %d report(s) generated\n" "${files_created}"
        return 0
    else
        printf "Error: No ansible-lint reports were generated successfully\n" >&2
        return 1
    fi
}

Function_Create_Default_Information_for_Repos() {
    # Define variables for paths
    local STRUCTURE_FILE="${SCRIPT_PATH}/tools/ansible/structure_ansible.txt"
    printf "Info: %s\n" "${STRUCTURE_FILE}"

    local ANSIBLE_LINT_FILE="${SCRIPT_PATH}/tools/ansible/ansible-lint_scan_result"
    printf "Info: %s\n" "${ANSIBLE_LINT_FILE}"
    rm -f -v "${ANSIBLE_LINT_FILE}"*

    # Check if the directory ${SCRIPT_PATH}/tools/ansible exists
    if [ -d "${SCRIPT_PATH}/tools/ansible" ]; then
        printf "Info: Updating structure_ansible.txt\n"

        # Generate directory structure and handle errors from 'tree'
        tree "${SCRIPT_PATH}/tools/ansible" -o "${STRUCTURE_FILE}" || {
            printf "Error: Failed to generate structure_ansible.txt.\n" >&2
            return 1
        }

        # Check if the file structure_ansible.txt exists and display its contents
        if [ -f "${STRUCTURE_FILE}" ]; then
            cat "${STRUCTURE_FILE}"
            # Call modification function if the file exists
            Function_Modify_Structure_Ansible || {
                printf "Error: Function_Modify_Structure_Ansible failed.\n" >&2
                return 1
            }

        DIRECTORY="${SCRIPT_PATH}/tools/ansible/graphs"
        printf "Info: %s\n" "${DIRECTORY}"

        create_directory "${DIRECTORY}"

        DIRECTORY="${SCRIPT_PATH}/tools/ansible/playbooks"
        printf "Info: %s\n" "${DIRECTORY}"

        create_directory "${DIRECTORY}"

        DIRECTORY="${SCRIPT_PATH}/tools/ansible/inventory"
        printf "Info: %s\n" "${DIRECTORY}"

        create_directory "${DIRECTORY}"

        printf "Info: Processing ansible-lint ...\n"

        Function_Run_Ansible_Lint

        else
            printf "Error: structure_ansible.txt does not exist.\n" >&2
            return 1
        fi
    else
        printf "Warning: Directory %s/tools/ansible not found. Skipping Ansible structure.\n" "$SCRIPT_PATH" >&2
    fi

    # Update structure.txt (global, not Ansible-specific)
    printf "Info: Updating structure.txt\n"
    tree -o "${SCRIPT_PATH}/structure.txt" || {
        printf "Error: Failed to generate structure.txt.\n" >&2
        return 1
    }
    cat "${SCRIPT_PATH}/structure.txt" || return 1

    tokei -V
    # Update content_summary.txt
    printf "Info: Updating content_summary.txt\n"
    tokei --sort code --no-ignore-parent --no-ignore-vcs --no-ignore-dot > "${SCRIPT_PATH}/content_summary.txt" || {
        printf "Error: Failed to generate content_summary.txt.\n" >&2
        return 1
    }
    cat "${SCRIPT_PATH}/content_summary.txt" || return 1

    # Update content_long_list.txt
    printf "Info: Updating content_long_list.txt\n"
    tokei --sort code --files --no-ignore-parent --no-ignore-vcs --no-ignore-dot > "${SCRIPT_PATH}/content_long_list.txt" || {
        printf "Error: Failed to generate content_long_list.txt.\n" >&2
        return 1
    }
    cat "${SCRIPT_PATH}/content_long_list.txt" || return 1

    # Success case
    return 0
}

# Initialize repository with standard community health files and policies
Function_Create_Default_Files_for_Repos() {
    printf "Info: Create Default Files for Repos\n"

    # Validate URLs before downloading
    validate_url "https://ndaal.eu/.well-known/security.txt" "Security.txt URL" || return 1

    wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate "https://ndaal.eu/.well-known/security.txt" || true

    # Validate file exists after download
    validate_path "security.txt" "Downloaded security.txt" "file" || {
        printf "Warning: Failed to download security.txt\n" >&2
    }

    cp -f -p -v "security.txt" "SECURITY.md"

    validate_url "https://gitlab.com/ndaal_open_source/ndaal_public_git_ignore/-/raw/main/.gitignore" "Gitignore URL" || return 1
    wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate "https://gitlab.com/ndaal_open_source/ndaal_public_git_ignore/-/raw/main/.gitignore" || true

    printf "Info: Create CODE_OF_CONDUCT Files for Repos\n"

    validate_url "https://www.contributor-covenant.org/version/2/1/code_of_conduct/code_of_conduct.txt" "CODE_OF_CONDUCT.txt URL"
    wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-document "CODE_OF_CONDUCT.txt" "https://www.contributor-covenant.org/version/2/1/code_of_conduct/code_of_conduct.txt"

    validate_url "https://www.contributor-covenant.org/version/2/1/code_of_conduct/code_of_conduct.md" "CODE_OF_CONDUCT.md URL"
    wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-document "CODE_OF_CONDUCT.md" "https://www.contributor-covenant.org/version/2/1/code_of_conduct/code_of_conduct.md"

    validate_url "https://www.contributor-covenant.org/de/version/2/1/code_of_conduct/code_of_conduct.txt" "CODE_OF_CONDUCT_DE.txt URL"
    wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-document "CODE_OF_CONDUCT_DE.txt" "https://www.contributor-covenant.org/de/version/2/1/code_of_conduct/code_of_conduct.txt"

    validate_url "https://www.contributor-covenant.org/de/version/2/1/code_of_conduct/code_of_conduct.md" "CODE_OF_CONDUCT_DE.md URL"
    wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-document "CODE_OF_CONDUCT_DE.md" "https://www.contributor-covenant.org/de/version/2/1/code_of_conduct/code_of_conduct.md"

    printf "%s\n" "Info: Create robots.txt for Repos"
    validate_url "https://gitlab.com/vPierre/ndaal_public_robots_txt/-/raw/main/robots.txt" "robots.txt URL"
    wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-document "robots.txt" "https://gitlab.com/vPierre/ndaal_public_robots_txt/-/raw/main/robots.txt"
    wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-document "${DESTINATION}/documentation/robots.txt" "https://gitlab.com/vPierre/ndaal_public_robots_txt/-/raw/main/robots.txt"

    printf "%s\n" "Info: Create Vulnerability Disclosure Policy.md for Repos"
    wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-document "Vulnerability_Disclosure_Policy.md" "https://gitlab.com/vPierre/ndaal_public_vulnerability_disclosure_policy/-/raw/main/Vulnerability_Disclosure_Policy.md?ref_type=heads"

    printf "%s\n" "Info: Create License Files for Repos"
    wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate "https://gitlab.com/vPierre/initial_laptop_setup/-/raw/main/LICENSE" || true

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
    printf "Info: Starting enhanced .gitattributes creation process...\n"

    # Validate SCRIPT_PATH is set and not empty
    if [[ -z "${SCRIPT_PATH:-}" ]]; then
        printf "Error: SCRIPT_PATH environment variable is not set\n" >&2
        return 1
    fi

    # Validate SCRIPT_PATH exists and is a directory
    validate_path "${SCRIPT_PATH}" "Script path" "dir" || return 1

    # Define the target file path
    local gitattributes_file="${SCRIPT_PATH}/.gitattributes"
    printf "Info: Target file: %s\n" "${gitattributes_file}"

    # Additional security: ensure we're not being tricked with path traversal
    if [[ "${gitattributes_file}" != "${SCRIPT_PATH}/.gitattributes" ]]; then
        printf "Error: Path validation failed - potential security issue\n" >&2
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
            local lfs_patterns
            lfs_patterns=$(grep "filter=lfs" "${gitattributes_file}" | wc -l | tr -d ' ')
            printf "Info: Found %s LFS tracking patterns\n" "${lfs_patterns}"

            # Check if common patterns are missing
            local missing_patterns=()
            local common_patterns=("*.pdf" "*.zip" "*.tar.gz" "sbom*.json")

            for pattern in "${common_patterns[@]}"; do
                if ! grep -q "${pattern}.*filter=lfs" "${gitattributes_file}" 2>/dev/null; then
                    missing_patterns+=("${pattern}")
                fi
            done

            if [[ "${#missing_patterns[@]}" -gt 0 ]]; then
                printf "Info: Updating .gitattributes with missing patterns...\n"
                for pattern in "${missing_patterns[@]}"; do
                    printf "%s filter=lfs diff=lfs merge=lfs -text\n" "${pattern}" >> "${gitattributes_file}"
                done
            fi

            return 0
        else
            printf "Warning: Existing .gitattributes found but no LFS configuration detected\n"
            printf "Info: Backing up existing file and creating new one\n"
            cp -f -p -v "${gitattributes_file}" "${gitattributes_file}.backup.$(date +%Y%m%d_%H%M%S)"
        fi
    fi

    # Check if the directory is writable
    if [[ ! -w "${SCRIPT_PATH}" ]]; then
        printf "Error: Cannot write to directory %s\n" "${SCRIPT_PATH}" >&2
        return 1
    fi

    # Create the enhanced .gitattributes file
    printf "Info: Creating enhanced .gitattributes with comprehensive LFS configuration...\n"

    cat > "${gitattributes_file}" << 'EOF'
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
*.ebub  filter=lfs diff=lfs merge=lfs -text
*.docx  filter=lfs diff=lfs merge=lfs -text
*.xlsx  filter=lfs diff=lfs merge=lfs -text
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
        printf "Error: Failed to create .gitattributes file\n" >&2
        return 1
    fi

    # Set appropriate permissions
    chmod 644 "${gitattributes_file}" || printf "Warning: Failed to set permissions for .gitattributes\n"

    # Comprehensive verification
    printf "\nInfo: Verifying .gitattributes configuration...\n"
    local line_count
    line_count=$(wc -l < "${gitattributes_file}" 2>/dev/null || printf "0")

    if [[ "${line_count}" -lt 40 ]]; then
        printf "Error: .gitattributes file appears incomplete (only %s lines)\n" "${line_count}" >&2
        return 1
    fi

    local lfs_patterns_count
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
        printf "Warning: Git LFS not available - patterns configured but LFS not functional\n"
    else
        printf "Info: Initializing Git LFS for this repository...\n"
        git lfs install 2>/dev/null || printf "Warning: LFS install failed\n"

        # Verify LFS status
        printf "Info: Checking LFS status after configuration...\n"
        if git lfs env >/dev/null 2>&1; then
            printf "Success: Git LFS is properly configured\n"
        else
            printf "Warning: Git LFS configuration may have issues\n"
        fi
    fi

    # Commit the .gitattributes file
    git add ".gitattributes"
    git commit -m "Add/update comprehensive Git LFS configuration"

    printf "\nInfo: Enhanced .gitattributes creation completed successfully\n"
    printf "Info: File location: %s\n" "${gitattributes_file}"
    printf "Info: Total LFS patterns: %s\n" "${lfs_patterns_count}"

    return 0
}

Function_Remove_Unwished_Files() {
    printf "%s\n" "\nInfo: Remove Unwished Files"
    printf "%s\n" "Info: Currently, files with these extensions are considered temporary files:"
    printf "%s\n" "Info: thumbs.db, .bak, ~, .tmp, .temp, .DS_Store, .crdownload, .part, .cache, .dmp, .download, .partial,"
    printf "%s\n" "Info: .swp, .log, .old, .$$$, .wbk, .xlk, .~lock, .lck, .err, .chk, .sik, .crash, .temp$, .bup, .save"
    printf "%s\n" "Warning: Some of these files may be important for recovery or debugging."
    printf "%s\n\n" "Info: Always ensure you have backups before performing any mass deletion of files."

    printf "%s\n" "Info: remove .DS_Store (macOS desktop services store)"
    find "." -name ".DS_Store" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove thumbs.db and Thumbs.db (Windows thumbnail cache)"
    find "." -name "thumbs.db" -exec rm -rf {} \; || true
    find "." -name "Thumbs.db" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .crdownload (Chrome download temp files)"
    find "." -name ".crdownload" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .download (Generic download temp files)"
    find "." -name ".download" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .partial (Firefox/Mozilla partial download files)"
    find "." -name ".partial" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .cache (Generic cache files)"
    find "." -name ".cache" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .dmp (Memory dump files)"
    find "." -name ".dmp" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .tmp and .temp (Generic temporary files)"
    find "." -name ".tmp" -exec rm -rf {} \; || true
    find "." -name ".temp" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .bak (Generic backup files)"
    find "." -name ".bak" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .backup (Generic backup files)"
    find "." -name ".backup" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .log (Log files, use with caution)"
    find "." -name ".log" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .swp (Vim swap files)"
    find "." -name "*.swp" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .old (Old version files)"
    find "." -name "*.old" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .$$$ (Temporary files used by some programs)"
    find "." -name "*.$$$" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .wbk (Word backup files)"
    find "." -name "*.wbk" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .xlk (Excel backup files)"
    find "." -name "*.xlk" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .~lock (LibreOffice lock files)"
    find "." -name ".~lock*" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .lck (Generic lock files)"
    find "." -name "*.lck" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .err (Error log files)"
    find "." -name "*.err" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .chk (Checkpoint files)"
    find "." -name "*.chk" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .sik (Backup files used by some Adobe products)"
    find "." -name "*.sik" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .crash (Crash dump files)"
    find "." -name "*.crash" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .temp$ (Another variant of temp files)"
    find "." -name "*.temp$" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .bup (Backup files)"
    find "." -name "*.bup" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .save (Saved versions of files)"
    find "." -name "*.save" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .DocumentRevisions-V100 (macOS Files)"
    find "." -name ".DocumentRevisions-V100" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .fseventsd (macOS Files)"
    find "." -name ".fseventsd" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .Spotlight-V100 (macOS Files)"
    find "." -name ".Spotlight-V100" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .Trashes (macOS Files)"
    find "." -name ".Trashes" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .DocumentRevisions-V100 (macOS Files)"
    find "." -name ".DocumentRevisions-V100" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .TemporaryItems (macOS Files)"
    find "." -name ".TemporaryItems" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .VolumeIcon.icns (macOS Files)"
    find "." -name ".VolumeIcon.icns" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .com.apple.timemachine.donotpresent (macOS Files)"
    find "." -name ".com.apple.timemachine.donotpresent" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .AppleDouble (macOS Files)"
    find "." -name ".AppleDouble" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .LSOverride (macOS Files)"
    find "." -name ".LSOverride" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove ._ (macOS Files)"
    find "." -name "._" -exec rm -rf {} \; || true
    find . -name ".TemporaryItems" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .VolumeIcon.icns (macOS Files)"
    find "." -name ".VolumeIcon.icns" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .com.apple.timemachine.donotpresent (macOS Files)"
    find "." -name ".com.apple.timemachine.donotpresent" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .AppleDouble (macOS Files)"
    find "." -name ".AppleDouble" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove .LSOverride (macOS Files)"
    find "." -name ".LSOverride" -exec rm -rf {} \; || true
    printf "%s\n" "Info: remove ._ (macOS Files)"
    find "." -name "._" -exec rm -rf {} \; || true

    printf "\nInfo: Removal process completed. Please review any error messages carefully.\n"

    # Success case
    return 0
}

# Helper function to create checksums
create_checksum() {
    local file="${1}"
    sha512sum "${file}" | awk '{print $1}' > "${file}.sha3-512"

    # Success case
    return 0
}

Function_Create_Checksums_for_Scripts() {
    printf "%s\n" "Info: Create checksums files"
    printf "%s\n" "Warning: Some of these files may be important for verification or integrity checks."
    printf "%s\n" "Info: Always ensure you have backups before performing any mass deletion of files."
    printf "%s\n\n" ""

    # Remove .md5 files
    printf "%s\n" "Info: remove .md5 (MD5 hash files)"
    find "." -name "*.md5" -print0 | xargs -0 rm -rf || true

    # Remove .sha-3-512 files
    printf "%s\n" "Info: remove .sha-3-512 (SHA-3 512-bit hash files)"
    find "." -name "*.sha-3-512" -print0 | xargs -0 rm -rf || true

    # Remove .sha3-512 files
    printf "%s\n" "Info: remove .sha3-512 (SHA-3 512-bit hash files)"
    find "." -name "*.sha3-512" -print0 | xargs -0 rm -rf || true

    # Remove .sha512 files
    printf "%s\n" "Info: remove .sha512 (SHA-512 hash files)"
    find "." -name "*.sha512" -print0 | xargs -0 rm -rf || true

    # Remove .sha1 files
    printf "%s\n" "Info: remove .sha1 (SHA-1 hash files)"
    find "." -name "*.sha1" -print0 | xargs -0 rm -rf || true

    # Remove .sha256 files
    printf "%s\n" "Info: remove .sha256 (SHA-256 hash files)"
    find "." -name "*.sha256" -print0 | xargs -0 rm -rf || true

    # Remove .twoxhash files
    printf "%s\n" "Info: remove .twoxhash (TwoX hash files)"
    find "." -name "*.twoxhash" -print0 | xargs -0 rm -rf || true

    # Remove .k12 files
    printf "%s\n" "Info: remove .k12 (KangarooTwelve hash files)"
    find "." -name "*.k12" -print0 | xargs -0 rm -rf || true

    # Remove .blake2 files
    printf "%s\n" "Info: remove .blake2 (BLAKE2 hash files)"
    find "." -name "*.blake2" -print0 | xargs -0 rm -rf || true

    # Remove .blake2b files
    printf "%s\n" "Info: remove .blake2 (BLAKE2 hash files)"
    find "." -name "*.blake2b" -print0 | xargs -0 rm -rf || true

    # Remove .blake3 files
    printf "%s\n" "Info: remove .blake3 (BLAKE3 hash files)"
    find "." -name "*.blake3" -print0 | xargs -0 rm -rf || true

    # Remove .crc32 files
    printf "%s\n" "Info: remove .crc32 (CRC32 checksum files)"
    find "." -name "*.crc32" -print0 | xargs -0 rm -rf || true

    # Create SHA-3 512 checksums for .sh and .cfg files
    if command -v "parallel" >/dev/null 2>&1; then
        printf "%s\n" "Info: Using GNU Parallel for parallel processing"
        export -f create_checksum
        export PARALLEL_SHELL="/bin/bash"
        find "${DESTINATION}" -type f \( -name "*.sh" -o -name "*.cfg" \) -print0 |
            parallel -0 --will-cite -j+0 create_checksum
    else
        printf "%s\n" "Info: GNU Parallel not found, using xargs"
        find "${DESTINATION}" -type f \( -name "*.sh" -o -name "*.cfg" \) -print0 |
            xargs -0 -n 1 sh -c "sha512sum \"\$1\" | awk '{print \$1}' | tee \"\$1.sha3-512\"" _
    fi

    # Success case
    return 0
}

Function_Create_Checksums_for_Markdown() {
    printf "%s\n" "Info: Create checksums files"
    printf "%s\n" "${DESTINATION}"

    if command -v "parallel" >/dev/null 2>&1; then
        printf "%s\n" "Info: Using GNU Parallel for parallel processing"
        export -f create_checksum
        export PARALLEL_SHELL="/bin/bash"
        find "${DESTINATION}" -type f -name "*.md" -print0 |
            parallel -0 --will-cite -j+0 create_checksum
    else
        printf "%s\n" "Info: GNU Parallel not found, using xargs"
        find "${DESTINATION}" -type f -name "*.md" -print0 |
            xargs -0 -n 1 sh -c "sha512sum \"\$1\" | awk '{print \$1}' | tee \"\$1.sha3-512\"" _
    fi

    # Success case
    return 0
}

Function_Create_Checksums_for_reStructuredText() {
    printf "%s\n" "Info: Create checksums files"
    printf "%s\n" "${DESTINATION}"

    if command -v "parallel" >/dev/null 2>&1; then
        printf "%s\n" "Info: Using GNU Parallel for parallel processing"
        export -f create_checksum
        export PARALLEL_SHELL="/bin/bash"
        find "${DESTINATION}" -type f -name "*.rst" -print0 |
            parallel -0 --will-cite -j+0 create_checksum
    else
        printf "%s\n" "Info: GNU Parallel not found, using xargs"
        find "${DESTINATION}" -type f -name "*.rst" -print0 |
            xargs -0 -n 1 sh -c "sha512sum \"\$1\" | awk '{print \$1}' | tee \"\$1.sha3-512\"" _
    fi

    # Success case
    return 0
}

create_sbom() {
    local SBOM_CREATE="${1}" # Accept the script path as a parameter

    # Check if the script exists before executing
    if [ -f "${SBOM_CREATE}" ]; then
        printf "Info: Executing create_sbom_and_check_for_vulnerabilities.sh...\n"

        # Execute the script
        if ! bash "${SBOM_CREATE}" "${EXECUTIONPATH}"; then
            printf "Error: Failed to execute create_sbom_and_check_for_vulnerabilities.sh\n"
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
            printf "Warning: sbom.json does not exist in the destination directory: %s\n" "${DESTINATION}"
            return 1
        fi
    else
        printf "Error: create_sbom_and_check_for_vulnerabilities.sh does not exist at %s.\n" "${SBOM_CREATE}"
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
            printf "Error: Failed to change to directory %s\n" "${SCRIPT_PATH}" >&2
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
                printf "Error: Failed to remove some files\n" >&2
                cd "${original_dir}" || true  # Attempt to return to original directory
                return 1
            fi
        else
            printf "Info: No files matching sbom_scan_results_*.txt found\n"
        fi

        # Return to original directory
        if ! cd "${original_dir}"; then
            printf "Error: Failed to return to original directory %s\n" "${original_dir}" >&2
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
        printf "Error: Failed to change to directory %s\n" "${SCRIPT_PATH}" >&2
        return 1
    fi
    printf "Info: Changed to directory: %s\n" "${SCRIPT_PATH}"

    # Check for SBOM file existence
    if [[ ! -f "sbom.json" ]]; then
        printf "Error: sbom.json not found in %s\n" "${PWD}" >&2
        return 1
    fi

    # Create unique version with timestamp and git commit
    local version="${VERSION:-0.0.1}"
    local timestamp="$(date +"%Y%m%d-%H%M")"
    local git_hash="$(git rev-parse --short HEAD 2>/dev/null || printf "unknown")"
    local unique_version="${version}-${timestamp}-${git_hash}"

    # Clean up any existing artifact files with safe removal
    printf "Info: Cleaning up existing artifact files...\n"
<<<<<<< Updated upstream
    find . -name "artifact-*.tar.gz*" -type f -exec rm -f -v {} \; 2>/dev/null || true

    local output_file="artifact-${version}.tar.gz.spdx.json"
||||||| Stash base
    # Clean up any existing artifact files
    rm -f -v artifact-0.1.*.tar.gz.spdx.json
    rm -f -v artifact-0.1.*.tar.gz

    rm -f -v artifact-0.2.*.tar.gz.spdx.json
    rm -f -v artifact-0.2.*.tar.gz

    rm -f -v artifact-0.3.*.tar.gz.spdx.json
    rm -f -v artifact-0.3.*.tar.gz

    rm -f -v artifact-0.4.*.tar.gz.spdx.json
    rm -f -v artifact-0.4.*.tar.gz

    rm -f -v artifact-0.5.*.tar.gz.spdx.json
    rm -f -v artifact-0.5.*.tar.gz

    rm -f -v artifact-0.6.*.tar.gz.spdx.json
    rm -f -v artifact-0.6.*.tar.gz

    rm -f -v artifact-0.7.*.tar.gz.spdx.json
    rm -f -v artifact-0.7.*.tar.gz

    rm -f -v artifact-0.8.*.tar.gz.spdx.json
    rm -f -v artifact-0.8.*.tar.gz

    rm -f -v artifact-0.9.*.tar.gz.spdx.json
    rm -f -v artifact-0.9.*.tar.gz

    rm -f -v artifact-0.10.*.tar.gz.spdx.json
    rm -f -v artifact-0.10.*.tar.gz

    local output_file="artifact-${version}.tar.gz.spdx.json"
=======
    find . -name "artifact-*.tar.gz*" -type f -mtime +7 -exec rm -f -v {} \; 2>/dev/null || true
    
    # Keep only the 5 most recent artifacts
    ls -t artifact-*.tar.gz 2>/dev/null | tail -n +6 | xargs rm -f -v 2>/dev/null || true

    local output_file="artifact-${unique_version}.tar.gz"
>>>>>>> Stashed changes
    readonly output_file
<<<<<<< Updated upstream
    printf "Info: output_file: %s\n" "${output_file}"
||||||| Stash base
    printf "Info: output_file: %s\n" "${output_file}"


=======
    printf "Info: Creating unique artifact: %s\n" "${output_file}"
>>>>>>> Stashed changes

    # Create archive with verification
    if ! tar -czf "${output_file}" "sbom.json"; then
        printf "Error: Failed to create archive %s\n" "${output_file}" >&2
        return 1
    fi

    # Verify result file
    if [[ ! -f "${output_file}" ]]; then
        printf "Error: Output file %s not created\n" "${output_file}" >&2
        return 1
    fi

    # Verify file integrity
    if ! tar -tzf "${output_file}" >/dev/null 2>&1; then
        printf "Error: Created archive %s is corrupt\n" "${output_file}" >&2
        return 1
    fi

    printf "Info: Created unique artifact %s (%s)\n" "${output_file}" "$(du -h "${output_file}" | cut -f1)"

    # Create a symlink to the latest version for easy access
    ln -sf "${output_file}" "artifact-latest.tar.gz" || printf "Warning: Could not create symlink\n"

<<<<<<< Updated upstream
    cp -f -p -v "${output_file}" "${OUTPUT_FILE_CLEAN_NAME}"

    # Verify output file
    if [[ ! -f "${SCRIPT_PATH}/${OUTPUT_FILE_CLEAN_NAME}" ]]; then
        printf "Error: Output file not copied\n" >&2
        return 1
    fi

    if [[ ! -r "${SCRIPT_PATH}/${OUTPUT_FILE_CLEAN_NAME}" ]]; then
        printf "Error: Output file is not readable\n" >&2
        return 1
    fi

    # Safe commit for package file
    safe_git_commit "${OUTPUT_FILE_CLEAN_NAME}" "Updated ${OUTPUT_FILE_CLEAN_NAME}"
||||||| Stash base
    cp -f -p -v "${output_file}" "${OUTPUT_FILE_CLEAN_NAME}"

    # Verify output file
    if [[ ! -f "${SCRIPT_PATH}/${OUTPUT_FILE_CLEAN_NAME}" ]]; then
        printf "Error: Output file not copied\n" >&2
        return 1
    fi

    if [[ ! -r "${SCRIPT_PATH}/${OUTPUT_FILE_CLEAN_NAME}" ]]; then
        printf "Error: Output file is not readable\n" >&2
        return 1
    fi

    git add "${OUTPUT_FILE_CLEAN_NAME}"
    git commit -m "Updated ${OUTPUT_FILE_CLEAN_NAME}"
=======
    # Safe commit for package file
    safe_git_commit "${output_file}" "Add timestamped artifact ${unique_version}"
>>>>>>> Stashed changes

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
            printf "Warning: Podman installed but cannot connect. Trying Docker...\n"
        fi
    fi

    # If Podman not usable, try Docker
    if [[ -z "${container_engine}" ]] && command -v "docker" >/dev/null 2>&1; then
        if docker info >/dev/null 2>&1; then
            container_engine="docker"
            printf "Info: Using container engine: %s\n" "${container_engine}"
        else
            printf "Warning: Docker installed but cannot connect. Skipping Hadolint analysis.\n"
        fi
    fi

    if [[ -z "${container_engine}" ]]; then
        printf "Warning: Neither Podman nor Docker is available or connectable. Skipping Hadolint analysis.\n"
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
            if ! "${container_engine}" run --rm -i hadolint/hadolint hadolint --no-fail --no-color --verbose --format tty - < "${file}"; then
                printf "Warning: Hadolint failed for %s (TTY output)\n" "${file}"
            fi
        done
    } > "${txt_file}" || true

    # JSON output (all Dockerfiles in one report)
    if ! "${container_engine}" run --rm -i hadolint/hadolint hadolint --no-fail --no-color --verbose --format json "${dockerfiles[@]}" \
        > "${json_file}" 2>/dev/null; then
        printf "Warning: Hadolint failed to generate JSON report.\n"
    fi

    # SARIF output (all Dockerfiles in one report)
    if ! "${container_engine}" run --rm -i hadolint/hadolint hadolint --no-fail --no-color --verbose --format sarif "${dockerfiles[@]}" \
        > "${sarif_file}" 2>/dev/null; then
        printf "Warning: Hadolint failed to generate SARIF report.\n"
    fi

    printf "Info: Hadolint reports generated (if any):\n"
    printf "  - TTY:   %s\n" "${txt_file}"
    printf "  - JSON:  %s\n" "${json_file}"
    printf "  - SARIF: %s\n" "${sarif_file}"

    # Safe commits for generated files
    safe_git_commit "${sarif_file}" "Created Hadolint SARIF report"
    safe_git_commit "${txt_file}" "Created Hadolint text report"
    safe_git_commit "${json_file}" "Created Hadolint JSON report"

    # Always proceed, never exit nonzero
    return 0
}

# Additional fixes for Function_Modify_Structure_Ansible
Function_Modify_Structure_Ansible() {
    printf "Info: Starting to modify structure_ansible.txt ...\n"

    # Define the file path
    file="${SCRIPT_PATH}/tools/ansible/structure_ansible.txt"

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
        printf "Warning: File not found: %s\n" "${file}"
        return 1
    fi

    # Safe commit for structure file
    safe_git_commit "${file}" "Updated/created structure_ansible.txt"

    # Always proceed, never exit nonzero
    return 0
}
    
hadolint_lint_and_report

# Run security analysis using OpenSSF Scorecard
run_scorecard() {
    # Configuration
    local SCORECARD_FILE="scorecard.md"
    local MIN_SCORECARD_VERSION="4.0.0"  # Minimum required scorecard version
    local FORMATS=("default" "json" "probe")

    printf "\nInfo: === Starting Security Scorecard Analysis ===\n\n"
    printf "Info: Output will be saved to: %s\n" "${SCORECARD_FILE}"

    # Verify scorecard installation and version
    if ! command -v "scorecard" >/dev/null 2>&1; then
        printf "Error: scorecard command not found in PATH\n" >&2
        printf "Info: Please install OpenSSF Scorecard: https://github.com/ossf/scorecard#installation\n" >&2
        return 1
    fi

    # Check scorecard version
    local current_version
    current_version=$(scorecard --version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' || printf "0.0.0\n")
    printf "Info: Found scorecard version %s (minimum required: %s)\n" "${current_version}" "${MIN_SCORECARD_VERSION}"

    # Verify directory change
    if ! cd "${SCRIPT_PATH:?Error: SCRIPT_PATH not set}"; then
        printf "Error: Failed to change directory to %s\n" "${SCRIPT_PATH}" >&2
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
        printf "Error: Scorecard failed. Check Dockerfile syntax, especially for unpinned dependencies and formatting errors.\n"
        exit 1
    fi

    # Optional: Generate JSON for automation
    printf "\nInfo: === Generating JSON Data ===\n"
    scorecard --format json --local . --show-details --output "${SCRIPT_PATH}/documentation/scorecard/scorecard.json" || {
        printf "Warning: JSON report generation failed (non-critical)\n" >&2;
    }

    # Display results in console (summary view)
    printf "\nInfo: === Console Output (Summary) ===\n"
    scorecard --format default --local . || {
        printf "Error: Failed to display summary\n" >&2;
        # Don't return error here as we already have the detailed report
    }

    # Verify output file
    if [[ ! -f "${SCORECARD_FILE}" ]]; then
        printf "Error: Output file scorecard not created\n" >&2
        return 1
    fi

    if [[ ! -r "${SCORECARD_FILE}" ]]; then
        printf "Error: Output file scorecard is not readable\n" >&2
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
        printf "Error: Output file scorecard not copied\n" >&2
        return 1
    fi

    if [[ ! -r "${SCRIPT_PATH}/documentation/scorecard/${SCORECARD_FILE}" ]]; then
        printf "Error: Output file scorecard is not readable\n" >&2
        return 1
    fi

    printf "Info: Scorecard operations completed\n"

    # Success case
    return 0
}

# ============================================================================
# MAIN SCRIPT EXECUTION WITH LFS INTEGRATION AND ALL FIXES APPLIED
# ============================================================================

cd "${DESTINATION}" || exit
printf "Info: Changed to the desired Directory: %s\n" "${DESTINATION}"

# Print a message indicating that a read-only array of required files is being defined
printf "Info: Defining a read-only array of required files:\n"

# Define a read-only array of required files
declare -r required_files=(
    "git_credential.sh"
    "git_config.sh"
)

# Check if the destination directory exists
if [ -d "${DESTINATION}/tools" ]; then
    # Loop through the array and copy the files
    for file in "${required_files[@]}"; do
        cp -f -p -v "/${HOMEDIR}/${USERSCRIPT}/repos/scripts/${file}" "${DESTINATION}/tools" || true
    done
else
    printf "Error: Directory %s/tools does not exist. Skipping file copy.\n" "${DESTINATION}"
fi

git --no-pager config --list
# Check if the git_credential.sh script exists before executing
if [ -f "${DESTINATION}tools/git_credential.sh" ]; then
    printf "Info: Executing git_credential.sh...\n"
    "${DESTINATION}tools/git_credential.sh" || true
else
    printf "Error: git_credential.sh does not exist at %s.\n" "${DESTINATION}tools/git_credential.sh"
fi

# Check if the git_config.sh script exists before executing
if [ -f "${DESTINATION}tools/git_config.sh" ]; then
    printf "Info: Executing git_config.sh...\n"
    "${DESTINATION}tools/git_config.sh" || true
else
    printf "Error: git_config.sh does not exist at %s.\n" "${DESTINATION}tools/git_config.sh"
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

    if [[ "${health_score}" -ge 3 ]]; then
        printf "Info: ✅ Git LFS is healthy enough to proceed\n"
        return 0
    else
        printf "Warning: ⚠️  Git LFS needs attention but continuing...\n"
        return 1
    fi
}

printf "Info: Want to change to the desired Directory: %s\n" "${SCRIPT_PATH}"
cd "${SCRIPT_PATH}" || exit
printf "Info: Changed to the desired Directory: %s\n" "${SCRIPT_PATH}"

# Run the health check
check_lfs_health

# Enhanced Git Pull with LFS support and all fixes applied
Function_Git_Pull_Repos

# LFS Integration Check after pull
printf "Info: Performing LFS integration check after pull...\n"
Function_Git_LFS_Integration_Check || printf "Warning: LFS integration issues detected but continuing...\n"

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
    read -r lfs_size_mb lfs_size_bytes <<< "${storage_info}"
    
    # Display status with validated values
    printf "Info: LFS Status - %s files, %s MB total\n" "${lfs_files_count}" "${lfs_size_mb:-0.0}"

    # Check for missing objects using safe counting
    local missing_count
    missing_count=$(git lfs ls-files 2>/dev/null | grep -c " -" 2>/dev/null || printf "0")
    
    # Validate missing count and report if needed
    if [[ "$missing_count" =~ ^[0-9]+$ ]] && [[ "${missing_count}" -gt 0 ]]; then
        printf "Warning: %s LFS objects are missing locally\n" "${missing_count}"
    fi
}

# Run LFS monitoring
monitor_lfs_usage

if [ -d "${SCRIPT_PATH}/.vagrant" ]; then
  printf "Warning: Removing directory: %s\n" "${SCRIPT_PATH}/.vagrant"
  rm -f -r -v "${SCRIPT_PATH}/.vagrant"
fi

if [ -d "${SCRIPT_PATH}/.ansible" ]; then
  printf "Warning: Removing directory: %s\n" "${SCRIPT_PATH}/.ansible"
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

Function_Create_Default_Files_for_Repos
Function_Remove_Unwished_Files
Function_Create_Checksums_for_Scripts
Function_Create_Checksums_for_Markdown
Function_Create_Checksums_for_reStructuredText
Function_Create_Default_Information_for_Repos
git repack -a -d -f --depth=250 --window=250

run_scorecard

# Define the path to the SBOM creation script
SBOM_CREATE="/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_public_sbom_creation_vulnerabilties_scan_with_bash/create_sbom_and_check_for_vulnerabilities.sh"
printf "Info: Current SBOM_CREATE: %s\n" "${SBOM_CREATE}"

clean_scan_results

# Call the function with the script path as an argument
create_sbom "${SBOM_CREATE}"

# Capture the return status
status="${?}"

# Optionally, you can handle the return status here
if [ "${status}" -eq 0 ]; then
    printf "Info: SBOM creation was successful.\n"
else
    printf "Error: SBOM creation failed.\n"
fi

package_sbom

# Enhanced .gitattributes creation with LFS verification
Function_Create_Git_Attributes

# Enhanced Git Push with comprehensive LFS verification
Function_Git_Push_Repos

cleanup

script_name1="$(basename "${0}")"
printf "\nInfo: script_name1: %s\n" "${script_name1}"
script_path1="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd -P)"
printf "Info: script_path1: %s\n" "${script_path1}"
script_path_with_name="${script_path1}/${script_name1}"
printf "Info: Script path with name: %s\n" "${script_path_with_name}"
exit 0
