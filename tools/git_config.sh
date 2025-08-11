#!/usr/bin/env bash
# Author: Pierre Gronau <Pierre.Gronau@ndaal.eu>
# Copyright 2024, 2025
# License: All content is licensed under the terms of the <MIT License>
# Developed on: Debian 12.x; macOS Sequoia x86 architecture
# Tested on: Debian 12.x; macOS Sequoia x86 architecture
#
# Exit on error. Append "|| true" if you expect an error.
set -o errexit
# This is equivalent to set -e. It causes the script to exit
# immediately if any command exits with a non-zero status.
#
# Exit on error inside any functions or subshells.
set -o errtrace
# This setting ensures that the ERR trap is inherited by shell functions,
# command substitutions, and commands executed in a subshell environment.
#
# Do not allow use of undefined vars. Use ${VAR:-} to use an undefined VAR
set -o nounset
# This is equivalent to set -u. It treats unset variables as
# an error when substituting.
#
# Catch the error in case mysqldump fails (but gzip succeeds) in `mysqldump |gzip`
# https://vaneyckt.io/posts/safer_bash
set -o pipefail
# This setting causes a pipeline to return the exit status of the last command
# in the pipe that returned a non-zero status.
#
# Turn on traces, useful while debugging but commented out by default
# set -o xtrace

# Set $IFS to only newline and tab.
#
# http://www.dwheeler.com/essays/filenames-in-shell.html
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

# Enhanced error trapping function with more context
# shellcheck disable=SC2317
error_handler() {
	local line_number
        line_number="${1}"
	local error_code
        error_code="${2}"
	local last_command
        last_command="${BASH_COMMAND}"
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
		if (("${error_code}" >= 128)); then
			signal_number=$(("${error_code}" - 128))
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

	# Call cleanup function on error
	cleanup

	# Success case
	return 0
}

# Set the error trap
trap 'error_handler "${LINENO}" "${?}" "${BASH_COMMAND}"' ERR

cleanup() {
    printf "%b\n" "\nInfo: Cleanup is running ...\n"
    # Additional cleanup tasks can be added here if needed
    rm -f -v ./*.tmp 2>/dev/null || true
    printf "%b\n" "\nInfo: Cleanup finished ...\n"

    # Success case
    return 0
}

trap cleanup SIGINT SIGTERM SIGHUP EXIT

# Remove any existing Git configuration lock files
printf "Info: Removing any existing Git configuration lock files...\n"
rm -f -v "${HOME}/.gitconfig.lock"

# Function to safely set git config with error handling
set_git_config() {
	local config_key
        config_key="${1}"
	local config_value
        config_value="${2}"
	local scope
        scope="${3:-global}"

	printf "Setting: git config --%s %s %s\n" "${scope}" "${config_key}" "${config_value}"

	# Remove any existing lock files before attempting to set config
	if [[ "${scope}" == "global" ]]; then
		rm -f -v "${HOME}/.gitconfig.lock" 2>/dev/null || true
	fi

	# Attempt to set the configuration
	if ! git config "--${scope}" "${config_key}" "${config_value}"; then
		printf "Warning: Failed to set %s = %s\n" "${config_key}" "${config_value}"
		return 1
	fi
}

# Display current configuration
printf "\nInfo: Displaying current Git configuration...\n"
git --no-pager config --list || true
git --no-pager config --list --show-origin || true

printf "\nConfiguring Git settings...\n"

# Core settings (FIXED: correct key names)
set_git_config "core.packedGitLimit" "512m"
set_git_config "core.packedGitWindowSize" "512m"
set_git_config "core.compression" "0"

# Pack settings
set_git_config "pack.windowMemory" "2047m"
set_git_config "pack.packSizeLimit" "2047m"
set_git_config "pack.deltaCacheSize" "2047m"

# HTTP/HTTPS settings
set_git_config "http.sslVersion" "tlsv1.2"
set_git_config "http.sslVerify" "false"
set_git_config "http.maxRequestBuffer" "100m"
set_git_config "http.postBuffer" "500m"
set_git_config "http.version" "HTTP/2"
set_git_config "https.sslVerify" "false"

# Transfer settings
set_git_config "transfer.fsckObjects" "true"
set_git_config "transfer.threads" "0"

# Merge settings
set_git_config "merge.renameLimit" "62016"
set_git_config "merge.verifySignatures" "false"
set_git_config "merge.conflictStyle" "zdiff3"

# Branch settings
set_git_config "branch.autoSetupRebase" "always"
set_git_config "branch.sort" "committerdate"
# https://medium.com/@anjusha.khandavalli/auto-setup-remote-branch-with-push-autosetupremote-892ddd7644
set_git_config "push.autoSetupRemote" "true"

# Rebase settings
set_git_config "rebase.autoSquash" "true"
set_git_config "rebase.autoStash" "true"

# Commit and diff settings
set_git_config "commit.verbose" "true"
set_git_config "diff.colorMoved" "true"
set_git_config "diff.algorithm" "histogram"

# Grep settings
set_git_config "grep.patternType" "perl"

# Experimental features
set_git_config "feature.experimental" "true"

# Sparse checkout (repository-specific)
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
	printf "Info: Configuring sparse checkout for current repository...\n"
	set_git_config "core.sparseCheckout" "true" "local"
fi

# Git LFS
git config --global lfs.locksverify true

cleanup

script_name1="$(basename "${0}")"
printf "\nInfo: script_name1: %s\n" "${script_name1}"
script_path1="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd -P)"
printf "Info: script_path1: %s\n" "${script_path1}"
script_path_with_name1="${script_path1}/${script_name1}"
printf "Info: Script path with name: %s\n" "${script_path_with_name1}"
printf "Info: Script finished\n"
exit 0
