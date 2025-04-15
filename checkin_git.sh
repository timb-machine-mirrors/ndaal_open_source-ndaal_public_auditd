#!/usr/bin/env bash
# Author: Pierre Gronau <Pierre.Gronau@ndaal.eu>
# Copyright 2025
# License: All content is licensed under the terms of the <Apache 2.0>
# Developed on: Debian 12.9x; macOS Sequoia x86 architecture
# Tested on: Debian 12.9x; macOS Sequoia x86 architecture
#
set -o errexit
set -o errtrace
set -o nounset
set -o pipefail
# set -o xtrace

# nosemgrep: ifs-tampering
IFS=$'\n\t'

cleanup() {
    trap - SIGINT SIGTERM ERR EXIT
    printf "%b\n" "\nInfo: Cleanup is running ..."
    # Additional cleanup tasks can be added here if needed
    rm -f -v ./*.tmp
    printf "%b\n" "\nInfo: Cleanup finished ..."
}

trap cleanup SIGINT SIGTERM ERR EXIT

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
printf "Info: Home directory: %s\n" "${HOMEDIR}"

USERSCRIPT="cloud"
# Your user! In which context it SHOULD run
printf "Info: User script: %s\n" "${USERSCRIPT}"

DIRDATE="$(date +"%Y-%m-%d")"
readonly DIRDATE
printf "Info: Current date: %s\n" "${DIRDATE}"

# Define constants
VERSION="0.3.4"
readonly VERSION
printf "Info: Current VERSION: %s\n" "${VERSION}"

SCRIPT_NAME="$(basename "${0}")"
readonly SCRIPT_NAME
printf "Info: Current SCRIPT_NAME: %s\n" "${SCRIPT_NAME}"

SCRIPT_PATH="$(realpath "$(dirname "${0}")")"
readonly SCRIPT_PATH
printf "Info: Current SCRIPT_PATH: %s\n" "${SCRIPT_PATH}"

SCRIPT_PATH_WITH_NAME="${SCRIPT_PATH}/${SCRIPT_NAME}"
readonly SCRIPT_PATH_WITH_NAME
printf "Info: Current SCRIPT_PATH_WITH_NAME: %s\n" "${SCRIPT_PATH_WITH_NAME}"

DESTINATION="${SCRIPT_PATH}/"
printf "Info: Destination Directory: %s\n" "${DESTINATION}"

EXECUTIONPATH="$(realpath "$(dirname "${0}")")"
printf "Info: Current EXECUTIONPATH: %s\n" "${EXECUTIONPATH}"

# Function to check if a command is available
check_command() {
    if ! command -v "${1}" &>/dev/null; then
        printf "Error: %s is not installed or not in PATH. Please install it and try again.\n" "${1}"
        return 1
    fi

    # Success case
    return 0
}

# Check for required commands
check_command "git" || exit 1
check_command "git-lfs" || exit 1
check_command "wget" || exit 1
check_command "curl" || exit 1
check_command "tokei" || exit 1
check_command "tree" || exit 1
check_command "parallel" || return 1

create_directory() {
    local dir="${1}"
    printf "Info: Directory is %s\n" "${dir}"
    if [[ ! -d "${dir}" ]]; then
        mkdir -p -v "${dir}"
        touch "${dir}/placeholder.txt"
        printf "Info: Directory %s is created.\n" "${dir}"
        rm -f -v "${dir}/placeholder.txt"
    fi

    # Success case
    return 0
}

DIRECTORY="${DESTINATION}.build"
printf "Info: %s\n" "${DIRECTORY}"

create_directory "${DIRECTORY}"

DIRECTORY="${DESTINATION}.config"
printf "Info: %s\n" "${DIRECTORY}"

create_directory "${DIRECTORY}"

DIRECTORY="${DESTINATION}dep"
printf "Info: %s\n" "${DIRECTORY}"

create_directory "${DIRECTORY}"

DIRECTORY="${DESTINATION}documentation"
printf "Info: %s\n" "${DIRECTORY}"

create_directory "${DIRECTORY}"

DIRECTORY="${DESTINATION}example"
printf "Info: %s\n" "${DIRECTORY}"

create_directory "${DIRECTORY}"

DIRECTORY="${DESTINATION}res"
printf "Info: %s\n" "${DIRECTORY}"

create_directory "${DIRECTORY}"

DIRECTORY="${DESTINATION}test"
printf "Info: %s\n" "${DIRECTORY}"

create_directory "${DIRECTORY}"

DIRECTORY="${DESTINATION}tools"
printf "Info: %s\n" "${DIRECTORY}"

create_directory "${DIRECTORY}"

Function_Git_Pull_Repos() {
    (
        printf "Info: \n"
        printf "Info: Git Pull from Repos\n"
        printf "Info: \n"

        #git config pull.rebase false
        git pull --verbose
    )

    # Success case
    return 0
}

Function_Git_Push_Repos() {
    printf "Info: \n"
    printf "Info: Git Push to Repos\n"
    printf "Info: \n"
    git add --verbose -A || true
    git commit -m "update content" || true
    #git commit -m "update # nosemgrep: ifs-tampering" || true
    #git push origin HEAD:main || true
    git push --verbose --force || true

    # Success case
    return 0
}

Function_Modify_Structure_Ansible() {
    # Print starting message
    printf "Info: Starting to modify structure_ansible.txt ...\n"

    # Define the file path
    local file="${SCRIPT_PATH}/tools/ansible/structure_ansible.txt"

    # Check if the file exists
    if [ -f "${file}" ]; then
        printf "Info: File found: %s\n" "${file}"

        # Remove the first line
        sed -i '' '1d' "${file}" 2>/dev/null || sed -i '1d' "${file}"
        printf "Info: Removed the first line of structure_ansible.txt.\n"

        # Insert the new first line and an empty line after it (macOS and Linux compatibility)
        if [[ "$OSTYPE" == "darwin"* ]]; then
            # macOS (BSD sed)
            sed -i '' '1i\
…/tools/ansible/\
' "${file}"
        else
            # Linux (GNU sed)
            sed -i '1i …/tools/ansible/\n' "${file}"
        fi
        printf "Info: Inserted new first line and empty line into structure_ansible.txt.\n"

        # Success message
        printf "Info: Modified structure_ansible.txt successfully.\n"
    else
        printf "Warning: File not found: %s\n" "${file}"
        return 1
    fi

    # Success case
    return 0
}


Function_Create_Default_Information_for_Repos() {
    # Define variables for paths
    local STRUCTURE_FILE="${SCRIPT_PATH}/tools/ansible/structure_ansible.txt"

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
        else
            printf "Error: structure_ansible.txt does not exist.\n" >&2
            return 1
        fi
    else
        printf "Warning: Directory ${SCRIPT_PATH}/tools/ansible not found. Skipping Ansible structure.\n" >&2
    fi

    # Update structure.txt (global, not Ansible-specific)
    printf "Info: Updating structure.txt\n"
    tree -o "${SCRIPT_PATH}/structure.txt" || {
        printf "Error: Failed to generate structure.txt.\n" >&2
        return 1
    }
    cat "${SCRIPT_PATH}/structure.txt" || return 1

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

Function_Create_Default_Files_for_Repos() {
    printf "Info: Create Default Files for Repos\n"
    wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate "https://ndaal.eu/.well-known/security.txt" || true
    wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate "https://gitlab.com/ndaal_open_source/ndaal_public_git_ignore/-/raw/main/.gitignore" || true

    printf "Info: Create CODE_OF_CONDUCT Files for Repos\n"
    wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-document "CODE_OF_CONDUCT.txt" "https://www.contributor-covenant.org/version/2/1/code_of_conduct/code_of_conduct.txt"
    wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-document "CODE_OF_CONDUCT.md" "https://www.contributor-covenant.org/version/2/1/code_of_conduct/code_of_conduct.md"
    wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-document "CODE_OF_CONDUCT_DE.txt" "https://www.contributor-covenant.org/de/version/2/1/code_of_conduct/code_of_conduct.txt"
    wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-document "CODE_OF_CONDUCT_DE.md" "https://www.contributor-covenant.org/de/version/2/1/code_of_conduct/code_of_conduct.md"

    printf "Info: Create robots.txt for Repos\n"
    wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-document "robots.txt" "https://gitlab.com/vPierre/ndaal_public_robots_txt/-/raw/main/robots.txt"
    wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-document "${DESTINATION}documentation/robots.txt" "https://gitlab.com/vPierre/ndaal_public_robots_txt/-/raw/main/robots.txt"

    printf "Info: Create Vulnerability Disclosure Policy.md for Repos\n"
    wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate --output-document "Vulnerability_Disclosure_Policy.md" "https://gitlab.com/vPierre/ndaal_public_vulnerability_disclosure_policy/-/raw/main/Vulnerability_Disclosure_Policy.md?ref_type=heads"

    printf "Info: Create License Files for Repos\n"
    #wget --secure-protocol=auto --https-only --continue --verbose --tries=10 --check-certificate "https://gitlab.com/vPierre/initial_laptop_setup/-/raw/main/LICENSE" || true

    # Success case
    return 0
}

# Define the array of unwanted file extensions globally
unwanted_file_extensions=(
    "thumbs.db"
    ".bak"
    ".bak.*"
    ".backup"
    "~"
    ".tmp"
    ".temp"
    ".DS_Store"
    ".crdownload"
    ".part"
    ".cache"
    ".dmp"
    ".download"
    ".partial"
    ".swp"
    ".log"
    ".old"
    ".$$$"
    ".wbk"
    ".xlk"
    ".~lock"
    ".lck"
    ".err"
    ".chk"
    ".sik"
    ".crash"
    ".temp$"
    ".bup"
    ".save"
    ".swn"
    ".swo"
    ".DocumentRevisions-V100"
    ".fseventsd"
    ".Spotlight-V100"
    ".Trashes"
    ".TemporaryItems"
    ".VolumeIcon.icns"
    ".com.apple.timemachine.donotpresent"
    ".AppleDouble"
    ".LSOverride"
    "._"
)

Function_Remove_Unwished_Files() {
    printf "\nInfo: Remove Unwished Files\n"
    printf "Info: Currently, these file types are considered temporary:\n"
    printf "Info: %s\n" "${unwanted_file_extensions[*]}"
    printf "Warning: Some of these files may be important for recovery or debugging.\n"
    printf "Info: Always ensure you have backups before performing any mass deletion of files.\n\n"

    local total_removed=0
    for ext in "${unwanted_file_extensions[@]}"; do
        printf "Info: Removing files with extension/name: %s\n" "${ext}"
        local count=$(find . -name "*${ext}" -type f -print -delete | wc -l)
        total_removed=$((total_removed + count))
        printf "Info: Removed %d file(s) with extension/name %s\n" "${count}" "${ext}"
    done

    printf "\nInfo: Removal process completed. Total files removed: %d\n" "${total_removed}"
    printf "Info: Please review any error messages carefully.\n"

    # Success case
    return 0
}

Function_Create_Checksums_for_Scripts() {
    printf '%s\n' "Info: Create checksums files"
    printf '%s\n' "Warning: Some of these files may be important for verification or integrity checks."
    printf '%s\n' "Info: Always ensure you have backups before performing any mass deletion of files."
    printf '%s\n\n' ""

    # Remove .md5 files
    printf '%s\n' "Info: remove .md5 (MD5 hash files)"
    find . -name "*.md5" -print0 | xargs -0 rm -rf || true

    # Remove .sha-3-512 files
    printf '%s\n' "Info: remove .sha-3-512 (SHA-3 512-bit hash files)"
    find . -name "*.sha-3-512" -print0 | xargs -0 rm -rf || true

    # Remove .sha3-512 files
    printf '%s\n' "Info: remove .sha3-512 (SHA-3 512-bit hash files)"
    find . -name "*.sha3-512" -print0 | xargs -0 rm -rf || true

    # Remove .sha512 files
    printf '%s\n' "Info: remove .sha512 (SHA-512 hash files)"
    find . -name "*.sha512" -print0 | xargs -0 rm -rf || true

    # Remove .sha1 files
    printf '%s\n' "Info: remove .sha1 (SHA-1 hash files)"
    find . -name "*.sha1" -print0 | xargs -0 rm -rf || true

    # Remove .sha256 files
    printf '%s\n' "Info: remove .sha256 (SHA-256 hash files)"
    find . -name "*.sha256" -print0 | xargs -0 rm -rf || true

    # Remove .twoxhash files
    printf '%s\n' "Info: remove .twoxhash (TwoX hash files)"
    find . -name "*.twoxhash" -print0 | xargs -0 rm -rf || true

    # Remove .k12 files
    printf '%s\n' "Info: remove .k12 (KangarooTwelve hash files)"
    find . -name "*.k12" -print0 | xargs -0 rm -rf || true

    # Remove .blake2 files
    printf '%s\n' "Info: remove .blake2 (BLAKE2 hash files)"
    find . -name "*.blake2" -print0 | xargs -0 rm -rf || true

    # Remove .blake3 files
    printf '%s\n' "Info: remove .blake3 (BLAKE3 hash files)"
    find . -name "*.blake3" -print0 | xargs -0 rm -rf || true

    # Remove .crc32 files
    printf '%s\n' "Info: remove .crc32 (CRC32 checksum files)"
    find . -name "*.crc32" -print0 | xargs -0 rm -rf || true

    # Create SHA-3 512 checksums for .sh files
    #find "${DESTINATION}" -type f -name "*.sh" -print0 |
    #    xargs -0 -n 1 sh -c "sha512sum \"\$1\" | awk '{print \$1}' | tee \"\$1.sha3-512\"" _

    printf "Info: Creating checksums for script files\n"
    
    # Check if parallel exists and is executable
    if command -v "parallel" >/dev/null 2>&1; then
        printf "Info: Using GNU Parallel for faster processing\n"
        
        # Using parallel with proper argument handling
        find "${DESTINATION}" -type f -name "*.sh" -print0 | \
            parallel -0 --will-cite "sha512sum {} | awk '{print \$1}' | tee \"\$1.sha3-512\"" _
    else
        printf "Info: Using standard sequential processing\n"
        # Original xargs implementation as fallback
        find "${DESTINATION}" -type f -name "*.sh" -print0 | \
            xargs -0 -n 1 sh -c 'sha512sum "$1" | awk "{print \$1}" > "$1.sha3-512"' _
    fi

    # Check if any checksums were created
    if ! find "${DESTINATION}" -name "*.sha3-512" -type f -print0 | grep -q .; then
        printf "Warning: No checksum files were created\n"
        return 1
    fi

    printf "Info: Checksum creation completed successfully\n"

    # Success case
    return 0
}

Function_Create_Checksums_for_Markdown() {
    printf "Info: Create checksums files \n"
    printf "%s\n" "${DESTINATION}"

    find "${DESTINATION}" -type f -name "*.md" -print0 |
        xargs -0 -n 1 sh -c "sha512sum \"\$1\" | awk '{print \$1}' | tee \"\$1.sha3-512\"" _

    # Success case
    return 0
}

Function_Create_Checksums_for_reStructuredText() {
    printf "Info: Create checksums files \n"
    printf "%s\n" "${DESTINATION}"

    find "${DESTINATION}" -type f -name "*.rst" -print0 |
        xargs -0 -n 1 sh -c "sha512sum \"\$1\" | awk '{print \$1}' | tee \"\$1.sha3-512\"" _

    # Success case
    return 0
}

create_sbom() {
    local SBOM_CREATE="${1}" # Accept the script path as a parameter

    # Check if the script exists before executing
    if [ -f "${SBOM_CREATE}" ]; then
        printf "Info: Executing create_sbom_and_check_for_vulnerabilties.sh...\n"

        # Execute the script
        if ! bash "${SBOM_CREATE}" "${EXECUTIONPATH}"; then
            printf "Error: Failed to execute create_sbom_and_check_for_vulnerabilties.sh\n"
            return 1
        fi

        # Print the destination directory
        printf "Info: Destination Directory: %s\n" "${DESTINATION}"

        # Check if sbom.json exists in the DESTINATION directory
        if [ -f "${DESTINATION}/sbom.json" ]; then
            printf "Info: sbom.json exists in the destination directory: %s\n" "${DESTINATION}"
            return 0
        else
            printf "Warning: sbom.json does not exist in the destination directory: %s\n" "${DESTINATION}"
            return 1
        fi
    else
        printf "Error: create_sbom_and_check_for_vulnerabilties.sh does not exist at %s.\n" "${SBOM_CREATE}"
        return 1
    fi
}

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

Function_Git_Pull_Repos
Function_Create_Default_Files_for_Repos
Function_Remove_Unwished_Files
Function_Create_Checksums_for_Markdown
Function_Create_Checksums_for_reStructuredText
Function_Create_Checksums_for_Scripts
git repack -a -d -f --depth=250 --window=250

# Define the path to the SBOM creation script
SBOM_CREATE="/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_public_eicar_test_files/create_sbom_and_check_for_vulnerabilties.sh"
printf "Info: Current SBOM_CREATE: %s\n" "${SBOM_CREATE}"

# Call the function with the script path as an argument
#create_sbom "${SBOM_CREATE}"

# Capture the return status
status="${?}"

# Optionally, you can handle the return status here
if [ "${status}" -eq 0 ]; then
    printf "Info: SBOM creation was successful.\n"
else
    printf "Error: SBOM creation failed.\n"
fi

Function_Create_Default_Information_for_Repos
Function_Git_Push_Repos

cleanup

script_name1="$(basename "${0}")"
printf "\nInfo: script_name1: %s\n" "${script_name1}"
script_path1="$(realpath "$(dirname "${0}")")"
printf "Info: script_path1: %s\n" "${script_path1}"
script_path_with_name="${script_path1}/${script_name1}"
printf "Info: Script path with name: %s\n" "${script_path_with_name}"
printf "Info: Script finished\n"
exit 0
