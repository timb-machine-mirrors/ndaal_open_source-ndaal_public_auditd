#!/usr/bin/env bash
# Author: Pierre Gronau <Pierre.Gronau@ndaal.eu>
# Copyright 2023, 2024
# License: All content is licensed under the terms of <the MIT License>
# Developed on: Debian 12.x; macOS Sonoma x86 architecture
# Tested on: Debian 12.x; macOS Sonoma x86 architecture
#
# Exit on error. Append "|| true" if you expect an error.
set -o errexit
# Exit on error inside any functions or subshells.
set -o errtrace
# Do not allow use of undefined vars. Use ${VAR:-} to use an undefined VAR
set -o nounset
# Catch the error in case mysqldump fails (but gzip succeeds) in `mysqldump |gzip`
# https://vaneyckt.io/posts/safer_bash_scripts_with_set_euxo_pipefail/
set -o pipefail
# Turn on traces, useful while debugging but commented out by default
# set -o xtrace
#
# Set $IFS to only newline and tab.
#
# http://www.dwheeler.com/essays/filenames-in-shell.html
IFS=$'\n\t'

trap cleanup SIGINT SIGTERM ERR EXIT

usage() {
  cat <<EOF

This Script prepares the repo for check in.

The repo is:

https://gitlab.com/ndaal_open_source/ndaal_auditd_public

EOF
  exit
}

cleanup() {
    trap - SIGINT SIGTERM ERR EXIT
    # script cleanup here
}

# Load configuration from deployment.cfg
configfile="deployment.cfg"
echo "Reading configuration from: ${configfile}"

echo "Sourcing ${configfile}"
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/${configfile}"

echo "Sourcing tools/kiss-colors.sh"
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/scripts/kiss-colors.sh"

# Under Linux you use `home` under macOS `Users`
echo "Home directory: ${HOMEDIR}"

# Your user! In which context it SHOULD run
echo "User script: ${USERSCRIPT}"

DIRDATE="$(date +"%Y-%m-%d")"
readonly DIRDATE
echo "Current date: ${DIRDATE}"

DESTINATION="/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_auditd_public/"
echo "${DESTINATION}"

echo "Check if some tools are available"
command -v "git" || { echo "git not found. Please install it."; exit 1; }
command -v "wget" || { echo "wget not found. Please install it."; exit 1; }

cd "${DESTINATION}" || exit
echo "Changed to the desired directory: ${DESTINATION}"

git config --list
"/${HOMEDIR}/${USERSCRIPT}/repos/scripts/git_credential.sh"
"/${HOMEDIR}/${USERSCRIPT}/repos/scripts/git_config.sh"
git config --list

xcp -v "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_ml_infra_deploy/documentation/source/_auditd/_audit.rules/audit_best_practices.rules" "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_auditd_public/ndaal" || true
xcp -v "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_ml_infra_deploy/documentation/source/_auditd/_audit.rules/audit_best_practices.rules" "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_public_auditd/ndaal" || true

xcp -v "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_ml_infra_deploy/documentation/source/_auditd/_audit.rules/audit_best_practices.rules" "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_auditd_public/dataset" || true
xcp -v "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_ml_infra_deploy/documentation/source/_auditd/_audit.rules/audit_best_practices.rules" "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_public_auditd/dataset" || true

xcp -v "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_ml_infra_deploy/documentation/source/_auditd/_audit.rules/audit.conf" "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_auditd_public/ndaal" || true
xcp -v "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_ml_infra_deploy/documentation/source/_auditd/_audit.rules/audit.conf" "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_public_auditd/ndaal" || true

xcp -v "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_ml_infra_deploy/documentation/source/_auditd/_audit.rules/audit.conf" "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_auditd_public/dataset" || true
xcp -v "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_ml_infra_deploy/documentation/source/_auditd/_audit.rules/audit.conf" "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_public_auditd/dataset" || true

xcp -v "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_ml_infra_deploy/documentation/source/_auditd/_audit.rules/audit.conf" "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_auditd_public/example" || true
xcp -v "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_ml_infra_deploy/documentation/source/_auditd/_audit.rules/audit.conf" "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_public_auditd/example" || true

xcp -v "/${HOMEDIR}/${USERSCRIPT}/repos/audit-userspace/rules/"*.rules "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_auditd_public/example/" || true
xcp -v "/${HOMEDIR}/${USERSCRIPT}/repos/audit-userspace/rules/"*.rules "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_public_auditd/example/" || true

xcp -v "/${HOMEDIR}/${USERSCRIPT}/repos/audit-userspace/rules/README-rules" "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_auditd_public/example/" || true
xcp -v "/${HOMEDIR}/${USERSCRIPT}/repos/audit-userspace/rules/README-rules" "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_public_auditd/example/" || true

xcp -v  "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_public_auditd/README.md" "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_auditd_public/README.md"

xcp -v "/${HOMEDIR}/${USERSCRIPT}/repos/git_checkin_auditd.sh" "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_auditd_public/tools" || true
xcp -v "/${HOMEDIR}/${USERSCRIPT}/repos/git_checkin_auditd.sh" "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_public_auditd/tools" || true

mkdir -p -v "/${HOMEDIR}/${USERSCRIPT}/repos/repos/ndaal_ml_infra_deploy/tools"
xcp -v "/${HOMEDIR}/${USERSCRIPT}/repos/git_checkin_auditd.sh" "/${HOMEDIR}/${USERSCRIPT}/repos/repos/ndaal_ml_infra_deploy/tools" || true

xcp -v "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_ml_infra_deploy/documentation/source/_auditd/_audit.rules/audit_best_practices.rules" "/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_ml_anomaly_detection/code/roles/auditd/files/rules/audit.rule" || true

Function_Create_several_Directories () {

DIRECTORY="${DESTINATION}.build"
echo "${DIRECTORY}"

if [ ! -d "${DIRECTORY}" ]; then
    # Control will enter here if ${DESTINATION} doesn't exist.
    mkdir -p -v "${DIRECTORY}"
    touch "${DIRECTORY}/placeholder.txt"
    echo -e "${YELLOW} the directory ${DIRECTORY} is created"
fi

DIRECTORY="${DESTINATION}.config"
echo "${DIRECTORY}"

if [ ! -d "${DIRECTORY}" ]; then
    # Control will enter here if ${DESTINATION} doesn't exist.
    mkdir -p -v "${DIRECTORY}"
    touch "${DIRECTORY}/placeholder.txt"
    echo -e "${YELLOW} the directory ${DIRECTORY} is created"
fi

DIRECTORY="${DESTINATION}dep"
echo "${DIRECTORY}"

if [ ! -d "${DIRECTORY}" ]; then
    # Control will enter here if ${DESTINATION} doesn't exist.
    mkdir -p -v "${DIRECTORY}"
    touch "${DIRECTORY}/placeholder.txt"
    echo -e "${YELLOW} the directory ${DIRECTORY} is created"
fi

DIRECTORY="${DESTINATION}documentation"
echo "${DIRECTORY}"

if [ ! -d "${DIRECTORY}" ]; then
    # Control will enter here if ${DESTINATION} doesn't exist.
    mkdir -p -v "${DIRECTORY}"
    #touch "${DIRECTORY}/placeholder.txt"
    echo -e "${YELLOW} the directory ${DIRECTORY} is created"
fi

DIRECTORY="${DESTINATION}example"
echo "${DIRECTORY}"

if [ ! -d "${DIRECTORY}" ]; then
    # Control will enter here if ${DESTINATION} doesn't exist.
    mkdir -p -v "${DIRECTORY}"
    touch "${DIRECTORY}/placeholder.txt"
    echo -e "${YELLOW} the directory ${DIRECTORY} is created"
    wget --secure-protocol=auto --https-only --continue --verbose -N --tries=10 --check-certificate "https://raw.githubusercontent.com/deep-security/auditd-config/master/audit.rules" -P "${DIRECTORY}"
    rm -f -v "${DIRECTORY}/placeholder.txt"
fi

DIRECTORY="${DESTINATION}res"
echo "${DIRECTORY}"

if [ ! -d "${DIRECTORY}" ]; then
    # Control will enter here if ${DESTINATION} doesn't exist.
    mkdir -p -v "${DIRECTORY}"
    touch "${DIRECTORY}/placeholder.txt"
    echo -e "${YELLOW} the directory ${DIRECTORY} is created"
fi

DIRECTORY="${DESTINATION}test"
echo "${DIRECTORY}"

if [ ! -d "${DIRECTORY}" ]; then
    # Control will enter here if ${DESTINATION} doesn't exist.
    mkdir -p -v "${DIRECTORY}"
    touch "${DIRECTORY}/placeholder.txt"
    echo -e "${YELLOW} the directory ${DIRECTORY} is created"
fi

DIRECTORY="${DESTINATION}tools"
echo "${DIRECTORY}"

if [ ! -d "${DIRECTORY}" ]; then
    # Control will enter here if ${DESTINATION} doesn't exist.
    mkdir -p -v "${DIRECTORY}"
    touch "${DIRECTORY}/placeholder.txt"
    echo -e "${YELLOW} the directory ${DIRECTORY} is created"
fi
}

echo -e "${reset}"

Function_Git_Pull_Repos () {
    (
    echo " "
    echo "Git Pull from Repos"
    echo " "

    #git branch master || true
    #branch_name="master"
    #git branch "${branch_name}" || true
    #git checkout "${branch_name}" || true
    
    #git config pull.rebase false
    git pull --verbose
    )
}

Function_Git_Push_Repos () {
    echo " "
    echo "Git Push to Repos"
    echo " "
    git add --verbose -A || true
    git commit -m "update auditd" || true
    git push origin HEAD:master || true
    git push --verbose --force || true
}

Function_Create_Default_Information_for_Repos () {
    echo "update structure.txt"
    tree > ./"structure.txt" || exit
    cat ./"structure.txt" || exit
    echo "update content_summary.txt"
    tokei ---sort code > "content_summary.txt" || exit
    cat ./"content_summary.txt" || exit
    echo "update content_long_list.txt"
    tokei ---sort code --files > "content_long_list.txt" || exit
    cat ./"content_long_list.txt" || exit
}

Function_Remove_Unwished_Files () {
    echo " "
    echo "Remove Unwished Files"
    echo "Currently, files with these extensions are considered temporary files"
    echo "thumbs.db", ".bak", "~", ".tmp", ".temp", ".ds_store", ".crdownload", ".part", ".cache", ".dmp", ".download", ".partial"]
    echo " "
    echo "remove .DS_Store recursive"
    find . -name ".DS_Store" -exec rm -rf {} \; || true
    echo "remove thumbs.db recursive"
    find . -name "thumbs.db" -exec rm -rf {} \; || true
    echo "remove Thumbs.db recursive"
    find . -name "Thumbs.db" -exec rm -rf {} \; || true
    echo "remove .crdownload recursive"
    find . -name ".crdownload" -exec rm -rf {} \; || true
    echo "remove .download recursive"
    find . -name ".download" -exec rm -rf {} \; || true
    echo "remove .partial recursive"
    find . -name ".partial" -exec rm -rf {} \; || true
    echo "remove .cache recursive"
    find . -name ".cache" -exec rm -rf {} \; || true
    echo "remove .dmp recursive"
    find . -name ".dmp" -exec rm -rf {} \; || true
    echo "remove .tmp recursive"
    find . -name ".tmp" -exec rm -rf {} \; || true
    echo "remove .temp recursive"
    find . -name ".temp" -exec rm -rf {} \; || true
    echo "remove .bak recursive"
    find . -name ".bak" -exec rm -rf {} \; || true
    rg -F 'thumbs.db' --files | xargs rm -rf {} \; || true
    rg -F 'Thumbs.db' --files | xargs rm -rf {} \; || true
    rg -F '.DS_Store' --files | xargs rm -rf {} \; || true
}

Function_Remove_placeholder_Files () {
    echo " "
    echo "Remove placeholder.txt Files"
    find . -name "placeholder.txt" -exec rm -rf {} \; || true
}


Function_Create_Default_Files_for_Repos () {
    echo "Create Default Files for Repos"
    wget --secure-protocol=auto --https-only --continue --verbose -N --tries=10 --check-certificate "https://ndaal.eu/.well-known/security.txt" || true
    wget --secure-protocol=auto --https-only --continue --verbose -N --tries=10 --check-certificate "https://gitlab.com/ndaal_open_source/ndaal_public_git_ignore/-/blob/453358018843aae46da5be681a4635d24f7637c4/.gitignore" || true

    echo "Create CODE_OF_CONDUCT Files for Repos"
    wget --secure-protocol=auto --https-only --continue --verbose -N --tries=10 --check-certificate --output-document "CODE_OF_CONDUCT.txt" "https://www.contributor-covenant.org/version/2/1/code_of_conduct/code_of_conduct.txt"
    wget --secure-protocol=auto --https-only --continue --verbose -N --tries=10 --check-certificate --output-document "CODE_OF_CONDUCT.md" "https://www.contributor-covenant.org/version/2/1/code_of_conduct/code_of_conduct.md"
    wget --secure-protocol=auto --https-only --continue --verbose -N --tries=10 --check-certificate --output-document "CODE_OF_CONDUCT_DE.txt" "https://www.contributor-covenant.org/de/version/2/1/code_of_conduct/code_of_conduct.txt"
    wget --secure-protocol=auto --https-only --continue --verbose -N --tries=10 --check-certificate --output-document "CODE_OF_CONDUCT_DE.md" "https://www.contributor-covenant.org/de/version/2/1/code_of_conduct/code_of_conduct.md"

    echo "Create robots.txt for Repos"
    wget --secure-protocol=auto --https-only --continue --verbose -N --tries=10 --check-certificate --output-document "robots.txt" "https://gitlab.com/vPierre/ndaal_public_robots_txt/-/blob/main/robots.txt"
    wget --secure-protocol=auto --https-only --continue --verbose -N --tries=10 --check-certificate --output-document "${DESTINATION}documentation/robots.txt" "https://gitlab.com/vPierre/ndaal_public_robots_txt/-/blob/main/robots.txt"

    echo "Create Vulnerability Disclosure Policy.md for Repos"
    wget --secure-protocol=auto --https-only --continue --verbose -N --tries=10 --check-certificate  --output-document "Vulnerability_Disclosure_Policy.md" "https://gitlab.com/vPierre/ndaal_public_vulnerability_disclosure_policy/-/raw/main/Vulnerability_Disclosure_Policy.md?ref_type=heads"
}

Function_Create_Repo_Structure () {

    DIRECTORY="${DESTINATION}.build"
    echo "${DIRECTORY}"

    if [ ! -d "${DIRECTORY}" ]; then
        # Control will enter here if ${DESTINATION} doesn't exist.
        mkdir -p -v "${DIRECTORY}"
        touch "${DIRECTORY}/placeholder.txt"
        echo -e "${YELLOW} the directory ${DIRECTORY} is created"
    fi

    DIRECTORY="${DESTINATION}.config"
    echo "${DIRECTORY}"

    if [ ! -d "${DIRECTORY}" ]; then
        # Control will enter here if ${DESTINATION} doesn't exist.
        mkdir -p -v "${DIRECTORY}"
        touch "${DIRECTORY}/placeholder.txt"
        echo -e "${YELLOW} the directory ${DIRECTORY} is created"
    fi

    DIRECTORY="${DESTINATION}dep"
    echo "${DIRECTORY}"

    if [ ! -d "${DIRECTORY}" ]; then
        # Control will enter here if ${DESTINATION} doesn't exist.
        mkdir -p -v "${DIRECTORY}"
        touch "${DIRECTORY}/placeholder.txt"
        echo -e "${YELLOW} the directory ${DIRECTORY} is created"
    fi

    DIRECTORY="${DESTINATION}documentation"
    echo "${DIRECTORY}"

    if [ ! -d "${DIRECTORY}" ]; then
        # Control will enter here if ${DESTINATION} doesn't exist.
        mkdir -p -v "${DIRECTORY}"
        #touch "${DIRECTORY}/placeholder.txt"
        echo -e "${YELLOW} the directory ${DIRECTORY} is created"
    fi

    DIRECTORY="${DESTINATION}documentation/collected"
    echo "${DIRECTORY}"

    if [ ! -d "${DIRECTORY}" ]; then
        # Control will enter here if ${DESTINATION} doesn't exist.
        #mkdir -p -v "${DIRECTORY}"
        #touch "${DIRECTORY}/placeholder.txt"
        echo -e "${YELLOW} the directory ${DIRECTORY} is created"
    fi

    DIRECTORY="${DESTINATION}example"
    echo "${DIRECTORY}"

    if [ ! -d "${DIRECTORY}" ]; then
        # Control will enter here if ${DESTINATION} doesn't exist.
        mkdir -p -v "${DIRECTORY}"
        touch "${DIRECTORY}/placeholder.txt"
        echo -e "${YELLOW} the directory ${DIRECTORY} is created"
    fi

    cd "${DESTINATION}" || exit
    echo "Changed to the desired directory: ${DESTINATION}"

    DIRECTORY="${DESTINATION}res"
    echo "${DIRECTORY}"

    if [ ! -d "${DIRECTORY}" ]; then
        # Control will enter here if ${DESTINATION} doesn't exist.
        mkdir -p -v "${DIRECTORY}"
        touch "${DIRECTORY}/placeholder.txt"
        echo -e "${YELLOW} the directory ${DIRECTORY} is created"
    fi

    DIRECTORY="${DESTINATION}test"
    echo "${DIRECTORY}"

    if [ ! -d "${DIRECTORY}" ]; then
        # Control will enter here if ${DESTINATION} doesn't exist.
        mkdir -p -v "${DIRECTORY}"
        touch "${DIRECTORY}/placeholder.txt"
        echo -e "${YELLOW} the directory ${DIRECTORY} is created"
    fi

    DIRECTORY="${DESTINATION}tools"
    echo "${DIRECTORY}"

    if [ ! -d "${DIRECTORY}" ]; then
        # Control will enter here if ${DESTINATION} doesn't exist.
        mkdir -p -v "${DIRECTORY}"
        touch "${DIRECTORY}/placeholder.txt"
        echo -e "${YELLOW} the directory ${DIRECTORY} is created"
    fi
}

Function_Checkin_of_Repo () {
    echo "Checkin of Repo"
    Function_Create_several_Directories
    Function_Create_Default_Files_for_Repos
    Function_Remove_placeholder_Files
    Function_Remove_Unwished_Files
    git repack -a -d -f --depth=250 --window=250
    Function_Create_Default_Information_for_Repos
    Function_Git_Push_Repos
    echo "Finished checkin of Repo"
}

cd "${DESTINATION}" || exit
echo "Changed to the desired directory: ${DESTINATION}"

Function_Create_Repo_Structure

Function_Checkin_of_Repo

DESTINATION="/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_auditd_public/"
echo "${DESTINATION}"

cd "${DESTINATION}" || exit
echo "Changed to the desired directory: ${DESTINATION}"

Function_Create_Repo_Structure

Function_Checkin_of_Repo

DESTINATION="/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_public_auditd/"
echo "${DESTINATION}"

cd "${DESTINATION}" || exit
echo "Changed to the desired directory: ${DESTINATION}"

Function_Create_Repo_Structure

Function_Checkin_of_Repo

DESTINATION="/${HOMEDIR}/${USERSCRIPT}/repos/ndaal_ml_anomaly_detection/"
echo "${DESTINATION}"

cd "${DESTINATION}" || exit
echo "Changed to the desired directory: ${DESTINATION}"

Function_Create_Repo_Structure

Function_Checkin_of_Repo

cleanup

script_name1="$(basename "${0}")"
echo "script_name1: ${script_name1}"
script_path1="$(realpath "$(dirname "${0}")")"
echo "script_path1: ${script_path1}"
script_path_with_name="${script_path1}/${script_name1}"
echo "Script path with name: ${script_path_with_name}"
echo "Script finished"
exit 0
