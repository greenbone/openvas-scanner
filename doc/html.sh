#!/bin/bash
# SPDX-FileCopyrightText: 2023 Greenbone AG
#
# SPDX-License-Identifier: GPL-2.0-or-later

set -euo pipefail

print_progress() {
    cfiles=$((cfiles + 1))
    terminal_width=$(tput cols)
    bar_width=$((terminal_width - 7))
    percent=$((100 * cfiles / nfiles))
    progress=$((percent * bar_width / 100))
    empty=$((bar_width - progress))
    echo -ne "[" >&2
    for ((i=0; i < progress; i++)); do
        echo -ne "▇" >&2
    done
    for ((i=0; i < empty; i++)); do
        echo -ne " " >&2
    done
    echo -ne "]${percent}%" >&2
    if ((cfiles == nfiles)); then
        echo -ne "\ndone.\n" >&2
    else
        echo -ne "\r" >&2
    fi
}

printtocentry() {
    local page="$1"

    pagesource="${page}"
    if [[ -d "${page}" ]]; then
        pagesource="${page}/index.md"
    fi
    header="$(head -n1 "${pagesource}")"
    title="${header:2}"
    href="${pagesource%.md}.html"

    printf '<ul class="collapsible">'
    printf '<li><a href="%s">%s</a></li>' "${href}" "${title}"

    if [[ -d "${page}" ]]; then
        printdirtoc "${page}"
    fi

    printf '</ul>'

    print_progress
}

printdirtoc() {
    local relativesubdir="$1"
    local page

    pagesindir="$(find "${relativesubdir}" \
                      -mindepth 1 \
                      -maxdepth 1 \
                      -type d \
                      -o \
                      -type f \
                      -a -name '*.md' \
                      -a '!' -name index.md)"
    sortedpagesindir="$(sort <<<"${pagesindir}")"
    while read -r page; do
        printtocentry "${page}"
    done <<<"${sortedpagesindir}"
}

printtoc() {
    manualsdir="$1"
    olddir="$(pwd)"
    cd "${manualsdir}"

    printtocentry .
    printf '\n'
    cd "${olddir}"
}

make_html() {
    local entry="$1"
    local root_dir="$2"

    head_name="$(head -n 1 "${entry}")"
    pagetitle="${head_name//\# /}"
    file="${entry//manual/html}"
    file="${file//.md/.html}"
    relativefile="${file/#${base_dir}\/html/.}"
    # Find this page in the table of contents and mark it as selected.
    selectedtoc="${toc/href=\"${relativefile}\"/& class=\"selected\"}"
    # Make references to other pages relative to this one.
    relativetoc="${selectedtoc//.\//${root_dir}/}"

    pandoc --standalone \
           --lua-filter "${base_dir}/fix-links.lua" \
           --variable "title-prefix:Openvas user manual" \
           --variable "pagetitle:${pagetitle}" \
           --variable "mainfont:sansfont" \
           --variable "fontsize:18px" \
           --variable "margin-left:10px" \
           --variable "margin-right:0" \
           --variable "margin-top:0" \
           --variable "margin-bottom:0" \
           --variable "toc:true" \
           --variable "table-of-contents:${relativetoc}" \
           --variable "document-css:true" \
           --css "${root_dir}/${css_path}" \
           --output "${file}" \
           -- "${entry}"
}

recursive_html() {
    local search_dir="$1"
    local root_dir="$2"

    for entry in "${search_dir}/"*
    do 
        # In case of folder iterate through it
        if [[ -d "${entry}" ]]; then
            mkdir "${entry/manual/html}"
            recursive_html "${entry}" "${root_dir}/.."
        # Else make an entry for the file
        elif [[ -f "${entry}" ]] && [[ "${entry}" =~ .md$ ]]; then
            print_progress
            make_html "${entry}" "${root_dir}"
        fi
    done
}

rm -rf html
mkdir html
mkdir html/css
mkdir html/images

base_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")"; pwd -P)
root_dir="."

cp templates/style.css html/css
css_path=css/style.css
cp images/*.svg html/images

search_dir="${base_dir}/manual"
nfiles="$(find "${search_dir}" -type f -a -name '*.md'| wc -l)"
echo "Creating table of contents for html pages..."
cfiles=0
toc="$(printtoc "${search_dir}")"

echo "Creating html pages..."
cfiles=0
recursive_html "${search_dir}" "${root_dir}"
exit 0
