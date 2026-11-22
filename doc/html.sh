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
    printf "[" >&2
    for ((i=0; i < progress; i++)); do
        printf "▇" >&2
    done
    for ((i=0; i < empty; i++)); do
        printf " " >&2
    done
    printf "]%s%%" "${percent}" >&2
    if ((cfiles == nfiles)); then
        printf '\n%s\n' "done." >&2
    else
        printf '\r' >&2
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
    # Final toc line can not be scrolled into view when a big
    # directory like cryptographic is selected without some trailing
    # padding.
    printf '<hr style="visibility: hidden">\n'
    cd "${olddir}"
}

renderpage() {
    local pagedir="$1"
    local pagestem="$2"

    # Compute how to refer to other pages from this one.
    slashes="${pagedir//[^\/]/}"
    rootdirref=".${slashes//\///..}"

    relativefile="${pagedir}/${pagestem}.html"
    # Find this page in the table of contents and mark it as selected.
    selectedtoc="${toc/href=\"${relativefile}\"/& class=\"selected\"}"
    # Make references to other pages relative to this one.
    relativetoc="${selectedtoc//.\//${rootdirref}/}"

    headname="$(head -n 1 "${basedir}/manual/${pagedir}/${pagestem}.md")"
    pagetitle="${headname//\# /}"

    pandoc --standalone \
           --lua-filter "${basedir}/fix-links.lua" \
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
           --css "${rootdirref}/${csspath}" \
           --output "${basedir}/html/${pagedir}/${pagestem}.html" \
           -- "${basedir}/manual/${pagedir}/${pagestem}.md"

    print_progress
}

renderpages() {
    local sourcedir="$1"

    sourcesubdirs="$(find "${sourcedir}" -type d)"
    mapfile -t subdirs < <(printf '%s' "${sourcesubdirs}")
    mkdir -p "${subdirs[@]/manual/html}"

    sourcedirpages="$(find "${sourcedir}" -type f -a -name '*.md')"
    while read -r page; do
        pagestem="$(basename -- "${page}" .md)"

        relativepage="${page/#"${sourcedir}"/.}"
        relativepagedir="$(dirname -- "${relativepage}")"

        renderpage "${relativepagedir}" "${pagestem}"
    done <<<"${sourcedirpages}"
}

cd "$(dirname "${BASH_SOURCE[0]}")"
basedir="$(pwd -P)"
sourcedir="${basedir}/manual"

rm -rf html
mkdir -p html/{css,images}

cp images/*.svg html/images
cp templates/style.css html/css
csspath=css/style.css

nfiles="$(find "${sourcedir}" -type f -a -name '*.md'| wc -l)"

printf '%s\n' "Creating table of contents for html pages..."
cfiles=0
toc="$(printtoc "${sourcedir}")"

printf '%s\n' "Rendering html pages..."
cfiles=0
renderpages "${sourcedir}"
