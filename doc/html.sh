#!/bin/bash
# SPDX-FileCopyrightText: 2023 Greenbone AG
#
# SPDX-License-Identifier: GPL-2.0-or-later

set -euo pipefail

# Do not substitute matching portion of pattern for every & character
# in the replacement text when doing pattern substitution.
shopt -u patsub_replacement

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
    echo -ne "]$percent%" >&2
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

    case "${title}" in
        *" - "*)
            echo "Don't use space minus space ( - ) in titles, that will trip up toc expansion" >&2
            echo "Bailing on $page" >&2
            exit 65
            ;;
    esac

    printf '<ul class="collapsible">'
    printf '<li><a href="%s">%s</a></li>' "${href/#.\//%ROOT%}" "${title}"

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

create_html_dict() {
    dict=$entry
    dict=${dict//manual/html}
    mkdir $dict
}

make_html() {
    content=$(pandoc --lua-filter "${base_dir}verify-links.lua" \
                     -f markdown -t html $entry)
    content=${content//.md/.html}

    head_name=$(head -n 1 $entry)
    head_name=${head_name//\# /}

    html=$template
    html=${html//\%TITLE\%/${head_name}}
    html=${html//\%CSS\%/${root_dir}${css_path}}
    html=${html//\%JS\%/${root_dir}${js_path}}
    toc_relative=${toc//\%ROOT\%/${root_dir}}
    html=${html//\%TOC\%/${toc_relative}}
    html=${html//\%CONTENT\%/${content}}
    
    file=$entry
    file=${file//manual/html}
    file=${file//.md/.html}

    echo "$html" > "$file"
}

recursive_html() {
    for entry in "$search_dir"/*
    do 
        # In case of folder iterate through it
        if [[ -d $entry ]]; then
            create_html_dict
            search_dir="$entry"
            root_dir="$root_dir../"
            recursive_html
            root_dir=${root_dir%"../"}
        # Else make an entry for the file
        elif [[ -f $entry ]] && [[ $entry =~ .md$ ]]; then
            print_progress
            make_html
        fi
    done
}

rm -rf html
mkdir html
mkdir html/css
mkdir html/js
mkdir html/images

base_dir=$( cd "$(dirname "${BASH_SOURCE[0]}")" ; pwd -P )/
template=$(<templates/template.html)
root_dir=""

cp templates/style.css html/css/
css_path=css/style.css
cp templates/script.js html/js/
js_path=js/script.js
cp images/*.svg html/images/

search_dir="$base_dir"manual
nfiles="$(find "$search_dir"/ -type f -a -name '*.md'| wc -l)"
echo "Creating table of contents for html pages..."
cfiles=0
toc="$(printtoc "${search_dir}")"

echo "Creating html pages..."
cfiles=0
recursive_html
exit 0
