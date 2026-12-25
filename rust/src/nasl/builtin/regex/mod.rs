// SPDX-FileCopyrightText: 2024 Greenbone AG
//
// SPDX-License-Identifier: GPL-2.0-or-later

#[cfg(test)]
mod tests;

use crate::nasl::prelude::*;
use regex::{Captures, Regex, RegexBuilder};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RegexError {
    #[error("Error building regular expression pattern: {0}")]
    BuildingError(regex::Error),
}

fn parse_search_string(mut s: &str, rnul: bool, multiline: bool) -> &str {
    if !rnul {
        s = s.split('\0').next().unwrap();
    }
    if !multiline {
        s = s.split('\n').next().unwrap();
    }

    s
}

fn make_regex(pattern: &str, icase: bool, multiline: bool) -> Result<Regex, RegexError> {
    match RegexBuilder::new(pattern.to_string().as_str())
        .case_insensitive(icase)
        .multi_line(multiline)
        .build()
    {
        Ok(re) => Ok(re),
        Err(e) => Err(RegexError::BuildingError(e)),
    }
}

/// Expand the back references `\0` to `\9` of `replace` with the groups of a match.
/// References to groups that do not exist or did not take part in the match are
/// kept as they are, as in the C implementation.
fn expand_back_references(replace: &str, captures: &Captures) -> String {
    let mut expanded = String::with_capacity(replace.len());
    let mut chars = replace.chars().peekable();
    while let Some(c) = chars.next() {
        let group = (c == '\\')
            .then(|| chars.peek()?.to_digit(10))
            .flatten()
            .and_then(|index| captures.get(index as usize));
        match group {
            Some(group) => {
                expanded.push_str(group.as_str());
                chars.next();
            }
            None => expanded.push(c),
        }
    }
    expanded
}

/// Matches a string against a regular expression.
/// - string  String to search the pattern in
/// - pattern the pattern that should be matched
/// - icase   case insensitive flag
/// - rnul    replace the null char in the string. Default TRUE.
/// - multiline Is FALSE by default (string is truncated at the first
///                “end of line”), and can be set to TRUE for multiline search.
/// Return true if matches, false otherwise
#[nasl_function(named(string, pattern, icase, rnul, multiline))]
fn ereg(
    string: NaslValue,
    pattern: NaslValue,
    icase: Option<bool>,
    rnul: Option<bool>,
    multiline: Option<bool>,
) -> Result<bool, FnError> {
    let icase = icase.unwrap_or(false);
    let rnul = rnul.unwrap_or(true);
    let multiline = multiline.unwrap_or(false);

    let string = string.to_string();
    let string = parse_search_string(&string, rnul, multiline);

    let re = make_regex(&pattern.to_string(), icase, multiline)?;
    Ok(re.is_match(string))
}

/// Search for a pattern in a string and replace it.
/// - string  String to search the pattern in
/// - pattern pattern to search in the string for
/// - replace string to replace the pattern with. `\1` to `\9` refer to the groups
///   of the pattern, `\0` to the whole match.
/// - icase   case insensitive flag
/// - rnul    replace the null char in the string. Default TRUE.
///
/// Return the new string with the pattern replaced with replace.
#[nasl_function(named(string, pattern, replace, icase, rnul))]
fn ereg_replace(
    string: NaslValue,
    pattern: NaslValue,
    replace: NaslValue,
    icase: Option<bool>,
    rnul: Option<bool>,
) -> Result<String, FnError> {
    let icase = icase.unwrap_or(false);
    let rnul = rnul.unwrap_or(true);

    let string = string.to_string();
    let string = parse_search_string(&string, rnul, true);
    let re = make_regex(&pattern.to_string(), icase, false)?;

    let replace = replace.to_string();
    let out = re
        .replace_all(string, |captures: &Captures| {
            expand_back_references(&replace, captures)
        })
        .to_string();
    Ok(out)
}

/// Looks for a pattern in a string, line by line.
///
/// - string  String to search the pattern in
/// - pattern the pattern that should be matched
/// - icase   case insensitive flag
/// - rnul    replace the null char in the string. Default TRUE.
///
/// Returns the concatenation of all lines that match. Null otherwise.
#[nasl_function(named(string, pattern, icase, rnul))]
fn egrep(
    string: NaslValue,
    pattern: NaslValue,
    icase: Option<bool>,
    rnul: Option<bool>,
) -> Result<String, FnError> {
    let icase = icase.unwrap_or(false);
    let rnul = rnul.unwrap_or(true);

    let string = string.to_string();
    let string = parse_search_string(&string, rnul, true);
    let re = make_regex(&pattern.to_string(), icase, true)?;

    let lines: Vec<&str> = string
        .split_inclusive('\n')
        .filter(|l| re.is_match(l))
        .collect();

    Ok(lines.concat())
}

/// Does extended regular expression pattern matching.
///
/// - pattern An regex pattern
/// - string A string
/// - icase Boolean, for case sensitive
/// - find_all Boolean, to find all matches
/// - rnul replace the null char in the string. Default TRUE.
///
/// Return an array with the first match followed by its groups (find_all: FALSE)
/// or an array with all matches, each followed by its groups (find_all: TRUE).
/// With find_all: FALSE, a group that did not take part in the match is NULL.
/// If no match was found, return NULL (find_all: FALSE) or an empty array (find_all: TRUE).
#[nasl_function(named(string, pattern, find_all, icase, rnul))]
fn eregmatch(
    string: NaslValue,
    pattern: NaslValue,
    find_all: Option<bool>,
    icase: Option<bool>,
    rnul: Option<bool>,
) -> Result<NaslValue, FnError> {
    let icase = icase.unwrap_or(false);
    let rnul = rnul.unwrap_or(true);
    let find_all = find_all.unwrap_or(false);

    let string = string.to_string();
    let string = parse_search_string(&string, rnul, true);
    let re = make_regex(&pattern.to_string(), icase, true)?;

    if find_all {
        // As in the C implementation, the groups of a match end at the first one
        // that did not take part in it.
        let matches = re
            .captures_iter(string)
            .flat_map(|captures| {
                captures
                    .iter()
                    .map_while(|group| group.map(|m| m.as_str().into()))
                    .collect::<Vec<NaslValue>>()
            })
            .collect();
        return Ok(NaslValue::Array(matches));
    }

    Ok(match re.captures(string) {
        Some(captures) => NaslValue::Array(
            captures
                .iter()
                .map(|group| group.map_or(NaslValue::Null, |m| m.as_str().into()))
                .collect(),
        ),
        None => NaslValue::Null,
    })
}

pub struct RegularExpressions;

function_set! {
    RegularExpressions,
    (
        ereg,
        egrep,
        ereg_replace,
        eregmatch
    )
}
