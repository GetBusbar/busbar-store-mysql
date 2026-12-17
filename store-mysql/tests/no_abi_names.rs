// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! LR-185 abi-names (busbar-release LINT-RULES): the plugin's source names no SDK wire path, so an ABI swap changes no
//! line here (the SDK's typed trait and adapter own the wire). The scan is busbar-release's `abi_names`: paths rooted
//! at `busbar_plugin_sdk`, written out or grouped, and paths through a `use .. as` alias of an SDK module (the alias
//! stands for the path it renames); a plugin's own names are its own. Comments and string literals are left out, and
//! `tests` directories and `*tests.rs` files are skipped.

/// The SDK's crate name: every banned path starts here.
const ROOT: &str = "busbar_plugin_sdk";

/// First segments under the root a plugin may not name: the wire modules.
const MODULES: &[&str] = &[
    "__wire", "records", "ffi", "types", "call", "wire", "bridge", "kinds",
];

/// Two-segment paths a plugin may not name: a kind's tags, the host table, the raw NEED surface.
const PAIRS: &[(&str, &str)] = &[
    ("need", "need"),
    ("need", "ChainBytes"),
    ("host", "Host"),
    ("host", "HostFns"),
    ("secret", "tag"),
    ("auth", "tag"),
    ("hook", "tag"),
    ("export", "tag"),
    ("store", "tag"),
    ("plane", "tag"),
    ("transport", "tag"),
];

/// Items a plugin may not name directly under the root: the call and out shapes, the status, the host table.
const ITEMS: &[&str] = &["Call", "RawOut", "Status", "HostFns"];

#[derive(PartialEq)]
enum Tok {
    Word(String),
    Path,
    Open,
    Close,
    Comma,
}

/// A `use .. as` alias of an SDK path: the alias, and the full path it stands for.
type Alias = (String, Vec<String>);

/// Each banned SDK path in `src`, with its 1-based line (`busbar_plugin_sdk::records`, `..::secret::tag`), written
/// out from the root or through an alias (`use busbar_plugin_sdk::store as wire;` then `wire::tag`).
fn scan(src: &str) -> Vec<(usize, String)> {
    let toks = tokens(src);
    let mut found = Vec::new();
    let mut aliases: Vec<Alias> = Vec::new();
    for i in 0..toks.len() {
        if toks[i].1 != Tok::Word(ROOT.into()) {
            continue;
        }
        if toks.get(i + 1).is_some_and(|t| t.1 == Tok::Path) {
            walk_tree(
                &toks,
                i + 2,
                &mut vec![ROOT.to_owned()],
                &mut found,
                &mut aliases,
            );
        } else {
            alias_at(&toks, i + 1, &[ROOT.to_owned()], &mut aliases);
        }
    }
    // Each alias (an alias of an alias included) is followed once: a path that starts with it is the path it renames.
    let mut next = 0;
    while let Some((alias, path)) = aliases.get(next).cloned() {
        next += 1;
        for i in 0..toks.len() {
            let starts = i == 0 || toks[i - 1].1 != Tok::Path;
            if starts
                && toks[i].1 == Tok::Word(alias.clone())
                && toks.get(i + 1).is_some_and(|t| t.1 == Tok::Path)
            {
                walk_tree(&toks, i + 2, &mut path.clone(), &mut found, &mut aliases);
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// Records `as <alias>` at `toks[at..]` (if there) as standing for `path`; returns the index past it.
fn alias_at(toks: &[(usize, Tok)], at: usize, path: &[String], aliases: &mut Vec<Alias>) -> usize {
    if toks.get(at).is_none_or(|t| t.1 != Tok::Word("as".into())) {
        return at;
    }
    if let Some((_, Tok::Word(alias))) = toks.get(at + 1) {
        let entry = (alias.clone(), path.to_vec());
        if alias != "_" && !aliases.contains(&entry) {
            aliases.push(entry);
        }
        return at + 2;
    }
    at + 1
}

/// The use-tree at `toks[at..]` under `prefix`; returns the index past it.
fn walk_tree(
    toks: &[(usize, Tok)],
    at: usize,
    prefix: &mut Vec<String>,
    found: &mut Vec<(usize, String)>,
    aliases: &mut Vec<Alias>,
) -> usize {
    match toks.get(at) {
        // `{self as alias}` renames the path so far.
        Some((_, Tok::Word(seg))) if seg == "self" => alias_at(toks, at + 1, prefix, aliases),
        Some((line, Tok::Word(seg))) => {
            prefix.push(seg.clone());
            if banned(&prefix[1..]) {
                found.push((*line, prefix.join("::")));
            }
            let end = if toks.get(at + 1).is_some_and(|t| t.1 == Tok::Path) {
                walk_tree(toks, at + 2, prefix, found, aliases)
            } else {
                alias_at(toks, at + 1, prefix, aliases)
            };
            prefix.pop();
            end
        }
        Some((_, Tok::Open)) => {
            let mut i = at + 1;
            while let Some((_, t)) = toks.get(i) {
                match t {
                    Tok::Close => return i + 1,
                    Tok::Comma => i += 1,
                    _ => {
                        let next = walk_tree(toks, i, prefix, found, aliases);
                        i = next.max(i + 1);
                    }
                }
            }
            i
        }
        _ => at,
    }
}

fn banned(path: &[String]) -> bool {
    match path {
        [first] => MODULES.contains(&first.as_str()) || ITEMS.contains(&first.as_str()),
        [first, second] => PAIRS.contains(&(first.as_str(), second.as_str())),
        _ => false,
    }
}

/// Words, `::`, braces and commas with their line; comments and string, char and raw-string literals left out.
fn tokens(src: &str) -> Vec<(usize, Tok)> {
    let mut out = Vec::new();
    let (mut line, mut chars) = (1, src.chars().peekable());
    while let Some(c) = chars.next() {
        let mut look = chars.clone();
        match (c, look.next(), look.next()) {
            ('\n', _, _) => line += 1,
            ('/', Some('/'), _) => skip_to(&mut chars, &mut line, "\n"),
            ('/', Some('*'), _) => skip_to(&mut chars, &mut line, "*/"),
            ('"', _, _) => skip_string(&mut chars, &mut line, 0),
            ('\'', Some('\\'), _) => skip_to(&mut chars, &mut line, "'"),
            ('\'', Some(_), Some('\'')) => {
                chars.nth(1);
            }
            (':', Some(':'), _) => {
                chars.next();
                out.push((line, Tok::Path));
            }
            ('{', _, _) => out.push((line, Tok::Open)),
            ('}', _, _) => out.push((line, Tok::Close)),
            (',', _, _) => out.push((line, Tok::Comma)),
            (c, _, _) if c.is_alphabetic() || c == '_' => {
                let mut word = String::from(c);
                while let Some(c) = chars.next_if(|c| c.is_alphanumeric() || *c == '_') {
                    word.push(c);
                }
                if matches!(word.as_str(), "r" | "br") && matches!(chars.peek(), Some('#' | '"')) {
                    let mut hashes = 0;
                    while chars.next_if_eq(&'#').is_some() {
                        hashes += 1;
                    }
                    chars.next();
                    skip_string(&mut chars, &mut line, hashes);
                    continue;
                }
                out.push((line, Tok::Word(word)));
            }
            _ => {}
        }
    }
    out
}

type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

/// Past the next `end` (counting lines).
fn skip_to(chars: &mut Chars<'_>, line: &mut usize, end: &str) {
    let mut tail = String::new();
    for c in chars.by_ref() {
        if c == '\n' {
            *line += 1;
        }
        tail.push(c);
        if tail.ends_with(end) {
            return;
        }
    }
}

/// Past a string literal's closing quote (and `hashes` `#` for a raw one), counting lines.
fn skip_string(chars: &mut Chars<'_>, line: &mut usize, hashes: usize) {
    while let Some(c) = chars.next() {
        match c {
            '\\' if hashes == 0 => {
                chars.next();
            }
            '\n' => *line += 1,
            '"' if (0..hashes).all(|_| chars.next_if_eq(&'#').is_some()) => return,
            _ => {}
        }
    }
}

fn scan_dir(dir: &std::path::Path, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("src is readable") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        if path.is_dir() {
            if name != "tests" {
                scan_dir(&path, found);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            for (line, sdk_path) in scan(&std::fs::read_to_string(&path).expect("a source file")) {
                found.push(format!("{}:{line}: names `{sdk_path}`", path.display()));
            }
        }
    }
}

#[test]
fn the_source_names_no_sdk_wire_path() {
    let mut found = Vec::new();
    for krate in [
        env!("CARGO_MANIFEST_DIR"),
        concat!(env!("CARGO_MANIFEST_DIR"), "-plugin"),
    ] {
        scan_dir(&std::path::Path::new(krate).join("src"), &mut found);
    }
    assert!(
        found.is_empty(),
        "the typed interface hides the wire:\n{}",
        found.join("\n")
    );
}

/// An `as` alias of an allowed SDK module does not hide a banned path behind it: `wire::tag` through
/// `use busbar_plugin_sdk::store as wire;` is `busbar_plugin_sdk::store::tag`, as is a grouped `self as` alias, an
/// alias of the root, and an alias of an alias. Through an alias of a module with no banned children nothing is
/// found, and a path that merely ends in the alias's name is not the alias.
#[test]
fn an_alias_of_an_sdk_module_does_not_hide_a_banned_path() {
    let names = |src: &str| {
        scan(src)
            .into_iter()
            .map(|(line, path)| format!("{line}:{path}"))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        names("use busbar_plugin_sdk::store as wire;\nfn f() { let _ = wire::tag::CAND_HEAD; }"),
        ["2:busbar_plugin_sdk::store::tag"]
    );
    assert_eq!(
        names("use busbar_plugin_sdk::{store::{self as w}, fail};\nuse w::{tag};"),
        ["2:busbar_plugin_sdk::store::tag"]
    );
    assert_eq!(
        names("use busbar_plugin_sdk as sdk;\nuse sdk::records::Reply;"),
        ["2:busbar_plugin_sdk::records"]
    );
    assert_eq!(
        names("use busbar_plugin_sdk as sdk;\nuse sdk::secret as s;\nfn f() { s::tag::X; }"),
        ["3:busbar_plugin_sdk::secret::tag"]
    );
    assert!(names(
        "use busbar_plugin_sdk::typed::store::{self as wire, Values};\nfn f() { wire::tag::X; }"
    )
    .is_empty());
    assert!(
        names("use busbar_plugin_sdk::store as wire;\nfn f() { crate::wire::tag::X; }").is_empty()
    );
}
