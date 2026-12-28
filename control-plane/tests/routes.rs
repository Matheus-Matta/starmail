//! The OpenAPI document lists every route the API serves, and nothing else.
//! The cross-tenant matrix in `tests/api.rs` is generated from the
//! document, so a route missing here would escape it.

#[path = "support/spec.rs"]
mod spec;

use std::collections::BTreeSet;

/// Routes deliberately left out of the document.
const UNDOCUMENTED: [(&str, &str); 1] = [("GET", "/openapi.yaml")];

/// `(method, shape)` of every route registered in `src/api`: each module's
/// `.route(...)` calls, under the prefix `src/api/mod.rs` nests it at.
fn code_routes() -> BTreeSet<(String, String)> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/api");
    let module = std::fs::read_to_string(format!("{dir}/mod.rs")).unwrap();
    let mut routes = BTreeSet::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_stem().unwrap().to_str().unwrap().to_owned();
        let source = std::fs::read_to_string(&path).unwrap();
        let prefix = if name == "mod" {
            Some(String::new())
        } else {
            nest_prefix(&module, &name)
        };
        for (route, handlers) in route_calls(&source) {
            let prefix = prefix
                .clone()
                .unwrap_or_else(|| panic!("{name}.rs registers {route} but is not nested"));
            for method in ["get", "post", "put", "patch", "delete"] {
                if contains_call(&handlers, method) {
                    routes.insert((
                        method.to_uppercase(),
                        spec::shape(&format!("{prefix}{route}")),
                    ));
                }
            }
        }
    }
    routes
}

/// The prefix of `.nest("<prefix>", <module>::routes())`.
fn nest_prefix(module: &str, name: &str) -> Option<String> {
    let needle = format!("{name}::routes())");
    module.lines().find_map(|line| {
        let line = line.trim();
        let rest = line.strip_prefix(".nest(\"")?;
        let (prefix, tail) = rest.split_once('"')?;
        tail.contains(&needle).then(|| prefix.to_owned())
    })
}

/// Every `.route("<path>", <handlers>)` with its handler expression.
fn route_calls(source: &str) -> Vec<(String, String)> {
    let mut calls = Vec::new();
    let mut rest = source;
    while let Some(start) = rest.find(".route(") {
        rest = &rest[start + ".route(".len()..];
        let trimmed = rest.trim_start();
        let Some(after_quote) = trimmed.strip_prefix('"') else {
            continue;
        };
        let (path, after) = after_quote.split_once('"').unwrap();
        // The handlers run to the parenthesis closing `.route(`.
        let mut depth = 1;
        let mut end = 0;
        for (index, character) in after.char_indices() {
            match character {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = index;
                        break;
                    }
                }
                _ => {}
            }
        }
        calls.push((path.to_owned(), after[..end].to_owned()));
    }
    calls
}

fn contains_call(handlers: &str, method: &str) -> bool {
    handlers
        .match_indices(&format!("{method}("))
        .any(|(index, _)| {
            index == 0
                || !handlers[..index]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_alphanumeric() || c == '_')
        })
}

#[test]
fn every_route_is_documented_and_every_documented_route_exists() {
    let code = code_routes();
    let documented: BTreeSet<(String, String)> = spec::operations()
        .iter()
        .map(|operation| (operation.method.clone(), operation.shape()))
        .collect();
    let exempt: BTreeSet<(String, String)> = UNDOCUMENTED
        .iter()
        .map(|(method, path)| ((*method).to_owned(), spec::shape(path)))
        .collect();
    assert!(code.len() > 50, "route parsing found only {}", code.len());
    let missing: Vec<_> = code
        .difference(&documented)
        .filter(|route| !exempt.contains(route))
        .collect();
    assert!(
        missing.is_empty(),
        "routes missing from openapi.yaml: {missing:?}"
    );
    let stale: Vec<_> = documented.difference(&code).collect();
    assert!(
        stale.is_empty(),
        "openapi.yaml documents routes the API does not serve: {stale:?}"
    );
}
