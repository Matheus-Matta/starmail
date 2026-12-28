//! The operations of `openapi.yaml`, read without a YAML parser: the
//! document keeps every path at two spaces and every method at four.

#![allow(dead_code)]

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Operation {
    pub method: String,
    /// The path as written, with `{name}` parameters.
    pub path: String,
}

impl Operation {
    /// The path with every parameter written `{}`, for comparisons.
    pub fn shape(&self) -> String {
        shape(&self.path)
    }

    /// The names of the path's parameters, in order.
    pub fn params(&self) -> Vec<String> {
        self.path
            .split('/')
            .filter_map(|segment| segment.strip_prefix('{')?.strip_suffix('}'))
            .map(str::to_owned)
            .collect()
    }
}

pub fn shape(path: &str) -> String {
    let shaped: Vec<&str> = path
        .split('/')
        .map(|segment| {
            if segment.starts_with('{') {
                "{}"
            } else {
                segment
            }
        })
        .collect();
    let joined = shaped.join("/");
    match joined.strip_suffix('/') {
        Some(trimmed) if !trimmed.is_empty() => trimmed.to_owned(),
        _ => joined,
    }
}

pub fn operations() -> Vec<Operation> {
    let text = include_str!("../../openapi.yaml");
    let mut operations = Vec::new();
    let mut in_paths = false;
    let mut current: Option<String> = None;
    for line in text.lines() {
        if !line.starts_with(' ') {
            in_paths = line.starts_with("paths:");
            current = None;
            continue;
        }
        if !in_paths {
            continue;
        }
        if let Some(rest) = line.strip_prefix("  /") {
            current = rest.strip_suffix(':').map(|path| format!("/{path}"));
            continue;
        }
        if let (Some(path), Some(rest)) = (&current, line.strip_prefix("    ")) {
            for method in ["get", "post", "put", "patch", "delete"] {
                if rest.strip_prefix(method).is_some_and(|tail| tail == ":") {
                    operations.push(Operation {
                        method: method.to_uppercase(),
                        path: path.clone(),
                    });
                }
            }
        }
    }
    operations.sort();
    operations
}
