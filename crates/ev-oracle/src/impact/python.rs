//! Refine a module selection using existing definitions and explicit imports.
use super::{identifier, Inventory, Set};
use std::collections::BTreeMap;

// Only old-side spans and identifier references affect the graph. Every
// executable, path and unittest selector still comes from the base.
impl Inventory {
    /// Record old-side modified line spans and `from ... import ...` deltas for a Python diff.
    pub fn record_python_diff(&mut self, path: &str, diff: &str) {
        let mut spans = vec![];
        let mut chunks = diff.split("\n@@ -");
        chunks.next();
        for chunk in chunks {
            let Some((header, lines)) = chunk.split_once('\n') else {
                return;
            };
            let Some((old, _)) = header.split_once(' ') else {
                return;
            };
            let (pos, len) = old.split_once(',').unwrap_or((old, "1"));
            let (Ok(start), Ok(count)) = (pos.parse::<usize>(), len.parse::<usize>()) else {
                return;
            };
            let Some(end) = start.checked_add(count.saturating_sub(1)) else {
                return;
            };
            let added: Vec<_> = lines.lines().filter_map(|l| l.strip_prefix('+')).collect();
            if added.iter().any(|l| {
                !l.is_empty()
                    && !l.starts_with(char::is_whitespace)
                    && !l.starts_with(['#', ')'])
                    && !l.starts_with("from ")
            }) {
                return;
            }
            if let Some((module, old_names)) = lines
                .lines()
                .next()
                .and_then(|l| l.strip_prefix("-from "))
                .and_then(|l| l.split_once(" import "))
            {
                let new = added.join(" ");
                if let Some((new_module, new_names)) = new
                    .strip_prefix("from ")
                    .and_then(|l| l.split_once(" import "))
                {
                    if module != new_module
                        || old_names.contains('(')
                        || [old_names, new_names]
                            .iter()
                            .any(|s| s.contains(" as ") || s.contains(['*', '#', ';']))
                    {
                        return;
                    }
                    let a: Set = words(old_names).map(str::to_owned).collect();
                    let b: Set = words(new_names).map(str::to_owned).collect();
                    self.import_changes.insert(
                        (path.into(), start),
                        a.symmetric_difference(&b).cloned().collect(),
                    );
                }
            }
            spans.push((start, end));
        }
        if !spans.is_empty() {
            self.edits.insert(path.into(), spans);
        }
    }
}

fn definitions(source: &str) -> Vec<(usize, &str, &str)> {
    let mut blocks = vec![];
    let mut offset = 0;
    for (index, line) in source.split_inclusive('\n').enumerate() {
        if !line.starts_with(char::is_whitespace) && !line.starts_with(['#', ')', ']', '}']) {
            let symbol = line
                .strip_prefix("def ")
                .or_else(|| line.strip_prefix("class "))
                .and_then(|s| s.split(['(', ':', '[']).next())
                .filter(|s| identifier(s))
                .unwrap_or("");
            blocks.push((index + 1, symbol, offset));
        }
        offset += line.len();
    }
    blocks
        .iter()
        .enumerate()
        .map(|(i, &(start, key, pos))| {
            (
                start,
                key,
                &source[pos..blocks.get(i + 1).map_or(source.len(), |v| v.2)],
            )
        })
        .collect()
}
fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|ch: char| !ch.is_alphanumeric() && ch != '_')
        .filter(|w| !w.is_empty())
}
pub(super) fn affected_symbols(inv: &Inventory, changed: &[String]) -> Option<Set> {
    let mut touched = Set::new();
    for path in changed {
        let blocks = definitions(inv.files.get(path)?);
        let mut local = Set::new();
        for &(start, end) in inv.edits.get(path)? {
            let &(line, key, body) = blocks.iter().rev().find(|b| b.0 <= start)?;
            if end >= line + body.lines().count() {
                return None;
            }
            if key.is_empty() {
                if let Some(delta) = inv.import_changes.get(&(path.clone(), start)) {
                    local.extend(delta.iter().cloned());
                    continue;
                }
                // Attribute edits to a from-import to every consumer of the old
                // bindings. Star imports and module-level logic stay broad.
                let (_, bindings) = body.strip_prefix("from ")?.split_once(" import ")?;
                if bindings.contains('*') || bindings.contains(';') {
                    return None;
                }
                let affected = if start > line {
                    body.lines()
                        .skip(start - line)
                        .take(end - start + 1)
                        .collect::<Vec<_>>()
                        .join(" ")
                } else {
                    bindings.into()
                };
                local.extend(words(&affected).filter(|w| *w != "as").map(str::to_owned));
            } else {
                touched.insert(key.to_owned());
            }
        }
        // A binding imported into this file does not change the same
        // library binding imported independently in another file.
        if !local.is_empty() {
            for (_, symbol, body) in blocks {
                if !symbol.is_empty() && words(body).any(|w| local.contains(w)) {
                    touched.insert(symbol.into());
                }
            }
        }
    }
    if touched.is_empty() {
        return None;
    }
    let mut callers: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (path, source) in &inv.files {
        if !path.ends_with(".py") || super::suite(path).is_some() {
            continue;
        }
        for (_, symbol, body) in definitions(source) {
            if !symbol.is_empty() {
                // Examples in docstrings often mention unrelated APIs.
                let mut doc = false;
                for line in body.lines() {
                    let quotes = line.matches("\"\"\"").count();
                    let prose = doc || line.trim_start().starts_with("\"\"\"");
                    if quotes % 2 == 1 {
                        doc = !doc;
                    }
                    if prose || line.trim_start().starts_with('#') {
                        continue;
                    }
                    for w in words(line) {
                        callers.entry(w).or_default().push(symbol);
                    }
                }
            }
        }
    }
    let mut pending: Vec<_> = touched.iter().cloned().collect();
    while let Some(symbol) = pending.pop() {
        if let Some(deps) = callers.get(symbol.as_str()) {
            for &dep in deps {
                if touched.insert(dep.to_owned()) {
                    pending.push(dep.to_owned());
                }
            }
        }
    }
    Some(touched)
}
// Include inherited cases and tests using a shared helper. A free-standing
// reference (e.g. module initialization) requires running that entire module.
pub(super) fn classes(source: &str, symbols: &Set) -> Option<Set> {
    let blocks = definitions(source);
    let mut refs = symbols.clone();
    let mut classes = Set::new();
    loop {
        let prev = refs.len();
        for &(_, key, body) in &blocks {
            if !words(body).any(|s| refs.contains(s)) {
                continue;
            }
            if key.is_empty() {
                return None;
            }
            refs.insert(key.into());
            if body.starts_with("class ") && body.lines().next()?.contains("TestCase") {
                classes.insert(key.into());
            }
        }
        if prev == refs.len() {
            break;
        }
    }
    if classes.is_empty() && refs.len() > symbols.len() {
        return None;
    }
    Some(classes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn import_changes_stay_local_and_dont_supply_selectors() {
        let mut inv = Inventory::default();
        inv.files.insert("calc.py".into(),"from lib import one, two\ndef total():\n    return two()\ndef value():\n    return one()".into());
        inv.files.insert(
            "other.py".into(),
            "from lib import two\ndef unrelated():\n    return two()".into(),
        );
        inv.record_python_diff(
            "calc.py",
            "diff\n@@ -1 +1 @@\n-from lib import one, two\n+from lib import one, surprise\n",
        );
        assert_eq!(
            affected_symbols(&inv, &["calc.py".into()]).unwrap(),
            Set::from(["total".into()])
        );
    }

    #[test]
    fn new_top_level_logic_disables_class_refinement() {
        let mut inv = Inventory::default();
        inv.record_python_diff("a.py", "diff\n@@ -1,0 +2 @@\n+def other(): pass\n");
        assert!(inv.edits.is_empty());
    }
}
