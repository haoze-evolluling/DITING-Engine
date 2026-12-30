use std::collections::HashMap;

use crate::host::normalize_host;

pub const NO_RULES: &str = "/* DITING: no cosmetic rules loaded */";

pub const INVALID_RULES: &str = "/* DITING: invalid cosmetic rules */";

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DomainRules {
    pub hide: Vec<String>,
    pub exception: Vec<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Rules {
    pub global_hide: Vec<String>,
    pub global_exception: Vec<String>,
    pub domains: HashMap<String, DomainRules>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleSet {
    Empty,
    Invalid,
    Loaded(Rules),
}

impl RuleSet {
    pub fn is_empty(&self) -> bool {
        matches!(self, RuleSet::Empty)
    }

    pub fn render(&self, host: &str) -> String {
        match self {
            RuleSet::Empty => NO_RULES.to_string(),
            RuleSet::Invalid => INVALID_RULES.to_string(),
            RuleSet::Loaded(rules) => rules.render(host),
        }
    }
}

impl Rules {
    fn render(&self, host: &str) -> String {
        let mut hide: Vec<&str> = self.global_hide.iter().map(String::as_str).collect();
        let mut exceptions: Vec<&str> = self.global_exception.iter().map(String::as_str).collect();

        let host = normalize_host(host);
        for_each_host_suffix(&host, |domain| {
            let Some(entry) = self.domains.get(domain) else {
                return;
            };
            hide.extend(entry.hide.iter().map(String::as_str));
            exceptions.extend(entry.exception.iter().map(String::as_str));
        });
        hide.sort_unstable();
        hide.dedup();
        exceptions.sort_unstable();
        exceptions.dedup();

        let mut css = String::new();
        for selector in hide
            .iter()
            .copied()
            .filter(|selector| exceptions.binary_search(selector).is_err())
        {
            css.push_str(selector);
            css.push_str(" { display: none !important; }\n");
        }
        for selector in exceptions {
            css.push_str(selector);
            css.push_str(" { display: revert !important; }\n");
        }
        css
    }
}

fn for_each_host_suffix(host: &str, mut visit: impl FnMut(&str)) {
    if host.is_empty() {
        return;
    }
    let mut remaining = host;
    loop {
        visit(remaining);
        match remaining.find('.') {
            None => return,
            Some(index) if index == remaining.len() - 1 => return,
            Some(index) => remaining = &remaining[index + 1..],
        }
    }
}

pub fn host_suffixes(host: &str) -> Vec<String> {
    let normalized = normalize_host(host);
    let mut suffixes = Vec::new();
    for_each_host_suffix(&normalized, |suffix| suffixes.push(suffix.to_string()));
    suffixes
}

#[cfg(test)]
mod tests;
