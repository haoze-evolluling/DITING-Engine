//! Scriptlet rule store and the injected page-side runtime.
//!
//! The runtime is a small, dependency-free JavaScript shim injected into
//! MITM'd HTML pages. It is adapted from BlockAds' GPL-3.0 scriptlet runtime
//! (same license as this project) and keeps the same six scriptlets so the
//! behaviour users see matches the reference implementation.

use std::collections::{HashMap, HashSet};

use diting_cosmetic_core::host::{normalize_host, query_escape};

pub const SCRIPTLET_PATH: &str = "/scriptlets.js";

pub const RUNTIME_JS: &str = r#"(function(){"use strict";
if(window.__diting_filter)return;
var ns=Object.create(null);

function getOwner(path){
  var parts=path.split(".");var owner=window;
  for(var i=0;i<parts.length-1;i++){
    if(owner==null)return null;
    owner=owner[parts[i]];
  }
  return owner==null?null:{owner:owner,prop:parts[parts.length-1]};
}

ns["set-constant"]=function(path,value){
  var o=getOwner(path);if(!o)return;
  var v=value;
  if(value==="true")v=true;else if(value==="false")v=false;
  else if(value==="null")v=null;else if(value==="undefined")v=undefined;
  else if(value==="noopFunc")v=function(){};
  else if(value==="trueFunc")v=function(){return true;};
  else if(value==="falseFunc")v=function(){return false;};
  else if(/^-?\d+(\.\d+)?$/.test(value))v=parseFloat(value);
  try{Object.defineProperty(o.owner,o.prop,{get:function(){return v;},set:function(){},configurable:false});}catch(e){}
};

ns["abort-on-property-read"]=function(path){
  var o=getOwner(path);if(!o)return;
  var msg="Aborted by DITING: read "+path;
  try{Object.defineProperty(o.owner,o.prop,{get:function(){throw new ReferenceError(msg);},configurable:false});}catch(e){}
};

ns["abort-on-property-write"]=function(path){
  var o=getOwner(path);if(!o)return;
  var msg="Aborted by DITING: write "+path;
  try{Object.defineProperty(o.owner,o.prop,{set:function(){throw new ReferenceError(msg);},configurable:false});}catch(e){}
};

ns["prevent-fetch"]=function(pattern){
  var rx=pattern?new RegExp(pattern.replace(/\*/g,".*")):/.*/;
  var orig=window.fetch;if(!orig)return;
  window.fetch=function(input){
    var url=typeof input==="string"?input:(input&&input.url)||"";
    if(rx.test(url))return Promise.resolve(new Response("",{status:200}));
    return orig.apply(this,arguments);
  };
};

ns["prevent-xhr"]=function(pattern){
  var rx=pattern?new RegExp(pattern.replace(/\*/g,".*")):/.*/;
  var X=window.XMLHttpRequest;if(!X||!X.prototype||!X.prototype.open)return;
  var origOpen=X.prototype.open;
  X.prototype.open=function(method,url){
    if(rx.test(String(url))){this.__ditingBlocked=true;return origOpen.call(this,method,"data:text/plain,");}
    return origOpen.apply(this,arguments);
  };
};

ns["noeval"]=function(){
  try{Object.defineProperty(window,"eval",{value:function(){throw new Error("eval blocked by DITING");},configurable:false});}catch(e){}
};

window.__diting_filter={
  loaded:true,
  version:"diting-scriptlets-1",
  invoke:function(name,args){
    var fn=ns[name];if(!fn)return;
    try{fn.apply(null,args||[]);}catch(e){}
  }
};
})();
"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptletRule {
    pub domains: Vec<String>,
    pub name: String,
    pub args: Vec<String>,
    pub exception: bool,
}

#[derive(Debug, Default)]
pub struct ScriptletStore {
    rules: Vec<ScriptletRule>,
    all: Vec<usize>,
    by_host: HashMap<String, Vec<usize>>,
    exceptions: Vec<usize>,
    exceptions_by_host: HashMap<String, Vec<usize>>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawRule {
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    name: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    is_exception: bool,
}

impl ScriptletStore {
    pub fn from_json(payload: &str) -> Result<ScriptletStore, String> {
        if payload.trim().is_empty() {
            return Ok(ScriptletStore::default());
        }
        let raw: Vec<RawRule> = serde_json::from_str(payload)
            .map_err(|error| format!("SetScriptletRules: invalid JSON: {error}"))?;
        Ok(ScriptletStore::new(
            raw.into_iter()
                .map(|rule| ScriptletRule {
                    domains: rule.domains,
                    name: rule.name.trim().to_string(),
                    args: rule.args,
                    exception: rule.is_exception,
                })
                .collect(),
        ))
    }

    pub fn new(rules: Vec<ScriptletRule>) -> ScriptletStore {
        let mut store = ScriptletStore::default();
        for mut rule in rules {
            rule.domains = normalize_scriptlet_domains(&rule.domains);
            let positive: Vec<String> = rule
                .domains
                .iter()
                .filter(|domain| !domain.starts_with('~'))
                .cloned()
                .collect();
            let exception = rule.exception;
            let index = store.rules.len();
            store.rules.push(rule);
            if exception {
                if positive.is_empty() {
                    store.exceptions.push(index);
                } else {
                    for domain in positive {
                        store
                            .exceptions_by_host
                            .entry(domain)
                            .or_default()
                            .push(index);
                    }
                }
                continue;
            }
            if positive.is_empty() {
                store.all.push(index);
            } else {
                for domain in positive {
                    store.by_host.entry(domain).or_default().push(index);
                }
            }
        }
        store
    }

    pub fn is_empty(&self) -> bool {
        self.all.is_empty()
            && self.by_host.is_empty()
            && self.exceptions.is_empty()
            && self.exceptions_by_host.is_empty()
    }

    pub fn has_rules_for(&self, host: &str) -> bool {
        !self.matches(host).is_empty()
    }

    pub fn invocations_js(&self, host: &str) -> String {
        let rules = self.matches(host);
        if rules.is_empty() {
            return String::new();
        }
        let mut body = String::from("(function(){var run=function(){\n");
        for rule in rules {
            let name = serde_json::to_string(&rule.name).unwrap_or_else(|_| "\"\"".into());
            let args = serde_json::to_string(&rule.args).unwrap_or_else(|_| "[]".into());
            body.push_str("window.__diting_filter.invoke(");
            body.push_str(&name);
            body.push(',');
            body.push_str(&args);
            body.push_str(");\n");
        }
        body.push_str(
            "};if(window.__diting_filter&&window.__diting_filter.loaded){run();}else{\
             var t=setInterval(function(){if(window.__diting_filter&&window.__diting_filter.loaded){\
             clearInterval(t);run();}},10);setTimeout(function(){clearInterval(t);},5000);}})();\n",
        );
        body
    }

    pub fn script_for(&self, host: &str) -> String {
        let invocations = self.invocations_js(host);
        if invocations.is_empty() {
            return String::new();
        }
        let mut out = String::with_capacity(RUNTIME_JS.len() + invocations.len());
        out.push_str(RUNTIME_JS);
        out.push_str(&invocations);
        out
    }

    fn matches(&self, host: &str) -> Vec<&ScriptletRule> {
        let host = normalize_host(host);
        if host.is_empty() {
            return Vec::new();
        }
        let mut exception_indices: Vec<usize> = self
            .exceptions
            .iter()
            .copied()
            .filter(|&index| !negated_for(&self.rules[index], &host))
            .collect();
        for_each_host_suffix(&host, |domain| {
            if let Some(indices) = self.exceptions_by_host.get(domain) {
                exception_indices.extend(
                    indices
                        .iter()
                        .copied()
                        .filter(|&index| !negated_for(&self.rules[index], &host)),
                );
            }
        });
        exception_indices.sort_unstable();
        exception_indices.dedup();
        let exceptions: Vec<&ScriptletRule> = exception_indices
            .into_iter()
            .map(|index| &self.rules[index])
            .collect();

        let mut matched: Vec<usize> = self
            .all
            .iter()
            .copied()
            .filter(|&index| {
                let rule = &self.rules[index];
                !negated_for(rule, &host) && !suppressed(rule, &exceptions)
            })
            .collect();
        for_each_host_suffix(&host, |domain| {
            let Some(indices) = self.by_host.get(domain) else {
                return;
            };
            for &index in indices {
                let rule = &self.rules[index];
                if !negated_for(rule, &host) && !suppressed(rule, &exceptions) {
                    matched.push(index);
                }
            }
        });
        matched.sort_unstable();
        matched.dedup();
        matched
            .into_iter()
            .map(|index| &self.rules[index])
            .collect()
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

fn domain_matches(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

fn normalize_scriptlet_domains(domains: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut normalized = Vec::with_capacity(domains.len());
    for domain in domains
        .iter()
        .filter_map(|domain| normalize_scriptlet_domain(domain))
    {
        if seen.insert(domain.clone()) {
            normalized.push(domain);
        }
    }
    normalized
}

fn normalize_scriptlet_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('~') {
        let host = normalize_host(rest);
        return (!host.is_empty()).then(|| format!("~{host}"));
    }
    let host = normalize_host(trimmed);
    (!host.is_empty()).then_some(host)
}

fn negated_for(rule: &ScriptletRule, host: &str) -> bool {
    rule.domains.iter().any(|domain| {
        domain
            .strip_prefix('~')
            .is_some_and(|bare| domain_matches(host, bare))
    })
}

fn suppressed(rule: &ScriptletRule, exceptions: &[&ScriptletRule]) -> bool {
    exceptions.iter().any(|exception| {
        if exception.name.is_empty() {
            return true;
        }
        if !exception.name.eq_ignore_ascii_case(&rule.name) {
            return false;
        }
        exception.args.is_empty() || exception.args == rule.args
    })
}

pub fn scriptlet_tag(host: &str, asset_host: &str) -> String {
    let normalized = normalize_host(host);
    let mut src = format!("https://{asset_host}{SCRIPTLET_PATH}");
    if !normalized.is_empty() {
        src.push_str("?h=");
        src.push_str(&query_escape(&normalized));
    }
    format!(r#"<script src="{src}"></script>"#)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> ScriptletStore {
        ScriptletStore::from_json(
            r#"[
                {"domains":["example.com"],"name":"set-constant","args":["foo","false"],"isException":false},
                {"domains":["example.com"],"name":"noeval","args":[],"isException":true},
                {"domains":[],"name":"abort-on-property-read","args":["ads"],"isException":false}
            ]"#,
        )
        .expect("valid payload")
    }

    #[test]
    fn rules_apply_to_subdomains_and_global_rules() {
        let store = store();
        let js = store.invocations_js("www.example.com");
        assert!(js.contains("set-constant"));
        assert!(!js.contains("noeval"), "exception suppresses the rule");
        assert!(js.contains("abort-on-property-read"));
    }

    #[test]
    fn an_empty_exception_disables_every_scriptlet_on_the_domain() {
        let store = ScriptletStore::from_json(
            r#"[{"domains":["example.com"],"name":"","args":[],"isException":true}]"#,
        )
        .expect("valid payload");
        assert!(store.invocations_js("example.com").is_empty());
    }

    #[test]
    fn the_script_tag_escapes_the_host() {
        assert_eq!(
            scriptlet_tag("a.example.com:443", "local.test"),
            r#"<script src="https://local.test/scriptlets.js?h=a.example.com"></script>"#
        );
    }

    #[test]
    fn scriptlet_domains_are_normalized() {
        let store = ScriptletStore::from_json(
            r#"[{"domains":["Example.COM."],"name":"set-constant","args":["foo","false"],"isException":false},
                {"domains":["Example.COM.","~Safe.Example.COM."],"name":"noeval","args":[],"isException":false}]"#,
        )
        .expect("valid payload");
        let ads = store.invocations_js("ads.example.com");
        assert!(ads.contains("set-constant"), "{ads}");
        assert!(ads.contains("noeval"), "{ads}");
        let safe = store.invocations_js("safe.example.com");
        assert!(safe.contains("set-constant"), "{safe}");
        assert!(!safe.contains("noeval"), "{safe}");
    }

    #[test]
    fn a_rule_listed_for_several_matching_domains_is_invoked_once() {
        let store = ScriptletStore::from_json(
            r#"[{"domains":["example.com","www.example.com","example.com"],"name":"set-constant","args":["foo","false"],"isException":false},
                {"domains":["example.com","www.example.com"],"name":"noeval","args":[],"isException":true},
                {"domains":["example.com","www.example.com"],"name":"noeval","args":[],"isException":false}]"#,
        )
        .expect("valid payload");
        let js = store.invocations_js("www.example.com");
        assert_eq!(
            js.matches("window.__diting_filter.invoke(").count(),
            1,
            "{js}"
        );
        assert!(js.contains("set-constant"), "{js}");
        assert!(!js.contains("noeval"), "{js}");
    }

    #[test]
    fn scriptlet_invocations_follow_configuration_order() {
        let store = ScriptletStore::from_json(
            r#"[{"domains":["example.com","www.example.com"],"name":"a","args":[],"isException":false},
                {"domains":[],"name":"b","args":[],"isException":false},
                {"domains":["www.example.com"],"name":"c","args":[],"isException":false}]"#,
        )
        .expect("valid payload");
        let js = store.invocations_js("www.example.com");
        let a = js.find("\"a\"").expect("rule a");
        let b = js.find("\"b\"").expect("rule b");
        let c = js.find("\"c\"").expect("rule c");
        assert!(a < b && b < c, "{js}");
        let matched: Vec<&str> = store
            .matches("www.example.com")
            .iter()
            .map(|rule| rule.name.as_str())
            .collect();
        assert_eq!(matched, vec!["a", "b", "c"]);
    }
}
