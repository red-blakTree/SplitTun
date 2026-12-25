//! Split-tunnel rule validation and evaluation.
//!
//! Rules are ordered by ascending `priority`; the first enabled matching rule
//! wins and anything unmatched stays direct (whitelist mode). A domain pattern
//! is a Rust regular expression matched against the whole normalized lowercase
//! domain name, case-insensitively. An app pattern without a slash matches
//! the executable basename and a pattern starting with a slash matches the
//! absolute executable path. A `flatpak` rule matches a Flatpak application ID.

use std::collections::BTreeSet;

use regex::{Regex, RegexBuilder};
use splitun_protocol::{Rule, RuleAction, RuleMatch, validate_flatpak_id};

pub const MAX_DOMAIN_REGEX_LEN: usize = 4096;
/// Maximum number of enabled app rules that can have a per-app DNS listener.
pub const MAX_APP_DNS_LISTENERS: u8 = 64;

#[derive(Debug, Clone)]
pub struct DomainPattern {
    regex: Regex,
    /// The rule is a plain domain literal, so periodic pre-resolution can
    /// enumerate it. General regular expressions cannot be enumerated.
    exact: Option<String>,
}

impl DomainPattern {
    fn parse(raw: &str) -> Result<Self, String> {
        if raw.is_empty() {
            return Err("domain regex must not be empty".into());
        }
        if raw.len() > MAX_DOMAIN_REGEX_LEN {
            return Err(format!(
                "domain regex is longer than {MAX_DOMAIN_REGEX_LEN} bytes"
            ));
        }
        let regex = RegexBuilder::new(&format!("^(?:{raw})$"))
            .case_insensitive(true)
            .build()
            .map_err(|error| format!("invalid regular expression: {error}"))?;
        Ok(Self {
            regex,
            exact: literal_domain(raw),
        })
    }

    pub fn matches(&self, domain: &str) -> bool {
        self.regex.is_match(domain)
    }

    pub fn exact_domain(&self) -> Option<&str> {
        self.exact.as_deref()
    }
}

/// Extract an exact domain when the regex is only an escaped literal domain
/// (optionally wrapped in `^...$`). Used for legacy migration and for periodic
/// pre-resolution; anything with regex operators returns `None`.
fn literal_domain(pattern: &str) -> Option<String> {
    let inner = pattern.strip_prefix('^').unwrap_or(pattern);
    let inner = inner.strip_suffix('$').unwrap_or(inner);
    let mut literal = String::new();
    let mut chars = inner.chars();
    while let Some(character) = chars.next() {
        if character == '\\' {
            let escaped = chars.next()?;
            if !escaped.is_ascii_punctuation() {
                return None;
            }
            literal.push(escaped);
        } else if character.is_ascii_alphanumeric() || character == '-' {
            literal.push(character);
        } else {
            return None;
        }
    }
    if literal.is_empty() {
        return None;
    }
    validate_domain_name(&literal).ok()
}

/// Convert a legacy exact/suffix domain pattern into an equivalent regular
/// expression for [`DomainPattern`].
pub fn legacy_domain_pattern_to_regex(raw: &str) -> Result<String, String> {
    let raw = raw.strip_suffix('.').unwrap_or(raw);
    if let Some(suffix) = raw.strip_prefix('.') {
        if suffix.is_empty() {
            return Err("suffix pattern must not be empty".into());
        }
        let suffix = validate_domain_name(suffix)?;
        Ok(format!("^.+\\.{}$", regex::escape(&suffix)))
    } else {
        if raw.is_empty() {
            return Err("domain pattern must not be empty".into());
        }
        let exact = validate_domain_name(raw)?;
        Ok(format!("^{}$", regex::escape(&exact)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppPattern {
    /// Executable file name, matched against `/proc/<pid>/exe` basename.
    Name(String),
    /// Absolute executable path, matched against `/proc/<pid>/exe` itself.
    Path(String),
    /// Flatpak application ID reported by the launcher or `/proc/<pid>/root/.flatpak-info`.
    Flatpak(String),
}

impl AppPattern {
    fn parse(raw: &str) -> Result<Self, String> {
        if raw.is_empty() {
            return Err("app pattern must not be empty".into());
        }
        if raw.contains('\0') {
            return Err("app pattern must not contain NUL".into());
        }
        if raw.len() > 4096 {
            return Err("app pattern is too long".into());
        }
        if raw.contains('/') {
            if !raw.starts_with('/') {
                return Err("app path pattern must be absolute".into());
            }
            if raw
                .split('/')
                .skip(1)
                .any(|component| component.is_empty() || component == "." || component == "..")
            {
                return Err("app path pattern must be a canonical absolute path".into());
            }
            Ok(Self::Path(raw.to_owned()))
        } else {
            if raw == "." || raw == ".." {
                return Err("app name pattern must not be . or ..".into());
            }
            Ok(Self::Name(raw.to_owned()))
        }
    }

    fn flatpak(pattern: &str) -> Result<Self, String> {
        validate_flatpak_id(pattern)?;
        Ok(Self::Flatpak(pattern.to_owned()))
    }

    pub fn matches(&self, exe_path: &str, flatpak_id: Option<&str>) -> bool {
        match self {
            Self::Name(name) => exe_path.rsplit('/').next() == Some(name),
            Self::Path(path) => exe_path == path,
            Self::Flatpak(app_id) => flatpak_id == Some(app_id.as_str()),
        }
    }
}

#[derive(Debug, Clone)]
pub enum CompiledMatch {
    Domain(DomainPattern),
    App(AppPattern),
}

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub priority: u32,
    pub action: RuleAction,
    pub matcher: CompiledMatch,
}

/// Validated, priority-sorted rules for one daemon session.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    rules: Vec<CompiledRule>,
}

impl Policy {
    pub fn new(rules: &[Rule]) -> Result<Self, String> {
        let mut seen_priorities = BTreeSet::new();
        let mut compiled = Vec::new();
        for rule in rules {
            if !seen_priorities.insert(rule.priority) {
                return Err(format!(
                    "rule priority {} is used more than once",
                    rule.priority
                ));
            }
            let matcher = match &rule.match_rule {
                RuleMatch::Domain { pattern } => {
                    CompiledMatch::Domain(DomainPattern::parse(pattern).map_err(|error| {
                        format!(
                            "rule with priority {}: invalid domain regex {pattern:?}: {error}",
                            rule.priority
                        )
                    })?)
                }
                RuleMatch::App { pattern } => {
                    CompiledMatch::App(AppPattern::parse(pattern).map_err(|error| {
                        format!(
                            "rule with priority {}: invalid app pattern {pattern:?}: {error}",
                            rule.priority
                        )
                    })?)
                }
                RuleMatch::Flatpak { pattern } => {
                    CompiledMatch::App(AppPattern::flatpak(pattern).map_err(|error| {
                        format!(
                            "rule with priority {}: invalid flatpak app id {pattern:?}: {error}",
                            rule.priority
                        )
                    })?)
                }
            };
            if rule.enabled {
                compiled.push(CompiledRule {
                    priority: rule.priority,
                    action: rule.action,
                    matcher,
                });
            }
        }
        compiled.sort_by_key(|rule| rule.priority);
        Ok(Self { rules: compiled })
    }

    /// Enabled rules in ascending priority order.
    pub fn compiled_rules(&self) -> &[CompiledRule] {
        &self.rules
    }

    /// Evaluate a DNS name without a trailing dot; invalid names stay direct.
    pub fn evaluate(&self, domain: &str) -> RuleAction {
        self.match_domain(domain)
            .map(|(_, action)| action)
            .unwrap_or(RuleAction::Direct)
    }

    /// First matching domain rule and its action.
    pub fn match_domain(&self, domain: &str) -> Option<(u32, RuleAction)> {
        let domain = normalize_domain(domain)?;
        self.rules.iter().find_map(|rule| match &rule.matcher {
            CompiledMatch::Domain(pattern) if pattern.matches(&domain) => {
                Some((rule.priority, rule.action))
            }
            _ => None,
        })
    }

    /// First matching executable or Flatpak app rule and its action.
    pub fn match_app(&self, exe_path: &str, flatpak_id: Option<&str>) -> Option<(u32, RuleAction)> {
        self.rules.iter().find_map(|rule| match &rule.matcher {
            CompiledMatch::App(pattern) if pattern.matches(exe_path, flatpak_id) => {
                Some((rule.priority, rule.action))
            }
            _ => None,
        })
    }

    pub fn has_vpn_rules(&self) -> bool {
        self.rules.iter().any(|rule| rule.action == RuleAction::Vpn)
    }

    /// Literal domain names whose effective action is VPN, used for periodic
    /// pre-resolution. General regular expressions cannot be enumerated.
    pub fn vpn_exact_domains(&self) -> Vec<String> {
        let mut domains = BTreeSet::new();
        for rule in &self.rules {
            if let CompiledMatch::Domain(pattern) = &rule.matcher
                && let Some(domain) = pattern.exact_domain()
            {
                domains.insert(domain.to_owned());
            }
        }
        domains
            .into_iter()
            .filter(|domain| self.evaluate(domain) == RuleAction::Vpn)
            .collect()
    }

    /// Priorities of enabled app rules; each needs a cgroup for `socket
    /// cgroupv2` matching.
    pub fn app_rule_priorities(&self) -> Vec<u32> {
        self.rules
            .iter()
            .filter(|rule| matches!(rule.matcher, CompiledMatch::App(_)))
            .map(|rule| rule.priority)
            .collect()
    }

    /// Reject policies that cannot be represented by the fixed pool of
    /// per-app DNS listeners. Disabled and domain rules do not consume slots.
    pub fn validate_app_rule_limit(&self) -> Result<(), String> {
        let count = self
            .rules
            .iter()
            .filter(|rule| matches!(rule.matcher, CompiledMatch::App(_)))
            .count();
        if count > usize::from(MAX_APP_DNS_LISTENERS) {
            return Err(format!(
                "too many app rules for per-app DNS listeners: {count} enabled app rules, \
                 maximum {MAX_APP_DNS_LISTENERS}; remove or disable app rules"
            ));
        }
        Ok(())
    }
}

/// Lowercase and validate a DNS name without a trailing dot. Returns `None`
/// when the name is empty or contains characters outside ASCII hostname labels.
pub fn normalize_domain(input: &str) -> Option<String> {
    validate_domain_name(input).ok()
}

fn validate_domain_name(input: &str) -> Result<String, String> {
    let input = input.strip_suffix('.').unwrap_or(input);
    if input.is_empty() {
        return Err("domain name must not be empty".into());
    }
    if !input.is_ascii() {
        return Err("domain name must be ASCII (use punycode)".into());
    }
    if input.len() > 253 {
        return Err("domain name is longer than 253 bytes".into());
    }
    let normalized = input.to_ascii_lowercase();
    for label in normalized.split('.') {
        if label.is_empty() {
            return Err("domain name contains an empty label".into());
        }
        if label.len() > 63 {
            return Err(format!("domain label {label:?} is longer than 63 bytes"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("domain label {label:?} starts or ends with '-'"));
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(format!(
                "domain label {label:?} contains invalid characters"
            ));
        }
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(pattern: &str, action: RuleAction, priority: u32, enabled: bool) -> Rule {
        Rule {
            match_rule: RuleMatch::Domain {
                pattern: pattern.into(),
            },
            action,
            priority,
            enabled,
        }
    }

    fn app_rule(pattern: &str, action: RuleAction, priority: u32, enabled: bool) -> Rule {
        Rule {
            match_rule: RuleMatch::App {
                pattern: pattern.into(),
            },
            action,
            priority,
            enabled,
        }
    }

    fn flatpak_rule(pattern: &str, action: RuleAction, priority: u32, enabled: bool) -> Rule {
        Rule {
            match_rule: RuleMatch::Flatpak {
                pattern: pattern.into(),
            },
            action,
            priority,
            enabled,
        }
    }

    #[test]
    fn unmatched_domains_are_direct() {
        let policy =
            Policy::new(&[rule("^.+\\.example\\.com$", RuleAction::Vpn, 10, true)]).unwrap();
        assert_eq!(policy.evaluate("example.com"), RuleAction::Direct);
        assert_eq!(policy.evaluate("other.test"), RuleAction::Direct);
    }

    #[test]
    fn regex_matches_the_whole_domain_case_insensitively() {
        let policy = Policy::new(&[rule("^Example\\.COM$", RuleAction::Vpn, 10, true)]).unwrap();
        assert_eq!(policy.evaluate("example.com"), RuleAction::Vpn);
        assert_eq!(policy.evaluate("EXAMPLE.COM."), RuleAction::Vpn);
        assert_eq!(policy.evaluate("www.example.com"), RuleAction::Direct);
    }

    #[test]
    fn regex_supports_groups_and_alternation() {
        let policy = Policy::new(&[rule(
            "^(foo|bar)\\.example\\.com$",
            RuleAction::Vpn,
            10,
            true,
        )])
        .unwrap();
        assert_eq!(policy.evaluate("foo.example.com"), RuleAction::Vpn);
        assert_eq!(policy.evaluate("bar.example.com"), RuleAction::Vpn);
        assert_eq!(policy.evaluate("baz.example.com"), RuleAction::Direct);
    }

    #[test]
    fn suffix_regex_matches_subdomains_but_not_the_suffix() {
        let policy =
            Policy::new(&[rule("^.+\\.example\\.com$", RuleAction::Vpn, 10, true)]).unwrap();
        assert_eq!(policy.evaluate("www.example.com"), RuleAction::Vpn);
        assert_eq!(policy.evaluate("a.b.example.com"), RuleAction::Vpn);
        assert_eq!(policy.evaluate("example.com"), RuleAction::Direct);
        assert_eq!(policy.evaluate("notexample.com"), RuleAction::Direct);
    }

    #[test]
    fn lower_priority_number_wins() {
        let policy = Policy::new(&[
            rule("^.+\\.example\\.com$", RuleAction::Direct, 20, true),
            rule("^.+\\.example\\.com$", RuleAction::Vpn, 10, true),
        ])
        .unwrap();
        assert_eq!(policy.evaluate("www.example.com"), RuleAction::Vpn);
    }

    #[test]
    fn explicit_direct_rule_overrides_vpn_suffix() {
        let policy = Policy::new(&[
            rule("^.+\\.example\\.com$", RuleAction::Vpn, 10, true),
            rule("^direct\\.example\\.com$", RuleAction::Direct, 5, true),
        ])
        .unwrap();
        assert_eq!(policy.evaluate("www.example.com"), RuleAction::Vpn);
        assert_eq!(policy.evaluate("direct.example.com"), RuleAction::Direct);
    }

    #[test]
    fn disabled_rules_are_ignored() {
        let policy = Policy::new(&[rule("^example\\.com$", RuleAction::Vpn, 10, false)]).unwrap();
        assert_eq!(policy.evaluate("example.com"), RuleAction::Direct);
        assert!(!policy.has_vpn_rules());
    }

    #[test]
    fn duplicate_priorities_are_rejected() {
        let error = Policy::new(&[
            rule("^a\\.example\\.com$", RuleAction::Vpn, 10, true),
            rule("^b\\.example\\.com$", RuleAction::Direct, 10, true),
        ])
        .unwrap_err();
        assert!(error.contains("priority 10"), "{error}");
    }

    #[test]
    fn validate_app_rule_limit_counts_only_enabled_app_rules() {
        let mut rules: Vec<Rule> = (0..MAX_APP_DNS_LISTENERS)
            .map(|priority| {
                app_rule(
                    &format!("app{priority}"),
                    RuleAction::Vpn,
                    u32::from(priority),
                    true,
                )
            })
            .collect();
        rules.push(app_rule("disabled-app", RuleAction::Vpn, 64, false));
        rules.push(rule("^example\\.com$", RuleAction::Vpn, 65, true));
        let policy = Policy::new(&rules).unwrap();
        assert!(policy.validate_app_rule_limit().is_ok());

        rules[64].enabled = true;
        let policy = Policy::new(&rules).unwrap();
        let error = policy.validate_app_rule_limit().unwrap_err();
        assert!(error.contains("65 enabled"), "{error}");
        assert!(error.contains("maximum 64"), "{error}");
        assert!(error.contains("remove or disable app rules"), "{error}");
    }

    #[test]
    fn invalid_patterns_are_rejected() {
        for pattern in ["", "(", "[", "*", "(?P<"] {
            assert!(
                Policy::new(&[rule(pattern, RuleAction::Vpn, 1, true)]).is_err(),
                "{pattern:?} should be rejected"
            );
        }
        let too_long = "a".repeat(MAX_DOMAIN_REGEX_LEN + 1);
        assert!(Policy::new(&[rule(&too_long, RuleAction::Vpn, 1, true)]).is_err());
    }

    #[test]
    fn legacy_domain_patterns_convert_to_equivalent_regex() {
        assert_eq!(
            legacy_domain_pattern_to_regex("example.com").unwrap(),
            "^example\\.com$"
        );
        assert_eq!(
            legacy_domain_pattern_to_regex("Example.COM.").unwrap(),
            "^example\\.com$"
        );
        assert_eq!(
            legacy_domain_pattern_to_regex(".example.com").unwrap(),
            "^.+\\.example\\.com$"
        );
        for pattern in ["", ".", "..example.com", "exa mple.com", "-bad.example.com"] {
            assert!(
                legacy_domain_pattern_to_regex(pattern).is_err(),
                "{pattern:?} should be rejected"
            );
        }
    }

    #[test]
    fn pre_resolution_uses_effective_exact_vpn_domains() {
        let policy = Policy::new(&[
            rule("^vpn\\.example\\.com$", RuleAction::Vpn, 10, true),
            rule("^.+\\.example\\.com$", RuleAction::Direct, 20, true),
            rule("^direct\\.example\\.com$", RuleAction::Direct, 30, true),
            rule("^shadowed\\.example\\.com$", RuleAction::Vpn, 15, true),
            rule("^shadowed\\.example\\.com$", RuleAction::Direct, 5, true),
        ])
        .unwrap();
        assert_eq!(
            policy.vpn_exact_domains(),
            vec!["vpn.example.com".to_string()]
        );
    }

    #[test]
    fn non_literal_regex_has_no_pre_resolution_domain() {
        let policy = Policy::new(&[rule(
            "^(foo|bar)\\.example\\.com$",
            RuleAction::Vpn,
            10,
            true,
        )])
        .unwrap();
        assert!(policy.vpn_exact_domains().is_empty());
    }

    #[test]
    fn app_name_matches_only_the_executable_basename() {
        let policy = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10, true)]).unwrap();
        assert_eq!(
            policy.match_app("/usr/bin/curl", None),
            Some((10, RuleAction::Vpn))
        );
        assert_eq!(policy.match_app("/usr/bin/curl-config", None), None);
        assert_eq!(policy.match_app("/opt/curl/tool", None), None);
    }

    #[test]
    fn app_path_matches_only_the_absolute_path() {
        let policy = Policy::new(&[app_rule("/usr/bin/curl", RuleAction::Vpn, 10, true)]).unwrap();
        assert_eq!(
            policy.match_app("/usr/bin/curl", None),
            Some((10, RuleAction::Vpn))
        );
        assert_eq!(policy.match_app("/usr/local/bin/curl", None), None);
    }

    #[test]
    fn app_rules_use_priority_order() {
        let policy = Policy::new(&[
            app_rule("curl", RuleAction::Vpn, 20, true),
            app_rule("/usr/bin/curl", RuleAction::Direct, 10, true),
        ])
        .unwrap();
        assert_eq!(
            policy.match_app("/usr/bin/curl", None),
            Some((10, RuleAction::Direct))
        );
        assert_eq!(
            policy.match_app("/usr/local/bin/curl", None),
            Some((20, RuleAction::Vpn))
        );
    }

    #[test]
    fn flatpak_rules_match_only_the_application_id() {
        let policy = Policy::new(&[flatpak_rule(
            "org.mozilla.firefox",
            RuleAction::Vpn,
            10,
            true,
        )])
        .unwrap();
        assert_eq!(
            policy.match_app("/usr/bin/flatpak", Some("org.mozilla.firefox")),
            Some((10, RuleAction::Vpn))
        );
        assert_eq!(
            policy.match_app("/usr/bin/flatpak", Some("org.gnome.Calculator")),
            None
        );
        assert_eq!(policy.match_app("/usr/bin/flatpak", None), None);
        assert_eq!(policy.match_app("/usr/bin/firefox", None), None);
        assert_eq!(policy.app_rule_priorities(), vec![10]);
    }

    #[test]
    fn flatpak_and_executable_rules_share_priority_order() {
        let policy = Policy::new(&[
            flatpak_rule("org.mozilla.firefox", RuleAction::Vpn, 20, true),
            app_rule("/usr/bin/flatpak", RuleAction::Direct, 10, true),
        ])
        .unwrap();
        assert_eq!(
            policy.match_app("/usr/bin/flatpak", Some("org.mozilla.firefox")),
            Some((10, RuleAction::Direct))
        );

        let policy = Policy::new(&[
            flatpak_rule("org.mozilla.firefox", RuleAction::Direct, 10, true),
            app_rule("/usr/bin/flatpak", RuleAction::Vpn, 20, true),
        ])
        .unwrap();
        assert_eq!(
            policy.match_app("/usr/bin/flatpak", Some("org.mozilla.firefox")),
            Some((10, RuleAction::Direct))
        );
    }

    #[test]
    fn app_and_domain_rules_are_matched_independently() {
        let policy = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10, true)]).unwrap();
        assert_eq!(policy.evaluate("curl"), RuleAction::Direct);
        assert_eq!(policy.match_app("/usr/bin/wget", None), None);
        assert!(policy.has_vpn_rules());
    }

    #[test]
    fn disabled_app_rules_are_ignored() {
        let policy = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10, false)]).unwrap();
        assert_eq!(policy.match_app("/usr/bin/curl", None), None);
        assert!(policy.app_rule_priorities().is_empty());
    }

    #[test]
    fn duplicate_priorities_across_rule_types_are_rejected() {
        let error = Policy::new(&[
            rule("^example\\.com$", RuleAction::Vpn, 10, true),
            app_rule("curl", RuleAction::Vpn, 10, true),
        ])
        .unwrap_err();
        assert!(error.contains("priority 10"), "{error}");
    }

    #[test]
    fn invalid_app_patterns_are_rejected() {
        for pattern in [
            "",
            "bin/curl",
            "/usr/bin/",
            "/usr/./curl",
            "/usr/../curl",
            ".",
            "..",
        ] {
            assert!(
                Policy::new(&[app_rule(pattern, RuleAction::Vpn, 1, true)]).is_err(),
                "{pattern:?} should be rejected"
            );
        }

        for pattern in ["", "firefox", "org..example", "org.example/App"] {
            assert!(
                Policy::new(&[flatpak_rule(pattern, RuleAction::Vpn, 1, true)]).is_err(),
                "{pattern:?} should be rejected"
            );
        }
    }
}
