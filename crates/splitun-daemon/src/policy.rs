//! Split-tunnel rule validation and evaluation.
//!
//! Rules are ordered by ascending `priority`; the first enabled matching rule
//! wins and anything unmatched stays direct (whitelist mode). An exact domain
//! pattern matches only that name; a pattern with a leading dot matches its
//! subdomains, not the suffix itself. An app pattern without a slash matches
//! the executable basename and a pattern starting with a slash matches the
//! absolute executable path.

use std::collections::BTreeSet;

use splitun_protocol::{Rule, RuleAction, RuleMatch};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainPattern {
    Exact(String),
    Suffix(String),
}

impl DomainPattern {
    fn parse(raw: &str) -> Result<Self, String> {
        let raw = raw.strip_suffix('.').unwrap_or(raw);
        if let Some(suffix) = raw.strip_prefix('.') {
            if suffix.is_empty() {
                return Err("suffix pattern must not be empty".into());
            }
            Ok(Self::Suffix(validate_domain_name(suffix)?))
        } else {
            if raw.is_empty() {
                return Err("domain pattern must not be empty".into());
            }
            Ok(Self::Exact(validate_domain_name(raw)?))
        }
    }

    pub fn matches(&self, domain: &str) -> bool {
        match self {
            Self::Exact(pattern) => domain == pattern,
            Self::Suffix(suffix) => domain
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.')),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppPattern {
    /// Executable file name, matched against `/proc/<pid>/exe` basename.
    Name(String),
    /// Absolute executable path, matched against `/proc/<pid>/exe` itself.
    Path(String),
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

    pub fn matches(&self, exe_path: &str) -> bool {
        match self {
            Self::Name(name) => exe_path.rsplit('/').next() == Some(name),
            Self::Path(path) => exe_path == path,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompiledMatch {
    Domain(DomainPattern),
    App(AppPattern),
}

#[derive(Debug, Clone, PartialEq, Eq)]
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
                            "rule with priority {}: invalid domain pattern {pattern:?}: {error}",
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

    /// First matching app rule and its action for an executable path.
    pub fn match_app(&self, exe_path: &str) -> Option<(u32, RuleAction)> {
        self.rules.iter().find_map(|rule| match &rule.matcher {
            CompiledMatch::App(pattern) if pattern.matches(exe_path) => {
                Some((rule.priority, rule.action))
            }
            _ => None,
        })
    }

    pub fn has_vpn_rules(&self) -> bool {
        self.rules.iter().any(|rule| rule.action == RuleAction::Vpn)
    }

    /// Whether any domain rule routes traffic into the tunnel. App rules do not
    /// require VPN DNS servers, so callers use this for DNS-related warnings.
    pub fn has_vpn_domain_rules(&self) -> bool {
        self.rules.iter().any(|rule| {
            rule.action == RuleAction::Vpn && matches!(rule.matcher, CompiledMatch::Domain(_))
        })
    }

    /// Exact names whose effective action is VPN, used for periodic
    /// pre-resolution. Suffix patterns cannot be enumerated.
    pub fn vpn_exact_domains(&self) -> Vec<String> {
        let mut domains = BTreeSet::new();
        for rule in &self.rules {
            if let CompiledMatch::Domain(DomainPattern::Exact(domain)) = &rule.matcher {
                domains.insert(domain.clone());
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

    #[test]
    fn unmatched_domains_are_direct() {
        let policy = Policy::new(&[rule(".example.com", RuleAction::Vpn, 10, true)]).unwrap();
        assert_eq!(policy.evaluate("example.com"), RuleAction::Direct);
        assert_eq!(policy.evaluate("other.test"), RuleAction::Direct);
    }

    #[test]
    fn exact_pattern_matches_only_the_apex() {
        let policy = Policy::new(&[rule("example.com", RuleAction::Vpn, 10, true)]).unwrap();
        assert_eq!(policy.evaluate("example.com"), RuleAction::Vpn);
        assert_eq!(policy.evaluate("www.example.com"), RuleAction::Direct);
    }

    #[test]
    fn suffix_pattern_matches_subdomains_but_not_the_suffix() {
        let policy = Policy::new(&[rule(".example.com", RuleAction::Vpn, 10, true)]).unwrap();
        assert_eq!(policy.evaluate("www.example.com"), RuleAction::Vpn);
        assert_eq!(policy.evaluate("a.b.example.com"), RuleAction::Vpn);
        assert_eq!(policy.evaluate("example.com"), RuleAction::Direct);
        assert_eq!(policy.evaluate("notexample.com"), RuleAction::Direct);
    }

    #[test]
    fn lower_priority_number_wins() {
        let policy = Policy::new(&[
            rule(".example.com", RuleAction::Direct, 20, true),
            rule(".example.com", RuleAction::Vpn, 10, true),
        ])
        .unwrap();
        assert_eq!(policy.evaluate("www.example.com"), RuleAction::Vpn);
    }

    #[test]
    fn explicit_direct_rule_overrides_vpn_suffix() {
        let policy = Policy::new(&[
            rule(".example.com", RuleAction::Vpn, 10, true),
            rule("direct.example.com", RuleAction::Direct, 5, true),
        ])
        .unwrap();
        assert_eq!(policy.evaluate("www.example.com"), RuleAction::Vpn);
        assert_eq!(policy.evaluate("direct.example.com"), RuleAction::Direct);
    }

    #[test]
    fn disabled_rules_are_ignored() {
        let policy = Policy::new(&[rule("example.com", RuleAction::Vpn, 10, false)]).unwrap();
        assert_eq!(policy.evaluate("example.com"), RuleAction::Direct);
        assert!(!policy.has_vpn_rules());
    }

    #[test]
    fn duplicate_priorities_are_rejected() {
        let error = Policy::new(&[
            rule("a.example.com", RuleAction::Vpn, 10, true),
            rule("b.example.com", RuleAction::Direct, 10, true),
        ])
        .unwrap_err();
        assert!(error.contains("priority 10"), "{error}");
    }

    #[test]
    fn invalid_patterns_are_rejected() {
        for pattern in [
            "",
            ".",
            "..example.com",
            "exa mple.com",
            "-bad.example.com",
            "*.example.com",
        ] {
            assert!(
                Policy::new(&[rule(pattern, RuleAction::Vpn, 1, true)]).is_err(),
                "{pattern:?} should be rejected"
            );
        }
    }

    #[test]
    fn names_are_normalized_case_and_trailing_dot() {
        let policy = Policy::new(&[rule("Example.COM", RuleAction::Vpn, 1, true)]).unwrap();
        assert_eq!(policy.evaluate("example.com"), RuleAction::Vpn);
        assert_eq!(policy.evaluate("EXAMPLE.COM."), RuleAction::Vpn);
    }

    #[test]
    fn pre_resolution_uses_effective_exact_vpn_domains() {
        let policy = Policy::new(&[
            rule("vpn.example.com", RuleAction::Vpn, 10, true),
            rule(".example.com", RuleAction::Direct, 20, true),
            rule("direct.example.com", RuleAction::Direct, 30, true),
            rule("shadowed.example.com", RuleAction::Vpn, 15, true),
            rule("shadowed.example.com", RuleAction::Direct, 5, true),
        ])
        .unwrap();
        assert_eq!(
            policy.vpn_exact_domains(),
            vec!["vpn.example.com".to_string()]
        );
    }

    #[test]
    fn app_name_matches_only_the_executable_basename() {
        let policy = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10, true)]).unwrap();
        assert_eq!(
            policy.match_app("/usr/bin/curl"),
            Some((10, RuleAction::Vpn))
        );
        assert_eq!(policy.match_app("/usr/bin/curl-config"), None);
        assert_eq!(policy.match_app("/opt/curl/tool"), None);
    }

    #[test]
    fn app_path_matches_only_the_absolute_path() {
        let policy = Policy::new(&[app_rule("/usr/bin/curl", RuleAction::Vpn, 10, true)]).unwrap();
        assert_eq!(
            policy.match_app("/usr/bin/curl"),
            Some((10, RuleAction::Vpn))
        );
        assert_eq!(policy.match_app("/usr/local/bin/curl"), None);
    }

    #[test]
    fn app_rules_use_priority_order() {
        let policy = Policy::new(&[
            app_rule("curl", RuleAction::Vpn, 20, true),
            app_rule("/usr/bin/curl", RuleAction::Direct, 10, true),
        ])
        .unwrap();
        assert_eq!(
            policy.match_app("/usr/bin/curl"),
            Some((10, RuleAction::Direct))
        );
        assert_eq!(
            policy.match_app("/usr/local/bin/curl"),
            Some((20, RuleAction::Vpn))
        );
    }

    #[test]
    fn app_and_domain_rules_are_matched_independently() {
        let policy = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10, true)]).unwrap();
        assert_eq!(policy.evaluate("curl"), RuleAction::Direct);
        assert_eq!(policy.match_app("/usr/bin/wget"), None);
        assert!(!policy.has_vpn_domain_rules());
        assert!(policy.has_vpn_rules());
    }

    #[test]
    fn disabled_app_rules_are_ignored() {
        let policy = Policy::new(&[app_rule("curl", RuleAction::Vpn, 10, false)]).unwrap();
        assert_eq!(policy.match_app("/usr/bin/curl"), None);
        assert!(policy.app_rule_priorities().is_empty());
    }

    #[test]
    fn duplicate_priorities_across_rule_types_are_rejected() {
        let error = Policy::new(&[
            rule("example.com", RuleAction::Vpn, 10, true),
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
    }
}
