//! DNS answer cache and per-question routing decisions.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use splitun_protocol::RuleAction;

use crate::dns::DnsAnswer;
use crate::policy::{self, CompiledMatch, Policy};

pub(super) const ADDRESS_GRACE_PERIOD: Duration = Duration::from_secs(60);
const MAX_CACHE_ENTRIES: usize = 4096;

#[derive(Clone)]
pub(super) struct AddressBinding {
    pub(super) owner: String,
    /// Policy source domain used to revalidate bindings after rule changes.
    pub(super) source: String,
    pub(super) priority: Option<u32>,
    pub(super) action: RuleAction,
    pub(super) address: Ipv4Addr,
    pub(super) expires_at: Instant,
}

#[derive(Clone)]
pub(super) struct Ipv6Binding {
    pub(super) owner: String,
    pub(super) source: String,
    pub(super) priority: Option<u32>,
    pub(super) action: RuleAction,
    pub(super) address: Ipv6Addr,
    pub(super) expires_at: Instant,
}

#[derive(Clone)]
pub(super) struct CnameAssociation {
    pub(super) source: String,
    pub(super) priority: Option<u32>,
    pub(super) action: RuleAction,
    pub(super) expires_at: Instant,
}

#[derive(Clone, Default)]
pub(super) struct DnsCache {
    pub(super) addresses: Vec<AddressBinding>,
    pub(super) ipv6_addresses: Vec<Ipv6Binding>,
    pub(super) associations: HashMap<String, CnameAssociation>,
}

pub(super) fn prune_cache(
    policy: &Policy,
    cache: &DnsCache,
    transport_host: Option<&str>,
    now: Instant,
) -> DnsCache {
    let mut result = DnsCache::default();
    for (name, association) in &cache.associations {
        if now < association.expires_at
            && source_matches(
                policy,
                transport_host,
                &association.source,
                association.priority,
                association.action,
            )
        {
            result
                .associations
                .insert(name.clone(), association.clone());
        }
    }
    result.addresses = cache
        .addresses
        .iter()
        .filter(|binding| {
            now <= binding.expires_at + ADDRESS_GRACE_PERIOD
                && source_matches(
                    policy,
                    transport_host,
                    &binding.source,
                    binding.priority,
                    binding.action,
                )
        })
        .cloned()
        .collect();
    result.ipv6_addresses = cache
        .ipv6_addresses
        .iter()
        .filter(|binding| {
            now <= binding.expires_at + ADDRESS_GRACE_PERIOD
                && source_matches(
                    policy,
                    transport_host,
                    &binding.source,
                    binding.priority,
                    binding.action,
                )
        })
        .cloned()
        .collect();
    result
}

/// Decide which rule path and source domain govern a DNS question.
/// `(source, priority, action, track)`; transport hostnames and inherited
/// CNAME associations are resolved before the policy is consulted.
pub(super) fn route_decision(
    policy: &Policy,
    cache: &DnsCache,
    transport_host: Option<&str>,
    domain: &str,
    now: Instant,
) -> Option<(String, Option<u32>, RuleAction, bool)> {
    let normalized = policy::normalize_domain(domain)?;
    if transport_host.is_some_and(|host| host == normalized) {
        // Recording the transport hostname's CNAME links as direct keeps
        // alias targets on the direct path without adding any rule set.
        return Some((normalized, None, RuleAction::Direct, true));
    }
    let policy_match = policy.match_domain(&normalized);
    if let Some(association) = cache.associations.get(&normalized)
        && now < association.expires_at
    {
        let inherited_vpn = association.action == RuleAction::Vpn && association.priority.is_some();
        let transport_source = transport_host == Some(association.source.as_str());
        if inherited_vpn || transport_source || policy_match.is_none() {
            return Some((
                association.source.clone(),
                association.priority,
                association.action,
                true,
            ));
        }
    }
    match policy_match {
        Some((priority, action)) => Some((normalized, Some(priority), action, true)),
        None => Some((normalized, None, RuleAction::Direct, true)),
    }
}

/// Like [`route_decision`], but names that are not valid hostname patterns
/// (for example `_sip._tcp.example.com` or the root name) are still
/// forwarded to the direct resolver instead of failing the whole query.
pub(super) fn route_decision_or_direct(
    policy: &Policy,
    cache: &DnsCache,
    transport_host: Option<&str>,
    domain: &str,
    now: Instant,
) -> (String, Option<u32>, RuleAction, bool) {
    route_decision(policy, cache, transport_host, domain, now).unwrap_or_else(|| {
        (
            domain.trim_end_matches('.').to_ascii_lowercase(),
            None,
            RuleAction::Direct,
            false,
        )
    })
}

/// Effective DNS decision for a query, taking the app rule that issued it into
/// account when the query arrived on a per-app listener.
pub(super) struct OriginDecision {
    pub(super) source: String,
    pub(super) priority: Option<u32>,
    pub(super) action: RuleAction,
    pub(super) track: bool,
}

/// Merge the domain-rule decision with the app rule identified by `origin`.
/// Domain rules with a lower priority number win over the app rule, matching
/// the nftables output chain order; otherwise the app rule decides the path.
/// Decisions taken from an app rule are not tracked in the IP-set cache because
/// app rules are matched by cgroup, not by resolved addresses.
pub(super) fn merged_route_decision(
    policy: &Policy,
    cache: &DnsCache,
    transport_host: Option<&str>,
    domain: &str,
    origin: Option<u32>,
    now: Instant,
) -> OriginDecision {
    let Some(normalized) = policy::normalize_domain(domain) else {
        let source = domain.trim_end_matches('.').to_ascii_lowercase();
        let Some(app_priority) = origin else {
            return OriginDecision {
                source,
                priority: None,
                action: RuleAction::Direct,
                track: false,
            };
        };
        // Domain rules cannot match a non-hostname, but the app rule that owns
        // the query still decides its upstream. Such a decision must stay out
        // of the shared address cache.
        let action = policy
            .compiled_rules()
            .iter()
            .find(|rule| {
                matches!(rule.matcher, CompiledMatch::App(_)) && rule.priority == app_priority
            })
            .map(|rule| rule.action)
            .unwrap_or(RuleAction::Direct);
        return OriginDecision {
            source,
            priority: Some(app_priority),
            action,
            track: false,
        };
    };
    if transport_host == Some(normalized.as_str()) {
        return OriginDecision {
            source: normalized,
            priority: None,
            action: RuleAction::Direct,
            track: true,
        };
    }
    let (source, priority, action, track) =
        route_decision_or_direct(policy, cache, transport_host, domain, now);
    let Some(app_priority) = origin else {
        return OriginDecision {
            source,
            priority,
            action,
            track,
        };
    };
    let Some(rule) = policy.compiled_rules().iter().find(|rule| {
        matches!(rule.matcher, CompiledMatch::App(_)) && rule.priority == app_priority
    }) else {
        // The listener outlived its rule; resolve directly without tracking
        // rather than trusting a stale app decision.
        return OriginDecision {
            source: normalized,
            priority: Some(app_priority),
            action: RuleAction::Direct,
            track: false,
        };
    };
    if priority.is_some_and(|domain_priority| domain_priority < app_priority) {
        return OriginDecision {
            source,
            priority,
            action,
            track,
        };
    }
    OriginDecision {
        source: normalized,
        priority: Some(app_priority),
        action: rule.action,
        track: false,
    }
}

/// Routing context for one DNS answer that is being recorded in the cache.
pub(super) struct DnsAnswerRoute<'a> {
    pub(super) source: &'a str,
    pub(super) action: RuleAction,
    pub(super) priority: Option<u32>,
    pub(super) transport_host: Option<&'a str>,
}

pub(super) fn apply_dns_answer(
    cache: &mut DnsCache,
    query: &str,
    route: DnsAnswerRoute<'_>,
    answer: &DnsAnswer,
    now: Instant,
) {
    prune_expired_cache(cache, now);
    let mut pending: Vec<(String, u32)> = vec![(query.to_owned(), u32::MAX)];
    let mut visited: BTreeSet<String> = BTreeSet::new();
    while let Some((owner, inherited_ttl)) = pending.pop() {
        if !visited.insert(owner.clone()) {
            continue;
        }
        for link in &answer.links {
            if link.owner != owner || link.ttl == 0 {
                continue;
            }
            let ttl = if inherited_ttl == u32::MAX {
                link.ttl
            } else {
                inherited_ttl.min(link.ttl)
            };
            insert_cname_association(
                cache,
                &link.target,
                CnameAssociation {
                    source: route.source.to_owned(),
                    priority: route.priority,
                    action: route.action,
                    expires_at: now + Duration::from_secs(u64::from(ttl)),
                },
                route.transport_host,
                now,
            );
            pending.push((link.target.clone(), ttl));
        }
    }
    for record in &answer.addresses {
        if record.ttl == 0 {
            continue;
        }
        let expires_at = now + Duration::from_secs(u64::from(record.ttl));
        if let Some(existing) = cache.addresses.iter_mut().find(|binding| {
            binding.owner == record.owner
                && binding.source == route.source
                && binding.priority == route.priority
                && binding.action == route.action
                && binding.address == record.address
        }) {
            existing.expires_at = expires_at;
        } else {
            cache.addresses.push(AddressBinding {
                owner: record.owner.clone(),
                source: route.source.to_owned(),
                priority: route.priority,
                action: route.action,
                address: record.address,
                expires_at,
            });
        }
    }
    for record in &answer.ipv6_addresses {
        if record.ttl == 0 {
            continue;
        }
        let expires_at = now + Duration::from_secs(u64::from(record.ttl));
        if let Some(existing) = cache.ipv6_addresses.iter_mut().find(|binding| {
            binding.owner == record.owner
                && binding.source == route.source
                && binding.priority == route.priority
                && binding.action == route.action
                && binding.address == record.address
        }) {
            existing.expires_at = expires_at;
        } else {
            cache.ipv6_addresses.push(Ipv6Binding {
                owner: record.owner.clone(),
                source: route.source.to_owned(),
                priority: route.priority,
                action: route.action,
                address: record.address,
                expires_at,
            });
        }
    }
    enforce_cache_bounds(cache);
}

/// Whether an association is stricter than the default Direct path and must
/// not be replaced by a Direct CNAME answer from another source.
fn association_is_protected(association: &CnameAssociation, transport_host: Option<&str>) -> bool {
    association.action == RuleAction::Vpn
        || transport_host.is_some_and(|host| host == association.source)
}

fn insert_cname_association(
    cache: &mut DnsCache,
    target: &str,
    association: CnameAssociation,
    transport_host: Option<&str>,
    now: Instant,
) {
    if let Some(existing) = cache.associations.get(target)
        && now < existing.expires_at
        && association_is_protected(existing, transport_host)
        && association.action != RuleAction::Vpn
    {
        // An unexpired VPN or transport host association is stricter than a
        // Direct association; never let a direct CNAME downgrade the target.
        return;
    }
    cache.associations.insert(target.to_owned(), association);
}

fn enforce_cache_bounds(cache: &mut DnsCache) {
    while cache.addresses.len() > MAX_CACHE_ENTRIES {
        let Some(index) = cache
            .addresses
            .iter()
            .enumerate()
            .min_by_key(|(_, binding)| binding.expires_at)
            .map(|(index, _)| index)
        else {
            break;
        };
        cache.addresses.remove(index);
    }
    while cache.ipv6_addresses.len() > MAX_CACHE_ENTRIES {
        let Some(index) = cache
            .ipv6_addresses
            .iter()
            .enumerate()
            .min_by_key(|(_, binding)| binding.expires_at)
            .map(|(index, _)| index)
        else {
            break;
        };
        cache.ipv6_addresses.remove(index);
    }
    while cache.associations.len() > MAX_CACHE_ENTRIES {
        let Some(key) = cache
            .associations
            .iter()
            .min_by_key(|(_, association)| association.expires_at)
            .map(|(key, _)| key.clone())
        else {
            break;
        };
        cache.associations.remove(&key);
    }
}

fn source_matches(
    policy: &Policy,
    transport_host: Option<&str>,
    source: &str,
    priority: Option<u32>,
    action: RuleAction,
) -> bool {
    if action == RuleAction::Direct
        && priority.is_none()
        && transport_host.is_some_and(|host| host == source)
    {
        // Transport hostnames bypass VPN rules by design, so their CNAME
        // aliases stay Direct even when a rule matches the transport host.
        return true;
    }
    match policy.match_domain(source) {
        Some((current_priority, current_action)) => {
            Some(current_priority) == priority && current_action == action
        }
        None => priority.is_none() && action == RuleAction::Direct,
    }
}

pub(super) fn prune_expired_cache(cache: &mut DnsCache, now: Instant) -> bool {
    let before_associations = cache.associations.len();
    cache
        .associations
        .retain(|_, association| now < association.expires_at);
    let before_addresses = cache.addresses.len();
    cache
        .addresses
        .retain(|binding| now <= binding.expires_at + ADDRESS_GRACE_PERIOD);
    let before_ipv6 = cache.ipv6_addresses.len();
    cache
        .ipv6_addresses
        .retain(|binding| now <= binding.expires_at + ADDRESS_GRACE_PERIOD);
    before_associations != cache.associations.len()
        || before_addresses != cache.addresses.len()
        || before_ipv6 != cache.ipv6_addresses.len()
}

pub(super) fn desired_rule_ips(
    cache: &DnsCache,
    now: Instant,
) -> BTreeMap<u32, BTreeSet<Ipv4Addr>> {
    let mut sets: BTreeMap<u32, BTreeSet<Ipv4Addr>> = BTreeMap::new();
    for binding in &cache.addresses {
        let Some(priority) = binding.priority else {
            continue;
        };
        if now > binding.expires_at + ADDRESS_GRACE_PERIOD {
            continue;
        }
        sets.entry(priority).or_default().insert(binding.address);
    }
    sets
}

pub(super) fn desired_rule_ipv6(
    cache: &DnsCache,
    now: Instant,
) -> BTreeMap<u32, BTreeSet<Ipv6Addr>> {
    let mut sets: BTreeMap<u32, BTreeSet<Ipv6Addr>> = BTreeMap::new();
    for binding in &cache.ipv6_addresses {
        let Some(priority) = binding.priority else {
            continue;
        };
        if now > binding.expires_at + ADDRESS_GRACE_PERIOD {
            continue;
        }
        sets.entry(priority).or_default().insert(binding.address);
    }
    sets
}

#[cfg(test)]
mod tests {
    use splitun_protocol::{Rule, RuleMatch};

    use super::*;
    use crate::dns::{AddressRecord, DnsAnswer, Ipv6Record, LinkRecord};

    fn policy(action: RuleAction) -> Policy {
        policy_with_priority(action, 10)
    }

    fn policy_with_priority(action: RuleAction, priority: u32) -> Policy {
        Policy::new(&[Rule {
            match_rule: RuleMatch::Domain {
                pattern: "^.+\\.example\\.com$".into(),
            },
            action,
            priority,
            enabled: true,
        }])
        .unwrap()
    }

    fn a_record(owner: &str, address: Ipv4Addr, ttl: u32) -> AddressRecord {
        AddressRecord {
            owner: owner.into(),
            address,
            ttl,
        }
    }

    fn link(owner: &str, target: &str, ttl: u32) -> LinkRecord {
        LinkRecord {
            owner: owner.into(),
            target: target.into(),
            ttl,
        }
    }

    fn answer_with(links: Vec<LinkRecord>, addresses: Vec<AddressRecord>) -> DnsAnswer {
        DnsAnswer {
            links,
            addresses,
            ..DnsAnswer::default()
        }
    }

    fn answer_route<'a>(
        source: &'a str,
        action: RuleAction,
        priority: Option<u32>,
    ) -> DnsAnswerRoute<'a> {
        DnsAnswerRoute {
            source,
            action,
            priority,
            transport_host: None,
        }
    }

    fn app_rule(action: RuleAction, priority: u32) -> Rule {
        Rule {
            match_rule: RuleMatch::App {
                pattern: "curl".into(),
            },
            action,
            priority,
            enabled: true,
        }
    }

    fn domain_rule(pattern: &str, action: RuleAction, priority: u32) -> Rule {
        Rule {
            match_rule: RuleMatch::Domain {
                pattern: pattern.into(),
            },
            action,
            priority,
            enabled: true,
        }
    }

    #[test]
    fn desired_rule_ip_sets_are_grouped_by_binding_priority() {
        let now = Instant::now();
        let cache = DnsCache {
            addresses: vec![
                AddressBinding {
                    owner: "www.example.com".into(),
                    source: "www.example.com".into(),
                    priority: Some(10),
                    action: RuleAction::Vpn,
                    address: Ipv4Addr::new(192, 0, 2, 1),
                    expires_at: now + Duration::from_secs(60),
                },
                AddressBinding {
                    owner: "default.example.com".into(),
                    source: "default.example.com".into(),
                    priority: None,
                    action: RuleAction::Direct,
                    address: Ipv4Addr::new(192, 0, 2, 2),
                    expires_at: now + Duration::from_secs(60),
                },
            ],
            ..DnsCache::default()
        };
        assert_eq!(
            desired_rule_ips(&cache, now),
            BTreeMap::from([(10, BTreeSet::from([Ipv4Addr::new(192, 0, 2, 1)]))])
        );
    }

    #[test]
    fn cname_targets_inherit_the_original_rule_and_path() {
        let now = Instant::now();
        let policy = policy(RuleAction::Vpn);
        let mut cache = DnsCache::default();
        apply_dns_answer(
            &mut cache,
            "www.example.com",
            answer_route("www.example.com", RuleAction::Vpn, Some(10)),
            &answer_with(
                vec![link("www.example.com", "cdn.other.test", 60)],
                vec![a_record("cdn.other.test", Ipv4Addr::new(192, 0, 2, 7), 30)],
            ),
            now,
        );
        assert_eq!(
            desired_rule_ips(&cache, now),
            BTreeMap::from([(10, BTreeSet::from([Ipv4Addr::new(192, 0, 2, 7)]))])
        );
        let (source, priority, action, track) =
            route_decision(&policy, &cache, None, "cdn.other.test", now).unwrap();
        assert_eq!(source, "www.example.com");
        assert_eq!(priority, Some(10));
        assert_eq!(action, RuleAction::Vpn);
        assert!(track);
        let later = now + Duration::from_secs(61);
        let (_, priority, action, _) =
            route_decision(&policy, &cache, None, "cdn.other.test", later).unwrap();
        assert_eq!(priority, None);
        assert_eq!(action, RuleAction::Direct);
    }

    #[test]
    fn ttl_expiry_keeps_addresses_during_grace_then_prunes() {
        let now = Instant::now();
        let mut cache = DnsCache::default();
        apply_dns_answer(
            &mut cache,
            "www.example.com",
            answer_route("www.example.com", RuleAction::Vpn, Some(10)),
            &answer_with(
                Vec::new(),
                vec![a_record("www.example.com", Ipv4Addr::new(192, 0, 2, 1), 10)],
            ),
            now,
        );
        let after_ttl = now + Duration::from_secs(20);
        assert!(
            desired_rule_ips(&cache, after_ttl)
                .get(&10)
                .is_some_and(|set| set.contains(&Ipv4Addr::new(192, 0, 2, 1)))
        );
        assert!(!prune_expired_cache(&mut cache, after_ttl));
        let after_grace = now + Duration::from_secs(10 + 61);
        assert!(desired_rule_ips(&cache, after_grace).is_empty());
        assert!(prune_expired_cache(&mut cache, after_grace));
        assert!(cache.addresses.is_empty());
    }

    #[test]
    fn empty_answers_do_not_clear_existing_bindings() {
        let now = Instant::now();
        let mut cache = DnsCache::default();
        apply_dns_answer(
            &mut cache,
            "www.example.com",
            answer_route("www.example.com", RuleAction::Vpn, Some(10)),
            &answer_with(
                Vec::new(),
                vec![a_record("www.example.com", Ipv4Addr::new(192, 0, 2, 1), 60)],
            ),
            now,
        );
        apply_dns_answer(
            &mut cache,
            "www.example.com",
            answer_route("www.example.com", RuleAction::Vpn, Some(10)),
            &DnsAnswer::default(),
            now + Duration::from_secs(5),
        );
        assert_eq!(
            desired_rule_ips(&cache, now + Duration::from_secs(5)),
            BTreeMap::from([(10, BTreeSet::from([Ipv4Addr::new(192, 0, 2, 1)]))])
        );
    }

    #[test]
    fn https_svcb_hints_feed_the_ipv4_and_ipv6_drop_sets() {
        let now = Instant::now();
        let answer = DnsAnswer {
            addresses: vec![a_record("svc.example.com", Ipv4Addr::new(192, 0, 2, 9), 60)],
            ipv6_addresses: vec![Ipv6Record {
                owner: "svc.example.com".into(),
                address: "2001:db8::9".parse().unwrap(),
                ttl: 60,
            }],
            links: Vec::new(),
        };
        let mut cache = DnsCache::default();
        apply_dns_answer(
            &mut cache,
            "svc.example.com",
            answer_route("svc.example.com", RuleAction::Vpn, Some(20)),
            &answer,
            now,
        );
        assert_eq!(
            desired_rule_ips(&cache, now),
            BTreeMap::from([(20, BTreeSet::from([Ipv4Addr::new(192, 0, 2, 9)]))])
        );
        assert_eq!(
            desired_rule_ipv6(&cache, now),
            BTreeMap::from([(
                20,
                BTreeSet::from(["2001:db8::9".parse::<Ipv6Addr>().unwrap()])
            )])
        );
    }

    #[test]
    fn rule_change_prunes_bindings_and_associations_from_the_other_path() {
        let now = Instant::now();
        let old = policy(RuleAction::Vpn);
        let mut cache = DnsCache::default();
        apply_dns_answer(
            &mut cache,
            "www.example.com",
            answer_route("www.example.com", RuleAction::Vpn, Some(10)),
            &answer_with(
                vec![link("www.example.com", "cdn.other.test", 60)],
                vec![a_record("www.example.com", Ipv4Addr::new(192, 0, 2, 1), 60)],
            ),
            now,
        );
        let kept = prune_cache(&old, &cache, None, now);
        assert_eq!(kept.addresses.len(), 1);
        assert!(kept.associations.contains_key("cdn.other.test"));

        let new = policy(RuleAction::Direct);
        let pruned = prune_cache(&new, &cache, None, now);
        assert!(pruned.addresses.is_empty());
        assert!(pruned.associations.is_empty());
        assert!(desired_rule_ips(&pruned, now).is_empty());
    }

    #[test]
    fn transport_hostname_bypasses_vpn_rules() {
        let now = Instant::now();
        let policy = policy(RuleAction::Vpn);
        let cache = DnsCache::default();
        let (_, priority, action, track) = route_decision(
            &policy,
            &cache,
            Some("vpn.example.com"),
            "vpn.example.com",
            now,
        )
        .unwrap();
        assert_eq!(priority, None);
        assert_eq!(action, RuleAction::Direct);
        assert!(track);
    }

    #[test]
    fn direct_cname_cannot_override_an_explicit_vpn_rule() {
        let now = Instant::now();
        let policy = policy(RuleAction::Vpn);
        let mut cache = DnsCache::default();
        apply_dns_answer(
            &mut cache,
            "evil.example",
            answer_route("evil.example", RuleAction::Direct, None),
            &answer_with(
                vec![link("evil.example", "www.example.com", 60)],
                Vec::new(),
            ),
            now,
        );
        let (_, priority, action, _) =
            route_decision(&policy, &cache, None, "www.example.com", now).unwrap();
        assert_eq!(priority, Some(10));
        assert_eq!(action, RuleAction::Vpn);
    }

    #[test]
    fn direct_cname_cannot_downgrade_an_inherited_vpn_association() {
        let now = Instant::now();
        let policy = policy(RuleAction::Vpn);
        let mut cache = DnsCache::default();
        // A VPN-rule domain establishes the CNAME target association.
        apply_dns_answer(
            &mut cache,
            "www.example.com",
            answer_route("www.example.com", RuleAction::Vpn, Some(10)),
            &answer_with(
                vec![link("www.example.com", "cdn.other.test", 60)],
                Vec::new(),
            ),
            now,
        );
        // A direct answer for an attacker-controlled name must not replace it.
        apply_dns_answer(
            &mut cache,
            "evil.direct",
            answer_route("evil.direct", RuleAction::Direct, None),
            &answer_with(vec![link("evil.direct", "cdn.other.test", 300)], Vec::new()),
            now + Duration::from_secs(1),
        );
        let checked_at = now + Duration::from_secs(1);
        let (source, priority, action, track) =
            route_decision(&policy, &cache, None, "cdn.other.test", checked_at).unwrap();
        assert_eq!(source, "www.example.com");
        assert_eq!(priority, Some(10));
        assert_eq!(action, RuleAction::Vpn);
        assert!(track);
        let kept = prune_cache(&policy, &cache, None, checked_at);
        assert!(kept.associations.contains_key("cdn.other.test"));
    }

    #[test]
    fn transport_cname_association_is_not_downgraded_or_pruned() {
        let now = Instant::now();
        let policy = policy(RuleAction::Vpn);
        let transport_host = Some("vpn.example.com");
        let mut cache = DnsCache::default();
        apply_dns_answer(
            &mut cache,
            "vpn.example.com",
            DnsAnswerRoute {
                source: "vpn.example.com",
                action: RuleAction::Direct,
                priority: None,
                transport_host,
            },
            &answer_with(
                vec![link("vpn.example.com", "transport.other.test", 60)],
                Vec::new(),
            ),
            now,
        );
        apply_dns_answer(
            &mut cache,
            "evil.direct",
            DnsAnswerRoute {
                source: "evil.direct",
                action: RuleAction::Direct,
                priority: None,
                transport_host,
            },
            &answer_with(
                vec![link("evil.direct", "transport.other.test", 300)],
                Vec::new(),
            ),
            now + Duration::from_secs(1),
        );
        let checked_at = now + Duration::from_secs(1);
        let (source, priority, action, track) = route_decision(
            &policy,
            &cache,
            transport_host,
            "transport.other.test",
            checked_at,
        )
        .unwrap();
        assert_eq!(source, "vpn.example.com");
        assert_eq!(priority, None);
        assert_eq!(action, RuleAction::Direct);
        assert!(track);
        let kept = prune_cache(&policy, &cache, transport_host, checked_at);
        assert!(kept.associations.contains_key("transport.other.test"));
    }

    #[test]
    fn non_hostname_dns_queries_are_forwarded_directly() {
        let now = Instant::now();
        let policy = policy(RuleAction::Vpn);
        let cache = DnsCache::default();
        let (_, priority, action, track) =
            route_decision_or_direct(&policy, &cache, None, "_sip._tcp.example.com.", now);
        assert_eq!(priority, None);
        assert_eq!(action, RuleAction::Direct);
        assert!(!track);
        assert!(route_decision(&policy, &cache, None, "_sip._tcp.example.com", now).is_none());
    }

    #[test]
    fn app_vpn_without_domain_rule_routes_dns_via_vpn() {
        let policy = Policy::new(&[app_rule(RuleAction::Vpn, 10)]).unwrap();
        let decision = merged_route_decision(
            &policy,
            &DnsCache::default(),
            None,
            "intranet.example",
            Some(10),
            Instant::now(),
        );
        assert_eq!(decision.source, "intranet.example");
        assert_eq!(decision.priority, Some(10));
        assert_eq!(decision.action, RuleAction::Vpn);
        assert!(!decision.track);
    }

    #[test]
    fn lower_priority_domain_rule_loses_to_app_rule() {
        let policy = Policy::new(&[
            app_rule(RuleAction::Vpn, 10),
            domain_rule("intranet\\.example", RuleAction::Vpn, 20),
        ])
        .unwrap();
        let decision = merged_route_decision(
            &policy,
            &DnsCache::default(),
            None,
            "intranet.example",
            Some(10),
            Instant::now(),
        );
        assert_eq!(decision.source, "intranet.example");
        assert_eq!(decision.priority, Some(10));
        assert_eq!(decision.action, RuleAction::Vpn);
        assert!(!decision.track);
    }

    #[test]
    fn app_direct_overrides_matching_lower_priority_domain_vpn() {
        let policy = Policy::new(&[
            app_rule(RuleAction::Direct, 10),
            domain_rule("intranet\\.example", RuleAction::Vpn, 20),
        ])
        .unwrap();
        let decision = merged_route_decision(
            &policy,
            &DnsCache::default(),
            None,
            "intranet.example",
            Some(10),
            Instant::now(),
        );
        assert_eq!(decision.source, "intranet.example");
        assert_eq!(decision.priority, Some(10));
        assert_eq!(decision.action, RuleAction::Direct);
        assert!(!decision.track);
    }

    #[test]
    fn higher_priority_domain_rule_beats_app_rule() {
        let policy = Policy::new(&[
            domain_rule("intranet\\.example", RuleAction::Vpn, 10),
            app_rule(RuleAction::Vpn, 20),
        ])
        .unwrap();
        let decision = merged_route_decision(
            &policy,
            &DnsCache::default(),
            None,
            "intranet.example",
            Some(20),
            Instant::now(),
        );
        assert_eq!(decision.source, "intranet.example");
        assert_eq!(decision.priority, Some(10));
        assert_eq!(decision.action, RuleAction::Vpn);
        assert!(decision.track);
    }

    #[test]
    fn transport_host_stays_direct_even_for_vpn_app() {
        let policy = Policy::new(&[app_rule(RuleAction::Vpn, 10)]).unwrap();
        let decision = merged_route_decision(
            &policy,
            &DnsCache::default(),
            Some("vpn.example.com"),
            "vpn.example.com",
            Some(10),
            Instant::now(),
        );
        assert_eq!(decision.source, "vpn.example.com");
        assert_eq!(decision.priority, None);
        assert_eq!(decision.action, RuleAction::Direct);
        assert!(decision.track);
    }

    #[test]
    fn invalid_domain_uses_app_rule_action_for_app_origin() {
        let policy = Policy::new(&[app_rule(RuleAction::Vpn, 10)]).unwrap();
        let decision = merged_route_decision(
            &policy,
            &DnsCache::default(),
            None,
            "_sip._tcp.example.com",
            Some(10),
            Instant::now(),
        );
        assert_eq!(decision.source, "_sip._tcp.example.com");
        assert_eq!(decision.priority, Some(10));
        assert_eq!(decision.action, RuleAction::Vpn);
        assert!(!decision.track);
    }

    #[test]
    fn trailing_invalid_domain_uses_app_rule_action_for_app_origin() {
        let policy = Policy::new(&[app_rule(RuleAction::Vpn, 10)]).unwrap();
        let decision = merged_route_decision(
            &policy,
            &DnsCache::default(),
            None,
            "_ldap._tcp.corp.",
            Some(10),
            Instant::now(),
        );
        assert_eq!(decision.source, "_ldap._tcp.corp");
        assert_eq!(decision.priority, Some(10));
        assert_eq!(decision.action, RuleAction::Vpn);
        assert!(!decision.track);
    }

    #[test]
    fn invalid_domain_missing_app_rule_is_direct_untracked() {
        let policy = Policy::new(&[app_rule(RuleAction::Vpn, 10)]).unwrap();
        let decision = merged_route_decision(
            &policy,
            &DnsCache::default(),
            None,
            "_sip._tcp.example.com",
            Some(99),
            Instant::now(),
        );
        assert_eq!(decision.source, "_sip._tcp.example.com");
        assert_eq!(decision.priority, Some(99));
        assert_eq!(decision.action, RuleAction::Direct);
        assert!(!decision.track);
    }

    #[test]
    fn invalid_domain_without_origin_stays_direct_untracked() {
        let policy = Policy::new(&[app_rule(RuleAction::Vpn, 10)]).unwrap();
        let decision = merged_route_decision(
            &policy,
            &DnsCache::default(),
            None,
            "_sip._tcp.example.com",
            None,
            Instant::now(),
        );
        assert_eq!(decision.source, "_sip._tcp.example.com");
        assert_eq!(decision.priority, None);
        assert_eq!(decision.action, RuleAction::Direct);
        assert!(!decision.track);
    }

    #[test]
    fn origin_for_missing_rule_is_direct_untracked() {
        let policy = Policy::new(&[app_rule(RuleAction::Vpn, 10)]).unwrap();
        let decision = merged_route_decision(
            &policy,
            &DnsCache::default(),
            None,
            "intranet.example",
            Some(99),
            Instant::now(),
        );
        assert_eq!(decision.source, "intranet.example");
        assert_eq!(decision.priority, Some(99));
        assert_eq!(decision.action, RuleAction::Direct);
        assert!(!decision.track);
    }
}
