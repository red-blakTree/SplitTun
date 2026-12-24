//! nftables plan construction for split-tunnel network policy.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Instant;

use crate::cgroup;
use crate::net::{DnsPlan, DnsRedirect, NftMatch, NftPlan, NftRule};
use crate::policy::{CompiledMatch, Policy};

use super::cache::{desired_rule_ips, desired_rule_ipv6};
use super::{SessionState, bypass_addresses};

/// All inputs needed to assemble one complete nftables plan. Grouping them
/// keeps the many independent session-state inputs explicit at every call
/// site instead of relying on an error-prone positional argument order.
pub(super) struct PlanInputs<'a> {
    pub(super) policy: &'a Policy,
    pub(super) rule_ips: &'a BTreeMap<u32, BTreeSet<Ipv4Addr>>,
    pub(super) ipv6_rule_ips: &'a BTreeMap<u32, BTreeSet<Ipv6Addr>>,
    pub(super) cgroup_dirs: &'a BTreeMap<u32, String>,
    pub(super) bypass: &'a [IpAddr],
    pub(super) kill_switch: bool,
    pub(super) snat_source: Option<Ipv4Addr>,
    pub(super) snat_source_v6: Option<Ipv6Addr>,
    pub(super) dns: Option<&'a DnsPlan>,
}

pub(super) fn build_nft_plan(inputs: PlanInputs<'_>) -> Result<NftPlan, String> {
    let PlanInputs {
        policy,
        rule_ips,
        ipv6_rule_ips,
        cgroup_dirs,
        bypass,
        kill_switch,
        snat_source,
        snat_source_v6,
        dns,
    } = inputs;
    let mut rules = Vec::with_capacity(policy.compiled_rules().len());
    for rule in policy.compiled_rules() {
        let matcher = match &rule.matcher {
            CompiledMatch::Domain(_) => NftMatch::Ipv4Set {
                name: format!("r_{}", rule.priority),
                addresses: rule_ips.get(&rule.priority).cloned().unwrap_or_default(),
            },
            CompiledMatch::App(_) => {
                let name = cgroup_dirs.get(&rule.priority).ok_or_else(|| {
                    format!(
                        "cgroup for app rule priority {} is not prepared",
                        rule.priority
                    )
                })?;
                NftMatch::Cgroup {
                    path: format!("{}/{name}", cgroup::CGROUP_ROOT_NAME),
                }
            }
        };
        rules.push(NftRule {
            priority: rule.priority,
            action: rule.action,
            matcher,
        });
        if matches!(rule.matcher, CompiledMatch::Domain(_)) {
            rules.push(NftRule {
                priority: rule.priority,
                action: rule.action,
                matcher: NftMatch::Ipv6Set {
                    name: format!("r6_{}", rule.priority),
                    addresses: ipv6_rule_ips
                        .get(&rule.priority)
                        .cloned()
                        .unwrap_or_default(),
                },
            });
        }
    }
    Ok(NftPlan {
        rules,
        bypass: bypass.to_vec(),
        kill_switch,
        snat_source,
        snat_source_v6,
        dns: dns.cloned(),
    })
}

pub(super) fn build_kill_switch_plan(state: &SessionState) -> Result<NftPlan, String> {
    let now = Instant::now();
    let desired = desired_rule_ips(&state.cache, now);
    let desired_ipv6 = desired_rule_ipv6(&state.cache, now);
    let bypass = bypass_addresses(state.tunnel.as_ref());
    let dns_plan = dns_plan_for_state(state);
    build_nft_plan(PlanInputs {
        policy: &state.policy,
        rule_ips: &desired,
        ipv6_rule_ips: &desired_ipv6,
        cgroup_dirs: &state.cgroup_dirs,
        bypass: &bypass,
        kill_switch: true,
        snat_source: None,
        snat_source_v6: None,
        dns: dns_plan.as_ref(),
    })
}

/// Current per-app DNS listener addresses keyed by app rule priority.
pub(super) fn origin_addresses(state: &SessionState) -> BTreeMap<u32, Ipv4Addr> {
    state
        .dns_origin_listeners
        .iter()
        .map(|(priority, listener)| (*priority, listener.address))
        .collect()
}

/// Build the per-app DNS plan from listener addresses and prepared cgroup
/// directories. Rules without a listener are skipped; `None` means no redirect
/// is needed.
pub(super) fn dns_plan_for(
    listen_addr: Option<SocketAddr>,
    cgroup_dirs: &BTreeMap<u32, String>,
    addresses: &BTreeMap<u32, Ipv4Addr>,
) -> Option<DnsPlan> {
    let Some(SocketAddr::V4(address)) = listen_addr else {
        return None;
    };
    let redirects: Vec<DnsRedirect> = cgroup_dirs
        .iter()
        .filter_map(|(priority, name)| {
            addresses.get(priority).map(|target| DnsRedirect {
                cgroup_path: format!("{}/{name}", cgroup::CGROUP_ROOT_NAME),
                target: *target,
            })
        })
        .collect();
    if redirects.is_empty() {
        return None;
    }
    Some(DnsPlan {
        listen_addr: *address.ip(),
        redirects,
    })
}

pub(super) fn dns_plan_for_state(state: &SessionState) -> Option<DnsPlan> {
    let addresses = origin_addresses(state);
    dns_plan_for(state.dns_listen_addr, &state.cgroup_dirs, &addresses)
}

#[cfg(test)]
mod tests {
    use splitun_protocol::{Rule, RuleAction, RuleMatch};

    use super::*;
    use crate::net::{DnsPlan, DnsRedirect, NftMatch, render_nft_ruleset};

    fn empty_ipv6() -> BTreeMap<u32, BTreeSet<Ipv6Addr>> {
        BTreeMap::new()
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

    #[test]
    fn nft_plan_uses_app_rule_cgroup_and_domain_rule_set() {
        let policy = Policy::new(&[
            Rule {
                match_rule: RuleMatch::Domain {
                    pattern: "^.+\\.example\\.com$".into(),
                },
                action: RuleAction::Vpn,
                priority: 20,
                enabled: true,
            },
            Rule {
                match_rule: RuleMatch::App {
                    pattern: "curl".into(),
                },
                action: RuleAction::Direct,
                priority: 10,
                enabled: true,
            },
        ])
        .unwrap();
        let sets = BTreeMap::from([(20, BTreeSet::from([Ipv4Addr::new(192, 0, 2, 1)]))]);
        let cgroups = BTreeMap::from([(10, "g1_p10".to_string())]);
        let plan = build_nft_plan(PlanInputs {
            policy: &policy,
            rule_ips: &sets,
            ipv6_rule_ips: &empty_ipv6(),
            cgroup_dirs: &cgroups,
            bypass: &[],
            kill_switch: false,
            snat_source: None,
            snat_source_v6: None,
            dns: None,
        })
        .unwrap();
        assert_eq!(plan.rules.len(), 3);
        assert_eq!(plan.rules[0].priority, 10);
        assert_eq!(
            plan.rules[0].matcher,
            NftMatch::Cgroup {
                path: "splitun/g1_p10".into()
            }
        );
        assert_eq!(
            plan.rules[1].matcher,
            NftMatch::Ipv4Set {
                name: "r_20".into(),
                addresses: BTreeSet::from([Ipv4Addr::new(192, 0, 2, 1)]),
            }
        );
        assert_eq!(
            plan.rules[2].matcher,
            NftMatch::Ipv6Set {
                name: "r6_20".into(),
                addresses: BTreeSet::new(),
            }
        );
    }

    #[test]
    fn nft_plan_carries_the_tunnel_source_for_marked_traffic() {
        let source = Ipv4Addr::new(10, 21, 117, 29);
        let plan = build_nft_plan(PlanInputs {
            policy: &Policy::default(),
            rule_ips: &BTreeMap::new(),
            ipv6_rule_ips: &empty_ipv6(),
            cgroup_dirs: &BTreeMap::new(),
            bypass: &[],
            kill_switch: false,
            snat_source: Some(source),
            snat_source_v6: None,
            dns: None,
        })
        .unwrap();
        assert_eq!(plan.snat_source, Some(source));
    }

    #[test]
    fn nft_plan_carries_ipv6_tunnel_source() {
        let source = "2001:db8::5".parse().unwrap();
        let plan = build_nft_plan(PlanInputs {
            policy: &Policy::default(),
            rule_ips: &BTreeMap::new(),
            ipv6_rule_ips: &empty_ipv6(),
            cgroup_dirs: &BTreeMap::new(),
            bypass: &[],
            kill_switch: false,
            snat_source: None,
            snat_source_v6: Some(source),
            dns: None,
        })
        .unwrap();
        assert_eq!(plan.snat_source_v6, Some(source));
    }

    #[test]
    fn kill_switch_plan_is_marked_and_keeps_ipv6_drop() {
        let policy = Policy::new(&[Rule {
            match_rule: RuleMatch::Domain {
                pattern: "^.+\\.example\\.com$".into(),
            },
            action: RuleAction::Vpn,
            priority: 10,
            enabled: true,
        }])
        .unwrap();
        let plan = build_nft_plan(PlanInputs {
            policy: &policy,
            rule_ips: &BTreeMap::new(),
            ipv6_rule_ips: &empty_ipv6(),
            cgroup_dirs: &BTreeMap::new(),
            bypass: &[],
            kill_switch: true,
            snat_source: None,
            snat_source_v6: None,
            dns: None,
        })
        .unwrap();
        assert!(plan.kill_switch);
        let script = render_nft_ruleset(&plan);
        assert!(
            script.contains("ip daddr @r_10 meta mark != 0x54 drop"),
            "{script}"
        );
        assert!(
            script.contains("ip6 daddr @r6_10 meta mark != 0x54 drop"),
            "{script}"
        );
    }

    #[test]
    fn nft_plan_fails_when_app_rule_has_no_cgroup() {
        let policy = Policy::new(&[Rule {
            match_rule: RuleMatch::App {
                pattern: "curl".into(),
            },
            action: RuleAction::Vpn,
            priority: 10,
            enabled: true,
        }])
        .unwrap();
        let error = build_nft_plan(PlanInputs {
            policy: &policy,
            rule_ips: &BTreeMap::new(),
            ipv6_rule_ips: &empty_ipv6(),
            cgroup_dirs: &BTreeMap::new(),
            bypass: &[],
            kill_switch: false,
            snat_source: None,
            snat_source_v6: None,
            dns: None,
        })
        .unwrap_err();
        assert!(error.contains("priority 10"), "{error}");
    }

    #[test]
    fn build_nft_plan_carries_dns_plan() {
        let policy = Policy::new(&[app_rule(RuleAction::Vpn, 10)]).unwrap();
        let cgroups = BTreeMap::from([(10, "g1_p10".to_string())]);
        let dns = DnsPlan {
            listen_addr: Ipv4Addr::new(127, 0, 0, 53),
            redirects: vec![DnsRedirect {
                cgroup_path: "splitun/g1_p10".into(),
                target: Ipv4Addr::new(127, 0, 0, 100),
            }],
        };
        let plan = build_nft_plan(PlanInputs {
            policy: &policy,
            rule_ips: &BTreeMap::new(),
            ipv6_rule_ips: &empty_ipv6(),
            cgroup_dirs: &cgroups,
            bypass: &[],
            kill_switch: false,
            snat_source: None,
            snat_source_v6: None,
            dns: Some(&dns),
        })
        .unwrap();
        assert_eq!(plan.dns, Some(dns));
    }

    #[test]
    fn dns_plan_maps_app_priorities_to_origin_listeners() {
        let listen_addr = Some(SocketAddr::from(([127, 0, 0, 53], 53)));
        let cgroup_dirs = BTreeMap::from([
            (20, "g1_p20".to_string()),
            (15, "g1_p15".to_string()),
            (10, "g1_p10".to_string()),
        ]);
        let addresses = BTreeMap::from([
            (20, Ipv4Addr::new(127, 0, 0, 101)),
            (10, Ipv4Addr::new(127, 0, 0, 100)),
        ]);
        let plan = dns_plan_for(listen_addr, &cgroup_dirs, &addresses).expect("plan");
        assert_eq!(plan.listen_addr, Ipv4Addr::new(127, 0, 0, 53));
        assert_eq!(
            plan.redirects,
            vec![
                DnsRedirect {
                    cgroup_path: "splitun/g1_p10".into(),
                    target: Ipv4Addr::new(127, 0, 0, 100),
                },
                DnsRedirect {
                    cgroup_path: "splitun/g1_p20".into(),
                    target: Ipv4Addr::new(127, 0, 0, 101),
                },
            ]
        );
    }
}
