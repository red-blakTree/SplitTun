//! Binding and lifecycle management for per-app DNS listeners.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::Arc;

use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

use crate::dns;
use crate::policy::{MAX_APP_DNS_LISTENERS, Policy};

use super::NetworkSession;

/// First loopback address used for per-app DNS listeners; each app rule's
/// listener gets the next free address starting here.
const APP_DNS_LISTEN_BASE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 100);
/// The listener pool is twice the active limit so a full pool can bind a
/// complete replacement while its old listeners stay alive until nft swap.
const APP_DNS_LISTEN_POOL_SIZE: u8 = 2 * MAX_APP_DNS_LISTENERS;

/// DNS listeners serving queries asked by the processes of one app rule.
pub(super) struct OriginListener {
    pub(super) address: Ipv4Addr,
    udp_task: JoinHandle<()>,
    tcp_task: JoinHandle<()>,
}

/// Per-app DNS listeners prepared for a policy update. `sockets` is `None`
/// when the existing listener for the same rule priority is reused.
pub(super) struct OriginBinding {
    pub(super) priority: u32,
    pub(super) address: Ipv4Addr,
    pub(super) sockets: Option<(UdpSocket, TcpListener)>,
}

/// Spawn the tasks for newly bound listeners and record them in `listeners`.
/// Reused listeners have no sockets and leave their existing tasks untouched.
pub(super) fn install_origin_listeners(
    session: &Arc<NetworkSession>,
    listeners: &mut BTreeMap<u32, OriginListener>,
    bindings: Vec<OriginBinding>,
) {
    for binding in bindings {
        let Some((udp, tcp)) = binding.sockets else {
            continue;
        };
        let udp_task = tokio::spawn(dns::serve_udp(
            udp,
            Arc::clone(session),
            Some(binding.priority),
        ));
        let tcp_task = tokio::spawn(dns::serve_tcp(
            tcp,
            Arc::clone(session),
            Some(binding.priority),
        ));
        listeners.insert(
            binding.priority,
            OriginListener {
                address: binding.address,
                udp_task,
                tcp_task,
            },
        );
    }
}

/// Stop listeners whose app rule priority is no longer in `keep`.
pub(super) async fn remove_stale_origin_listeners(
    listeners: &mut BTreeMap<u32, OriginListener>,
    keep: &BTreeSet<u32>,
) {
    let stale: Vec<u32> = listeners
        .keys()
        .filter(|priority| !keep.contains(priority))
        .copied()
        .collect();
    for priority in stale {
        if let Some(listener) = listeners.remove(&priority) {
            stop_listener(listener).await;
        }
    }
}

/// Stop every per-app DNS listener and wait for the tasks to exit.
pub(super) async fn stop_origin_listeners(listeners: BTreeMap<u32, OriginListener>) {
    for listener in listeners.into_values() {
        stop_listener(listener).await;
    }
}

async fn stop_listener(listener: OriginListener) {
    listener.udp_task.abort();
    let _ = listener.udp_task.await;
    listener.tcp_task.abort();
    let _ = listener.tcp_task.await;
}

/// Bind or reuse one loopback DNS listener per app rule in `policy` on `port`.
///
/// Existing listeners for a priority that is still present are reused without
/// rebinding. Addresses held by any stale listener are skipped until that
/// listener is torn down; the doubled pool lets a full active set and its full
/// replacement coexist for the brief nft-swap window. Every bind error is
/// treated as the candidate address being unavailable and the next loopback
/// address is tried; the final error is reported when none of the slots can be
/// bound.
pub(super) async fn build_origin_listeners(
    policy: &Policy,
    existing: &BTreeMap<u32, Ipv4Addr>,
    port: u16,
) -> Result<Vec<OriginBinding>, String> {
    policy.validate_app_rule_limit()?;
    let priorities = policy.app_rule_priorities();
    let base = APP_DNS_LISTEN_BASE.octets();
    let mut next_last = base[3];
    let max_last = base[3].saturating_add(APP_DNS_LISTEN_POOL_SIZE);
    let mut used: BTreeSet<Ipv4Addr> = existing.values().copied().collect();
    let mut bindings = Vec::with_capacity(priorities.len());
    for priority in priorities {
        if let Some(address) = existing.get(&priority) {
            bindings.push(OriginBinding {
                priority,
                address: *address,
                sockets: None,
            });
            continue;
        }
        let mut bound = None;
        let mut last_error = None;
        while next_last < max_last {
            let candidate = Ipv4Addr::new(base[0], base[1], base[2], next_last);
            next_last += 1;
            if used.contains(&candidate) {
                continue;
            }
            match dns::bind_listeners_at(candidate, port, 0).await {
                Ok((udp, tcp, address)) => {
                    bound = Some((address, udp, tcp));
                    break;
                }
                Err(error) => last_error = Some(error),
            }
        }
        match bound {
            Some((address, udp, tcp)) => {
                used.insert(address);
                bindings.push(OriginBinding {
                    priority,
                    address,
                    sockets: Some((udp, tcp)),
                });
            }
            None => {
                return Err(last_error
                    .unwrap_or_else(|| "too many app rules for per-app DNS listeners".into()));
            }
        }
    }
    Ok(bindings)
}

#[cfg(test)]
mod tests {
    use splitun_protocol::{Rule, RuleAction, RuleMatch};

    use super::*;

    fn free_loopback_port() -> u16 {
        let listener = std::net::TcpListener::bind((Ipv4Addr::new(127, 0, 0, 100), 0)).unwrap();
        listener.local_addr().unwrap().port()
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

    #[tokio::test]
    async fn origin_listeners_get_distinct_addresses_and_reuse_by_priority() {
        let port = free_loopback_port();
        let policy =
            Policy::new(&[app_rule(RuleAction::Vpn, 10), app_rule(RuleAction::Vpn, 20)]).unwrap();
        let bindings = build_origin_listeners(&policy, &BTreeMap::new(), port)
            .await
            .unwrap();
        assert_eq!(bindings.len(), 2);
        assert_eq!(bindings[0].address, Ipv4Addr::new(127, 0, 0, 100));
        assert_eq!(bindings[1].address, Ipv4Addr::new(127, 0, 0, 101));
        assert!(bindings[0].sockets.is_some());
        assert!(bindings[1].sockets.is_some());

        let existing = BTreeMap::from([(10, bindings[0].address)]);
        let reused = build_origin_listeners(&policy, &existing, port)
            .await
            .unwrap();
        assert_eq!(reused[0].address, bindings[0].address);
        assert!(reused[0].sockets.is_none());
        // The first run's sockets are still held here, so the second rule skips
        // both its previous address and the reused one.
        assert_eq!(reused[1].address, Ipv4Addr::new(127, 0, 0, 102));
        assert!(reused[1].sockets.is_some());
    }

    #[tokio::test]
    async fn origin_listeners_skip_occupied_addresses() {
        let port = free_loopback_port();
        let occupied = tokio::net::TcpListener::bind((Ipv4Addr::new(127, 0, 0, 100), port))
            .await
            .unwrap();
        let policy = Policy::new(&[app_rule(RuleAction::Vpn, 10)]).unwrap();
        let bindings = build_origin_listeners(&policy, &BTreeMap::new(), port)
            .await
            .unwrap();
        assert_eq!(bindings[0].address, Ipv4Addr::new(127, 0, 0, 101));
        drop(occupied);
    }

    #[tokio::test]
    async fn origin_listeners_reject_more_app_rules_than_addresses() {
        let rules: Vec<Rule> = (0..=MAX_APP_DNS_LISTENERS)
            .map(|priority| Rule {
                match_rule: RuleMatch::App {
                    pattern: format!("app{priority}"),
                },
                action: RuleAction::Vpn,
                priority: u32::from(priority),
                enabled: true,
            })
            .collect();
        let policy = Policy::new(&rules).unwrap();
        let error = match build_origin_listeners(&policy, &BTreeMap::new(), 0).await {
            Ok(_) => panic!("expected the app rule limit to be enforced"),
            Err(error) => error,
        };
        assert!(error.contains("too many app rules"), "{error}");
    }

    #[tokio::test]
    async fn origin_listeners_bind_full_replacement_pool_while_old_listeners_live() {
        let port = free_loopback_port();
        let old_rules: Vec<Rule> = (0..MAX_APP_DNS_LISTENERS)
            .map(|priority| Rule {
                match_rule: RuleMatch::App {
                    pattern: format!("app{priority}"),
                },
                action: RuleAction::Vpn,
                priority: u32::from(priority),
                enabled: true,
            })
            .collect();
        let old_policy = Policy::new(&old_rules).unwrap();
        let old_bindings = build_origin_listeners(&old_policy, &BTreeMap::new(), port)
            .await
            .unwrap();
        assert_eq!(old_bindings.len(), usize::from(MAX_APP_DNS_LISTENERS));
        assert_eq!(old_bindings[0].address, Ipv4Addr::new(127, 0, 0, 100));
        assert_eq!(
            old_bindings[old_bindings.len() - 1].address,
            Ipv4Addr::new(127, 0, 0, 163)
        );
        let existing: BTreeMap<u32, Ipv4Addr> = old_bindings
            .iter()
            .map(|binding| (binding.priority, binding.address))
            .collect();

        let new_rules: Vec<Rule> = (MAX_APP_DNS_LISTENERS..2 * MAX_APP_DNS_LISTENERS)
            .map(|priority| Rule {
                match_rule: RuleMatch::App {
                    pattern: format!("app{priority}"),
                },
                action: RuleAction::Vpn,
                priority: u32::from(priority),
                enabled: true,
            })
            .collect();
        let new_policy = Policy::new(&new_rules).unwrap();
        let new_bindings = build_origin_listeners(&new_policy, &existing, port)
            .await
            .unwrap();
        assert_eq!(new_bindings.len(), usize::from(MAX_APP_DNS_LISTENERS));
        for (index, binding) in new_bindings.iter().enumerate() {
            assert_eq!(binding.address, Ipv4Addr::new(127, 0, 0, 164 + index as u8));
            assert!(binding.sockets.is_some());
        }
    }
}
