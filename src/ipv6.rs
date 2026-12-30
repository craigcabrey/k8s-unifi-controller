use anyhow::{Context, Result, bail};
use kube::{
    Client, CustomResource,
    api::{Api, Patch, PatchParams},
};
use log::{error, info};
use serde::{Deserialize, Serialize};
use std::net::Ipv6Addr;
use tokio::time::{Duration, interval};

use crate::metrics::{
    IPV6_POOL_UPDATE_FAILURES_TOTAL, IPV6_POOL_UPDATES_TOTAL, IPV6_PREFIX_CHANGES_TOTAL,
    IPV6_PREFIX_CURRENT, RECONCILIATION_FAILURES_TOTAL,
};

/// A single entry from /proc/net/if_inet6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inet6Entry {
    pub address: Ipv6Addr,
    pub prefix_len: u32,
    pub scope: u8,
    pub dev: String,
}

/// Parse the contents of /proc/net/if_inet6 into entries. Malformed lines are skipped.
///
/// Each line is whitespace-separated:
/// `<32 hex chars addr><ifindex hex><plen 2-hex><scope 2-hex><flags hex><dev>`
/// Note: the scope column uses the IPV6_ADDR_* bitmasks from include/net/ipv6.h
/// (global = 0x00, link-local = 0x20, ULA/site = 0x40), NOT rtnetlink RT_SCOPE values.
pub fn parse_inet6(content: &str) -> Vec<Inet6Entry> {
    content
        .lines()
        .filter_map(parse_inet6_line)
        .collect()
}

fn parse_inet6_line(line: &str) -> Option<Inet6Entry> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 6 {
        return None;
    }
    let address = parse_hex_address(fields[0])?;
    // fields[1] is the interface index, which we don't need.
    let prefix_len = u32::from_str_radix(fields[2], 16).ok()?;
    let scope = u8::from_str_radix(fields[3], 16).ok()?;
    Some(Inet6Entry {
        address,
        prefix_len,
        scope,
        dev: fields[5].to_string(),
    })
}

/// Parse a 32-hex-char IPv6 address (8 groups of 4 hex digits, no colons) via u16 chunks.
fn parse_hex_address(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut chunks = [0u16; 8];
    for (i, chunk) in chunks.iter_mut().enumerate() {
        *chunk = u16::from_str_radix(hex.get(i * 4..i * 4 + 4).unwrap_or_default(), 16).ok()?;
    }
    Some(Ipv6Addr::from(chunks))
}

/// True when the address is a routable global address (not link-local fe80::/10, not ULA fd00::/8).
fn is_global_address(addr: &Ipv6Addr) -> bool {
    let segments = addr.segments();
    let not_link_local = segments[0] & 0xffc0 != 0xfe80; // fe80::/10
    let not_ula = segments[0] & 0xff00 != 0xfd00; // fd00::/8
    not_link_local && not_ula
}

/// First global (routable) IPv6 address on the named interface, formatted as the first four
/// lowercase hextets, e.g. `2001:db8:1:2`. Filtering is done on the address itself (excludes
/// fe80::/10 link-local and fd00::/8 ULA) rather than the scope column, which is more robust
/// across kernel versions.
pub fn global_prefix_for_interface(entries: &[Inet6Entry], interface: &str) -> Option<String> {
    entries
        .iter()
        .find(|e| e.dev == interface && is_global_address(&e.address))
        .map(|e| format_prefix(&e.address))
}

fn format_prefix(addr: &Ipv6Addr) -> String {
    let s = addr.segments();
    format!("{:x}:{:x}:{:x}:{:x}", s[0], s[1], s[2], s[3])
}

/// The address a pool should contain, decomposed for comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredAddress {
    pub address: String,
    pub prefix_len: u32,
    pub upper64: u64,
    pub lower64: u128,
}

/// Render a pool address template with the current prefix substituted for
/// `$PUBLIC_IPV6_PREFIX`, split off an optional trailing `/plen`, and validate.
pub fn render_pool_address(template: &str, prefix: &str) -> Result<DesiredAddress> {
    let rendered = template.replace("$PUBLIC_IPV6_PREFIX", prefix);
    let (address_part, plen) = match rendered.split_once('/') {
        Some((addr, plen)) => (addr, plen.parse::<u32>()?),
        None => (rendered.as_str(), 128),
    };
    if !(0..=128).contains(&plen) {
        bail!("invalid prefix length {} (must be 0..=128)", plen);
    }
    let addr: Ipv6Addr = address_part
        .parse()
        .with_context(|| format!("invalid IPv6 address '{}'", address_part))?;
    let segments = addr.segments();
    let upper64 = ((segments[0] as u64) << 48)
        | ((segments[1] as u64) << 32)
        | ((segments[2] as u64) << 16)
        | segments[3] as u64;
    let lower64 = ((segments[4] as u128) << 48)
        | ((segments[5] as u128) << 32)
        | ((segments[6] as u128) << 16)
        | segments[7] as u128;
    Ok(DesiredAddress {
        address: format!("{}/{}", addr, plen),
        prefix_len: plen,
        upper64,
        lower64,
    })
}

/// Rewrite a pool's address list to match the desired address:
/// - stale-prefix IPv6 entry (same suffix + prefix length) => swapped to desired
/// - already-correct entry => no-op
/// - missing => appended
/// - non-IPv6 entries (IPv4, ranges) => pass through untouched
pub fn rewrite_addresses(current: &[String], desired: &DesiredAddress) -> Vec<String> {
    let mut replaced = false;
    let rewritten: Vec<String> = current
        .iter()
        .map(|entry| {
            let (base, plen) = match entry.split_once('/') {
                Some((b, p)) => (b, p.parse::<u32>().ok()),
                None => (entry.as_str(), None),
            };
            match base.parse::<Ipv6Addr>() {
                Ok(addr) if plen == Some(desired.prefix_len) => {
                    let segments = addr.segments();
                    let lower = ((segments[4] as u128) << 48)
                        | ((segments[5] as u128) << 32)
                        | ((segments[6] as u128) << 16)
                        | segments[7] as u128;
                    if lower != desired.lower64 {
                        // Suffix differs (e.g. a /96 pool): leave untouched.
                        return entry.clone();
                    }
                    let upper = ((segments[0] as u64) << 48)
                        | ((segments[1] as u64) << 32)
                        | ((segments[2] as u64) << 16)
                        | segments[3] as u64;
                    if upper == desired.upper64 {
                        // Already matches semantically (even if formatted non-canonically, e.g. `::1` vs `:0:1`).
                        replaced = true;
                        return entry.clone();
                    }
                    replaced = true;
                    desired.address.clone()
                }
                _ => entry.clone(),
            }
        })
        .collect();

    if !replaced && !current.iter().any(|e| e == &desired.address) {
        let mut result = rewritten;
        result.push(desired.address.clone());
        result
    } else {
        rewritten
    }
}

/// A MetalLB IPAddressPool to keep in sync: `namespace/name=template` or bare `name=template`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolTarget {
    pub namespace: String,
    pub name: String,
    pub template: String,
}

/// Parse a `--ipv6-prefix-pool` spec. Bare names imply the `metallb-system` namespace.
pub fn parse_pool_target(spec: &str) -> Result<PoolTarget> {
    let (left, template) = spec
        .split_once('=')
        .with_context(|| format!("invalid pool target '{}': expected 'namespace/name=template'", spec))?;
    if left.is_empty() || template.is_empty() {
        bail!("invalid pool target '{}': namespace/name and template must be non-empty", spec);
    }
    let (namespace, name) = match left.split_once('/') {
        Some((ns, n)) => (ns.to_string(), n.to_string()),
        None => ("metallb-system".to_string(), left.to_string()),
    };
    if name.is_empty() {
        bail!("invalid pool target '{}': name must be non-empty", spec);
    }
    Ok(PoolTarget {
        namespace,
        name,
        template: template.to_string(),
    })
}

/// Read and parse /proc/net/if_inet6 from the host (requires hostNetwork + mounted proc).
pub async fn read_host_inet6() -> Result<Vec<Inet6Entry>> {
    let content = tokio::fs::read_to_string("/proc/net/if_inet6")
        .await
        .context("failed to read /proc/net/if_inet6")?;
    Ok(parse_inet6(&content))
}

/// MetalLB IPAddressPool typed CRD (kube derive; unknown live fields are ignored by serde).
#[derive(CustomResource, Debug, Clone, Serialize, Deserialize)]
#[kube(
    group = "metallb.io",
    version = "v1beta1",
    kind = "IPAddressPool",
    namespaced,
    // MetalLB's CRD is installed upstream; we only need typed API access,
    // so skip JSON-schema generation (which would require a schemars dep).
    schema = "disabled"
)]
pub struct IPAddressPoolSpec {
    pub addresses: Vec<String>,
}

/// Reconcile each target pool's address list against the current prefix. Per-pool errors are
/// logged and counted, then remaining pools are still processed.
pub async fn reconcile_pools(
    client: &Client,
    targets: &[PoolTarget],
    prefix: &str,
    dry_run: bool,
) -> Result<()> {
    for target in targets {
        let api: Api<IPAddressPool> = Api::namespaced(client.clone(), &target.namespace);
        match reconcile_one_pool(&api, target, prefix, dry_run).await {
            Ok(()) => {}
            Err(e) => {
                IPV6_POOL_UPDATE_FAILURES_TOTAL.inc();
                error!(
                    "Failed to reconcile IPAddressPool {}/{}: {}",
                    target.namespace, target.name, e
                );
            }
        }
    }
    Ok(())
}

async fn reconcile_one_pool(
    api: &Api<IPAddressPool>,
    target: &PoolTarget,
    prefix: &str,
    dry_run: bool,
) -> Result<()> {
    let pool = api.get(&target.name).await?;
    let current = pool.spec.addresses;
    let desired = render_pool_address(&target.template, prefix)?;
    let new_list = rewrite_addresses(&current, &desired);

    if new_list == current {
        info!(
            "IPAddressPool {}/{} is already up to date",
            target.namespace, target.name
        );
        return Ok(());
    }
    if dry_run {
        info!(
            "[dry-run] Would patch IPAddressPool {}/{} addresses to {:?}",
            target.namespace, target.name, new_list
        );
        return Ok(());
    }

    let patch = serde_json::json!({"spec": {"addresses": new_list}});
    api.patch(
        &target.name,
        &PatchParams::default(),
        &Patch::Merge(patch),
    )
    .await?;
    IPV6_POOL_UPDATES_TOTAL.inc();
    info!(
        "Patched IPAddressPool {}/{} addresses to {:?}",
        target.namespace, target.name, new_list
    );
    Ok(())
}

/// How the controller should behave regarding IPv6 prefix monitoring, derived
/// from the CLI flag combination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefixMonitorMode {
    /// Neither `--ipv6-prefix-interface` nor `--ipv6-prefix-pool` set.
    Disabled,
    /// Interface set but no pools configured: prefix changes are only logged/exported.
    LogOnly,
    /// Both set: patch the configured pools on prefix change.
    Active,
}

/// Validates the IPv6 prefix flag combination. Errors if pools are configured
/// without an interface.
pub fn resolve_prefix_monitor_mode(
    interface: &Option<String>,
    pools: &[String],
) -> Result<PrefixMonitorMode> {
    match (interface, pools.is_empty()) {
        (None, false) => bail!(
            "--ipv6-prefix-pool requires --ipv6-prefix-interface to be set"
        ),
        (None, true) => Ok(PrefixMonitorMode::Disabled),
        (Some(_), true) => Ok(PrefixMonitorMode::LogOnly),
        (Some(_), false) => Ok(PrefixMonitorMode::Active),
    }
}

/// What a prefix observation means for reconciliation.
#[derive(Debug, PartialEq, Eq)]
pub enum PrefixObservation {
    /// No global prefix on the interface yet.
    None,
    /// Same prefix as the previous observation.
    Unchanged,
    /// First observation, or the prefix changed. `previous` is the prior prefix, if any.
    Changed {
        previous: Option<String>,
        current: String,
    },
}

/// Tracks consecutive prefix observations and decides whether a change occurred.
/// Pure state machine; all I/O stays in the caller.
#[derive(Default)]
pub struct PrefixTracker {
    last: Option<String>,
}

impl PrefixTracker {
    pub fn observe(&mut self, prefix: Option<&str>) -> PrefixObservation {
        let Some(current) = prefix else {
            return PrefixObservation::None;
        };
        if self.last.as_deref() == Some(current) {
            return PrefixObservation::Unchanged;
        }
        let previous = self.last.replace(current.to_string());
        PrefixObservation::Changed {
            previous,
            current: current.to_string(),
        }
    }
}

/// Periodically poll the host for the global IPv6 prefix and reconcile MetalLB pools on change.
/// The first tick fires immediately, giving a startup reconcile.
pub async fn monitor_ipv6_prefix(
    interface: String,
    interval_secs: u64,
    targets: Vec<PoolTarget>,
    client: Client,
    dry_run: bool,
) {
    let mut tracker = PrefixTracker::default();
    let mut ticker = interval(Duration::from_secs(interval_secs));

    loop {
        ticker.tick().await;
        let prefix = match read_host_inet6().await {
            Ok(entries) => global_prefix_for_interface(&entries, &interface),
            Err(e) => {
                error!("Failed to read host IPv6 addresses: {}", e);
                None
            }
        };

        match tracker.observe(prefix.as_deref()) {
            PrefixObservation::None => {
                log::debug!("No global IPv6 prefix found on interface {}", interface);
            }
            PrefixObservation::Unchanged => {}
            PrefixObservation::Changed { previous, current } => {
                IPV6_PREFIX_CURRENT.with_label_values(&[&current]).set(1.0);
                if let Some(old) = &previous {
                    let _ = IPV6_PREFIX_CURRENT.remove_label_values(&[old.as_str()]);
                    IPV6_PREFIX_CHANGES_TOTAL.inc();
                }
                info!("Detected IPv6 prefix change: {:?} -> {}", previous, current);
                if !targets.is_empty() {
                    if let Err(e) = reconcile_pools(&client, &targets, &current, dry_run).await {
                        RECONCILIATION_FAILURES_TOTAL.inc();
                        error!("Failed to reconcile IPAddressPools: {}", e);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    #[test]
    fn test_parse_inet6() {
        // Real format: <addr><ifindex><plen><scope><flags><dev>, e.g. loopback ::1:
        // "00000000000000000000000000000001 01 80 10 80 lo" (plen=128, scope=loopback 0x10).
        let content = "\
20010db8000000000000000000000001 02 80 00 80 eth0
fe800000000000000000000000000001 02 40 20 80 eth0
not-a-valid-line
20010db8000000000000000000000002 03 80 00 80 wlan1
";
        let entries = parse_inet6(content);
        assert_eq!(entries.len(), 3); // malformed line skipped

        assert_eq!(
            entries[0],
            Inet6Entry {
                address: "2001:db8::1".parse().unwrap(),
                prefix_len: 128,
                scope: 0x00, // IPV6_ADDR_GLOBAL
                dev: "eth0".to_string(),
            }
        );
        assert_eq!(entries[1].address, "fe80::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(entries[1].scope, 0x20); // IPV6_ADDR_LINKLOCAL
        assert_eq!(entries[2].dev, "wlan1");
    }

    #[test]
    fn test_global_prefix_for_interface_picks_gua() {
        let entries = parse_inet6(
            "\
fe800000000000000000000000000001 02 40 20 80 eth0
20010db8000000000000000000000001 02 80 00 80 eth0
20010db8000000000000000000000002 03 80 00 80 eth1
",
        );
        assert_eq!(
            global_prefix_for_interface(&entries, "eth0"),
            Some("2001:db8:0:0".to_string())
        );
        assert_eq!(
            global_prefix_for_interface(&entries, "eth1"),
            Some("2001:db8:0:0".to_string())
        );
        assert_eq!(global_prefix_for_interface(&entries, "wlan0"), None);
    }

    #[test]
    fn test_global_prefix_for_interface_none_when_only_link_local() {
        let entries =
            parse_inet6("fe800000000000000000000000000001 02 40 20 80 eth0\n");
        assert_eq!(global_prefix_for_interface(&entries, "eth0"), None);
    }

    #[test]
    fn test_global_prefix_no_leading_zeros() {
        let entries = parse_inet6(
            "20010db8000100020000000000000001 02 80 00 80 eth0\n",
        );
        assert_eq!(
            global_prefix_for_interface(&entries, "eth0"),
            Some("2001:db8:1:2".to_string())
        );
    }

    #[test]
    fn test_global_prefix_excludes_ula() {
        let entries =
            parse_inet6("fd000000000000000000000000000001 02 80 00 80 eth0\n");
        assert_eq!(global_prefix_for_interface(&entries, "eth0"), None);
    }

    #[test]
    fn test_render_pool_address_happy_path() -> Result<()> {
        let desired = render_pool_address(
            "$PUBLIC_IPV6_PREFIX:dead:d0d0::/128",
            "2001:db8:1:2",
        )?;
        assert_eq!(desired.address, "2001:db8:1:2:dead:d0d0::/128");
        assert_eq!(desired.prefix_len, 128);
        Ok(())
    }

    #[test]
    fn test_render_pool_address_default_plen() -> Result<()> {
        let desired = render_pool_address("$PUBLIC_IPV6_PREFIX:dead:d0d0::", "2001:db8:1:2")?;
        assert_eq!(desired.prefix_len, 128);
        assert_eq!(desired.address, "2001:db8:1:2:dead:d0d0::/128");
        Ok(())
    }

    #[test]
    fn test_render_pool_address_upper_lower_split() -> Result<()> {
        let desired = render_pool_address("$PUBLIC_IPV6_PREFIX:dead:d0d0::/128", "2001:db8:1:2")?;
        let addr: Ipv6Addr = "2001:db8:1:2:dead:d0d0::".parse().unwrap();
        let s = addr.segments();
        let expected_upper = ((s[0] as u64) << 48)
            | ((s[1] as u64) << 32)
            | ((s[2] as u64) << 16)
            | s[3] as u64;
        let expected_lower = ((s[4] as u128) << 48)
            | ((s[5] as u128) << 32)
            | ((s[6] as u128) << 16)
            | s[7] as u128;
        assert_eq!(desired.upper64, expected_upper);
        assert_eq!(desired.lower64, expected_lower);
        Ok(())
    }

    #[test]
    fn test_render_pool_address_invalid_address() {
        assert!(render_pool_address("$PUBLIC_IPV6_PREFIX:not-an-address", "2001:db8:1:2").is_err());
    }

    #[test]
    fn test_render_pool_address_invalid_plen() {
        assert!(render_pool_address("$PUBLIC_IPV6_PREFIX:dead:d0d0::/129", "2001:db8:1:2").is_err());
        assert!(render_pool_address("$PUBLIC_IPV6_PREFIX:dead:d0d0::/garbage", "2001:db8:1:2").is_err());
    }

    fn desired_128() -> DesiredAddress {
        render_pool_address("$PUBLIC_IPV6_PREFIX:dead:d0d0::/128", "2001:db8:1:2").unwrap()
    }

    #[test]
    fn test_rewrite_addresses_swaps_stale_prefix() {
        let current = vec!["2001:db8:9:9:dead:d0d0::/128".to_string()];
        let result = rewrite_addresses(&current, &desired_128());
        assert_eq!(result, vec!["2001:db8:1:2:dead:d0d0::/128".to_string()]);
    }

    #[test]
    fn test_rewrite_addresses_already_correct() {
        let current = vec!["2001:db8:1:2:dead:d0d0::/128".to_string()];
        let result = rewrite_addresses(&current, &desired_128());
        assert_eq!(result, current);
    }

    #[test]
    fn test_rewrite_addresses_non_canonical_existing_untouched() {
        let desired =
            render_pool_address("$PUBLIC_IPV6_PREFIX:dead:d0d0::1/128", "2605:a601:aa26:d103")
                .unwrap();
        let current = vec![
            "192.168.5.3/32".to_string(),
            "2605:a601:aa26:d103:dead:d0d0::1/128".to_string(),
        ];
        let result = rewrite_addresses(&current, &desired);
        assert_eq!(result, current);
    }

    #[test]
    fn test_rewrite_addresses_appends_when_missing() {
        let current: Vec<String> = vec![];
        let result = rewrite_addresses(&current, &desired_128());
        assert_eq!(result, vec!["2001:db8:1:2:dead:d0d0::/128".to_string()]);
    }

    #[test]
    fn test_rewrite_addresses_leaves_ipv4_untouched() {
        let current = vec![
            "192.168.5.4".to_string(),
            "192.168.5.4-192.168.5.15".to_string(),
        ];
        let result = rewrite_addresses(&current, &desired_128());
        assert_eq!(result, vec![
            "192.168.5.4".to_string(),
            "192.168.5.4-192.168.5.15".to_string(),
            "2001:db8:1:2:dead:d0d0::/128".to_string(),
        ]);
    }

    #[test]
    fn test_rewrite_addresses_different_suffix_untouched() {
        let current = vec!["2001:db8:1:2:dead:d0d1::/96".to_string()];
        let result = rewrite_addresses(&current, &desired_128());
        assert_eq!(result, vec![
            "2001:db8:1:2:dead:d0d1::/96".to_string(),
            "2001:db8:1:2:dead:d0d0::/128".to_string(),
        ]);
    }

    #[test]
    fn test_parse_pool_target_with_namespace() -> Result<()> {
        let target = parse_pool_target("metallb-system/external=$PUBLIC_IPV6_PREFIX:dead:d0d0::/128")?;
        assert_eq!(target.namespace, "metallb-system");
        assert_eq!(target.name, "external");
        assert_eq!(target.template, "$PUBLIC_IPV6_PREFIX:dead:d0d0::/128");
        Ok(())
    }

    #[test]
    fn test_parse_pool_target_bare_name() -> Result<()> {
        let target = parse_pool_target("external=$PUBLIC_IPV6_PREFIX:dead:d0d0::/128")?;
        assert_eq!(target.namespace, "metallb-system");
        assert_eq!(target.name, "external");
        Ok(())
    }

    #[test]
    fn test_parse_pool_target_missing_equals() {
        assert!(parse_pool_target("metallb-system/external").is_err());
        assert!(parse_pool_target("").is_err());
        assert!(parse_pool_target("=template").is_err());
        assert!(parse_pool_target("name=").is_err());
    }

    #[test]
    fn test_resolve_prefix_monitor_mode() {
        // No interface, no pools => disabled.
        assert_eq!(
            resolve_prefix_monitor_mode(&None, &[]).unwrap(),
            PrefixMonitorMode::Disabled
        );
        // Pools without an interface is a configuration error.
        assert!(resolve_prefix_monitor_mode(&None, &["metallb-system/external=x".to_string()]).is_err());
        // Interface without pools => log-only.
        assert_eq!(
            resolve_prefix_monitor_mode(&Some("external".to_string()), &[]).unwrap(),
            PrefixMonitorMode::LogOnly
        );
        // Interface with pools => active.
        assert_eq!(
            resolve_prefix_monitor_mode(&Some("external".to_string()), &["metallb-system/external=x".to_string()])
                .unwrap(),
            PrefixMonitorMode::Active
        );
    }

    #[test]
    fn test_prefix_tracker_no_prefix_stays_none() {
        let mut tracker = PrefixTracker::default();
        assert_eq!(tracker.observe(None), PrefixObservation::None);
        assert_eq!(tracker.observe(None), PrefixObservation::None);
    }

    #[test]
    fn test_prefix_tracker_first_observation_is_change() {
        let mut tracker = PrefixTracker::default();
        assert_eq!(
            tracker.observe(Some("2001:db8:1:2")),
            PrefixObservation::Changed {
                previous: None,
                current: "2001:db8:1:2".to_string(),
            }
        );
    }

    #[test]
    fn test_prefix_tracker_unchanged_and_changed() {
        let mut tracker = PrefixTracker::default();
        tracker.observe(Some("2001:db8:1:2"));
        // Same prefix again => unchanged.
        assert_eq!(tracker.observe(Some("2001:db8:1:2")), PrefixObservation::Unchanged);
        // Different prefix => change carrying the previous value.
        assert_eq!(
            tracker.observe(Some("2001:db8:3:4")),
            PrefixObservation::Changed {
                previous: Some("2001:db8:1:2".to_string()),
                current: "2001:db8:3:4".to_string(),
            }
        );
    }

    #[test]
    fn test_prefix_tracker_none_does_not_reset_last() {
        let mut tracker = PrefixTracker::default();
        tracker.observe(Some("2001:db8:1:2"));
        // A transient missing prefix must not clear the last-known value.
        assert_eq!(tracker.observe(None), PrefixObservation::None);
        assert_eq!(
            tracker.observe(Some("2001:db8:1:2")),
            PrefixObservation::Unchanged
        );
    }
}