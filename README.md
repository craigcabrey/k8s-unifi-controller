# k8s-unifi-controller

A simple controller to keep firewall rules to up date.

## Prerequisites

* Unifi Dream Machine (and likely SE)
  * Support could be added for the standalone network controller if needed
* Functioning network (e.g. this will not magically fix network issues if manual port forwards aren't working)

## Deploying

There are example manifests under `manifests/` which should be all you need to get started. The container image is available at `ghcr.io/craigcabrey/unifi-controller`.

## Using

Once deployed, the controller will watch for services labeled with either `io.github.craigcabrey/unifi-forward-ports` (which can be overridden via the `--label` flag) or `io.github.craigcabrey/unifi-firewall-group` (`--firewall-group-label`). The former will publish port forward rules for IPv4 services, while the latter will publish firewall groups for IPv6 services.

### Metrics

The controller exposes Prometheus metrics on port 9898. The following metrics are available:

* `services_seen_total`: Total number of services seen by the controller
* `services_processed_total`: Total number of services processed by the controller (having relevant labels)
* `port_forward_updates_total`: Total number of port forward updates attempted
* `port_forward_update_failures_total`: Total number of failed port forward updates
* `port_forward_creations_total`: Total number of port forward creations attempted
* `port_forward_creation_failures_total`: Total number of failed port forward creations
* `port_forward_deletions_total`: Total number of port forward deletions attempted
* `port_forward_deletion_failures_total`: Total number of failed port forward deletions
* `firewall_group_updates_total`: Total number of firewall group updates attempted
* `firewall_group_update_failures_total`: Total number of failed firewall group updates
* `firewall_group_creations_total`: Total number of firewall group creations attempted
* `firewall_group_creation_failures_total`: Total number of failed firewall group creations
* `firewall_group_deletions_total`: Total number of firewall group deletions attempted
* `firewall_group_deletion_failures_total`: Total number of failed firewall group deletions
* `reconciliations_total`: Total number of reconciliations
* `reconciliation_failures_total`: Total number of failed reconciliations
* `ipv6_prefix_changes_total`: Total number of IPv6 prefix changes detected
* `ipv6_pool_updates_total`: Total number of MetalLB IPAddressPool patches attempted
* `ipv6_pool_update_failures_total`: Total number of failed MetalLB IPAddressPool patches
* `ipv6_prefix_current`: Current IPv6 prefix observed by the controller (value is always 1, the prefix is the `prefix` label)

```
$ k get svc ingress-controller -o yaml
apiVersion: v1
kind: Service
metadata:
  labels:
<snip>
    io.github.craigcabrey/unifi-forward-ports: true
    io.github.craigcabrey/unifi-firewall-group: true
<snip>
```

Rules will be created with deterministic names. Then, you can add a firewall group that references the firewall group in the Unifi controller. If the IPv6 address of the service changes (which *can* happen), the firewall will be seamlessly updated.

**Note! This controller is ended to control ALL port forwards & firewall groups. It WILL delete other rules!**

## IPv6 prefix monitoring

The controller can natively detect the host's dynamic global IPv6 prefix (e.g. a Google Fiber GUA that changes rarely) and keep MetalLB `IPAddressPool` custom resources in sync with it. This replaces any out-of-band monitor script — once the in-cluster version is verified, the old script (and its systemd service) can be retired.

New flags:

* `--ipv6-prefix-interface`: Network interface to poll for global IPv6 addresses (read from `/proc/net/if_inet6`). Setting this enables IPv6 prefix monitoring. Link-local (`fe80::/10`) and ULA (`fd00::/8`) addresses are excluded.
* `--ipv6-prefix-poll-interval-secs`: Seconds between polls (default `5`).
* `--ipv6-prefix-pool`: MetalLB IPAddressPool to keep in sync with the current IPv6 prefix. Format: `namespace/name=$PUBLIC_IPV6_PREFIX:dead:d0d0::/128` — the `$PUBLIC_IPV6_PREFIX` placeholder is replaced with the detected prefix. A bare `name=...` implies the `metallb-system` namespace. Repeatable.

Example:

```
--ipv6-prefix-interface external
--ipv6-prefix-pool metallb-system/external=$PUBLIC_IPV6_PREFIX:dead:d0d0::/128
--ipv6-prefix-pool metallb-system/internal=$PUBLIC_IPV6_PREFIX:dead:d0d0::1/128
--ipv6-prefix-pool metallb-system/default=$PUBLIC_IPV6_PREFIX:dead:d0d1::/96
```

**Requirements**: because the prefix is read from the node's network interfaces, the pod must run with `hostNetwork: true` (and `dnsPolicy: ClusterFirstWithHostNet`). The example `manifest/deployment.yaml` also sets a `nodeSelector` (`feature.node.kubernetes.io/network-interface-external.present: "true"`) to schedule only on nodes that have the external interface. The ClusterRole in `manifest/rbac.yaml` grants `get/list/watch/patch` on MetalLB `ippools`.

The existing `--dry-run` flag is respected: pool changes are logged but not applied. Running with `--ipv6-prefix-interface` but no `--ipv6-prefix-pool` is allowed and useful for verifying prefix detection on a node (changes will only be logged and exported as metrics).

## Developing

There is a builting dry run mode which makes development much nicer. If you intend on submitting a pull request, please make sure to maintain the integrity of the dry run functionality. Likewise for code styling.

## Limitations

This controller assumes _full_ control over rules. It does not validate for manually added rules. It uses rule names to match against existing rules. Do not edit port forwarding rules manually if you intend to use this system.

Likewise, the controller does not currently validate for duplicate port rules. A future version may add this functionality, but for now it is your responsibility to guarantee port uniqueness.

This system uses an unofficial API of the Unifi network application. It may change behavior on any update and break your system. I am not responsible for any breakages.

If you _do_ end up in a state with invalid rules, it _should_ be relatively easy to remove rules directly via the MongoDB client. Note that this is still an advanced procedure and may cause unintended consequences or behavior.
