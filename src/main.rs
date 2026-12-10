use clap::Parser;
use futures::{StreamExt, TryStreamExt};
use kube::{
    Client, Config,
    api::{Api, ListParams},
    runtime::watcher,
};

use anyhow::{Context as _, Result};
use log::{LevelFilter, debug, error, info};
use std::collections::HashSet;
use std::net::IpAddr;

use tokio::signal::unix::{SignalKind, signal};

mod ipv6;
mod metrics;
mod models;
mod unifi;
use crate::metrics::*;
use crate::models::Service;

/// A Kubernetes controller to manage Unifi port forwards
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Cli {
    #[arg(long)]
    debug: bool,

    #[arg(long)]
    metrics: bool,

    /// Host on which to expose metrics
    #[arg(long, default_value = "::")]
    metrics_host: String,

    /// Port on which to expose metrics
    #[arg(long, default_value = "9898")]
    metrics_port: u16,

    /// Do not make any mutable changes (best effort)
    #[arg(long)]
    dry_run: bool,

    /// Label on services to track for port forwards
    #[arg(long, default_value = "io.github.craigcabrey/unifi-forward-ports")]
    label: String,

    /// Label on services to track for firewall groups
    #[arg(long, default_value = "io.github.craigcabrey/unifi-firewall-group")]
    firewall_group_label: String,

    /// Continue to watch for service events (act as an "controller")
    #[arg(long)]
    watch: bool,

    /// Time to wait for events while watching Kubernetes event stream
    #[arg(long)]
    watch_timeout: Option<u64>,

    /// Use the config typically located in ~/.kube for cluster access
    #[arg(long)]
    local_cluster: bool,

    /// Interface from which to setup port forwards
    #[arg(long, default_value = "wan")]
    unifi_interface: String,

    /// Hostname of the Unifi Dream Machine
    #[arg(long, default_value = "unifi")]
    unifi_hostname: String,

    /// Sitename in the Unifi Network application
    #[arg(long, default_value = "default")]
    unifi_sitename: String,

    /// Do not validate server certificate (Unifi equipment comes loaded with self-signed certificates)
    #[arg(long)]
    unifi_insecure: bool,

    /// Token for API access (also settable via UNIFI_OPERATOR_UNIFI_TOKEN environment variable)
    #[arg(long, env = "UNIFI_OPERATOR_UNIFI_TOKEN")]
    unifi_token: String,

    /// Network interface to poll for global IPv6 addresses. Setting this enables IPv6 prefix
    /// monitoring and requires the pod to run with hostNetwork: true.
    #[arg(long)]
    ipv6_prefix_interface: Option<String>,

    /// Seconds between IPv6 prefix polls
    #[arg(long, default_value = "5")]
    ipv6_prefix_poll_interval_secs: u64,

    /// MetalLB IPAddressPool to keep in sync with the current IPv6 prefix.
    /// Format: "namespace/name=$PUBLIC_IPV6_PREFIX:dead:d0d0::/128" (bare "name=..." implies
    /// namespace metallb-system). Repeatable.
    #[arg(long = "ipv6-prefix-pool")]
    ipv6_prefix_pools: Vec<String>,
}

async fn process_firewall_group(
    service: &Service,
    label: &str,
    unifi_client: &unifi::UnifiClient,
) -> Result<()> {
    SERVICES_SEEN_TOTAL.inc();

    if !service.labels().is_some_and(|l| l.contains_key(label)) {
        debug!(
            "Skipping service {:?} without firewall group label",
            service
        );
        return Ok(());
    }
    SERVICES_PROCESSED_TOTAL.inc();

    info!("Processing service for firewall group: {:?}", service);

    let desired_groups = service.firewall_groups().await?;
    let mut unifi_firewall_groups = unifi::FirewallGroup::list(unifi_client).await?;

    for mut desired_group in desired_groups {
        desired_group.site_id = unifi_client.site_name.clone();
        match unifi_firewall_groups
            .iter()
            .find(|g| g.name == desired_group.name)
            .cloned()
        {
            Some(mut existing_group) => {
                let current_members: HashSet<&String> =
                    existing_group.group_members.iter().collect();
                let new_members: HashSet<&String> = desired_group.group_members.iter().collect();

                if current_members != new_members
                    || existing_group.group_type != desired_group.group_type
                {
                    info!(
                        "Updating firewall group '{}' for service '{:?}'",
                        existing_group.name, service
                    );
                    existing_group.group_type = desired_group.group_type.clone();
                    existing_group.group_members = desired_group.group_members.clone();

                    FIREWALL_GROUP_UPDATES_TOTAL.inc();
                    match existing_group.update(unifi_client).await {
                        Ok(g) => {
                            info!("Successfully updated firewall group: {}", g.name);
                        }
                        Err(e) => {
                            FIREWALL_GROUP_UPDATE_FAILURES_TOTAL.inc();
                            error!(
                                "Failed to update firewall group '{}': {}",
                                existing_group.name, e
                            )
                        }
                    }
                } else {
                    info!(
                        "Firewall group '{}' is already up to date.",
                        existing_group.name
                    );
                }
            }
            None => {
                info!(
                    "Firewall group '{}' not found, creating.",
                    desired_group.name
                );
                FIREWALL_GROUP_CREATIONS_TOTAL.inc();
                match desired_group.create(unifi_client).await {
                    Ok(g) => {
                        info!("Successfully created firewall group: {}", g.name);
                        unifi_firewall_groups.push(g);
                    }
                    Err(e) => {
                        FIREWALL_GROUP_CREATION_FAILURES_TOTAL.inc();
                        error!(
                            "Failed to create firewall group '{}': {}",
                            desired_group.name, e
                        )
                    }
                }
            }
        }
    }

    Ok(())
}

async fn process_port_forwards(
    service: &Service,
    label: &str,
    unifi_client: &unifi::UnifiClient,
    unifi_interface: &str,
) -> Result<()> {
    SERVICES_SEEN_TOTAL.inc();
    debug!("Checking service for port forwards: {:?}", service);

    if !service.labels().is_some_and(|l| l.contains_key(label)) {
        debug!("Skipping service {:?} without port forward label", service);
        return Ok(());
    }
    SERVICES_PROCESSED_TOTAL.inc();

    let desired_rules = service.port_forward_rules(unifi_interface).await?;
    let unifi_port_forward_rules = unifi::PortForwardRule::list(unifi_client).await?;

    for mut desired_rule in desired_rules {
        desired_rule.site_id = unifi_client.site_name.clone();
        match unifi_port_forward_rules
            .iter()
            .find(|rule| rule.name == desired_rule.name)
            .cloned()
        {
            Some(mut rule) => {
                let fwd_ip: IpAddr = match rule.fwd.parse() {
                    Ok(ip) => ip,
                    Err(_) => {
                        error!("Failed to parse fwd IP address: {}", rule.fwd);
                        continue;
                    }
                };

                if fwd_ip.is_ipv6() {
                    debug!("Skipping IPv6 port forward rule: {:?}", rule);
                    continue;
                }

                let current_fwd_ip = &rule.fwd;
                let current_fwd_port = match &rule.fwd_port {
                    serde_json::Value::String(s) => s.clone(),
                    serde_json::Value::Number(n) => n.to_string(),
                    _ => "".to_string(),
                };

                if current_fwd_ip != &desired_rule.fwd
                    || current_fwd_port != desired_rule.fwd_port.as_str().unwrap_or_default()
                {
                    info!(
                        "Updating port forward rule '{}' for service '{:?}'",
                        rule.name, service
                    );
                    rule.fwd = desired_rule.fwd.clone();
                    rule.fwd_port = desired_rule.fwd_port.clone();

                    PORT_FORWARD_UPDATES_TOTAL.inc();
                    match rule.update(unifi_client).await {
                        Ok(r) => {
                            info!("Successfully updated port forward rule: {}", r.name);
                        }
                        Err(e) => {
                            PORT_FORWARD_UPDATE_FAILURES_TOTAL.inc();
                            error!("Failed to update port forward rule '{}': {}", rule.name, e)
                        }
                    }
                } else {
                    info!("Port forward rule '{}' is already up to date.", rule.name);
                }
            }
            None => {
                info!(
                    "Port forward rule '{}' not found, creating.",
                    desired_rule.name
                );
                PORT_FORWARD_CREATIONS_TOTAL.inc();
                match desired_rule.create(unifi_client).await {
                    Ok(r) => {
                        info!("Successfully created port forward rule: {}", r.name);
                    }
                    Err(e) => {
                        PORT_FORWARD_CREATION_FAILURES_TOTAL.inc();
                        error!(
                            "Failed to create port forward rule '{}': {}",
                            desired_rule.name, e
                        )
                    }
                }
            }
        }
    }

    Ok(())
}

async fn cleanup_unmatched_resources(
    unifi_client: &unifi::UnifiClient,
    services: &[Service],
    label: &str,
    firewall_group_label: &str,
    unifi_interface: &str,
) -> Result<()> {
    let desired_rules: HashSet<String> = services
        .iter()
        .filter(|service| service.labels().is_some_and(|l| l.contains_key(label)))
        .flat_map(|service| {
            futures::executor::block_on(service.port_forward_rules(unifi_interface))
                .unwrap_or_default()
        })
        .map(|rule| rule.name)
        .collect();

    let desired_groups: HashSet<String> = services
        .iter()
        .filter(|service| {
            service
                .labels()
                .is_some_and(|l| l.contains_key(firewall_group_label))
        })
        .flat_map(|service| {
            futures::executor::block_on(service.firewall_groups()).unwrap_or_default()
        })
        .map(|group| group.name)
        .collect();

    let port_forward_rules = unifi::PortForwardRule::list(unifi_client).await?;
    for rule in &port_forward_rules {
        if !desired_rules.contains(&rule.name) {
            info!("Deleting unmatched port forward rule: '{}'", rule.name);
            PORT_FORWARD_DELETIONS_TOTAL.inc();
            match rule.delete(unifi_client).await {
                Ok(_) => info!("Successfully deleted port forward rule: {}", rule.name),
                Err(e) => {
                    PORT_FORWARD_DELETION_FAILURES_TOTAL.inc();
                    error!("Failed to delete port forward rule '{}': {}", rule.name, e)
                }
            }
        }
    }

    let firewall_groups = unifi::FirewallGroup::list(unifi_client).await?;
    for group in &firewall_groups {
        if !desired_groups.contains(&group.name) {
            info!("Deleting unmatched firewall group: '{}'", group.name);
            FIREWALL_GROUP_DELETIONS_TOTAL.inc();
            match group.delete(unifi_client).await {
                Ok(_) => info!("Successfully deleted firewall group: {}", group.name),
                Err(e) => {
                    FIREWALL_GROUP_DELETION_FAILURES_TOTAL.inc();
                    error!("Failed to delete firewall group '{}': {}", group.name, e)
                }
            }
        }
    }

    Ok(())
}

struct Context {
    unifi_client: unifi::UnifiClient,
    label: String,
    firewall_group_label: String,
    unifi_interface: String,
}

async fn handle_service_update(service: Service, context: &Context) {
    if let Err(e) = process_port_forwards(
        &service,
        &context.label,
        &context.unifi_client,
        &context.unifi_interface,
    )
    .await
    {
        RECONCILIATION_FAILURES_TOTAL.inc();
        error!("Failed to process service: {}", e);
    }
    if let Err(e) = process_firewall_group(
        &service,
        &context.firewall_group_label,
        &context.unifi_client,
    )
    .await
    {
        RECONCILIATION_FAILURES_TOTAL.inc();
        error!("Failed to process firewall group for service: {}", e);
    }
}

async fn handle_service_delete(
    service: Service,
    services_api: &Api<k8s_openapi::api::core::v1::Service>,
    context: &Context,
) {
    info!("Service {:?} deleted, cleaning up Unifi resources", service);
    // TODO: This is not ideal, but it's the best we can do for now
    let services_result = services_api.list(&ListParams::default()).await;

    if let Ok(services) = services_result {
        let services: Vec<Service> = services.into_iter().map(Service).collect();
        if let Err(e) = cleanup_unmatched_resources(
            &context.unifi_client,
            &services,
            &context.label,
            &context.firewall_group_label,
            &context.unifi_interface,
        )
        .await
        {
            error!("Failed to cleanup resources: {}", e);
        }
    } else if let Err(e) = services_result {
        error!("Failed to list services for cleanup: {}", e);
    }
}

async fn watch(
    services_api: Api<k8s_openapi::api::core::v1::Service>,
    context: &Context,
) -> Result<()> {
    let wc = watcher::Config::default();
    let mut sigint = signal(SignalKind::interrupt())?;
    let mut sigterm = signal(SignalKind::terminate())?;

    'watch_loop: loop {
        info!("Watching for service events");
        let mut stream = watcher(services_api.clone(), wc.clone()).boxed();

        loop {
            tokio::select! {
                service = stream.try_next() => {
                    match service {
                        Ok(Some(event)) => {
                            match event {
                                watcher::Event::Apply(s) => {
                                    RECONCILIATIONS_TOTAL.inc();
                                    handle_service_update(Service(s), context).await;
                                },
                                watcher::Event::Delete(s) => {
                                    handle_service_delete(Service(s), &services_api, context).await;
                                },
                                _ => debug!("Ignoring other watcher events"),
                            }
                        },
                        Ok(None) => {
                            info!("Watcher stream ended, restarting");
                            break;
                        },
                        Err(e) => {
                            error!("Watcher error: {}", e);
                            tokio::time::sleep(tokio::time::Duration::from_secs(5)).await;
                            break;
                        },
                    }
                },
                _ = sigint.recv() => {
                    info!("Received SIGINT, shutting down");
                    break 'watch_loop;
                }
                _ = sigterm.recv() => {
                    info!("Received SIGTERM, shutting down");
                    break 'watch_loop;
                }
            }
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let mut builder = env_logger::Builder::new();

    if cli.debug {
        builder.filter_level(LevelFilter::Debug);
    } else {
        builder.filter_level(LevelFilter::Info);
    }

    builder.init();

    if cli.metrics && cli.watch {
        tokio::spawn(metrics_server(cli.metrics_host.clone(), cli.metrics_port));
    }

    // IPv6 prefix monitoring: validate flag combination and spawn the monitor loop
    let monitor_mode =
        ipv6::resolve_prefix_monitor_mode(&cli.ipv6_prefix_interface, &cli.ipv6_prefix_pools)?;
    if monitor_mode == ipv6::PrefixMonitorMode::LogOnly {
        log::warn!(
            "no --ipv6-prefix-pool configured; prefix changes will only be logged"
        );
    }

    let config = if cli.local_cluster {
        info!("Using local cluster config");
        Config::infer().await?
    } else {
        info!("Using in-cluster config");
        Config::incluster_env()?
    };
    let client = Client::try_from(config)?;

    if let Some(interface) = cli.ipv6_prefix_interface.clone() {
        let targets: Vec<ipv6::PoolTarget> = cli
            .ipv6_prefix_pools
            .iter()
            .map(|spec| {
                ipv6::parse_pool_target(spec)
                    .with_context(|| format!("invalid --ipv6-prefix-pool spec '{}'", spec))
            })
            .collect::<Result<Vec<_>>>()?;
        info!("IPv6 prefix monitoring enabled on interface {}", interface);
        tokio::spawn(ipv6::monitor_ipv6_prefix(
            interface,
            cli.ipv6_prefix_poll_interval_secs,
            targets,
            client.clone(),
            cli.dry_run,
        ));
    }

    let unifi_client = unifi::UnifiClient::new(
        cli.unifi_hostname,
        cli.unifi_sitename,
        cli.unifi_token,
        cli.unifi_insecure,
        cli.dry_run,
        None,
    )
    .await?;

    info!("Unifi client configured");

    let context = Context {
        unifi_client,
        label: cli.label.clone(),
        firewall_group_label: cli.firewall_group_label.clone(),
        unifi_interface: cli.unifi_interface.clone(),
    };

    let services_api: Api<k8s_openapi::api::core::v1::Service> = Api::all(client);
    let services: Vec<Service> = services_api
        .list(&ListParams::default())
        .await?
        .into_iter()
        .map(Service)
        .collect();

    info!("Processing all services once");
    RECONCILIATIONS_TOTAL.inc();
    for service in &services {
        handle_service_update(service.clone(), &context).await;
    }

    if cli.watch {
        watch(services_api.clone(), &context).await?;
    }

    cleanup_unmatched_resources(
        &context.unifi_client,
        &services,
        &context.label,
        &context.firewall_group_label,
        &context.unifi_interface,
    )
    .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unifi::MockHttpClient;
    use http;
    use hyper;
    use k8s_openapi::api::core::v1::{
        LoadBalancerIngress, LoadBalancerStatus, Service as K8sService, ServicePort, ServiceSpec,
        ServiceStatus,
    };
    use kube::api::ObjectMeta;
    use mockall::predicate;
    use reqwest::Url;
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::io::Cursor;
    use tokio_util::io::ReaderStream;

    // Helper function to create a mock response
    fn mock_response(status: reqwest::StatusCode, body: serde_json::Value) -> reqwest::Response {
        let builder = http::Response::builder()
            .status(status)
            .header("content-type", "application/json");
        let body_bytes = body.to_string().into_bytes();
        let body_reader = ReaderStream::new(Cursor::new(body_bytes));
        let response = builder.body(hyper::Body::wrap_stream(body_reader)).unwrap();
        reqwest::Response::from(response)
    }

    fn create_test_k8s_service(
        name: &str,
        namespace: &str,
        labels: Option<BTreeMap<String, String>>,
        external_name: Option<String>,
        ips: Vec<String>,
        ports: Vec<i32>,
    ) -> K8sService {
        let mut metadata = ObjectMeta::default();
        metadata.name = Some(name.to_string());
        metadata.namespace = Some(namespace.to_string());
        metadata.labels = labels;

        let mut spec = ServiceSpec::default();
        spec.external_name = external_name;
        spec.ports = Some(
            ports
                .into_iter()
                .map(|p| ServicePort {
                    port: p,
                    ..Default::default()
                })
                .collect(),
        );

        let mut status = ServiceStatus::default();
        if !ips.is_empty() {
            status.load_balancer = Some(LoadBalancerStatus {
                ingress: Some(
                    ips.into_iter()
                        .map(|ip| LoadBalancerIngress {
                            ip: Some(ip),
                            ..Default::default()
                        })
                        .collect(),
                ),
                ..Default::default()
            });
        }

        K8sService {
            metadata,
            spec: Some(spec),
            status: Some(status),
            ..Default::default()
        }
    }

    // Mock UnifiClient for testing
    async fn mock_unifi_client(mock_http_client: MockHttpClient) -> unifi::UnifiClient {
        unifi::UnifiClient::new(
            "unifi".to_string(),
            "default".to_string(),
            "test_token".to_string(),
            false,
            false,
            Some(Box::new(mock_http_client)),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn test_process_port_forwards_no_label() -> Result<()> {
        let k8s_service =
            create_test_k8s_service("test-service", "default", None, None, vec![], vec![]);
        let service = Service(k8s_service);
        let mock_http_client = MockHttpClient::new(); // No expectations, as it shouldn't be called
        let unifi_client = mock_unifi_client(mock_http_client).await;

        let result =
            process_port_forwards(&service, "some-other-label", &unifi_client, "wan").await;
        assert!(result.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn test_process_port_forwards_new_rule() -> Result<()> {
        let mut labels = BTreeMap::new();
        labels.insert(
            "io.github.craigcabrey/unifi-forward-ports".to_string(),
            "true".to_string(),
        );
        let k8s_service = create_test_k8s_service(
            "test-service",
            "default",
            Some(labels),
            None,
            vec!["192.168.1.1".to_string()],
            vec![80],
        );
        let service = Service(k8s_service);

        let mut mock_http_client = MockHttpClient::new();
        // Expect list to be called and return empty
        mock_http_client
            .expect_get()
            .once()
            .with(predicate::eq(
                Url::parse("https://unifi/proxy/network/api/s/default/rest/portforward").unwrap(),
            ))
            .returning(|_| {
                Ok(mock_response(
                    reqwest::StatusCode::OK,
                    json!({"meta": {"rc": "ok"}, "data": []}),
                ))
            });

        // Expect create to be called
        mock_http_client.expect_post()
            .once()
            .with(
                predicate::eq(Url::parse("https://unifi/proxy/network/api/s/default/rest/portforward").unwrap()),
                predicate::function(|body: &Option<serde_json::Value>| {
                    if let Some(json_body) = body {
                        json_body["name"] == "default/test-service/tcp/80"
                    } else { false }
                }),
            )
            .returning(|_, _| Ok(mock_response(reqwest::StatusCode::OK, json!({"meta": {"rc": "ok"}, "data": [{"_id": "new_id", "name": "default/test-service/tcp/80"}]} ))));

        let unifi_client = mock_unifi_client(mock_http_client).await;

        let result = process_port_forwards(
            &service,
            "io.github.craigcabrey/unifi-forward-ports",
            &unifi_client,
            "wan",
        )
        .await;
        assert!(result.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn test_process_port_forwards_update_rule() -> Result<()> {
        let mut labels = BTreeMap::new();
        labels.insert(
            "io.github.craigcabrey/unifi-forward-ports".to_string(),
            "true".to_string(),
        );
        let k8s_service = create_test_k8s_service(
            "test-service",
            "default",
            Some(labels),
            None,
            vec!["192.168.1.2".to_string()],
            vec![80],
        );
        let service = Service(k8s_service);

        let mut mock_http_client = MockHttpClient::new();
        // Expect list to be called and return an existing rule that needs update
        mock_http_client
            .expect_get()
            .once()
            .with(predicate::eq(
                Url::parse("https://unifi/proxy/network/api/s/default/rest/portforward").unwrap(),
            ))
            .returning(|_| {
                Ok(mock_response(
                    reqwest::StatusCode::OK,
                    json!({"meta": {"rc": "ok"}, "data": [{
                    "_id": "existing_id",
                    "name": "default/test-service/tcp/80",
                    "enabled": true,
                    "pfwd_interface": "wan",
                    "fwd": "192.168.1.1", // Old IP
                    "destination_ip": "any",
                    "src": "any",
                    "log": false,
                    "dst_port": "80",
                    "fwd_port": "80",
                    "proto": "tcp",
                    "site_id": "default"
                }]} ),
                ))
            });

        // Expect update to be called
        mock_http_client.expect_put()
            .once()
            .with(
                predicate::eq(Url::parse("https://unifi/proxy/network/api/s/default/rest/portforward/existing_id").unwrap()),
                predicate::function(|body: &Option<serde_json::Value>| {
                    if let Some(json_body) = body {
                        json_body["fwd"] == "192.168.1.2" // New IP
                    } else { false }
                }),
            )
            .returning(|_, _| Ok(mock_response(reqwest::StatusCode::OK, json!({"meta": {"rc": "ok"}, "data": [{"_id": "existing_id", "name": "default/test-service/tcp/80", "fwd": "192.168.1.2"}]} ))));

        let unifi_client = mock_unifi_client(mock_http_client).await;

        let result = process_port_forwards(
            &service,
            "io.github.craigcabrey/unifi-forward-ports",
            &unifi_client,
            "wan",
        )
        .await;
        assert!(result.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn test_process_firewall_group_no_label() -> Result<()> {
        let k8s_service =
            create_test_k8s_service("test-service", "default", None, None, vec![], vec![]);
        let service = Service(k8s_service);
        let mock_http_client = MockHttpClient::new(); // No expectations
        let unifi_client = mock_unifi_client(mock_http_client).await;

        let result = process_firewall_group(&service, "some-other-label", &unifi_client).await;
        assert!(result.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn test_process_firewall_group_new_group() -> Result<()> {
        let mut labels = BTreeMap::new();
        labels.insert(
            "io.github.craigcabrey/unifi-firewall-group".to_string(),
            "true".to_string(),
        );
        let k8s_service = create_test_k8s_service(
            "test-service",
            "default",
            Some(labels),
            None,
            vec!["192.168.1.1".to_string()],
            vec![80],
        );
        let service = Service(k8s_service);

        let mut mock_http_client = MockHttpClient::new();
        // Expect list to be called and return empty
        mock_http_client
            .expect_get()
            .once()
            .with(predicate::eq(
                Url::parse("https://unifi/proxy/network/api/s/default/rest/firewallgroup").unwrap(),
            ))
            .returning(|_| {
                Ok(mock_response(
                    reqwest::StatusCode::OK,
                    json!({"meta": {"rc": "ok"}, "data": []}),
                ))
            });

        // Expect create to be called for ipv4 group
        mock_http_client.expect_post()
            .once()
            .with(
                predicate::eq(Url::parse("https://unifi/proxy/network/api/s/default/rest/firewallgroup").unwrap()),
                predicate::function(|body: &Option<serde_json::Value>| {
                    if let Some(json_body) = body {
                        json_body["name"] == "default/test-service-ipv4"
                    } else { false }
                }),
            )
            .returning(|_, _| Ok(mock_response(reqwest::StatusCode::OK, json!({"meta": {"rc": "ok"}, "data": [{"_id": "new_ipv4_id", "name": "default/test-service-ipv4"}]} ))));

        // Expect create to be called for ports group
        mock_http_client.expect_post()
            .once()
            .with(
                predicate::eq(Url::parse("https://unifi/proxy/network/api/s/default/rest/firewallgroup").unwrap()),
                predicate::function(|body: &Option<serde_json::Value>| {
                    if let Some(json_body) = body {
                        json_body["name"] == "default/test-service-ports"
                    } else { false }
                }),
            )
            .returning(|_, _| Ok(mock_response(reqwest::StatusCode::OK, json!({"meta": {"rc": "ok"}, "data": [{"_id": "new_ports_id", "name": "default/test-service-ports"}]} ))));

        let unifi_client = mock_unifi_client(mock_http_client).await;

        let result = process_firewall_group(
            &service,
            "io.github.craigcabrey/unifi-firewall-group",
            &unifi_client,
        )
        .await;
        assert!(result.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn test_process_firewall_group_update_group() -> Result<()> {
        let mut labels = BTreeMap::new();
        labels.insert(
            "io.github.craigcabrey/unifi-firewall-group".to_string(),
            "true".to_string(),
        );
        let k8s_service = create_test_k8s_service(
            "test-service",
            "default",
            Some(labels),
            None,
            vec!["192.168.1.2".to_string()],
            vec![81],
        );
        let service = Service(k8s_service);

        let mut mock_http_client = MockHttpClient::new();
        // Expect list to be called and return existing groups that need update
        let ipv4_group_json = json!({
            "_id": "existing_ipv4_id",
            "name": "default/test-service-ipv4",
            "description": null,
            "group_type": "address-group",
            "group_members": ["192.168.1.1"], // Old IP
            "site_id": "default"
        });

        let ports_group_json = json!({
            "_id": "existing_ports_id",
            "name": "default/test-service-ports",
            "description": null,
            "group_type": "port-group",
            "group_members": ["80"], // Old port
            "site_id": "default"
        });

        mock_http_client.expect_get()
            .once()
            .with(predicate::eq(Url::parse("https://unifi/proxy/network/api/s/default/rest/firewallgroup").unwrap()))
            .returning(move |_| Ok(mock_response(reqwest::StatusCode::OK, json!({"meta": {"rc": "ok"}, "data": [ipv4_group_json.clone(), ports_group_json.clone()]}))));

        // Expect update to be called for ipv4 group
        mock_http_client.expect_put()
            .once()
            .with(
                predicate::eq(Url::parse("https://unifi/proxy/network/api/s/default/rest/firewallgroup/existing_ipv4_id").unwrap()),
                predicate::function(|body: &Option<serde_json::Value>| {
                    if let Some(json_body) = body {
                        json_body["group_members"][0] == "192.168.1.2" // New IP
                    } else { false }
                }),
            )
            .returning(|_, _| Ok(mock_response(reqwest::StatusCode::OK, json!({"meta": {"rc": "ok"}, "data": [{"_id": "existing_ipv4_id", "name": "default/test-service-ipv4", "group_members": ["192.168.1.2"]} ]} ))));

        // Expect update to be called for ports group
        mock_http_client.expect_put()
            .once()
            .with(
                predicate::eq(Url::parse("https://unifi/proxy/network/api/s/default/rest/firewallgroup/existing_ports_id").unwrap()),
                predicate::function(|body: &Option<serde_json::Value>| {
                    if let Some(json_body) = body {
                        json_body["group_members"][0] == "81" // New port
                    } else { false }
                }),
            )
            .returning(|_, _| Ok(mock_response(reqwest::StatusCode::OK, json!({"meta": {"rc": "ok"}, "data": [{"_id": "existing_ports_id", "name": "default/test-service-ports", "group_members": ["81"]}]} ))));

        let unifi_client = mock_unifi_client(mock_http_client).await;

        let result = process_firewall_group(
            &service,
            "io.github.craigcabrey/unifi-firewall-group",
            &unifi_client,
        )
        .await;
        assert!(result.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn test_cleanup_unmatched_resources() -> Result<()> {
        let label = "io.github.craigcabrey/unifi-forward-ports";
        let firewall_group_label = "io.github.craigcabrey/unifi-firewall-group";
        let unifi_interface = "wan";

        // Service 1: Has labels, should match one rule and one group
        let mut labels1 = BTreeMap::new();
        labels1.insert(label.to_string(), "true".to_string());
        labels1.insert(firewall_group_label.to_string(), "true".to_string());
        let k8s_service1 = create_test_k8s_service(
            "test-service-1",
            "default",
            Some(labels1),
            None,
            vec!["192.168.1.10".to_string()],
            vec![8080],
        );
        let service1 = Service(k8s_service1);

        // Service 2: No relevant labels, should not match any rule or group
        let k8s_service2 =
            create_test_k8s_service("test-service-2", "default", None, None, vec![], vec![]);
        let service2 = Service(k8s_service2);

        let services = vec![service1.clone(), service2.clone()];

        let mut mock_http_client = MockHttpClient::new();

        // Mock PortForwardRule::list
        mock_http_client
            .expect_get()
            .with(predicate::eq(
                Url::parse("https://unifi/proxy/network/api/s/default/rest/portforward").unwrap(),
            ))
            .times(1) // Called once by cleanup
            .returning(|_| {
                Ok(mock_response(
                    reqwest::StatusCode::OK,
                    json!({
                        "meta": {"rc": "ok"},
                        "data": [
                            // Matched rule
                            {
                                "_id": "matched_pf_id",
                                "name": "default/test-service-1/tcp/8080",
                                "enabled": true,
                                "pfwd_interface": "wan",
                                "fwd": "192.168.1.10",
                                "destination_ip": "any",
                                "src": "any",
                                "log": false,
                                "dst_port": "8080",
                                "fwd_port": "8080",
                                "proto": "tcp",
                                "site_id": "default"
                            },
                            // Unmatched rule
                            {
                                "_id": "unmatched_pf_id",
                                "name": "unmatched-pf-rule",
                                "enabled": true,
                                "pfwd_interface": "wan",
                                "fwd": "192.168.1.99",
                                "destination_ip": "any",
                                "src": "any",
                                "log": false,
                                "dst_port": "9999",
                                "fwd_port": "9999",
                                "proto": "tcp",
                                "site_id": "default"
                            }
                        ]
                    }),
                ))
            });

        // Mock FirewallGroup::list
        mock_http_client
            .expect_get()
            .with(predicate::eq(
                Url::parse("https://unifi/proxy/network/api/s/default/rest/firewallgroup").unwrap(),
            ))
            .times(1) // Called once by cleanup
            .returning(|_| {
                Ok(mock_response(
                    reqwest::StatusCode::OK,
                    json!({
                        "meta": {"rc": "ok"},
                        "data": [
                            // Matched group (ipv4)
                            {
                                "_id": "matched_fg_ipv4_id",
                                "name": "default/test-service-1-ipv4",
                                "description": null,
                                "group_type": "address-group",
                                "group_members": ["192.168.1.10"],
                                "site_id": "default"
                            },
                            // Matched group (ports)
                            {
                                "_id": "matched_fg_ports_id",
                                "name": "default/test-service-1-ports",
                                "description": null,
                                "group_type": "port-group",
                                "group_members": ["8080"],
                                "site_id": "default"
                            },
                            // Unmatched group
                            {
                                "_id": "unmatched_fg_id",
                                "name": "unmatched-fg-group",
                                "description": null,
                                "group_type": "address-group",
                                "group_members": ["192.168.1.99"],
                                "site_id": "default"
                            }
                        ]
                    }),
                ))
            });

        // Expect delete for the unmatched port forward rule
        mock_http_client
            .expect_delete()
            .once()
            .with(predicate::eq(
                Url::parse(
                    "https://unifi/proxy/network/api/s/default/rest/portforward/unmatched_pf_id",
                )
                .unwrap(),
            ))
            .returning(|_| {
                Ok(mock_response(
                    reqwest::StatusCode::OK,
                    json!({"meta": {"rc": "ok"}, "data": []}),
                ))
            });

        // Expect delete for the unmatched firewall group
        mock_http_client
            .expect_delete()
            .once()
            .with(predicate::eq(
                Url::parse(
                    "https://unifi/proxy/network/api/s/default/rest/firewallgroup/unmatched_fg_id",
                )
                .unwrap(),
            ))
            .returning(|_| {
                Ok(mock_response(
                    reqwest::StatusCode::OK,
                    json!({"meta": {"rc": "ok"}, "data": []}),
                ))
            });

        let unifi_client = mock_unifi_client(mock_http_client).await;

        let result = cleanup_unmatched_resources(
            &unifi_client,
            &services,
            label,
            firewall_group_label,
            unifi_interface,
        )
        .await;

        assert!(result.is_ok());
        Ok(())
    }
}
