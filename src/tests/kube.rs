//! Tests for `kube` (a child module of it, so private items are reachable via `super::`).
//! The API answers are crafted JSON; nothing talks to a cluster.
use super::*;
use serde_json::{json, Value};

fn svc(name: &str, ns: &str, ty: Option<&str>, ports: Value) -> Value {
    let mut s = json!({"metadata": {"name": name, "namespace": ns}, "spec": {"ports": ports}});
    if let Some(t) = ty { s["spec"]["type"] = json!(t); }
    s
}

fn services(items: Vec<Value>) -> Vec<Service> {
    parse(&json!({"items": []}), &json!({"items": items})).services
}

fn one(host: &str, port: u16, db: Option<&'static str>) -> Service {
    Service { host: host.into(), port, db }
}

// ---------------------------------------------------------------- port tables

#[test]
fn db_kind_knows_the_default_database_ports() {
    for (port, want) in [(5432, "PostgreSQL"), (3306, "MySQL"), (6379, "Redis"), (6380, "Redis"), (27017, "MongoDB")] {
        assert_eq!(db_kind(port, ""), Some(want), "port {port}");
        assert_eq!(db_kind(port, "http"), Some(want), "the port number wins over the name");
    }
}

#[test]
fn db_kind_reads_the_port_or_service_name_on_other_ports() {
    for (name, want) in [("postgres", "PostgreSQL"), ("tcp-PostgreSQL", "PostgreSQL"), ("mysql", "MySQL"), ("mariadb-primary", "MySQL"),
        ("Redis-Cache", "Redis"), ("mongodb", "MongoDB"), ("orders-mongo", "MongoDB")] {
        assert_eq!(db_kind(15000, name), Some(want), "{name}");
    }
    for name in ["", "http", "grpc", "metrics", "kafka", "elasticsearch", "cassandra"] {
        assert_eq!(db_kind(15000, name), None, "{name}");
    }
    assert_eq!(db_kind(5433, "replica"), None, "only the exact default ports count without a name");
}

#[test]
fn tls_port_knows_the_usual_tls_ports_and_names() {
    for port in [443, 8443, 9443, 6443] {
        assert!(tls_port(port, ""), "{port}");
    }
    for name in ["https", "HTTPS-web", "tls", "mtls-gateway", "grpcs", "kubernetes.io/h2c tls"] {
        assert!(tls_port(8080, name), "{name}");
    }
    for (port, name) in [(80, "http"), (8080, "web"), (9090, "metrics"), (50051, "grpc"), (444, ""), (0, "")] {
        assert!(!tls_port(port, name), "{port} {name}");
    }
}

#[test]
fn the_api_base_brackets_ipv6_addresses() {
    assert_eq!(api_base("10.96.0.1", "443"), "https://10.96.0.1:443");
    assert_eq!(api_base("fd00:10:96::1", "6443"), "https://[fd00:10:96::1]:6443");
    assert_eq!(api_base("kubernetes.default.svc", "443"), "https://kubernetes.default.svc:443");
}

// ---------------------------------------------------------------- pods

#[test]
fn images_come_from_containers_and_init_containers_without_duplicates() {
    let pods = json!({"items": [
        {"metadata": {"namespace": "shop"}, "spec": {
            "initContainers": [{"name": "migrate", "image": "registry.example.com/shop/migrate:4"}],
            "containers": [{"name": "web", "image": "registry.example.com/shop/web:1.2"}, {"name": "proxy", "image": "nginx:1.27"}]}},
        {"metadata": {"namespace": "shop"}, "spec": {
            "containers": [{"name": "web", "image": "registry.example.com/shop/web:1.2"}]}},
        {"metadata": {"namespace": "data"}, "spec": {
            "containers": [{"name": "db", "image": "postgres:16"}, {"name": "sidecar", "image": "nginx:1.27"}],
            "initContainers": [{"name": "init", "image": "busybox:1.36"}]}}
    ]});
    let f = parse(&pods, &json!({"items": []}));
    assert_eq!(f.images, ["registry.example.com/shop/web:1.2", "nginx:1.27", "registry.example.com/shop/migrate:4", "postgres:16", "busybox:1.36"],
        "containers before init containers, pod by pod, first seen first");
    assert_eq!(f.namespaces, 2);
    assert!(f.services.is_empty());
}

#[test]
fn namespaces_are_counted_once_each_and_pods_without_one_do_not_count() {
    let pods = json!({"items": [
        {"metadata": {"namespace": "a"}, "spec": {}},
        {"metadata": {"namespace": "b"}},
        {"metadata": {"namespace": "a"}},
        {"metadata": {}},
        {"metadata": {"namespace": 7}}
    ]});
    let f = parse(&pods, &json!({}));
    assert_eq!(f.namespaces, 2);
    assert!(f.images.is_empty());
}

#[test]
fn containers_without_a_usable_image_are_skipped() {
    let pods = json!({"items": [{"metadata": {"namespace": "x"}, "spec": {
        "containers": [{"name": "a"}, {"name": "b", "image": null}, {"name": "c", "image": 3}, {"name": "d", "image": "redis:7"}],
        "initContainers": "not-a-list"}}]});
    assert_eq!(parse(&pods, &json!({})).images, ["redis:7"]);
}

#[test]
fn malformed_api_answers_give_an_empty_result() {
    for (pods, svcs) in [(json!(null), json!(null)), (json!({}), json!({})), (json!([]), json!("x")), (json!({"items": {}}), json!({"items": 5})),
        (json!({"kind": "Status", "status": "Failure", "code": 403}), json!({"kind": "Status", "code": 403}))] {
        assert_eq!(parse(&pods, &svcs), Found::default(), "{pods} {svcs}");
    }
}

// ---------------------------------------------------------------- services

#[test]
fn service_ports_are_found_by_number_name_and_app_protocol() {
    let found = services(vec![
        svc("web", "shop", None, json!([{"name": "http", "port": 80}, {"name": "https", "port": 443}])),
        svc("orders-db", "shop", None, json!([{"name": "tcp", "port": 5432}])),
        svc("cache", "shop", Some("ClusterIP"), json!([{"name": "tcp", "port": 6380}])),
        svc("grpc-api", "shop", None, json!([{"name": "rpc", "port": 50051, "appProtocol": "grpcs"}])),
        svc("admin", "ops", None, json!([{"name": "web-tls", "port": 8080}])),
        svc("docs", "ops", None, json!([{"port": 8000, "appProtocol": "kubernetes.io/https"}])),
        svc("plain", "ops", None, json!([{"name": "http", "port": 8080}, {"name": "metrics", "port": 9090}])),
    ]);
    assert_eq!(found, vec![
        one("web.shop.svc", 443, None),
        one("orders-db.shop.svc", 5432, Some("PostgreSQL")),
        one("cache.shop.svc", 6380, Some("Redis")),
        one("grpc-api.shop.svc", 50051, None),
        one("admin.ops.svc", 8080, None),
        one("docs.ops.svc", 8000, None),
    ]);
}

#[test]
fn a_database_named_service_on_an_odd_port_is_a_database() {
    let found = services(vec![
        svc("billing-postgres", "data", None, json!([{"name": "tcp", "port": 15432}])),
        svc("sessions", "data", None, json!([{"name": "redis", "port": 16379}])),
        svc("catalog", "data", None, json!([{"port": 7000, "appProtocol": "mongodb"}])),
    ]);
    assert_eq!(found, vec![
        one("billing-postgres.data.svc", 15432, Some("PostgreSQL")),
        one("sessions.data.svc", 16379, Some("Redis")),
        one("catalog.data.svc", 7000, Some("MongoDB")),
    ]);
}

#[test]
fn every_matching_port_of_a_service_is_listed() {
    let found = services(vec![svc("mixed", "default", None, json!([{"name": "https", "port": 443}, {"name": "mysql", "port": 3306}, {"name": "admin", "port": 9443}]))]);
    assert_eq!(found, vec![one("mixed.default.svc", 443, None), one("mixed.default.svc", 3306, Some("MySQL")), one("mixed.default.svc", 9443, None)]);
}

#[test]
fn external_name_services_are_skipped() {
    let found = services(vec![
        svc("partner-api", "shop", Some("ExternalName"), json!([{"name": "https", "port": 443}])),
        svc("pg", "shop", Some("ExternalName"), json!([{"port": 5432}])),
        svc("local", "shop", Some("NodePort"), json!([{"name": "https", "port": 443}])),
        svc("lb", "shop", Some("LoadBalancer"), json!([{"port": 8443}])),
    ]);
    assert_eq!(found, vec![one("local.shop.svc", 443, None), one("lb.shop.svc", 8443, None)]);
}

#[test]
fn service_hosts_use_the_cluster_dns_form() {
    let found = services(vec![svc("kubernetes", "default", None, json!([{"name": "https", "port": 443}]))]);
    assert_eq!(found[0].host, "kubernetes.default.svc");
}

#[test]
fn ports_that_are_missing_zero_or_out_of_range_are_skipped() {
    // regression: the port was cast with `as u16`, so 65979 became 443 and a missing port became 0
    let found = services(vec![
        svc("a", "x", None, json!([{"name": "https"}])),
        svc("b", "x", None, json!([{"name": "https", "port": 0}])),
        svc("c", "x", None, json!([{"name": "tcp", "port": 65979}])),
        svc("d", "x", None, json!([{"name": "https", "port": "443"}])),
        svc("e", "x", None, json!([{"name": "https", "port": -1}])),
        svc("f", "x", None, json!([{"name": "https", "port": 65535}])),
    ]);
    assert_eq!(found, vec![one("f.x.svc", 65535, None)]);
}

#[test]
fn services_without_ports_or_metadata_do_not_break_the_list() {
    let found = services(vec![
        json!({"metadata": {"name": "headless", "namespace": "x"}, "spec": {"clusterIP": "None"}}),
        json!({"spec": {"ports": [{"name": "https", "port": 443}]}}),
        json!({"metadata": {"name": "no-namespace"}, "spec": {"ports": [{"name": "https", "port": 443}]}}),
        json!("junk"),
        svc("ok", "x", None, json!([{"port": 27017}])),
    ]);
    // regression: a service without metadata became the host "..svc"
    assert_eq!(found, vec![one("ok.x.svc", 27017, Some("MongoDB"))]);
}
