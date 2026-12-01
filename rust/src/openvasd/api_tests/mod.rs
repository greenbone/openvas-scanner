// SPDX-FileCopyrightText: 2026 Greenbone AG
//
// SPDX-License-Identifier: GPL-2.0-or-later WITH x11vnc-openssl-exception

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use futures::StreamExt;
use http::{Method, StatusCode};
use scannerlib::models::{self, Phase, Scan, Status, Target};
use serde_json::Value;
use test_builder::{OpenvasdInstance, Snapshottable, Test, WaitForStatusExt};

use crate::container_image_scanner::DockerRegistryV2Mock;

mod registry_errors;
mod test_builder;
mod test_scan;

const GET: Method = Method::GET;
const HEAD: Method = Method::HEAD;
const POST: Method = Method::POST;

impl OpenvasdInstance {
    #[cfg(feature = "requires-compose")]
    async fn assert_mtls(&self) {
        self.request(HEAD, "/scans")
            .await
            .assert_status(StatusCode::OK)
            .assert_header("authentication", "mTLS")
            .assert_header("api-version", "1")
            .assert_header_exists("feed-version")
            .assert_header_exists("date");
    }

    #[cfg(feature = "requires-compose")]
    async fn assert_mtls_auth(&self) {
        let client = reqwest::Client::builder()
            .tls_danger_accept_invalid_certs(true)
            .build()
            .unwrap();
        self.request_with_client(GET, "/scans", client)
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
    }
}

async fn check_head_endpoints(t: &OpenvasdInstance, write_snapshots: bool) {
    for endpoint in [
        "/health/alive",
        "/health/ready",
        "/health/started",
        "/scans",
        "/notus",
    ] {
        t.request(HEAD, endpoint)
            .await
            .assert_status(StatusCode::OK)
            .snapshot_if(write_snapshots);
    }
}

#[tokio::test]
async fn head_endpoints() {
    let t = Test::new("head_endpoints").config("basic_feed").await;
    check_head_endpoints(&t, true).await
}

impl Snapshottable for Vec<BTreeMap<String, Value>> {}

#[tokio::test]
async fn get_scans_preferences() {
    let t = Test::new("get_scans_preferences").config("basic").await;

    let mut body = t
        .request(GET, "/scans/preferences")
        .await
        .assert_status(StatusCode::OK)
        .body::<Vec<BTreeMap<String, Value>>>();

    // The full response body looks ugly, so we extract
    // it as a map to make the snapshot more readable
    // Then we sort by id to have some sort of order
    body.sort_by_key(|entry| entry["id"].to_string());
    body.snapshot("body");
}

/// Tests that the endpoints enable-get-scans works
#[tokio::test]
async fn get_scans_route_config() {
    let t = Test::new("get_scans_disabled").config("basic").await;
    t.request(GET, "/scans")
        .await
        .assert_status(StatusCode::METHOD_NOT_ALLOWED);
    t.request(GET, "/container-image-scanner/scans")
        .await
        .assert_status(StatusCode::METHOD_NOT_ALLOWED);

    let t = Test::new("get_scans_enabled").config("basic_feed").await;
    t.request(GET, "/scans").await.assert_status(StatusCode::OK);
    t.request(GET, "/container-image-scanner/scans")
        .await
        .assert_status(StatusCode::OK);
}

#[tokio::test]
async fn scans_error_handling() {
    let t = Test::new("scans_error_handling").config("basic").await;

    t.request(POST, "/scans")
        .json(Scan {
            scan_id: "scan1".to_string(),
            ..Default::default()
        })
        .await
        .assert_status(StatusCode::CREATED);

    // duplicate scan id
    t.request(POST, "/scans")
        .json(Scan {
            scan_id: "scan1".to_string(),
            ..Default::default()
        })
        .await
        .assert_status(StatusCode::CONFLICT)
        .snapshot_with_name("duplicate_id");

    // valid JSON but invalid scan struct
    t.request(POST, "/scans")
        .json("{}")
        .await
        .assert_status(StatusCode::BAD_REQUEST)
        .snapshot_with_name("invalid_scan");

    // invalid JSON
    t.request(POST, "/scans")
        .json("{")
        .await
        .assert_status(StatusCode::BAD_REQUEST)
        .snapshot_with_name("invalid_json");

    // unknown scan id
    t.request(GET, "/scans/doesnt-exist")
        .await
        .assert_status(StatusCode::NOT_FOUND)
        .snapshot();

    // unknown result id
    t.request(GET, "/scans/scan1/results/9999")
        .await
        .assert_status(StatusCode::NOT_FOUND)
        .snapshot();
}

#[tokio::test]
async fn cis_scans_error_handling() {
    let t = Test::new("scans_error_handling").config("basic").await;

    t.request(POST, "/container-image-scanner/scans")
        .json(Scan {
            scan_id: "scan1".to_string(),
            ..Default::default()
        })
        .await
        .assert_status(StatusCode::CREATED);

    // duplicate scan id
    t.request(POST, "/container-image-scanner/scans")
        .json(Scan {
            scan_id: "scan1".to_string(),
            ..Default::default()
        })
        .await
        .assert_status(StatusCode::CONFLICT)
        .snapshot_with_name("duplicate_id");

    // valid JSON but invalid scan struct
    t.request(POST, "/container-image-scanner/scans")
        .json("{}")
        .await
        .assert_status(StatusCode::BAD_REQUEST)
        .snapshot_with_name("invalid_scan");

    // invalid JSON
    t.request(POST, "/container-image-scanner/scans")
        .json("{")
        .await
        .assert_status(StatusCode::BAD_REQUEST)
        .snapshot_with_name("invalid_json");

    // unknown scan id
    t.request(GET, "/container-image-scanner/scans/doesnt-exist")
        .await
        .assert_status(StatusCode::NOT_FOUND)
        .snapshot();

    // unknown result id
    t.request(GET, "/container-image-scanner/scans/scan1/results/9999")
        .await
        .assert_status(StatusCode::NOT_FOUND)
        .snapshot();
}

#[tokio::test]
async fn get_container_image_scanner_scans_preferences() {
    let t = Test::new("get_scans_preferences")
        .config("cis_single_db_connection")
        .await;

    let mut body = t
        .request(GET, "/container-image-scanner/scans/preferences")
        .await
        .assert_status(StatusCode::OK)
        .body::<Vec<BTreeMap<String, Value>>>();

    // The full response body looks ugly, so we extract
    // it as a map to make the snapshot more readable
    // Then we sort by id to have some sort of order
    body.sort_by_key(|entry| entry["id"].to_string());
    body.snapshot("body");
}

async fn notus_test(
    t: &OpenvasdInstance,
    package_name: &str,
    system_name: &str,
    write_get_snapshot: bool,
) {
    t.request(Method::GET, "/notus")
        .await
        .assert_status(StatusCode::OK)
        .snapshot_if(write_get_snapshot);

    t.request(POST, format!("/notus/{}", system_name))
        .json(vec![package_name.to_string()])
        .await
        .assert_status(StatusCode::OK)
        .snapshot();

    t.request(POST, "/notus/not_a_system")
        .json(vec![package_name.to_string()])
        .await
        .assert_status(StatusCode::NOT_FOUND)
        .snapshot();

    check_head_endpoints(t, false).await
}

// Runs against the local notus advisories in
// examples/feed/notus/...
#[tokio::test]
async fn notus() {
    let t = Test::new("notus").config("notus").await;
    notus_test(&t, "man-db-1.1.1", "test", true).await
}

#[tokio::test]
async fn notus_malformed_package() {
    let t = Test::new("notus_malformed_package").config("notus").await;
    // Very professional creation of a malformed package
    let package = "malformed_input~";
    t.request(POST, "/notus/test")
        .json(vec![package])
        .await
        .assert_status(StatusCode::BAD_REQUEST);
}

impl Snapshottable for Vec<String> {}

async fn get_vts_test(
    t: &OpenvasdInstance,
    endpoint: &str,
    timeout: Duration,
    write_snapshots: bool,
) -> Vec<String> {
    let body = t
        .request(GET, endpoint)
        .wait_for(
            StatusCode::OK
                .with_timeout(timeout)
                .with_intermediate_status(StatusCode::SERVICE_UNAVAILABLE),
        )
        .await
        .assert_status(StatusCode::OK) // DUH
        .body::<Vec<String>>()
        .snapshot_if(write_snapshots, "body");

    // Include files are retained as synthetic records for feed integrity, but
    // the OID-only API must list only public VTs, including NASL and advisories.
    assert!(body.iter().all(|oid| !oid.ends_with(".inc")));
    assert!(
        body.iter()
            .any(|oid| !oid.starts_with("1.3.6.1.4.1.25623.1.1."))
    );
    assert!(
        body.iter()
            .any(|oid| oid.starts_with("1.3.6.1.4.1.25623.1.1."))
    );

    check_head_endpoints(t, false).await;
    body
}

#[tokio::test]
#[tracing_test::traced_test]
async fn get_vts() {
    let t = Test::new("get_vts").config("basic_feed").await;
    get_vts_test(&t, "/vts", Duration::from_millis(100), true).await;
}

#[tokio::test]
#[tracing_test::traced_test]
async fn get_cis_vts() {
    let t = Test::new("get_cis_vts").config("basic_feed").await;
    get_vts_test(
        &t,
        "/container-image-scanner/vts",
        Duration::from_millis(100),
        true,
    )
    .await;
}

impl Snapshottable for models::Status {
    fn redactions(&self) -> Vec<String> {
        vec![".start_time".into(), ".end_time".into()]
    }
}

impl Snapshottable for Vec<models::Result> {
    fn prepare(&mut self) {
        self.sort_by_key(|result| result.oid.clone());
    }

    fn redactions(&self) -> Vec<String> {
        let mut redactions = vec!["[].id".into()];
        for (i, result) in self.iter().enumerate() {
            // Redact the timestamp in `HostStart` and `HostEnd`
            // results.
            if matches!(
                result.r_type,
                models::ResultType::HostStart | models::ResultType::HostEnd
            ) {
                redactions.push(format!("[{i}].message"))
            }
        }
        redactions
    }
}

impl Snapshottable for Vec<models::VTData> {
    fn prepare(&mut self) {
        self.sort_by_key(|vt| vt.oid.clone());
    }

    fn redactions(&self) -> Vec<String> {
        // the entries in references appear in random order
        vec!["[].references".into()]
    }
}

#[tokio::test]
async fn get_vts_with_information() {
    let t = Test::new("get_vts_with_information")
        .config("basic_feed")
        .await;

    let vts = t
        .request(GET, "/vts?information=1")
        .wait_for(
            StatusCode::OK
                .with_timeout(Duration::from_millis(100))
                .with_intermediate_status(StatusCode::SERVICE_UNAVAILABLE),
        )
        .await
        .assert_status(StatusCode::OK)
        .body::<Vec<models::VTData>>()
        .snapshot("vts");

    assert!(vts.iter().all(|vt| !vt.filename.ends_with(".inc")));
    assert!(vts.iter().any(|vt| vt.filename == "1.nasl"));
    assert!(vts.iter().any(|vt| vt.filename == "test.notus"));
}

#[tokio::test]
async fn scan_lifecycle() {
    let t = Test::new("scan_lifecycle").config("basic_feed").await;
    let scan = Scan {
        scan_id: "scan-lifecycle".to_string(),
        target: Target {
            hosts: vec!["127.0.0.1".to_string()],
            alive_test_methods: vec![models::AliveTestMethods::ConsiderAlive],
            ..Default::default()
        },
        ..Default::default()
    };

    let scan = t.create_scan(scan).await;
    scan.start().await;
    scan.status().await;
    scan.wait_for(Phase::Succeeded.with_timeout(Duration::from_secs(10)))
        .await
        .body::<Status>()
        .snapshot("status");

    let results = scan.get_results().await.body::<Vec<models::Result>>();
    assert!(!results.is_empty());

    scan.get_result(0).await.assert_status(StatusCode::OK);

    let host_start_end_results = scan
        .get_result(0..2)
        .await
        .assert_status(StatusCode::OK)
        .body::<Vec<models::Result>>();
    assert_eq!(host_start_end_results.len(), 2);

    scan.delete().await;
    scan.get().await.assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn vt_requirements() {
    let t = Test::new("vt_requirements").config("vt_requirements").await;
    let scan = Scan {
        scan_id: "vt_requirements".to_string(),
        target: Target {
            hosts: vec!["127.0.0.1".to_string()],
            alive_test_methods: vec![models::AliveTestMethods::ConsiderAlive],
            ..Default::default()
        },
        vts: [
            "0.0.0.0.0.0.0.0.1.1",
            "0.0.0.0.0.0.0.0.1.2",
            "0.0.0.0.0.0.0.0.1.3",
            "0.0.0.0.0.0.0.0.1.4",
            "0.0.0.0.0.0.0.0.1.5",
            "0.0.0.0.0.0.0.0.1.6",
            "0.0.0.0.0.0.0.0.2.1",
            "0.0.0.0.0.0.0.0.2.2",
            "0.0.0.0.0.0.0.0.2.3",
            "0.0.0.0.0.0.0.0.2.4",
            "0.0.0.0.0.0.0.0.2.5",
        ]
        .into_iter()
        .map(|oid| models::VT {
            oid: oid.to_string(),
            parameters: vec![],
        })
        .collect(),
        ..Default::default()
    };

    let scan = t.create_scan(scan).await;
    scan.start().await;
    scan.wait_for(Phase::Succeeded.with_timeout(Duration::from_secs(10)))
        .await;
    scan.get_results()
        .await
        .body::<Vec<models::Result>>()
        .snapshot("results");
    scan.delete().await;
}

#[tokio::test]
#[ignore = "very slow"]
async fn container_image_scan_docker_hub_ubuntu_24_04() {
    const IMAGE: &str = "oci://docker.io/library/ubuntu:24.04";

    let t = Test::new("container_image_scan_docker_hub_ubuntu_24_04")
        .config("basic")
        .await;
    let scan = Scan {
        scan_id: "container-image-ubuntu-24-04".to_string(),
        target: Target {
            hosts: vec![IMAGE.to_string()],
            ..Default::default()
        },
        scan_preferences: vec![("registry_allow_insecure", "true").into()],
        ..Default::default()
    };

    let scan = t.create_container_image_scan(scan).await;
    scan.start().await;
    scan.wait_for(Phase::Succeeded.with_timeout(Duration::from_secs(600)))
        .await
        .body::<Status>();
    scan.delete().await;
}

#[tokio::test]
async fn container_image_scanner_deadlock() {
    let mut registry = mockito::Server::new_async().await;
    // Set up a registry that returns unauthorized. The exact failure
    // mode here is probably not very important, what is important is that
    // the image resolution fails.
    registry
        .mock("GET", "/v2/")
        .with_status(StatusCode::UNAUTHORIZED.as_u16().into())
        .create();

    let t = Test::new("container_image_scanner_deadlock")
        .config("cis_single_db_connection")
        .await;
    let scan = Scan {
        scan_id: "fake_id".into(),
        target: Target {
            hosts: vec![format!("oci://{}", registry.host_with_port())],
            ..Default::default()
        },
        scan_preferences: vec![("registry_allow_insecure", "true").into()],
        ..Default::default()
    };

    let scan = t.create_container_image_scan(scan).await;

    scan.start().await;

    scan.wait_for(Phase::Succeeded.with_timeout(Duration::from_secs(30)))
        .await
        .body::<Status>()
        .snapshot("status");
}

#[tokio::test]
async fn container_image_scan_registry_subrepository() {
    check_container_image_scan_registry_subrepository(StatusCode::NOT_FOUND, "NAME_UNKNOWN").await;
}

#[tokio::test]
async fn container_image_scan_registry_subrepository_unauthorized() {
    check_container_image_scan_registry_subrepository(StatusCode::UNAUTHORIZED, "UNAUTHORIZED")
        .await;
}

#[tokio::test]
async fn container_image_scan_registry_subrepository_forbidden() {
    check_container_image_scan_registry_subrepository(StatusCode::FORBIDDEN, "DENIED").await;
}

#[tokio::test]
async fn container_image_scan_registry_subrepository_bad_request() {
    check_container_image_scan_registry_subrepository(StatusCode::BAD_REQUEST, "NAME_UNKNOWN")
        .await;
}

async fn check_container_image_scan_registry_subrepository(status: StatusCode, error_code: &str) {
    const SUBREPOSITORY: &str = "subrepo";
    const REPOSITORY: &str = "subrepo/image";
    const TAGS: &[&str] = &["latest", "v1"];

    let mut registry = DockerRegistryV2Mock::serve_repository(REPOSITORY, TAGS).await;
    let _missing_repository = registry
        .server
        .mock("GET", format!("/v2/{SUBREPOSITORY}/tags/list").as_str())
        .with_status(status.as_u16().into())
        .with_header("Content-Type", "application/json")
        .with_body(serde_json::json!({"errors": [{"code": error_code}]}).to_string())
        .create();

    let registry_address = registry.address();
    let expected_images = TAGS
        .iter()
        .map(|tag| format!("oci://{registry_address}/{REPOSITORY}:{tag}"))
        .collect::<BTreeSet<_>>();

    let t = Test::new(&format!(
        "container_image_scan_registry_subrepository_{}",
        status.as_u16()
    ))
    .config("notus")
    .await;
    let scan = Scan {
        scan_id: "container-image-registry-subrepository".into(),
        target: Target {
            hosts: vec![format!("oci://{registry_address}/{SUBREPOSITORY}")],
            ..Default::default()
        },
        scan_preferences: vec![("registry_allow_insecure", "true").into()],
        ..Default::default()
    };

    let scan = t.create_container_image_scan(scan).await;
    scan.start().await;
    let status = scan
        .wait_for(Phase::Succeeded.with_timeout(Duration::from_secs(20)))
        .await
        .body::<Status>();
    let host_info = status
        .host_info
        .as_ref()
        .expect("successful scan should include host information");
    let expected_image_count = expected_images.len() as u64;
    assert_eq!(host_info.all, expected_image_count);
    assert_eq!(host_info.finished, expected_image_count);
    assert_eq!(host_info.dead, 0);

    let discovered_images = scan
        .get_results()
        .await
        .body::<Vec<models::Result>>()
        .iter()
        .filter_map(|result| result.hostname.clone())
        .collect::<BTreeSet<_>>();
    assert_eq!(discovered_images, expected_images);
    scan.delete().await;
}

// This tests against a specific bug in which
// a streamed response would own its own database
// connection, which led to problems if only a single
// db connection was allowed at a time, since the stream
// might be read slowly, blocking all other async tasks
// from making progress.
#[tokio::test]
async fn streamed_response_does_not_block_db() {
    let t = Test::new("streamed_response_does_not_block_db")
        .config("cis_single_db_connection")
        .await;

    // Make the first streamed row very large.
    t.container_image_scans(POST)
        .json(Scan {
            scan_id: "x".repeat(16 * 1024 * 1024),
            ..Default::default()
        })
        .await
        .assert_status(StatusCode::CREATED);

    let response = t
        .container_image_scans(GET)
        .stream()
        .await
        .error_for_status()
        .unwrap();
    let mut body = response.bytes_stream();
    body.next().await.unwrap().unwrap();
    let slow_reader = tokio::spawn(async move {
        while let Some(chunk) = body.next().await {
            chunk.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });

    let second_request = t.container_image_scans(POST).json(Scan {
        scan_id: "second-scan".into(),
        ..Default::default()
    });
    let result = tokio::time::timeout(Duration::from_secs(2), second_request).await;
    slow_reader.abort();

    result.unwrap().assert_status(StatusCode::CREATED);
}

#[cfg(feature = "requires-compose")]
mod requires_compose {
    use std::path::PathBuf;

    use super::*;
    use super::{test_builder::Snapshot, test_scan::TestScan};

    fn read_test_scan(name: &str) -> Scan {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("data/tests/scanner/scans")
            .join(format!("{name}.json"));

        let contents = std::fs::read_to_string(&path).unwrap();
        let mut scan: Scan = serde_json::from_str(&contents).unwrap();
        scan.scan_id = name.to_string();
        scan
    }

    async fn scan_flow(
        scan: &TestScan<'_>,
        timeout: Duration,
        write_status_snapshot: bool,
    ) -> Snapshot<Vec<models::Result>> {
        scan.start().await;
        scan.status().await;
        let status = scan
            .wait_for(Phase::Succeeded.with_timeout(timeout))
            .await
            .body::<Status>()
            .snapshot_if(write_status_snapshot, "status");
        check_host_info(&status);
        scan.get_results().await.body::<Vec<models::Result>>()
    }

    // This is here for feature parity with the
    // hurl smoketests for now but if this ever becomes flaky
    // or annoying to maintain we should replace it with better
    // assertions
    fn check_host_info(status: &Status) {
        let host_info = status
            .host_info
            .as_ref()
            .expect("succeeded scan status should include host_info");
        assert!(status.start_time.is_some(), "start_time should be set");
        assert!(status.end_time.is_some(), "end_time should be set");
        assert!(host_info.all > 0, "host_info.all should be greater than 0");
        assert_eq!(host_info.excluded, 0);
        assert_eq!(host_info.dead, 0);
        assert_eq!(host_info.alive, host_info.all);
        assert_eq!(host_info.queued, 0);
        assert_eq!(host_info.finished, host_info.all);
    }

    // This is here for feature parity with the
    // hurl smoketests for now but if this ever becomes flaky
    // or annoying to maintain we should replace it with better
    // assertions
    async fn check_scan_results(scan: &TestScan<'_>, results: Snapshot<Vec<models::Result>>) {
        let result_count = results.len();
        assert!(
            result_count > 3,
            "expected more than 3 results, got {result_count}"
        );

        scan.get_result(result_count)
            .await
            .assert_status(StatusCode::NOT_FOUND);
        let empty_range = scan
            .get_result(result_count..result_count)
            .await
            .assert_status(StatusCode::OK)
            .body::<Vec<models::Result>>();
        assert_eq!(empty_range.len(), 0);
        let full_range = scan
            .get_result(0..result_count)
            .await
            .assert_status(StatusCode::OK)
            .body::<Vec<models::Result>>();
        assert_eq!(full_range.len(), result_count);
        let first_two = scan
            .get_result(0..1)
            .await
            .assert_status(StatusCode::OK)
            .body::<Vec<models::Result>>();
        assert_eq!(first_two.len(), 2);
        let result = scan
            .get_result(2)
            .await
            .assert_status(StatusCode::OK)
            .body::<models::Result>();
        assert_eq!(result.id, 2);
    }

    async fn check_scan_flow(scan: &TestScan<'_>, timeout: Duration, write_status_snapshot: bool) {
        let results = scan_flow(scan, timeout, write_status_snapshot).await;
        check_scan_results(scan, results).await;
        scan.delete().await;
        scan.get().await.assert_status(StatusCode::NOT_FOUND);
    }

    #[derive(Clone, Copy)]
    enum ScanEndpoint {
        Default,
        ContainerImage,
    }

    async fn run_full_scan_test(
        test_name: &str,
        scan_name: &str,
        endpoint: ScanEndpoint,
        write_status_snapshot: bool,
    ) {
        let t = Test::new(test_name).config("openvas").await;
        t.assert_mtls().await;
        let scan = read_test_scan(scan_name);
        let scan = match endpoint {
            ScanEndpoint::Default => t.create_scan(scan).await,
            ScanEndpoint::ContainerImage => t.create_container_image_scan(scan).await,
        };

        check_scan_flow(&scan, Duration::from_secs(3600), write_status_snapshot).await;
    }

    // Runs against the full notus advisories in the
    // compose setup.
    #[tokio::test]
    async fn notus() {
        let t = Test::new("notus_compose").config("openvas").await;
        // A full snapshot would be way overkill and not interesting, so we just
        // assert on the status code.
        notus_test(&t, "libzmq3-dev-4.3.0-4+deb10u1", "debian_10", false).await;
    }

    #[tokio::test]
    async fn mtls_head_scans() {
        let t = Test::new("compose_mtls_head_scans").config("openvas").await;
        t.assert_mtls().await;
    }

    #[tokio::test]
    async fn mtls_auth() {
        let t = Test::new("compose_mtls_auth").config("openvas").await;
        t.assert_mtls_auth().await;
    }

    // TODO: This test is currently broken and
    // we see the plugin_feed_info.inc in the snapshot.
    // Fix this.
    #[tokio::test]
    async fn get_vts() {
        let t = Test::new("compose_get_vts").config("openvas").await;

        let vts = get_vts_test(&t, "/vts", Duration::from_secs(1800), false).await;

        assert!(
            vts.len() > 100_000,
            "expected more than 100000 VTs, got {}",
            vts.len()
        );
    }

    // #[tokio::test]
    // async fn scan_victim_simple_auth_ssh() {
    //     run_full_scan_test(
    //         "scan_victim_simple_auth_ssh",
    //         "victim-simple-auth-ssh",
    //         ScanEndpoint::Default,
    //         true,
    //     )
    //     .await;
    // }

    // #[tokio::test]
    // #[ignore = "very slow"]
    // async fn scan_victim_discovery() {
    //     run_full_scan_test(
    //         "scan_victim_discovery",
    //         "victim-discovery",
    //         ScanEndpoint::Default,
    //         false,
    //     )
    //     .await;
    // }

    // #[tokio::test]
    // #[ignore = "very slow"]
    // async fn scan_victim_full_and_fast() {
    //     run_full_scan_test(
    //         "scan_victim_full_and_fast",
    //         "victim-full-and-fast",
    //         ScanEndpoint::Default,
    //         false,
    //     )
    //     .await;
    // }

    #[tokio::test]
    #[ignore = "very slow"]
    async fn container_image_scan_local_registry_full() {
        run_full_scan_test(
            "container_image_scan_local_registry_full",
            "local-registry-full",
            ScanEndpoint::ContainerImage,
            true,
        )
        .await;
    }

    #[tokio::test]
    #[ignore = "very slow"]
    async fn container_image_scan_local_registry_openeuler() {
        run_full_scan_test(
            "container_image_scan_local_registry_openeuler",
            "local-registry-openeuler",
            ScanEndpoint::ContainerImage,
            false,
        )
        .await;
    }

    // Disabling these victim tests temporarily
    // while victim is broken

    // #[tokio::test]
    // #[ignore = "extremely slow"]
    // async fn container_scan_local_registry_victim() {
    //     run_full_scan_test(
    //         "container_scan_local_registry_victim",
    //         "local-registry-victim",
    //         ScanEndpoint::ContainerImage,
    //         false,
    //     )
    //     .await;
    // }

    // #[tokio::test]
    // async fn stop_scan_victim_simple_auth_ssh() {
    //     let t = Test::new("stop_scan_victim_simple_auth_ssh")
    //         .config("openvas")
    //         .await;
    //     t.assert_mtls().await;
    //     let scan = t
    //         .create_scan(read_test_scan("victim-simple-auth-ssh"))
    //         .await;
    //
    //     scan.start().await;
    //     scan.wait_for(Phase::Running.with_timeout(Duration::from_secs(240)))
    //         .await;
    //
    //     scan.stop().await;
    //     scan.wait_for(Phase::Stopped.with_timeout(Duration::from_secs(10)))
    //         .await;
    //
    //     scan.start().await;
    //     scan.wait_for(Phase::Running.with_timeout(Duration::from_secs(60)))
    //         .await;
    //
    //     scan.stop().await;
    //     scan.wait_for(Phase::Stopped.with_timeout(Duration::from_secs(10)))
    //         .await;
    //     scan.delete().await;
    // }
}
