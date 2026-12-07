use std::{fmt::Display, time::Duration};

use chrono::TimeDelta;
use scannerlib::models;

use crate::{
    container_image_scanner::{detection::OperatingSystem, image::Image},
    database::sqlite::SqliteDatabase,
};

#[derive(Debug, Clone)]
pub struct CustomerMessage<T> {
    kind: models::ResultType,
    image: Option<T>,
    digest: Option<T>,
    msg: String,
    detail: Option<models::Detail>,
}

impl<T> CustomerMessage<T> {
    fn new(
        kind: models::ResultType,
        image: Option<T>,
        digest: Option<T>,
        msg: String,
        detail: Option<models::Detail>,
    ) -> Self {
        Self {
            kind,
            image,
            digest,
            msg,
            detail,
        }
    }

    pub fn log(
        image: Option<T>,
        digest: Option<T>,
        msg: String,
        detail: Option<models::Detail>,
    ) -> Self {
        Self::new(models::ResultType::Log, image, digest, msg, detail)
    }

    pub fn error(image: Option<T>, msg: String, detail: Option<models::Detail>) -> Self {
        Self::new(models::ResultType::Error, image, None, msg, detail)
    }
}

#[derive(Debug, PartialEq, PartialOrd)]
pub enum DetailPair<'a> {
    OS(&'a OperatingSystem),
    OSCpe(&'a OperatingSystem),
    HostName(&'a Image),
    Architecture(&'a str),
    Packages(Vec<String>),
}

impl<'a> DetailPair<'a> {
    pub fn name(&self) -> String {
        match self {
            DetailPair::OS(_) => "best_os_txt",
            DetailPair::OSCpe(_) => "best_os_cpe",
            DetailPair::Architecture(_) => "ARCHITECTURE",
            DetailPair::Packages(_) => "PACKAGES",
            DetailPair::HostName(_) => "hostname",
        }
        .into()
    }

    pub fn value(&self) -> String {
        match self {
            DetailPair::OS(os) => format!("{} {}", os.name, os.version),
            DetailPair::Architecture(arch) => arch.to_string(),
            DetailPair::Packages(items) => items.join(","),
            DetailPair::OSCpe(os) => {
                // as requested by customer.
                format!(
                    "cpe:/o:{}:{}:{}::~~~~~{}",
                    os.name,
                    os.name,
                    os.version_id,
                    os.version
                        .chars()
                        .map(|x| match x {
                            x if x.is_ascii_alphanumeric() => x,
                            _ => '_',
                        })
                        .collect::<String>()
                )
            }
            DetailPair::HostName(image) => image.to_string(),
        }
    }

    pub fn source_name(&self) -> String {
        "image_digest".into()
    }

    pub fn source_description(&self) -> String {
        concat!(
            "The information is originating from the image (found in the ip-address field)",
            "If you decide to pull that image manually be aware that you have to remove `oci://`.",
            "For an example: `podman pull localhost/my_repo/my_image@sha256:cf8a7abda98821fd2d132c88c27328c3ee2cbbcd5d5ce6522c435aa1b6844859`"
        ).into()
    }
}

impl<'a> From<DetailPair<'a>> for models::Detail {
    fn from(value: DetailPair) -> Self {
        Self {
            name: value.name(),
            value: value.value(),
            source: models::Source {
                s_type: "openvasd/container-image-scanner".to_string(),
                name: value.source_name(),
                description: value.source_description(),
            },
        }
    }
}

impl<T> CustomerMessage<T>
where
    T: Display + Clone + Sync,
{
    pub fn host_start_end(image: T, digest: T, scan_duration: Duration) -> [Self; 2] {
        let end = chrono::Utc::now();
        let start = TimeDelta::from_std(scan_duration)
            .into_iter()
            .filter_map(|x| end.checked_sub_signed(x))
            .next()
            .unwrap_or(end);

        [
            Self::new(
                models::ResultType::HostStart,
                Some(image.clone()),
                Some(digest.clone()),
                start.to_rfc3339(),
                None,
            ),
            Self::new(
                models::ResultType::HostEnd,
                Some(image),
                Some(digest),
                end.to_rfc3339(),
                None,
            ),
        ]
    }

    pub fn host_detail(image: T, digest: T, detail: DetailPair) -> Self {
        Self::new(
            models::ResultType::HostDetail,
            Some(image),
            Some(digest),
            "Host Detail".into(),
            Some(detail.into()),
        )
    }

    pub async fn store(self, db: &SqliteDatabase, scan_id: &str) {
        store(db, scan_id, &[self]).await
    }
}

impl<T> From<CustomerMessage<T>> for models::Result
where
    T: Display,
{
    fn from(val: CustomerMessage<T>) -> Self {
        models::Result {
            id: 0, // id is set on storage
            r_type: val.kind,
            ip_address: val.digest.map(|x| x.to_string()),
            hostname: val.image.map(|x| x.to_string()),
            oid: Some("openvasd/container-image-scanner".to_owned()),
            port: None,
            protocol: None,
            message: Some(val.msg),
            detail: val.detail,
        }
    }
}

/// Stores scans results.
///
/// Errors are only logged, as losing results must not abort the scan.
pub async fn store<'a, T>(db: &SqliteDatabase, id: &str, results: &'a [T])
where
    T: 'a + Into<models::Result> + Clone + Sync,
{
    if results.is_empty() {
        return;
    }
    if let Err(error) = try_store(db, id, results).await {
        tracing::warn!(%error, id, amount_of_results=results.len(), "Scan results lost.");
    }
}

async fn try_store<T>(db: &SqliteDatabase, id: &str, results: &[T]) -> anyhow::Result<()>
where
    T: Into<models::Result> + Clone + Sync,
{
    let oid: i64 = id.parse()?;
    let results = results.iter().cloned().map(Into::into).collect();
    // insert_results derives the next result id from the stored ones. Images of the same scan
    // are scanned in parallel, so this must run in an immediate (write) transaction.
    let mut tx = db.tx().await?;
    tx.insert_results(oid, results).await?;
    tx.commit().await
}

#[cfg(test)]
mod test {

    use crate::container_image_scanner::{
        detection::OperatingSystemDetector,
        image::Image,
        messages::{CustomerMessage, DetailPair},
    };
    use scannerlib::models;

    #[tokio::test]
    async fn test_different_cpe() {
        let content = r#"
        Name="EulerOS"
        VERSION="2.0 (SP12)"
        ID="euleros"
        VERSION_ID="2.0"
        "#;
        let os = OperatingSystemDetector::from(content)
            .detect_operating_system()
            .await
            .unwrap();
        let content = r#"
        Name="EulerOS"
        VERSION="2.0 (SP12 x86_64)"
        ID="euleros"
        VERSION_ID="2.0"
        "#;
        let os_2 = OperatingSystemDetector::from(content)
            .detect_operating_system()
            .await
            .unwrap();
        assert_ne!(
            DetailPair::OSCpe(&os).value(),
            DetailPair::OSCpe(&os_2).value()
        )
    }

    #[test]
    fn host_detail_is_reported_as_host_detail_with_image_name() {
        let image: Image = "registry.example/my/image:latest"
            .parse()
            .expect("valid image");
        let image_name = image.to_string();
        let digest = image.clone().replace_tag("sha256:abc123".to_string());

        let result: models::Result =
            CustomerMessage::host_detail(image.clone(), digest, DetailPair::HostName(&image))
                .into();

        assert_eq!(result.r_type, models::ResultType::HostDetail);
        assert_eq!(result.hostname.as_deref(), Some(image_name.as_str()));
        assert_eq!(
            result.detail.as_ref().map(|detail| detail.name.as_str()),
            Some("hostname")
        );
        assert_eq!(
            result.detail.as_ref().map(|detail| detail.value.as_str()),
            Some(image_name.as_str())
        );
    }
}
