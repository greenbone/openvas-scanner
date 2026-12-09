use crate::container_image_scanner::PromiseRef;
use crate::container_image_scanner::timings::Timed;
use crate::container_image_scanner::{
    self, detection,
    image::{ImageID, PackedLayer, packages},
};

use bzip2::read::BzDecoder;
use flate2::read::{GzDecoder, ZlibDecoder};
use sha2::{Digest as _, Sha256};
use std::io;
use std::path::{Component, PathBuf};
use std::{path::Path, sync::Arc, time::Duration};
use thiserror::Error;
use tokio::{fs::File, io::BufReader};
use zstd::stream::read::Decoder as ZstdDecoder;

#[derive(Debug, thiserror::Error)]
pub enum ExtractorError {
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("{0} {1}")]
    IoWithContext(std::io::Error, String),
    #[error("Wrong target path {0}: must be absolute path to existing directory.")]
    WrongTargetDir(PathBuf),
    #[error("Extracted files exceed the per image limit of {0} bytes.")]
    ImageBudgetExceeded(u64),
    #[error("Layer extraction aborted unexpectedly.")]
    Aborted,
}

/// Upper bound for the files extracted from one image, summed over all of its
/// architectures. A manifest list can advertise any number of architectures
/// that all reuse the same layer, so the per-file limits alone do not bound
/// disk usage. This counts what is on disk, so a file rewritten by every
/// layer (e.g. the dpkg status) is only counted once.
const IMAGE_EXTRACTION_BUDGET: u64 = 4 * 1024 * 1024 * 1024;
/// Upper bound for the decompressed size of a single layer. Far above real
/// layers; stops decompression bombs from keeping a thread busy indefinitely.
const MAX_DECOMPRESSED_LAYER_SIZE: u64 = 64 * 1024 * 1024 * 1024;

impl ExtractorError {
    fn io_with_context(error: io::Error, msg: String) -> Self {
        Self::IoWithContext(error, msg)
    }
}

pub struct Location(PathBuf);

impl Location {
    /// Opens the underlying PathBuf
    ///
    /// As the Locator must ensure that the file exists it MUST not fail therefore we don't need to
    /// pass an error around and can panic instead as it is a logic error.
    pub async fn open(self) -> impl tokio::io::AsyncBufRead + Unpin {
        BufReader::new(File::open(&self.0).await.unwrap())
    }

    pub fn into_inner(self) -> PathBuf {
        self.0
    }
}

impl From<PathBuf> for Location {
    fn from(value: PathBuf) -> Self {
        Location(value)
    }
}

#[derive(Error, Debug)]
pub enum LocatorError {
    #[error("Failed to read: `{0}`")]
    ReadError(#[from] std::io::Error),
    #[error("`{0}` not found.")]
    NotFound(String),
}

pub struct Extractor {
    root: PathBuf,
    base: PathBuf,
    architecture: Vec<String>,
    // is used for warnings when an layer was missing that it won't repeat the warning.
    offset: usize,
    last_index: usize,
    // bytes currently extracted for this image, over all architectures
    extracted_bytes: u64,
}

async fn ensure_dir_exists(path: &Path) -> Result<(), ExtractorError> {
    if !path.exists() {
        tokio::fs::create_dir_all(&path).await.map_err(|e| {
            ExtractorError::io_with_context(e, format!("while creating dir at {:?}", path))
        })?;
    }
    Ok(())
}

impl Extractor {
    pub async fn initialize(
        config: Arc<container_image_scanner::config::Config>,
        image: ImageID,
    ) -> Result<Self, ExtractorError> {
        let root = config.image_extraction_location().join("images");
        ensure_dir_exists(&root).await?;
        let root = tokio::fs::canonicalize(&root).await?;
        let base = root
            .join(get_path_hash("scan", image.id()))
            .join(get_path_hash("image", image.image()));

        // This is not really necessary, since the path above
        // is constructed entirely from hashes, so it cannot contain
        // `..` or any other special path components. However, we still
        // check just to make it explicit that `base` is required to be
        // a subdirectory of `root`.
        assert!(base.starts_with(&root));

        ensure_dir_exists(&base).await?;

        Ok(Self {
            root,
            base,
            offset: 0,
            last_index: 0,
            architecture: vec![],
            extracted_bytes: 0,
        })
    }

    pub async fn locator(self) -> Vec<FileSystemLocator> {
        self.architecture
            .clone()
            .into_iter()
            .map(|arch| {
                let base = self.base.join(get_path_hash("arch", &arch));
                // See above, redundant check
                assert!(base.starts_with(&self.root));
                FileSystemLocator {
                    root: self.root.clone(),
                    base,
                    arch,
                }
            })
            .collect()
    }

    pub async fn extract(&mut self, layer: PackedLayer) -> Result<Duration, ExtractorError> {
        if !(layer.index == 0 && self.last_index == 0)
            && layer.index != self.last_index + 1 + self.offset
        {
            tracing::warn!(
                layer = layer.index,
                assumed_layer = self.last_index + 1 + self.offset,
                "Expected a different layer index."
            );
            self.offset += 1;
        }

        self.last_index = layer.index;
        let root = self.root.clone();
        let base = self.base.clone().join(get_path_hash("arch", &layer.arch));
        assert!(base.starts_with(root));
        if !self.architecture.contains(&layer.arch) {
            self.architecture.push(layer.arch);
        }
        ensure_dir_exists(&base).await?;

        let mut extracted_bytes = self.extracted_bytes;
        let (duration, result) = Timed::measure(tokio::task::spawn_blocking(move || {
            let result = unpack_layer(&layer.data, &base, &mut extracted_bytes, |p| {
                let limit = detection::OS_FILES
                    .iter()
                    .map(|x| (*x, detection::OS_FILE_MAX_SIZE))
                    .chain(packages::package_files())
                    .filter(|(x, _)| !x.is_empty())
                    .find(|(x, _)| p == Path::new(x))
                    .map(|(_, limit)| limit);

                tracing::trace!(
                    base=?base,
                    path = ?p,
                    ?limit,
                    "Checked for white listing"
                );

                limit
            });
            (result, extracted_bytes)
        }))
        .await
        .unpack();
        let (result, extracted_bytes) = result.map_err(|e| {
            tracing::warn!(%e, "Layer extraction panicked");
            ExtractorError::Aborted
        })?;
        self.extracted_bytes = extracted_bytes;
        result?;
        Ok(duration)
    }
}

pub struct FileSystemLocator {
    root: PathBuf,
    base: PathBuf,
    arch: String,
}

impl FileSystemLocator {
    #[cfg(test)]
    pub(crate) fn for_test(base: impl AsRef<Path>, arch: impl Into<String>) -> Self {
        let base = base.as_ref().canonicalize().unwrap();
        let root = base.parent().unwrap().to_path_buf();
        Self {
            root,
            base,
            arch: arch.into(),
        }
    }
}

impl Drop for FileSystemLocator {
    fn drop(&mut self) {
        let base = match self.base.canonicalize() {
            Ok(base) => base,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => {
                tracing::warn!(
                    dir = ?self.base,
                    error = %e,
                    "Failed to canonicalize directory before cleanup."
                );
                return;
            }
        };
        if !base.starts_with(&self.root) {
            tracing::warn!(
                dir = ?base,
                root = ?self.root,
                "Refusing to remove directory outside extraction root."
            );
            return;
        }

        let result = std::fs::remove_dir_all(&base);
        match result {
            Ok(_) => tracing::trace!(dir = ?base, "Removed dir"),
            Err(e) => {
                tracing::warn!(
                    dir = ?base,
                    error = %e,
                    "Failed to remove directory. It will remain on the filesystem but does not affect functionality."
                );
            }
        }
    }
}

fn get_path_hash(kind: &str, value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(kind.as_bytes());
    hasher.update([0]);
    hasher.update(value.as_bytes());
    format!("{kind}-{}", hex::encode(hasher.finalize()))
}

impl FileSystemLocator {
    pub fn locate(&self, name: &str) -> PromiseRef<'_, Result<Location, LocatorError>> {
        let base = self.base.clone();
        let name = name.to_owned();

        Box::pin(async move {
            let element = name.split('/').fold(base, |a, b| a.join(b));
            // Do not follow links: only regular files written by the extractor
            // are valid. Anything else counts as missing
            match tokio::fs::symlink_metadata(&element).await {
                Ok(metadata) if metadata.is_file() => {}
                Ok(_) => {
                    tracing::warn!(path = ?element, "Ignoring non-regular file");
                    return Err(LocatorError::NotFound(name));
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Err(LocatorError::NotFound(name));
                }
                Err(e) => return Err(LocatorError::ReadError(e)),
            }
            File::open(&element)
                .await
                .map(|_| Location(element))
                .map_err(LocatorError::ReadError)
        })
    }

    pub fn architecture(&self) -> &str {
        &self.arch
    }
}

// This is based on `unpack_filtered` and `_unpack` from the
// `docker-registry` crate
fn unpack_layer(
    layer: &[u8],
    target_dir: &Path,
    extracted_bytes: &mut u64,
    predicate: impl Fn(&Path) -> Option<u64>,
) -> Result<(), ExtractorError> {
    if !target_dir.is_absolute() || !target_dir.exists() || !target_dir.is_dir() {
        return Err(ExtractorError::WrongTargetDir(target_dir.to_path_buf()));
    }
    tracing::trace!(layer_size = layer.len(), "layer_size");
    let dec = LimitedReader {
        inner: create_decoder(layer)?,
        remaining: MAX_DECOMPRESSED_LAYER_SIZE,
    };

    match unpack(
        target_dir,
        &predicate,
        dec,
        IMAGE_EXTRACTION_BUDGET,
        extracted_bytes,
    ) {
        Ok(x) => Ok(x),
        Err(error) => {
            tracing::trace!(%error, "We try one more time with cursor as the first file name may start with a magic header");
            // Bounded by the layer size, no LimitedReader needed.
            unpack(
                target_dir,
                predicate,
                std::io::Cursor::new(layer),
                IMAGE_EXTRACTION_BUDGET,
                extracted_bytes,
            )
            .map_err(|_| error)
        }
    }
}

/// Fails reads once more than `remaining` bytes were produced. Unlike
/// `Read::take` this is an error, not a silent truncation.
struct LimitedReader<R> {
    inner: R,
    remaining: u64,
}

impl<R: io::Read> io::Read for LimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            // A stream ending exactly at the limit is fine.
            let mut probe = [0u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => Err(io::Error::other(
                    "decompressed layer exceeds the size limit",
                )),
            };
        }
        let max = buf
            .len()
            .min(self.remaining.min(usize::MAX as u64) as usize);
        let n = self.inner.read(&mut buf[..max])?;
        self.remaining -= n as u64;
        Ok(n)
    }
}

fn create_decoder<'a>(bytes: &'a [u8]) -> Result<Box<dyn std::io::Read + 'a>, ExtractorError> {
    // https://en.wikipedia.org/wiki/List_of_file_signatures
    const GZIP_ID: [u8; 2] = [0x1f, 0x8b];
    const ZLIB_NO_ID: [u8; 2] = [0x78, 0x01];
    const ZLIB_FAST_ID: [u8; 2] = [0x78, 0x5e];
    const ZLIB_DEFAULT_ID: [u8; 2] = [0x78, 0x9c];
    const ZLIB_BEST_ID: [u8; 2] = [0x78, 0xDA]; // ignoring preset
    const BZIP2_ID: [u8; 3] = [0x42, 0x5a, 0x68];
    // https://github.com/facebook/zstd/blob/dev/doc/zstd_compression_format.md
    const ZSTD_ID: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

    Ok(if bytes.starts_with(&GZIP_ID) {
        tracing::trace!("GZIP");
        Box::new(GzDecoder::new(bytes))
    } else if bytes.starts_with(&ZLIB_NO_ID)
        || bytes.starts_with(&ZLIB_FAST_ID)
        || bytes.starts_with(&ZLIB_DEFAULT_ID)
        || bytes.starts_with(&ZLIB_BEST_ID)
    {
        tracing::trace!("ZLIB");
        Box::new(ZlibDecoder::new(bytes))
    } else if bytes.starts_with(&BZIP2_ID) {
        tracing::trace!("BZIP2");
        Box::new(BzDecoder::new(bytes))
    } else if bytes.starts_with(&ZSTD_ID) {
        tracing::trace!("ZSTD");
        let dec = ZstdDecoder::new(bytes)
            .map_err(|e| ExtractorError::io_with_context(e, "While reading bytes".into()))?;
        Box::new(dec)
    } else {
        tracing::trace!("Missing header information.");
        Box::new(std::io::Cursor::new(bytes))
    })
}

fn normalize_entry_path(path: &Path) -> Option<PathBuf> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
            Component::ParentDir => return None,
            Component::Normal(part) => normalized.push(part),
        }
    }
    Some(normalized)
}

fn regular_file_size(path: &Path) -> u64 {
    std::fs::symlink_metadata(path)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .unwrap_or(0)
}

/// A later layer replaced a whitelisted file with something that is not
/// extracted. Remove the copy from an earlier layer so it cannot shadow the
/// current state of the image. Returns the number of bytes freed.
fn remove_stale(target_dir: &Path, path: &Path) -> u64 {
    let file = target_dir.join(path);
    let size = regular_file_size(&file);
    match std::fs::remove_file(&file) {
        Ok(()) => {
            tracing::debug!(?path, "Removed file from earlier layer");
            size
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => {
            tracing::warn!(?path, error = %e, "Unable to remove file from earlier layer");
            0
        }
    }
}

fn unpack<R>(
    target_dir: &Path,
    predicate: impl Fn(&Path) -> Option<u64>,
    dec: R,
    image_budget: u64,
    extracted_bytes: &mut u64,
) -> Result<(), ExtractorError>
where
    R: std::io::Read,
{
    let mut archive = tar::Archive::new(dec);
    archive.set_preserve_permissions(true);
    archive.set_unpack_xattrs(true);
    for entry in archive.entries()? {
        let mut entry = entry?;
        // Exact matching bounds the number of extracted files, and with the
        // per-file limits also the disk usage, by the whitelist.
        let Some(path) = normalize_entry_path(&entry.path()?) else {
            continue;
        };
        let Some(max_size) = predicate(&path) else {
            continue;
        };

        // Only regular files: symlinks would let the locator read host files,
        // hard links and special files are never valid package DBs.
        let kind = entry.header().entry_type();
        if !(kind.is_file() || kind.is_contiguous()) {
            tracing::debug!(
                ?path,
                ?kind,
                "Skipping whitelisted path that is not a regular file"
            );
            *extracted_bytes = extracted_bytes.saturating_sub(remove_stale(target_dir, &path));
            continue;
        }

        if entry.size() > max_size {
            tracing::warn!(
                ?path,
                size = entry.size(),
                max_size,
                "Skipping whitelisted file that exceeds the size limit"
            );
            *extracted_bytes = extracted_bytes.saturating_sub(remove_stale(target_dir, &path));
            continue;
        }

        // The new file replaces the one from an earlier layer, if any.
        let replaced = regular_file_size(&target_dir.join(&path));
        let new_total = extracted_bytes.saturating_sub(replaced) + entry.size();
        if new_total > image_budget {
            return Err(ExtractorError::ImageBudgetExceeded(image_budget));
        }

        entry.unpack_in(target_dir)?;
        *extracted_bytes = new_total;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::container_image_scanner::{
        config::{Config, ImageExtractionLocation},
        image::{ImageID, PackedLayer},
    };

    #[tokio::test]
    async fn extractor_does_not_delete_outside_directory() {
        let temp_dir = tempfile::tempdir().unwrap();
        let extract_to = temp_dir.path().join("cache");
        let victim = temp_dir.path().join("VICTIM");
        let important_file = victim.join("important.conf");
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(&important_file, "do not delete").unwrap();

        let mut config = Config::default();
        config.image.extract_to = ImageExtractionLocation::File(extract_to);
        let config = Arc::new(config);
        let image = ImageID {
            id: "poc".to_string(),
            image: "oci://172.18.0.1:5000/../../../../:.".to_string(),
        };
        let layer = PackedLayer {
            data: layer_with_os_release(),
            index: 0,
            digest: None,
            arch: "VICTIM".to_string(),
            download_time: Duration::default(),
        };

        let mut extractor = Extractor::initialize(config, image).await.unwrap();
        extractor.extract(layer).await.unwrap();
        let locators = extractor.locator().await;
        drop(locators);

        assert!(important_file.exists());
        assert_eq!(
            std::fs::read_to_string(important_file).unwrap(),
            "do not delete"
        );
    }

    const OS_RELEASE: &[u8] = b"ID=debian\nVERSION_ID=\"12\"\nVERSION=\"12 (bookworm)\"\n";

    enum TestEntry<'a> {
        File(&'a str, &'a [u8]),
        Symlink(&'a str, &'a str),
    }

    fn layer(entries: &[TestEntry]) -> Vec<u8> {
        let mut data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut data);
            for entry in entries {
                let mut header = tar::Header::new_gnu();
                header.set_mode(0o644);
                match entry {
                    TestEntry::File(path, content) => {
                        header.set_size(content.len() as u64);
                        header.set_cksum();
                        builder.append_data(&mut header, path, *content).unwrap();
                    }
                    TestEntry::Symlink(path, target) => {
                        header.set_entry_type(tar::EntryType::Symlink);
                        header.set_size(0);
                        builder.append_link(&mut header, path, target).unwrap();
                    }
                }
            }
            builder.finish().unwrap();
        }
        data
    }

    async fn extract_layers(layers: Vec<Vec<u8>>) -> (FileSystemLocator, tempfile::TempDir) {
        let temp_dir = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.image.extract_to = ImageExtractionLocation::File(temp_dir.path().join("cache"));
        let image = ImageID {
            id: "test".to_string(),
            image: "oci://localhost/test:latest".to_string(),
        };
        let mut extractor = Extractor::initialize(Arc::new(config), image)
            .await
            .unwrap();
        for (index, data) in layers.into_iter().enumerate() {
            let layer = PackedLayer {
                data,
                index,
                digest: None,
                arch: "amd64".to_string(),
                download_time: Duration::default(),
            };
            extractor.extract(layer).await.unwrap();
        }
        let locator = extractor.locator().await.pop().unwrap();
        (locator, temp_dir)
    }

    #[test]
    fn image_budget_counts_disk_usage_over_all_architectures() {
        let budget = 2 * OS_RELEASE.len() as u64;
        let tmp = tempfile::tempdir().unwrap();
        let mut extracted_bytes = 0;
        let mut unpack_into = |arch: &str| {
            let target = tmp.path().join(arch);
            std::fs::create_dir_all(&target).unwrap();
            let data = layer(&[TestEntry::File("etc/os-release", OS_RELEASE)]);
            unpack(
                &target,
                |_| Some(u64::MAX),
                std::io::Cursor::new(data),
                budget,
                &mut extracted_bytes,
            )
        };

        // Rewriting the same file in every layer replaces it, so it is only counted once.
        for _ in 0..5 {
            unpack_into("amd64").unwrap();
        }
        unpack_into("arm64").unwrap();
        // A third architecture with the same layer exceeds the budget.
        assert!(matches!(
            unpack_into("s390x"),
            Err(ExtractorError::ImageBudgetExceeded(_))
        ));
    }

    #[test]
    fn limited_reader_fails_instead_of_truncating() {
        let read_all = |remaining| {
            let mut reader = LimitedReader {
                inner: &[0u8; 100][..],
                remaining,
            };
            std::io::Read::read_to_end(&mut reader, &mut Vec::new())
        };

        assert_eq!(read_all(100).unwrap(), 100);
        assert!(read_all(99).is_err());
    }

    #[tokio::test]
    async fn symlink_to_host_file_is_not_followed() {
        let host = tempfile::tempdir().unwrap();
        let host_file = host.path().join("os-release");
        std::fs::write(&host_file, OS_RELEASE).unwrap();

        let (locator, _tmp) = extract_layers(vec![layer(&[TestEntry::Symlink(
            "etc/os-release",
            host_file.to_str().unwrap(),
        )])])
        .await;

        assert!(matches!(
            detection::operating_system(&locator).await,
            Err(detection::OperatingSystemDetectionError::NotFound)
        ));
    }

    #[tokio::test]
    async fn relative_os_release_symlink_falls_back_to_usr_lib() {
        let (locator, _tmp) = extract_layers(vec![layer(&[
            TestEntry::Symlink("etc/os-release", "../usr/lib/os-release"),
            TestEntry::File("usr/lib/os-release", OS_RELEASE),
        ])])
        .await;

        let os = detection::operating_system(&locator).await.unwrap();
        assert_eq!(os.name, "debian");
    }

    #[tokio::test]
    async fn stale_file_from_earlier_layer_is_removed() {
        let old = b"ID=old\nVERSION_ID=\"1\"\nVERSION=\"1\"\n";
        let (locator, _tmp) = extract_layers(vec![
            layer(&[TestEntry::File("etc/os-release", old)]),
            layer(&[
                TestEntry::Symlink("etc/os-release", "../usr/lib/os-release"),
                TestEntry::File("usr/lib/os-release", OS_RELEASE),
            ]),
        ])
        .await;

        let os = detection::operating_system(&locator).await.unwrap();
        assert_eq!(os.name, "debian");
    }

    #[tokio::test]
    async fn nested_and_oversized_files_are_not_extracted() {
        let big = vec![b'A'; detection::OS_FILE_MAX_SIZE as usize + 1];
        let (locator, _tmp) = extract_layers(vec![layer(&[
            TestEntry::File("foo/etc/os-release", OS_RELEASE),
            TestEntry::File("etc/os-release", &big),
        ])])
        .await;

        assert!(matches!(
            locator.locate("foo/etc/os-release").await,
            Err(LocatorError::NotFound(_))
        ));
        assert!(matches!(
            locator.locate("etc/os-release").await,
            Err(LocatorError::NotFound(_))
        ));
    }

    fn layer_with_os_release() -> Vec<u8> {
        let mut data = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut data);
            let content = b"NAME=test\nVERSION_ID=1\n";
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_cksum();
            builder
                .append_data(&mut header, "etc/os-release", &content[..])
                .unwrap();
            builder.finish().unwrap();
        }
        data
    }
}
