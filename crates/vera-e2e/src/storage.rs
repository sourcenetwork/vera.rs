//! On-disk file accounting for local validator measurements.

use std::{io, os::unix::fs::MetadataExt, path::Path};

/// Regular files in one component of a validator data directory.
#[derive(Debug, Default)]
pub struct StorageUsage {
    /// Sum of file lengths, including sparse regions.
    pub logical_bytes: u64,
    /// Sum of allocated 512-byte blocks expressed in bytes.
    pub allocated_file_bytes: u64,
    /// Number of regular file entries visited.
    pub regular_files: u64,
}

/// Walk a directory without following symbolic links inside it.
///
/// # Errors
/// Returns an error if the scan is incomplete or a counter overflows.
pub fn storage_usage(path: &Path) -> io::Result<StorageUsage> {
    let mut total = StorageUsage::default();
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let metadata = entry.path().symlink_metadata()?;
        let usage = if metadata.is_dir() {
            storage_usage(&entry.path())?
        } else if metadata.is_file() {
            StorageUsage {
                logical_bytes: metadata.len(),
                allocated_file_bytes: metadata
                    .blocks()
                    .checked_mul(512)
                    .ok_or_else(size_overflow)?,
                regular_files: 1,
            }
        } else {
            continue;
        };
        total.logical_bytes = total
            .logical_bytes
            .checked_add(usage.logical_bytes)
            .ok_or_else(size_overflow)?;
        total.allocated_file_bytes = total
            .allocated_file_bytes
            .checked_add(usage.allocated_file_bytes)
            .ok_or_else(size_overflow)?;
        total.regular_files = total
            .regular_files
            .checked_add(usage.regular_files)
            .ok_or_else(size_overflow)?;
    }
    Ok(total)
}

fn size_overflow() -> io::Error {
    io::Error::other("storage size overflow")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_usage_counts_nested_files_without_following_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let nested = root.path().join("nested");
        std::fs::create_dir(&nested).unwrap();
        let first = root.path().join("record");
        let second = nested.join("journal");
        std::fs::write(&first, b"record").unwrap();
        std::fs::File::create(&second)
            .unwrap()
            .set_len(1 << 20)
            .unwrap();
        std::os::unix::fs::symlink(root.path(), nested.join("cycle")).unwrap();
        std::os::unix::fs::symlink(&first, root.path().join("alias")).unwrap();
        let usage = storage_usage(root.path()).unwrap();
        assert_eq!(usage.logical_bytes, 6 + (1 << 20));
        assert_eq!(usage.regular_files, 2);
        assert_eq!(
            usage.allocated_file_bytes,
            [first, second]
                .iter()
                .map(|path| std::fs::metadata(path).unwrap().blocks() * 512)
                .sum::<u64>()
        );
    }

    #[test]
    fn storage_usage_distinguishes_missing_and_empty_components() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(storage_usage(root.path()).unwrap().regular_files, 0);
        let error = storage_usage(&root.path().join("missing")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }
}
