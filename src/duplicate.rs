use std::boxed::Box;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::string::{String, ToString};
use std::vec::Vec;

// SigmaOS Duplicate File Finder
// OOP-based duplicate file detection with real content hashing

/// OOP trait for hash algorithms
pub trait HashAlgorithm {
    /// Compute hash of file content
    fn compute_hash(&self, path: &Path) -> Result<String, DuplicateError>;
    /// Get algorithm name
    fn name(&self) -> &str;
}

/// SHA-256 hash algorithm (real implementation, std-only)
pub struct Sha256Algorithm;

impl HashAlgorithm for Sha256Algorithm {
    fn compute_hash(&self, path: &Path) -> Result<String, DuplicateError> {
        let mut f = fs::File::open(path)
            .map_err(|e| DuplicateError::IoError(format!("{}: {e}", path.display())))?;
        let mut data = Vec::new();
        f.read_to_end(&mut data)
            .map_err(|e| DuplicateError::IoError(format!("{}: {e}", path.display())))?;
        Ok(sha256_hex(&data))
    }

    fn name(&self) -> &str {
        "SHA256"
    }
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h.iter().map(|v| std::format!("{v:08x}")).collect()
}

/// File metadata for comparison
#[derive(Debug, Clone)]
pub struct FileMetadata {
    pub path: String,
    pub size: u64,
    pub hash: Option<String>,
}

impl FileMetadata {
    pub fn new(path: String, size: u64) -> Self {
        Self {
            path,
            size,
            hash: None,
        }
    }
}

/// Duplicate file group
#[derive(Debug, Clone)]
pub struct DuplicateGroup {
    pub hash: String,
    pub files: Vec<FileMetadata>,
    pub total_size: u64,
}

impl DuplicateGroup {
    pub fn new(hash: String) -> Self {
        Self {
            hash,
            files: Vec::new(),
            total_size: 0,
        }
    }

    pub fn add_file(&mut self, file: FileMetadata) {
        self.total_size += file.size;
        self.files.push(file);
    }

    pub fn is_duplicate(&self) -> bool {
        self.files.len() > 1
    }

    /// Bytes reclaimable if all but one copy are removed.
    pub fn space_savings(&self) -> u64 {
        self.total_size
            .saturating_sub(self.files.first().map(|f| f.size).unwrap_or(0))
    }
}

/// Scan statistics
#[derive(Debug, Clone, Default)]
pub struct ScanStats {
    pub files_scanned: usize,
    pub directories_scanned: usize,
    pub duplicates_found: usize,
    pub total_duplicate_size: u64,
    pub potential_savings: u64,
}

/// OOP-based Duplicate File Finder
pub struct DuplicateFinder {
    algorithm: Box<dyn HashAlgorithm>,
    min_file_size: u64,
    scan_stats: ScanStats,
    duplicate_groups: Vec<DuplicateGroup>,
}

impl DuplicateFinder {
    pub fn new(algorithm: Box<dyn HashAlgorithm>) -> Self {
        Self {
            algorithm,
            min_file_size: 1024, // 1 KB minimum
            scan_stats: ScanStats::default(),
            duplicate_groups: Vec::new(),
        }
    }

    /// Set minimum file size to check
    pub fn with_min_size(mut self, size: u64) -> Self {
        self.min_file_size = size;
        self
    }

    /// Directories never descended into.
    const SKIP_DIRS: &'static [&'static str] = &["/proc", "/sys", "/dev", "/run", "/tmp/.X11-unix"];

    /// Scan directory for duplicates
    pub fn scan_directory(&mut self, base_path: &Path) -> Result<ScanStats, DuplicateError> {
        self.scan_stats = ScanStats::default();
        self.duplicate_groups.clear();

        if !base_path.is_dir() {
            return Err(DuplicateError::PathNotFound(
                base_path.display().to_string(),
            ));
        }

        let mut files_by_size: BTreeMap<u64, Vec<FileMetadata>> = BTreeMap::new();
        self.collect_files_by_size(base_path, &mut files_by_size)?;

        let mut files_by_hash: BTreeMap<String, Vec<FileMetadata>> = BTreeMap::new();
        for files in files_by_size.values() {
            if files.len() > 1 {
                for file in files {
                    match self.algorithm.compute_hash(Path::new(&file.path)) {
                        Ok(hash) => {
                            let mut f = file.clone();
                            f.hash = Some(hash.clone());
                            files_by_hash.entry(hash).or_default().push(f);
                        }
                        Err(_) => continue, // unreadable file: skip, don't fail the scan
                    }
                }
            }
        }

        for (hash, files) in &files_by_hash {
            if files.len() > 1 {
                let mut group = DuplicateGroup::new(hash.clone());
                for file in files {
                    group.add_file(file.clone());
                }
                self.scan_stats.duplicates_found += files.len() - 1;
                self.scan_stats.total_duplicate_size += group.total_size;
                self.scan_stats.potential_savings += group.space_savings();
                self.duplicate_groups.push(group);
            }
        }
        self.duplicate_groups
            .sort_by_key(|g| std::cmp::Reverse(g.space_savings()));

        Ok(self.scan_stats.clone())
    }

    /// Recursively collect regular files grouped by size.
    fn collect_files_by_size(
        &mut self,
        dir: &Path,
        files_by_size: &mut BTreeMap<u64, Vec<FileMetadata>>,
    ) -> Result<(), DuplicateError> {
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Ok(()),
            Err(e) => return Err(DuplicateError::IoError(format!("{}: {e}", dir.display()))),
        };
        self.scan_stats.directories_scanned += 1;
        for entry in entries.flatten() {
            let path = entry.path();
            let ft = match entry.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if ft.is_dir() {
                if Self::SKIP_DIRS.contains(&path.to_string_lossy().as_ref()) {
                    continue;
                }
                // Don't follow symlinked dirs (file_type doesn't follow).
                self.collect_files_by_size(&path, files_by_size)?;
            } else if ft.is_file() {
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                if size >= self.min_file_size {
                    self.scan_stats.files_scanned += 1;
                    files_by_size
                        .entry(size)
                        .or_default()
                        .push(FileMetadata::new(path.display().to_string(), size));
                }
            }
        }
        Ok(())
    }

    /// Get duplicate groups
    pub fn duplicate_groups(&self) -> &[DuplicateGroup] {
        &self.duplicate_groups
    }

    /// Get scan statistics
    pub fn stats(&self) -> &ScanStats {
        &self.scan_stats
    }

    /// Get total potential space savings
    pub fn total_savings(&self) -> u64 {
        self.scan_stats.potential_savings
    }
}

impl Default for DuplicateFinder {
    fn default() -> Self {
        Self::new(Box::new(Sha256Algorithm))
    }
}

/// Duplicate file errors
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DuplicateError {
    PathNotFound(String),
    IoError(String),
    PermissionDenied(String),
    HashError(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_file(dir: &Path, name: &str, contents: &[u8]) -> std::path::PathBuf {
        let p = dir.join(name);
        fs::write(&p, contents).unwrap();
        p
    }

    #[test]
    fn test_sha256_known_vector() {
        // FIPS 180-4 example: SHA256("") = e3b0c442...
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_file_metadata() {
        let metadata = FileMetadata::new("/test/file.txt".to_string(), 1024);
        assert_eq!(metadata.size, 1024);
        assert!(metadata.hash.is_none());
    }

    #[test]
    fn test_duplicate_group() {
        let mut group = DuplicateGroup::new("hash123".to_string());
        group.add_file(FileMetadata::new("/file1.txt".to_string(), 1024));
        group.add_file(FileMetadata::new("/file2.txt".to_string(), 1024));
        assert!(group.is_duplicate());
        assert_eq!(group.space_savings(), 1024);
    }

    #[test]
    fn test_duplicate_finder_creation() {
        let finder = DuplicateFinder::new(Box::new(Sha256Algorithm)).with_min_size(2048);
        assert_eq!(finder.min_file_size, 2048);
    }

    #[test]
    fn test_scan_finds_real_duplicates() {
        // Arrange: temp dir with two identical files and one unique file
        let dir = std::env::temp_dir().join(format!("sigmaos-dup-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let payload = vec![b'x'; 2048];
        write_file(&dir, "a.bin", &payload);
        write_file(&dir, "b.bin", &payload);
        write_file(&dir, "c.bin", b"different content, also long enough");
        write_file(&dir, "tiny.txt", b"x"); // below min size

        // Act
        let mut finder = DuplicateFinder::default();
        let stats = finder.scan_directory(&dir).unwrap();

        // Assert
        assert_eq!(stats.duplicates_found, 1);
        assert_eq!(finder.duplicate_groups().len(), 1);
        let group = &finder.duplicate_groups()[0];
        assert_eq!(group.files.len(), 2);
        assert_eq!(group.space_savings(), 2048);
        assert!(stats.potential_savings >= 2048);

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_scan_missing_path() {
        let mut finder = DuplicateFinder::default();
        assert!(finder
            .scan_directory(Path::new("/nonexistent-sigmaos-path"))
            .is_err());
    }
}
