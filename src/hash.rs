//! Cryptographic hashing primitives.
//!
//! Provides BLAKE3 (primary) and SHA-256 (compatibility) hashing for
//! infrastructure layer content. BLAKE3 is used for all internal composition;
//! SHA-256 is available for interop with OCI manifests and Nix store paths.

use serde::{Deserialize, Serialize};
#[cfg(feature = "full")]
use sha2::{Digest as Sha2Digest, Sha256};
use std::fmt;
use std::str::FromStr;

/// A BLAKE3 hash value (32 bytes).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Blake3Hash(#[serde(with = "hex_bytes")] pub [u8; 32]);

#[cfg(any(feature = "full", feature = "heartbeat"))]
impl schemars::JsonSchema for Blake3Hash {
    fn schema_name() -> String {
        "Blake3Hash".to_string()
    }

    fn json_schema(_gen: &mut schemars::r#gen::SchemaGenerator) -> schemars::schema::Schema {
        schemars::schema::Schema::Object(schemars::schema::SchemaObject {
            instance_type: Some(schemars::schema::InstanceType::String.into()),
            format: Some("blake3-hash".to_string()),
            ..Default::default()
        })
    }
}

impl AsRef<[u8]> for Blake3Hash {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl FromStr for Blake3Hash {
    type Err = const_hex::FromHexError;

    /// Parse from a hex string or a `blake3:`-prefixed hex string.
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let hex_str = s.strip_prefix("blake3:").unwrap_or(s);
        Self::from_hex(hex_str)
    }
}

impl Blake3Hash {
    /// Compute BLAKE3 hash of arbitrary bytes.
    #[inline]
    #[must_use]
    pub fn digest(data: &[u8]) -> Self {
        let hash = blake3::hash(data);
        Self(*hash.as_bytes())
    }

    /// Compute BLAKE3 hash by concatenating two hashes (for Merkle nodes).
    #[inline]
    #[must_use]
    pub fn combine(left: &Blake3Hash, right: &Blake3Hash) -> Self {
        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(&left.0);
        combined[32..].copy_from_slice(&right.0);
        Self::digest(&combined)
    }

    /// Create from hex string.
    ///
    /// Returns an error if the hex string is invalid or doesn't decode to exactly 32 bytes.
    pub fn from_hex(s: &str) -> Result<Self, const_hex::FromHexError> {
        let bytes = const_hex::decode(s)?;
        if bytes.len() != 32 {
            return Err(const_hex::FromHexError::InvalidStringLength);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    /// Return hex-encoded string.
    #[inline]
    #[must_use]
    pub fn to_hex(&self) -> String {
        const_hex::encode(self.0)
    }

    /// Return prefixed string (e.g., "blake3:abc123...").
    #[inline]
    #[must_use]
    pub fn to_prefixed(&self) -> String {
        format!("blake3:{}", self.to_hex())
    }

    /// Parse from prefixed string.
    #[inline]
    pub fn from_prefixed(s: &str) -> Result<Self, const_hex::FromHexError> {
        let hex_str = s.strip_prefix("blake3:").unwrap_or(s);
        Self::from_hex(hex_str)
    }

    /// The `b3:<lowercase hex>` form blue and the receipt contract write.
    #[inline]
    #[must_use]
    pub fn to_b3(&self) -> String {
        format!("b3:{}", self.to_hex())
    }

    #[cfg(feature = "full")]
    /// Parse the strict `b3:<64 lowercase hex>` form; anything else is refused.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::TameshiError::InvalidInput`] naming the input
    /// when the prefix, the length or a digit is wrong.
    pub fn from_b3(s: &str) -> crate::error::Result<Self> {
        let refuse = || {
            crate::error::TameshiError::InvalidInput(format!(
                "not a b3 hash (want b3:<64 lowercase hex>): {s:?}"
            ))
        };
        let hex = s.strip_prefix("b3:").ok_or_else(refuse)?;
        if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(refuse());
        }
        Self::from_hex(hex).map_err(|_| refuse())
    }

    /// BLAKE3 over [`length_prefixed`] fields: no two field tuples share an encoding.
    #[must_use]
    pub fn digest_fields(fields: &[&[u8]]) -> Self {
        Self::digest(&length_prefixed(fields))
    }
}

full! {
/// Compare a BLAKE3 keyed hash with a tag in constant time.
#[must_use]
pub(crate) fn keyed_mac_matches(key: &[u8; 32], message: &[u8], tag: &[u8]) -> bool {
    blake3::keyed_hash(key, message) == *tag
}
}

/// Encode each field as a u32 big-endian byte length followed by its bytes.
///
/// The encoding is injective over field tuples, so `("AB","C")` and
/// `("A","BC")` never encode alike.
///
/// # Panics
///
/// Panics when a field is longer than `u32::MAX` bytes.
#[must_use]
pub fn length_prefixed(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(fields.iter().map(|f| 4 + f.len()).sum());
    for field in fields {
        let len = u32::try_from(field.len()).expect("field longer than u32::MAX bytes");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

full! {
const TREE_DOMAIN: &str = "tameshi tree v1";

/// Hash a file or a directory tree.
///
/// A regular file hashes to the plain BLAKE3 of its bytes, as `b3sum` prints
/// it. A directory hashes under the `tameshi tree v1` derive-key domain over
/// its entries sorted by name, each entry length-prefixed as name, kind
/// (`f` file, `x` executable file, `l` symlink, `d` directory) and the child's
/// hash (a symlink's child is its target text), so no file and no directory
/// share a hash.
///
/// # Errors
///
/// Returns an I/O error when a path cannot be read, or
/// [`crate::error::TameshiError::InvalidInput`] for a special file.
pub fn blake3_tree(path: &std::path::Path) -> crate::error::Result<Blake3Hash> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.is_file() {
        return blake3_file(path);
    }
    if !meta.is_dir() {
        return Err(crate::error::TameshiError::InvalidInput(format!(
            "not a file or directory: {}",
            path.display()
        )));
    }
    let mut names: Vec<std::ffi::OsString> = std::fs::read_dir(path)?
        .map(|entry| entry.map(|e| e.file_name()))
        .collect::<std::io::Result<_>>()?;
    names.sort_by(|a, b| a.as_encoded_bytes().cmp(b.as_encoded_bytes()));
    let mut hasher = blake3::Hasher::new_derive_key(TREE_DOMAIN);
    for name in names {
        let child = path.join(&name);
        let meta = std::fs::symlink_metadata(&child)?;
        let (kind, content): (&[u8], Vec<u8>) = if meta.file_type().is_symlink() {
            let target = std::fs::read_link(&child)?;
            (b"l", target.as_os_str().as_encoded_bytes().to_vec())
        } else if meta.is_dir() {
            (b"d", blake3_tree(&child)?.0.to_vec())
        } else if meta.is_file() {
            (
                if is_executable(&meta) { b"x" } else { b"f" },
                blake3_file(&child)?.0.to_vec(),
            )
        } else {
            return Err(crate::error::TameshiError::InvalidInput(format!(
                "not a file or directory: {}",
                child.display()
            )));
        };
        hasher.update(&length_prefixed(&[name.as_encoded_bytes(), kind, &content]));
    }
    Ok(Blake3Hash(hasher.finalize().into()))
}

#[cfg(unix)]
fn is_executable(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_meta: &std::fs::Metadata) -> bool {
    false
}
}

impl fmt::Debug for Blake3Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Blake3({})", &self.to_hex()[..16])
    }
}

impl fmt::Display for Blake3Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl From<Blake3Hash> for String {
    fn from(hash: Blake3Hash) -> Self {
        hash.to_hex()
    }
}

impl From<&Blake3Hash> for String {
    fn from(hash: &Blake3Hash) -> Self {
        hash.to_hex()
    }
}

impl From<Blake3Hash> for [u8; 32] {
    fn from(hash: Blake3Hash) -> [u8; 32] {
        hash.0
    }
}

impl From<[u8; 32]> for Blake3Hash {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl<'a> TryFrom<&'a str> for Blake3Hash {
    type Error = const_hex::FromHexError;

    /// Parse from a hex string or a `blake3:`-prefixed hex string.
    fn try_from(s: &'a str) -> std::result::Result<Self, Self::Error> {
        let hex_str = s.strip_prefix("blake3:").unwrap_or(s);
        Self::from_hex(hex_str)
    }
}

full! {
/// A SHA-256 hash value (32 bytes).
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Sha256Hash(#[serde(with = "hex_bytes")] pub [u8; 32]);

impl AsRef<[u8]> for Sha256Hash {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl FromStr for Sha256Hash {
    type Err = const_hex::FromHexError;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let hex_str = s.strip_prefix("sha256:").unwrap_or(s);
        Self::from_hex(hex_str)
    }
}

impl Sha256Hash {
    /// Compute SHA-256 hash of arbitrary bytes.
    #[inline]
    #[must_use]
    pub fn digest(data: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(data);
        let result = hasher.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&result);
        Self(arr)
    }

    /// Create from hex string.
    ///
    /// Returns an error if the hex string is invalid or doesn't decode to exactly 32 bytes.
    pub fn from_hex(s: &str) -> Result<Self, const_hex::FromHexError> {
        let bytes = const_hex::decode(s)?;
        if bytes.len() != 32 {
            return Err(const_hex::FromHexError::InvalidStringLength);
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    /// Return hex-encoded string.
    #[inline]
    #[must_use]
    pub fn to_hex(&self) -> String {
        const_hex::encode(self.0)
    }
}

impl fmt::Debug for Sha256Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SHA256({})", &self.to_hex()[..16])
    }
}

impl fmt::Display for Sha256Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}
}

/// Hash arbitrary bytes with BLAKE3 and return hex string.
#[inline]
#[must_use]
pub fn blake3_hex(data: &[u8]) -> String {
    Blake3Hash::digest(data).to_hex()
}

full! {
/// Hash a file's contents with BLAKE3 using streaming 64KB buffers.
///
/// This avoids loading the entire file into memory, making it suitable
/// for large files (store paths, OCI layers, etc.).
pub fn blake3_file(path: &std::path::Path) -> crate::error::Result<Blake3Hash> {
    use std::io::Read;

    let file = std::fs::File::open(path)?;
    let mut reader = std::io::BufReader::with_capacity(65536, file);
    let mut hasher = blake3::Hasher::new();
    let mut buffer = [0u8; 65536];
    loop {
        let bytes_read = reader.read(&mut buffer)?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }
    Ok(Blake3Hash(hasher.finalize().into()))
}

/// Hash a file's contents with BLAKE3 asynchronously.
///
/// Reads the file via tokio and hashes its contents. For very large files,
/// prefer [`blake3_file`] which uses streaming buffers.
pub async fn blake3_file_async(path: &std::path::Path) -> crate::error::Result<Blake3Hash> {
    use tokio::io::AsyncReadExt;
    let file = tokio::fs::File::open(path).await?;
    let mut reader = tokio::io::BufReader::with_capacity(65536, file);
    let mut hasher = blake3::Hasher::new();
    let mut buffer = [0u8; 65536];
    loop {
        let bytes_read = reader.read(&mut buffer).await?;
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buffer[..bytes_read]);
    }
    Ok(Blake3Hash(hasher.finalize().into()))
}
}

/// Hash a string with BLAKE3.
#[inline]
#[must_use]
pub fn blake3_str(s: &str) -> Blake3Hash {
    Blake3Hash::digest(s.as_bytes())
}

full! {
/// Generic hasher trait for attestation hashing.
///
/// Enables consumers to use different hash algorithms while maintaining
/// a uniform interface. `Blake3Hasher` is the default implementation.
pub trait AttestationHasher: Send + Sync + Clone {
    /// The output type of the hash function.
    type Output: AsRef<[u8]> + Clone + Eq + std::fmt::Debug + Send + Sync;

    /// Hash arbitrary bytes.
    fn hash(data: &[u8]) -> Self::Output;

    /// Hash a file's contents using streaming buffers.
    fn hash_file(path: &std::path::Path) -> crate::error::Result<Self::Output>;

    /// Combine two hash outputs (for Merkle node construction).
    fn combine(a: &Self::Output, b: &Self::Output) -> Self::Output;

    /// Encode a hash output as a hex string.
    fn to_hex(output: &Self::Output) -> String;

    /// Decode a hex string into a hash output.
    fn from_hex(hex: &str) -> crate::error::Result<Self::Output>;
}

/// Blake3 implementation of `AttestationHasher`.
#[derive(Clone, Debug)]
pub struct Blake3Hasher;

impl AttestationHasher for Blake3Hasher {
    type Output = Blake3Hash;

    fn hash(data: &[u8]) -> Blake3Hash {
        Blake3Hash::digest(data)
    }

    fn hash_file(path: &std::path::Path) -> crate::error::Result<Blake3Hash> {
        blake3_file(path)
    }

    fn combine(a: &Blake3Hash, b: &Blake3Hash) -> Blake3Hash {
        Blake3Hash::combine(a, b)
    }

    fn to_hex(output: &Blake3Hash) -> String {
        output.to_hex()
    }

    fn from_hex(hex: &str) -> crate::error::Result<Blake3Hash> {
        Blake3Hash::from_hex(hex)
            .map_err(|e| crate::error::TameshiError::InvalidInput(format!("invalid hex: {e}")))
    }
}

/// SHA-256 implementation of `AttestationHasher` for FIPS 140-3 compliance.
///
/// Provides a trait-based SHA-256 hasher that can be used as a drop-in
/// alternative to `Blake3Hasher` where FIPS-validated algorithms are required.
#[derive(Clone, Debug)]
pub struct Sha256Hasher;

impl AttestationHasher for Sha256Hasher {
    type Output = Sha256Hash;

    fn hash(data: &[u8]) -> Sha256Hash {
        Sha256Hash::digest(data)
    }

    fn hash_file(path: &std::path::Path) -> crate::error::Result<Sha256Hash> {
        use std::io::Read;

        let file = std::fs::File::open(path)?;
        let mut reader = std::io::BufReader::with_capacity(65536, file);
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 65536];
        loop {
            let bytes_read = reader.read(&mut buffer)?;
            if bytes_read == 0 {
                break;
            }
            hasher.update(&buffer[..bytes_read]);
        }
        let result = hasher.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&result);
        Ok(Sha256Hash(arr))
    }

    fn combine(a: &Sha256Hash, b: &Sha256Hash) -> Sha256Hash {
        let mut hasher = Sha256::new();
        hasher.update(&a.0);
        hasher.update(&b.0);
        let result = hasher.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&result);
        Sha256Hash(arr)
    }

    fn to_hex(output: &Sha256Hash) -> String {
        output.to_hex()
    }

    fn from_hex(hex: &str) -> crate::error::Result<Sha256Hash> {
        Sha256Hash::from_hex(hex)
            .map_err(|e| crate::error::TameshiError::InvalidInput(format!("invalid hex: {e}")))
    }
}
}

/// Serde helper for [u8; 32] as hex.
mod hex_bytes {
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&const_hex::encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let bytes = const_hex::decode(&s).map_err(serde::de::Error::custom)?;
        let mut arr = [0u8; 32];
        if bytes.len() != 32 {
            return Err(serde::de::Error::custom(format!(
                "expected 32 bytes, got {}",
                bytes.len()
            )));
        }
        arr.copy_from_slice(&bytes);
        Ok(arr)
    }
}

#[cfg(all(test, feature = "full"))]
mod tests {
    use super::*;

    #[test]
    fn blake3_deterministic() {
        let h1 = Blake3Hash::digest(b"hello world");
        let h2 = Blake3Hash::digest(b"hello world");
        assert_eq!(h1, h2);
    }

    #[test]
    fn blake3_different_inputs() {
        let h1 = Blake3Hash::digest(b"hello");
        let h2 = Blake3Hash::digest(b"world");
        assert_ne!(h1, h2);
    }

    #[test]
    fn blake3_combine_deterministic() {
        let a = Blake3Hash::digest(b"a");
        let b = Blake3Hash::digest(b"b");
        let c1 = Blake3Hash::combine(&a, &b);
        let c2 = Blake3Hash::combine(&a, &b);
        assert_eq!(c1, c2);
    }

    #[test]
    fn blake3_combine_order_matters() {
        let a = Blake3Hash::digest(b"a");
        let b = Blake3Hash::digest(b"b");
        let ab = Blake3Hash::combine(&a, &b);
        let ba = Blake3Hash::combine(&b, &a);
        assert_ne!(ab, ba);
    }

    #[test]
    fn hex_roundtrip() {
        let h = Blake3Hash::digest(b"test");
        let hex = h.to_hex();
        let h2 = Blake3Hash::from_hex(&hex).unwrap();
        assert_eq!(h, h2);
    }

    #[test]
    fn prefixed_roundtrip() {
        let h = Blake3Hash::digest(b"test");
        let prefixed = h.to_prefixed();
        assert!(prefixed.starts_with("blake3:"));
        let h2 = Blake3Hash::from_prefixed(&prefixed).unwrap();
        assert_eq!(h, h2);
    }

    #[test]
    fn sha256_deterministic() {
        let h1 = Sha256Hash::digest(b"hello world");
        let h2 = Sha256Hash::digest(b"hello world");
        assert_eq!(h1, h2);
    }

    #[test]
    fn serde_roundtrip() {
        let h = Blake3Hash::digest(b"serde test");
        let json = serde_json::to_string(&h).unwrap();
        let h2: Blake3Hash = serde_json::from_str(&json).unwrap();
        assert_eq!(h, h2);
    }

    #[test]
    fn attestation_hasher_blake3_consistency() {
        let data = b"attestation hasher test";
        let direct = Blake3Hash::digest(data);
        let via_trait = Blake3Hasher::hash(data);
        assert_eq!(direct, via_trait);
    }

    #[test]
    fn attestation_hasher_combine() {
        let a = Blake3Hash::digest(b"a");
        let b = Blake3Hash::digest(b"b");
        let direct = Blake3Hash::combine(&a, &b);
        let via_trait = Blake3Hasher::combine(&a, &b);
        assert_eq!(direct, via_trait);
    }

    #[test]
    fn const_hex_encode_decode() {
        let original = [
            0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
            0x09, 0x0a, 0x0b, 0x0c,
        ];
        let encoded = const_hex::encode(original);
        let decoded = const_hex::decode(&encoded).unwrap();
        assert_eq!(&original[..], &decoded[..]);
    }

    #[test]
    fn attestation_hasher_hex_roundtrip() {
        let h = Blake3Hasher::hash(b"roundtrip");
        let hex_str = Blake3Hasher::to_hex(&h);
        let h2 = Blake3Hasher::from_hex(&hex_str).unwrap();
        assert_eq!(h, h2);
    }

    #[test]
    fn attestation_hasher_file() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("test.bin");
        std::fs::write(&file_path, b"file content for hasher trait").unwrap();
        let direct = blake3_file(&file_path).unwrap();
        let via_trait = Blake3Hasher::hash_file(&file_path).unwrap();
        assert_eq!(direct, via_trait);
    }

    #[test]
    fn blake3_from_string_conversion() {
        let h = Blake3Hash::digest(b"test");
        let s: String = h.clone().into();
        let h2 = Blake3Hash::from_hex(&s).unwrap();
        assert_eq!(h, h2);
    }

    #[test]
    fn blake3_from_ref_conversion() {
        let h = Blake3Hash::digest(b"ref-test");
        let s: String = (&h).into();
        assert_eq!(s, h.to_hex());
    }

    #[test]
    fn blake3_from_str_parse() {
        let h = Blake3Hash::digest(b"parse-test");
        let hex = h.to_hex();
        let parsed: Blake3Hash = hex.parse().unwrap();
        assert_eq!(h, parsed);
    }

    #[test]
    fn blake3_from_str_with_prefix() {
        let h = Blake3Hash::digest(b"prefixed-parse");
        let prefixed = h.to_prefixed();
        let parsed: Blake3Hash = prefixed.parse().unwrap();
        assert_eq!(h, parsed);
    }

    #[test]
    fn blake3_invalid_hex_errors() {
        let result = Blake3Hash::from_hex("not-valid-hex");
        assert!(result.is_err());
    }

    #[test]
    fn blake3_wrong_length_hex_errors() {
        let result = Blake3Hash::from_hex("abcd");
        assert!(result.is_err());
    }

    #[test]
    fn sha256_hex_roundtrip() {
        let h = Sha256Hash::digest(b"sha256 roundtrip");
        let hex = h.to_hex();
        let h2 = Sha256Hash::from_hex(&hex).unwrap();
        assert_eq!(h, h2);
    }

    #[test]
    fn sha256_from_str_parse() {
        let h = Sha256Hash::digest(b"sha256 parse");
        let hex = h.to_hex();
        let parsed: Sha256Hash = hex.parse().unwrap();
        assert_eq!(h, parsed);
    }

    #[test]
    fn sha256_from_str_with_prefix() {
        let h = Sha256Hash::digest(b"sha256 prefix");
        let prefixed = format!("sha256:{}", h.to_hex());
        let parsed: Sha256Hash = prefixed.parse().unwrap();
        assert_eq!(h, parsed);
    }

    #[test]
    fn blake3_empty_input() {
        let h = Blake3Hash::digest(b"");
        assert_ne!(h, Blake3Hash([0u8; 32]));
    }

    #[test]
    fn blake3_large_input() {
        let data = vec![0xABu8; 1_000_000];
        let h1 = Blake3Hash::digest(&data);
        let h2 = Blake3Hash::digest(&data);
        assert_eq!(h1, h2);
    }

    #[test]
    fn blake3_unicode_input() {
        let h = blake3_str("Hello, \u{4e16}\u{754c}!"); // "Hello, 世界!"
        assert_ne!(h, Blake3Hash::digest(b""));
    }

    #[test]
    fn blake3_file_nonexistent() {
        let result = blake3_file(std::path::Path::new("/nonexistent/path/file.bin"));
        assert!(result.is_err());
    }

    #[test]
    fn attestation_hasher_from_hex_invalid() {
        let result = Blake3Hasher::from_hex("zzz-invalid");
        assert!(result.is_err());
    }

    #[test]
    fn sha256_serde_roundtrip() {
        let h = Sha256Hash::digest(b"sha256 serde");
        let json = serde_json::to_string(&h).unwrap();
        let h2: Sha256Hash = serde_json::from_str(&json).unwrap();
        assert_eq!(h, h2);
    }

    #[test]
    fn blake3_display_and_debug() {
        let h = Blake3Hash::digest(b"display");
        let display = format!("{h}");
        let debug = format!("{h:?}");
        assert_eq!(display.len(), 64); // 32 bytes * 2 hex chars
        assert!(debug.starts_with("Blake3("));
    }

    #[test]
    fn sha256_display_and_debug() {
        let h = Sha256Hash::digest(b"display");
        let display = format!("{h}");
        let debug = format!("{h:?}");
        assert_eq!(display.len(), 64);
        assert!(debug.starts_with("SHA256("));
    }

    #[test]
    fn blake3_as_ref() {
        let h = Blake3Hash::digest(b"asref");
        let bytes: &[u8] = h.as_ref();
        assert_eq!(bytes.len(), 32);
    }

    #[test]
    fn blake3_hash_impl() {
        use std::collections::HashSet;
        let h1 = Blake3Hash::digest(b"a");
        let h2 = Blake3Hash::digest(b"b");
        let h3 = Blake3Hash::digest(b"a");
        let mut set = HashSet::new();
        set.insert(h1.clone());
        set.insert(h2);
        set.insert(h3);
        assert_eq!(set.len(), 2); // h1 and h3 are the same
    }

    // -- Property-based edge case tests --

    #[test]
    fn blake3_combine_not_commutative() {
        // Verify for many pairs that combine(a,b) != combine(b,a)
        for i in 0u8..50 {
            let a = Blake3Hash::digest(&[i]);
            let b = Blake3Hash::digest(&[i + 100]);
            let ab = Blake3Hash::combine(&a, &b);
            let ba = Blake3Hash::combine(&b, &a);
            assert_ne!(ab, ba, "combine must not be commutative for input {i}");
        }
    }

    #[test]
    fn blake3_empty_input_produces_defined_sentinel() {
        let h = Blake3Hash::digest(b"");
        // Empty input should produce a well-defined, non-zero hash
        assert_ne!(h, Blake3Hash([0u8; 32]));
        // Should be deterministic
        assert_eq!(h, Blake3Hash::digest(b""));
    }

    #[test]
    fn blake3_single_byte_inputs_all_distinct() {
        let mut hashes = std::collections::HashSet::new();
        for byte in 0u8..=255 {
            hashes.insert(Blake3Hash::digest(&[byte]));
        }
        assert_eq!(
            hashes.len(),
            256,
            "Every single-byte input must produce a unique hash"
        );
    }

    #[test]
    fn blake3_large_input_1000_items_no_panic() {
        let items: Vec<Vec<u8>> = (0..1000)
            .map(|i| format!("item-{i}").into_bytes())
            .collect();
        let mut combined = Vec::new();
        for item in &items {
            let h = Blake3Hash::digest(item);
            combined.extend_from_slice(&h.0);
        }
        let final_hash = Blake3Hash::digest(&combined);
        let final_hash2 = Blake3Hash::digest(&combined);
        assert_eq!(
            final_hash, final_hash2,
            "Large composite must be deterministic"
        );
    }

    #[test]
    fn blake3_from_into_u8_32_roundtrip() {
        let h = Blake3Hash::digest(b"roundtrip-test");
        let bytes: [u8; 32] = h.clone().into();
        let h2: Blake3Hash = bytes.into();
        assert_eq!(h, h2);
    }

    #[test]
    fn blake3_try_from_str_valid() {
        let h = Blake3Hash::digest(b"try_from test");
        let hex = h.to_hex();
        let parsed: Blake3Hash = hex.as_str().try_into().unwrap();
        assert_eq!(h, parsed);
    }

    #[test]
    fn blake3_try_from_str_with_prefix() {
        let h = Blake3Hash::digest(b"try_from prefix");
        let prefixed = h.to_prefixed();
        let parsed: Blake3Hash = prefixed.as_str().try_into().unwrap();
        assert_eq!(h, parsed);
    }

    #[test]
    fn blake3_try_from_str_invalid() {
        let result: std::result::Result<Blake3Hash, _> = "zzz-invalid".try_into();
        assert!(result.is_err());
    }

    #[test]
    fn blake3_combine_idempotent_with_self() {
        let a = Blake3Hash::digest(b"self-combine");
        let aa = Blake3Hash::combine(&a, &a);
        // combine(a,a) should be a valid, deterministic hash but not equal to a
        assert_ne!(aa, a, "combine(a,a) should differ from a");
        let aa2 = Blake3Hash::combine(&a, &a);
        assert_eq!(aa, aa2, "combine(a,a) should be deterministic");
    }

    #[test]
    fn blake3_file_async_roundtrip() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let file_path = dir.path().join("async-test.bin");
            tokio::fs::write(&file_path, b"async file content")
                .await
                .unwrap();
            let h1 = blake3_file_async(&file_path).await.unwrap();
            let h2 = blake3_file(&file_path).unwrap();
            assert_eq!(h1, h2, "Async and sync file hashing must agree");
        });
    }

    #[test]
    fn blake3_from_hex_uppercase() {
        let h = Blake3Hash::digest(b"case-test");
        let hex_lower = h.to_hex();
        let hex_upper = hex_lower.to_uppercase();
        // const_hex::decode handles uppercase hex
        let parsed = Blake3Hash::from_hex(&hex_upper);
        assert!(parsed.is_ok(), "Uppercase hex should parse successfully");
        assert_eq!(h, parsed.unwrap());
    }

    #[test]
    fn blake3_from_hex_mixed_case() {
        let h = Blake3Hash::digest(b"mixed-case");
        let hex = h.to_hex();
        // Alternate upper/lower chars
        let mixed: String = hex
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 2 == 0 {
                    c.to_uppercase().next().unwrap()
                } else {
                    c
                }
            })
            .collect();
        let parsed = Blake3Hash::from_hex(&mixed);
        assert!(parsed.is_ok(), "Mixed-case hex should parse successfully");
        assert_eq!(h, parsed.unwrap());
    }

    #[test]
    fn blake3_combine_not_commutative_documented() {
        // combine() is NOT commutative: combine(a,b) != combine(b,a).
        // This is by design -- Merkle node ordering matters for
        // deterministic tree construction.
        let a = Blake3Hash::digest(b"left");
        let b = Blake3Hash::digest(b"right");
        let ab = Blake3Hash::combine(&a, &b);
        let ba = Blake3Hash::combine(&b, &a);
        assert_ne!(ab, ba, "combine() must not be commutative");
    }

    #[test]
    fn sha256_from_hex_uppercase() {
        let h = Sha256Hash::digest(b"sha256-upper");
        let hex_upper = h.to_hex().to_uppercase();
        let parsed = Sha256Hash::from_hex(&hex_upper);
        assert!(parsed.is_ok());
        assert_eq!(h, parsed.unwrap());
    }

    #[test]
    fn blake3_from_hex_empty_string() {
        let result = Blake3Hash::from_hex("");
        assert!(result.is_err(), "Empty string should fail to parse as hex");
    }

    #[test]
    fn blake3_from_prefixed_without_prefix() {
        // from_prefixed should also accept bare hex (no "blake3:" prefix)
        let h = Blake3Hash::digest(b"bare-hex");
        let hex = h.to_hex();
        let parsed = Blake3Hash::from_prefixed(&hex).unwrap();
        assert_eq!(h, parsed);
    }

    #[test]
    fn sha256_wrong_length_hex_errors() {
        let result = Sha256Hash::from_hex("abcd");
        assert!(result.is_err());
    }

    // -- Sha256Hasher trait tests --

    #[test]
    fn sha256_hasher_consistency() {
        let data = b"sha256 hasher test";
        let direct = Sha256Hash::digest(data);
        let via_trait = Sha256Hasher::hash(data);
        assert_eq!(direct, via_trait);
    }

    #[test]
    fn sha256_hasher_combine() {
        let a = Sha256Hash::digest(b"a");
        let b = Sha256Hash::digest(b"b");
        let combined = Sha256Hasher::combine(&a, &b);
        let combined2 = Sha256Hasher::combine(&a, &b);
        assert_eq!(combined, combined2);
    }

    #[test]
    fn sha256_hasher_hex_roundtrip() {
        let h = Sha256Hasher::hash(b"roundtrip");
        let hex = Sha256Hasher::to_hex(&h);
        let h2 = Sha256Hasher::from_hex(&hex).unwrap();
        assert_eq!(h, h2);
    }

    #[test]
    fn sha256_hasher_combine_not_commutative() {
        let a = Sha256Hash::digest(b"a");
        let b = Sha256Hash::digest(b"b");
        let ab = Sha256Hasher::combine(&a, &b);
        let ba = Sha256Hasher::combine(&b, &a);
        assert_ne!(ab, ba, "SHA-256 combine must not be commutative");
    }

    #[test]
    fn sha256_hasher_file() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("sha256-test.bin");
        std::fs::write(&file_path, b"sha256 file content for hasher trait").unwrap();
        let direct = Sha256Hash::digest(b"sha256 file content for hasher trait");
        let via_trait = Sha256Hasher::hash_file(&file_path).unwrap();
        assert_eq!(direct, via_trait);
    }

    #[test]
    fn sha256_hasher_from_hex_invalid() {
        let result = Sha256Hasher::from_hex("zzz-invalid");
        assert!(result.is_err());
    }

    #[test]
    fn b3_form_round_trips() {
        let h = Blake3Hash::digest(b"b3 form");
        let text = h.to_b3();
        assert!(text.starts_with("b3:"));
        assert_eq!(Blake3Hash::from_b3(&text).unwrap(), h);
    }

    #[test]
    fn b3_form_refuses_every_other_spelling() {
        let hex = Blake3Hash::digest(b"x").to_hex();
        for bad in [
            hex.clone(),
            format!("blake3:{hex}"),
            format!("b3:{}", hex.to_uppercase()),
            format!("b3:{}", &hex[..63]),
            format!("b3:{hex}0"),
            "b3:".to_string(),
            String::new(),
        ] {
            assert!(Blake3Hash::from_b3(&bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn length_prefix_separates_field_boundaries() {
        assert_ne!(
            length_prefixed(&[b"AB", b"C"]),
            length_prefixed(&[b"A", b"BC"])
        );
        assert_ne!(
            Blake3Hash::digest_fields(&[b"AB", b"C"]),
            Blake3Hash::digest_fields(&[b"A", b"BC"])
        );
        assert_eq!(
            length_prefixed(&[b"", b"A"]),
            [0, 0, 0, 0, 0, 0, 0, 1, b'A']
        );
        assert_eq!(length_prefixed(&[]), Vec::<u8>::new());
    }

    #[test]
    fn tree_hash_of_a_file_is_its_plain_blake3() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"content").unwrap();
        assert_eq!(blake3_tree(&file).unwrap(), Blake3Hash::digest(b"content"));
    }

    #[test]
    fn tree_hash_tracks_names_contents_and_kinds() {
        let make = |name: &str, body: &[u8]| {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir(dir.path().join("sub")).unwrap();
            std::fs::write(dir.path().join("sub").join(name), body).unwrap();
            std::fs::write(dir.path().join("a"), b"a").unwrap();
            let h = blake3_tree(dir.path()).unwrap();
            (dir, h)
        };
        let (_d1, base) = make("x", b"1");
        let (_d2, same) = make("x", b"1");
        let (_d3, renamed) = make("y", b"1");
        let (_d4, edited) = make("x", b"2");
        assert_eq!(base, same);
        assert_ne!(base, renamed);
        assert_ne!(base, edited);
        let empty = tempfile::tempdir().unwrap();
        assert_ne!(blake3_tree(empty.path()).unwrap(), Blake3Hash::digest(b""));
    }

    #[cfg(unix)]
    #[test]
    fn tree_hash_tracks_the_executable_bit() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("run");
        std::fs::write(&file, b"#!").unwrap();
        let plain = blake3_tree(dir.path()).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_ne!(plain, blake3_tree(dir.path()).unwrap());
    }
}
