//! 有界 archive bundle 写出与读入（§14.4 / R344 / V6-PR-039）。
//!
//! Archive bundle 是 037 recovery-wrap + 038 recovery-chunks 的序列化容器。
//! 本模块的写出/读入只做有界 JSON 序列化/反序列化，不打开 AEAD（调用方用 037/038 API 打开），
//! 不做 PG/WAL 恢复、原子切换、staging coordinator 集成、RestoreAuthorized、A6 或 0031。
//!
//! V6-PR-040 另增 [`unpack_archive_bundle`]：按序解析并打开 wrap 与 chunk envelope，
//! 任何一步失败都返回分类故障，不泄露任何明文。

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

use openmybot_domain::audit::hash::Sha256Digest;
use openmybot_domain::backup::{
    BackupRecoveryBinding, BackupRecoveryChunkEnvelope, BackupRecoveryChunkStream,
    BackupRecoveryEnvelope, open_backup_recovery_wrap,
};
use openmybot_domain::vault::SecretBytes;

/// Archive bundle 有界配置。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveBundleBounds {
    max_total_bytes: usize,
    max_chunks: usize,
}

impl ArchiveBundleBounds {
    /// 产品默认：总 8MiB、最多 32 块。
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            max_total_bytes: 8 * 1024 * 1024,
            max_chunks: 32,
        }
    }

    /// 更紧的测试边界。
    #[must_use]
    pub fn try_new(max_total_bytes: usize, max_chunks: usize) -> Option<Self> {
        let standard = Self::standard();
        if max_total_bytes == 0
            || max_total_bytes > standard.max_total_bytes
            || max_chunks == 0
            || max_chunks > standard.max_chunks
        {
            return None;
        }
        Some(Self {
            max_total_bytes,
            max_chunks,
        })
    }
}

/// Archive bundle 失败分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveBundleFault {
    /// Schema 不匹配。
    SchemaInvalid,
    /// 总字节超限。
    TotalBytesExceeded,
    /// 块数超限。
    ChunkCountExceeded,
    /// Inventory digest 不符。
    InventoryDigestMismatch,
    /// JSON 解析失败。
    ParseFailed,
    /// I/O 写入失败。
    WriteFailed,
    /// I/O 读取失败。
    ReadFailed,
    /// Wrap envelope 缺失。
    WrapMissing,
    /// Chunk envelopes 为空。
    ChunksEmpty,
    /// Wrap envelope 解析失败。
    WrapParseFailed,
    /// Wrap envelope AEAD 打开失败。
    WrapOpenFailed,
    /// Chunk envelope 解析失败。
    ChunkParseFailed,
    /// Chunk envelope 序号不符或 AEAD 打开失败（含跨 bundle 绑定）。
    ChunkOpenFailed,
    /// Chunk 数量与预期不符。
    ChunkCountMismatch,
    /// Chunk 流装配失败（总长/完整性校验不通过）。
    ChunkAssemblyFailed,
}

const ARCHIVE_SCHEMA: &str = "openbot-backup-archive";
const ARCHIVE_SCHEMA_VERSION: u64 = 1;

/// Strict canonical JSON wire format.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WireArchiveBundle {
    schema: String,
    schema_version: u64,
    inventory_digest: String,
    wrap_envelope: String,
    chunk_envelopes: Vec<String>,
}

/// Borrowed write view with the exact field order of [`WireArchiveBundle`].
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BorrowedWireArchiveBundle<'a> {
    schema: &'a str,
    schema_version: u64,
    inventory_digest: &'a str,
    wrap_envelope: &'a str,
    chunk_envelopes: &'a [String],
}

/// Fixed-space sink used to count the exact serialized byte length before output I/O.
struct BoundedCountingWriter {
    limit: usize,
    written: usize,
    exceeded: bool,
}

impl BoundedCountingWriter {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            written: 0,
            exceeded: false,
        }
    }
}

impl Write for BoundedCountingWriter {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let Some(next) = self.written.checked_add(buffer.len()) else {
            self.exceeded = true;
            return Err(std::io::Error::other("archive bundle byte count overflow"));
        };
        if next > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::other("archive bundle byte limit exceeded"));
        }
        self.written = next;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// 读入结果：持有 digest + wrap column value + chunk column values。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveBundleContents {
    inventory_digest: Sha256Digest,
    wrap_envelope: String,
    chunk_envelopes: Vec<String>,
}

impl ArchiveBundleContents {
    /// Inventory digest。
    #[must_use]
    pub fn inventory_digest(&self) -> Sha256Digest {
        self.inventory_digest
    }

    /// Recovery wrap envelope column value (JSON string)。
    #[must_use]
    pub fn wrap_envelope(&self) -> &str {
        &self.wrap_envelope
    }

    /// Chunk envelope column values (JSON strings)。
    #[must_use]
    pub fn chunk_envelopes(&self) -> &[String] {
        &self.chunk_envelopes
    }
}

/// 将 inventory digest、recovery wrap envelope 和 chunk envelopes 写入 archive bundle。
///
/// 写入固定 schema `openbot-backup-archive` / version 1 的 JSON。
/// 总输出字节受 bounds 限制。
pub fn write_archive_bundle(
    inventory_digest: Sha256Digest,
    wrap_envelope: &str,
    chunk_envelopes: &[String],
    bounds: ArchiveBundleBounds,
    output: &mut dyn Write,
) -> Result<u64, ArchiveBundleFault> {
    if wrap_envelope.is_empty() {
        return Err(ArchiveBundleFault::WrapMissing);
    }
    if chunk_envelopes.is_empty() {
        return Err(ArchiveBundleFault::ChunksEmpty);
    }
    if chunk_envelopes.len() > bounds.max_chunks {
        return Err(ArchiveBundleFault::ChunkCountExceeded);
    }
    let inventory_digest = hex_encode(inventory_digest.as_bytes());
    let wire = BorrowedWireArchiveBundle {
        schema: ARCHIVE_SCHEMA,
        schema_version: ARCHIVE_SCHEMA_VERSION,
        inventory_digest: &inventory_digest,
        wrap_envelope,
        chunk_envelopes,
    };

    let mut counter = BoundedCountingWriter::new(bounds.max_total_bytes);
    if serde_json::to_writer(&mut counter, &wire).is_err() {
        return if counter.exceeded {
            Err(ArchiveBundleFault::TotalBytesExceeded)
        } else {
            Err(ArchiveBundleFault::WriteFailed)
        };
    }

    serde_json::to_writer(output, &wire).map_err(|_| ArchiveBundleFault::WriteFailed)?;
    u64::try_from(counter.written).map_err(|_| ArchiveBundleFault::WriteFailed)
}

/// 从 archive bundle 读入并校验 schema/version/inventory digest。
///
/// 返回 [`ArchiveBundleContents`] 持有 wrap 和 chunk envelope column values。
/// 调用方用 037/038 API 逐条打开 AEAD。
pub fn read_archive_bundle(
    input: &mut dyn Read,
    bounds: ArchiveBundleBounds,
    expected_digest: Sha256Digest,
) -> Result<ArchiveBundleContents, ArchiveBundleFault> {
    let mut buffer = Vec::new();
    let read_limit = u64::try_from(bounds.max_total_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let bytes_read = input
        .take(read_limit)
        .read_to_end(&mut buffer)
        .map_err(|_| ArchiveBundleFault::ReadFailed)?;
    if bytes_read > bounds.max_total_bytes {
        return Err(ArchiveBundleFault::TotalBytesExceeded);
    }
    let wire: WireArchiveBundle =
        serde_json::from_slice(&buffer).map_err(|_| ArchiveBundleFault::ParseFailed)?;
    if wire.schema != ARCHIVE_SCHEMA || wire.schema_version != ARCHIVE_SCHEMA_VERSION {
        return Err(ArchiveBundleFault::SchemaInvalid);
    }
    if wire.wrap_envelope.is_empty() {
        return Err(ArchiveBundleFault::WrapMissing);
    }
    if wire.chunk_envelopes.is_empty() {
        return Err(ArchiveBundleFault::ChunksEmpty);
    }
    if wire.chunk_envelopes.len() > bounds.max_chunks {
        return Err(ArchiveBundleFault::ChunkCountExceeded);
    }
    let digest_bytes =
        hex_decode(&wire.inventory_digest).map_err(|_| ArchiveBundleFault::ParseFailed)?;
    if digest_bytes.len() != 32 {
        return Err(ArchiveBundleFault::ParseFailed);
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&digest_bytes);
    let parsed_digest = Sha256Digest::from_bytes(arr);
    if parsed_digest != expected_digest {
        return Err(ArchiveBundleFault::InventoryDigestMismatch);
    }
    Ok(ArchiveBundleContents {
        inventory_digest: parsed_digest,
        wrap_envelope: wire.wrap_envelope,
        chunk_envelopes: wire.chunk_envelopes,
    })
}

/// 解包结果：wrap 明文与按序装配的 chunk 明文。
///
/// 两个字段均为 [`SecretBytes`]；仅在全部解析与 AEAD 校验成功后构造。
pub struct UnpackedArchiveBundle {
    wrap_plaintext: SecretBytes,
    chunks_plaintext: SecretBytes,
}

impl UnpackedArchiveBundle {
    /// Wrap 明文（恢复元数据）。
    #[must_use]
    pub fn wrap_plaintext(&self) -> &SecretBytes {
        &self.wrap_plaintext
    }

    /// 按序装配的 chunk 明文。
    #[must_use]
    pub fn chunks_plaintext(&self) -> &SecretBytes {
        &self.chunks_plaintext
    }
}

impl core::fmt::Debug for UnpackedArchiveBundle {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("UnpackedArchiveBundle(<redacted-plaintext>)")
    }
}

/// 解析并打开 archive bundle：按序校验 wrap 与全部 chunk envelope 后返回明文。
///
/// 步骤：校验 chunk 数量 → 用 `BackupRecoveryChunkStream::begin` 校验硬预算 →
/// 解析并认证 wrap → 按序逐块解析与 AEAD 打开 → 完整性收尾。
/// 任一步失败均返回分类故障，且不返回任何明文。
pub fn unpack_archive_bundle(
    contents: &ArchiveBundleContents,
    recovery_key: &SecretBytes,
    binding: &BackupRecoveryBinding,
    chunk_count: u32,
    total_bytes: u64,
) -> Result<UnpackedArchiveBundle, ArchiveBundleFault> {
    if usize::try_from(chunk_count).ok() != Some(contents.chunk_envelopes().len()) {
        return Err(ArchiveBundleFault::ChunkCountMismatch);
    }
    let mut stream = BackupRecoveryChunkStream::begin(
        binding.clone(),
        chunk_count,
        total_bytes,
        contents.inventory_digest(),
    )
    .map_err(|_| ArchiveBundleFault::ChunkAssemblyFailed)?;

    let wrap_envelope = BackupRecoveryEnvelope::parse(contents.wrap_envelope())
        .map_err(|_| ArchiveBundleFault::WrapParseFailed)?;
    let wrap_plaintext = open_backup_recovery_wrap(recovery_key, binding, &wrap_envelope)
        .map_err(|_| ArchiveBundleFault::WrapOpenFailed)?;

    for chunk in contents.chunk_envelopes() {
        let envelope = BackupRecoveryChunkEnvelope::parse(chunk)
            .map_err(|_| ArchiveBundleFault::ChunkParseFailed)?;
        stream
            .accept(recovery_key, &envelope)
            .map_err(|_| ArchiveBundleFault::ChunkOpenFailed)?;
    }
    let chunks_plaintext = stream
        .finish()
        .map_err(|_| ArchiveBundleFault::ChunkAssemblyFailed)?;
    Ok(UnpackedArchiveBundle {
        wrap_plaintext,
        chunks_plaintext,
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut value = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        value.push(char::from(HEX[usize::from(byte >> 4)]));
        value.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    value
}

fn hex_decode(value: &str) -> Result<Vec<u8>, ()> {
    if !value.len().is_multiple_of(2)
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(());
    }
    let mut decoded = Vec::with_capacity(value.len() / 2);
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = nibble(bytes[i]).map_err(|_| ())?;
        let lo = nibble(bytes[i + 1]).map_err(|_| ())?;
        decoded.push((hi << 4) | lo);
        i += 2;
    }
    Ok(decoded)
}

fn nibble(byte: u8) -> Result<u8, ()> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(()),
    }
}

#[cfg(test)]
mod bounds_tests;

#[cfg(test)]
mod recovery_limits_tests;

#[cfg(test)]
mod unpack_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest() -> Sha256Digest {
        Sha256Digest::of(b"test-inventory-data")
    }

    fn sample_wrap() -> String {
        r#"{"schema":"openbot-backup-recovery-wrap","schemaVersion":1,"nonce":"aabbccddeeff00112233aabb","ciphertext":"deadbeef0102030405060708091011121314151617181920"}"#.to_owned()
    }

    fn sample_chunks() -> Vec<String> {
        vec![
            r#"{"schema":"openbot-backup-recovery-chunk","schemaVersion":1,"sequence":0,"nonce":"112233445566778899aabbcc","ciphertext":"cafe0102030405060708091011121314151617181920"}"#.to_owned(),
            r#"{"schema":"openbot-backup-recovery-chunk","schemaVersion":1,"sequence":1,"nonce":"aabbccddeeff112233445566","ciphertext":"babe0102030405060708091011121314151617181920"}"#.to_owned(),
        ]
    }

    #[test]
    fn round_trip() {
        let digest = sample_digest();
        let wrap = sample_wrap();
        let chunks = sample_chunks();
        let bounds = ArchiveBundleBounds::standard();

        let mut buffer = Vec::new();
        let written = write_archive_bundle(digest, &wrap, &chunks, bounds, &mut buffer).unwrap();
        assert_eq!(written, buffer.len() as u64);
        assert!(written > 0);

        let contents = read_archive_bundle(&mut buffer.as_slice(), bounds, digest).unwrap();
        assert_eq!(contents.inventory_digest(), digest);
        assert_eq!(contents.wrap_envelope(), wrap);
        assert_eq!(contents.chunk_envelopes(), chunks.as_slice());
    }

    #[test]
    fn wrong_digest_rejected() {
        let digest = sample_digest();
        let wrong_digest = Sha256Digest::of(b"wrong-data");
        let bounds = ArchiveBundleBounds::standard();

        let mut buffer = Vec::new();
        write_archive_bundle(
            digest,
            &sample_wrap(),
            &sample_chunks(),
            bounds,
            &mut buffer,
        )
        .unwrap();

        let result = read_archive_bundle(&mut buffer.as_slice(), bounds, wrong_digest);
        assert_eq!(
            result.unwrap_err(),
            ArchiveBundleFault::InventoryDigestMismatch
        );
    }

    #[test]
    fn total_bytes_exceeded_on_write() {
        let bounds = ArchiveBundleBounds::try_new(10, 32).unwrap();
        let mut buffer = Vec::new();
        let result = write_archive_bundle(
            sample_digest(),
            &sample_wrap(),
            &sample_chunks(),
            bounds,
            &mut buffer,
        );
        assert_eq!(result.unwrap_err(), ArchiveBundleFault::TotalBytesExceeded);
    }

    #[test]
    fn total_bytes_exceeded_on_read() {
        let digest = sample_digest();
        let bounds_big = ArchiveBundleBounds::standard();
        let bounds_small = ArchiveBundleBounds::try_new(10, 32).unwrap();

        let mut buffer = Vec::new();
        write_archive_bundle(
            digest,
            &sample_wrap(),
            &sample_chunks(),
            bounds_big,
            &mut buffer,
        )
        .unwrap();

        let result = read_archive_bundle(&mut buffer.as_slice(), bounds_small, digest);
        assert_eq!(result.unwrap_err(), ArchiveBundleFault::TotalBytesExceeded);
    }

    #[test]
    fn chunk_count_exceeded() {
        let bounds = ArchiveBundleBounds::try_new(8 * 1024 * 1024, 1).unwrap();
        let mut buffer = Vec::new();
        let result = write_archive_bundle(
            sample_digest(),
            &sample_wrap(),
            &sample_chunks(),
            bounds,
            &mut buffer,
        );
        assert_eq!(result.unwrap_err(), ArchiveBundleFault::ChunkCountExceeded);
    }

    #[test]
    fn schema_mismatch_rejected() {
        let bad_json = r#"{"schema":"wrong-schema","schemaVersion":1,"inventoryDigest":"aa","wrapEnvelope":"w","chunkEnvelopes":["c"]}"#;
        let bounds = ArchiveBundleBounds::standard();
        let result = read_archive_bundle(&mut bad_json.as_bytes(), bounds, sample_digest());
        assert_eq!(result.unwrap_err(), ArchiveBundleFault::SchemaInvalid);
    }

    #[test]
    fn truncated_json_rejected() {
        let truncated = r#"{"schema":"openbot-backup-archive","schemaVer"#;
        let bounds = ArchiveBundleBounds::standard();
        let result = read_archive_bundle(&mut truncated.as_bytes(), bounds, sample_digest());
        assert_eq!(result.unwrap_err(), ArchiveBundleFault::ParseFailed);
    }

    #[test]
    fn empty_wrap_rejected() {
        let mut buffer = Vec::new();
        let result = write_archive_bundle(
            sample_digest(),
            "",
            &sample_chunks(),
            ArchiveBundleBounds::standard(),
            &mut buffer,
        );
        assert_eq!(result.unwrap_err(), ArchiveBundleFault::WrapMissing);
    }

    #[test]
    fn empty_chunks_rejected() {
        let mut buffer = Vec::new();
        let result = write_archive_bundle(
            sample_digest(),
            &sample_wrap(),
            &[],
            ArchiveBundleBounds::standard(),
            &mut buffer,
        );
        assert_eq!(result.unwrap_err(), ArchiveBundleFault::ChunksEmpty);
    }
}
