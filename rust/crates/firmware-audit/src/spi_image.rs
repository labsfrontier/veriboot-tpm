//! Binary SPI-Flash / UEFI Firmware Volume (`FVH1`) codec and cryptographic digest utilities.
//!
//! All multi-byte integers in the `FVH1` wire format are encoded in little-endian order,
//! matching x86-64 UEFI SPI-NOR flash conventions. Decoding is strictly bounds-checked with
//! checked arithmetic and an IEEE CRC-32 header checksum so truncated, oversized, or corrupted
//! images are rejected cleanly without panicking.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};
use sha3::Sha3_256;

use crate::error::{FirmwareError, Result};

/// Four-byte ASCII magic marker identifying a VeriBoot SPI-flash firmware volume (`"FVH1"`).
pub const FVH_MAGIC: [u8; 4] = *b"FVH1";

/// Supported `FVH1` binary wire-format version.
pub const FVH_VERSION: u16 = 1;

/// Defensive maximum number of firmware modules permitted in a single SPI-flash volume.
pub const MAX_MODULES: usize = 256;

/// Defensive maximum encoded SPI-flash image size (64 MiB).
pub const MAX_IMAGE_BYTES: usize = 64 * 1024 * 1024;

/// Defensive maximum UTF-8 string length for identifiers and module names.
pub const MAX_STRING_BYTES: usize = 256;

/// Maximum valid TPM 2.0 PCR index (`PCR[0..=23]`).
pub const MAX_PCR_INDEX: u32 = 23;

/// Canonical erased SPI-NOR flash byte (`0xFF`).
pub const ERASED_FLASH_BYTE: u8 = 0xFF;

/// TCG PC Client event type: POST code (`EV_POST_CODE`).
pub const EV_POST_CODE: u32 = 0x0000_0001;

/// TCG PC Client event type: S-CRTM contents (`EV_S_CRTM_CONTENTS`).
pub const EV_S_CRTM_CONTENTS: u32 = 0x0000_0007;

/// TCG PC Client event type: Platform configuration flags (`EV_PLATFORM_CONFIG_FLAGS`).
pub const EV_PLATFORM_CONFIG_FLAGS: u32 = 0x0000_000A;

/// TCG PC Client event type: Initial Program Loader / OS kernel (`EV_IPL`).
pub const EV_IPL: u32 = 0x0000_000D;

/// TCG PC Client event type: UEFI Secure Boot variable config (`EV_EFI_VARIABLE_DRIVER_CONFIG`).
pub const EV_EFI_VARIABLE_DRIVER_CONFIG: u32 = 0x8000_0001;

/// TCG PC Client event type: UEFI boot services application (`EV_EFI_BOOT_SERVICES_APPLICATION`).
pub const EV_EFI_BOOT_SERVICES_APPLICATION: u32 = 0x8000_0003;

/// TCG PC Client event type: UEFI boot services driver (`EV_EFI_BOOT_SERVICES_DRIVER`).
pub const EV_EFI_BOOT_SERVICES_DRIVER: u32 = 0x8000_0004;

/// Domain separation prefix bound into every Ed25519 firmware module signature transcript.
const MODULE_SIG_DOMAIN: &[u8] = b"VERIBOOT-UEFI-MODULE-SIG-v1";

const FLAG_SMM_D_LCK: u8 = 0x01;
const FLAG_SMM_TSEG_LOCKED: u8 = 0x02;
const FLAG_SMM_RWX_PRESENT: u8 = 0x04;
const VALID_FLAGS_MASK: u8 = FLAG_SMM_D_LCK | FLAG_SMM_TSEG_LOCKED | FLAG_SMM_RWX_PRESENT;

/// Hexadecimal `serde` codecs for fixed-length cryptographic digests and signatures.
pub(crate) mod serde_hex {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(crate) fn serialize_32<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub(crate) fn deserialize_32<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        decode_fixed::<32, D>(deserializer)
    }

    pub(crate) fn serialize_48<S>(bytes: &[u8; 48], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub(crate) fn deserialize_48<'de, D>(deserializer: D) -> Result<[u8; 48], D::Error>
    where
        D: Deserializer<'de>,
    {
        decode_fixed::<48, D>(deserializer)
    }

    pub(crate) fn serialize_64<S>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub(crate) fn deserialize_64<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        decode_fixed::<64, D>(deserializer)
    }

    pub(crate) fn serialize_opt_64<S>(
        bytes: &Option<[u8; 64]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match bytes {
            Some(sig) => serializer.serialize_some(&hex::encode(sig)),
            None => serializer.serialize_none(),
        }
    }

    pub(crate) fn deserialize_opt_64<'de, D>(deserializer: D) -> Result<Option<[u8; 64]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            None => Ok(None),
            Some(s) => decode_hex_array::<64, D::Error>(&s).map(Some),
        }
    }

    fn decode_fixed<'de, const N: usize, D>(deserializer: D) -> Result<[u8; N], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        decode_hex_array::<N, D::Error>(&s)
    }

    fn decode_hex_array<const N: usize, E>(s: &str) -> Result<[u8; N], E>
    where
        E: serde::de::Error,
    {
        let raw = hex::decode(s).map_err(E::custom)?;
        raw.try_into()
            .map_err(|v: Vec<u8>| E::custom(format!("expected {N} bytes, got {}", v.len())))
    }
}

/// Computes the SHA-256 digest of `data`.
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Computes the SHA-384 digest of `data`.
pub fn sha384_digest(data: &[u8]) -> [u8; 48] {
    let mut hasher = Sha384::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Computes the SHA3-256 digest of `data`.
pub fn sha3_256_digest(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Computes the BLAKE3-256 digest of `data`.
pub fn blake3_digest(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Ordered UEFI & OS measured-boot execution stages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FirmwareStage {
    /// Security phase reset-vector ROM / Static Root of Trust for Measurement (SRTM).
    SecRom = 0,
    /// Pre-EFI Initialization core initializing DRAM and silicon locks.
    PeiCore = 1,
    /// Driver Execution Environment (DXE) core or firmware driver.
    DxeDriver = 2,
    /// Peripheral / PCIe Option-ROM image.
    OptionRom = 3,
    /// UEFI OS Bootloader / Shim / Initial Program Loader.
    Bootloader = 4,
    /// Operating System kernel image.
    OsKernel = 5,
    /// Initial RAM filesystem or micro-hypervisor payload.
    Initramfs = 6,
}

impl FirmwareStage {
    /// Canonical list of all seven measured-boot firmware stages in boot order.
    pub const ALL: [Self; 7] = [
        Self::SecRom,
        Self::PeiCore,
        Self::DxeDriver,
        Self::OptionRom,
        Self::Bootloader,
        Self::OsKernel,
        Self::Initramfs,
    ];

    /// Encodes the stage as its canonical 1-byte `FVH1` wire discriminator.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Decodes a 1-byte wire discriminator into a [`FirmwareStage`].
    pub fn from_code(code: u8) -> Result<Self> {
        match code {
            0 => Ok(Self::SecRom),
            1 => Ok(Self::PeiCore),
            2 => Ok(Self::DxeDriver),
            3 => Ok(Self::OptionRom),
            4 => Ok(Self::Bootloader),
            5 => Ok(Self::OsKernel),
            6 => Ok(Self::Initramfs),
            _ => Err(FirmwareError::InvalidStageCode { code }),
        }
    }

    /// Returns the default TCG PC Client TPM 2.0 PCR index for this boot stage.
    pub const fn default_pcr(self) -> u32 {
        match self {
            Self::SecRom | Self::PeiCore | Self::DxeDriver => 0,
            Self::OptionRom => 2,
            Self::Bootloader => 4,
            Self::OsKernel => 8,
            Self::Initramfs => 9,
        }
    }

    /// Returns the standard TCG PC Client event type code (`EV_*`) for this boot stage.
    pub const fn tcg_event_type(self) -> u32 {
        match self {
            Self::SecRom => EV_S_CRTM_CONTENTS,
            Self::PeiCore => EV_POST_CODE,
            Self::DxeDriver | Self::OptionRom => EV_EFI_BOOT_SERVICES_DRIVER,
            Self::Bootloader => EV_EFI_BOOT_SERVICES_APPLICATION,
            Self::OsKernel | Self::Initramfs => EV_IPL,
        }
    }

    /// Returns a concise static display label for the stage.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SecRom => "SecRom",
            Self::PeiCore => "PeiCore",
            Self::DxeDriver => "DxeDriver",
            Self::OptionRom => "OptionRom",
            Self::Bootloader => "Bootloader",
            Self::OsKernel => "OsKernel",
            Self::Initramfs => "Initramfs",
        }
    }
}

impl fmt::Display for FirmwareStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Binary SPI-flash Firmware Volume Header (`FVH1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareVolumeHeader {
    /// Four-byte ASCII magic marker (`*b"FVH1"`).
    pub magic: [u8; 4],
    /// Wire-format version (currently `1`).
    pub version: u16,
    /// Platform or board identifier (e.g. `"VERIBOOT-Q35-X86_64"`).
    pub platform_id: String,
    /// Total encoded SPI-flash image byte length.
    pub total_size: u32,
    /// SMM `D_LCK` bit state (`true` means SMRAM is locked before OS handoff).
    pub smm_d_lck: bool,
    /// SMM TSEG base/limit register lock bit (`true` means TSEG bounds are locked).
    pub smm_tseg_locked: bool,
    /// Whether any SMM SMRAM page mapping is simultaneously writable and executable.
    pub smm_rwx_present: bool,
    /// Platform minimum security version number (`min_svn`) for anti-rollback enforcement.
    pub min_security_version: u32,
    /// IEEE CRC-32 checksum covering the canonical encoded header prefix.
    pub header_crc32: u32,
}

impl FirmwareVolumeHeader {
    /// Creates a new locked, healthy default `FVH1` header for `platform_id`.
    pub fn new(platform_id: impl Into<String>, min_security_version: u32) -> Self {
        Self {
            magic: FVH_MAGIC,
            version: FVH_VERSION,
            platform_id: platform_id.into(),
            total_size: 0,
            smm_d_lck: true,
            smm_tseg_locked: true,
            smm_rwx_present: false,
            min_security_version,
            header_crc32: 0,
        }
    }

    /// Packs SMM hardware security flags into the canonical `FVH1` header bitfield byte.
    pub fn flags_byte(&self) -> u8 {
        let mut flags = 0u8;
        if self.smm_d_lck {
            flags |= FLAG_SMM_D_LCK;
        }
        if self.smm_tseg_locked {
            flags |= FLAG_SMM_TSEG_LOCKED;
        }
        if self.smm_rwx_present {
            flags |= FLAG_SMM_RWX_PRESENT;
        }
        flags
    }

    /// Serializes canonical platform configuration bytes measured into TPM `PCR[1]`.
    pub fn canonical_config_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + self.platform_id.len());
        out.extend_from_slice(b"VERIBOOT-PCR1-CONFIG-v1");
        out.extend_from_slice(&self.magic);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&clamp_u16(self.platform_id.len()).to_le_bytes());
        out.extend_from_slice(self.platform_id.as_bytes());
        out.push(self.flags_byte());
        out.extend_from_slice(&self.min_security_version.to_le_bytes());
        out
    }
}

/// Single firmware module entry inside an `FVH1` SPI-flash volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareModule {
    /// UEFI module GUID formatted as lowercase hexadecimal string.
    pub guid_hex: String,
    /// Human-readable module image name (e.g. `"DxeCore.efi"`).
    pub name: String,
    /// Boot phase / execution stage of this module.
    pub stage: FirmwareStage,
    /// Target TPM 2.0 PCR index (`0..=23`) receiving this module's measurement.
    pub pcr_target: u32,
    /// Module security version number (SVN) checked against anti-rollback `min_svn`.
    pub security_version: u32,
    /// Whether this module declares an attached Ed25519 signature.
    pub signed: bool,
    /// Identifier of the signing key in the Secure Boot `db` database (empty if unsigned).
    pub signer_key_id: String,
    /// Optional 64-byte Ed25519 signature over [`module_signing_transcript`].
    #[serde(
        serialize_with = "serde_hex::serialize_opt_64",
        deserialize_with = "serde_hex::deserialize_opt_64"
    )]
    pub ed25519_sig: Option<[u8; 64]>,
    /// Declared SHA-256 digest of `payload`.
    #[serde(
        serialize_with = "serde_hex::serialize_32",
        deserialize_with = "serde_hex::deserialize_32"
    )]
    pub sha256: [u8; 32],
    /// Declared SHA-384 digest of `payload`.
    #[serde(
        serialize_with = "serde_hex::serialize_48",
        deserialize_with = "serde_hex::deserialize_48"
    )]
    pub sha384: [u8; 48],
    /// Raw module binary image payload bytes.
    pub payload: Vec<u8>,
}

impl FirmwareModule {
    /// Constructs an unsigned firmware module with freshly computed SHA-256 and SHA-384 digests.
    pub fn new_unsigned(
        guid_hex: impl Into<String>,
        name: impl Into<String>,
        stage: FirmwareStage,
        security_version: u32,
        payload: Vec<u8>,
    ) -> Self {
        let sha256 = sha256_digest(&payload);
        let sha384 = sha384_digest(&payload);
        Self {
            guid_hex: guid_hex.into(),
            name: name.into(),
            stage,
            pcr_target: stage.default_pcr(),
            security_version,
            signed: false,
            signer_key_id: String::new(),
            ed25519_sig: None,
            sha256,
            sha384,
            payload,
        }
    }

    /// Recomputes `sha256` and `sha384` directly from `self.payload`.
    pub fn recompute_digests(&mut self) {
        self.sha256 = sha256_digest(&self.payload);
        self.sha384 = sha384_digest(&self.payload);
    }

    /// Computes the actual SHA-256 digest of `self.payload`.
    pub fn actual_sha256(&self) -> [u8; 32] {
        sha256_digest(&self.payload)
    }

    /// Computes the actual SHA-384 digest of `self.payload`.
    pub fn actual_sha384(&self) -> [u8; 48] {
        sha384_digest(&self.payload)
    }
}

/// Builds the canonical domain-separated byte transcript signed by Ed25519 for a module.
///
/// The transcript binds module metadata (`guid_hex`, `name`, `stage`, `pcr_target`,
/// `security_version`, `signer_key_id`) together with the actual SHA-256, SHA-384, and
/// SHA3-256 digests of `module.payload`.
pub fn module_signing_transcript(module: &FirmwareModule) -> Vec<u8> {
    let actual_256 = sha256_digest(&module.payload);
    let actual_384 = sha384_digest(&module.payload);
    let actual_sha3 = sha3_256_digest(&module.payload);

    let mut out = Vec::with_capacity(
        MODULE_SIG_DOMAIN.len()
            + module.guid_hex.len()
            + module.name.len()
            + module.signer_key_id.len()
            + 140,
    );
    out.extend_from_slice(MODULE_SIG_DOMAIN);
    write_len_str(&mut out, &module.guid_hex);
    write_len_str(&mut out, &module.name);
    out.push(module.stage.code());
    out.extend_from_slice(&module.pcr_target.to_le_bytes());
    out.extend_from_slice(&module.security_version.to_le_bytes());
    write_len_str(&mut out, &module.signer_key_id);
    out.extend_from_slice(&actual_256);
    out.extend_from_slice(&actual_384);
    out.extend_from_slice(&actual_sha3);
    out
}

/// Complete SPI-flash firmware image containing header, ordered modules, and trailing padding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpiFirmwareImage {
    /// SPI-flash volume header (`FVH1`).
    pub header: FirmwareVolumeHeader,
    /// Ordered firmware modules from reset vector through OS kernel and initramfs.
    pub modules: Vec<FirmwareModule>,
    /// Optional trailing unreferenced flash padding bytes (normally erased `0xFF`).
    pub trailing_padding: Vec<u8>,
}

impl SpiFirmwareImage {
    /// Creates a finalized [`SpiFirmwareImage`] with accurate `total_size` and `header_crc32`.
    pub fn new(
        header: FirmwareVolumeHeader,
        modules: Vec<FirmwareModule>,
        trailing_padding: Vec<u8>,
    ) -> Self {
        let mut image = Self {
            header,
            modules,
            trailing_padding,
        };
        image.finalize_header();
        image
    }

    /// Recomputes `header.total_size` and `header.header_crc32` to match `encode_spi_image`.
    pub fn finalize_header(&mut self) {
        let (total_size, crc) = compute_encoded_header_meta(self);
        self.header.total_size = total_size;
        self.header.header_crc32 = crc;
    }
}

/// Encodes a [`SpiFirmwareImage`] into its canonical `FVH1` binary SPI-flash representation.
///
/// The emitted binary stream always carries the exact `total_size` and IEEE CRC-32 header
/// checksum corresponding to the serialized image bytes.
pub fn encode_spi_image(image: &SpiFirmwareImage) -> Vec<u8> {
    let body = encode_body(image);
    let header_len = header_wire_len(&image.header.platform_id);
    let total_size = clamp_u32(header_len.saturating_add(body.len()));

    let mut out = Vec::with_capacity(header_len.saturating_add(body.len()));
    write_header_prefix(
        &mut out,
        &image.header,
        total_size,
        clamp_u16(image.modules.len()),
        clamp_u32(image.trailing_padding.len()),
    );
    let crc = crc32fast::hash(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

/// Decodes a raw `FVH1` SPI-flash binary image with strict bounds checking and CRC-32 validation.
///
/// Rejects invalid magic headers, unsupported format versions, corrupt header CRC-32 values,
/// truncated inputs, oversized counts, invalid UTF-8 strings, and trailing length mismatches
/// without ever panicking.
pub fn decode_spi_image(bytes: &[u8]) -> Result<SpiFirmwareImage> {
    if bytes.len() > MAX_IMAGE_BYTES {
        return Err(FirmwareError::LimitExceeded {
            field: "image_bytes",
            limit: MAX_IMAGE_BYTES,
            actual: bytes.len(),
        });
    }

    let mut cursor = BinaryCursor::new(bytes);

    let magic = cursor.read_array::<4>("magic")?;
    if magic != FVH_MAGIC {
        return Err(FirmwareError::InvalidMagic {
            expected: "FVH1",
            found: hex::encode(magic),
        });
    }

    let version = cursor.read_u16_le("version")?;
    if version != FVH_VERSION {
        return Err(FirmwareError::UnsupportedVersion { version });
    }

    let platform_id = cursor.read_string("platform_id")?;
    let total_size = cursor.read_u32_le("total_size")?;
    let flags = cursor.read_u8("smm_flags")?;
    if (flags & !VALID_FLAGS_MASK) != 0 {
        return Err(FirmwareError::InvalidField {
            field: "smm_flags",
            reason: "reserved flag bits must be zero",
        });
    }

    let min_security_version = cursor.read_u32_le("min_security_version")?;
    let module_count = usize::from(cursor.read_u16_le("module_count")?);
    if module_count > MAX_MODULES {
        return Err(FirmwareError::LimitExceeded {
            field: "module_count",
            limit: MAX_MODULES,
            actual: module_count,
        });
    }
    let padding_len = cursor.read_u32_le("padding_len")? as usize;

    let crc_offset = cursor.position();
    let header_crc32 = cursor.read_u32_le("header_crc32")?;
    let computed_crc = crc32fast::hash(&bytes[..crc_offset]);
    if computed_crc != header_crc32 {
        return Err(FirmwareError::CorruptHeaderCrc {
            expected: header_crc32,
            actual: computed_crc,
        });
    }

    if total_size as usize != bytes.len() {
        return Err(FirmwareError::SizeMismatch {
            expected_total: total_size as usize,
            actual: bytes.len(),
        });
    }

    let header = FirmwareVolumeHeader {
        magic,
        version,
        platform_id,
        total_size,
        smm_d_lck: (flags & FLAG_SMM_D_LCK) != 0,
        smm_tseg_locked: (flags & FLAG_SMM_TSEG_LOCKED) != 0,
        smm_rwx_present: (flags & FLAG_SMM_RWX_PRESENT) != 0,
        min_security_version,
        header_crc32,
    };

    let mut modules = Vec::with_capacity(module_count);
    for _ in 0..module_count {
        modules.push(decode_module(&mut cursor)?);
    }

    let trailing_padding = cursor.read_exact(padding_len, "trailing_padding")?.to_vec();
    if cursor.remaining() != 0 {
        return Err(FirmwareError::SizeMismatch {
            expected_total: cursor.position(),
            actual: bytes.len(),
        });
    }

    Ok(SpiFirmwareImage {
        header,
        modules,
        trailing_padding,
    })
}

fn decode_module(cursor: &mut BinaryCursor<'_>) -> Result<FirmwareModule> {
    let guid_hex = cursor.read_string("module.guid_hex")?;
    let name = cursor.read_string("module.name")?;
    let stage = FirmwareStage::from_code(cursor.read_u8("module.stage")?)?;
    let pcr_target = cursor.read_u32_le("module.pcr_target")?;
    if pcr_target > MAX_PCR_INDEX {
        return Err(FirmwareError::InvalidField {
            field: "module.pcr_target",
            reason: "PCR target index exceeds TPM 2.0 range 0..=23",
        });
    }
    let security_version = cursor.read_u32_le("module.security_version")?;
    let signed = read_bool_flag(cursor.read_u8("module.signed")?, "module.signed")?;
    let signer_key_id = cursor.read_string("module.signer_key_id")?;
    let has_sig = read_bool_flag(cursor.read_u8("module.has_sig")?, "module.has_sig")?;
    let ed25519_sig = if has_sig {
        Some(cursor.read_array::<64>("module.ed25519_sig")?)
    } else {
        None
    };
    let sha256 = cursor.read_array::<32>("module.sha256")?;
    let sha384 = cursor.read_array::<48>("module.sha384")?;
    let payload_len = cursor.read_u32_le("module.payload_len")? as usize;
    let payload = cursor.read_exact(payload_len, "module.payload")?.to_vec();

    Ok(FirmwareModule {
        guid_hex,
        name,
        stage,
        pcr_target,
        security_version,
        signed,
        signer_key_id,
        ed25519_sig,
        sha256,
        sha384,
        payload,
    })
}

fn read_bool_flag(raw: u8, field: &'static str) -> Result<bool> {
    match raw {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(FirmwareError::InvalidField {
            field,
            reason: "boolean flag must be 0 or 1",
        }),
    }
}

fn compute_encoded_header_meta(image: &SpiFirmwareImage) -> (u32, u32) {
    let body = encode_body(image);
    let header_len = header_wire_len(&image.header.platform_id);
    let total_size = clamp_u32(header_len.saturating_add(body.len()));
    let mut prefix = Vec::with_capacity(header_len);
    write_header_prefix(
        &mut prefix,
        &image.header,
        total_size,
        clamp_u16(image.modules.len()),
        clamp_u32(image.trailing_padding.len()),
    );
    (total_size, crc32fast::hash(&prefix))
}

fn header_wire_len(platform_id: &str) -> usize {
    // magic(4) + version(2) + platform_len(2) + platform + total_size(4) + flags(1)
    // + min_svn(4) + module_count(2) + padding_len(4) + header_crc32(4) = 27 + platform.len()
    27usize.saturating_add(platform_id.len().min(u16::MAX as usize))
}

fn write_header_prefix(
    out: &mut Vec<u8>,
    header: &FirmwareVolumeHeader,
    total_size: u32,
    module_count: u16,
    padding_len: u32,
) {
    out.extend_from_slice(&header.magic);
    out.extend_from_slice(&header.version.to_le_bytes());
    write_len_str(out, &header.platform_id);
    out.extend_from_slice(&total_size.to_le_bytes());
    out.push(header.flags_byte());
    out.extend_from_slice(&header.min_security_version.to_le_bytes());
    out.extend_from_slice(&module_count.to_le_bytes());
    out.extend_from_slice(&padding_len.to_le_bytes());
}

fn encode_body(image: &SpiFirmwareImage) -> Vec<u8> {
    let mut body = Vec::new();
    for module in &image.modules {
        write_len_str(&mut body, &module.guid_hex);
        write_len_str(&mut body, &module.name);
        body.push(module.stage.code());
        body.extend_from_slice(&module.pcr_target.to_le_bytes());
        body.extend_from_slice(&module.security_version.to_le_bytes());
        body.push(u8::from(module.signed));
        write_len_str(&mut body, &module.signer_key_id);
        match &module.ed25519_sig {
            Some(sig) => {
                body.push(1);
                body.extend_from_slice(sig);
            }
            None => body.push(0),
        }
        body.extend_from_slice(&module.sha256);
        body.extend_from_slice(&module.sha384);
        body.extend_from_slice(&clamp_u32(module.payload.len()).to_le_bytes());
        body.extend_from_slice(&module.payload);
    }
    body.extend_from_slice(&image.trailing_padding);
    body
}

fn write_len_str(out: &mut Vec<u8>, s: &str) {
    let clamped = clamp_u16(s.len());
    out.extend_from_slice(&clamped.to_le_bytes());
    out.extend_from_slice(&s.as_bytes()[..usize::from(clamped)]);
}

fn clamp_u16(value: usize) -> u16 {
    if value > usize::from(u16::MAX) {
        u16::MAX
    } else {
        value as u16
    }
}

fn clamp_u32(value: usize) -> u32 {
    if value > u32::MAX as usize {
        u32::MAX
    } else {
        value as u32
    }
}

struct BinaryCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> BinaryCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn position(&self) -> usize {
        self.pos
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_exact(&mut self, needed: usize, context: &'static str) -> Result<&'a [u8]> {
        let available = self.remaining();
        let end = self
            .pos
            .checked_add(needed)
            .ok_or(FirmwareError::TruncatedImage {
                context,
                needed,
                available,
            })?;
        if end > self.bytes.len() {
            return Err(FirmwareError::TruncatedImage {
                context,
                needed,
                available,
            });
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self, context: &'static str) -> Result<u8> {
        let b = self.read_exact(1, context)?;
        Ok(b[0])
    }

    fn read_u16_le(&mut self, context: &'static str) -> Result<u16> {
        let arr = self.read_array::<2>(context)?;
        Ok(u16::from_le_bytes(arr))
    }

    fn read_u32_le(&mut self, context: &'static str) -> Result<u32> {
        let arr = self.read_array::<4>(context)?;
        Ok(u32::from_le_bytes(arr))
    }

    fn read_array<const N: usize>(&mut self, context: &'static str) -> Result<[u8; N]> {
        let slice = self.read_exact(N, context)?;
        let mut arr = [0u8; N];
        arr.copy_from_slice(slice);
        Ok(arr)
    }

    fn read_string(&mut self, field: &'static str) -> Result<String> {
        let len = usize::from(self.read_u16_le(field)?);
        if len > MAX_STRING_BYTES {
            return Err(FirmwareError::LimitExceeded {
                field,
                limit: MAX_STRING_BYTES,
                actual: len,
            });
        }
        let raw = self.read_exact(len, field)?;
        let s = std::str::from_utf8(raw).map_err(|_| FirmwareError::InvalidUtf8 { field })?;
        Ok(s.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        header_wire_len, write_header_prefix, FirmwareStage, FirmwareVolumeHeader, FVH_MAGIC,
    };

    #[test]
    fn header_wire_len_matches_encoded_prefix_plus_crc32() {
        let header = FirmwareVolumeHeader::new("VERIBOOT-UNIT-TEST", 3);
        let mut prefix = Vec::new();
        write_header_prefix(&mut prefix, &header, 128, 2, 16);
        assert_eq!(prefix.len() + 4, header_wire_len(&header.platform_id));
        assert_eq!(&prefix[..4], &FVH_MAGIC);
    }

    #[test]
    fn firmware_stage_code_roundtrips_all_seven_variants() {
        for stage in FirmwareStage::ALL {
            assert_eq!(FirmwareStage::from_code(stage.code()), Ok(stage));
        }
    }
}
