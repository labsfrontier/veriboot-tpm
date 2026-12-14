//! Signed Canonical Hardware/Firmware SBOM (`veriboot-sbom-v2`) and Byte-Level Forensic
//! Hex-Dump Diffing Engine.
//!
//! Produces cryptographically signed Software Bill of Materials (`FirmwareSbom`) manifests
//! enumerating every firmware module's GUID, stage, PCR target, SVN, multi-algorithm digests
//! (SHA-256, SHA-384, BLAKE3), Shannon entropy, signer identity, and Secure Boot verdict, plus
//! deterministic side-by-side hex-dump hunks (`HexDiffHunk`) pinpointing exact byte/bit patches.

use std::fmt::Write as _;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::auditor::{shannon_entropy_bits_per_byte, GoldenManifest};
use crate::secure_boot::{SecureBootReport, SigningKeyPair, StageVerdict};
use crate::spi_image::{
    blake3_digest, encode_spi_image, serde_hex, sha256_digest, FirmwareStage, SpiFirmwareImage,
};

/// Canonical schema version string embedded in every [`FirmwareSbom`].
pub const SBOM_SCHEMA_VERSION: &str = "veriboot-sbom-v2";

/// Default author attribution embedded in generated firmware SBOMs.
pub const DEFAULT_SBOM_AUTHOR: &str = "LIMITLESS (Barbu Mario-Mihael)";

const SBOM_SIG_DOMAIN: &[u8] = b"VERIBOOT-FIRMWARE-SBOM-v2";

/// Single firmware component record inside a [`FirmwareSbom`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SbomComponent {
    /// UEFI module GUID in lowercase hexadecimal.
    pub guid_hex: String,
    /// Human-readable module image name.
    pub name: String,
    /// Measured-boot execution stage.
    pub stage: FirmwareStage,
    /// Target TPM 2.0 PCR index (`0..=23`).
    pub pcr_target: u32,
    /// Module security version number (SVN).
    pub security_version: u32,
    /// Module binary payload size in bytes.
    pub size_bytes: usize,
    /// Actual SHA-256 hex digest of the payload.
    pub sha256_hex: String,
    /// Actual SHA-384 hex digest of the payload.
    pub sha384_hex: String,
    /// Actual BLAKE3-256 hex digest of the payload.
    pub blake3_hex: String,
    /// Payload Shannon entropy in bits per byte (`0.0..=8.0`).
    pub shannon_entropy: f64,
    /// Declared signer key identifier (empty if unsigned).
    pub signer_key_id: String,
    /// Secure Boot verification verdict for this component.
    pub verdict: StageVerdict,
}

/// Canonical signed hardware/firmware Software Bill of Materials (`veriboot-sbom-v2`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FirmwareSbom {
    /// Schema identifier (`"veriboot-sbom-v2"`).
    pub schema: String,
    /// Author / issuer attribution string.
    pub author: String,
    /// Platform board identifier from the `FVH1` header.
    pub platform_id: String,
    /// Platform minimum security version floor (`min_svn`).
    pub min_security_version: u32,
    /// Complete encoded SPI-flash image size in bytes.
    pub image_size_bytes: usize,
    /// SHA-256 hex digest of the complete encoded SPI-flash binary image.
    pub image_sha256_hex: String,
    /// BLAKE3-256 hex digest of the complete encoded SPI-flash binary image.
    pub image_blake3_hex: String,
    /// Whether the Secure Boot verification report passed cleanly.
    pub secure_boot_passed: bool,
    /// Ordered firmware components matching the SPI-flash volume.
    pub components: Vec<SbomComponent>,
    /// Key identifier of the SBOM signer (empty until signed).
    pub signer_key_id: String,
    /// 32-byte Ed25519 verifying key of the SBOM signer (zeroed until signed).
    #[serde(
        serialize_with = "serde_hex::serialize_32",
        deserialize_with = "serde_hex::deserialize_32"
    )]
    pub signer_pub_key: [u8; 32],
    /// Optional 64-byte Ed25519 signature over [`sbom_canonical_bytes`].
    #[serde(
        serialize_with = "serde_hex::serialize_opt_64",
        deserialize_with = "serde_hex::deserialize_opt_64"
    )]
    pub signature: Option<[u8; 64]>,
}

/// Structured side-by-side forensic hex-dump hunk pinpointing exact byte and bit mutations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HexDiffHunk {
    /// Firmware module name (empty when produced directly on raw byte slices).
    pub module_name: String,
    /// Starting byte offset of the context window.
    pub start_offset: usize,
    /// Exact byte offset of the first differing byte inside this hunk.
    pub first_diff_offset: usize,
    /// Lowercase hexadecimal representation of the golden reference window.
    pub golden_hex: String,
    /// Lowercase hexadecimal representation of the observed window.
    pub observed_hex: String,
    /// Lowercase hexadecimal XOR delta mask across the window (`ff` for length-delta tail bytes).
    pub xor_delta_hex: String,
    /// Number of bytes differing within this hunk.
    pub changed_bytes: usize,
    /// Total differing bits (Hamming distance) within this hunk.
    pub changed_bits: usize,
    /// Formatted side-by-side forensic hex-dump table (`OFFSET | GOLDEN | OBSERVED | XOR`).
    pub formatted_dump: String,
}

/// Generates an unsigned canonical [`FirmwareSbom`] from a decoded image and Secure Boot report.
pub fn generate_firmware_sbom(
    image: &SpiFirmwareImage,
    sb_report: &SecureBootReport,
    author: &str,
) -> FirmwareSbom {
    let encoded = encode_spi_image(image);
    let components = image
        .modules
        .iter()
        .enumerate()
        .map(|(idx, module)| {
            let verdict = resolve_module_verdict(sb_report, idx, &module.guid_hex);

            SbomComponent {
                guid_hex: module.guid_hex.clone(),
                name: module.name.clone(),
                stage: module.stage,
                pcr_target: module.pcr_target,
                security_version: module.security_version,
                size_bytes: module.payload.len(),
                sha256_hex: hex::encode(module.actual_sha256()),
                sha384_hex: hex::encode(module.actual_sha384()),
                blake3_hex: hex::encode(blake3_digest(&module.payload)),
                shannon_entropy: quantize_entropy(shannon_entropy_bits_per_byte(&module.payload)),
                signer_key_id: module.signer_key_id.clone(),
                verdict,
            }
        })
        .collect();

    FirmwareSbom {
        schema: SBOM_SCHEMA_VERSION.to_owned(),
        author: author.to_owned(),
        platform_id: image.header.platform_id.clone(),
        min_security_version: image.header.min_security_version,
        image_size_bytes: encoded.len(),
        image_sha256_hex: hex::encode(sha256_digest(&encoded)),
        image_blake3_hex: hex::encode(blake3_digest(&encoded)),
        secure_boot_passed: sb_report.passed,
        components,
        signer_key_id: String::new(),
        signer_pub_key: [0u8; 32],
        signature: None,
    }
}

/// Generates and immediately signs a canonical [`FirmwareSbom`] with `signing_key`.
pub fn generate_signed_firmware_sbom(
    image: &SpiFirmwareImage,
    sb_report: &SecureBootReport,
    author: &str,
    signing_key: &SigningKeyPair,
) -> FirmwareSbom {
    let mut sbom = generate_firmware_sbom(image, sb_report, author);
    sign_firmware_sbom(&mut sbom, signing_key);
    sbom
}

/// Computes canonical domain-separated bytes signed by Ed25519 for a [`FirmwareSbom`].
pub fn sbom_canonical_bytes(sbom: &FirmwareSbom) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + sbom.components.len() * 192);
    out.extend_from_slice(SBOM_SIG_DOMAIN);
    write_tagged_str(&mut out, &sbom.schema);
    write_tagged_str(&mut out, &sbom.author);
    write_tagged_str(&mut out, &sbom.platform_id);
    out.extend_from_slice(&sbom.min_security_version.to_le_bytes());
    out.extend_from_slice(&(sbom.image_size_bytes as u64).to_le_bytes());
    write_tagged_str(&mut out, &sbom.image_sha256_hex);
    write_tagged_str(&mut out, &sbom.image_blake3_hex);
    out.push(u8::from(sbom.secure_boot_passed));
    write_tagged_str(&mut out, &sbom.signer_key_id);
    out.extend_from_slice(&sbom.signer_pub_key);
    out.extend_from_slice(&(sbom.components.len() as u32).to_le_bytes());

    for comp in &sbom.components {
        write_tagged_str(&mut out, &comp.guid_hex);
        write_tagged_str(&mut out, &comp.name);
        out.push(comp.stage.code());
        out.extend_from_slice(&comp.pcr_target.to_le_bytes());
        out.extend_from_slice(&comp.security_version.to_le_bytes());
        out.extend_from_slice(&(comp.size_bytes as u64).to_le_bytes());
        write_tagged_str(&mut out, &comp.sha256_hex);
        write_tagged_str(&mut out, &comp.sha384_hex);
        write_tagged_str(&mut out, &comp.blake3_hex);
        let entropy_scaled = (comp.shannon_entropy.clamp(0.0, 8.0) * 10_000.0).round() as u64;
        out.extend_from_slice(&entropy_scaled.to_le_bytes());
        write_tagged_str(&mut out, &comp.signer_key_id);
        write_tagged_str(&mut out, comp.verdict.as_str());
    }
    out
}

/// Signs a [`FirmwareSbom`] in place using Ed25519.
pub fn sign_firmware_sbom(sbom: &mut FirmwareSbom, signing_key: &SigningKeyPair) {
    sbom.signer_key_id = signing_key.key_id().to_owned();
    sbom.signer_pub_key = signing_key.verifying_key_bytes();
    let canonical = sbom_canonical_bytes(sbom);
    sbom.signature = Some(signing_key.sign_bytes(&canonical));
}

/// Verifies a signed [`FirmwareSbom`] against `expected_pub_key` using strict Ed25519.
pub fn verify_firmware_sbom(sbom: &FirmwareSbom, expected_pub_key: &[u8; 32]) -> bool {
    let Some(sig_bytes) = sbom.signature else {
        return false;
    };
    if !bool::from(sbom.signer_pub_key.ct_eq(expected_pub_key)) {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_bytes(expected_pub_key) else {
        return false;
    };
    let canonical = sbom_canonical_bytes(sbom);
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(&canonical, &sig).is_ok()
}

/// Generates structured side-by-side forensic hex-dump hunks comparing two payloads.
///
/// Nearby byte differences within `context_bytes * 2 + 1` bytes are merged into cohesive hunks
/// containing exact offsets, golden/observed hex windows, XOR delta masks, bit-change counts,
/// and human-readable side-by-side hex dump tables.
pub fn forensic_hex_diff(
    golden_payload: &[u8],
    observed_payload: &[u8],
    context_bytes: usize,
) -> Vec<HexDiffHunk> {
    let max_len = golden_payload.len().max(observed_payload.len());
    let mut diff_offsets = Vec::new();
    for offset in 0..max_len {
        if golden_payload.get(offset) != observed_payload.get(offset) {
            diff_offsets.push(offset);
        }
    }
    if diff_offsets.is_empty() {
        return Vec::new();
    }

    // Merge nearby diff positions into context-bounded half-open ranges [start, end).
    let merge_gap = context_bytes.saturating_mul(2).saturating_add(1);
    let mut ranges: Vec<(usize, usize, usize)> = Vec::new();
    for offset in diff_offsets {
        let win_start = offset.saturating_sub(context_bytes);
        let win_end = offset
            .saturating_add(context_bytes)
            .saturating_add(1)
            .min(max_len);
        match ranges.last_mut() {
            Some((_, prev_end, _)) if offset <= prev_end.saturating_add(merge_gap) => {
                *prev_end = (*prev_end).max(win_end);
            }
            _ => ranges.push((win_start, win_end, offset)),
        }
    }

    ranges
        .into_iter()
        .map(|(s, e, first)| build_hex_hunk(golden_payload, observed_payload, s, e, first))
        .collect()
}

fn resolve_module_verdict(sb_report: &SecureBootReport, idx: usize, guid: &str) -> StageVerdict {
    if let Some(res) = sb_report.stage_results.get(idx) {
        if res.guid_hex == guid {
            return res.verdict;
        }
    }
    sb_report
        .stage_results
        .iter()
        .find(|res| res.guid_hex == guid)
        .map(|res| res.verdict)
        .unwrap_or(StageVerdict::UnsignedModule)
}

/// Produces forensic hex-dump hunks across every modified module in `image` vs `golden`.
pub fn build_module_hex_diffs(
    image: &SpiFirmwareImage,
    golden: &GoldenManifest,
    context_bytes: usize,
) -> Vec<HexDiffHunk> {
    let mut all_hunks = Vec::new();
    for expected in &golden.modules {
        let Some(ref_payload) = &expected.reference_payload else {
            continue;
        };
        let Some(actual) = image.modules.iter().find(|m| m.guid_hex == expected.guid_hex) else {
            continue;
        };
        let mut hunks = forensic_hex_diff(ref_payload, &actual.payload, context_bytes);
        for hunk in &mut hunks {
            hunk.module_name = actual.name.clone();
        }
        all_hunks.extend(hunks);
    }
    all_hunks
}

fn build_hex_hunk(
    golden: &[u8],
    observed: &[u8],
    start: usize,
    end: usize,
    first_diff_offset: usize,
) -> HexDiffHunk {
    let g_slice = slice_window(golden, start, end);
    let o_slice = slice_window(observed, start, end);

    let win_len = end.saturating_sub(start);
    let mut xor_bytes = Vec::with_capacity(win_len);
    let mut changed_bytes = 0usize;
    let mut changed_bits = 0usize;

    for idx in 0..win_len {
        let g = g_slice.get(idx).copied();
        let o = o_slice.get(idx).copied();
        match (g, o) {
            (Some(gb), Some(ob)) => {
                let x = gb ^ ob;
                xor_bytes.push(x);
                if x != 0 {
                    changed_bytes += 1;
                    changed_bits += x.count_ones() as usize;
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                xor_bytes.push(0xFF);
                changed_bytes += 1;
                changed_bits += 8;
            }
            (None, None) => {}
        }
    }

    let formatted_dump = format_side_by_side_dump(start, g_slice, o_slice, &xor_bytes);

    HexDiffHunk {
        module_name: String::new(),
        start_offset: start,
        first_diff_offset,
        golden_hex: hex::encode(g_slice),
        observed_hex: hex::encode(o_slice),
        xor_delta_hex: hex::encode(&xor_bytes),
        changed_bytes,
        changed_bits,
        formatted_dump,
    }
}

fn slice_window(data: &[u8], start: usize, end: usize) -> &[u8] {
    if start >= data.len() {
        &[]
    } else {
        &data[start..end.min(data.len())]
    }
}

fn format_side_by_side_dump(start: usize, golden: &[u8], observed: &[u8], xor: &[u8]) -> String {
    const ROW_BYTES: usize = 8;
    const HEADER: &str = "OFFSET   | GOLDEN                  | OBSERVED                | XOR\n";
    let total = golden.len().max(observed.len()).max(xor.len());
    let mut out = String::from(HEADER);

    let mut pos = 0usize;
    while pos < total {
        let row_end = (pos + ROW_BYTES).min(total);
        let g_row = format_hex_row(golden, pos, row_end, ROW_BYTES);
        let o_row = format_hex_row(observed, pos, row_end, ROW_BYTES);
        let x_row = format_hex_row(xor, pos, row_end, ROW_BYTES);
        let _ = writeln!(out, "{:08x} | {g_row} | {o_row} | {x_row}", start + pos);
        pos = row_end;
    }
    out
}

fn format_hex_row(data: &[u8], start: usize, end: usize, width: usize) -> String {
    let mut cols = Vec::with_capacity(width);
    for idx in start..start + width {
        if idx < end {
            match data.get(idx) {
                Some(b) => cols.push(format!("{b:02x}")),
                None => cols.push("--".to_owned()),
            }
        } else {
            cols.push("  ".to_owned());
        }
    }
    cols.join(" ")
}

fn quantize_entropy(entropy: f64) -> f64 {
    (entropy.clamp(0.0, 8.0) * 10_000.0).round() / 10_000.0
}

fn write_tagged_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::forensic_hex_diff;

    #[test]
    fn forensic_hex_diff_empty_on_equal_buffers_and_pinpoints_single_bit() {
        let golden = [0xAAu8; 64];
        assert!(forensic_hex_diff(&golden, &golden, 8).is_empty());

        let mut observed = golden;
        observed[32] ^= 0x04;
        let hunks = forensic_hex_diff(&golden, &observed, 4);
        assert_eq!(hunks.len(), 1);
        assert_eq!(hunks[0].first_diff_offset, 32);
        assert_eq!(hunks[0].start_offset, 28);
        assert_eq!(hunks[0].changed_bytes, 1);
        assert_eq!(hunks[0].changed_bits, 1);
        assert!(hunks[0].formatted_dump.contains("04"));
    }
}
