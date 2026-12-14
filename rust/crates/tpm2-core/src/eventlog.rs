//! TCG PC Client Binary Event Log (`TCG_PCR_EVENT2`) codec, zero-initialized dual-bank PCR
//! replay engine, and hardware-quote consistency verifier.

use alloc::string::String;
use alloc::vec::Vec;

use serde::{Deserialize, Serialize};

use crate::error::{Result, TpmError};
use crate::pcr::{
    ct_eq_sha256, ct_eq_sha384, diff_pcr_snapshots, hash_measurement_dual, validate_pcr_index,
    PcrBank, PcrDiff, PcrSelection, PcrSnapshot, SHA256_DIGEST_LEN, SHA384_DIGEST_LEN,
};
use crate::quote::VerifiedQuote;
use crate::serde_bytes;

/// TCG event type: pre-boot certificate (`EV_PREBOOT_CERT`).
pub const EV_PREBOOT_CERT: u32 = 0x0000_0000;
/// TCG event type: POST code measurement (`EV_POST_CODE`).
pub const EV_POST_CODE: u32 = 0x0000_0001;
/// TCG event type: informational record that MUST NOT extend PCRs (`EV_NO_ACTION`).
pub const EV_NO_ACTION: u32 = 0x0000_0003;
/// TCG event type: firmware/OS boundary separator (`EV_SEPARATOR`).
pub const EV_SEPARATOR: u32 = 0x0000_0004;
/// TCG event type: informational platform action (`EV_ACTION`).
pub const EV_ACTION: u32 = 0x0000_0005;
/// TCG event type: S-CRTM firmware volume contents (`EV_S_CRTM_CONTENTS`).
pub const EV_S_CRTM_CONTENTS: u32 = 0x0000_0007;
/// TCG event type: S-CRTM version string (`EV_S_CRTM_VERSION`).
pub const EV_S_CRTM_VERSION: u32 = 0x0000_0008;
/// TCG event type: Initial Program Loader / OS kernel (`EV_IPL`).
pub const EV_IPL: u32 = 0x0000_000D;
/// TCG EFI event type: Secure Boot / driver configuration variable.
pub const EV_EFI_VARIABLE_DRIVER_CONFIG: u32 = 0x8000_0001;
/// TCG EFI event type: UEFI boot order / boot option variable.
pub const EV_EFI_VARIABLE_BOOT: u32 = 0x8000_0002;
/// TCG EFI event type: UEFI Boot Services Application (bootloader/kernel stub).
pub const EV_EFI_BOOT_SERVICES_APPLICATION: u32 = 0x8000_0003;
/// TCG EFI event type: UEFI Boot Services Driver (DXE / Option-ROM).
pub const EV_EFI_BOOT_SERVICES_DRIVER: u32 = 0x8000_0004;
/// TCG EFI event type: UEFI Runtime Services Driver.
pub const EV_EFI_RUNTIME_SERVICES_DRIVER: u32 = 0x8000_0005;
/// TCG EFI event type: GPT disk partition layout event.
pub const EV_EFI_GPT_EVENT: u32 = 0x8000_0006;
/// TCG EFI event type: Secure Boot verification authority (`db` certificate/key).
pub const EV_EFI_VARIABLE_AUTHORITY: u32 = 0x8000_00E0;

/// Fixed byte header length of a single binary `TCG_PCR_EVENT2` record (`92` bytes):
/// `pcr_index(4) + event_type(4) + sha256(32) + sha384(48) + event_desc_len(4)`.
pub const EVENT_RECORD_HEADER_LEN: usize =
    4 + 4 + SHA256_DIGEST_LEN + SHA384_DIGEST_LEN + 4;

/// Maximum permitted `event_desc` byte length per record (`64 KiB`) to bound untrusted inputs.
pub const MAX_EVENT_DESC_LEN: usize = 64 * 1024;

/// Maximum permitted number of records decoded from a single untrusted binary event log.
pub const MAX_EVENT_LOG_RECORDS: usize = 16_384;

/// Returns a human-readable TCG specification label for a standard `event_type` code.
#[must_use]
pub const fn event_type_name(event_type: u32) -> &'static str {
    match event_type {
        EV_PREBOOT_CERT => "EV_PREBOOT_CERT",
        EV_POST_CODE => "EV_POST_CODE",
        EV_NO_ACTION => "EV_NO_ACTION",
        EV_SEPARATOR => "EV_SEPARATOR",
        EV_ACTION => "EV_ACTION",
        EV_S_CRTM_CONTENTS => "EV_S_CRTM_CONTENTS",
        EV_S_CRTM_VERSION => "EV_S_CRTM_VERSION",
        EV_IPL => "EV_IPL",
        EV_EFI_VARIABLE_DRIVER_CONFIG => "EV_EFI_VARIABLE_DRIVER_CONFIG",
        EV_EFI_VARIABLE_BOOT => "EV_EFI_VARIABLE_BOOT",
        EV_EFI_BOOT_SERVICES_APPLICATION => "EV_EFI_BOOT_SERVICES_APPLICATION",
        EV_EFI_BOOT_SERVICES_DRIVER => "EV_EFI_BOOT_SERVICES_DRIVER",
        EV_EFI_RUNTIME_SERVICES_DRIVER => "EV_EFI_RUNTIME_SERVICES_DRIVER",
        EV_EFI_GPT_EVENT => "EV_EFI_GPT_EVENT",
        EV_EFI_VARIABLE_AUTHORITY => "EV_EFI_VARIABLE_AUTHORITY",
        _ => "EV_UNKNOWN",
    }
}

/// Binary TCG PC Client dual-bank measured-boot record (`TCG_PCR_EVENT2`).
///
/// Wire encoding (little-endian integers per TCG PC Client Platform Firmware Profile):
/// - `pcr_index: u32` (4B LE)
/// - `event_type: u32` (4B LE)
/// - `sha256_digest: [u8; 32]` (32B)
/// - `sha384_digest: [u8; 48]` (48B)
/// - `event_desc_len: u32` (4B LE)
/// - `event_desc: [u8; event_desc_len]`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcgPcrEvent2 {
    /// Target PCR index (`0..24`).
    pub pcr_index: u32,
    /// TCG PC Client event type code (e.g., [`EV_S_CRTM_CONTENTS`], [`EV_IPL`]).
    pub event_type: u32,
    /// Measured SHA-256 digest extended into the SHA-256 PCR bank.
    #[serde(with = "serde_bytes::bytes32")]
    pub sha256_digest: [u8; SHA256_DIGEST_LEN],
    /// Measured SHA-384 digest extended into the SHA-384 PCR bank.
    #[serde(with = "serde_bytes::bytes48")]
    pub sha384_digest: [u8; SHA384_DIGEST_LEN],
    /// Raw event description / metadata bytes.
    #[serde(with = "serde_bytes::byte_vec")]
    pub event_desc: Vec<u8>,
}

impl TcgPcrEvent2 {
    /// Creates a [`TcgPcrEvent2`] by hashing raw `payload` bytes with both SHA-256 and SHA-384.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::InvalidPcrIndex`] if `pcr_index >= 24`, or
    /// [`TpmError::EventLogMalformed`] if `event_desc` exceeds [`MAX_EVENT_DESC_LEN`].
    pub fn from_measurement(
        pcr_index: u32,
        event_type: u32,
        payload: &[u8],
        event_desc: impl Into<Vec<u8>>,
    ) -> Result<Self> {
        let (sha256_digest, sha384_digest) = hash_measurement_dual(payload);
        Self::from_digests(
            pcr_index,
            event_type,
            sha256_digest,
            sha384_digest,
            event_desc,
        )
    }

    /// Creates a [`TcgPcrEvent2`] from precomputed dual-bank digests.
    ///
    /// # Errors
    ///
    /// Returns [`TpmError::InvalidPcrIndex`] if `pcr_index >= 24`, or
    /// [`TpmError::EventLogMalformed`] if `event_desc` exceeds [`MAX_EVENT_DESC_LEN`].
    pub fn from_digests(
        pcr_index: u32,
        event_type: u32,
        sha256_digest: [u8; SHA256_DIGEST_LEN],
        sha384_digest: [u8; SHA384_DIGEST_LEN],
        event_desc: impl Into<Vec<u8>>,
    ) -> Result<Self> {
        let _ = validate_pcr_index(pcr_index)?;
        let desc = event_desc.into();
        if desc.len() > MAX_EVENT_DESC_LEN {
            return Err(TpmError::EventLogMalformed {
                offset: 0,
                reason: "event description exceeds MAX_EVENT_DESC_LEN",
            });
        }
        Ok(Self {
            pcr_index,
            event_type,
            sha256_digest,
            sha384_digest,
            event_desc: desc,
        })
    }

    /// Formats `event_desc` as a lossy UTF-8 string for diagnostic logging.
    #[must_use]
    pub fn event_desc_lossy(&self) -> String {
        String::from_utf8_lossy(&self.event_desc).into_owned()
    }
}

/// Appends the binary encoding of a single [`TcgPcrEvent2`] record into `out`.
///
/// # Errors
///
/// Returns [`TpmError::InvalidPcrIndex`] if `event.pcr_index >= 24`, or
/// [`TpmError::EventLogMalformed`] if `event.event_desc.len() > MAX_EVENT_DESC_LEN`.
pub fn encode_event_record(event: &TcgPcrEvent2, out: &mut Vec<u8>) -> Result<()> {
    let _ = validate_pcr_index(event.pcr_index)?;
    if event.event_desc.len() > MAX_EVENT_DESC_LEN {
        return Err(TpmError::EventLogMalformed {
            offset: out.len(),
            reason: "event description exceeds MAX_EVENT_DESC_LEN",
        });
    }
    let Ok(desc_len) = u32::try_from(event.event_desc.len()) else {
        return Err(TpmError::EventLogMalformed {
            offset: out.len(),
            reason: "event description length overflow",
        });
    };
    out.extend_from_slice(&event.pcr_index.to_le_bytes());
    out.extend_from_slice(&event.event_type.to_le_bytes());
    out.extend_from_slice(&event.sha256_digest);
    out.extend_from_slice(&event.sha384_digest);
    out.extend_from_slice(&desc_len.to_le_bytes());
    out.extend_from_slice(&event.event_desc);
    Ok(())
}

/// Encodes a slice of [`TcgPcrEvent2`] records into a binary TCG event log stream.
///
/// # Errors
///
/// Returns [`TpmError::InvalidPcrIndex`] or [`TpmError::EventLogMalformed`] if any record
/// violates structural invariants.
pub fn encode_event_log(events: &[TcgPcrEvent2]) -> Result<Vec<u8>> {
    if events.len() > MAX_EVENT_LOG_RECORDS {
        return Err(TpmError::EventLogMalformed {
            offset: 0,
            reason: "event log exceeds MAX_EVENT_LOG_RECORDS",
        });
    }
    let mut total_bytes = 0usize;
    for ev in events {
        let rec_len = EVENT_RECORD_HEADER_LEN.saturating_add(ev.event_desc.len());
        total_bytes = total_bytes.saturating_add(rec_len);
    }
    let mut out = Vec::with_capacity(total_bytes);
    for ev in events {
        encode_event_record(ev, &mut out)?;
    }
    Ok(out)
}

/// Decodes a binary `TCG_PCR_EVENT2` stream with strict bounds and integrity checks.
///
/// Never panics on truncated, corrupted, or adversarial byte buffers.
///
/// # Errors
///
/// Returns [`TpmError::EventLogTruncated`] if a record header or description is truncated, or
/// [`TpmError::EventLogMalformed`] if a record has an invalid PCR index (`>= 24`), oversized
/// description length (`> MAX_EVENT_DESC_LEN`), or exceeds [`MAX_EVENT_LOG_RECORDS`].
pub fn decode_event_log(bytes: &[u8]) -> Result<Vec<TcgPcrEvent2>> {
    let mut events = Vec::new();
    let mut offset = 0usize;

    while offset < bytes.len() {
        if events.len() >= MAX_EVENT_LOG_RECORDS {
            return Err(TpmError::EventLogMalformed {
                offset,
                reason: "event log exceeds MAX_EVENT_LOG_RECORDS",
            });
        }
        let remaining = bytes.len() - offset;
        if remaining < EVENT_RECORD_HEADER_LEN {
            return Err(TpmError::EventLogTruncated {
                offset,
                expected: EVENT_RECORD_HEADER_LEN,
                available: remaining,
            });
        }

        let pcr_index = u32::from_le_bytes(read_fixed::<4>(bytes, offset)?);
        if validate_pcr_index(pcr_index).is_err() {
            return Err(TpmError::EventLogMalformed {
                offset,
                reason: "record pcr_index out of range (expected 0..24)",
            });
        }
        let event_type = u32::from_le_bytes(read_fixed::<4>(bytes, offset + 4)?);
        let sha256_digest = read_fixed::<SHA256_DIGEST_LEN>(bytes, offset + 8)?;
        let sha384_digest = read_fixed::<SHA384_DIGEST_LEN>(bytes, offset + 40)?;
        let desc_len_u32 = u32::from_le_bytes(read_fixed::<4>(bytes, offset + 88)?);
        let desc_len = desc_len_u32 as usize;
        if desc_len > MAX_EVENT_DESC_LEN {
            return Err(TpmError::EventLogMalformed {
                offset,
                reason: "record event_desc_len exceeds MAX_EVENT_DESC_LEN",
            });
        }

        let desc_start = offset + EVENT_RECORD_HEADER_LEN;
        let desc_end = desc_start
            .checked_add(desc_len)
            .ok_or(TpmError::EventLogMalformed {
                offset,
                reason: "record event_desc_len overflow",
            })?;
        let Some(desc_slice) = bytes.get(desc_start..desc_end) else {
            return Err(TpmError::EventLogTruncated {
                offset: desc_start,
                expected: desc_len,
                available: bytes.len().saturating_sub(desc_start),
            });
        };

        events.push(TcgPcrEvent2 {
            pcr_index,
            event_type,
            sha256_digest,
            sha384_digest,
            event_desc: desc_slice.to_vec(),
        });
        offset = desc_end;
    }

    Ok(events)
}

/// Replays a decoded sequence of [`TcgPcrEvent2`] records starting from a fresh zero-initialized
/// [`PcrBank`] across both SHA-256 and SHA-384 banks.
///
/// Per the TCG PC Client Specification, [`EV_NO_ACTION`] records are informational and do not
/// extend PCR registers.
///
/// # Errors
///
/// Returns [`TpmError::InvalidPcrIndex`] if any record references `pcr_index >= 24`.
pub fn replay_event_log(events: &[TcgPcrEvent2]) -> Result<PcrBank> {
    let mut bank = PcrBank::new();
    for ev in events {
        let _ = validate_pcr_index(ev.pcr_index)?;
        if ev.event_type == EV_NO_ACTION {
            continue;
        }
        let _ = bank.extend_dual(ev.pcr_index, &ev.sha256_digest, &ev.sha384_digest)?;
    }
    Ok(bank)
}

/// Verified outcome of replaying a binary TCG event log against a hardware-signed TPM quote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventLogReplayReport {
    /// Total number of `TCG_PCR_EVENT2` records parsed and processed.
    pub events_replayed: usize,
    /// PCR selection covered by the verified TPM quote.
    pub selection: PcrSelection,
    /// Replayed SHA-256 composite digest over `selection`.
    #[serde(with = "serde_bytes::bytes32")]
    pub replayed_composite_sha256: [u8; SHA256_DIGEST_LEN],
    /// Replayed SHA-384 composite digest over `selection`.
    #[serde(with = "serde_bytes::bytes48")]
    pub replayed_composite_sha384: [u8; SHA384_DIGEST_LEN],
    /// Complete 24-register dual-bank PCR snapshot produced by replaying the log.
    pub replayed_pcrs: PcrSnapshot,
    /// Constant-time match status for the SHA-256 bank.
    pub sha256_matched: bool,
    /// Constant-time match status for the SHA-384 bank.
    pub sha384_matched: bool,
}

/// Non-failing forensic audit comparing a replayed TCG event log against a verified TPM quote
/// and quote-authenticated PCR snapshot, including exact per-PCR diff pinpointing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventLogAudit {
    /// `true` if both SHA-256 and SHA-384 replayed composites match the hardware quote exactly.
    pub verified: bool,
    /// Total number of `TCG_PCR_EVENT2` records decoded from the log.
    pub events_replayed: usize,
    /// PCR selection enforced by the verified quote.
    pub selection: PcrSelection,
    /// Complete 24-register dual-bank PCR snapshot produced by replaying the log.
    pub replayed_pcrs: PcrSnapshot,
    /// Exact list of PCR indices where replayed values diverge from the attested PCR snapshot.
    pub diffs: Vec<PcrDiff>,
    /// Replayed SHA-256 composite digest.
    #[serde(with = "serde_bytes::bytes32")]
    pub replayed_composite_sha256: [u8; SHA256_DIGEST_LEN],
    /// Hardware-signed quote SHA-256 composite digest.
    #[serde(with = "serde_bytes::bytes32")]
    pub quote_composite_sha256: [u8; SHA256_DIGEST_LEN],
    /// Replayed SHA-384 composite digest.
    #[serde(with = "serde_bytes::bytes48")]
    pub replayed_composite_sha384: [u8; SHA384_DIGEST_LEN],
    /// Hardware-signed quote SHA-384 composite digest.
    #[serde(with = "serde_bytes::bytes48")]
    pub quote_composite_sha384: [u8; SHA384_DIGEST_LEN],
}

/// Decodes `event_log_bytes`, replays every event from zero-initialized PCRs through both
/// SHA-256 and SHA-384, and verifies in constant time that the resulting composite digests match
/// the hardware-signed [`VerifiedQuote`] exactly.
///
/// # Errors
///
/// Returns [`TpmError::EventLogTruncated`] or [`TpmError::EventLogMalformed`] if the binary log
/// cannot be decoded, or [`TpmError::EventLogTampered`] if the replayed PCR composite diverges
/// from the verified hardware TPM quote.
pub fn replay_and_verify(
    event_log_bytes: &[u8],
    verified_quote: &VerifiedQuote,
) -> Result<EventLogReplayReport> {
    let events = decode_event_log(event_log_bytes)?;
    let replayed_bank = replay_event_log(&events)?;
    let selection = verified_quote.selection();
    let replayed_256 = replayed_bank.compute_composite_digest(selection);
    let replayed_384 = replayed_bank.compute_composite_sha384(selection);

    let sha256_matched = ct_eq_sha256(&replayed_256, verified_quote.composite_sha256());
    let sha384_matched = ct_eq_sha384(&replayed_384, verified_quote.composite_sha384());

    if !sha256_matched || !sha384_matched {
        return Err(TpmError::EventLogTampered {
            mismatched_pcrs: Vec::new(),
            bank: mismatch_bank_label(sha256_matched, sha384_matched),
        });
    }

    Ok(EventLogReplayReport {
        events_replayed: events.len(),
        selection,
        replayed_composite_sha256: replayed_256,
        replayed_composite_sha384: replayed_384,
        replayed_pcrs: replayed_bank.snapshot(),
        sha256_matched,
        sha384_matched,
    })
}

/// Verifies a binary TCG event log against a hardware-signed [`VerifiedQuote`] **and** a
/// quote-authenticated [`PcrSnapshot`], pinpointing the exact mismatched PCR index(es) when the
/// event log has been spoofed or had measurements omitted.
///
/// First authenticates `reported_pcrs` against `verified_quote` in constant time so an untrusted
/// host cannot forge the PCR snapshot; then replays `event_log_bytes` and diffs every selected
/// PCR.
///
/// # Errors
///
/// - [`TpmError::PcrDigestMismatch`] if `reported_pcrs` does not match `verified_quote`'s signed
///   SHA-256 and SHA-384 composite digests
/// - [`TpmError::EventLogTruncated`] / [`TpmError::EventLogMalformed`] on corrupt log bytes
/// - [`TpmError::EventLogTampered`] with populated `mismatched_pcrs` pinpointing every diverged
///   PCR index
pub fn replay_and_verify_with_snapshot(
    event_log_bytes: &[u8],
    verified_quote: &VerifiedQuote,
    reported_pcrs: &PcrSnapshot,
) -> Result<EventLogReplayReport> {
    let audit = audit_event_log_against_snapshot(event_log_bytes, verified_quote, reported_pcrs)?;
    if !audit.verified {
        let sha256_ok = ct_eq_sha256(
            &audit.replayed_composite_sha256,
            &audit.quote_composite_sha256,
        );
        let sha384_ok = ct_eq_sha384(
            &audit.replayed_composite_sha384,
            &audit.quote_composite_sha384,
        );
        let mismatched_pcrs = audit.diffs.iter().map(|d| d.pcr_index).collect();
        return Err(TpmError::EventLogTampered {
            mismatched_pcrs,
            bank: mismatch_bank_label(sha256_ok, sha384_ok),
        });
    }

    Ok(EventLogReplayReport {
        events_replayed: audit.events_replayed,
        selection: audit.selection,
        replayed_composite_sha256: audit.replayed_composite_sha256,
        replayed_composite_sha384: audit.replayed_composite_sha384,
        replayed_pcrs: audit.replayed_pcrs,
        sha256_matched: true,
        sha384_matched: true,
    })
}

/// Performs a full forensic audit comparing `event_log_bytes` against `verified_quote` and
/// `reported_pcrs`, returning detailed [`PcrDiff`] entries without failing on tamper divergence.
///
/// # Errors
///
/// Returns [`TpmError::PcrDigestMismatch`] if `reported_pcrs` fails authentication against
/// `verified_quote`, or [`TpmError::EventLogTruncated`] / [`TpmError::EventLogMalformed`] if
/// `event_log_bytes` cannot be decoded.
pub fn audit_event_log_against_snapshot(
    event_log_bytes: &[u8],
    verified_quote: &VerifiedQuote,
    reported_pcrs: &PcrSnapshot,
) -> Result<EventLogAudit> {
    let selection = verified_quote.selection();

    let snap_256 = reported_pcrs.compute_composite_digest(selection);
    let snap_384 = reported_pcrs.compute_composite_sha384(selection);
    let snap_256_ok = ct_eq_sha256(&snap_256, verified_quote.composite_sha256());
    let snap_384_ok = ct_eq_sha384(&snap_384, verified_quote.composite_sha384());
    if !snap_256_ok || !snap_384_ok {
        return Err(TpmError::PcrDigestMismatch {
            pcr_index: None,
            bank: mismatch_bank_label(snap_256_ok, snap_384_ok),
        });
    }

    let events = decode_event_log(event_log_bytes)?;
    let replayed_bank = replay_event_log(&events)?;
    let replayed_snap = replayed_bank.snapshot();
    let replayed_256 = replayed_bank.compute_composite_digest(selection);
    let replayed_384 = replayed_bank.compute_composite_sha384(selection);

    let sha256_ok = ct_eq_sha256(&replayed_256, verified_quote.composite_sha256());
    let sha384_ok = ct_eq_sha384(&replayed_384, verified_quote.composite_sha384());
    let diffs = diff_pcr_snapshots(reported_pcrs, &replayed_snap, selection);

    Ok(EventLogAudit {
        verified: sha256_ok && sha384_ok && diffs.is_empty(),
        events_replayed: events.len(),
        selection,
        replayed_pcrs: replayed_snap,
        diffs,
        replayed_composite_sha256: replayed_256,
        quote_composite_sha256: *verified_quote.composite_sha256(),
        replayed_composite_sha384: replayed_384,
        quote_composite_sha384: *verified_quote.composite_sha384(),
    })
}

const fn mismatch_bank_label(sha256_ok: bool, sha384_ok: bool) -> &'static str {
    match (sha256_ok, sha384_ok) {
        (false, false) => "SHA-256+SHA-384",
        (false, true) => "SHA-256",
        (true, false) => "SHA-384",
        (true, true) => "NONE",
    }
}

fn read_fixed<const N: usize>(bytes: &[u8], offset: usize) -> Result<[u8; N]> {
    let end = offset
        .checked_add(N)
        .ok_or(TpmError::EventLogTruncated {
            offset,
            expected: N,
            available: bytes.len().saturating_sub(offset),
        })?;
    let slice = bytes
        .get(offset..end)
        .ok_or(TpmError::EventLogTruncated {
            offset,
            expected: N,
            available: bytes.len().saturating_sub(offset),
        })?;
    slice.try_into().map_err(|_| TpmError::EventLogTruncated {
        offset,
        expected: N,
        available: bytes.len().saturating_sub(offset),
    })
}
