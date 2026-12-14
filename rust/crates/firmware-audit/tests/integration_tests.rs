#![forbid(unsafe_code)]
//! Comprehensive integration tests for `firmware-audit`.

use firmware_audit::{
    audit_acpi_pcie_bootguard, audit_flash_padding, audit_full_platform, audit_spi_image,
    build_boot_measurements, build_clean_acpi_pcie_manifest, build_clean_isolation_manifest,
    build_golden_baseline, build_module_hex_diffs, build_scenario, compare_event_logs,
    decode_spi_image, diff_against_golden, encode_spi_image, forensic_hex_diff,
    generate_firmware_sbom, generate_signed_firmware_sbom, list_scenario_ids, run_all_scenarios,
    shannon_entropy_bits_per_byte, sign_cvm_report, verify_cvm_report, verify_firmware_sbom,
    verify_isolation, AcpiPcieAuditReport, AcpiPcieManifest, AssuranceVerdict, BootGuardProfile,
    CvmArchitecture, CvmAttestationReport, CvmAuditInput, CvmFailureKind, CvmMinTcbPolicy,
    CvmVerificationReport, FindingSeverity, FirmwareAuditReport, FirmwareError, FirmwareModule,
    FirmwareSbom, FirmwareStage, FullPlatformAuditInput, GoldenDiffKind, GoldenManifest,
    IsolationManifest, IsolationViolationKind, MemoryDomain, MemoryPermissions, MemoryRegion,
    PlatformHardwareFindingKind, Result, ScenarioBundle, SmmLockState, SpiFirmwareImage,
    StageVerdict, DEFAULT_SBOM_AUTHOR, ERASED_FLASH_BYTE, SBOM_SCHEMA_VERSION,
    SCENARIO_BOOTGUARD_DOWNGRADE, SCENARIO_CVM_DEBUG_LEAK, SCENARIO_DBX_ROLLBACK,
    SCENARIO_DICE_IDENTITY_DRIFT, SCENARIO_EVENTLOG_SPOOF, SCENARIO_EVIL_MAID,
    SCENARIO_FAKE_AIK_SPOOF, SCENARIO_HEALTHY, SCENARIO_IDS, SCENARIO_PCIE_DMA_ACS_BYPASS,
    SCENARIO_ROGUE_DXE, SCENARIO_SMM_IOMMU_BREACH, SCENARIO_SUPPLY_CHAIN_MULTI,
};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};

fn ser_err(err: serde_json::Error) -> FirmwareError {
    FirmwareError::Serialization(err.to_string())
}

#[test]
fn spi_image_binary_encode_decode_roundtrip_and_json() -> Result<()> {
    let base = build_golden_baseline(2026);
    let encoded = encode_spi_image(&base.image);
    assert_eq!(encoded.len(), base.image.header.total_size as usize);
    assert_eq!(&encoded[..4], b"FVH1");

    let decoded = decode_spi_image(&encoded)?;
    assert_eq!(decoded, base.image);
    assert_eq!(decoded.modules.len(), 7);
    assert_eq!(decoded.trailing_padding.len(), 2048);

    let json = serde_json::to_string(&decoded).map_err(ser_err)?;
    let from_json: SpiFirmwareImage = serde_json::from_str(&json).map_err(ser_err)?;
    assert_eq!(from_json, decoded);
    Ok(())
}

#[test]
fn spi_image_rejects_bad_magic_and_unsupported_version() {
    let base = build_golden_baseline(101);
    let mut bad_magic = encode_spi_image(&base.image);
    bad_magic[0] = b'X';
    assert!(matches!(
        decode_spi_image(&bad_magic),
        Err(FirmwareError::InvalidMagic { expected: "FVH1", .. })
    ));

    let mut bad_ver = encode_spi_image(&base.image);
    bad_ver[4] = 9;
    bad_ver[5] = 0;
    assert!(matches!(
        decode_spi_image(&bad_ver),
        Err(FirmwareError::UnsupportedVersion { version: 9 })
    ));
}

#[test]
fn spi_image_rejects_corrupt_header_crc32_and_reserved_flags() {
    let base = build_golden_baseline(202);
    let mut corrupt = encode_spi_image(&base.image);
    // Flip 1 bit in the platform_id bytes inside the header prefix.
    corrupt[9] ^= 0x01;
    assert!(matches!(
        decode_spi_image(&corrupt),
        Err(FirmwareError::CorruptHeaderCrc { .. })
    ));

    // Set reserved flag bit (bit 7) and verify invalid field rejection.
    let mut bad_flags = encode_spi_image(&base.image);
    let plat_len = u16::from_le_bytes([bad_flags[6], bad_flags[7]]) as usize;
    let flags_offset = 8 + plat_len + 4;
    bad_flags[flags_offset] |= 0x80;
    assert!(matches!(
        decode_spi_image(&bad_flags),
        Err(FirmwareError::InvalidField {
            field: "smm_flags",
            ..
        })
    ));
}

#[test]
fn spi_image_rejects_truncation_every_prefix_and_extra_trailing_bytes() {
    let base = build_golden_baseline(303);
    let encoded = encode_spi_image(&base.image);

    // Truncating at every single byte offset must return Err and never panic.
    for cut in 0..encoded.len() {
        let res = decode_spi_image(&encoded[..cut]);
        assert!(res.is_err(), "expected truncation error at len {cut}");
    }

    // Extra trailing bytes beyond total_size must be rejected cleanly.
    let mut extended = encoded;
    extended.push(0xAA);
    assert!(matches!(
        decode_spi_image(&extended),
        Err(FirmwareError::SizeMismatch { .. })
    ));
}

#[test]
fn spi_image_rejects_invalid_stage_and_pcr_out_of_range() {
    let base = build_golden_baseline(404);
    let mut img = base.image;
    img.modules[0].pcr_target = 99;
    img.finalize_header();
    let encoded = encode_spi_image(&img);
    assert!(matches!(
        decode_spi_image(&encoded),
        Err(FirmwareError::InvalidField {
            field: "module.pcr_target",
            ..
        })
    ));
    assert!(matches!(
        FirmwareStage::from_code(77),
        Err(FirmwareError::InvalidStageCode { code: 77 })
    ));
}

#[test]
fn secure_boot_valid_pk_kek_db_chain_and_all_stages_verified() {
    let base = build_golden_baseline(505);
    let chain = base.keystore.verify_trust_chain();
    assert!(chain.valid);
    assert!(chain.pk_valid);
    assert_eq!(chain.valid_kek_ids.len(), 1);
    assert_eq!(chain.valid_db_ids.len(), 1);
    assert!(chain.errors.is_empty());

    let report = base.keystore.verify_image(&base.image);
    assert!(report.passed);
    assert_eq!(report.stage_results.len(), 7);
    for stage in &report.stage_results {
        assert_eq!(stage.verdict, StageVerdict::Verified);
        assert!(stage.failures.is_empty());
    }
}

#[test]
fn secure_boot_detects_unsigned_module() {
    let base = build_golden_baseline(606);
    let unsigned = FirmwareModule::new_unsigned(
        "cccccccc000040008000000000000011",
        "unsigned_dxe.efi",
        FirmwareStage::DxeDriver,
        4,
        b"SYNTH-UNSIGNED-DXE-PAYLOAD".to_vec(),
    );
    let res = base.keystore.verify_module(&unsigned, base.keystore.min_svn);
    assert_eq!(res.verdict, StageVerdict::UnsignedModule);
    assert!(res.failures.contains(&StageVerdict::UnsignedModule));

    // Also reject signed=true with missing signature bytes.
    let mut missing_sig = unsigned;
    missing_sig.signed = true;
    let res2 = base
        .keystore
        .verify_module(&missing_sig, base.keystore.min_svn);
    assert_eq!(res2.verdict, StageVerdict::UnsignedModule);
}

#[test]
fn secure_boot_detects_untrusted_signer_and_forged_kek_endorsement() {
    let mut base = build_golden_baseline(707);
    let mut rogue_signed = base.image.modules[2].clone();
    base.untrusted_key.sign_module(&mut rogue_signed);

    let res = base
        .keystore
        .verify_module(&rogue_signed, base.keystore.min_svn);
    assert_eq!(res.verdict, StageVerdict::UntrustedSigner);
    assert!(res.failures.contains(&StageVerdict::UntrustedSigner));

    // Corrupting the KEK endorsement signature on the db record invalidates the db key.
    base.keystore.allowed_db[0].endorsement_sig[0] ^= 0xFF;
    let chain = base.keystore.verify_trust_chain();
    assert!(!chain.valid);
    assert!(chain.valid_db_ids.is_empty());

    let report = base.keystore.verify_image(&base.image);
    assert!(!report.passed);
    assert!(report
        .stage_results
        .iter()
        .all(|r| r.verdict == StageVerdict::UntrustedSigner));
}

#[test]
fn secure_boot_detects_invalid_signature_on_tampered_sig_or_payload() {
    let base = build_golden_baseline(808);

    // Case 1: Flip 1 bit in Ed25519 signature bytes directly.
    let mut bad_sig = base.image.modules[4].clone();
    if let Some(sig) = &mut bad_sig.ed25519_sig {
        sig[17] ^= 0x08;
    }
    let res_sig = base.keystore.verify_module(&bad_sig, base.keystore.min_svn);
    assert_eq!(res_sig.verdict, StageVerdict::InvalidSignature);
    assert_eq!(res_sig.failures, vec![StageVerdict::InvalidSignature]);

    // Case 2: Flip 1 bit in payload and recompute header hashes without OEM key.
    let mut patched = base.image.modules[5].clone();
    patched.payload[32] ^= 0x02;
    patched.recompute_digests();
    let res_patch = base.keystore.verify_module(&patched, base.keystore.min_svn);
    assert_eq!(res_patch.verdict, StageVerdict::InvalidSignature);
    assert_eq!(res_patch.failures, vec![StageVerdict::InvalidSignature]);
}

#[test]
fn secure_boot_detects_revoked_dbx_digest_sha384_and_revoked_key_id() {
    let mut base = build_golden_baseline(909);

    // SHA-256 dbx match on pre-revoked legacy bootloader.
    let res_256 = base
        .keystore
        .verify_module(&base.revoked_old_bootloader, base.keystore.min_svn);
    assert_eq!(res_256.verdict, StageVerdict::RevokedDbx);
    assert!(res_256.failures.contains(&StageVerdict::RevokedDbx));
    assert!(res_256.failures.contains(&StageVerdict::SvnRollback));
    assert!(res_256.dbx_match_reason.is_some());

    // SHA-384 dbx match on a current SVN=4 module.
    let kernel = base.image.modules[5].clone();
    base.keystore
        .revoked_dbx
        .revoke_sha384(&kernel.actual_sha384(), "Revoked SHA-384 advisory");
    let res_384 = base.keystore.verify_module(&kernel, base.keystore.min_svn);
    assert_eq!(res_384.verdict, StageVerdict::RevokedDbx);
    assert_eq!(res_384.failures, vec![StageVerdict::RevokedDbx]);

    // Key-ID revocation in dbx revokes all modules signed by that key.
    base.keystore
        .revoked_dbx
        .revoke_key_id(base.db_key.key_id());
    let res_key = base
        .keystore
        .verify_module(&base.image.modules[0], base.keystore.min_svn);
    assert_eq!(res_key.verdict, StageVerdict::RevokedDbx);
}

#[test]
fn secure_boot_detects_svn_rollback_even_when_header_downgraded() {
    let base = build_golden_baseline(1010);
    let mut img = base.image;
    img.header.min_security_version = 1; // Attacker tries to downgrade SPI header min_svn.

    let mut old_dxe = FirmwareModule::new_unsigned(
        "1a000003c0de40008000000000000003",
        "DxeCore.efi",
        FirmwareStage::DxeDriver,
        2, // Below hardware keystore min_svn (3)
        b"VERIBOOT-OLDER-SIGNED-DXECORE-SVN2".to_vec(),
    );
    base.db_key.sign_module(&mut old_dxe);
    img.modules[2] = old_dxe;
    img.finalize_header();

    let report = base.keystore.verify_image(&img);
    assert!(!report.passed);
    assert_eq!(report.effective_min_svn, 3);
    assert_eq!(report.stage_results[2].verdict, StageVerdict::SvnRollback);
    assert_eq!(
        report.stage_results[2].failures,
        vec![StageVerdict::SvnRollback]
    );
}

#[test]
fn secure_boot_detects_hash_mismatch_sha256_and_sha384() {
    let base = build_golden_baseline(1111);

    // Mutate payload without updating declared SHA-256/SHA-384.
    let mut bad_payload = base.image.modules[1].clone();
    bad_payload.payload[12] ^= 0x40;
    let res1 = base
        .keystore
        .verify_module(&bad_payload, base.keystore.min_svn);
    assert_eq!(res1.verdict, StageVerdict::HashMismatch);
    assert!(res1.failures.contains(&StageVerdict::HashMismatch));
    assert!(res1.failures.contains(&StageVerdict::InvalidSignature));

    // Corrupt only declared SHA-384 while leaving payload & signature untouched.
    let mut bad_sha384 = base.image.modules[1].clone();
    bad_sha384.sha384[0] ^= 0x01;
    let res2 = base
        .keystore
        .verify_module(&bad_sha384, base.keystore.min_svn);
    assert_eq!(res2.verdict, StageVerdict::HashMismatch);
    assert_eq!(res2.failures, vec![StageVerdict::HashMismatch]);
}

#[test]
fn signing_key_pair_debug_redacts_secret_material() {
    let base = build_golden_baseline(1212);
    let dbg_pk = format!("{:?}", base.pk_key);
    let dbg_db = format!("{:?}", base.db_key);
    assert!(dbg_pk.contains("[REDACTED]"));
    assert!(dbg_db.contains("[REDACTED]"));
    assert!(dbg_pk.contains("veriboot-pk-root-2026"));
}

#[test]
fn golden_manifest_pinpoints_exact_1bit_patch_offset_and_hamming_delta() {
    let base = build_golden_baseline(1313);
    let mut img = base.image;
    let offset = 0x73usize;
    let before = img.modules[2].payload[offset];
    img.modules[2].payload[offset] ^= 0x04;
    let after = img.modules[2].payload[offset];
    img.modules[2].recompute_digests();
    img.finalize_header();

    let diff = diff_against_golden(&img, None, &base.golden_manifest);
    assert!(!diff.matches_golden);
    assert!(!diff.image_blake3_match);
    assert_eq!(diff.diffs.len(), 1);

    let entry = &diff.diffs[0];
    assert_eq!(entry.kind, GoldenDiffKind::PayloadModified);
    assert_eq!(entry.module_name, "DxeCore.efi");
    assert_eq!(entry.first_diff_offset, Some(offset));
    assert_eq!(entry.changed_bytes, 1);
    assert_eq!(entry.changed_bits, 1);
    assert_eq!(entry.expected_byte, Some(before));
    assert_eq!(entry.actual_byte, Some(after));
}

#[test]
fn golden_manifest_detects_unexpected_missing_and_metadata_drift() {
    let base = build_golden_baseline(1414);
    let mut img = base.image;

    // Remove OptionRom, mutate Initramfs SVN metadata, and inject an unexpected DXE driver.
    img.modules.remove(3);
    img.modules[5].security_version = 99;
    img.modules.push(FirmwareModule::new_unsigned(
        "f00dbabe0000400080000000000000ff",
        "extra_driver.efi",
        FirmwareStage::DxeDriver,
        4,
        b"SYNTH-EXTRA-MODULE".to_vec(),
    ));
    img.finalize_header();

    let diff = diff_against_golden(&img, None, &base.golden_manifest);
    assert!(!diff.matches_golden);
    assert!(diff
        .diffs
        .iter()
        .any(|d| d.kind == GoldenDiffKind::MissingModule && d.module_name == "NvmeOpRom.efi"));
    assert!(diff
        .diffs
        .iter()
        .any(|d| d.kind == GoldenDiffKind::MetadataChanged
            && d.module_name == "initramfs-microhv.img"));
    assert!(diff.diffs.iter().any(|d| d.kind == GoldenDiffKind::UnexpectedModule
        && d.module_name == "extra_driver.efi"));
}

#[test]
fn flash_padding_entropy_erased_ff_clean_vs_high_entropy_blob_flagged() {
    // Empty padding: 0.0 entropy, clean.
    assert_eq!(shannon_entropy_bits_per_byte(&[]), 0.0);
    let empty_rep = audit_flash_padding(&[]);
    assert!(!empty_rep.suspicious);

    // Uniform 0xFF erased SPI-NOR flash: exact 0.0 bits/byte, 0 non-erased bytes, clean.
    let erased = vec![ERASED_FLASH_BYTE; 4096];
    let erased_rep = audit_flash_padding(&erased);
    assert_eq!(erased_rep.shannon_entropy, 0.0);
    assert_eq!(erased_rep.non_erased_bytes, 0);
    assert!(!erased_rep.suspicious);

    // Uniformly random 4 KiB hidden encrypted blob: > 7.5 bits/byte -> flagged!
    let mut rng = ChaCha20Rng::seed_from_u64(0xE470_1515);
    let mut hidden_blob = vec![0u8; 4096];
    rng.fill_bytes(&mut hidden_blob);
    let blob_rep = audit_flash_padding(&hidden_blob);
    assert!(blob_rep.shannon_entropy > 7.5);
    assert!(blob_rep.suspicious);

    // Tiny (< 32 byte) high-entropy slice does not trigger false positive.
    let short_rep = audit_flash_padding(&hidden_blob[..16]);
    assert!(!short_rep.suspicious);
}

#[test]
fn isolation_clean_five_domain_manifest_passes_with_sorted_svg_map() {
    let manifest = build_clean_isolation_manifest();
    let report = verify_isolation(&manifest);

    assert!(report.passed);
    assert_eq!(report.domains_checked, 5);
    assert_eq!(report.regions_checked, 10);
    assert!(report.violations.is_empty());
    assert_eq!(report.domain_map.len(), 10);
    assert!(report.domain_map.iter().all(|e| !e.has_violation));

    // Confirm domain_map is strictly ordered by physical base address for SVG layout.
    for pair in report.domain_map.windows(2) {
        assert!(pair[0].base <= pair[1].base);
    }
}

#[test]
fn isolation_detects_dma_overlapping_kernel_smm_hypervisor_and_enclave() {
    let mut manifest = build_clean_isolation_manifest();
    manifest.regions.push(MemoryRegion {
        label: "ROGUE_DMA_KERNEL".to_owned(),
        domain: MemoryDomain::DmaDevice,
        base: 0x1080_0000,
        size: 0x0010_0000,
        perms: MemoryPermissions::dma_rw(),
    });
    manifest.regions.push(MemoryRegion {
        label: "ROGUE_DMA_SMM".to_owned(),
        domain: MemoryDomain::DmaDevice,
        base: 0x7F10_0000,
        size: 0x0001_0000,
        perms: MemoryPermissions::dma_rw(),
    });
    manifest.regions.push(MemoryRegion {
        label: "ROGUE_DMA_HYPERVISOR".to_owned(),
        domain: MemoryDomain::DmaDevice,
        base: 0x8020_0000,
        size: 0x0002_0000,
        perms: MemoryPermissions::dma_rw(),
    });
    manifest.regions.push(MemoryRegion {
        label: "ROGUE_DMA_ENCLAVE".to_owned(),
        domain: MemoryDomain::DmaDevice,
        base: 0x9050_0000,
        size: 0x0004_0000,
        perms: MemoryPermissions::dma_rw(),
    });

    let report = verify_isolation(&manifest);
    assert!(!report.passed);
    let overlaps: Vec<_> = report
        .violations
        .iter()
        .filter(|v| v.kind == IsolationViolationKind::DomainOverlap)
        .collect();
    assert_eq!(overlaps.len(), 4);

    for expected_target in [
        MemoryDomain::OsKernel,
        MemoryDomain::SmmSmram,
        MemoryDomain::Hypervisor,
        MemoryDomain::SecureEnclave,
    ] {
        assert!(overlaps.iter().any(|v| (v.primary_domain == expected_target
            && v.secondary_domain == Some(MemoryDomain::DmaDevice))
            || (v.primary_domain == MemoryDomain::DmaDevice
                && v.secondary_domain == Some(expected_target))));
    }
}

#[test]
fn isolation_detects_kernel_overlapping_hypervisor_enclave_and_smm() {
    let mut manifest = build_clean_isolation_manifest();
    manifest.regions.push(MemoryRegion {
        label: "KERNEL_BREACH_HV".to_owned(),
        domain: MemoryDomain::OsKernel,
        base: 0x8000_0000,
        size: 0x0001_0000,
        perms: MemoryPermissions::rw(),
    });
    manifest.regions.push(MemoryRegion {
        label: "KERNEL_BREACH_ENCLAVE".to_owned(),
        domain: MemoryDomain::OsKernel,
        base: 0x9000_0000,
        size: 0x0001_0000,
        perms: MemoryPermissions::rw(),
    });
    manifest.regions.push(MemoryRegion {
        label: "KERNEL_BREACH_SMM".to_owned(),
        domain: MemoryDomain::OsKernel,
        base: 0x7F00_0000,
        size: 0x0001_0000,
        perms: MemoryPermissions::rw(),
    });

    let report = verify_isolation(&manifest);
    assert!(!report.passed);
    assert_eq!(report.violations.len(), 3);
    for v in &report.violations {
        assert_eq!(v.kind, IsolationViolationKind::DomainOverlap);
        assert_eq!(v.overlap_size, Some(0x0001_0000));
    }
    assert!(report
        .domain_map
        .iter()
        .any(|e| e.label == "MICROHV_EPT_CODE" && e.has_violation));
    assert!(report
        .domain_map
        .iter()
        .any(|e| e.label == "ENCLAVE_TEE_CODE" && e.has_violation));
}

#[test]
fn isolation_detects_wx_violations_across_all_privileged_domains() {
    let mut manifest = build_clean_isolation_manifest();
    for region in &mut manifest.regions {
        if matches!(
            region.label.as_str(),
            "TSEG_SMRAM_CODE" | "MICROHV_EPT_CODE" | "ENCLAVE_TEE_CODE"
        ) {
            region.perms.write = true;
            region.perms.execute = true;
        }
    }

    let report = verify_isolation(&manifest);
    assert!(!report.passed);
    let wx: Vec<_> = report
        .violations
        .iter()
        .filter(|v| v.kind == IsolationViolationKind::WxViolation)
        .collect();
    assert_eq!(wx.len(), 3);
    let has_domain = |d| wx.iter().any(|v| v.primary_domain == d);
    assert!(has_domain(MemoryDomain::SmmSmram));
    assert!(has_domain(MemoryDomain::Hypervisor));
    assert!(has_domain(MemoryDomain::SecureEnclave));
}

#[test]
fn isolation_detects_smm_locks_dma_exposure_and_invalid_regions() {
    let manifest = IsolationManifest {
        smm_locks: SmmLockState {
            smm_d_lck: false,
            smm_tseg_locked: false,
            smm_rwx_present: true,
        },
        regions: vec![
            MemoryRegion {
                label: "EXPOSED_KERNEL".to_owned(),
                domain: MemoryDomain::OsKernel,
                base: 0x1000_0000,
                size: 0x0010_0000,
                perms: MemoryPermissions::dma_rw(),
            },
            MemoryRegion {
                label: "OVERFLOW_REGION".to_owned(),
                domain: MemoryDomain::Hypervisor,
                base: u64::MAX - 16,
                size: 64,
                perms: MemoryPermissions::rx(),
            },
            MemoryRegion {
                label: "ZERO_REGION".to_owned(),
                domain: MemoryDomain::SecureEnclave,
                base: 0x2000_0000,
                size: 0,
                perms: MemoryPermissions::rw(),
            },
        ],
    };

    let report = verify_isolation(&manifest);
    assert!(!report.passed);
    let kinds: Vec<_> = report.violations.iter().map(|v| v.kind).collect();
    assert!(kinds.contains(&IsolationViolationKind::SmmUnlocked));
    assert!(kinds.contains(&IsolationViolationKind::SmmTsegUnlocked));
    assert!(kinds.contains(&IsolationViolationKind::SmmRwxPresent));
    assert!(kinds.contains(&IsolationViolationKind::DmaExposure));
    assert_eq!(
        kinds
            .iter()
            .filter(|&&k| k == IsolationViolationKind::InvalidRegion)
            .count(),
        2
    );
}

#[test]
fn boot_measurements_emit_expected_pcrs_and_reflect_1bit_payload_patch() {
    let base = build_golden_baseline(2121);
    let golden_meas = build_boot_measurements(&base.image, &base.keystore);
    assert_eq!(golden_meas.len(), 9); // PCR1 + PCR7 + 7 firmware modules

    let pcrs: Vec<u32> = golden_meas.iter().map(|m| m.pcr_index).collect();
    assert_eq!(pcrs, vec![1, 7, 0, 0, 0, 2, 4, 8, 9]);

    let mut patched = base.image;
    patched.modules[5].payload[0] ^= 0x01; // OsKernel (PCR 8)
    let patched_meas = build_boot_measurements(&patched, &base.keystore);

    let desync = compare_event_logs(&patched_meas, &golden_meas);
    assert!(!desync.synchronized);
    assert_eq!(desync.diverged_pcrs, vec![8]);
    assert_eq!(desync.mismatches.len(), 1);
    assert_eq!(desync.mismatches[0].pcr_index, 8);
}

#[test]
fn event_log_replay_cross_check_synchronized_vs_omitted_entry() {
    let base = build_golden_baseline(2222);
    let meas = build_boot_measurements(&base.image, &base.keystore);

    let ok = compare_event_logs(&meas, &meas);
    assert!(ok.synchronized);
    assert!(ok.diverged_pcrs.is_empty());
    assert!(ok.mismatches.is_empty());

    // Omitting the last event (PCR 9 Initramfs) must desync PCR 9.
    let truncated = &meas[..meas.len() - 1];
    let bad = compare_event_logs(&meas, truncated);
    assert!(!bad.synchronized);
    assert_eq!(bad.diverged_pcrs, vec![9]);
    assert_eq!(bad.mismatches.len(), 1);
    assert!(bad.mismatches[0].claimed_sha256_hex.is_none());
}

#[test]
fn scenario_1_healthy_measured_boot_is_100_assured() -> Result<()> {
    let bundle = build_scenario(SCENARIO_HEALTHY, 2026)?;
    let r = &bundle.audit_report;

    assert_eq!(bundle.id, SCENARIO_HEALTHY);
    assert_eq!(r.assurance_score, 100);
    assert_eq!(r.verdict, AssuranceVerdict::Assured);
    assert!(r.findings.is_empty());
    assert!(r.secure_boot.passed);
    assert!(r.isolation.passed);
    assert!(!r.padding_entropy.suspicious);
    assert_eq!(r.padding_entropy.shannon_entropy, 0.0);
    assert!(r
        .golden_diff
        .as_ref()
        .is_some_and(|g| g.matches_golden && g.image_blake3_match));
    assert_eq!(r.boot_measurements.len(), 9);
    Ok(())
}

#[test]
fn scenario_2_evil_maid_spi_patch_caught_by_sig_golden_and_pcr() -> Result<()> {
    let healthy = build_scenario(SCENARIO_HEALTHY, 2026)?;
    let evil = build_scenario(SCENARIO_EVIL_MAID, 2026)?;
    let r = &evil.audit_report;

    assert_eq!(r.verdict, AssuranceVerdict::Compromised);
    assert_eq!(r.assurance_score, 45);
    assert!(!r.secure_boot.passed);
    assert!(r
        .findings
        .iter()
        .any(|f| f.code == "SB_INVALID_SIGNATURE" && f.severity == FindingSeverity::Critical));
    assert!(r
        .findings
        .iter()
        .any(|f| f.code == "GOLDEN_PAYLOAD_PATCH" && f.subject == "vmlinuz-veriboot"));

    let diff = r
        .golden_diff
        .as_ref()
        .ok_or(FirmwareError::InvalidField {
            field: "golden_diff",
            reason: "missing golden diff report",
        })?;
    assert!(!diff.matches_golden);
    assert_eq!(diff.diffs.len(), 1);
    assert_eq!(diff.diffs[0].first_diff_offset, Some(64));
    assert_eq!(diff.diffs[0].changed_bytes, 1);
    assert_eq!(diff.diffs[0].changed_bits, 1);

    let pcr_cmp = compare_event_logs(
        &r.boot_measurements,
        &healthy.audit_report.boot_measurements,
    );
    assert_eq!(pcr_cmp.diverged_pcrs, vec![8]);
    Ok(())
}

#[test]
fn scenario_3_rogue_unsigned_dxe_caught_as_critical_unsigned() -> Result<()> {
    let healthy = build_scenario(SCENARIO_HEALTHY, 2026)?;
    let rogue = build_scenario(SCENARIO_ROGUE_DXE, 2026)?;
    let r = &rogue.audit_report;

    assert_eq!(r.verdict, AssuranceVerdict::Compromised);
    assert!(!r.secure_boot.passed);
    assert!(r
        .secure_boot
        .stage_results
        .iter()
        .any(|s| s.module_name == "evil_dxe_hook.efi"
            && s.verdict == StageVerdict::UnsignedModule));
    assert!(r.findings.iter().any(|f| f.code == "SB_UNSIGNED_MODULE"
        && f.severity == FindingSeverity::Critical
        && f.subject == "evil_dxe_hook.efi"));
    assert!(r
        .findings
        .iter()
        .any(|f| f.code == "GOLDEN_UNEXPECTED_MODULE" && f.subject == "evil_dxe_hook.efi"));

    let pcr_cmp = compare_event_logs(
        &r.boot_measurements,
        &healthy.audit_report.boot_measurements,
    );
    assert!(pcr_cmp.diverged_pcrs.contains(&0));
    Ok(())
}

#[test]
fn scenario_4_dbx_rollback_attack_caught_as_revoked_dbx_and_svn_rollback() -> Result<()> {
    let bundle = build_scenario(SCENARIO_DBX_ROLLBACK, 2026)?;
    let r = &bundle.audit_report;

    assert_eq!(r.verdict, AssuranceVerdict::Compromised);
    assert!(!r.secure_boot.passed);

    let bl = r
        .secure_boot
        .stage_results
        .iter()
        .find(|s| s.stage == FirmwareStage::Bootloader)
        .ok_or(FirmwareError::InvalidField {
            field: "stage_results",
            reason: "bootloader stage missing",
        })?;
    assert_eq!(bl.verdict, StageVerdict::RevokedDbx);
    assert!(bl.failures.contains(&StageVerdict::RevokedDbx));
    assert!(bl.failures.contains(&StageVerdict::SvnRollback));

    assert!(r
        .findings
        .iter()
        .any(|f| f.code == "SB_REVOKED_DBX" && f.severity == FindingSeverity::Critical));
    assert!(r
        .findings
        .iter()
        .any(|f| f.code == "SB_SVN_ROLLBACK" && f.severity == FindingSeverity::Critical));
    Ok(())
}

#[test]
fn scenario_5_smm_iommu_dma_breach_caught_by_isolation_and_entropy() -> Result<()> {
    let bundle = build_scenario(SCENARIO_SMM_IOMMU_BREACH, 2026)?;
    let r = &bundle.audit_report;

    assert_eq!(r.verdict, AssuranceVerdict::Compromised);
    assert_eq!(r.assurance_score, 0);
    assert!(!r.isolation.passed);
    assert!(r.padding_entropy.suspicious);
    assert!(r.padding_entropy.shannon_entropy > 7.5);

    let codes: Vec<&str> = r.findings.iter().map(|f| f.code.as_str()).collect();
    assert!(codes.contains(&"ISO_SMM_UNLOCKED"));
    assert!(codes.contains(&"ISO_SMM_TSEG_UNLOCKED"));
    assert!(codes.contains(&"ISO_SMM_RWX_PRESENT"));
    assert!(codes.contains(&"ISO_WX_VIOLATION"));
    assert!(codes.contains(&"ISO_DOMAIN_OVERLAP"));
    assert!(codes.contains(&"FLASH_PADDING_HIGH_ENTROPY"));
    Ok(())
}

#[test]
fn scenario_6_eventlog_spoof_desync_caught_on_pcr0() -> Result<()> {
    let bundle = build_scenario(SCENARIO_EVENTLOG_SPOOF, 2026)?;
    let r = &bundle.audit_report;

    assert_eq!(r.verdict, AssuranceVerdict::Compromised);
    assert!(bundle.claimed_event_log.is_some());
    assert!(r
        .findings
        .iter()
        .any(|f| f.code == "EVENTLOG_REPLAY_DESYNC" && f.severity == FindingSeverity::Critical));

    let desync = r
        .event_log_desync
        .as_ref()
        .ok_or(FirmwareError::InvalidField {
            field: "event_log_desync",
            reason: "missing event_log_desync report",
        })?;
    assert!(!desync.synchronized);
    assert_eq!(desync.diverged_pcrs, vec![0]);
    assert_eq!(desync.mismatches.len(), 1);
    Ok(())
}

#[test]
fn scenarios_are_deterministic_and_serialize_cleanly() -> Result<()> {
    assert_eq!(list_scenario_ids(), &SCENARIO_IDS);
    assert_eq!(SCENARIO_IDS.len(), 12);

    let run_a = run_all_scenarios(2026)?;
    let run_b = run_all_scenarios(2026)?;
    assert_eq!(run_a.len(), 12);

    for (a, b) in run_a.iter().zip(run_b.iter()) {
        assert_eq!(a.id, b.id);
        assert_eq!(a.raw_spi_image, b.raw_spi_image);
        assert_eq!(a.audit_report.assurance_score, b.audit_report.assurance_score);
        assert_eq!(a.audit_report.verdict, b.audit_report.verdict);
        assert_eq!(
            a.audit_report.boot_measurements,
            b.audit_report.boot_measurements
        );
    }

    let json_bundle = serde_json::to_string(&run_a[0]).map_err(ser_err)?;
    let parsed_bundle: ScenarioBundle = serde_json::from_str(&json_bundle).map_err(ser_err)?;
    assert_eq!(parsed_bundle.id, SCENARIO_HEALTHY);

    let json_report = serde_json::to_string(&run_a[4].audit_report).map_err(ser_err)?;
    let parsed_report: FirmwareAuditReport = serde_json::from_str(&json_report).map_err(ser_err)?;
    assert_eq!(parsed_report.verdict, AssuranceVerdict::Compromised);

    assert!(matches!(
        build_scenario("nonexistent-scenario", 2026),
        Err(FirmwareError::UnknownScenario(_))
    ));
    Ok(())
}

#[test]
fn audit_enforces_header_smm_locks_and_flags_min_svn_drift() -> Result<()> {
    let base = build_golden_baseline(3030);
    let mut img = base.image;
    img.header.smm_d_lck = false;
    img.header.min_security_version = 1;
    img.finalize_header();

    let raw = encode_spi_image(&img);
    let golden = GoldenManifest::from_image(&img, false);
    // Even if isolation manifest claims SMM locked, header.smm_d_lck == false must fail!
    let report = audit_spi_image(&raw, &base.keystore, &base.isolation, Some(&golden))?;

    assert!(!report.isolation.passed);
    assert!(report.findings.iter().any(|f| f.code == "ISO_SMM_UNLOCKED"));
    assert!(report
        .findings
        .iter()
        .any(|f| f.code == "HEADER_MIN_SVN_DRIFT" && f.severity == FindingSeverity::Medium));
    Ok(())
}

#[test]
fn acpi_dmar_missing_and_disabled_units_and_intr_remap_detected() {
    let mut empty_dmar = build_clean_acpi_pcie_manifest();
    empty_dmar.dmar_units.clear();
    let rep_empty = audit_acpi_pcie_bootguard(&empty_dmar);
    assert!(!rep_empty.passed);
    assert_eq!(rep_empty.dmar_active_count, 0);
    assert!(rep_empty
        .violations
        .iter()
        .any(|v| v.kind == PlatformHardwareFindingKind::AcpiDmarDisabled));

    let mut disabled = build_clean_acpi_pcie_manifest();
    disabled.dmar_units[0].dmar_enabled = false;
    disabled.dmar_units[1].interrupt_remapping = false;
    let rep = audit_acpi_pcie_bootguard(&disabled);
    assert!(!rep.passed);
    assert_eq!(rep.dmar_active_count, 1);
    assert!(rep
        .violations
        .iter()
        .any(|v| v.kind == PlatformHardwareFindingKind::AcpiDmarDisabled));
    assert!(rep
        .violations
        .iter()
        .any(|v| v.kind == PlatformHardwareFindingKind::AcpiIntrRemapDisabled));
}

#[test]
fn pcie_bus_master_unmapped_and_acs_disabled_detected() {
    let mut manifest = build_clean_acpi_pcie_manifest();
    // Device 0: unmapped in IOMMU + ACS disabled.
    manifest.pcie_devices[0].iommu_mapped = false;
    manifest.pcie_devices[0].acs_enabled = false;
    // Device 1: removed from DMAR covered BDF list while still bus-mastering.
    manifest.dmar_units[0]
        .covered_bdf_devices
        .retain(|bdf| bdf != "02:00.0");

    let rep = audit_acpi_pcie_bootguard(&manifest);
    assert!(!rep.passed);
    let unmapped_count = rep
        .violations
        .iter()
        .filter(|v| v.kind == PlatformHardwareFindingKind::PcieDmaUnmapped)
        .count();
    assert_eq!(unmapped_count, 2);
    assert!(rep
        .violations
        .iter()
        .any(|v| v.kind == PlatformHardwareFindingKind::PcieAcsDisabled && v.subject == "01:00.0"));
}

#[test]
fn pcie_hotplug_thunderbolt_dma_exposure_detected() {
    let mut manifest = build_clean_acpi_pcie_manifest();
    manifest.pcie_devices[2].acs_enabled = false;
    let rep = audit_acpi_pcie_bootguard(&manifest);
    assert!(!rep.passed);
    assert!(rep.violations.iter().any(|v| {
        let is_hp = v.kind == PlatformHardwareFindingKind::PcieHotplugDmaExposed;
        is_hp && v.subject == "03:00.0"
    }));
}

#[test]
fn pcie_unsigned_option_rom_detected_vs_signed_clean() {
    let mut manifest = build_clean_acpi_pcie_manifest();
    manifest.pcie_devices[1].option_rom_signed = false;
    let rep = audit_acpi_pcie_bootguard(&manifest);
    assert!(!rep.passed);
    assert!(rep.violations.iter().any(|v| {
        let is_oprom = v.kind == PlatformHardwareFindingKind::PcieUnsignedOprom;
        is_oprom && v.subject == "02:00.0"
    }));
}

#[test]
fn bootguard_profile_downgrades_and_unlocked_fuses_detected() {
    for degraded in [
        BootGuardProfile::Disabled,
        BootGuardProfile::MeasuredOnly,
        BootGuardProfile::VerifiedOnly,
    ] {
        let mut manifest = build_clean_acpi_pcie_manifest();
        manifest.boot_guard.enforcement_profile = degraded;
        let rep = audit_acpi_pcie_bootguard(&manifest);
        assert!(!rep.passed);
        assert_eq!(rep.boot_guard_profile, degraded);
        assert!(rep
            .violations
            .iter()
            .any(|v| v.kind == PlatformHardwareFindingKind::BootGuardPolicyDowngrade));
    }

    let mut unlocked = build_clean_acpi_pcie_manifest();
    unlocked.boot_guard.fused_locked = false;
    let rep_unlocked = audit_acpi_pcie_bootguard(&unlocked);
    assert!(!rep_unlocked.passed);
    assert!(!rep_unlocked.boot_guard_locked);
    assert!(rep_unlocked
        .violations
        .iter()
        .any(|v| v.kind == PlatformHardwareFindingKind::BootGuardPolicyDowngrade));
}

#[test]
fn bootguard_nv_monotonic_epoch_rollback_detected() {
    let mut manifest = build_clean_acpi_pcie_manifest();
    manifest.boot_guard.min_nv_epoch = 7;
    manifest.boot_guard.observed_nv_epoch = 4;
    let rep = audit_acpi_pcie_bootguard(&manifest);
    assert!(!rep.passed);
    assert!(!rep.nv_epoch_ok);
    assert!(rep
        .violations
        .iter()
        .any(|v| v.kind == PlatformHardwareFindingKind::BootGuardNvRollback));

    manifest.boot_guard.observed_nv_epoch = 7;
    let rep_ok = audit_acpi_pcie_bootguard(&manifest);
    assert!(rep_ok.passed);
    assert!(rep_ok.nv_epoch_ok);
}

#[test]
fn acpi_pcie_manifest_and_report_json_roundtrip() -> Result<()> {
    let manifest = build_clean_acpi_pcie_manifest();
    let rep = audit_acpi_pcie_bootguard(&manifest);

    let m_json = serde_json::to_string(&manifest).map_err(ser_err)?;
    let m_back: AcpiPcieManifest = serde_json::from_str(&m_json).map_err(ser_err)?;
    assert_eq!(m_back, manifest);

    let r_json = serde_json::to_string(&rep).map_err(ser_err)?;
    let r_back: AcpiPcieAuditReport = serde_json::from_str(&r_json).map_err(ser_err)?;
    assert_eq!(r_back, rep);
    Ok(())
}

#[test]
fn cvm_sev_snp_and_intel_tdx_clean_reports_verify_and_roundtrip_json() -> Result<()> {
    let base = build_golden_baseline(4001);
    let trusted_pub = base.vcek_key.verifying_key_bytes();

    for arch in [CvmArchitecture::SevSnp, CvmArchitecture::IntelTdx] {
        let mut rep = base.cvm_report.clone();
        rep.architecture = arch;
        sign_cvm_report(&mut rep, &base.vcek_key);

        let verdict = verify_cvm_report(&rep, &base.cvm_min_tcb, &base.cvm_nonce, &trusted_pub);
        assert!(verdict.passed);
        assert_eq!(verdict.architecture, arch);

        let r_json = serde_json::to_string(&rep).map_err(ser_err)?;
        let r_back: CvmAttestationReport = serde_json::from_str(&r_json).map_err(ser_err)?;
        assert_eq!(r_back, rep);

        let v_json = serde_json::to_string(&verdict).map_err(ser_err)?;
        let v_back: CvmVerificationReport = serde_json::from_str(&v_json).map_err(ser_err)?;
        assert_eq!(v_back, verdict);
    }
    Ok(())
}

#[test]
fn cvm_detects_debug_allowed_even_with_valid_vcek_signature() {
    let base = build_golden_baseline(4002);
    let trusted_pub = base.vcek_key.verifying_key_bytes();
    let mut rep = base.cvm_report;
    rep.policy_debug_allowed = true;
    sign_cvm_report(&mut rep, &base.vcek_key);

    let res = verify_cvm_report(&rep, &base.cvm_min_tcb, &base.cvm_nonce, &trusted_pub);
    assert!(!res.passed);
    assert!(res.signature_valid);
    assert!(!res.debug_disabled);
    assert!(res
        .violations
        .iter()
        .any(|v| v.kind == CvmFailureKind::CvmDebugEnabled));
}

#[test]
fn cvm_detects_stale_tcb_bootloader_tee_and_microcode_svns() {
    let base = build_golden_baseline(4003);
    let trusted_pub = base.vcek_key.verifying_key_bytes();

    let mut bad_bl = base.cvm_report.clone();
    bad_bl.tcb_bootloader_svn = 1;
    sign_cvm_report(&mut bad_bl, &base.vcek_key);
    let r_bl = verify_cvm_report(&bad_bl, &base.cvm_min_tcb, &base.cvm_nonce, &trusted_pub);
    assert!(!r_bl.tcb_compliant);
    assert!(r_bl
        .violations
        .iter()
        .any(|v| v.kind == CvmFailureKind::CvmStaleTcbMicrocode));

    let mut bad_tee = base.cvm_report.clone();
    bad_tee.tcb_tee_svn = 2;
    sign_cvm_report(&mut bad_tee, &base.vcek_key);
    let r_tee = verify_cvm_report(&bad_tee, &base.cvm_min_tcb, &base.cvm_nonce, &trusted_pub);
    assert!(!r_tee.tcb_compliant);

    let mut bad_ucode = base.cvm_report;
    bad_ucode.tcb_microcode_svn = 10;
    sign_cvm_report(&mut bad_ucode, &base.vcek_key);
    let min = &base.cvm_min_tcb;
    let r_uc = verify_cvm_report(&bad_ucode, min, &base.cvm_nonce, &trusted_pub);
    assert!(!r_uc.tcb_compliant);
}

#[test]
fn cvm_detects_launch_measurement_mismatch() {
    let base = build_golden_baseline(4004);
    let trusted_pub = base.vcek_key.verifying_key_bytes();
    let mut rep = base.cvm_report;
    rep.launch_measurement_sha384[7] ^= 0x01;
    sign_cvm_report(&mut rep, &base.vcek_key);

    let res = verify_cvm_report(&rep, &base.cvm_min_tcb, &base.cvm_nonce, &trusted_pub);
    assert!(!res.passed);
    assert!(res.signature_valid);
    assert!(!res.measurement_matched);
    assert!(res
        .violations
        .iter()
        .any(|v| v.kind == CvmFailureKind::CvmLaunchMeasurementMismatch));
}

#[test]
fn cvm_detects_replayed_or_mismatched_challenge_nonce() {
    let base = build_golden_baseline(4005);
    let trusted_pub = base.vcek_key.verifying_key_bytes();
    let mut wrong_nonce = base.cvm_nonce;
    wrong_nonce[63] ^= 0x01;

    let res = verify_cvm_report(
        &base.cvm_report,
        &base.cvm_min_tcb,
        &wrong_nonce,
        &trusted_pub,
    );
    assert!(!res.passed);
    assert!(res.signature_valid);
    assert!(!res.nonce_matched);
    assert!(res
        .violations
        .iter()
        .any(|v| v.kind == CvmFailureKind::CvmNonceMismatch));
}

#[test]
fn cvm_detects_invalid_vcek_signature_and_untrusted_vcek_key() {
    let base = build_golden_baseline(4006);
    let trusted_pub = base.vcek_key.verifying_key_bytes();

    // Case 1: 1-bit flip in Ed25519 signature bytes.
    let mut bad_sig = base.cvm_report.clone();
    bad_sig.signature[0] ^= 0x01;
    let res_sig = verify_cvm_report(&bad_sig, &base.cvm_min_tcb, &base.cvm_nonce, &trusted_pub);
    assert!(!res_sig.passed);
    assert!(!res_sig.signature_valid);
    assert!(res_sig
        .violations
        .iter()
        .any(|v| v.kind == CvmFailureKind::CvmInvalidVcekSignature));

    // Case 2: Signed by untrusted attacker VCEK key.
    let mut forged = base.cvm_report;
    sign_cvm_report(&mut forged, &base.untrusted_key);
    let res_key = verify_cvm_report(&forged, &base.cvm_min_tcb, &base.cvm_nonce, &trusted_pub);
    assert!(!res_key.passed);
    assert!(!res_key.signature_valid);
}

#[test]
fn cvm_detects_disallowed_smt_and_migration_policy_bits() {
    let base = build_golden_baseline(4007);
    let trusted_pub = base.vcek_key.verifying_key_bytes();
    let mut rep = base.cvm_report;
    rep.policy_smt_allowed = true;
    rep.policy_migrate_ma = true;
    sign_cvm_report(&mut rep, &base.vcek_key);

    let res = verify_cvm_report(&rep, &base.cvm_min_tcb, &base.cvm_nonce, &trusted_pub);
    assert!(!res.passed);
    let policy_errs = res
        .violations
        .iter()
        .filter(|v| v.kind == CvmFailureKind::CvmPolicyViolation)
        .count();
    assert_eq!(policy_errs, 2);

    // Relaxed policy permits both flags.
    let relaxed = CvmMinTcbPolicy {
        allow_smt: true,
        allow_migration: true,
        ..base.cvm_min_tcb
    };
    assert!(verify_cvm_report(&rep, &relaxed, &base.cvm_nonce, &trusted_pub).passed);
}

#[test]
fn sbom_generation_signing_verification_and_json_roundtrip() -> Result<()> {
    let base = build_golden_baseline(5001);
    let sb_report = base.keystore.verify_image(&base.image);
    let sbom = generate_signed_firmware_sbom(
        &base.image,
        &sb_report,
        DEFAULT_SBOM_AUTHOR,
        &base.db_key,
    );

    assert_eq!(sbom.schema, SBOM_SCHEMA_VERSION);
    assert_eq!(sbom.author, DEFAULT_SBOM_AUTHOR);
    assert_eq!(sbom.components.len(), 7);
    assert!(sbom.secure_boot_passed);
    assert!(verify_firmware_sbom(&sbom, &base.db_key.verifying_key_bytes()));

    let json = serde_json::to_string(&sbom).map_err(ser_err)?;
    let back: FirmwareSbom = serde_json::from_str(&json).map_err(ser_err)?;
    assert_eq!(back, sbom);
    assert!(verify_firmware_sbom(&back, &base.db_key.verifying_key_bytes()));
    Ok(())
}

#[test]
fn sbom_verification_rejects_unsigned_tampered_and_wrong_key() {
    let base = build_golden_baseline(5002);
    let sb_report = base.keystore.verify_image(&base.image);
    let unsigned = generate_firmware_sbom(&base.image, &sb_report, DEFAULT_SBOM_AUTHOR);
    assert!(!verify_firmware_sbom(&unsigned, &base.db_key.verifying_key_bytes()));

    let signed = generate_signed_firmware_sbom(
        &base.image,
        &sb_report,
        DEFAULT_SBOM_AUTHOR,
        &base.db_key,
    );
    assert!(!verify_firmware_sbom(&signed, &base.untrusted_key.verifying_key_bytes()));

    let mut tampered = signed;
    tampered.components[0].verdict = StageVerdict::UnsignedModule;
    assert!(!verify_firmware_sbom(&tampered, &base.db_key.verifying_key_bytes()));
}

#[test]
fn forensic_hex_diff_pinpoints_single_bit_with_xor_mask_and_context() {
    let golden: Vec<u8> = (0u8..128).collect();
    let mut observed = golden.clone();
    observed[64] ^= 0x10;

    let hunks = forensic_hex_diff(&golden, &observed, 8);
    assert_eq!(hunks.len(), 1);
    let h = &hunks[0];
    assert_eq!(h.start_offset, 56);
    assert_eq!(h.first_diff_offset, 64);
    assert_eq!(h.changed_bytes, 1);
    assert_eq!(h.changed_bits, 1);
    assert!(h.xor_delta_hex.contains("10"));
    assert!(h.formatted_dump.contains("OFFSET   | GOLDEN"));
    assert!(h.formatted_dump.contains("00000038 |"));
}

#[test]
fn forensic_hex_diff_splits_distant_merges_nearby_and_handles_len_delta() {
    let golden = vec![0x33u8; 128];
    let mut distant = golden.clone();
    distant[4] ^= 0x01;
    distant[120] ^= 0x80;
    let h_dist = forensic_hex_diff(&golden, &distant, 4);
    assert_eq!(h_dist.len(), 2);
    assert_eq!(h_dist[0].first_diff_offset, 4);
    assert_eq!(h_dist[1].first_diff_offset, 120);

    let mut nearby = golden.clone();
    nearby[20] ^= 0x03;
    nearby[23] ^= 0x01;
    let h_near = forensic_hex_diff(&golden, &nearby, 4);
    assert_eq!(h_near.len(), 1);
    assert_eq!(h_near[0].changed_bytes, 2);
    assert_eq!(h_near[0].changed_bits, 3);

    let mut longer = golden;
    longer.extend_from_slice(&[0xAB, 0xCD]);
    let h_len = forensic_hex_diff(&vec![0x33u8; 128], &longer, 4);
    assert_eq!(h_len.len(), 1);
    assert_eq!(h_len[0].changed_bytes, 2);
    assert_eq!(h_len[0].changed_bits, 16);
    assert!(h_len[0].xor_delta_hex.ends_with("ffff"));
}

#[test]
fn build_module_hex_diffs_names_modified_module_and_ignores_clean() {
    let base = build_golden_baseline(5003);
    assert!(build_module_hex_diffs(&base.image, &base.golden_manifest, 8).is_empty());

    let mut img = base.image;
    img.modules[5].payload[64] ^= 0x01;
    let hunks = build_module_hex_diffs(&img, &base.golden_manifest, 8);
    assert_eq!(hunks.len(), 1);
    assert_eq!(hunks[0].module_name, "vmlinuz-veriboot");
    assert_eq!(hunks[0].first_diff_offset, 64);
}

#[test]
fn audit_full_platform_integrates_all_v2_layers_cleanly() -> Result<()> {
    let base = build_golden_baseline(6001);
    let raw = encode_spi_image(&base.image);
    let vcek_pub = base.vcek_key.verifying_key_bytes();
    let input = FullPlatformAuditInput {
        raw_image: &raw,
        keystore: &base.keystore,
        isolation: &base.isolation,
        golden: Some(&base.golden_manifest),
        claimed_event_log: None,
        acpi_pcie: Some(&base.acpi_pcie),
        cvm_check: Some(CvmAuditInput {
            report: &base.cvm_report,
            min_tcb: &base.cvm_min_tcb,
            expected_nonce: &base.cvm_nonce,
            trusted_vcek_pub: &vcek_pub,
        }),
        sbom_signer: Some(&base.db_key),
        generate_sbom: true,
        simulate_fake_aik: false,
    };

    let rep = audit_full_platform(&input)?;
    assert_eq!(rep.assurance_score, 100);
    assert_eq!(rep.verdict, AssuranceVerdict::Assured);
    assert!(rep.findings.is_empty());
    assert!(rep.acpi_pcie.as_ref().is_some_and(|a| a.passed));
    assert!(rep.confidential_vm.as_ref().is_some_and(|c| c.passed));
    assert!(rep.hex_diffs.is_empty());
    assert!(rep
        .sbom
        .as_ref()
        .is_some_and(|s| verify_firmware_sbom(s, &base.db_key.verifying_key_bytes())));
    Ok(())
}

#[test]
fn scenario_7_pcie_dma_acs_bypass_caught_across_all_vectors() -> Result<()> {
    let bundle = build_scenario(SCENARIO_PCIE_DMA_ACS_BYPASS, 2026)?;
    let r = &bundle.audit_report;

    assert_eq!(r.verdict, AssuranceVerdict::Compromised);
    assert_eq!(r.assurance_score, 0);
    assert!(r.acpi_pcie.as_ref().is_some_and(|a| !a.passed));

    let codes: Vec<&str> = r.findings.iter().map(|f| f.code.as_str()).collect();
    for expected in [
        "ACPI_DMAR_DISABLED",
        "ACPI_INTR_REMAP_DISABLED",
        "PCIE_DMA_UNMAPPED",
        "PCIE_ACS_DISABLED",
        "PCIE_HOTPLUG_DMA_EXPOSED",
        "PCIE_UNSIGNED_OPROM",
    ] {
        assert!(codes.contains(&expected), "missing finding {expected}");
    }
    Ok(())
}

#[test]
fn scenario_8_bootguard_profile_downgrade_and_nv_rollback_caught() -> Result<()> {
    let bundle = build_scenario(SCENARIO_BOOTGUARD_DOWNGRADE, 2026)?;
    let r = &bundle.audit_report;

    assert_eq!(r.verdict, AssuranceVerdict::Compromised);
    assert_eq!(r.assurance_score, 30);
    assert_eq!(bundle.expected_nv_epoch, 5);
    assert_eq!(bundle.observed_nv_epoch, 2);

    let codes: Vec<&str> = r.findings.iter().map(|f| f.code.as_str()).collect();
    assert!(codes.contains(&"BOOTGUARD_POLICY_DOWNGRADE"));
    assert!(codes.contains(&"BOOTGUARD_NV_ROLLBACK"));
    Ok(())
}

#[test]
fn scenario_9_cvm_debug_enclave_leak_caught_across_debug_tcb_and_meas() -> Result<()> {
    let bundle = build_scenario(SCENARIO_CVM_DEBUG_LEAK, 2026)?;
    let r = &bundle.audit_report;

    assert_eq!(r.verdict, AssuranceVerdict::Compromised);
    assert_eq!(r.assurance_score, 0);
    let cvm = r
        .confidential_vm
        .as_ref()
        .ok_or(FirmwareError::InvalidField {
            field: "confidential_vm",
            reason: "missing CVM verification report",
        })?;
    assert!(!cvm.passed);
    assert!(cvm.signature_valid);
    assert!(!cvm.debug_disabled);
    assert!(!cvm.tcb_compliant);
    assert!(!cvm.measurement_matched);

    let codes: Vec<&str> = r.findings.iter().map(|f| f.code.as_str()).collect();
    assert!(codes.contains(&"CVM_DEBUG_ENABLED"));
    assert!(codes.contains(&"CVM_STALE_TCB_MICROCODE"));
    assert!(codes.contains(&"CVM_LAUNCH_MEASUREMENT_MISMATCH"));
    Ok(())
}

#[test]
fn scenario_10_dice_cdi_identity_drift_pinpoints_1bit_pei_and_pcr0() -> Result<()> {
    let healthy = build_scenario(SCENARIO_HEALTHY, 2026)?;
    let dice = build_scenario(SCENARIO_DICE_IDENTITY_DRIFT, 2026)?;
    let r = &dice.audit_report;

    assert_eq!(r.verdict, AssuranceVerdict::Compromised);
    assert_eq!(r.assurance_score, 45);
    assert!(r
        .findings
        .iter()
        .any(|f| f.code == "SB_INVALID_SIGNATURE" && f.subject == "PeiCore.efi"));
    assert!(r
        .findings
        .iter()
        .any(|f| f.code == "GOLDEN_PAYLOAD_PATCH" && f.subject == "PeiCore.efi"));
    assert_eq!(dice.hex_diffs.len(), 1);
    assert_eq!(dice.hex_diffs[0].module_name, "PeiCore.efi");
    assert_eq!(dice.hex_diffs[0].first_diff_offset, 36);
    assert_eq!(dice.hex_diffs[0].changed_bits, 1);

    let pcr_cmp = compare_event_logs(
        &r.boot_measurements,
        &healthy.audit_report.boot_measurements,
    );
    assert_eq!(pcr_cmp.diverged_pcrs, vec![0]);
    Ok(())
}

#[test]
fn scenario_11_fake_aik_mitm_spoof_flagged_for_pq_credential_rejection() -> Result<()> {
    let bundle = build_scenario(SCENARIO_FAKE_AIK_SPOOF, 2026)?;
    let r = &bundle.audit_report;

    assert!(bundle.simulate_fake_aik);
    assert_eq!(r.verdict, AssuranceVerdict::Compromised);
    assert_eq!(r.assurance_score, 65);
    assert!(r.secure_boot.passed);
    assert!(r.isolation.passed);
    assert!(r
        .findings
        .iter()
        .any(|f| f.code == "HARDWARE_AIK_SPOOF_DETECTED"
            && f.severity == FindingSeverity::Critical));
    Ok(())
}

#[test]
fn scenario_12_supply_chain_multi_fault_hits_zero_across_all_vectors() -> Result<()> {
    let bundle = build_scenario(SCENARIO_SUPPLY_CHAIN_MULTI, 2026)?;
    let r = &bundle.audit_report;

    assert_eq!(r.verdict, AssuranceVerdict::Compromised);
    assert_eq!(r.assurance_score, 0);
    assert!(!bundle.hex_diffs.is_empty());

    let codes: Vec<&str> = r.findings.iter().map(|f| f.code.as_str()).collect();
    for expected in [
        "SB_UNSIGNED_MODULE",
        "GOLDEN_PAYLOAD_PATCH",
        "FLASH_PADDING_HIGH_ENTROPY",
        "ISO_DOMAIN_OVERLAP",
        "PCIE_UNSIGNED_OPROM",
        "CVM_STALE_TCB_MICROCODE",
    ] {
        assert!(codes.contains(&expected), "missing finding {expected}");
    }
    Ok(())
}

#[test]
fn all_12_scenarios_have_valid_signed_sboms_and_exact_expected_scores() -> Result<()> {
    let base = build_golden_baseline(2026);
    let db_pub = base.db_key.verifying_key_bytes();
    let bundles = run_all_scenarios(2026)?;
    assert_eq!(bundles.len(), 12);

    let expected: [(&str, u8, AssuranceVerdict); 12] = [
        (SCENARIO_HEALTHY, 100, AssuranceVerdict::Assured),
        (SCENARIO_EVIL_MAID, 45, AssuranceVerdict::Compromised),
        (SCENARIO_ROGUE_DXE, 45, AssuranceVerdict::Compromised),
        (SCENARIO_DBX_ROLLBACK, 10, AssuranceVerdict::Compromised),
        (SCENARIO_SMM_IOMMU_BREACH, 0, AssuranceVerdict::Compromised),
        (SCENARIO_EVENTLOG_SPOOF, 10, AssuranceVerdict::Compromised),
        (SCENARIO_PCIE_DMA_ACS_BYPASS, 0, AssuranceVerdict::Compromised),
        (SCENARIO_BOOTGUARD_DOWNGRADE, 30, AssuranceVerdict::Compromised),
        (SCENARIO_CVM_DEBUG_LEAK, 0, AssuranceVerdict::Compromised),
        (SCENARIO_DICE_IDENTITY_DRIFT, 45, AssuranceVerdict::Compromised),
        (SCENARIO_FAKE_AIK_SPOOF, 65, AssuranceVerdict::Compromised),
        (SCENARIO_SUPPLY_CHAIN_MULTI, 0, AssuranceVerdict::Compromised),
    ];

    for (bundle, (exp_id, exp_score, exp_verdict)) in bundles.iter().zip(expected.iter()) {
        assert_eq!(bundle.id, *exp_id);
        assert_eq!(bundle.audit_report.assurance_score, *exp_score);
        assert_eq!(bundle.audit_report.verdict, *exp_verdict);
        assert!(verify_firmware_sbom(&bundle.sbom, &db_pub));
    }
    Ok(())
}
