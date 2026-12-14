//! Comprehensive integration test suite for `tpm2-core` covering dual-bank PCR semantics,
//! key hierarchy zeroization & `[REDACTED]` debug guarantees, `TPMS_ATTEST` quote verification,
//! `TPM2_PolicyPCR` sealing/unsealing, binary `TCG_PCR_EVENT2` codec & replay forensics, and
//! `SoftTpm2` reboot lifecycle semantics.

use sha2::{Digest, Sha256, Sha384};
use zeroize::ZeroizeOnDrop;

use tpm2_core::{
    audit_event_log_against_snapshot, ct_eq_bytes, ct_eq_sha256, ct_eq_sha384, decode_event_log,
    encode_event_log, event_type_name, hash_measurement_dual, pcr_role_description,
    replay_and_verify, replay_and_verify_with_snapshot, replay_event_log, seal_with_nonce, unseal,
    verify_quote, AikKeyPair, EkKeyPair, PcrBank, PcrPolicy, PcrSelection, Result, SealedBlob,
    SoftTpm2, SrkSecret, TcgPcrEvent2, TpmError, TpmKeyHierarchy, TpmQuote, TpmsAttest,
    UnsealedSecret, EV_EFI_BOOT_SERVICES_APPLICATION, EV_EFI_BOOT_SERVICES_DRIVER,
    EV_EFI_VARIABLE_AUTHORITY, EV_EFI_VARIABLE_DRIVER_CONFIG, EV_IPL, EV_NO_ACTION,
    EV_S_CRTM_CONTENTS, MAX_EVENT_DESC_LEN, PCR_COUNT, SHA256_DIGEST_LEN, SHA384_DIGEST_LEN,
    TPM2_GENERATED_VALUE, TPM2_ST_ATTEST_QUOTE, TPMS_ATTEST_BINARY_LEN, TPM_QUOTE_WIRE_LEN,
};

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

fn measure_clean_boot_chain(tpm: &mut SoftTpm2) -> Result<()> {
    tpm.extend_with_event(0, EV_S_CRTM_CONTENTS, b"UEFI-SRTM-FIRMWARE-v2.4", b"CRTM")?;
    tpm.extend_with_event(1, EV_EFI_VARIABLE_DRIVER_CONFIG, b"ACPI-SMBIOS-CFG", b"PlatformCfg")?;
    tpm.extend_with_event(2, EV_EFI_BOOT_SERVICES_DRIVER, b"NIC-OPROM-v1.1", b"OptionRom")?;
    tpm.extend_with_event(
        4,
        EV_EFI_BOOT_SERVICES_APPLICATION,
        b"SHIM-GRUB2-SIGNED-v15.8",
        b"Bootloader",
    )?;
    tpm.extend_with_event(7, EV_EFI_VARIABLE_AUTHORITY, b"SB-PK-KEK-DB-DBX-v3", b"SecureBoot")?;
    tpm.extend_with_event(8, EV_IPL, b"LINUX-KERNEL-6.12-HARDENED", b"OsKernel")?;
    tpm.extend_with_event(9, EV_IPL, b"INITRAMFS-VERIBOOT-v1", b"Initramfs")?;
    Ok(())
}

#[test]
fn dual_bank_extend_matches_exact_tpm2_hash_chain() -> Result<()> {
    let mut bank = PcrBank::new();
    assert_eq!(bank.read_sha256(0)?, [0u8; SHA256_DIGEST_LEN]);
    assert_eq!(bank.read_sha384(0)?, [0u8; SHA384_DIGEST_LEN]);

    let (m1_256, m1_384) = hash_measurement_dual(b"firmware-stage-0");
    let (pcr1_256, pcr1_384) = bank.extend_dual(0, &m1_256, &m1_384)?;

    let mut expected_256 = Sha256::new();
    expected_256.update([0u8; SHA256_DIGEST_LEN]);
    expected_256.update(m1_256);
    let expected_256: [u8; SHA256_DIGEST_LEN] = expected_256.finalize().into();

    let mut expected_384 = Sha384::new();
    expected_384.update([0u8; SHA384_DIGEST_LEN]);
    expected_384.update(m1_384);
    let expected_384: [u8; SHA384_DIGEST_LEN] = expected_384.finalize().into();

    assert_eq!(pcr1_256, expected_256);
    assert_eq!(pcr1_384, expected_384);
    assert_eq!(bank.read_sha256(0)?, expected_256);
    assert_eq!(bank.read_sha384(0)?, expected_384);

    // Second extend chains irreversibly on top of previous register state.
    let (m2_256, m2_384) = hash_measurement_dual(b"firmware-stage-1");
    let (pcr2_256, pcr2_384) = bank.extend_dual(0, &m2_256, &m2_384)?;

    let mut expected2_256 = Sha256::new();
    expected2_256.update(expected_256);
    expected2_256.update(m2_256);
    let expected2_256: [u8; SHA256_DIGEST_LEN] = expected2_256.finalize().into();

    let mut expected2_384 = Sha384::new();
    expected2_384.update(expected_384);
    expected2_384.update(m2_384);
    let expected2_384: [u8; SHA384_DIGEST_LEN] = expected2_384.finalize().into();

    assert_eq!(pcr2_256, expected2_256);
    assert_eq!(pcr2_384, expected2_384);
    assert_ne!(pcr2_256, pcr1_256);
    assert_ne!(pcr2_384, pcr1_384);

    // Untouched PCR registers remain zeroed.
    assert_eq!(bank.read_sha256(1)?, [0u8; SHA256_DIGEST_LEN]);
    assert_eq!(bank.read_sha384(23)?, [0u8; SHA384_DIGEST_LEN]);
    Ok(())
}

#[test]
fn dual_bank_extend_is_strictly_order_sensitive() -> Result<()> {
    let mut bank_ab = PcrBank::new();
    bank_ab.extend_data(4, b"component-A")?;
    bank_ab.extend_data(4, b"component-B")?;

    let mut bank_ba = PcrBank::new();
    bank_ba.extend_data(4, b"component-B")?;
    bank_ba.extend_data(4, b"component-A")?;

    assert_ne!(bank_ab.read_sha256(4)?, bank_ba.read_sha256(4)?);
    assert_ne!(bank_ab.read_sha384(4)?, bank_ba.read_sha384(4)?);
    assert!(!ct_eq_sha256(&bank_ab.read_sha256(4)?, &bank_ba.read_sha256(4)?));
    assert!(!ct_eq_sha384(&bank_ab.read_sha384(4)?, &bank_ba.read_sha384(4)?));
    Ok(())
}

#[test]
fn invalid_pcr_indices_are_rejected_across_all_apis() {
    let mut bank = PcrBank::new();
    assert_eq!(
        bank.read_sha256(24),
        Err(TpmError::InvalidPcrIndex { index: 24 })
    );
    assert_eq!(
        bank.read_sha384(u32::MAX),
        Err(TpmError::InvalidPcrIndex { index: u32::MAX })
    );
    assert_eq!(
        bank.extend_data(24, b"bad"),
        Err(TpmError::InvalidPcrIndex { index: 24 })
    );
    assert_eq!(
        pcr_role_description(24),
        Err(TpmError::InvalidPcrIndex { index: 24 })
    );
    assert_eq!(
        PcrSelection::from_indices(&[0, 24]),
        Err(TpmError::InvalidPcrIndex { index: 24 })
    );

    let mut tpm = SoftTpm2::new_seeded([0x11; 32]);
    assert_eq!(
        tpm.extend_with_event(24, EV_IPL, b"bad", b"bad"),
        Err(TpmError::InvalidPcrIndex { index: 24 })
    );
}

#[test]
fn pcr_selection_validation_and_role_descriptions() -> Result<()> {
    assert_eq!(PcrSelection::from_mask(0), Err(TpmError::EmptyPcrSelection));
    assert_eq!(
        PcrSelection::from_mask(1 << 24),
        Err(TpmError::InvalidPcrSelectionMask { mask: 1 << 24 })
    );
    assert_eq!(
        PcrSelection::from_indices(&[]),
        Err(TpmError::EmptyPcrSelection)
    );

    let sel = PcrSelection::from_indices(&[9, 0, 7, 4, 0])?;
    assert_eq!(sel.indices(), vec![0, 4, 7, 9]);
    assert_eq!(sel.count(), 4);
    assert!(sel.contains(7));
    assert!(!sel.contains(8));
    assert!(!sel.contains(24));

    let std_sel = PcrSelection::measured_boot_standard();
    assert_eq!(std_sel.indices(), vec![0, 1, 2, 4, 7, 8, 9]);
    assert_eq!(PcrSelection::all().count(), PCR_COUNT as u32);

    assert!(pcr_role_description(0)?.contains("SRTM"));
    assert!(pcr_role_description(1)?.contains("Platform Config"));
    assert!(pcr_role_description(2)?.contains("Option-ROMs"));
    assert!(pcr_role_description(4)?.contains("Bootloader"));
    assert!(pcr_role_description(7)?.contains("Secure Boot"));
    assert!(pcr_role_description(8)?.contains("OS Kernel"));
    assert!(pcr_role_description(9)?.contains("Initramfs"));
    for idx in 0..(PCR_COUNT as u32) {
        assert!(!pcr_role_description(idx)?.is_empty());
    }
    Ok(())
}

#[test]
fn composite_digests_and_constant_time_comparisons() -> Result<()> {
    let mut bank = PcrBank::new();
    bank.extend_data(0, b"srtm")?;
    bank.extend_data(7, b"secure-boot")?;
    bank.extend_data(8, b"kernel")?;

    let sel = PcrSelection::from_indices(&[8, 0, 7])?;
    let comp256 = bank.compute_composite_digest(sel);
    let comp384 = bank.compute_composite_sha384(sel);

    let mut h256 = Sha256::new();
    h256.update(bank.read_sha256(0)?);
    h256.update(bank.read_sha256(7)?);
    h256.update(bank.read_sha256(8)?);
    let expected256: [u8; 32] = h256.finalize().into();

    let mut h384 = Sha384::new();
    h384.update(bank.read_sha384(0)?);
    h384.update(bank.read_sha384(7)?);
    h384.update(bank.read_sha384(8)?);
    let expected384: [u8; 48] = h384.finalize().into();

    assert!(ct_eq_sha256(&comp256, &expected256));
    assert!(ct_eq_sha384(&comp384, &expected384));
    assert!(ct_eq_bytes(&comp256, &expected256));
    assert!(!ct_eq_bytes(&comp256, &[0u8; 32]));
    Ok(())
}

#[test]
fn key_hierarchy_determinism_zeroize_traits_and_redacted_debug() -> Result<()> {
    assert_zeroize_on_drop::<EkKeyPair>();
    assert_zeroize_on_drop::<AikKeyPair>();
    assert_zeroize_on_drop::<SrkSecret>();
    assert_zeroize_on_drop::<TpmKeyHierarchy>();
    assert_zeroize_on_drop::<UnsealedSecret>();

    let h1 = TpmKeyHierarchy::from_seed([0x77; 32]);
    let h2 = TpmKeyHierarchy::from_seed([0x77; 32]);
    let h3 = TpmKeyHierarchy::from_seed([0x78; 32]);

    assert_eq!(h1.ek().verifying_key(), h2.ek().verifying_key());
    assert_eq!(h1.aik().verifying_key(), h2.aik().verifying_key());
    assert_eq!(h1.srk().as_bytes(), h2.srk().as_bytes());
    assert_eq!(h1.qualified_signer_id(), h2.qualified_signer_id());

    assert_ne!(h1.ek().verifying_key(), h3.ek().verifying_key());
    assert_ne!(h1.aik().verifying_key(), h3.aik().verifying_key());
    assert_ne!(h1.srk().as_bytes(), h3.srk().as_bytes());
    assert_ne!(h1.qualified_signer_id(), h3.qualified_signer_id());

    // Verify Debug output redacts ALL secret material.
    let secret_bytes = [0xDE; 32];
    let secret_hex = hex::encode(secret_bytes);
    let ek = EkKeyPair::from_secret_bytes(&secret_bytes);
    let aik = AikKeyPair::from_secret_bytes(&secret_bytes);
    let srk = SrkSecret::from_bytes(secret_bytes);

    let ek_dbg = format!("{ek:?}");
    let aik_dbg = format!("{aik:?}");
    let srk_dbg = format!("{srk:?}");
    let hier_dbg = format!("{h1:?}");

    assert!(ek_dbg.contains("[REDACTED]"));
    assert!(!ek_dbg.contains(&secret_hex));
    assert!(aik_dbg.contains("[REDACTED]"));
    assert!(!aik_dbg.contains(&secret_hex));
    assert_eq!(srk_dbg, "SrkSecret([REDACTED])");
    assert!(!srk_dbg.contains(&secret_hex));
    assert!(hier_dbg.contains("[REDACTED]"));
    assert!(!hier_dbg.contains(&hex::encode(h1.srk().as_bytes())));

    // Verify SoftTpm2 and UnsealedSecret also redact secrets in Debug.
    let mut tpm = SoftTpm2::new_seeded([0x55; 32]);
    let sel = PcrSelection::from_indices(&[0])?;
    let sensitive = b"ULTRA-CLASSIFIED-FDE-KEY-998877";
    let blob = tpm.seal_secret_to_current_pcrs(sel, "fde-key", sensitive)?;
    let unsealed = tpm.unseal_secret(&blob)?;
    let unsealed_dbg = format!("{unsealed:?}");
    let tpm_dbg = format!("{tpm:?}");

    assert!(unsealed_dbg.contains("[REDACTED"));
    assert!(!unsealed_dbg.contains("ULTRA-CLASSIFIED"));
    assert!(tpm_dbg.contains("[REDACTED]"));
    Ok(())
}

#[test]
fn quote_generation_wire_roundtrip_and_strict_verification() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0x21; 32]);
    measure_clean_boot_chain(&mut tpm)?;

    let selection = PcrSelection::measured_boot_standard();
    let nonce = [0xAB; 32];
    let quote = tpm.quote(selection, nonce);

    assert_eq!(quote.attest.magic, TPM2_GENERATED_VALUE);
    assert_eq!(quote.attest.attest_type, TPM2_ST_ATTEST_QUOTE);
    assert_eq!(quote.attest.extra_data, nonce);
    assert_eq!(quote.attest.pcr_selection_mask, selection.mask());
    assert_eq!(quote.attest.qualified_signer_id, tpm.qualified_signer_id());

    let attest_bytes = quote.attest.to_bytes();
    assert_eq!(attest_bytes.len(), TPMS_ATTEST_BINARY_LEN);
    let decoded_attest = TpmsAttest::from_bytes(&attest_bytes)?;
    assert_eq!(decoded_attest, quote.attest);

    let wire = quote.to_wire_bytes();
    assert_eq!(wire.len(), TPM_QUOTE_WIRE_LEN);
    let decoded_quote = TpmQuote::from_wire_bytes(&wire)?;
    assert_eq!(decoded_quote, quote);

    let verified = verify_quote(&decoded_quote, &tpm.aik_public_key(), &nonce, selection)?;
    assert_eq!(verified.selection(), selection);
    assert_eq!(verified.nonce(), &nonce);
    assert_eq!(
        verified.composite_sha256(),
        &tpm.pcr_bank().compute_composite_digest(selection)
    );
    assert_eq!(
        verified.composite_sha384(),
        &tpm.pcr_bank().compute_composite_sha384(selection)
    );
    Ok(())
}

#[test]
fn quote_verification_blocks_replayed_or_wrong_nonce() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0x22; 32]);
    measure_clean_boot_chain(&mut tpm)?;
    let sel = PcrSelection::measured_boot_standard();

    let old_nonce = [0x10; 32];
    let fresh_nonce = [0x20; 32];
    let stale_quote = tpm.quote(sel, old_nonce);

    let res = verify_quote(&stale_quote, &tpm.aik_public_key(), &fresh_nonce, sel);
    assert_eq!(res, Err(TpmError::NonceMismatch));
    Ok(())
}

#[test]
fn quote_verification_rejects_one_bit_tamper_across_every_field() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0x23; 32]);
    measure_clean_boot_chain(&mut tpm)?;
    let sel = PcrSelection::measured_boot_standard();
    let nonce = [0x33; 32];
    let original = tpm.quote(sel, nonce);
    let aik_pub = tpm.aik_public_key();

    // Flip 1 bit in SHA-256 composite digest.
    let mut t1 = original.clone();
    t1.attest.pcr_composite_sha256[0] ^= 0x01;
    assert_eq!(
        verify_quote(&t1, &aik_pub, &nonce, sel),
        Err(TpmError::InvalidQuoteSignature)
    );

    // Flip 1 bit in SHA-384 composite digest.
    let mut t2 = original.clone();
    t2.attest.pcr_composite_sha384[47] ^= 0x80;
    assert_eq!(
        verify_quote(&t2, &aik_pub, &nonce, sel),
        Err(TpmError::InvalidQuoteSignature)
    );

    // Flip 1 bit in clock_ms.
    let mut t3 = original.clone();
    t3.attest.clock_ms ^= 1;
    assert_eq!(
        verify_quote(&t3, &aik_pub, &nonce, sel),
        Err(TpmError::InvalidQuoteSignature)
    );

    // Flip 1 bit in reset_count.
    let mut t4 = original.clone();
    t4.attest.reset_count ^= 1;
    assert_eq!(
        verify_quote(&t4, &aik_pub, &nonce, sel),
        Err(TpmError::InvalidQuoteSignature)
    );

    // Flip 1 bit in firmware_version.
    let mut t5 = original.clone();
    t5.attest.firmware_version ^= 1;
    assert_eq!(
        verify_quote(&t5, &aik_pub, &nonce, sel),
        Err(TpmError::InvalidQuoteSignature)
    );

    // Flip 1 bit in qualified_signer_id.
    let mut t6 = original.clone();
    t6.attest.qualified_signer_id[15] ^= 0x04;
    assert_eq!(
        verify_quote(&t6, &aik_pub, &nonce, sel),
        Err(TpmError::InvalidQuoteSignature)
    );

    // Flip 1 bit in Ed25519 signature itself.
    let mut t7 = original.clone();
    t7.signature[63] ^= 0x01;
    assert_eq!(
        verify_quote(&t7, &aik_pub, &nonce, sel),
        Err(TpmError::InvalidQuoteSignature)
    );

    // Mutate extra_data without re-signing -> fails signature before nonce check.
    let mut t8 = original;
    t8.attest.extra_data[0] ^= 0x01;
    assert_eq!(
        verify_quote(&t8, &aik_pub, &t8.attest.extra_data, sel),
        Err(TpmError::InvalidQuoteSignature)
    );
    Ok(())
}

#[test]
fn quote_verification_rejects_wrong_aik_and_wrong_selection() -> Result<()> {
    let mut tpm_a = SoftTpm2::new_seeded([0x24; 32]);
    let tpm_b = SoftTpm2::new_seeded([0x25; 32]);
    measure_clean_boot_chain(&mut tpm_a)?;

    let sel = PcrSelection::from_indices(&[0, 4, 7])?;
    let other_sel = PcrSelection::from_indices(&[0, 4, 7, 8])?;
    let nonce = [0x44; 32];
    let quote = tpm_a.quote(sel, nonce);

    // Wrong AIK public key.
    assert_eq!(
        verify_quote(&quote, &tpm_b.aik_public_key(), &nonce, sel),
        Err(TpmError::InvalidQuoteSignature)
    );

    // Valid signature and nonce, but missing PCR 8 required by verifier.
    assert_eq!(
        verify_quote(&quote, &tpm_a.aik_public_key(), &nonce, other_sel),
        Err(TpmError::PcrSelectionMismatch {
            expected: other_sel.mask(),
            actual: sel.mask(),
        })
    );
    Ok(())
}

#[test]
fn quote_wire_codec_rejects_bad_magic_type_and_truncation() -> Result<()> {
    let tpm = SoftTpm2::new_seeded([0x26; 32]);
    let sel = PcrSelection::from_indices(&[0])?;
    let nonce = [0x55; 32];
    let quote = tpm.quote(sel, nonce);

    let mut bad_magic = quote.clone();
    bad_magic.attest.magic = 0xDEAD_BEEF;
    assert_eq!(
        verify_quote(&bad_magic, &tpm.aik_public_key(), &nonce, sel),
        Err(TpmError::InvalidMagic {
            expected: TPM2_GENERATED_VALUE,
            actual: 0xDEAD_BEEF,
        })
    );

    let mut bad_type = quote.clone();
    bad_type.attest.attest_type = 0x8019;
    assert_eq!(
        verify_quote(&bad_type, &tpm.aik_public_key(), &nonce, sel),
        Err(TpmError::InvalidAttestType {
            expected: TPM2_ST_ATTEST_QUOTE,
            actual: 0x8019,
        })
    );

    let wire = quote.to_wire_bytes();
    assert_eq!(
        TpmQuote::from_wire_bytes(&wire[..100]),
        Err(TpmError::QuoteTruncated {
            expected: TPM_QUOTE_WIRE_LEN,
            available: 100,
        })
    );
    assert_eq!(
        TpmsAttest::from_bytes(&wire[..50]),
        Err(TpmError::QuoteTruncated {
            expected: TPMS_ATTEST_BINARY_LEN,
            available: 50,
        })
    );
    Ok(())
}

#[test]
fn policy_pcr_seal_and_unseal_succeeds_on_matching_pcrs_and_wire_roundtrips() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0x31; 32]);
    measure_clean_boot_chain(&mut tpm)?;
    let sel = PcrSelection::measured_boot_standard();

    let fde_master_key = b"AES-256-XTS-FDE-MASTER-KEY-0123456789ABCDEF";
    let sealed = tpm.seal_secret_to_current_pcrs(sel, "fde-volume-master-key", fde_master_key)?;
    assert_eq!(sealed.pcr_selection, sel);
    assert_eq!(sealed.label, "fde-volume-master-key");
    // Ciphertext must never contain plaintext bytes verbatim.
    assert!(
        !sealed
            .ciphertext
            .windows(fde_master_key.len())
            .any(|w| w == fde_master_key)
    );

    let encoded = sealed.to_bytes()?;
    let decoded = SealedBlob::from_bytes(&encoded)?;
    assert_eq!(decoded, sealed);

    let unsealed = tpm.unseal_secret(&decoded)?;
    assert_eq!(unsealed.as_bytes(), fde_master_key);
    assert_eq!(unsealed.len(), fde_master_key.len());
    assert!(!unsealed.is_empty());
    Ok(())
}

#[test]
fn policy_pcr_denies_unseal_after_single_bit_firmware_patch() -> Result<()> {
    let seed = [0x32; 32];
    let sel = PcrSelection::measured_boot_standard();
    let secret = b"MISSION-CREDENTIAL-TOKEN-TOP-SECRET";

    // Clean boot: measure golden firmware and seal secret.
    let mut tpm = SoftTpm2::new_seeded(seed);
    let mut uefi_payload = b"UEFI-SRTM-FIRMWARE-v2.4".to_vec();
    tpm.extend_with_event(0, EV_S_CRTM_CONTENTS, &uefi_payload, b"SRTM")?;
    tpm.extend_with_event(4, EV_EFI_BOOT_SERVICES_APPLICATION, b"GRUB2-v2.12", b"Bootloader")?;
    tpm.extend_with_event(7, EV_EFI_VARIABLE_AUTHORITY, b"SECURE-BOOT-DB", b"SecureBoot")?;
    tpm.extend_with_event(8, EV_IPL, b"KERNEL-6.12", b"OsKernel")?;
    let sealed = tpm.seal_secret_to_current_pcrs(sel, "mission-token", secret)?;

    // Reboot with a 1-bit Evil-Maid patch inside UEFI SRTM payload.
    tpm.reset_reboot();
    uefi_payload[0] ^= 0x01;
    tpm.extend_with_event(0, EV_S_CRTM_CONTENTS, &uefi_payload, b"SRTM")?;
    tpm.extend_with_event(4, EV_EFI_BOOT_SERVICES_APPLICATION, b"GRUB2-v2.12", b"Bootloader")?;
    tpm.extend_with_event(7, EV_EFI_VARIABLE_AUTHORITY, b"SECURE-BOOT-DB", b"SecureBoot")?;
    tpm.extend_with_event(8, EV_IPL, b"KERNEL-6.12", b"OsKernel")?;

    assert_eq!(tpm.unseal_secret(&sealed), Err(TpmError::PolicyUnsealDenied));
    Ok(())
}

#[test]
fn policy_pcr_rejects_tampered_ciphertext_nonce_and_aad_metadata() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0x33; 32]);
    measure_clean_boot_chain(&mut tpm)?;
    let sel = PcrSelection::from_indices(&[0, 4, 7])?;
    let sealed = tpm.seal_secret_to_current_pcrs(sel, "disk-key", b"SECRET-BYTES")?;

    // Tamper 1 bit of ciphertext.
    let mut bad_ct = sealed.clone();
    bad_ct.ciphertext[0] ^= 0x01;
    assert_eq!(tpm.unseal_secret(&bad_ct), Err(TpmError::PolicyUnsealDenied));

    // Tamper 1 bit of Poly1305 tag (last byte).
    let mut bad_tag = sealed.clone();
    if let Some(last) = bad_tag.ciphertext.last_mut() {
        *last ^= 0x80;
    }
    assert_eq!(tpm.unseal_secret(&bad_tag), Err(TpmError::PolicyUnsealDenied));

    // Tamper AEAD nonce.
    let mut bad_nonce = sealed.clone();
    bad_nonce.nonce[0] ^= 0x01;
    assert_eq!(
        tpm.unseal_secret(&bad_nonce),
        Err(TpmError::PolicyUnsealDenied)
    );

    // Tamper authenticated label AAD.
    let mut bad_label = sealed.clone();
    bad_label.label = String::from("evil-label");
    assert_eq!(
        tpm.unseal_secret(&bad_label),
        Err(TpmError::PolicyUnsealDenied)
    );

    // Tamper PCR selection AAD (attacker tries to narrow selection mask).
    let mut bad_sel = sealed.clone();
    bad_sel.pcr_selection = PcrSelection::from_indices(&[0])?;
    assert_eq!(
        tpm.unseal_secret(&bad_sel),
        Err(TpmError::PolicyUnsealDenied)
    );

    // Tamper version AAD.
    let mut bad_ver = sealed;
    bad_ver.version = 2;
    assert_eq!(
        tpm.unseal_secret(&bad_ver),
        Err(TpmError::PolicyUnsealDenied)
    );
    Ok(())
}

#[test]
fn policy_pcr_enforces_hardware_srk_isolation_between_tpms() -> Result<()> {
    let mut tpm_a = SoftTpm2::new_seeded([0x34; 32]);
    let mut tpm_b = SoftTpm2::new_seeded([0x35; 32]);
    measure_clean_boot_chain(&mut tpm_a)?;
    measure_clean_boot_chain(&mut tpm_b)?;

    let sel = PcrSelection::measured_boot_standard();
    assert_eq!(
        tpm_a.pcr_bank().compute_composite_digest(sel),
        tpm_b.pcr_bank().compute_composite_digest(sel)
    );

    let sealed_on_a = tpm_a.seal_secret_to_current_pcrs(sel, "key-a", b"HARDWARE-BOUND")?;
    assert_eq!(tpm_a.unseal_secret(&sealed_on_a)?.as_bytes(), b"HARDWARE-BOUND");
    // Identical PCRs on TPM B still fail because SRK differs.
    assert_eq!(
        tpm_b.unseal_secret(&sealed_on_a),
        Err(TpmError::PolicyUnsealDenied)
    );
    Ok(())
}

#[test]
fn sealed_blob_wire_decoder_rejects_truncated_and_corrupt_inputs() -> Result<()> {
    let srk = SrkSecret::from_bytes([0x99; 32]);
    let bank = PcrBank::new();
    let sel = PcrSelection::from_indices(&[0, 1])?;
    let policy = PcrPolicy::from_bank(&bank, sel);
    let blob = seal_with_nonce(&srk, &policy, "test", b"payload", [0x11; 12])?;
    let wire = blob.to_bytes()?;

    // Truncated header.
    assert!(matches!(
        SealedBlob::from_bytes(&wire[..10]),
        Err(TpmError::SealedBlobTruncated { .. })
    ));

    // Truncated ciphertext tail.
    assert!(matches!(
        SealedBlob::from_bytes(&wire[..wire.len() - 1]),
        Err(TpmError::SealedBlobTruncated { .. })
    ));

    // Wrong magic.
    let mut bad_magic = wire.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        SealedBlob::from_bytes(&bad_magic),
        Err(TpmError::SealedBlobTruncated { .. })
    ));

    // Trailing garbage bytes rejected.
    let mut trailing = wire;
    trailing.push(0x00);
    assert!(matches!(
        SealedBlob::from_bytes(&trailing),
        Err(TpmError::SealedBlobTruncated { .. })
    ));

    // Direct stateless unseal verifies cleanly.
    let recovered = unseal(&srk, &bank, &blob)?;
    assert_eq!(recovered.as_bytes(), b"payload");
    Ok(())
}

#[test]
fn sealing_same_secret_twice_produces_distinct_nonces_and_ciphertexts() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0x36; 32]);
    measure_clean_boot_chain(&mut tpm)?;
    let sel = PcrSelection::from_indices(&[0, 7, 8])?;

    let b1 = tpm.seal_secret_to_current_pcrs(sel, "k1", b"IDENTICAL-SECRET")?;
    let b2 = tpm.seal_secret_to_current_pcrs(sel, "k1", b"IDENTICAL-SECRET")?;

    assert_ne!(b1.nonce, b2.nonce);
    assert_ne!(b1.ciphertext, b2.ciphertext);
    assert_eq!(tpm.unseal_secret(&b1)?.as_bytes(), b"IDENTICAL-SECRET");
    assert_eq!(tpm.unseal_secret(&b2)?.as_bytes(), b"IDENTICAL-SECRET");
    Ok(())
}

#[test]
fn event_log_binary_codec_roundtrip_and_event_type_names() -> Result<()> {
    let ev0 = TcgPcrEvent2::from_measurement(0, EV_S_CRTM_CONTENTS, b"bios-rom", b"SRTM")?;
    let ev1 = TcgPcrEvent2::from_measurement(7, EV_EFI_VARIABLE_AUTHORITY, b"pk-cert", b"")?;
    let ev2 = TcgPcrEvent2::from_measurement(8, EV_IPL, b"vmlinuz", b"Linux 6.12")?;

    let encoded = encode_event_log(&[ev0.clone(), ev1.clone(), ev2.clone()])?;
    let decoded = decode_event_log(&encoded)?;
    assert_eq!(decoded, vec![ev0, ev1, ev2]);
    assert_eq!(decoded[2].event_desc_lossy(), "Linux 6.12");

    assert_eq!(event_type_name(EV_S_CRTM_CONTENTS), "EV_S_CRTM_CONTENTS");
    assert_eq!(event_type_name(EV_NO_ACTION), "EV_NO_ACTION");
    assert_eq!(event_type_name(EV_IPL), "EV_IPL");
    assert_eq!(event_type_name(0xDEAD_BEEF), "EV_UNKNOWN");
    Ok(())
}

#[test]
fn event_log_decoder_rejects_truncated_and_hostile_logs_without_panic() -> Result<()> {
    let ev = TcgPcrEvent2::from_measurement(0, EV_S_CRTM_CONTENTS, b"rom", b"description")?;
    let valid = encode_event_log(&[ev])?;

    // Truncated fixed header.
    assert!(matches!(
        decode_event_log(&valid[..40]),
        Err(TpmError::EventLogTruncated { .. })
    ));

    // Truncated event description payload.
    assert!(matches!(
        decode_event_log(&valid[..valid.len() - 3]),
        Err(TpmError::EventLogTruncated { .. })
    ));

    // Out-of-range PCR index (25 >= 24) inside binary record.
    let mut bad_pcr = valid.clone();
    bad_pcr[0..4].copy_from_slice(&25u32.to_le_bytes());
    assert!(matches!(
        decode_event_log(&bad_pcr),
        Err(TpmError::EventLogMalformed { .. })
    ));

    // Hostile oversized description length (> MAX_EVENT_DESC_LEN).
    let mut huge_len = valid;
    let hostile_len = (MAX_EVENT_DESC_LEN as u32) + 1;
    huge_len[88..92].copy_from_slice(&hostile_len.to_le_bytes());
    assert!(matches!(
        decode_event_log(&huge_len),
        Err(TpmError::EventLogMalformed { .. })
    ));

    // Empty event log decodes cleanly to zero events.
    assert!(decode_event_log(&[])?.is_empty());
    Ok(())
}

#[test]
fn ev_no_action_header_does_not_extend_pcrs_and_replays_cleanly() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0x41; 32]);
    tpm.extend_with_event(0, EV_NO_ACTION, b"Spec ID Event03", b"TCG_EfiSpecIDEventStruct")?;
    assert_eq!(tpm.pcr_bank().read_sha256(0)?, [0u8; 32]);
    assert_eq!(tpm.pcr_bank().read_sha384(0)?, [0u8; 48]);

    tpm.extend_with_event(0, EV_S_CRTM_CONTENTS, b"UEFI-CORE", b"CRTM")?;
    let sel = PcrSelection::from_indices(&[0])?;
    let nonce = [0x61; 32];
    let quote = tpm.quote(sel, nonce);
    let verified = verify_quote(&quote, &tpm.aik_public_key(), &nonce, sel)?;

    let report = replay_and_verify(&tpm.event_log_bytes(), &verified)?;
    assert_eq!(report.events_replayed, 2);
    assert!(report.sha256_matched);
    assert!(report.sha384_matched);
    Ok(())
}

#[test]
fn event_log_replay_matches_hardware_signed_quote_end_to_end() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0x42; 32]);
    measure_clean_boot_chain(&mut tpm)?;

    let sel = PcrSelection::measured_boot_standard();
    let nonce = [0x62; 32];
    let quote = tpm.quote(sel, nonce);
    let verified = verify_quote(&quote, &tpm.aik_public_key(), &nonce, sel)?;
    let log_bytes = tpm.event_log_bytes();
    let snapshot = tpm.pcr_snapshot();

    let report = replay_and_verify(&log_bytes, &verified)?;
    assert_eq!(report.events_replayed, 7);
    assert!(report.sha256_matched);
    assert!(report.sha384_matched);
    assert_eq!(report.replayed_pcrs, snapshot);

    let report_snap = replay_and_verify_with_snapshot(&log_bytes, &verified, &snapshot)?;
    assert_eq!(report_snap, report);
    Ok(())
}

#[test]
fn event_log_spoofing_and_omission_pinpoints_exact_mismatched_pcrs() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0x43; 32]);
    measure_clean_boot_chain(&mut tpm)?;

    // Inject an unlogged hardware measurement into PCR 4 (simulating omitted bootloader hook).
    let (rogue_256, rogue_384) = hash_measurement_dual(b"HIDDEN-BOOTKIT-DXE-STAGE");
    tpm.extend_raw_without_log(4, rogue_256, rogue_384)?;

    let sel = PcrSelection::measured_boot_standard();
    let nonce = [0x63; 32];
    let quote = tpm.quote(sel, nonce);
    let verified = verify_quote(&quote, &tpm.aik_public_key(), &nonce, sel)?;
    let snapshot = tpm.pcr_snapshot();

    // Also spoof PCR 8's event digest inside the OS-supplied event log.
    let mut spoofed_events = tpm.event_log().to_vec();
    for ev in &mut spoofed_events {
        if ev.pcr_index == 8 {
            ev.sha256_digest[0] ^= 0xFF;
            ev.sha384_digest[0] ^= 0xFF;
        }
    }
    let spoofed_log_bytes = encode_event_log(&spoofed_events)?;

    // 2-argument stateless verifier detects tamper immediately.
    assert!(matches!(
        replay_and_verify(&spoofed_log_bytes, &verified),
        Err(TpmError::EventLogTampered {
            bank: "SHA-256+SHA-384",
            ..
        })
    ));

    // Snapshot-backed verifier pinpoints EXACTLY PCR 4 and PCR 8!
    let err = replay_and_verify_with_snapshot(&spoofed_log_bytes, &verified, &snapshot);
    assert_eq!(
        err,
        Err(TpmError::EventLogTampered {
            mismatched_pcrs: vec![4, 8],
            bank: "SHA-256+SHA-384",
        })
    );

    // Forensic audit returns structured diffs for PCR 4 and PCR 8.
    let audit = audit_event_log_against_snapshot(&spoofed_log_bytes, &verified, &snapshot)?;
    assert!(!audit.verified);
    let diff_indices: Vec<u32> = audit.diffs.iter().map(|d| d.pcr_index).collect();
    assert_eq!(diff_indices, vec![4, 8]);
    assert!(!audit.diffs[0].sha256_matches);
    assert!(!audit.diffs[0].sha384_matches);
    assert!(audit.diffs[0].role.contains("Bootloader"));
    assert!(audit.diffs[1].role.contains("OS Kernel"));
    Ok(())
}

#[test]
fn event_log_single_bank_tamper_is_detected_in_sha384_and_sha256_independently() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0x44; 32]);
    measure_clean_boot_chain(&mut tpm)?;
    let sel = PcrSelection::measured_boot_standard();
    let nonce = [0x64; 32];
    let quote = tpm.quote(sel, nonce);
    let verified = verify_quote(&quote, &tpm.aik_public_key(), &nonce, sel)?;
    let snapshot = tpm.pcr_snapshot();

    // Tamper ONLY SHA-384 digest in PCR 7 event (SHA-256 remains clean!).
    let mut sha384_tampered = tpm.event_log().to_vec();
    for ev in &mut sha384_tampered {
        if ev.pcr_index == 7 {
            ev.sha384_digest[10] ^= 0x01;
        }
    }
    let bytes_384 = encode_event_log(&sha384_tampered)?;
    assert_eq!(
        replay_and_verify_with_snapshot(&bytes_384, &verified, &snapshot),
        Err(TpmError::EventLogTampered {
            mismatched_pcrs: vec![7],
            bank: "SHA-384",
        })
    );

    // Tamper ONLY SHA-256 digest in PCR 2 event (SHA-384 remains clean!).
    let mut sha256_tampered = tpm.event_log().to_vec();
    for ev in &mut sha256_tampered {
        if ev.pcr_index == 2 {
            ev.sha256_digest[5] ^= 0x01;
        }
    }
    let bytes_256 = encode_event_log(&sha256_tampered)?;
    assert_eq!(
        replay_and_verify_with_snapshot(&bytes_256, &verified, &snapshot),
        Err(TpmError::EventLogTampered {
            mismatched_pcrs: vec![2],
            bank: "SHA-256",
        })
    );
    Ok(())
}

#[test]
fn forged_pcr_snapshot_is_rejected_against_verified_quote() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0x45; 32]);
    measure_clean_boot_chain(&mut tpm)?;
    let sel = PcrSelection::measured_boot_standard();
    let nonce = [0x65; 32];
    let quote = tpm.quote(sel, nonce);
    let verified = verify_quote(&quote, &tpm.aik_public_key(), &nonce, sel)?;

    // Build a forged zeroed snapshot that does NOT match the hardware quote.
    let forged_snapshot = PcrBank::new().snapshot();
    assert_eq!(
        replay_and_verify_with_snapshot(&tpm.event_log_bytes(), &verified, &forged_snapshot),
        Err(TpmError::PcrDigestMismatch {
            pcr_index: None,
            bank: "SHA-256+SHA-384",
        })
    );
    Ok(())
}

#[test]
fn reboot_reset_semantics_preserve_keys_and_enforce_reseal_on_clean_boot() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0x51; 32]);
    let ek_before = tpm.ek_public_key();
    let aik_before = tpm.aik_public_key();
    let qsigner_before = tpm.qualified_signer_id();
    let fw_before = tpm.firmware_version();
    assert_eq!(tpm.reset_count(), 1);

    measure_clean_boot_chain(&mut tpm)?;
    let sel = PcrSelection::measured_boot_standard();
    let sealed = tpm.seal_secret_to_current_pcrs(sel, "root-key", b"PERSISTENT-VOLUME-KEY")?;
    assert_eq!(tpm.event_log().len(), 7);

    // Reboot: PCRs zeroed, event log cleared, reset_count incremented, keys preserved.
    tpm.reset_reboot();
    assert_eq!(tpm.reset_count(), 2);
    assert_eq!(tpm.ek_public_key(), ek_before);
    assert_eq!(tpm.aik_public_key(), aik_before);
    assert_eq!(tpm.qualified_signer_id(), qsigner_before);
    assert_eq!(tpm.firmware_version(), fw_before);
    assert!(tpm.event_log().is_empty());
    assert!(tpm.event_log_bytes().is_empty());
    for idx in 0..(PCR_COUNT as u32) {
        assert_eq!(tpm.pcr_bank().read_sha256(idx)?, [0u8; 32]);
        assert_eq!(tpm.pcr_bank().read_sha384(idx)?, [0u8; 48]);
    }

    // Immediately after reboot (zero PCRs), unsealing MUST fail.
    assert_eq!(tpm.unseal_secret(&sealed), Err(TpmError::PolicyUnsealDenied));

    // Re-measuring the exact clean boot chain restores identical PCRs -> unseal succeeds!
    measure_clean_boot_chain(&mut tpm)?;
    let recovered = tpm.unseal_secret(&sealed)?;
    assert_eq!(recovered.as_bytes(), b"PERSISTENT-VOLUME-KEY");

    // Quote after reboot reflects reset_count == 2 and verifies with the preserved AIK.
    let nonce = [0x77; 32];
    let quote = tpm.quote(sel, nonce);
    assert_eq!(quote.attest.reset_count, 2);
    let verified = verify_quote(&quote, &aik_before, &nonce, sel)?;
    let replay = replay_and_verify(&tpm.event_log_bytes(), &verified)?;
    assert!(replay.sha256_matched && replay.sha384_matched);
    Ok(())
}

#[test]
fn extend_digests_with_event_matches_precomputed_firmware_measurements() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0x52; 32]);
    let (d256, d384) = hash_measurement_dual(b"DXE-DRIVER-SIGNED-MODULE");
    let ev = tpm.extend_digests_with_event(
        2,
        EV_EFI_BOOT_SERVICES_DRIVER,
        d256,
        d384,
        b"DxeDriver:pci_bus",
    )?;
    assert_eq!(ev.pcr_index, 2);
    assert_eq!(ev.sha256_digest, d256);
    assert_eq!(ev.sha384_digest, d384);

    let replayed = replay_event_log(tpm.event_log())?;
    assert_eq!(replayed.read_sha256(2)?, tpm.pcr_bank().read_sha256(2)?);
    assert_eq!(replayed.read_sha384(2)?, tpm.pcr_bank().read_sha384(2)?);
    Ok(())
}

#[test]
fn pcr_snapshot_entries_and_selected_entries_consistency() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0x53; 32]);
    measure_clean_boot_chain(&mut tpm)?;
    let snap = tpm.pcr_snapshot();

    let all_entries = snap.entries();
    assert_eq!(all_entries.len(), PCR_COUNT);
    assert_eq!(all_entries[0].index, 0);
    assert_eq!(all_entries[0].sha256, snap.read_sha256(0)?);
    assert_eq!(all_entries[0].sha384, snap.read_sha384(0)?);

    let sel = PcrSelection::from_indices(&[0, 7, 8])?;
    let selected = snap.selected_entries(sel);
    assert_eq!(selected.len(), 3);
    assert_eq!(selected[0].index, 0);
    assert_eq!(selected[1].index, 7);
    assert_eq!(selected[2].index, 8);
    Ok(())
}

#[test]
fn empty_secret_sealing_and_clock_monotonicity() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0x54; 32]);
    let initial_clock = tpm.clock_ms();
    tpm.advance_clock_ms(250);
    assert_eq!(tpm.clock_ms(), initial_clock + 250);

    let sel = PcrSelection::from_indices(&[0])?;
    let blob = tpm.seal_secret_to_current_pcrs(sel, "empty-marker", b"")?;
    let unsealed = tpm.unseal_secret(&blob)?;
    assert!(unsealed.is_empty());
    assert_eq!(unsealed.as_bytes(), b"");
    Ok(())
}
