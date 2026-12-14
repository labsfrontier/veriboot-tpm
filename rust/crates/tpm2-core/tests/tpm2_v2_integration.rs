//! Comprehensive v2.0 integration test suite for `tpm2-core`:
//! - TCG DICE layered hardware identity (`UDS -> CDI_0 -> CDI_1 -> CDI_2`, chained Ed25519
//!   `DeviceIdKey -> AliasKey_0 -> AliasKey_1 -> AliasKey_2`, 1-bit drift detection)
//! - Post-Quantum Hybrid Endorsement Key (**NIST FIPS 203 `ML-KEM-1024` + `X25519`**),
//!   TPM 2.0 `MakeCredential` / `ActivateCredential` hardware-residency proofs, and quantum-safe
//!   session key provisioning
//! - Persistent hardware monotonic NV-Index counters (`NV_DefineSpace` / `NV_Increment` /
//!   `NV_Read` / `NV_AdvanceTo`) and compound `TPM2_PolicyPCR + TPM2_PolicyNV` sealing.

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use zeroize::ZeroizeOnDrop;

use tpm2_core::{
    activate_credential, activate_credential_with_keys, combine_stage_digests, compare_dice_chains,
    decapsulate_pq_session_key, derive_cdi, derive_dice_identity, make_credential,
    provision_pq_session_key, replay_and_verify_with_snapshot, standard_boot_layers,
    verify_dice_chain, verify_quote, ActivatedCredential, CdiSecret, DiceKeyPair, DiceLayerInput,
    DiceProvisionedIdentity, DicePublicKey, NvCounterBank, PcrPolicy, PcrSelection, PolicyPcrNv,
    PqEkKeyPair, PqEkPublicKey, PqSessionKey, Result, SoftTpm2, TpmError, UdsSecret,
    DICE_LAYER_0_NAME, DICE_LAYER_1_NAME, DICE_LAYER_2_NAME, EV_EFI_BOOT_SERVICES_APPLICATION,
    EV_EFI_BOOT_SERVICES_DRIVER, EV_EFI_VARIABLE_AUTHORITY, EV_EFI_VARIABLE_DRIVER_CONFIG, EV_IPL,
    EV_S_CRTM_CONTENTS, MAX_CREDENTIAL_SECRET_LEN, ML_KEM_1024_CT_LEN, ML_KEM_1024_EK_LEN,
    NV_IDX_BOOT_EPOCH, NV_IDX_MIN_SVN, NV_IDX_POLICY_EPOCH, X25519_KEY_LEN,
};

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

fn layer_digests(layers: &[DiceLayerInput]) -> Vec<[u8; 32]> {
    layers.iter().map(|l| l.fw_digest_sha256).collect()
}

fn build_golden_dice_layers() -> Vec<DiceLayerInput> {
    let l0 = DiceLayerInput::from_stage_payloads(
        DICE_LAYER_0_NAME,
        &[b"SEC-ROM-v2.0", b"PEI-CORE-v2.0"],
        3,
    );
    let l1 = DiceLayerInput::from_stage_payloads(
        DICE_LAYER_1_NAME,
        &[b"DXE-CORE-v2.0", b"PCI-OPROM-v1.4", b"VERIBOOT-LOADER-v2.0"],
        3,
    );
    let l2 = DiceLayerInput::from_stage_payloads(
        DICE_LAYER_2_NAME,
        &[b"LINUX-6.12-HARDENED", b"INITRAMFS-VERIBOOT-v2"],
        3,
    );
    vec![l0, l1, l2]
}

fn measure_clean_boot(tpm: &mut SoftTpm2) -> Result<()> {
    tpm.extend_with_event(0, EV_S_CRTM_CONTENTS, b"SEC-ROM-v2.0", b"SecRom")?;
    tpm.extend_with_event(1, EV_EFI_VARIABLE_DRIVER_CONFIG, b"ACPI-DMAR-v2", b"PlatformCfg")?;
    tpm.extend_with_event(2, EV_EFI_BOOT_SERVICES_DRIVER, b"PCI-OPROM-v1.4", b"OptionRom")?;
    tpm.extend_with_event(
        4,
        EV_EFI_BOOT_SERVICES_APPLICATION,
        b"VERIBOOT-LOADER-v2.0",
        b"Bootloader",
    )?;
    tpm.extend_with_event(7, EV_EFI_VARIABLE_AUTHORITY, b"SB-PK-KEK-DB-DBX-v2", b"SecureBoot")?;
    tpm.extend_with_event(8, EV_IPL, b"LINUX-6.12-HARDENED", b"OsKernel")?;
    tpm.extend_with_event(9, EV_IPL, b"INITRAMFS-VERIBOOT-v2", b"Initramfs")?;
    Ok(())
}

// =========================================================================
// 1. TCG DICE Layered Hardware Identity Tests
// =========================================================================

#[test]
fn dice_three_layer_chain_derivation_and_stateless_verification() -> Result<()> {
    let tpm = SoftTpm2::new_seeded([0xA1; 32]);
    let layers = build_golden_dice_layers();
    let expected_digests: Vec<[u8; 32]> = layers.iter().map(|l| l.fw_digest_sha256).collect();

    let identity = tpm.derive_dice_identity(&layers)?;
    let chain = &identity.chain;
    assert_eq!(chain.layers.len(), 3);
    assert_eq!(chain.device_id_pub, tpm.dice_device_id_public());

    // Every layer has a distinct hardware-derived Ed25519 Alias Key.
    let k0 = chain.layers[0].subject_pub_key;
    let k1 = chain.layers[1].subject_pub_key;
    let k2 = chain.layers[2].subject_pub_key;
    assert_ne!(chain.device_id_pub, k0);
    assert_ne!(k0, k1);
    assert_ne!(k1, k2);
    assert_eq!(chain.leaf_alias_pub(), Some(k2));
    assert_eq!(identity.leaf_alias_key().verifying_key(), k2);

    // Leaf Alias Key signs a runtime challenge and verifies under certified pubkey.
    let challenge = b"runtime-enclave-challenge-nonce-v2";
    let sig = identity.leaf_alias_key().sign(challenge);
    k2.verify_strict(challenge, &sig)?;

    let report = verify_dice_chain(chain, &tpm.dice_device_id_public(), &expected_digests)?;
    assert!(report.verified);
    assert_eq!(report.layers_verified, 3);
    assert_eq!(report.device_id_pub, tpm.dice_device_id_public());
    assert_eq!(report.leaf_alias_pub, k2);
    assert_eq!(Some(report.leaf_cdi_fingerprint), chain.leaf_cdi_fingerprint());
    assert_eq!(report.layer_fingerprints.len(), 3);
    Ok(())
}

#[test]
fn dice_one_bit_pei_patch_shifts_all_downstream_cdis_and_causes_identity_drift() -> Result<()> {
    let tpm = SoftTpm2::new_seeded([0xA2; 32]);
    let golden_layers = build_golden_dice_layers();
    let golden_digests = layer_digests(&golden_layers);
    let golden_chain = tpm.derive_dice_chain(&golden_layers)?;

    // Flip 1 single bit in PEI Core inside Layer 0.
    let mut patched_pei = b"PEI-CORE-v2.0".to_vec();
    patched_pei[0] ^= 0x01;
    let mut patched_layers = build_golden_dice_layers();
    patched_layers[0] = DiceLayerInput::from_stage_payloads(
        DICE_LAYER_0_NAME,
        &[b"SEC-ROM-v2.0", &patched_pei],
        3,
    );
    let patched_chain = tpm.derive_dice_chain(&patched_layers)?;

    // Root DeviceIdKey stays unchanged, but CDI_0..2 and AliasKey_0..2 ALL cascade-shift!
    assert_eq!(golden_chain.device_id_pub, patched_chain.device_id_pub);
    let diffs = compare_dice_chains(&golden_chain, &patched_chain);
    assert_eq!(diffs.len(), 3);
    assert!(!diffs[0].fw_digest_matches);
    assert!(diffs[1].fw_digest_matches);
    assert!(diffs[2].fw_digest_matches);
    for diff in &diffs {
        assert!(!diff.cdi_matches);
        assert!(!diff.alias_key_matches);
    }

    let err = verify_dice_chain(&patched_chain, &tpm.dice_device_id_public(), &golden_digests);
    assert_eq!(
        err,
        Err(TpmError::DiceIdentityDrift {
            layer_index: 0,
            layer_name: String::from(DICE_LAYER_0_NAME),
        })
    );
    Ok(())
}

#[test]
fn dice_one_bit_kernel_patch_preserves_l0_l1_and_drifts_only_l2() -> Result<()> {
    let tpm = SoftTpm2::new_seeded([0xA3; 32]);
    let golden_layers = build_golden_dice_layers();
    let golden_digests = layer_digests(&golden_layers);
    let golden_chain = tpm.derive_dice_chain(&golden_layers)?;

    let mut patched_kernel = b"LINUX-6.12-HARDENED".to_vec();
    patched_kernel[6] ^= 0x80;
    let mut patched_layers = build_golden_dice_layers();
    patched_layers[2] = DiceLayerInput::from_stage_payloads(
        DICE_LAYER_2_NAME,
        &[&patched_kernel, b"INITRAMFS-VERIBOOT-v2"],
        3,
    );
    let patched_chain = tpm.derive_dice_chain(&patched_layers)?;

    let diffs = compare_dice_chains(&golden_chain, &patched_chain);
    assert!(diffs[0].fw_digest_matches && diffs[0].cdi_matches && diffs[0].alias_key_matches);
    assert!(diffs[1].fw_digest_matches && diffs[1].cdi_matches && diffs[1].alias_key_matches);
    assert!(!diffs[2].fw_digest_matches && !diffs[2].cdi_matches && !diffs[2].alias_key_matches);

    let err = verify_dice_chain(&patched_chain, &tpm.dice_device_id_public(), &golden_digests);
    assert_eq!(
        err,
        Err(TpmError::DiceIdentityDrift {
            layer_index: 2,
            layer_name: String::from(DICE_LAYER_2_NAME),
        })
    );
    Ok(())
}

#[test]
fn dice_chain_rejects_forged_signature_at_any_layer() -> Result<()> {
    let tpm = SoftTpm2::new_seeded([0xA4; 32]);
    let layers = build_golden_dice_layers();
    let digests: Vec<[u8; 32]> = layers.iter().map(|l| l.fw_digest_sha256).collect();
    let original = tpm.derive_dice_chain(&layers)?;
    let root_pub = tpm.dice_device_id_public();

    for idx in 0..3 {
        let mut tampered_sig = original.clone();
        tampered_sig.layers[idx].signature[0] ^= 0x01;
        assert_eq!(
            verify_dice_chain(&tampered_sig, &root_pub, &digests),
            Err(TpmError::DiceInvalidChainSignature {
                layer_index: idx,
                layer_name: original.layers[idx].layer_name.clone(),
            })
        );

        let mut tampered_svn = original.clone();
        tampered_svn.layers[idx].svn += 1;
        assert_eq!(
            verify_dice_chain(&tampered_svn, &root_pub, &digests),
            Err(TpmError::DiceInvalidChainSignature {
                layer_index: idx,
                layer_name: original.layers[idx].layer_name.clone(),
            })
        );
    }
    Ok(())
}

#[test]
fn dice_chain_rejects_wrong_root_key_empty_chain_and_broken_issuer_link() -> Result<()> {
    let tpm_a = SoftTpm2::new_seeded([0xA5; 32]);
    let tpm_b = SoftTpm2::new_seeded([0xA6; 32]);
    let layers = build_golden_dice_layers();
    let digests: Vec<[u8; 32]> = layers.iter().map(|l| l.fw_digest_sha256).collect();
    let chain = tpm_a.derive_dice_chain(&layers)?;

    // Empty input list rejected.
    assert!(matches!(
        tpm_a.derive_dice_chain(&[]),
        Err(TpmError::DiceInvalidChain(_))
    ));

    // Wrong root DeviceIdKey rejected.
    assert!(matches!(
        verify_dice_chain(&chain, &tpm_b.dice_device_id_public(), &digests),
        Err(TpmError::DiceInvalidChain(_))
    ));

    // Mismatched expected digest count rejected.
    assert!(matches!(
        verify_dice_chain(&chain, &tpm_a.dice_device_id_public(), &digests[..2]),
        Err(TpmError::DiceInvalidChain(_))
    ));

    // Broken issuer chaining rejected.
    let mut broken_issuer = chain.clone();
    broken_issuer.layers[1].issuer_pub_key = tpm_b.dice_device_id_public();
    assert!(matches!(
        verify_dice_chain(&broken_issuer, &tpm_a.dice_device_id_public(), &digests),
        Err(TpmError::DiceInvalidChain(_))
    ));

    // Non-sequential layer_index rejected.
    let mut bad_idx = chain;
    bad_idx.layers[2].layer_index = 99;
    assert!(matches!(
        verify_dice_chain(&bad_idx, &tpm_a.dice_device_id_public(), &digests),
        Err(TpmError::DiceInvalidChain(_))
    ));
    Ok(())
}

#[test]
fn dice_determinism_and_cross_device_uds_isolation() -> Result<()> {
    let d0 = combine_stage_digests(&[[0x11; 32], [0x22; 32]]);
    let d1 = combine_stage_digests(&[[0x33; 32], [0x44; 32], [0x55; 32]]);
    let d2 = combine_stage_digests(&[[0x66; 32], [0x77; 32]]);
    let layers = standard_boot_layers(d0, d1, d2, [1, 2, 3]);

    let uds_a1 = UdsSecret::from_bytes([0x10; 32]);
    let uds_a2 = UdsSecret::from_bytes([0x10; 32]);
    let uds_b = UdsSecret::from_bytes([0x20; 32]);

    let id_a1 = derive_dice_identity(&uds_a1, &layers)?;
    let id_a2 = derive_dice_identity(&uds_a2, &layers)?;
    let id_b = derive_dice_identity(&uds_b, &layers)?;

    assert_eq!(id_a1.chain, id_a2.chain);
    assert_ne!(id_a1.chain.device_id_pub, id_b.chain.device_id_pub);
    assert_ne!(id_a1.chain.leaf_alias_pub(), id_b.chain.leaf_alias_pub());
    assert_ne!(
        id_a1.chain.leaf_cdi_fingerprint(),
        id_b.chain.leaf_cdi_fingerprint()
    );
    Ok(())
}

#[test]
fn dice_svn_bump_rotates_alias_key_while_preserving_cdi() -> Result<()> {
    let tpm = SoftTpm2::new_seeded([0xA7; 32]);
    let l_svn1 = standard_boot_layers([0x01; 32], [0x02; 32], [0x03; 32], [1, 1, 1]);
    let l_svn2 = standard_boot_layers([0x01; 32], [0x02; 32], [0x03; 32], [1, 1, 2]);

    let c1 = tpm.derive_dice_chain(&l_svn1)?;
    let c2 = tpm.derive_dice_chain(&l_svn2)?;

    assert_eq!(c1.layers[2].cdi_fingerprint, c2.layers[2].cdi_fingerprint);
    assert_ne!(c1.layers[2].subject_pub_key, c2.layers[2].subject_pub_key);
    assert_eq!(c1.layers[0].subject_pub_key, c2.layers[0].subject_pub_key);
    assert_eq!(c1.layers[1].subject_pub_key, c2.layers[1].subject_pub_key);
    Ok(())
}

#[test]
fn dice_secrets_satisfy_zeroize_on_drop_and_redacted_debug() -> Result<()> {
    assert_zeroize_on_drop::<UdsSecret>();
    assert_zeroize_on_drop::<CdiSecret>();
    assert_zeroize_on_drop::<DiceKeyPair>();
    assert_zeroize_on_drop::<DiceProvisionedIdentity>();

    let raw = [0xFE; 32];
    let raw_hex = hex::encode(raw);
    let uds = UdsSecret::from_bytes(raw);
    let cdi = derive_cdi(&raw, 0, &[0x11; 32]);
    let identity = derive_dice_identity(&uds, &build_golden_dice_layers())?;

    let uds_dbg = format!("{uds:?}");
    let cdi_dbg = format!("{cdi:?}");
    let key_dbg = format!("{:?}", identity.leaf_alias_key());
    let id_dbg = format!("{identity:?}");

    assert_eq!(uds_dbg, "UdsSecret([REDACTED])");
    assert_eq!(cdi_dbg, "CdiSecret([REDACTED])");
    assert!(key_dbg.contains("[REDACTED]"));
    assert!(id_dbg.contains("[REDACTED]"));
    assert!(!uds_dbg.contains(&raw_hex));
    assert!(!cdi_dbg.contains(&hex::encode(cdi.as_bytes())));

    // Valid DicePublicKey roundtrips cleanly.
    let valid_pub = DicePublicKey::from_bytes(*identity.chain.device_id_pub.as_bytes())?;
    assert_eq!(valid_pub, identity.chain.device_id_pub);
    Ok(())
}

// =========================================================================
// 2. Post-Quantum Hybrid EK (ML-KEM-1024 + X25519) & MakeCredential Tests
// =========================================================================

#[test]
fn pq_ek_key_sizes_determinism_zeroize_and_redacted_debug() -> Result<()> {
    assert_zeroize_on_drop::<PqEkKeyPair>();
    assert_zeroize_on_drop::<ActivatedCredential>();
    assert_zeroize_on_drop::<PqSessionKey>();

    let k1 = PqEkKeyPair::from_seed([0xB1; 32]);
    let k2 = PqEkKeyPair::from_seed([0xB1; 32]);
    let k3 = PqEkKeyPair::from_seed([0xB2; 32]);

    let p1 = k1.public_key();
    let p2 = k2.public_key();
    let p3 = k3.public_key();

    assert_eq!(p1.ml_kem_ek.len(), ML_KEM_1024_EK_LEN);
    assert_eq!(p1.x25519_pub.len(), X25519_KEY_LEN);
    assert_eq!(p1, p2);
    assert_ne!(p1, p3);
    assert_ne!(p1.fingerprint_sha256(), p3.fingerprint_sha256());

    let dbg_str = format!("{k1:?}");
    assert!(dbg_str.contains("[REDACTED]"));

    // Verify ActivatedCredential and PqSessionKey Debug redaction too.
    let mut rng = ChaCha20Rng::from_seed([0x01; 32]);
    let tpm = SoftTpm2::new_seeded([0xB1; 32]);
    let secret = b"TOP-SECRET-CHALLENGE-NONCE";
    let blob = make_credential(&tpm.pq_ek_public_key(), &tpm.aik_public_key(), secret, &mut rng)?;
    let activated = activate_credential(&tpm, &blob)?;
    let act_dbg = format!("{activated:?}");
    assert!(act_dbg.contains("[REDACTED"));
    assert!(!act_dbg.contains("TOP-SECRET"));

    let (sess_key, _ct) = provision_pq_session_key(&tpm.pq_ek_public_key(), &mut rng)?;
    assert_eq!(format!("{sess_key:?}"), "PqSessionKey([REDACTED])");
    Ok(())
}

#[test]
fn make_and_activate_credential_succeeds_for_genuine_hardware_tpm() -> Result<()> {
    let tpm = SoftTpm2::new_seeded([0xB3; 32]);
    let mut rng = ChaCha20Rng::from_seed([0x02; 32]);
    let challenge = b"VERIBOOT-PQ-CREDENTIAL-CHALLENGE-32B!!";

    let blob = make_credential(
        &tpm.pq_ek_public_key(),
        &tpm.aik_public_key(),
        challenge,
        &mut rng,
    )?;
    assert_eq!(blob.ml_kem_ciphertext.len(), ML_KEM_1024_CT_LEN);
    assert!(
        !blob
            .encrypted_secret
            .windows(challenge.len())
            .any(|w| w == challenge)
    );

    let recovered = activate_credential(&tpm, &blob)?;
    assert_eq!(recovered.as_bytes(), challenge);
    assert_eq!(recovered.len(), challenge.len());
    assert!(!recovered.is_empty());

    // Method wrapper on SoftTpm2 produces identical verified plaintext.
    let recovered_via_tpm = tpm.activate_credential(&blob)?;
    assert_eq!(recovered_via_tpm, recovered);
    Ok(())
}

#[test]
fn activate_credential_rejects_forged_or_spoofed_aik_mitm() -> Result<()> {
    let genuine_tpm = SoftTpm2::new_seeded([0xB4; 32]);
    let attacker_tpm = SoftTpm2::new_seeded([0xB5; 32]);
    let mut rng = ChaCha20Rng::from_seed([0x03; 32]);

    // MitM presents attacker's spoofed AIK while claiming genuine TPM's PQ EK.
    let blob = make_credential(
        &genuine_tpm.pq_ek_public_key(),
        &attacker_tpm.aik_public_key(),
        b"challenge-secret",
        &mut rng,
    )?;

    // Genuine TPM refuses because the spoofed AIK does not reside on genuine_tpm.
    assert_eq!(
        activate_credential(&genuine_tpm, &blob),
        Err(TpmError::CredentialActivationFailed)
    );
    // Attacker TPM also refuses because it lacks genuine_tpm's private PQ EK!
    assert_eq!(
        activate_credential(&attacker_tpm, &blob),
        Err(TpmError::CredentialActivationFailed)
    );
    Ok(())
}

#[test]
fn activate_credential_rejects_wrong_hardware_tpm_ek() -> Result<()> {
    let tpm_a = SoftTpm2::new_seeded([0xB6; 32]);
    let tpm_b = SoftTpm2::new_seeded([0xB7; 32]);
    let mut rng = ChaCha20Rng::from_seed([0x04; 32]);

    let blob = make_credential(
        &tpm_a.pq_ek_public_key(),
        &tpm_a.aik_public_key(),
        b"only-for-tpm-a",
        &mut rng,
    )?;

    assert_eq!(
        activate_credential(&tpm_b, &blob),
        Err(TpmError::CredentialActivationFailed)
    );
    // Even if TPM B lies about its AIK public key, ML-KEM + X25519 decapsulation fails AEAD!
    assert_eq!(
        activate_credential_with_keys(tpm_b.pq_ek_keypair(), &tpm_a.aik_public_key(), &blob),
        Err(TpmError::CredentialActivationFailed)
    );
    Ok(())
}

#[test]
fn activate_credential_rejects_one_bit_tamper_across_all_fields() -> Result<()> {
    let tpm = SoftTpm2::new_seeded([0xB8; 32]);
    let mut rng = ChaCha20Rng::from_seed([0x05; 32]);
    let original = make_credential(
        &tpm.pq_ek_public_key(),
        &tpm.aik_public_key(),
        b"sensitive-challenge-token",
        &mut rng,
    )?;

    // 1-bit flip in ML-KEM-1024 ciphertext (triggers FIPS 203 implicit rejection -> AEAD fail).
    let mut bad_mlkem = original.clone();
    bad_mlkem.ml_kem_ciphertext[700] ^= 0x01;
    assert_eq!(
        activate_credential(&tpm, &bad_mlkem),
        Err(TpmError::CredentialActivationFailed)
    );

    // Truncated ML-KEM-1024 ciphertext.
    let mut short_mlkem = original.clone();
    short_mlkem.ml_kem_ciphertext.pop();
    assert_eq!(
        activate_credential(&tpm, &short_mlkem),
        Err(TpmError::CredentialActivationFailed)
    );

    // 1-bit flip in X25519 ephemeral public key.
    let mut bad_x25519 = original.clone();
    bad_x25519.x25519_ephemeral_pub[0] ^= 0x01;
    assert_eq!(
        activate_credential(&tpm, &bad_x25519),
        Err(TpmError::CredentialActivationFailed)
    );

    // All-zero non-contributory X25519 ephemeral public key.
    let mut zero_x25519 = original.clone();
    zero_x25519.x25519_ephemeral_pub = [0u8; X25519_KEY_LEN];
    assert_eq!(
        activate_credential(&tpm, &zero_x25519),
        Err(TpmError::CredentialActivationFailed)
    );

    // 1-bit flip in AEAD nonce.
    let mut bad_nonce = original.clone();
    bad_nonce.aead_nonce[11] ^= 0x80;
    assert_eq!(
        activate_credential(&tpm, &bad_nonce),
        Err(TpmError::CredentialActivationFailed)
    );

    // 1-bit flip in bound_aik_name.
    let mut bad_aik = original.clone();
    bad_aik.bound_aik_name[3] ^= 0x04;
    assert_eq!(
        activate_credential(&tpm, &bad_aik),
        Err(TpmError::CredentialActivationFailed)
    );

    // 1-bit flip in AEAD ciphertext.
    let mut bad_ct = original;
    bad_ct.encrypted_secret[0] ^= 0x01;
    assert_eq!(
        activate_credential(&tpm, &bad_ct),
        Err(TpmError::CredentialActivationFailed)
    );
    Ok(())
}

#[test]
fn pq_ek_public_validation_rejects_bad_lengths_and_oversized_secret() -> Result<()> {
    let tpm = SoftTpm2::new_seeded([0xB9; 32]);
    let valid_pub = tpm.pq_ek_public_key();

    assert!(matches!(
        PqEkPublicKey::from_parts(vec![0u8; 100], valid_pub.x25519_pub),
        Err(TpmError::PqEncapsulationFailed(_))
    ));
    assert!(matches!(
        PqEkPublicKey::from_parts(valid_pub.ml_kem_ek.clone(), [0u8; X25519_KEY_LEN]),
        Err(TpmError::PqEncapsulationFailed(_))
    ));

    let mut rng = ChaCha20Rng::from_seed([0x06; 32]);
    let oversized = vec![0xAA; MAX_CREDENTIAL_SECRET_LEN + 1];
    assert!(matches!(
        make_credential(&valid_pub, &tpm.aik_public_key(), &oversized, &mut rng),
        Err(TpmError::PqEncapsulationFailed(_))
    ));
    Ok(())
}

#[test]
fn provision_and_decapsulate_pq_session_key_end_to_end() -> Result<()> {
    let tpm = SoftTpm2::new_seeded([0xBA; 32]);
    let mut rng = ChaCha20Rng::from_seed([0x07; 32]);

    let (server_k1, ct1) = provision_pq_session_key(&tpm.pq_ek_public_key(), &mut rng)?;
    let (server_k2, ct2) = provision_pq_session_key(&tpm.pq_ek_public_key(), &mut rng)?;

    assert_eq!(ct1.ml_kem_ciphertext.len(), ML_KEM_1024_CT_LEN);
    assert_ne!(server_k1, server_k2);
    assert_ne!(ct1.ml_kem_ciphertext, ct2.ml_kem_ciphertext);

    let tpm_k1 = decapsulate_pq_session_key(&tpm, &ct1)?;
    let tpm_k2 = tpm.decapsulate_pq_session_key(&ct2)?;
    assert_eq!(tpm_k1, server_k1);
    assert_eq!(tpm_k2, server_k2);
    assert_eq!(tpm_k1.fingerprint_sha256(), server_k1.fingerprint_sha256());
    Ok(())
}

#[test]
fn pq_session_key_decapsulation_rejects_tamper_and_wrong_tpm() -> Result<()> {
    let tpm_a = SoftTpm2::new_seeded([0xBB; 32]);
    let tpm_b = SoftTpm2::new_seeded([0xBC; 32]);
    let mut rng = ChaCha20Rng::from_seed([0x08; 32]);

    let (_key, ct) = provision_pq_session_key(&tpm_a.pq_ek_public_key(), &mut rng)?;

    // Wrong TPM cannot decapsulate.
    assert_eq!(
        decapsulate_pq_session_key(&tpm_b, &ct),
        Err(TpmError::CredentialActivationFailed)
    );

    // 1-bit tamper in ML-KEM ciphertext fails confirmation tag.
    let mut bad_mlkem = ct.clone();
    bad_mlkem.ml_kem_ciphertext[0] ^= 0x01;
    assert_eq!(
        decapsulate_pq_session_key(&tpm_a, &bad_mlkem),
        Err(TpmError::CredentialActivationFailed)
    );

    // 1-bit tamper in X25519 ephemeral public key fails confirmation tag.
    let mut bad_x25519 = ct.clone();
    bad_x25519.x25519_ephemeral_pub[31] ^= 0x01;
    assert_eq!(
        decapsulate_pq_session_key(&tpm_a, &bad_x25519),
        Err(TpmError::CredentialActivationFailed)
    );

    // 1-bit tamper in key confirmation tag.
    let mut bad_tag = ct;
    bad_tag.key_confirmation_tag[16] ^= 0x40;
    assert_eq!(
        decapsulate_pq_session_key(&tpm_a, &bad_tag),
        Err(TpmError::CredentialActivationFailed)
    );
    Ok(())
}

// =========================================================================
// 3. Hardware Monotonic NV-Index Counters & Compound PolicyPCR + PolicyNV
// =========================================================================

#[test]
fn nv_standard_counters_predefined_increment_and_survive_reboot() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0xC1; 32]);
    assert_eq!(tpm.nv_read(NV_IDX_BOOT_EPOCH)?, 1);
    assert_eq!(tpm.nv_read(NV_IDX_MIN_SVN)?, 1);
    assert_eq!(tpm.nv_read(NV_IDX_POLICY_EPOCH)?, 1);
    assert_eq!(tpm.nv_snapshot().len(), 3);

    assert_eq!(tpm.nv_increment(NV_IDX_BOOT_EPOCH)?, 2);
    assert_eq!(tpm.nv_increment(NV_IDX_BOOT_EPOCH)?, 3);
    assert_eq!(tpm.nv_advance_to(NV_IDX_MIN_SVN, 5)?, 5);

    measure_clean_boot(&mut tpm)?;
    tpm.reset_reboot();

    // Volatile PCRs & event log reset, while hardware NV counters persist untouched!
    assert_eq!(tpm.pcr_bank().read_sha256(0)?, [0u8; 32]);
    assert!(tpm.event_log().is_empty());
    assert_eq!(tpm.nv_read(NV_IDX_BOOT_EPOCH)?, 3);
    assert_eq!(tpm.nv_read(NV_IDX_MIN_SVN)?, 5);
    assert_eq!(tpm.nv_read(NV_IDX_POLICY_EPOCH)?, 1);
    Ok(())
}

#[test]
fn nv_define_custom_space_and_reject_duplicate_undefined_and_overflow() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0xC2; 32]);
    let custom_idx = 0x0140_0010;

    // Undefined counter returns NvIndexNotDefined.
    assert_eq!(
        tpm.nv_read(custom_idx),
        Err(TpmError::NvIndexNotDefined { index: custom_idx })
    );
    assert_eq!(
        tpm.nv_increment(custom_idx),
        Err(TpmError::NvIndexNotDefined { index: custom_idx })
    );

    // Define custom counter and verify read + increment.
    let entry = tpm.nv_define_space(custom_idx, "enclave-epoch", 10)?;
    assert_eq!(entry.index, custom_idx);
    assert_eq!(entry.value, 10);
    assert_eq!(tpm.nv_increment(custom_idx)?, 11);

    // Redefining an existing index is rejected.
    assert_eq!(
        tpm.nv_define_space(custom_idx, "redefine", 0),
        Err(TpmError::NvIndexAlreadyDefined { index: custom_idx })
    );

    // Overflow at u64::MAX is cleanly rejected without wraparound.
    let max_idx = 0x0140_00FF;
    tpm.nv_define_space(max_idx, "max-counter", u64::MAX)?;
    assert_eq!(
        tpm.nv_increment(max_idx),
        Err(TpmError::NvCounterOverflow { index: max_idx })
    );
    assert_eq!(tpm.nv_read(max_idx)?, u64::MAX);
    Ok(())
}

#[test]
fn nv_monotonicity_strictly_blocks_decrement_rollback() -> Result<()> {
    let mut bank = NvCounterBank::with_standard_counters();
    assert_eq!(bank.nv_advance_to(NV_IDX_MIN_SVN, 7)?, 7);
    // Advancing to the same value is idempotent.
    assert_eq!(bank.nv_advance_to(NV_IDX_MIN_SVN, 7)?, 7);

    // Any attempt to decrement is rejected with NvRollbackRejected.
    assert_eq!(
        bank.nv_advance_to(NV_IDX_MIN_SVN, 6),
        Err(TpmError::NvRollbackRejected {
            index: NV_IDX_MIN_SVN,
            current: 7,
            attempted: 6,
        })
    );
    assert_eq!(bank.nv_read(NV_IDX_MIN_SVN)?, 7);
    Ok(())
}

#[test]
fn policy_pcr_nv_seal_and_unseal_succeeds_at_equal_and_higher_nv_epoch() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0xC3; 32]);
    tpm.nv_advance_to(NV_IDX_MIN_SVN, 3)?;
    measure_clean_boot(&mut tpm)?;

    let sel = PcrSelection::measured_boot_standard();
    let secret = b"NV-BOUND-FDE-MASTER-KEY-v2";
    let blob = tpm.seal_secret_to_current_pcrs_and_nv(sel, NV_IDX_MIN_SVN, "nv-fde", secret)?;
    assert_eq!(blob.nv_index, NV_IDX_MIN_SVN);
    assert_eq!(blob.min_required_nv, 3);

    // Unseals cleanly at exact epoch (3 == 3).
    assert_eq!(tpm.unseal_secret_with_nv_policy(&blob)?.as_bytes(), secret);

    // Forward NV increment (3 -> 4) + reboot + clean re-boot still satisfies live_nv >= 3.
    tpm.nv_increment(NV_IDX_MIN_SVN)?;
    tpm.reset_reboot();
    assert_eq!(
        tpm.unseal_secret_with_nv_policy(&blob),
        Err(TpmError::PolicyUnsealDenied)
    );
    measure_clean_boot(&mut tpm)?;
    assert_eq!(tpm.unseal_secret_with_nv_policy(&blob)?.as_bytes(), secret);
    Ok(())
}

#[test]
fn policy_pcr_nv_denies_unseal_with_nv_policy_denied_when_live_nv_below_floor() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0xC4; 32]);
    tpm.nv_advance_to(NV_IDX_MIN_SVN, 3)?;
    measure_clean_boot(&mut tpm)?;

    let sel = PcrSelection::measured_boot_standard();
    let pcr_policy = PcrPolicy::from_bank(tpm.pcr_bank(), sel);
    // Seal secret requiring future/higher NV epoch floor of 5.
    let policy = PolicyPcrNv::new(pcr_policy, NV_IDX_MIN_SVN, 5);
    let blob = tpm.seal_secret_with_nv_policy(&policy, "epoch-5-key", b"FUTURE-EPOCH-SECRET")?;

    // Live NV (3) < min_required (5) -> strictly returns NvPolicyDenied!
    assert_eq!(
        tpm.unseal_secret_with_nv_policy(&blob),
        Err(TpmError::NvPolicyDenied {
            index: NV_IDX_MIN_SVN,
            observed: 3,
            min_required: 5,
        })
    );

    // Once hardware NV counter advances to 5, unseal succeeds!
    tpm.nv_advance_to(NV_IDX_MIN_SVN, 5)?;
    assert_eq!(
        tpm.unseal_secret_with_nv_policy(&blob)?.as_bytes(),
        b"FUTURE-EPOCH-SECRET"
    );
    Ok(())
}

#[test]
fn policy_pcr_nv_denies_unseal_with_policy_unseal_denied_on_one_bit_pcr_divergence() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0xC5; 32]);
    tpm.nv_advance_to(NV_IDX_BOOT_EPOCH, 4)?;
    measure_clean_boot(&mut tpm)?;

    let sel = PcrSelection::measured_boot_standard();
    let blob = tpm.seal_secret_to_current_pcrs_and_nv(
        sel,
        NV_IDX_BOOT_EPOCH,
        "compound-key",
        b"STRICT-PCR-AND-NV",
    )?;

    // Reboot with 1-bit kernel patch while NV counter satisfies live_nv >= 4.
    tpm.reset_reboot();
    let mut patched_kernel = b"LINUX-6.12-HARDENED".to_vec();
    patched_kernel[0] ^= 0x01;
    tpm.extend_with_event(0, EV_S_CRTM_CONTENTS, b"SEC-ROM-v2.0", b"SecRom")?;
    tpm.extend_with_event(1, EV_EFI_VARIABLE_DRIVER_CONFIG, b"ACPI-DMAR-v2", b"PlatformCfg")?;
    tpm.extend_with_event(2, EV_EFI_BOOT_SERVICES_DRIVER, b"PCI-OPROM-v1.4", b"OptionRom")?;
    tpm.extend_with_event(
        4,
        EV_EFI_BOOT_SERVICES_APPLICATION,
        b"VERIBOOT-LOADER-v2.0",
        b"Bootloader",
    )?;
    tpm.extend_with_event(7, EV_EFI_VARIABLE_AUTHORITY, b"SB-PK-KEK-DB-DBX-v2", b"SecureBoot")?;
    tpm.extend_with_event(8, EV_IPL, &patched_kernel, b"OsKernel")?;
    tpm.extend_with_event(9, EV_IPL, b"INITRAMFS-VERIBOOT-v2", b"Initramfs")?;

    assert_eq!(
        tpm.unseal_secret_with_nv_policy(&blob),
        Err(TpmError::PolicyUnsealDenied)
    );
    Ok(())
}

#[test]
fn policy_pcr_nv_blocks_attacker_lowering_min_required_nv_or_tampering_aad() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0xC6; 32]);
    tpm.nv_advance_to(NV_IDX_POLICY_EPOCH, 3)?;
    measure_clean_boot(&mut tpm)?;

    let sel = PcrSelection::measured_boot_standard();
    let pcr_policy = PcrPolicy::from_bank(tpm.pcr_bank(), sel);
    let policy = PolicyPcrNv::new(pcr_policy, NV_IDX_POLICY_EPOCH, 5);
    let blob = tpm.seal_secret_with_nv_policy(&policy, "policy-key", b"NO-BYPASS-ALLOWED")?;

    // Attacker edits blob.min_required_nv down from 5 to 3 to evade the NV floor check.
    let mut forged_floor = blob.clone();
    forged_floor.min_required_nv = 3;
    assert_eq!(
        tpm.unseal_secret_with_nv_policy(&forged_floor),
        Err(TpmError::PolicyUnsealDenied)
    );

    // Advance live NV to 5 so floor check passes, then verify AAD/ciphertext tamper protection.
    tpm.nv_advance_to(NV_IDX_POLICY_EPOCH, 5)?;

    let mut bad_idx = blob.clone();
    bad_idx.nv_index = NV_IDX_BOOT_EPOCH;
    tpm.nv_advance_to(NV_IDX_BOOT_EPOCH, 5)?;
    assert_eq!(
        tpm.unseal_secret_with_nv_policy(&bad_idx),
        Err(TpmError::PolicyUnsealDenied)
    );

    let mut bad_label = blob.clone();
    bad_label.label = String::from("tampered");
    assert_eq!(
        tpm.unseal_secret_with_nv_policy(&bad_label),
        Err(TpmError::PolicyUnsealDenied)
    );

    let mut bad_ct = blob;
    bad_ct.ciphertext[0] ^= 0x01;
    assert_eq!(
        tpm.unseal_secret_with_nv_policy(&bad_ct),
        Err(TpmError::PolicyUnsealDenied)
    );
    Ok(())
}

#[test]
fn full_v2_silicon_to_os_ceremony_dice_pq_ek_nv_quote_eventlog() -> Result<()> {
    let mut tpm = SoftTpm2::new_seeded([0xD0; 32]);
    let mut verifier_rng = ChaCha20Rng::from_seed([0xE0; 32]);

    // 1. Hardware monotonic NV epoch advancement + 7-stage measured boot.
    tpm.nv_advance_to(NV_IDX_BOOT_EPOCH, 12)?;
    tpm.nv_advance_to(NV_IDX_MIN_SVN, 3)?;
    measure_clean_boot(&mut tpm)?;

    // 2. TCG DICE 3-layer hardware identity verification.
    let dice_layers = build_golden_dice_layers();
    let expected_digests = layer_digests(&dice_layers);
    let dice_chain = tpm.derive_dice_chain(&dice_layers)?;
    let dice_report =
        verify_dice_chain(&dice_chain, &tpm.dice_device_id_public(), &expected_digests)?;
    assert!(dice_report.verified);

    // 3. PQ Hybrid ML-KEM-1024 + X25519 MakeCredential / ActivateCredential AIK proof.
    let challenge = b"RelyingParty-Hardware-Residency-Challenge-2026";
    let cred_blob = make_credential(
        &tpm.pq_ek_public_key(),
        &tpm.aik_public_key(),
        challenge,
        &mut verifier_rng,
    )?;
    let activated = activate_credential(&tpm, &cred_blob)?;
    assert_eq!(activated.as_bytes(), challenge);

    // 4. Hardware-signed TPMS_ATTEST Quote + TCG Event Log replay verification.
    let sel = PcrSelection::measured_boot_standard();
    let nonce = [0x99; 32];
    let quote = tpm.quote(sel, nonce);
    let verified = verify_quote(&quote, &tpm.aik_public_key(), &nonce, sel)?;
    let replay =
        replay_and_verify_with_snapshot(&tpm.event_log_bytes(), &verified, &tpm.pcr_snapshot())?;
    assert!(replay.sha256_matched && replay.sha384_matched);

    // 5. Compound PolicyPCR + PolicyNV sealing & unsealing.
    let mission_key = b"CLASSIFIED-SATELLITE-TELEMETRY-KEY-256B";
    let sealed = tpm.seal_secret_to_current_pcrs_and_nv(
        sel,
        NV_IDX_MIN_SVN,
        "mission-key-v2",
        mission_key,
    )?;
    assert_eq!(tpm.unseal_secret_with_nv_policy(&sealed)?.as_bytes(), mission_key);

    // 6. Post-attestation quantum-safe session key provisioning.
    let (rp_session, pq_ct) = provision_pq_session_key(&tpm.pq_ek_public_key(), &mut verifier_rng)?;
    let tpm_session = decapsulate_pq_session_key(&tpm, &pq_ct)?;
    assert_eq!(tpm_session, rp_session);
    Ok(())
}
