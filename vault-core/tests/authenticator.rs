//! Standalone Authenticator accounts: CRUD, trash, search, encrypted
//! backup/restore/export/import, and migration safety for a
//! v0.6.1-shaped vault payload (items + categories only, no
//! `authenticator_accounts` field) with a recovery slot — upgrading
//! must preserve the vault, the master password, and recovery.
//!
//! All secrets here are fake sample values.

use std::fs;
use std::path::PathBuf;

use samrev_vault_core::{
    parse_totp_input, totp_code_at, AuthenticatorPatch, KdfParams, NewAuthenticatorAccount,
    NewItem, TotpAlgorithm, Vault,
};

const MASTER: &str = "sample-master-password-for-tests-only";
const BACKUP_PW: &str = "fake-backup-password";
/// Well-known fake TOTP secret ("Hello!\xde\xad\xbe\xef" in base32).
const FAKE_SECRET: &str = "JBSWY3DPEHPK3PXP";
const FAKE_SECRET_2: &str = "JBSWY3DPEHPK3PXQ";
/// 1x1 transparent PNG, base64 (shape-valid custom logo).
const FAKE_LOGO_PNG_B64: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=";

fn fast_params() -> KdfParams {
    KdfParams {
        m_cost_kib: 8 * 1024,
        t_cost: 1,
        p_cost: 1,
    }
}

fn temp_vault_path(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "samrev-authenticator-test-{}-{}",
        std::process::id(),
        name
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir.join("vault.samrev")
}

fn sample_account(issuer: &str, account: &str, secret: &str) -> NewAuthenticatorAccount {
    NewAuthenticatorAccount {
        issuer: issuer.into(),
        account: account.into(),
        totp: parse_totp_input(secret).unwrap(),
        custom_logo_png_base64: None,
    }
}

#[test]
fn authenticator_crud_search_trash_and_persistence() {
    let path = temp_vault_path("crud");
    let mut vault = Vault::create_with_params(&path, MASTER, fast_params()).unwrap();

    let google = vault
        .add_authenticator_account(sample_account("Google", "samir@example.com", FAKE_SECRET))
        .unwrap();
    let mut bank_new = sample_account("Example Bank", "samir", FAKE_SECRET_2);
    bank_new.totp.algorithm = TotpAlgorithm::Sha256;
    bank_new.totp.digits = 8;
    bank_new.totp.period = 60;
    bank_new.custom_logo_png_base64 = Some(FAKE_LOGO_PNG_B64.to_string());
    let bank = vault.add_authenticator_account(bank_new).unwrap();
    vault.save().unwrap();

    // Persisted across lock/unlock, fields intact, code computes.
    vault.lock();
    assert!(vault.authenticator_accounts().is_err(), "locked refuses");
    vault.unlock(MASTER).unwrap();
    let accounts = vault.authenticator_accounts().unwrap();
    assert_eq!(accounts.len(), 2);
    let g = vault.get_authenticator_account(google).unwrap();
    assert_eq!(g.issuer, "Google");
    assert_eq!(g.account, "samir@example.com");
    assert_eq!(g.totp.algorithm, TotpAlgorithm::Sha1);
    assert!(g.totp.issuer.is_none(), "top-level issuer is authoritative");
    let code = totp_code_at(&g.totp, 59).unwrap();
    assert_eq!(code.code.len(), 6);
    let b = vault.get_authenticator_account(bank).unwrap();
    assert_eq!(b.totp.digits, 8);
    assert_eq!(b.totp.period, 60);
    assert_eq!(b.custom_logo_png_base64.as_deref(), Some(FAKE_LOGO_PNG_B64));

    // Search hits issuer/account, never the secret.
    assert_eq!(
        vault.search_authenticator_accounts("goog").unwrap().len(),
        1
    );
    assert_eq!(
        vault
            .search_authenticator_accounts("EXAMPLE.COM")
            .unwrap()
            .len(),
        1
    );
    assert_eq!(vault.search_authenticator_accounts("").unwrap().len(), 2);
    assert_eq!(
        vault
            .search_authenticator_accounts(FAKE_SECRET)
            .unwrap()
            .len(),
        0,
        "secret must not be searchable"
    );

    // Edit: rename, replace secret, remove logo.
    vault
        .update_authenticator_account(
            google,
            AuthenticatorPatch {
                issuer: Some("Google Workspace".into()),
                account: Some("samir@work.example".into()),
                totp: Some(parse_totp_input(FAKE_SECRET_2).unwrap()),
                ..Default::default()
            },
        )
        .unwrap();
    vault
        .update_authenticator_account(
            bank,
            AuthenticatorPatch {
                custom_logo_png_base64: Some(None),
                ..Default::default()
            },
        )
        .unwrap();
    let g = vault.get_authenticator_account(google).unwrap();
    assert_eq!(g.issuer, "Google Workspace");
    assert_eq!(g.totp.secret, FAKE_SECRET_2);
    assert!(vault
        .get_authenticator_account(bank)
        .unwrap()
        .custom_logo_png_base64
        .is_none());

    // Validation: empty issuer, broken TOTP, non-PNG logo all refused.
    assert!(vault
        .add_authenticator_account(sample_account("  ", "x", FAKE_SECRET))
        .is_err());
    let mut broken = sample_account("Broken", "x", FAKE_SECRET);
    broken.totp.digits = 7;
    assert!(vault.add_authenticator_account(broken).is_err());
    let mut svg_logo = sample_account("Svg", "x", FAKE_SECRET);
    svg_logo.custom_logo_png_base64 = Some("PHN2ZyBvbmxvYWQ9ImFsZXJ0KDEpIj48L3N2Zz4=".to_string()); // <svg onload=...>
    assert!(vault.add_authenticator_account(svg_logo).is_err());

    // Trash: soft delete, restore, permanent delete, empty trash
    // (items and accounts together).
    vault
        .add_item(NewItem {
            title: "Sample Login".into(),
            ..Default::default()
        })
        .unwrap();
    vault.delete_authenticator_account(google).unwrap();
    assert_eq!(vault.authenticator_accounts().unwrap().len(), 1);
    assert_eq!(vault.trashed_authenticator_accounts().unwrap().len(), 1);
    assert!(vault.get_authenticator_account(google).is_err());
    vault.restore_authenticator_account(google).unwrap();
    assert_eq!(vault.authenticator_accounts().unwrap().len(), 2);

    let item_id = vault.items().unwrap()[0].id;
    vault.delete_item(item_id).unwrap();
    vault.delete_authenticator_account(bank).unwrap();
    vault.save().unwrap();
    // Trashed state survives a reopen.
    vault.lock();
    vault.unlock(MASTER).unwrap();
    assert_eq!(vault.trashed_items().unwrap().len(), 1);
    assert_eq!(vault.trashed_authenticator_accounts().unwrap().len(), 1);
    // Permanent delete requires trash first.
    assert!(vault
        .permanently_delete_authenticator_account(google)
        .is_err());
    assert_eq!(vault.empty_trash().unwrap(), 2);
    assert_eq!(vault.all_authenticator_accounts().unwrap().len(), 1);
    assert_eq!(vault.all_items().unwrap().len(), 0);
    vault.save().unwrap();

    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn full_backup_includes_authenticator_and_restore_carries_it() {
    let path = temp_vault_path("full-backup");
    let dir = path.parent().unwrap().to_path_buf();
    let mut vault = Vault::create_with_params(&path, MASTER, fast_params()).unwrap();
    vault
        .add_item(NewItem {
            title: "Sample Login".into(),
            ..Default::default()
        })
        .unwrap();
    let google = vault
        .add_authenticator_account(sample_account("Google", "samir@example.com", FAKE_SECRET))
        .unwrap();
    let trashed = vault
        .add_authenticator_account(sample_account("Old Bank", "samir", FAKE_SECRET_2))
        .unwrap();
    vault.delete_authenticator_account(trashed).unwrap();
    vault.save().unwrap();

    let backup_path = dir.join("full.samrevbk");
    let count = vault
        .export_backup_with_params(&backup_path, BACKUP_PW, fast_params())
        .unwrap();
    assert_eq!(count, 1, "active item count, as before");
    // No plaintext secret anywhere in the backup file.
    let backup_text = String::from_utf8_lossy(&fs::read(&backup_path).unwrap()).into_owned();
    assert!(!backup_text.contains(FAKE_SECRET));
    assert!(!backup_text.contains(FAKE_SECRET_2));

    let restored_path = dir.join("restored.samrev");
    let restored = Vault::restore_backup_with_params(
        &backup_path,
        BACKUP_PW,
        &restored_path,
        "fake-new-master-password",
        false,
        fast_params(),
    )
    .unwrap();
    assert_eq!(restored.items().unwrap().len(), 1);
    assert_eq!(restored.authenticator_accounts().unwrap().len(), 1);
    assert_eq!(restored.trashed_authenticator_accounts().unwrap().len(), 1);
    let g = restored.get_authenticator_account(google).unwrap();
    assert_eq!(g.totp.secret, FAKE_SECRET);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn authenticator_export_import_merges_and_full_restore_refuses_it() {
    let path = temp_vault_path("auth-export");
    let dir = path.parent().unwrap().to_path_buf();
    let mut vault = Vault::create_with_params(&path, MASTER, fast_params()).unwrap();
    vault
        .add_item(NewItem {
            title: "Sample Login".into(),
            ..Default::default()
        })
        .unwrap();
    vault
        .add_authenticator_account(sample_account("Google", "samir@example.com", FAKE_SECRET))
        .unwrap();
    vault
        .add_authenticator_account(sample_account("GitHub", "samir-dev", FAKE_SECRET_2))
        .unwrap();
    vault.save().unwrap();

    let export_path = dir.join("authenticator.samrevbk");
    let count = vault
        .export_authenticator_backup_with_params(&export_path, BACKUP_PW, fast_params())
        .unwrap();
    assert_eq!(count, 2);
    let export_text = String::from_utf8_lossy(&fs::read(&export_path).unwrap()).into_owned();
    assert!(!export_text.contains(FAKE_SECRET), "encrypted only");

    // A full-vault restore of the authenticator-only file is refused
    // and writes nothing (it must never replace a real vault).
    let target_path = dir.join("should-not-exist.samrev");
    let err = Vault::restore_backup_with_params(
        &export_path,
        BACKUP_PW,
        &target_path,
        "fake-new-master-password",
        false,
        fast_params(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("authenticator-only"), "{err}");
    assert!(!target_path.exists());

    // Merge into a fresh vault: both accounts arrive, items untouched.
    let other_path = dir.join("other.samrev");
    let mut other = Vault::create_with_params(&other_path, MASTER, fast_params()).unwrap();
    other
        .add_item(NewItem {
            title: "Other Login".into(),
            ..Default::default()
        })
        .unwrap();
    let (added, skipped) = other
        .import_authenticator_backup(&export_path, BACKUP_PW)
        .unwrap();
    assert_eq!((added, skipped), (2, 0));
    other.save().unwrap();
    assert_eq!(other.items().unwrap().len(), 1);
    assert_eq!(other.authenticator_accounts().unwrap().len(), 2);

    // Importing again dedupes by issuer+account+secret.
    let (added, skipped) = other
        .import_authenticator_backup(&export_path, BACKUP_PW)
        .unwrap();
    assert_eq!((added, skipped), (0, 2));

    // A full backup can also feed the merge (accounts only).
    let full_path = dir.join("full.samrevbk");
    vault
        .export_backup_with_params(&full_path, BACKUP_PW, fast_params())
        .unwrap();
    let third_path = dir.join("third.samrev");
    let mut third = Vault::create_with_params(&third_path, MASTER, fast_params()).unwrap();
    let (added, skipped) = third
        .import_authenticator_backup(&full_path, BACKUP_PW)
        .unwrap();
    assert_eq!((added, skipped), (2, 0));
    assert_eq!(third.items().unwrap().len(), 0, "items are not merged");

    // Wrong password: nothing changes.
    let (added_before, _) = (third.authenticator_accounts().unwrap().len(), 0);
    assert!(third
        .import_authenticator_backup(&export_path, "wrong-backup-password")
        .is_err());
    assert_eq!(third.authenticator_accounts().unwrap().len(), added_before);

    let _ = fs::remove_dir_all(&dir);
}

/// Hand-construct a format-v2 vault exactly as v0.6.1 wrote it: master
/// slot + recovery slot + a payload with items/categories only (Phase 5
/// item fields present, no `authenticator_accounts`). Prove it unlocks
/// with the master password AND the recovery code, that adding an
/// Authenticator account and saving preserves everything, and that
/// recovery still works afterwards.
#[test]
fn v061_shaped_payload_with_recovery_upgrades_safely() {
    use argon2::{Algorithm, Argon2, Params, Version};
    use chacha20poly1305::aead::{Aead, Payload};
    use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};

    let path = temp_vault_path("v061-compat");
    let (m, t, p) = (8 * 1024u32, 1u32, 1u32);
    let salt = [7u8; 16];
    let wrap_nonce = [9u8; 24];
    let payload_nonce = [11u8; 24];
    let vault_key = [42u8; 32];
    // 32-char recovery code as typed (grouped); derivation uses the
    // normalized form, exactly like the core.
    let recovery_code = "ABCD-EFGH-JKMN-PQRS-TVWX-YZ23-4567-89AB";
    let recovery_normalized = "ABCDEFGHJKMNPQRSTVWXYZ23456789AB";
    let recovery_salt = [13u8; 16];
    let recovery_wrap_nonce = [15u8; 24];

    let derive = |secret: &str, salt: &[u8; 16]| -> [u8; 32] {
        let params = Params::new(m, t, p, Some(32)).unwrap();
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut kek = [0u8; 32];
        argon
            .hash_password_into(secret.as_bytes(), salt, &mut kek)
            .unwrap();
        kek
    };
    let encrypt = |key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], msg: &[u8]| -> Vec<u8> {
        XChaCha20Poly1305::new(Key::from_slice(key))
            .encrypt(XNonce::from_slice(nonce), Payload { msg, aad })
            .unwrap()
    };

    // Master slot prefix = wrapped-key AAD (v2).
    let mut header = Vec::new();
    header.extend_from_slice(b"SAMREVPM");
    header.extend_from_slice(&2u32.to_le_bytes());
    header.extend_from_slice(&m.to_le_bytes());
    header.extend_from_slice(&t.to_le_bytes());
    header.extend_from_slice(&p.to_le_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&wrap_nonce);
    let kek = derive(MASTER, &salt);
    let wrapped_key = encrypt(&kek, &wrap_nonce, &header, &vault_key);
    header.extend_from_slice(&wrapped_key);

    // Recovery slot: flag 1, kdf, salt, wrap nonce, wrapped key with
    // slot-local AAD (magic | version | "recovery-slot" | kdf | salt |
    // wrap nonce), as the core builds it.
    header.push(1);
    let mut recovery_aad = Vec::new();
    recovery_aad.extend_from_slice(b"SAMREVPM");
    recovery_aad.extend_from_slice(&2u32.to_le_bytes());
    recovery_aad.extend_from_slice(b"recovery-slot");
    recovery_aad.extend_from_slice(&m.to_le_bytes());
    recovery_aad.extend_from_slice(&t.to_le_bytes());
    recovery_aad.extend_from_slice(&p.to_le_bytes());
    recovery_aad.extend_from_slice(&recovery_salt);
    recovery_aad.extend_from_slice(&recovery_wrap_nonce);
    let recovery_kek = derive(recovery_normalized, &recovery_salt);
    let recovery_wrapped = encrypt(
        &recovery_kek,
        &recovery_wrap_nonce,
        &recovery_aad,
        &vault_key,
    );
    header.extend_from_slice(&m.to_le_bytes());
    header.extend_from_slice(&t.to_le_bytes());
    header.extend_from_slice(&p.to_le_bytes());
    header.extend_from_slice(&recovery_salt);
    header.extend_from_slice(&recovery_wrap_nonce);
    header.extend_from_slice(&recovery_wrapped);

    // v0.6.1 payload shape: Phase 5 fields, a login TOTP, categories —
    // and NO authenticator_accounts field anywhere.
    let plaintext = br#"{"items":[
        {"id":"123e4567-e89b-12d3-a456-426614174000","type":"login",
         "title":"GitHub","username":"samir.sample",
         "password":"fake-v061-password",
         "url":"https://github.example/login","notes":"sample only",
         "category":"Work","tags":["sample"],"favorite":true,
         "created_at":1700000000,"updated_at":1700000100,
         "password_history":[],"deleted_at":null,"password_changed_at":1700000000,
         "totp":{"secret":"JBSWY3DPEHPK3PXP","algorithm":"SHA1","digits":6,"period":30,"issuer":"GitHub","account":"samir.sample"},
         "note_body":"","cardholder":"","card_number":"","expiry":"","cvv":"",
         "full_name":"","email":"","phone":"","address":"","city":"","postal_code":"","country":""}
    ],"categories":["Work"]}"#;
    let payload_len = (plaintext.len() + 16) as u64;
    header.extend_from_slice(&payload_nonce);
    header.extend_from_slice(&payload_len.to_le_bytes());
    let payload = encrypt(&vault_key, &payload_nonce, &header, plaintext);
    let mut file_bytes = header;
    file_bytes.extend_from_slice(&payload);
    fs::write(&path, &file_bytes).unwrap();

    // Master unlock: item intact, Authenticator list defaults empty,
    // recovery reported enabled.
    let mut vault = Vault::open_locked(&path).unwrap();
    assert!(vault.recovery_enabled());
    vault.unlock(MASTER).unwrap();
    assert_eq!(vault.items().unwrap().len(), 1);
    assert_eq!(vault.items().unwrap()[0].title, "GitHub");
    assert!(vault.items().unwrap()[0].has_totp());
    assert_eq!(vault.authenticator_accounts().unwrap().len(), 0);

    // Add an account and save (the upgrade write), then reopen.
    let id = vault
        .add_authenticator_account(sample_account("Google", "samir@example.com", FAKE_SECRET_2))
        .unwrap();
    vault.save().unwrap();
    vault.lock();
    vault.unlock(MASTER).unwrap();
    assert_eq!(vault.items().unwrap().len(), 1);
    assert_eq!(
        vault.get_authenticator_account(id).unwrap().issuer,
        "Google"
    );
    assert!(vault.recovery_enabled());
    vault.lock();

    // Recovery still works after the upgrade save, and the account
    // survives the recovery unlock + new master password.
    vault
        .unlock_with_recovery(recovery_code, "fake-new-master-password")
        .unwrap();
    assert_eq!(vault.items().unwrap().len(), 1);
    assert_eq!(vault.authenticator_accounts().unwrap().len(), 1);
    vault.lock();
    vault.unlock("fake-new-master-password").unwrap();
    assert_eq!(vault.authenticator_accounts().unwrap().len(), 1);

    let _ = fs::remove_dir_all(path.parent().unwrap());
}

/// A pre-Authenticator backup payload (no `kind`, no
/// `authenticator_accounts`) restores as a full backup with an empty
/// Authenticator list.
#[test]
fn old_backup_payload_without_authenticator_restores() {
    use argon2::{Algorithm, Argon2, Params, Version};
    use chacha20poly1305::aead::{Aead, Payload};
    use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};

    let path = temp_vault_path("old-backup");
    let dir = path.parent().unwrap().to_path_buf();
    let backup_path = dir.join("old.samrevbk");
    let (m, t, p) = (8 * 1024u32, 1u32, 1u32);
    let salt = [21u8; 16];
    let nonce = [23u8; 24];

    let params = Params::new(m, t, p, Some(32)).unwrap();
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(BACKUP_PW.as_bytes(), &salt, &mut key)
        .unwrap();

    let plaintext = br#"{"exported_at":1700000000,"items":[
        {"id":"123e4567-e89b-12d3-a456-426614174000","type":"login",
         "title":"GitHub","username":"samir.sample","password":"fake-old-password",
         "url":"","notes":"","category":"Work","tags":[],"favorite":false,
         "created_at":1700000000,"updated_at":1700000100}
    ],"categories":["Work"]}"#;
    let mut header = Vec::new();
    header.extend_from_slice(b"SAMREVBK");
    header.extend_from_slice(&1u32.to_le_bytes());
    header.extend_from_slice(&m.to_le_bytes());
    header.extend_from_slice(&t.to_le_bytes());
    header.extend_from_slice(&p.to_le_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    header.extend_from_slice(&((plaintext.len() + 16) as u64).to_le_bytes());
    let payload = XChaCha20Poly1305::new(Key::from_slice(&key))
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .unwrap();
    let mut bytes = header;
    bytes.extend_from_slice(&payload);
    fs::write(&backup_path, &bytes).unwrap();

    let restored = Vault::restore_backup_with_params(
        &backup_path,
        BACKUP_PW,
        &path,
        "fake-new-master-password",
        false,
        fast_params(),
    )
    .unwrap();
    assert_eq!(restored.items().unwrap().len(), 1);
    assert_eq!(restored.authenticator_accounts().unwrap().len(), 0);

    let _ = fs::remove_dir_all(&dir);
}
