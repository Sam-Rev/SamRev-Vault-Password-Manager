//! Authenticator tab command-layer tests: manual/otpauth/QR add flows,
//! edit/delete/trash, DTO secrecy, custom-logo rules, encrypted
//! export/import, and full-backup inclusion. Sample data only; the QR
//! fixture is generated locally with the `qrcode` crate and decoded
//! through the production rqrr path.

use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use samrev_command_core::{AuthenticatorInput, KdfParams, VaultService};

const MASTER: &str = "correct horse battery staple";
const FAKE_SECRET: &str = "JBSWY3DPEHPK3PXP";
const FAKE_SECRET_2: &str = "JBSWY3DPEHPK3PXQ";

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempVault {
    dir: PathBuf,
    path: PathBuf,
}

impl TempVault {
    fn new(name: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "samrev-authenticator-cmd-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.samrev");
        Self { dir, path }
    }

    fn created_service(&self) -> VaultService {
        let mut svc = VaultService::new(self.path.clone());
        svc.create_with_params(MASTER.to_string(), fast_params())
            .expect("create with fast params");
        svc
    }
}

impl Drop for TempVault {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fast_params() -> KdfParams {
    KdfParams {
        m_cost_kib: 8 * 1024,
        t_cost: 1,
        p_cost: 1,
    }
}

fn manual_input(issuer: &str, account: &str, secret: &str) -> AuthenticatorInput {
    AuthenticatorInput {
        issuer: issuer.to_string(),
        account: account.to_string(),
        secret: Some(secret.to_string()),
        ..AuthenticatorInput::default()
    }
}

/// Generate a QR PNG locally (the fixture is built in-test, never
/// committed) and return it base64-encoded like a frontend upload.
fn qr_png_base64(content: &str) -> String {
    let code = qrcode::QrCode::new(content.as_bytes()).expect("qr encode");
    let img = code
        .render::<image::Luma<u8>>()
        .min_dimensions(320, 320)
        .quiet_zone(true)
        .build();
    let mut png = Vec::new();
    image::DynamicImage::ImageLuma8(img)
        .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
        .expect("png encode");
    BASE64.encode(&png)
}

fn assert_no_secret(json: &str) {
    for secret in [FAKE_SECRET, FAKE_SECRET_2] {
        assert!(!json.contains(secret), "DTO leaks a secret: {json}");
    }
    assert!(
        !json.contains("\"secret\""),
        "DTO has a secret field: {json}"
    );
}

#[test]
fn manual_and_otpauth_add_edit_delete_trash() {
    let tmp = TempVault::new("crud");
    let mut svc = tmp.created_service();

    // Manual secret with algorithm/digits/period from the form.
    let mut input = manual_input("Example Bank", "samir", "jbsw y3dp ehpk 3pxp");
    input.algorithm = Some("SHA256".to_string());
    input.digits = Some(8);
    input.period = Some(60);
    let bank = svc.add_authenticator(input).unwrap();
    assert_eq!(bank.algorithm, "SHA256");
    assert_eq!(bank.digits, 8);
    assert_eq!(bank.period, 60);
    assert!(bank.custom_logo_data_url.is_none());
    assert_no_secret(&serde_json::to_string(&bank).unwrap());

    // otpauth paste: issuer/account come from the URI label.
    let google = svc
        .add_authenticator(AuthenticatorInput {
            secret: Some(format!(
                "otpauth://totp/Google:samir%40example.com?secret={FAKE_SECRET_2}&issuer=Google"
            )),
            ..AuthenticatorInput::default()
        })
        .unwrap();
    assert_eq!(google.issuer, "Google");
    assert_eq!(google.account, "samir@example.com");
    assert_eq!(google.algorithm, "SHA1");

    // List + search + code (code + timing only, never the secret).
    let all = svc.list_authenticators("").unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].issuer, "Example Bank", "sorted by issuer");
    assert_no_secret(&serde_json::to_string(&all).unwrap());
    assert_eq!(svc.list_authenticators("goog").unwrap().len(), 1);
    assert_eq!(svc.list_authenticators(FAKE_SECRET).unwrap().len(), 0);
    let code = svc.authenticator_code(&google.id).unwrap();
    assert_eq!(code.code.len(), 6);
    assert!(code.code.bytes().all(|b| b.is_ascii_digit()));
    assert_eq!(code.period, 30);
    assert!((1..=30).contains(&code.seconds_remaining));

    // Edit without a new secret: rename + algorithm adjustment keeps
    // the stored secret (code still computes, now 8 digits).
    let edited = svc
        .update_authenticator(
            &google.id,
            AuthenticatorInput {
                issuer: "Google Workspace".to_string(),
                account: "samir@work.example".to_string(),
                algorithm: Some("SHA512".to_string()),
                digits: Some(8),
                ..AuthenticatorInput::default()
            },
        )
        .unwrap();
    assert_eq!(edited.issuer, "Google Workspace");
    assert_eq!(edited.algorithm, "SHA512");
    assert_eq!(svc.authenticator_code(&google.id).unwrap().code.len(), 8);

    // Replace the secret via otpauth paste; issuer stays as typed.
    let replaced = svc
        .update_authenticator(
            &google.id,
            AuthenticatorInput {
                issuer: "Google Workspace".to_string(),
                account: "samir@work.example".to_string(),
                secret: Some(FAKE_SECRET.to_string()),
                ..AuthenticatorInput::default()
            },
        )
        .unwrap();
    assert_eq!(
        replaced.algorithm, "SHA1",
        "manual secret resets to form defaults"
    );

    // Invalid inputs are clear errors and store nothing.
    assert!(svc
        .add_authenticator(manual_input("", "x", FAKE_SECRET))
        .is_err());
    assert!(svc
        .add_authenticator(manual_input("Bad", "x", "not!base32"))
        .is_err());
    assert!(svc
        .add_authenticator(AuthenticatorInput::default())
        .is_err());
    assert_eq!(svc.list_authenticators("").unwrap().len(), 2);

    // Delete to trash, restore, delete again, permanent delete.
    svc.delete_authenticator(&bank.id).unwrap();
    assert_eq!(svc.list_authenticators("").unwrap().len(), 1);
    let trashed = svc.list_trashed_authenticators().unwrap();
    assert_eq!(trashed.len(), 1);
    assert!(trashed[0].deleted_at.is_some());
    assert!(
        svc.authenticator_code(&bank.id).is_err(),
        "no codes from trash"
    );
    svc.restore_authenticator(&bank.id).unwrap();
    assert_eq!(svc.list_authenticators("").unwrap().len(), 2);
    svc.delete_authenticator(&bank.id).unwrap();
    svc.permanently_delete_authenticator(&bank.id).unwrap();
    assert_eq!(svc.list_trashed_authenticators().unwrap().len(), 0);

    // Persistence + locked refusal.
    svc.lock();
    assert!(svc.list_authenticators("").is_err());
    assert!(svc.authenticator_code(&google.id).is_err());
    assert!(svc
        .add_authenticator(manual_input("X", "y", FAKE_SECRET))
        .is_err());
    svc.unlock(MASTER.to_string()).unwrap();
    assert_eq!(svc.list_authenticators("").unwrap().len(), 1);
}

#[test]
fn qr_upload_decode_confirm_flow() {
    let tmp = TempVault::new("qr");
    let mut svc = tmp.created_service();

    let uri = format!(
        "otpauth://totp/GitHub:samir-dev?secret={FAKE_SECRET}&issuer=GitHub&algorithm=SHA256&digits=8&period=30"
    );
    let preview = svc.decode_authenticator_qr(qr_png_base64(&uri)).unwrap();
    assert_eq!(preview.issuer, "GitHub");
    assert_eq!(preview.account, "samir-dev");
    assert_eq!(preview.algorithm, "SHA256");
    assert_eq!(preview.digits, 8);
    assert_no_secret(&serde_json::to_string(&preview).unwrap());
    // Nothing is stored until confirm.
    assert_eq!(svc.list_authenticators("").unwrap().len(), 0);

    let meta = svc
        .confirm_authenticator_qr(String::new(), String::new(), None)
        .unwrap();
    assert_eq!(meta.issuer, "GitHub");
    assert_eq!(svc.authenticator_code(&meta.id).unwrap().code.len(), 8);
    // Pending is consumed.
    assert!(svc
        .confirm_authenticator_qr(String::new(), String::new(), None)
        .is_err());

    // Confirm with edited issuer/account overrides the QR label.
    svc.decode_authenticator_qr(qr_png_base64(&uri)).unwrap();
    let meta2 = svc
        .confirm_authenticator_qr("GitHub Work".to_string(), "samir@work".to_string(), None)
        .unwrap();
    assert_eq!(meta2.issuer, "GitHub Work");
    assert_eq!(meta2.account, "samir@work");

    // Cancel discards the pending secret.
    svc.decode_authenticator_qr(qr_png_base64(&uri)).unwrap();
    svc.cancel_authenticator_qr();
    assert!(svc
        .confirm_authenticator_qr(String::new(), String::new(), None)
        .is_err());

    // Lock discards the pending secret too.
    svc.decode_authenticator_qr(qr_png_base64(&uri)).unwrap();
    svc.lock();
    svc.unlock(MASTER.to_string()).unwrap();
    assert!(svc
        .confirm_authenticator_qr(String::new(), String::new(), None)
        .is_err());
    assert_eq!(svc.list_authenticators("").unwrap().len(), 2);
}

#[test]
fn qr_rejections_are_clear_and_store_nothing() {
    let tmp = TempVault::new("qr-reject");
    let mut svc = tmp.created_service();

    // A URL QR code is not an authenticator code.
    let err = svc
        .decode_authenticator_qr(qr_png_base64("https://example.com/login"))
        .unwrap_err();
    assert!(err.contains("not an authenticator"), "{err}");

    // HOTP is refused by the core parser.
    let err = svc
        .decode_authenticator_qr(qr_png_base64(&format!(
            "otpauth://hotp/Example:acct?secret={FAKE_SECRET}&counter=1"
        )))
        .unwrap_err();
    assert!(err.contains("HOTP"), "{err}");

    // A plain image with no QR code.
    let blank = image::DynamicImage::new_rgb8(200, 200);
    let mut png = Vec::new();
    blank
        .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
        .unwrap();
    let err = svc
        .decode_authenticator_qr(BASE64.encode(&png))
        .unwrap_err();
    assert!(err.contains("No QR code"), "{err}");

    // Not an image at all, and an oversized payload.
    assert!(svc
        .decode_authenticator_qr(BASE64.encode(b"hello, not an image"))
        .is_err());
    let oversized = BASE64.encode(vec![0u8; 5 * 1024 * 1024]);
    let err = svc.decode_authenticator_qr(oversized).unwrap_err();
    assert!(err.contains("too large"), "{err}");

    assert_eq!(svc.list_authenticators("").unwrap().len(), 0);
}

#[test]
fn custom_logo_raster_only_stored_and_removable() {
    let tmp = TempVault::new("logo");
    let mut svc = tmp.created_service();

    // A real PNG upload is re-encoded and returned as a data URL.
    let img = image::DynamicImage::new_rgba8(64, 64);
    let mut png = Vec::new();
    img.write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
        .unwrap();
    let mut input = manual_input("Google", "samir@example.com", FAKE_SECRET);
    input.custom_logo_base64 = Some(BASE64.encode(&png));
    let meta = svc.add_authenticator(input).unwrap();
    let data_url = meta.custom_logo_data_url.clone().expect("logo stored");
    assert!(data_url.starts_with("data:image/png;base64,iVBORw0KGgo"));

    // SVG upload is rejected (raster only, no script surface).
    let svg = BASE64.encode(br#"<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>"#);
    let mut bad = manual_input("Evil", "x", FAKE_SECRET_2);
    bad.custom_logo_base64 = Some(svg);
    let err = svc.add_authenticator(bad).unwrap_err();
    assert!(err.contains("PNG, JPEG, or WebP"), "{err}");

    // Remove the logo on edit; the account itself is untouched.
    let edited = svc
        .update_authenticator(
            &meta.id,
            AuthenticatorInput {
                issuer: "Google".to_string(),
                account: "samir@example.com".to_string(),
                clear_custom_logo: true,
                ..AuthenticatorInput::default()
            },
        )
        .unwrap();
    assert!(edited.custom_logo_data_url.is_none());

    // Upload + clear together is an error, never a silent choice.
    let mut both = manual_input("Google", "samir@example.com", FAKE_SECRET);
    both.custom_logo_base64 = Some(BASE64.encode(&png));
    both.clear_custom_logo = true;
    assert!(svc.update_authenticator(&meta.id, both).is_err());
}

#[test]
fn encrypted_export_import_and_full_backup_inclusion() {
    let tmp = TempVault::new("export");
    let mut svc = tmp.created_service();
    svc.add_authenticator(manual_input("Google", "samir@example.com", FAKE_SECRET))
        .unwrap();
    svc.add_authenticator(manual_input("GitHub", "samir-dev", FAKE_SECRET_2))
        .unwrap();

    // Authenticator-only encrypted export.
    let export_path = tmp.dir.join("authenticator.samrevbk");
    let report = svc
        .export_authenticator_backup_with_params(
            export_path.to_string_lossy().into_owned(),
            "fake-backup-password".to_string(),
            fast_params(),
        )
        .unwrap();
    assert_eq!(report.item_count, 2);
    let bytes = std::fs::read(&export_path).unwrap();
    assert!(
        !String::from_utf8_lossy(&bytes).contains(FAKE_SECRET),
        "export must be encrypted"
    );

    // Weak backup password and vault-file target are refused.
    assert!(svc
        .export_authenticator_backup_with_params(
            tmp.dir.join("x.samrevbk").to_string_lossy().into_owned(),
            "short".to_string(),
            fast_params(),
        )
        .is_err());
    assert!(svc
        .export_authenticator_backup_with_params(
            tmp.path.to_string_lossy().into_owned(),
            "fake-backup-password".to_string(),
            fast_params(),
        )
        .is_err());

    // Import into a second vault merges; re-import dedupes.
    let tmp2 = TempVault::new("import");
    let mut svc2 = tmp2.created_service();
    let report = svc2
        .import_authenticator_backup(
            export_path.to_string_lossy().into_owned(),
            "fake-backup-password".to_string(),
        )
        .unwrap();
    assert_eq!((report.added, report.skipped, report.failed), (2, 0, 0));
    assert_eq!(svc2.list_authenticators("").unwrap().len(), 2);
    let report = svc2
        .import_authenticator_backup(
            export_path.to_string_lossy().into_owned(),
            "fake-backup-password".to_string(),
        )
        .unwrap();
    assert_eq!((report.added, report.skipped), (0, 2));
    // Wrong password: clear error, nothing changes.
    assert!(svc2
        .import_authenticator_backup(
            export_path.to_string_lossy().into_owned(),
            "wrong-backup-password".to_string(),
        )
        .is_err());
    assert_eq!(svc2.list_authenticators("").unwrap().len(), 2);

    // The full vault backup also contains the accounts: export +
    // restore into a third vault brings them back.
    let full_path = tmp.dir.join("full.samrevbk");
    svc.export_backup_with_params(
        full_path.to_string_lossy().into_owned(),
        "fake-backup-password".to_string(),
        fast_params(),
    )
    .unwrap();
    let tmp3 = TempVault::new("restore");
    let mut svc3 = VaultService::new(tmp3.path.clone());
    svc3.restore_backup_with_params(
        full_path.to_string_lossy().into_owned(),
        "fake-backup-password".to_string(),
        "fake-new-master-password".to_string(),
        false,
        fast_params(),
    )
    .unwrap();
    assert_eq!(svc3.list_authenticators("").unwrap().len(), 2);

    // Restoring the authenticator-only export as a full vault is
    // refused and leaves the existing vault untouched.
    let err = svc3
        .restore_backup_with_params(
            export_path.to_string_lossy().into_owned(),
            "fake-backup-password".to_string(),
            "fake-new-master-password".to_string(),
            true,
            fast_params(),
        )
        .unwrap_err();
    assert!(err.contains("authenticator-only"), "{err}");
    assert_eq!(svc3.list_authenticators("").unwrap().len(), 2);
}
