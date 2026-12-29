//! Phase 6 clean-profile end-to-end test (command-core level; GUI automation
//! is impractical in CI, so this drives the exact service the Tauri shell
//! wraps). Simulates a fresh install: empty app-data dir -> create vault ->
//! add every item type -> encrypted backup -> restore into a second clean
//! profile -> recovery kit -> import -> locked IPC refusal.
//! Sample/fake data only; cheap Argon2id params via the test hooks.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use samrev_command_core::extension::handle_request;
use samrev_command_core::{AuthenticatorInput, ItemInput, KdfParams, VaultService};
use serde_json::json;

fn fast() -> KdfParams {
    KdfParams {
        m_cost_kib: 8 * 1024,
        t_cost: 1,
        p_cost: 1,
    }
}

struct Profile {
    dir: PathBuf,
}

impl Profile {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("samrev-e2e-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("profile dir");
        Self { dir }
    }
    fn vault_path(&self) -> PathBuf {
        // Same layout as the Tauri app-data dir.
        self.dir
            .join("com.samrev.passwordmanagement")
            .join("vault.samrev")
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn mode(path: &PathBuf) -> u32 {
    std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

#[test]
fn clean_profile_full_journey() {
    let profile = Profile::new("main");
    let mut svc = VaultService::new(profile.vault_path());
    assert!(!svc.status().exists);

    svc.create_with_params("sample master passphrase 1".to_string(), fast())
        .expect("create");
    assert_eq!(
        mode(&profile.vault_path()),
        0o600,
        "vault file must be 0600"
    );

    // One of every item type.
    let login = svc
        .add_item(ItemInput {
            item_type: Some("login".to_string()),
            title: "Sample Mail".to_string(),
            username: "samir@mail.example".to_string(),
            password: Some("FakeMailPass9!xQ".to_string()),
            url: "https://mail.example".to_string(),
            totp: Some("JBSWY3DPEHPK3PXP".to_string()),
            ..ItemInput::default()
        })
        .expect("login");
    svc.add_item(ItemInput {
        item_type: Some("note".to_string()),
        title: "Sample note".to_string(),
        note_body: "fake note body".to_string(),
        ..ItemInput::default()
    })
    .expect("note");
    svc.add_item(ItemInput {
        item_type: Some("card".to_string()),
        title: "Sample card".to_string(),
        cardholder: "SAMIR SAMPLE".to_string(),
        card_number: Some("4111111111111111".to_string()),
        expiry: "12/30".to_string(),
        cvv: Some("123".to_string()),
        ..ItemInput::default()
    })
    .expect("card");
    svc.add_item(ItemInput {
        item_type: Some("identity".to_string()),
        title: "Sample identity".to_string(),
        full_name: "Samir Sample".to_string(),
        email: "samir@example.com".to_string(),
        ..ItemInput::default()
    })
    .expect("identity");
    assert_eq!(svc.list_items("", None).unwrap().len(), 4);
    assert!(svc.totp_code(&login.id).is_ok());

    // Standalone Authenticator account (v1.0.0): code computes, DTO
    // carries no secret, and it rides along in the full backup below.
    let auth = svc
        .add_authenticator(AuthenticatorInput {
            issuer: "Example".to_string(),
            account: "samir@example.com".to_string(),
            secret: Some("JBSWY3DPEHPK3PXQ".to_string()),
            ..AuthenticatorInput::default()
        })
        .expect("authenticator add");
    assert_eq!(svc.list_authenticators("").unwrap().len(), 1);
    assert_eq!(svc.authenticator_code(&auth.id).unwrap().code.len(), 6);
    assert!(
        !serde_json::to_string(&auth).unwrap().contains("JBSWY3DPEHPK3PXQ"),
        "authenticator DTO must not carry the secret"
    );

    // Encrypted backup, 0600, no plaintext secrets inside.
    let backup = profile.dir.join("backup.samrev");
    svc.export_backup_with_params(
        backup.to_string_lossy().into_owned(),
        "sample backup password".to_string(),
        fast(),
    )
    .expect("backup");
    assert_eq!(mode(&backup), 0o600, "backup file must be 0600");
    let bytes = std::fs::read(&backup).unwrap();
    let text = String::from_utf8_lossy(&bytes);
    assert!(
        !text.contains("FakeMailPass9"),
        "backup must not contain plaintext"
    );
    assert!(!text.contains("4111111111111111"));
    assert!(
        !text.contains("JBSWY3DPEHPK3PXQ"),
        "backup must not contain the authenticator secret in plaintext"
    );

    // Restore into a second clean profile with a new master password.
    let profile2 = Profile::new("restored");
    let mut svc2 = VaultService::new(profile2.vault_path());
    svc2.restore_backup_with_params(
        backup.to_string_lossy().into_owned(),
        "sample backup password".to_string(),
        "sample master passphrase 2".to_string(),
        false,
        fast(),
    )
    .expect("restore");
    assert_eq!(svc2.list_items("", None).unwrap().len(), 4);
    assert_eq!(
        svc2.list_authenticators("").unwrap().len(),
        1,
        "authenticator account must survive backup/restore"
    );
    assert_eq!(mode(&profile2.vault_path()), 0o600);

    // Recovery kit on the restored vault, then unlock with it.
    let code = svc2
        .generate_recovery_code()
        .expect("recovery generate")
        .code;
    svc2.confirm_recovery_code(code.clone())
        .expect("recovery confirm");
    svc2.lock();
    assert!(svc2.list_items("", None).is_err());
    svc2.unlock_with_recovery(code, "sample master passphrase 3".to_string())
        .expect("recovery unlock");
    assert_eq!(svc2.list_items("", None).unwrap().len(), 4);

    // Import a sample Bitwarden JSON.
    let import_path = profile2.dir.join("bitwarden.json");
    std::fs::write(
        &import_path,
        r#"{"encrypted":false,"folders":[],"items":[
          {"type":1,"name":"Imported Sample","login":{"username":"samir@import.example",
           "password":"FakeImportPass9!x","uris":[{"uri":"https://import.example"}]}}
        ]}"#,
    )
    .unwrap();
    let report = svc2
        .import_items(
            import_path.to_string_lossy().into_owned(),
            "bitwarden".to_string(),
        )
        .expect("import");
    assert_eq!(report.added, 1);
    assert_eq!(svc2.list_items("", None).unwrap().len(), 5);

    // Locked vault refuses extension IPC (except status).
    svc2.lock();
    let status = handle_request(&mut svc2, &json!({"id": 1, "type": "status"}));
    assert_eq!(status["result"]["locked"], json!(true));
    let matches = handle_request(
        &mut svc2,
        &json!({"id": 2, "type": "matches_for_url", "url": "https://mail.example/login"}),
    );
    assert_eq!(
        matches["ok"],
        json!(false),
        "locked IPC must refuse: {matches}"
    );
}
