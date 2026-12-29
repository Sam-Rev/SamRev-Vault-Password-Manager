//! Integration tests for the command layer. Sample data only, temp dirs,
//! cleaned up on drop. Most tests use cheap Argon2id parameters via
//! `create_with_params`; one smoke test exercises the production `create`.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use samrev_command_core::{
    GeneratorConfigDto, ItemInput, KdfParams, PassphraseConfigDto, UsernameConfigDto, VaultService,
};

const MASTER: &str = "correct horse battery staple";

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempVault {
    dir: PathBuf,
    path: PathBuf,
}

impl TempVault {
    fn new(name: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "samrev-command-core-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        // Nested path on purpose: create() must make parent directories.
        let path = dir.join("nested").join("vault.samrev");
        Self { dir, path }
    }

    fn service(&self) -> VaultService {
        VaultService::new(self.path.clone())
    }

    fn created_service(&self) -> VaultService {
        let mut svc = self.service();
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
    // Still Argon2id, just cheaper so the suite stays fast.
    KdfParams {
        m_cost_kib: 8 * 1024,
        t_cost: 1,
        p_cost: 1,
    }
}

fn input(title: &str, category: &str, password: &str) -> ItemInput {
    ItemInput {
        title: title.to_string(),
        username: format!("{}@example.com", title.to_lowercase()),
        password: Some(password.to_string()),
        url: format!("https://{}.example.com", title.to_lowercase()),
        notes: format!("notes for {title}"),
        category: category.to_string(),
        tags: vec!["sample".to_string()],
        favorite: false,
        ..ItemInput::default()
    }
}

#[test]
fn create_unlock_lock_flow() {
    let tmp = TempVault::new("flow");
    let mut svc = tmp.service();

    let status = svc.status();
    assert!(!status.exists);
    assert!(status.locked);

    // Locked operations error, never panic.
    assert_eq!(svc.list_items("", None).unwrap_err(), "vault is locked");
    assert!(svc.stats().is_err());
    assert!(svc.list_categories().is_err());
    assert!(svc.reveal_password("whatever").is_err());

    let status = svc
        .create_with_params(MASTER.to_string(), fast_params())
        .unwrap();
    assert!(status.exists);
    assert!(!status.locked);

    let status = svc.lock();
    assert!(status.exists);
    assert!(status.locked);
    assert!(svc.list_items("", None).is_err());

    // Wrong password: core message, stays locked, retry works.
    let err = svc
        .unlock("not-the-master-password".to_string())
        .unwrap_err();
    assert!(err.contains("wrong master password"), "got: {err}");
    assert!(svc.status().locked);

    let status = svc.unlock(MASTER.to_string()).unwrap();
    assert!(!status.locked);

    // Unlock while already unlocked is a no-op.
    assert!(!svc.unlock(MASTER.to_string()).unwrap().locked);

    // A fresh service on the same file starts locked and can unlock.
    let mut svc2 = tmp.service();
    assert!(svc2.status().exists);
    assert!(svc2.status().locked);
    assert!(!svc2.unlock(MASTER.to_string()).unwrap().locked);
}

#[test]
fn create_existing_or_empty_password_fails() {
    let tmp = TempVault::new("create-fails");
    let mut svc = tmp.service();
    assert!(svc
        .create_with_params(String::new(), fast_params())
        .is_err());
    assert!(!svc.status().exists);

    svc.create_with_params(MASTER.to_string(), fast_params())
        .unwrap();
    let mut svc2 = tmp.service();
    let err = svc2
        .create_with_params(MASTER.to_string(), fast_params())
        .unwrap_err();
    assert!(err.contains("already exists"), "got: {err}");
}

#[test]
fn crud_search_and_category_filter() {
    let tmp = TempVault::new("crud");
    let mut svc = tmp.created_service();

    let gh = svc
        .add_item(input("GitHub", "Work", "Xk9#mQ2$vL8!pR4&zT7"))
        .unwrap();
    let bank = svc
        .add_item(input("Bank", "Banking", "Qw7!eR9@tY3#uI6$oP1"))
        .unwrap();
    let mut gmail_input = input("Gmail", "Work", "Zx4%cV8&bN2*mK5(jH9");
    gmail_input.favorite = true;
    let gmail = svc.add_item(gmail_input).unwrap();
    let loose = svc
        .add_item(input("Loose", "", "Mn6&bV3$cX9!zL2#kJ8"))
        .unwrap();

    // Metadata carries no password and no notes, in struct or on the wire.
    let json = serde_json::to_string(&gh).unwrap();
    assert!(!json.contains("Xk9#mQ2"), "password leaked in meta: {json}");
    assert!(!json.contains("password"), "password key in meta: {json}");
    assert!(!json.contains("notes"), "notes in meta: {json}");
    assert_eq!(gh.strength_label, "excellent");
    assert!(!gh.reused);
    assert_eq!(gh.age_days, 0);

    // List all: favorites first, then title ascending.
    let all = svc.list_items("", None).unwrap();
    let titles: Vec<&str> = all.iter().map(|m| m.title.as_str()).collect();
    assert_eq!(titles, ["Gmail", "Bank", "GitHub", "Loose"]);

    // Search + category filter.
    assert_eq!(svc.list_items("git", None).unwrap().len(), 1);
    assert_eq!(svc.list_items("", Some("Work")).unwrap().len(), 2);
    assert_eq!(svc.list_items("git", Some("Banking")).unwrap().len(), 0);
    assert_eq!(svc.list_items("", Some("")).unwrap().len(), 4);
    let uncat = svc.list_items("", Some("Uncategorized")).unwrap();
    assert_eq!(uncat.len(), 1);
    assert_eq!(uncat[0].id, loose.id);

    // Details include notes, still no password anywhere on the wire.
    let details = svc.get_item_details(&gh.id).unwrap();
    assert_eq!(details.notes, "notes for GitHub");
    assert_eq!(details.meta.title, "GitHub");
    let json = serde_json::to_string(&details).unwrap();
    assert!(
        !json.contains("Xk9#mQ2"),
        "password leaked in details: {json}"
    );
    assert!(
        !json.contains("\"password\""),
        "password key in details: {json}"
    );

    // Reveal is the explicit path.
    assert_eq!(svc.reveal_password(&gh.id).unwrap(), "Xk9#mQ2$vL8!pR4&zT7");
    assert!(svc.reveal_password("not-a-uuid").is_err());

    // Update with password None keeps it; Some("") keeps it too.
    let mut edit = input("GitHub", "Work", "");
    edit.password = None;
    edit.favorite = true;
    let updated = svc.update_item(&gh.id, edit).unwrap();
    assert!(updated.favorite);
    assert_eq!(svc.reveal_password(&gh.id).unwrap(), "Xk9#mQ2$vL8!pR4&zT7");

    let edit = input("GitHub", "Work", "");
    svc.update_item(&gh.id, edit).unwrap();
    assert_eq!(svc.reveal_password(&gh.id).unwrap(), "Xk9#mQ2$vL8!pR4&zT7");

    // Update with a new password replaces it.
    let edit = input("GitHub", "Dev", "NewPass9!xQ2#wE5$rT8");
    let updated = svc.update_item(&gh.id, edit).unwrap();
    assert_eq!(updated.category, "Dev");
    assert_eq!(svc.reveal_password(&gh.id).unwrap(), "NewPass9!xQ2#wE5$rT8");

    // Delete, then deleting again errors.
    svc.delete_item(&bank.id).unwrap();
    assert!(svc.delete_item(&bank.id).is_err());
    assert_eq!(svc.list_items("", None).unwrap().len(), 3);

    // Mutations were saved: lock/unlock and the data is still there.
    svc.lock();
    svc.unlock(MASTER.to_string()).unwrap();
    let titles: Vec<String> = svc
        .list_items("", None)
        .unwrap()
        .into_iter()
        .map(|m| m.title)
        .collect();
    assert_eq!(titles.len(), 3);
    assert!(titles.contains(&"GitHub".to_string()));
    assert_eq!(
        svc.reveal_password(&gmail.id).unwrap(),
        "Zx4%cV8&bN2*mK5(jH9"
    );
}

#[test]
fn categories_flow() {
    let tmp = TempVault::new("categories");
    let mut svc = tmp.created_service();

    assert!(svc.list_categories().unwrap().is_empty());
    let cats = svc.add_category("Social").unwrap();
    assert_eq!(cats, ["Social"]);
    // Duplicate add is idempotent; empty name errors.
    assert_eq!(svc.add_category("Social").unwrap(), ["Social"]);
    assert!(svc.add_category("  ").is_err());

    // Item categories are registered automatically.
    svc.add_item(input("GitHub", "Work", "Xk9#mQ2$vL8!pR4&zT7"))
        .unwrap();
    assert_eq!(svc.list_categories().unwrap(), ["Social", "Work"]);

    // Rename updates the list and the items using it.
    assert_eq!(
        svc.rename_category("Work", "Job").unwrap(),
        ["Job", "Social"]
    );
    let items = svc.list_items("", Some("Job")).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].category, "Job");

    // Delete uncategorized the items, never deletes them.
    assert_eq!(svc.delete_category("Job").unwrap(), ["Social"]);
    let items = svc.list_items("", Some("Uncategorized")).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "GitHub");
    assert!(svc.delete_category("Job").is_err());
    assert!(svc.rename_category("Missing", "X").is_err());

    // Fresh-category flow: an item with no category saves fine.
    svc.add_item(input("Plain", "", "Xk9#mQ2$vL8!pR4&zT7"))
        .unwrap();
    assert_eq!(svc.list_items("", Some("Uncategorized")).unwrap().len(), 2);

    svc.lock();
    assert!(svc.add_category("Nope").is_err());
    assert!(svc.delete_category("Social").is_err());
    svc.unlock(MASTER.to_string()).unwrap();
    assert_eq!(svc.list_categories().unwrap(), ["Social"]);
}

#[test]
fn stats_counts() {
    let tmp = TempVault::new("stats");
    let mut svc = tmp.created_service();

    // Empty vault: total 0, score 100 (frontend shows its empty state).
    let stats = svc.stats().unwrap();
    assert_eq!(stats.total, 0);
    assert_eq!(stats.score, 100);
    assert!(stats.categories.is_empty());
    assert!(stats.age_by_category.is_empty());

    svc.add_item(input("WeakSite", "Work", "abc")).unwrap();
    let reused_pw = "Xk9#mQ2$vL8!pR4&zT7";
    let gh = svc.add_item(input("GitHub", "Work", reused_pw)).unwrap();
    let gl = svc.add_item(input("GitLab", "Work", reused_pw)).unwrap();
    svc.add_item(input("Bank", "Banking", "Qw7!eR9@tY3#uI6$oP1"))
        .unwrap();
    svc.add_item(input("Loose", "", "Zx4%cV8&bN2*mK5(jH9"))
        .unwrap();

    // Reused flags on metadata.
    let all = svc.list_items("", None).unwrap();
    for meta in &all {
        let expect_reused = meta.id == gh.id || meta.id == gl.id;
        assert_eq!(meta.reused, expect_reused, "item {}", meta.title);
    }

    let stats = svc.stats().unwrap();
    assert_eq!(stats.total, 5);
    assert_eq!(stats.weak, 1);
    assert_eq!(stats.reused_items, 2);
    assert_eq!(stats.reused_groups, 1);
    assert_eq!(stats.old, 0); // everything was just created
                              // 100 - 40*(1/5) - 35*(2/5) - 25*0 = 78
    assert_eq!(stats.score, 78);
    assert_eq!(stats.strength.weak, 1);
    assert_eq!(stats.strength.excellent, 4);
    assert_eq!(
        stats.strength.excellent + stats.strength.good + stats.strength.fair + stats.strength.weak,
        stats.total
    );

    // Categories: count descending, then name; empty -> Uncategorized.
    let cats: Vec<(&str, usize)> = stats
        .categories
        .iter()
        .map(|c| (c.name.as_str(), c.count))
        .collect();
    assert_eq!(cats, [("Work", 3), ("Banking", 1), ("Uncategorized", 1)]);

    // Fresh items all sit in the <90d band; rows sum to 100.
    assert_eq!(stats.age_by_category.len(), 3);
    for row in &stats.age_by_category {
        assert_eq!(row.bands, [100, 0, 0, 0, 0], "category {}", row.category);
        assert_eq!(row.bands.iter().sum::<u32>(), 100);
    }
}

#[test]
fn generator_and_strength_passthrough() {
    let tmp = TempVault::new("generator");
    let svc = tmp.service(); // no vault at all: generator must still work

    let pw = svc
        .generate_password(GeneratorConfigDto {
            length: 24,
            include_symbols: false,
            include_numbers: false,
            exclude_ambiguous: true,
            min_numbers: 0,
            min_special: 0,
            ..GeneratorConfigDto::default()
        })
        .unwrap();
    assert_eq!(pw.len(), 24);
    assert!(pw.chars().all(|c| c.is_ascii_alphabetic()));
    assert!(!pw.chars().any(|c| "lIoO".contains(c)));

    let pw = svc
        .generate_password(GeneratorConfigDto::default())
        .unwrap();
    assert_eq!(pw.len(), 20);

    assert!(svc
        .generate_password(GeneratorConfigDto {
            length: 4,
            ..GeneratorConfigDto::default()
        })
        .is_err());

    let weak = svc.estimate_strength("abc");
    assert_eq!(weak.label, "weak");
    let strong = svc.estimate_strength("Xk9#mQ2$vL8!pR4&zT7wQ");
    assert_eq!(strong.label, "excellent");
    assert!(strong.score > weak.score);
    assert_eq!(svc.estimate_strength("").label, "weak");
}

#[test]
fn generator_dto_defaults_and_old_json() {
    // Old JSON without the new fields still parses with core defaults.
    let dto: GeneratorConfigDto = serde_json::from_str(
        r#"{"length":24,"include_symbols":false,"include_numbers":true,"exclude_ambiguous":true}"#,
    )
    .unwrap();
    assert_eq!(dto.length, 24);
    assert!(!dto.include_symbols);
    assert!(dto.include_uppercase);
    assert!(dto.include_lowercase);
    assert_eq!(dto.min_numbers, 1);
    assert_eq!(dto.min_special, 1);

    let dto: GeneratorConfigDto = serde_json::from_str("{}").unwrap();
    assert_eq!(dto, GeneratorConfigDto::default());
    assert_eq!(dto.length, 20);

    let dto: PassphraseConfigDto = serde_json::from_str("{}").unwrap();
    assert_eq!(dto, PassphraseConfigDto::default());
    assert_eq!(dto.word_count, 6);
    assert_eq!(dto.separator, "-");
    assert!(dto.capitalize && dto.include_number);

    let dto: UsernameConfigDto = serde_json::from_str("{}").unwrap();
    assert_eq!(dto, UsernameConfigDto::default());
    assert_eq!(dto.mode, "word");
    assert_eq!(dto.length, 16);
}

#[test]
fn passphrase_and_username_passthrough() {
    let tmp = TempVault::new("passphrase-username");
    let svc = tmp.service(); // no vault: generators must still work

    let generated = svc
        .generate_passphrase(PassphraseConfigDto::default())
        .unwrap();
    assert_eq!(
        generated
            .value
            .chars()
            .filter(|c| c.is_ascii_uppercase())
            .count(),
        6,
        "{}",
        generated.value
    );
    assert!(generated.value.chars().last().unwrap().is_ascii_digit());
    let expected = 6.0 * 7776f64.log2() + 10f64.log2();
    assert!((generated.entropy_bits - expected).abs() < 1e-9);

    let generated = svc
        .generate_passphrase(PassphraseConfigDto {
            word_count: 4,
            separator: "_".to_string(),
            capitalize: false,
            include_number: false,
        })
        .unwrap();
    assert_eq!(generated.value.split('_').count(), 4, "{}", generated.value);
    assert!(!generated.value.chars().any(|c| c.is_ascii_digit()));

    assert!(svc
        .generate_passphrase(PassphraseConfigDto {
            word_count: 2,
            ..PassphraseConfigDto::default()
        })
        .is_err());
    assert!(svc
        .generate_passphrase(PassphraseConfigDto {
            separator: "/".to_string(),
            ..PassphraseConfigDto::default()
        })
        .is_err());

    // Word mode default: Brave-Falcon42 shape.
    let username = svc.generate_username(UsernameConfigDto::default()).unwrap();
    let (adjective, rest) = username.split_once('-').unwrap();
    assert!(adjective.chars().next().unwrap().is_ascii_uppercase());
    assert!(rest[rest.len() - 2..].chars().all(|c| c.is_ascii_digit()));

    // Random mode.
    let username = svc
        .generate_username(UsernameConfigDto {
            mode: "random".to_string(),
            length: 12,
            ..UsernameConfigDto::default()
        })
        .unwrap();
    assert_eq!(username.len(), 12);
    assert!(username.chars().next().unwrap().is_ascii_lowercase());
    assert!(username
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()));

    // Invalid mode / length surface as errors, not panics.
    let err = svc
        .generate_username(UsernameConfigDto {
            mode: "bogus".to_string(),
            ..UsernameConfigDto::default()
        })
        .unwrap_err();
    assert!(err.contains("mode"), "{err}");
    assert!(svc
        .generate_username(UsernameConfigDto {
            mode: "random".to_string(),
            length: 7,
            ..UsernameConfigDto::default()
        })
        .is_err());
}

#[test]
fn generator_invalid_config_error_passthrough() {
    let tmp = TempVault::new("generator-invalid");
    let svc = tmp.service();

    // Minimums without their class.
    let err = svc
        .generate_password(GeneratorConfigDto {
            include_numbers: false,
            min_numbers: 3,
            ..GeneratorConfigDto::default()
        })
        .unwrap_err();
    assert!(err.contains("min_numbers"), "{err}");
    let err = svc
        .generate_password(GeneratorConfigDto {
            include_symbols: false,
            min_special: 3,
            ..GeneratorConfigDto::default()
        })
        .unwrap_err();
    assert!(err.contains("min_special"), "{err}");

    // No classes at all, minimums exceeding length, length below 12.
    assert!(svc
        .generate_password(GeneratorConfigDto {
            include_uppercase: false,
            include_lowercase: false,
            include_numbers: false,
            include_symbols: false,
            min_numbers: 0,
            min_special: 0,
            ..GeneratorConfigDto::default()
        })
        .is_err());
    let err = svc
        .generate_password(GeneratorConfigDto {
            length: 12,
            min_numbers: 8,
            min_special: 8,
            ..GeneratorConfigDto::default()
        })
        .unwrap_err();
    assert!(err.contains("minimums"), "{err}");
    let err = svc
        .generate_password(GeneratorConfigDto {
            length: 11,
            ..GeneratorConfigDto::default()
        })
        .unwrap_err();
    assert!(err.contains("between 12 and 128"), "{err}");

    // Class toggles + minimums honored through the DTO.
    for _ in 0..50 {
        let pw = svc
            .generate_password(GeneratorConfigDto {
                length: 30,
                include_uppercase: false,
                min_numbers: 5,
                min_special: 5,
                ..GeneratorConfigDto::default()
            })
            .unwrap();
        assert!(!pw.chars().any(|c| c.is_ascii_uppercase()), "{pw}");
        assert!(
            pw.chars().filter(|c| c.is_ascii_digit()).count() >= 5,
            "{pw}"
        );
        assert!(
            pw.chars().filter(|c| "!@#$%^&*".contains(*c)).count() >= 5,
            "{pw}"
        );
    }
}

#[test]
fn production_create_smoke() {
    // Real create(): production Argon2id parameters (64 MiB, t=3).
    let tmp = TempVault::new("production");
    let mut svc = tmp.service();
    let status = svc.create(MASTER.to_string()).unwrap();
    assert!(status.exists && !status.locked);
    svc.add_item(input("GitHub", "Work", "Xk9#mQ2$vL8!pR4&zT7"))
        .unwrap();
    svc.lock();
    assert!(svc.unlock("wrong".to_string()).is_err());
    assert!(svc.status().locked);
    svc.unlock(MASTER.to_string()).unwrap();
    assert_eq!(svc.list_items("", None).unwrap().len(), 1);
}

// ---------------------------------------------------------------------------
// Phase 3: trash, history, backup/restore, recovery, master change, import.
// ---------------------------------------------------------------------------

#[test]
fn trash_and_history_commands() {
    let tmp = TempVault::new("trash-history");
    let mut svc = tmp.created_service();
    let gh = svc
        .add_item(input("GitHub", "Work", "FirstFake9!xQ2#wE5"))
        .unwrap();
    let bank = svc
        .add_item(input("Bank", "Banking", "BankFake9!xQ2#wE5r"))
        .unwrap();
    assert_eq!(gh.deleted_at, None);

    // Rotate the password twice; history is newest-first with the index
    // being the position in the returned list, and carries no passwords.
    svc.update_item(&gh.id, input("GitHub", "Work", "SecondFake9!xQ2#w"))
        .unwrap();
    svc.update_item(&gh.id, input("GitHub", "Work", "ThirdFake9!xQ2#wE"))
        .unwrap();
    let history = svc.item_history(&gh.id).unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].index, 0);
    assert_eq!(history[1].index, 1);
    // changed_at is epoch milliseconds in the DTO.
    assert!(history[0].changed_at > 1_000_000_000_000);
    let json = serde_json::to_string(&history).unwrap();
    for secret in ["FirstFake9", "SecondFake9", "ThirdFake9"] {
        assert!(!json.contains(secret), "password leaked in history: {json}");
    }
    assert!(!json.contains("\"password\""));

    // Index 0 = newest previous password; index 1 = the one before.
    assert_eq!(
        svc.reveal_history_password(&gh.id, 0).unwrap(),
        "SecondFake9!xQ2#w"
    );
    assert_eq!(
        svc.reveal_history_password(&gh.id, 1).unwrap(),
        "FirstFake9!xQ2#wE5"
    );
    assert!(svc.reveal_history_password(&gh.id, 2).is_err());

    // Restore the oldest (index 1): it becomes current, the replaced
    // password joins history as the newest entry.
    let meta = svc.restore_history_password(&gh.id, 1).unwrap();
    assert_eq!(meta.id, gh.id);
    assert_eq!(svc.reveal_password(&gh.id).unwrap(), "FirstFake9!xQ2#wE5");
    let history = svc.item_history(&gh.id).unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(
        svc.reveal_history_password(&gh.id, 0).unwrap(),
        "ThirdFake9!xQ2#wE"
    );

    // Soft-delete: leaves list/search/stats, appears in trash with a
    // millisecond deleted_at; trash DTOs carry no password either.
    svc.delete_item(&bank.id).unwrap();
    assert_eq!(svc.list_items("", None).unwrap().len(), 1);
    assert_eq!(svc.list_items("bank", None).unwrap().len(), 0);
    let stats = svc.stats().unwrap();
    assert_eq!(stats.total, 1);
    assert!(stats.categories.iter().all(|c| c.name != "Banking"));
    let trash = svc.list_trash().unwrap();
    assert_eq!(trash.len(), 1);
    assert_eq!(trash[0].id, bank.id);
    assert!(trash[0].deleted_at.unwrap() > 1_000_000_000_000);
    let json = serde_json::to_string(&trash).unwrap();
    assert!(
        !json.contains("BankFake9"),
        "password leaked in trash: {json}"
    );
    // Reveal/details/history refuse trashed items.
    assert!(svc.reveal_password(&bank.id).is_err());
    assert!(svc.get_item_details(&bank.id).is_err());
    assert!(svc.item_history(&bank.id).is_err());

    // Restore, delete again, permanently delete.
    svc.restore_item(&bank.id).unwrap();
    assert_eq!(svc.list_items("", None).unwrap().len(), 2);
    assert!(svc.list_trash().unwrap().is_empty());
    svc.delete_item(&bank.id).unwrap();
    svc.permanently_delete_item(&bank.id).unwrap();
    assert!(svc.list_trash().unwrap().is_empty());
    assert!(svc.restore_item(&bank.id).is_err());

    // Empty trash reports the count.
    svc.delete_item(&gh.id).unwrap();
    assert_eq!(svc.empty_trash().unwrap(), 1);
    assert_eq!(svc.empty_trash().unwrap(), 0);
    assert_eq!(svc.list_items("", None).unwrap().len(), 0);

    // Locked: trash/history commands refuse like everything else.
    svc.lock();
    assert!(svc.list_trash().is_err());
    assert!(svc.empty_trash().is_err());
}

#[test]
fn backup_restore_via_service() {
    let tmp = TempVault::new("backup-service");
    let mut svc = tmp.created_service();
    svc.add_item(input("GitHub", "Work", "Xk9#mQ2$vL8!pR4&zT7"))
        .unwrap();
    let bank = svc
        .add_item(input("Bank", "Banking", "Qw7!eR9@tY3#uI6$oP1"))
        .unwrap();
    svc.delete_item(&bank.id).unwrap();

    let backup_path = tmp.dir.join("my-backup.samrev");
    let report = svc
        .export_backup_with_params(
            backup_path.to_string_lossy().into_owned(),
            "fake-backup-password".to_string(),
            fast_params(),
        )
        .unwrap();
    assert_eq!(report.item_count, 1); // active; trash is in the file too
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("Xk9#mQ2"));

    // Export guards: short password, vault file itself, missing folder.
    assert!(svc
        .export_backup_with_params(
            backup_path.to_string_lossy().into_owned(),
            "short".to_string(),
            fast_params(),
        )
        .is_err());
    assert!(svc
        .export_backup_with_params(
            tmp.path.to_string_lossy().into_owned(),
            "fake-backup-password".to_string(),
            fast_params(),
        )
        .is_err());
    assert!(svc
        .export_backup_with_params(
            tmp.dir
                .join("no-such-dir")
                .join("b.samrev")
                .to_string_lossy()
                .into_owned(),
            "fake-backup-password".to_string(),
            fast_params(),
        )
        .is_err());

    // Refuse to replace without confirmation; vault untouched.
    let err = svc
        .restore_backup_with_params(
            backup_path.to_string_lossy().into_owned(),
            "fake-backup-password".to_string(),
            "fake-new-master-password".to_string(),
            false,
            fast_params(),
        )
        .unwrap_err();
    assert!(err.contains("already exists"), "got: {err}");
    assert_eq!(svc.list_items("", None).unwrap().len(), 1);

    // Wrong backup password with replace: existing vault untouched,
    // still unlocked with its data.
    let err = svc
        .restore_backup_with_params(
            backup_path.to_string_lossy().into_owned(),
            "not-the-backup-password".to_string(),
            "fake-new-master-password".to_string(),
            true,
            fast_params(),
        )
        .unwrap_err();
    assert!(err.contains("wrong backup password"), "got: {err}");
    assert!(!svc.status().locked);
    assert_eq!(svc.list_items("", None).unwrap().len(), 1);

    // Confirmed restore: unlocked with the new master password, trash
    // and items identical, no recovery code.
    let status = svc
        .restore_backup_with_params(
            backup_path.to_string_lossy().into_owned(),
            "fake-backup-password".to_string(),
            "fake-new-master-password".to_string(),
            true,
            fast_params(),
        )
        .unwrap();
    assert!(status.exists && !status.locked && !status.recovery_enabled);
    let items = svc.list_items("", None).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "GitHub");
    assert_eq!(
        svc.reveal_password(&items[0].id).unwrap(),
        "Xk9#mQ2$vL8!pR4&zT7"
    );
    assert_eq!(svc.list_trash().unwrap().len(), 1);

    svc.lock();
    assert!(svc.unlock(MASTER.to_string()).is_err());
    assert!(
        !svc.unlock("fake-new-master-password".to_string())
            .unwrap()
            .locked
    );
}

#[test]
fn recovery_flow_pending_then_confirm() {
    let tmp = TempVault::new("recovery-service");
    let mut svc = tmp.created_service();
    svc.add_item(input("GitHub", "Work", "Xk9#mQ2$vL8!pR4&zT7"))
        .unwrap();
    assert!(!svc.status().recovery_enabled);

    // Confirm before generate fails.
    assert!(svc.confirm_recovery_code("XXXX-XXXX".to_string()).is_err());

    // Generate: pending only, not yet active.
    let first = svc.generate_recovery_code().unwrap().code;
    assert_eq!(first.split('-').count(), 8);
    assert!(!svc.status().recovery_enabled);

    // Wrong confirm keeps pending and stays inactive.
    let err = svc
        .confirm_recovery_code("0000-0000-0000-0000-0000-0000-0000-0000".to_string())
        .unwrap_err();
    assert!(err.contains("does not match"), "got: {err}");
    assert!(!svc.status().recovery_enabled);

    // Correct confirm (messy typing) activates it.
    let messy = first.to_lowercase().replace('-', " ");
    let status = svc.confirm_recovery_code(messy).unwrap();
    assert!(status.recovery_enabled);

    // Pending is cleared by lock: generate, lock, confirm must fail.
    let _pending = svc.generate_recovery_code().unwrap().code;
    svc.lock();
    assert!(svc.status().recovery_enabled); // header-known while locked
    assert!(svc.confirm_recovery_code(_pending).is_err());

    // Wrong recovery code: plain message, stays locked.
    let err = svc
        .unlock_with_recovery(
            "0000-0000-0000-0000-0000-0000-0000-0000".to_string(),
            "fake-new-master-password".to_string(),
        )
        .unwrap_err();
    assert!(err.contains("recovery code is not correct"), "got: {err}");
    assert!(svc.status().locked);

    // Correct code unlocks and sets the new master password.
    let status = svc
        .unlock_with_recovery(first.clone(), "fake-new-master-password".to_string())
        .unwrap();
    assert!(!status.locked && status.recovery_enabled);
    assert_eq!(svc.list_items("", None).unwrap().len(), 1);
    svc.lock();
    assert!(svc.unlock(MASTER.to_string()).is_err());
    svc.unlock("fake-new-master-password".to_string()).unwrap();

    // Regenerate + confirm invalidates the old code; until confirm, the
    // old code stays active.
    let second = svc.generate_recovery_code().unwrap().code;
    svc.lock();
    // Not confirmed yet (and lock cleared the pending code): first works.
    svc.unlock_with_recovery(first.clone(), "fake-third-master-password".to_string())
        .unwrap();
    let second = {
        let _ = second;
        svc.generate_recovery_code().unwrap().code
    };
    svc.confirm_recovery_code(second.clone()).unwrap();
    svc.lock();
    assert!(svc
        .unlock_with_recovery(first, "fake-fourth-master-password".to_string())
        .is_err());
    svc.unlock_with_recovery(second, "fake-fourth-master-password".to_string())
        .unwrap();
    assert_eq!(svc.list_items("", None).unwrap().len(), 1);
}

#[test]
fn change_master_password_command() {
    let tmp = TempVault::new("change-master");
    let mut svc = tmp.created_service();
    svc.add_item(input("GitHub", "Work", "Xk9#mQ2$vL8!pR4&zT7"))
        .unwrap();
    let code = svc.generate_recovery_code().unwrap().code;
    svc.confirm_recovery_code(code.clone()).unwrap();

    // Wrong current password and short new password both fail cleanly.
    let err = svc
        .change_master_password(
            "not-the-master-password".to_string(),
            "fake-new-master-password".to_string(),
        )
        .unwrap_err();
    assert!(
        err.contains("not your current master password"),
        "got: {err}"
    );
    assert!(svc
        .change_master_password(MASTER.to_string(), "short".to_string())
        .is_err());

    let status = svc
        .change_master_password(MASTER.to_string(), "fake-new-master-password".to_string())
        .unwrap();
    assert!(!status.locked && status.recovery_enabled);
    svc.lock();
    assert!(svc.unlock(MASTER.to_string()).is_err());
    svc.unlock("fake-new-master-password".to_string()).unwrap();
    svc.lock();

    // Recovery code still works after the master change.
    svc.unlock_with_recovery(code, "fake-third-master-password".to_string())
        .unwrap();
    assert_eq!(svc.list_items("", None).unwrap().len(), 1);
}

fn write_fixture(tmp: &TempVault, name: &str, content: &str) -> String {
    std::fs::create_dir_all(&tmp.dir).unwrap();
    let path = tmp.dir.join(name);
    std::fs::write(&path, content).unwrap();
    path.to_string_lossy().into_owned()
}

#[test]
fn import_bitwarden_json() {
    let tmp = TempVault::new("import-bitwarden");
    let mut svc = tmp.created_service();
    svc.add_item(input("Existing", "Work", "ExistingFake9!xQ2"))
        .unwrap();

    let fixture = r#"{
      "encrypted": false,
      "folders": [{ "id": "folder-1", "name": "Finance" }],
      "items": [
        { "type": 1, "name": "Sample Bank", "folderId": "folder-1",
          "notes": "bank note",
          "login": { "username": "samir.bank", "password": "FakeBankPass9!x",
                     "uris": [{ "uri": "https://bank.example/login" }] } },
        { "type": 1, "name": "Sample Mail", "folderId": null, "notes": null,
          "login": { "username": "samir@mail.example", "password": "FakeMailPass9!x",
                     "uris": [{ "uri": "https://mail.example" }] } },
        { "type": 2, "name": "A secure note", "notes": "secret note text" },
        { "type": 1, "name": "No Password Site",
          "login": { "username": "samir", "password": "", "uris": [] } },
        { "type": 1, "name": "",
          "login": { "username": "samir", "password": "FakeNoTitle9!x" } },
        { "type": 1, "name": "Sample Bank Again", "folderId": "folder-1",
          "login": { "username": "samir.bank", "password": "FakeDupePass9!x",
                     "uris": [{ "uri": "https://www.bank.example/login/" }] } }
      ]
    }"#;
    let path = write_fixture(&tmp, "bitwarden.json", fixture);
    let report = svc.import_items(path.clone(), "auto".to_string()).unwrap();
    assert_eq!(report.added, 3); // 2 logins + the secure note (Phase 5)
    assert_eq!(report.skipped, 1); // duplicate url/username
    assert_eq!(report.failed, 2); // missing password + missing title
    let errors = report.errors.join("\n");
    assert!(errors.contains("Item 4"), "errors: {errors}");
    assert!(errors.contains("Item 5"), "errors: {errors}");
    for secret in [
        "FakeBankPass9",
        "FakeMailPass9",
        "FakeDupePass9",
        "secret note",
    ] {
        assert!(
            !errors.contains(secret),
            "secret in import errors: {errors}"
        );
    }
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("FakeBankPass9"));

    // Folder name becomes the category; no folder -> "Imported".
    let bank = svc.list_items("Sample Bank", None).unwrap();
    assert_eq!(bank.len(), 1);
    assert_eq!(bank[0].category, "Finance");
    assert_eq!(svc.reveal_password(&bank[0].id).unwrap(), "FakeBankPass9!x");
    let mail = svc.list_items("Sample Mail", None).unwrap();
    assert_eq!(mail[0].category, "Imported");
    // The secure note imported as a note with its body in note_body.
    let note = svc.list_items("A secure note", None).unwrap();
    assert_eq!(note.len(), 1);
    assert_eq!(note[0].item_type, "note");
    assert_eq!(
        svc.get_item_details(&note[0].id).unwrap().note_body,
        "secret note text"
    );

    // Re-importing the same file adds nothing: everything dedupes.
    let report = svc
        .import_items(path.clone(), "bitwarden".to_string())
        .unwrap();
    assert_eq!(report.added, 0);
    assert_eq!(report.skipped, 4); // 2 login dupes + note dupe + in-file dupe
    assert_eq!(report.failed, 2);
    assert_eq!(svc.list_items("", None).unwrap().len(), 4);

    // Encrypted Bitwarden export and garbage both error cleanly.
    let enc = write_fixture(&tmp, "enc.json", r#"{"encrypted": true, "data": "x"}"#);
    let err = svc.import_items(enc, "auto".to_string()).unwrap_err();
    assert!(err.contains("encrypted"), "got: {err}");
    let junk = write_fixture(&tmp, "junk.json", "not json at all");
    assert!(svc.import_items(junk, "bitwarden".to_string()).is_err());
    assert!(svc
        .import_items("/no/such/file.csv".to_string(), "auto".to_string())
        .is_err());
    assert!(svc
        .import_items(path.clone(), "lastpass".to_string())
        .is_err());
}

#[test]
fn import_chrome_and_generic_csv() {
    let tmp = TempVault::new("import-csv");
    let mut svc = tmp.created_service();

    // Chrome shape, with quoted commas/quotes/newline and bad rows.
    let chrome = "name,url,username,password,note\n\
        \"Bank, Main\",https://bank.example,samir.bank,\"Fake,Pass\"\"9!x\",\"first line\nsecond line\"\n\
        Mail,https://mail.example,samir@mail.example,FakeMailPass9!x,\n\
        ,https://notitle.example,samir,FakeNoTitle9!x,\n\
        NoPass,https://nopass.example,samir,,\n\
        Mail Again,https://mail.example,samir@mail.example,FakeDupePass9!x,\n";
    let path = write_fixture(&tmp, "chrome.csv", chrome);
    let report = svc.import_items(path, "chrome".to_string()).unwrap();
    assert_eq!(report.added, 2);
    assert_eq!(report.skipped, 1); // duplicate mail url+username
    assert_eq!(report.failed, 2);
    let errors = report.errors.join("\n");
    assert!(errors.contains("Row 4"), "errors: {errors}");
    assert!(errors.contains("Row 5"), "errors: {errors}");
    assert!(!errors.contains("Fake"), "secret in errors: {errors}");

    let bank = svc.list_items("Bank, Main", None).unwrap();
    assert_eq!(bank.len(), 1);
    assert_eq!(bank[0].category, "Imported");
    assert_eq!(svc.reveal_password(&bank[0].id).unwrap(), "Fake,Pass\"9!x");
    let details = svc.get_item_details(&bank[0].id).unwrap();
    assert_eq!(details.notes, "first line\nsecond line");

    // Generic shape: different column order/case, auto-detected by .csv.
    let generic = "Password,Notes,Name,Username,Url\n\
        FakeShopPass9!x,shop note,Shop,samir.shop,https://shop.example\n\
        FakeBankPass9!x,,Bank Clone,samir.bank,https://bank.example\n";
    let path = write_fixture(&tmp, "generic.csv", generic);
    let report = svc.import_items(path, "auto".to_string()).unwrap();
    assert_eq!(report.added, 1); // shop; bank clone dedupes vs chrome import
    assert_eq!(report.skipped, 1);
    assert_eq!(report.failed, 0);
    assert_eq!(svc.list_items("", None).unwrap().len(), 3);

    // Import requires unlocked.
    svc.lock();
    let path = write_fixture(
        &tmp,
        "late.csv",
        "name,url,username,password,note\nX,,u,FakePass9!x,\n",
    );
    assert!(svc.import_items(path, "auto".to_string()).is_err());
}

// ---------------------------------------------------------------------------
// Phase 5: item types, TOTP, cards, identities, health report
// ---------------------------------------------------------------------------

#[test]
fn phase5_item_types_dtos_and_reveals() {
    let tmp = TempVault::new("phase5-types");
    let mut svc = tmp.created_service();

    let login = svc
        .add_item(ItemInput {
            item_type: Some("login".to_string()),
            title: "Example".to_string(),
            username: "samir@example.com".to_string(),
            password: Some("Xk9#mQ2$vL8!pR4&zT7".to_string()),
            url: "https://example.com".to_string(),
            category: "Work".to_string(),
            totp: Some(
                "otpauth://totp/Example:samir@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example"
                    .to_string(),
            ),
            ..ItemInput::default()
        })
        .unwrap();
    assert_eq!(login.item_type, "login");
    assert!(login.has_totp);
    assert_eq!(login.card_brand, None);
    assert_eq!(login.card_last4, None);

    let note = svc
        .add_item(ItemInput {
            item_type: Some("note".to_string()),
            title: "Recovery Words".to_string(),
            note_body: "fake-note-secret-body".to_string(),
            category: "Personal".to_string(),
            ..ItemInput::default()
        })
        .unwrap();
    assert_eq!(note.item_type, "note");
    assert!(!note.has_totp);

    let card = svc
        .add_item(ItemInput {
            item_type: Some("card".to_string()),
            title: "Sample Visa".to_string(),
            cardholder: "SAMIR SAMPLE".to_string(),
            card_number: Some("4242 4242 4242 4242".to_string()),
            expiry: "12/2028".to_string(),
            cvv: Some("737".to_string()),
            category: "Finance".to_string(),
            ..ItemInput::default()
        })
        .unwrap();
    assert_eq!(card.item_type, "card");
    assert_eq!(card.card_brand.as_deref(), Some("visa"));
    assert_eq!(card.card_last4.as_deref(), Some("4242"));

    let identity = svc
        .add_item(ItemInput {
            item_type: Some("identity".to_string()),
            title: "My Identity".to_string(),
            full_name: "Samir Sample".to_string(),
            email: "samir@identity.example".to_string(),
            phone: "+212600000000".to_string(),
            address: "1 Sample Street".to_string(),
            city: "Sale".to_string(),
            postal_code: "11000".to_string(),
            country: "Morocco".to_string(),
            ..ItemInput::default()
        })
        .unwrap();
    assert_eq!(identity.item_type, "identity");

    // List DTOs: type/has_totp/brand/last4 present, secrets absent.
    let all = svc.list_items("", None).unwrap();
    assert_eq!(all.len(), 4);
    let json = serde_json::to_string(&all).unwrap();
    for secret in [
        "JBSWY3DPEHPK3PXP",
        "4242424242424242",
        "4242 4242",
        "fake-note-secret-body",
        "Xk9#mQ2",
        "\"cvv\"",
        "\"totp\"",
        "\"card_number\"",
        "\"password\"",
    ] {
        assert!(
            !json.contains(secret),
            "secret {secret} in list DTOs: {json}"
        );
    }
    assert!(json.contains("\"type\":\"card\""), "type field: {json}");
    assert!(json.contains("\"has_totp\":true"), "has_totp: {json}");

    // Details DTOs: type-specific non-secret fields, still no secrets.
    let card_details = svc.get_item_details(&card.id).unwrap();
    assert_eq!(card_details.cardholder, "SAMIR SAMPLE");
    assert_eq!(card_details.expiry, "12/2028");
    assert_eq!(card_details.meta.card_brand.as_deref(), Some("visa"));
    let json = serde_json::to_string(&card_details).unwrap();
    assert!(
        !json.contains("4242424242424242"),
        "card number in details: {json}"
    );
    assert!(!json.contains("\"cvv\""), "cvv key in details: {json}");
    assert!(!json.contains("\"card_number\""), "card_number key: {json}");

    let login_details = svc.get_item_details(&login.id).unwrap();
    assert!(login_details.meta.has_totp);
    let json = serde_json::to_string(&login_details).unwrap();
    assert!(
        !json.contains("JBSWY3DPEHPK3PXP"),
        "totp secret in details: {json}"
    );
    assert!(!json.contains("\"totp\""), "totp key in details: {json}");

    let note_details = svc.get_item_details(&note.id).unwrap();
    assert_eq!(note_details.note_body, "fake-note-secret-body");
    let identity_details = svc.get_item_details(&identity.id).unwrap();
    assert_eq!(identity_details.full_name, "Samir Sample");
    assert_eq!(identity_details.city, "Sale");
    assert_eq!(identity_details.country, "Morocco");

    // Explicit actions: TOTP code shape, card reveal, type gating.
    let code = svc.totp_code(&login.id).unwrap();
    assert_eq!(code.code.len(), 6);
    assert!(code.code.bytes().all(|b| b.is_ascii_digit()));
    assert_eq!(code.period, 30);
    assert_eq!(code.digits, 6);
    assert!((1..=30).contains(&code.seconds_remaining));
    let reveal = svc.reveal_card(&card.id).unwrap();
    assert_eq!(reveal.card_number, "4242424242424242");
    assert_eq!(reveal.cvv, "737");
    assert!(svc.reveal_password(&card.id).is_err());
    assert!(svc.reveal_password(&note.id).is_err());
    assert!(svc.totp_code(&note.id).is_err());
    assert!(svc.reveal_card(&login.id).is_err());

    // Search crosses types on non-secret fields, never secrets.
    assert_eq!(svc.list_items("samir sample", None).unwrap().len(), 2);
    assert_eq!(svc.list_items("morocco", None).unwrap().len(), 1);
    assert_eq!(svc.list_items("recovery", None).unwrap().len(), 1);
    assert_eq!(svc.list_items("fake-note-secret", None).unwrap().len(), 0);
    assert_eq!(svc.list_items("4242424242424242", None).unwrap().len(), 0);
    assert_eq!(svc.list_items("JBSWY3DP", None).unwrap().len(), 0);

    // Update: empty card_number/cvv/totp keep existing values.
    let updated = svc
        .update_item(
            &card.id,
            ItemInput {
                item_type: Some("card".to_string()),
                title: "Sample Visa".to_string(),
                cardholder: "SAMIR SAMPLE".to_string(),
                card_number: Some(String::new()),
                expiry: "01/2029".to_string(),
                cvv: None,
                category: "Finance".to_string(),
                ..ItemInput::default()
            },
        )
        .unwrap();
    assert_eq!(updated.card_last4.as_deref(), Some("4242"));
    assert_eq!(svc.reveal_card(&card.id).unwrap().cvv, "737");
    assert_eq!(svc.get_item_details(&card.id).unwrap().expiry, "01/2029");

    let mut edit = input("Example", "Work", "");
    edit.item_type = Some("login".to_string());
    edit.totp = Some(String::new()); // empty keeps
    let updated = svc.update_item(&login.id, edit).unwrap();
    assert!(updated.has_totp);

    // clear_totp removes; a raw lowercase grouped secret re-adds.
    let mut edit = input("Example", "Work", "");
    edit.clear_totp = true;
    let updated = svc.update_item(&login.id, edit).unwrap();
    assert!(!updated.has_totp);
    assert!(svc.totp_code(&login.id).is_err());
    let mut edit = input("Example", "Work", "");
    edit.totp = Some("jbsw y3dp ehpk 3pxp".to_string());
    let updated = svc.update_item(&login.id, edit).unwrap();
    assert!(updated.has_totp);

    // Validation errors are clear and secret-free.
    let bad_totp = svc.add_item(ItemInput {
        title: "Bad Totp".to_string(),
        password: Some("FakePass9!xQ2".to_string()),
        totp: Some("not!base32".to_string()),
        ..ItemInput::default()
    });
    assert!(bad_totp.unwrap_err().contains("base32"));
    let bad_card = svc.add_item(ItemInput {
        item_type: Some("card".to_string()),
        title: "Bad Card".to_string(),
        card_number: Some("1234".to_string()),
        ..ItemInput::default()
    });
    assert!(bad_card.unwrap_err().contains("12 to 19 digits"));
    let bad_cvv = svc.add_item(ItemInput {
        item_type: Some("card".to_string()),
        title: "Bad Cvv".to_string(),
        card_number: Some("4242424242424242".to_string()),
        cvv: Some("12".to_string()),
        ..ItemInput::default()
    });
    assert!(bad_cvv.unwrap_err().contains("CVV"));
    let bad_expiry = svc.add_item(ItemInput {
        item_type: Some("card".to_string()),
        title: "Bad Expiry".to_string(),
        card_number: Some("4242424242424242".to_string()),
        expiry: "13/2028".to_string(),
        ..ItemInput::default()
    });
    assert!(bad_expiry.unwrap_err().contains("expiry"));
    let bad_type = svc.add_item(ItemInput {
        item_type: Some("ssh".to_string()),
        title: "Bad Type".to_string(),
        ..ItemInput::default()
    });
    assert!(bad_type
        .unwrap_err()
        .contains("login, note, card, or identity"));
    let totp_on_note = svc.add_item(ItemInput {
        item_type: Some("note".to_string()),
        title: "Note With Totp".to_string(),
        totp: Some("JBSWY3DPEHPK3PXP".to_string()),
        ..ItemInput::default()
    });
    assert!(totp_on_note.unwrap_err().contains("login items"));

    // Trash/history behave for new types; history is logins-only.
    assert!(svc.item_history(&note.id).unwrap().is_empty());
    svc.delete_item(&note.id).unwrap();
    let trash = svc.list_trash().unwrap();
    assert_eq!(trash.len(), 1);
    assert_eq!(trash[0].item_type, "note");
    svc.restore_item(&note.id).unwrap();
    assert_eq!(svc.list_items("", None).unwrap().len(), 4);

    // Locked: new commands refuse like everything else.
    svc.lock();
    assert!(svc.totp_code(&login.id).is_err());
    assert!(svc.reveal_card(&card.id).is_err());
    assert!(svc.health_report().is_err());
}

#[test]
fn phase5_health_report_and_stats_logins_only() {
    let tmp = TempVault::new("phase5-health");
    let mut svc = tmp.created_service();

    // 4 logins: 1 weak (no TOTP), a reused pair (one with TOTP),
    // 1 strong unique with TOTP.
    svc.add_item(input("WeakSite", "Work", "abc")).unwrap();
    let reused_pw = "Xk9#mQ2$vL8!pR4&zT7";
    svc.add_item(input("GitHub", "Work", reused_pw)).unwrap();
    let mut gitlab = input("GitLab", "Work", reused_pw);
    gitlab.totp = Some("JBSWY3DPEHPK3PXP".to_string());
    svc.add_item(gitlab).unwrap();
    let mut bank = input("Bank", "Banking", "Qw7!eR9@tY3#uI6$oP1");
    bank.totp = Some("JBSWY3DPEHPK3PXP".to_string());
    svc.add_item(bank).unwrap();
    // Non-logins must not dilute or pollute the health numbers.
    svc.add_item(ItemInput {
        item_type: Some("note".to_string()),
        title: "A Note".to_string(),
        note_body: "fake body".to_string(),
        ..ItemInput::default()
    })
    .unwrap();
    svc.add_item(ItemInput {
        item_type: Some("card".to_string()),
        title: "A Card".to_string(),
        card_number: Some("5555555555554444".to_string()),
        cvv: Some("737".to_string()),
        ..ItemInput::default()
    })
    .unwrap();
    svc.add_item(ItemInput {
        item_type: Some("identity".to_string()),
        title: "An Identity".to_string(),
        full_name: "Samir Sample".to_string(),
        ..ItemInput::default()
    })
    .unwrap();

    let stats = svc.stats().unwrap();
    assert_eq!(stats.total, 7);
    assert_eq!(stats.total_logins, 4);
    assert_eq!(stats.no_totp_count, 2);
    assert_eq!(stats.weak, 1);
    assert_eq!(stats.reused_items, 2);
    assert_eq!(stats.reused_groups, 1);
    assert_eq!(stats.old, 0);
    // 100 - 40*(1/4) - 35*(2/4) - 0 = 72.5 -> 73
    assert_eq!(stats.score, 73);
    assert_eq!(
        stats.strength.excellent + stats.strength.good + stats.strength.fair + stats.strength.weak,
        stats.total_logins
    );

    let report = svc.health_report().unwrap();
    assert_eq!(report.score, stats.score);
    assert_eq!(report.total_logins, 4);
    assert_eq!(report.weak_count, 1);
    assert_eq!(report.reused_count, 2);
    assert_eq!(report.old_count, 0);
    assert_eq!(report.no_totp_count, 2);
    assert_eq!(report.deductions.weak, 10.0);
    assert_eq!(report.deductions.reused, 17.5);
    assert_eq!(report.deductions.old, 0.0);
    let titles = |list: &[samrev_command_core::ItemMeta]| {
        list.iter().map(|m| m.title.clone()).collect::<Vec<_>>()
    };
    assert_eq!(titles(&report.weak), ["WeakSite"]);
    assert_eq!(titles(&report.reused), ["GitHub", "GitLab"]);
    assert!(report.old.is_empty());
    assert_eq!(titles(&report.no_totp), ["GitHub", "WeakSite"]);
    // Health lists are list DTOs: no secrets on the wire.
    let json = serde_json::to_string(&report).unwrap();
    assert!(
        !json.contains("JBSWY3DPEHPK3PXP"),
        "totp secret in health: {json}"
    );
    assert!(!json.contains(reused_pw), "password in health: {json}");
    assert!(
        !json.contains("5555555555554444"),
        "card number in health: {json}"
    );
}

#[test]
fn phase5_import_bitwarden_all_types() {
    let tmp = TempVault::new("phase5-import");
    let mut svc = tmp.created_service();

    let fixture = r#"{
      "encrypted": false,
      "folders": [{ "id": "folder-1", "name": "Finance" }],
      "items": [
        { "type": 1, "name": "Sample Bank", "folderId": "folder-1", "favorite": true,
          "login": { "username": "samir.bank", "password": "FakeBankPass9!x",
                     "totp": "JBSWY3DPEHPK3PXP",
                     "uris": [{ "uri": "https://bank.example/login" }] } },
        { "type": 1, "name": "Sample Mail",
          "login": { "username": "samir@mail.example", "password": "FakeMailPass9!x",
                     "totp": "otpauth://totp/Mail:samir?secret=JBSWY3DPEHPK3PXP&digits=8",
                     "uris": [{ "uri": "https://mail.example" }] } },
        { "type": 1, "name": "Broken Totp Site",
          "login": { "username": "samir", "password": "FakeBrokenPass9!x",
                     "totp": "not!base32",
                     "uris": [{ "uri": "https://broken.example" }] } },
        { "type": 2, "name": "A secure note", "notes": "secret note text" },
        { "type": 2, "name": "A secure note", "notes": "duplicate title" },
        { "type": 3, "name": "Sample Mastercard", "folderId": "folder-1",
          "notes": "card note",
          "card": { "cardholderName": "SAMIR SAMPLE", "brand": "Mastercard",
                    "number": "5555 5555 5555 4444", "expMonth": 3,
                    "expYear": "2029", "code": "737" } },
        { "type": 3, "name": "Sample Mastercard",
          "card": { "number": "4242424242424242" } },
        { "type": 3, "name": "Numberless Card", "card": { "brand": "Visa" } },
        { "type": 4, "name": "My Identity",
          "identity": { "firstName": "Samir", "lastName": "Sample",
                        "address1": "1 Sample Street", "city": "Sale",
                        "state": "Rabat-Sale", "postalCode": "11000",
                        "country": "Morocco", "email": "samir@identity.example",
                        "phone": "+212600000000", "ssn": "FAKE-SSN-123" } },
        { "type": 5, "name": "An SSH key" }
      ]
    }"#;
    let path = write_fixture(&tmp, "bitwarden-phase5.json", fixture);
    let report = svc.import_items(path.clone(), "auto".to_string()).unwrap();
    // Added: 3 logins + note + card + identity. Skipped: duplicate note
    // title, duplicate card title, unsupported type 5. Failed: card
    // without a number.
    assert_eq!(report.added, 6);
    assert_eq!(report.skipped, 3);
    assert_eq!(report.failed, 1);
    let errors = report.errors.join("\n");
    assert!(
        errors.contains("TOTP secret was not valid"),
        "errors: {errors}"
    );
    assert!(errors.contains("missing card number"), "errors: {errors}");
    for secret in [
        "JBSWY3DPEHPK3PXP",
        "5555555555554444",
        "FAKE-SSN-123",
        "secret note",
    ] {
        assert!(
            !errors.contains(secret),
            "secret in import errors: {errors}"
        );
    }

    let bank = svc.list_items("Sample Bank", None).unwrap();
    assert_eq!(bank[0].item_type, "login");
    assert!(bank[0].has_totp);
    assert!(bank[0].favorite);
    let mail = svc.list_items("Sample Mail", None).unwrap();
    assert!(mail[0].has_totp);
    assert_eq!(svc.totp_code(&mail[0].id).unwrap().digits, 8);
    let broken = svc.list_items("Broken Totp", None).unwrap();
    assert!(!broken[0].has_totp);

    let note = svc.list_items("A secure note", None).unwrap();
    assert_eq!(note.len(), 1);
    assert_eq!(note[0].item_type, "note");
    assert_eq!(
        svc.get_item_details(&note[0].id).unwrap().note_body,
        "secret note text"
    );

    let card = svc.list_items("Sample Mastercard", None).unwrap();
    assert_eq!(card.len(), 1);
    assert_eq!(card[0].item_type, "card");
    assert_eq!(card[0].card_brand.as_deref(), Some("mastercard"));
    assert_eq!(card[0].card_last4.as_deref(), Some("4444"));
    assert_eq!(card[0].category, "Finance");
    let card_details = svc.get_item_details(&card[0].id).unwrap();
    assert_eq!(card_details.cardholder, "SAMIR SAMPLE");
    assert_eq!(card_details.expiry, "03/2029");
    let reveal = svc.reveal_card(&card[0].id).unwrap();
    assert_eq!(reveal.card_number, "5555555555554444");
    assert_eq!(reveal.cvv, "737");

    let identity = svc.list_items("My Identity", None).unwrap();
    assert_eq!(identity[0].item_type, "identity");
    let details = svc.get_item_details(&identity[0].id).unwrap();
    assert_eq!(details.full_name, "Samir Sample");
    assert_eq!(details.city, "Sale");
    assert_eq!(details.country, "Morocco");
    assert!(
        details.address.contains("Rabat-Sale"),
        "state kept: {}",
        details.address
    );
    assert!(
        details.notes.contains("SSN: FAKE-SSN-123"),
        "extra fields kept"
    );

    // Re-import dedupes every type: nothing added.
    let report = svc.import_items(path, "bitwarden".to_string()).unwrap();
    assert_eq!(report.added, 0);
    assert_eq!(svc.list_items("", None).unwrap().len(), 6);

    // CSV stays logins.
    let csv = "name,url,username,password,note\n\
               Csv Site,https://csv.example,samir,FakeCsvPass9!x,hi\n";
    let csv_path = write_fixture(&tmp, "phase5.csv", csv);
    let report = svc.import_items(csv_path, "chrome".to_string()).unwrap();
    assert_eq!(report.added, 1);
    let csv_item = svc.list_items("Csv Site", None).unwrap();
    assert_eq!(csv_item[0].item_type, "login");
    assert!(!csv_item[0].has_totp);
}
