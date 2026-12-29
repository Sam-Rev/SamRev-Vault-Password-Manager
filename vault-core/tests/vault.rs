use std::fs;
use std::path::PathBuf;

use samrev_vault_core::{
    estimate_strength, generate_passphrase, generate_password, generate_username,
    passphrase_entropy_bits, validate_generator_config, GeneratorConfig, ItemPatch, KdfParams,
    NewItem, PassphraseConfig, UsernameConfig, UsernameMode, Vault, VaultError, WORDLIST_SIZE,
};

const MASTER: &str = "sample-master-password-for-tests-only";

fn fast_params() -> KdfParams {
    // Still Argon2id, just cheaper so the test suite stays fast.
    // Production creation uses KdfParams::default() (64 MiB, t=3).
    KdfParams {
        m_cost_kib: 8 * 1024,
        t_cost: 1,
        p_cost: 1,
    }
}

fn temp_vault_path(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("samrev-vault-test-{}-{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir.join("vault.samrev")
}

fn sample_item(title: &str, category: &str) -> NewItem {
    NewItem {
        title: title.into(),
        username: format!("samir.sample@{}.example", title.to_lowercase()),
        password: "fake-sample-password".into(),
        url: format!("https://{}.example/login", title.to_lowercase()),
        notes: "sample only".into(),
        category: category.into(),
        tags: vec!["sample".into()],
        favorite: false,
        ..Default::default()
    }
}

fn create_with_items(name: &str) -> (PathBuf, Vault) {
    let path = temp_vault_path(name);
    let mut vault = Vault::create_with_params(&path, MASTER, fast_params()).unwrap();
    vault.add_item(sample_item("GitHub", "Work")).unwrap();
    vault.add_item(sample_item("Bank", "Banking")).unwrap();
    vault.save().unwrap();
    (path, vault)
}

#[test]
fn create_unlock_round_trip() {
    let (path, mut vault) = create_with_items("round-trip");
    assert_eq!(vault.items().unwrap().len(), 2);
    vault.lock();
    assert!(vault.is_locked());
    vault.unlock(MASTER).unwrap();
    assert!(!vault.is_locked());
    let titles: Vec<&str> = vault
        .items()
        .unwrap()
        .iter()
        .map(|i| i.title.as_str())
        .collect();
    assert_eq!(titles, vec!["GitHub", "Bank"]);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn wrong_password_rejected() {
    let (path, _vault) = create_with_items("wrong-password");
    let err = Vault::open(&path, "not-the-master-password").unwrap_err();
    assert!(matches!(err, VaultError::UnlockFailed));
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn tampered_ciphertext_rejected() {
    let (path, _vault) = create_with_items("tamper-ciphertext");
    let mut bytes = fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01; // flip one bit in the payload ciphertext/tag
    fs::write(&path, bytes).unwrap();
    let err = Vault::open(&path, MASTER).unwrap_err();
    assert!(matches!(err, VaultError::UnlockFailed));
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn tampered_header_rejected() {
    let (path, _vault) = create_with_items("tamper-header");
    let original = fs::read(&path).unwrap();

    // Flip a bit in the salt (offset 24) and in the wrapped key (offset 64):
    // both are bound into the AEAD associated data / key derivation.
    for offset in [24usize, 64] {
        let mut bytes = original.clone();
        bytes[offset] ^= 0x01;
        fs::write(&path, &bytes).unwrap();
        let err = Vault::open(&path, MASTER).unwrap_err();
        assert!(
            matches!(err, VaultError::UnlockFailed),
            "tampering at offset {offset} must be rejected"
        );
    }
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn crud_search_and_categories() {
    let path = temp_vault_path("crud");
    let mut vault = Vault::create_with_params(&path, MASTER, fast_params()).unwrap();
    let gh = vault.add_item(sample_item("GitHub", "Work")).unwrap();
    let bank = vault.add_item(sample_item("Bank", "Banking")).unwrap();
    vault.add_category("Social").unwrap();

    assert_eq!(
        vault.categories().unwrap(),
        &[
            "Banking".to_string(),
            "Social".to_string(),
            "Work".to_string()
        ]
    );
    assert_eq!(vault.search("github").unwrap().len(), 1);
    assert_eq!(vault.search("BANKING").unwrap().len(), 1); // category, case-insensitive
    assert_eq!(vault.search("sample").unwrap().len(), 2); // tag
    assert_eq!(vault.search("").unwrap().len(), 2);
    assert_eq!(vault.search("nothing-matches-this").unwrap().len(), 0);

    vault
        .update_item(
            gh,
            ItemPatch {
                favorite: Some(true),
                password: Some("new-fake-sample-password".into()),
                ..Default::default()
            },
        )
        .unwrap();
    let item = vault.get_item(gh).unwrap();
    assert!(item.favorite);
    assert_eq!(item.password, "new-fake-sample-password");
    assert!(item.updated_at >= item.created_at);

    vault.delete_item(bank).unwrap();
    assert_eq!(vault.items().unwrap().len(), 1);
    assert!(matches!(
        vault.get_item(bank),
        Err(VaultError::ItemNotFound)
    ));
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn save_load_persistence() {
    let (path, vault) = create_with_items("persistence");
    drop(vault);
    // Fresh process-like open: header parsed locked first, then unlock.
    let mut reopened = Vault::open_locked(&path).unwrap();
    assert!(reopened.is_locked());
    reopened.unlock(MASTER).unwrap();
    assert_eq!(reopened.items().unwrap().len(), 2);
    assert_eq!(reopened.search("bank").unwrap()[0].category, "Banking");
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn locked_vault_refuses_access() {
    let (path, mut vault) = create_with_items("locked");
    vault.lock();
    assert!(matches!(vault.items(), Err(VaultError::Locked)));
    assert!(matches!(vault.search("git"), Err(VaultError::Locked)));
    assert!(matches!(vault.categories(), Err(VaultError::Locked)));
    assert!(matches!(
        vault.add_item(sample_item("X", "Work")),
        Err(VaultError::Locked)
    ));
    assert!(matches!(vault.save(), Err(VaultError::Locked)));
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn generator_rules() {
    let cfg = GeneratorConfig {
        length: 24,
        include_symbols: true,
        include_numbers: true,
        exclude_ambiguous: true,
        ..Default::default()
    };
    for _ in 0..50 {
        let pw = generate_password(&cfg).unwrap();
        assert_eq!(pw.chars().count(), 24);
        assert!(pw.chars().any(|c| c.is_ascii_lowercase()));
        assert!(pw.chars().any(|c| c.is_ascii_uppercase()));
        assert!(pw.chars().any(|c| c.is_ascii_digit()));
        assert!(pw.chars().any(|c| !c.is_ascii_alphanumeric()));
        assert!(pw
            .chars()
            .filter(|c| !c.is_ascii_alphanumeric())
            .all(|c| "!@#$%^&*".contains(c)));
        assert!(!pw.chars().any(|c| "lIoO01".contains(c)));
    }

    let letters_only = GeneratorConfig {
        length: 16,
        include_symbols: false,
        include_numbers: false,
        exclude_ambiguous: false,
        min_numbers: 0,
        min_special: 0,
        ..Default::default()
    };
    let pw = generate_password(&letters_only).unwrap();
    assert_eq!(pw.len(), 16);
    assert!(pw.chars().all(|c| c.is_ascii_alphabetic()));

    assert!(generate_password(&GeneratorConfig {
        length: 4,
        ..Default::default()
    })
    .is_err());
}

#[test]
fn generator_class_toggles_respected() {
    let upper_only = GeneratorConfig {
        length: 20,
        include_uppercase: true,
        include_lowercase: false,
        include_numbers: false,
        include_symbols: false,
        min_numbers: 0,
        min_special: 0,
        exclude_ambiguous: false,
    };
    for _ in 0..50 {
        let pw = generate_password(&upper_only).unwrap();
        assert_eq!(pw.len(), 20);
        assert!(pw.chars().all(|c| c.is_ascii_uppercase()), "{pw}");
    }

    let lower_only = GeneratorConfig {
        include_uppercase: false,
        include_lowercase: true,
        ..upper_only.clone()
    };
    for _ in 0..50 {
        let pw = generate_password(&lower_only).unwrap();
        assert!(pw.chars().all(|c| c.is_ascii_lowercase()), "{pw}");
    }

    // No digits / no symbols, other classes still guaranteed.
    let no_digits = GeneratorConfig {
        include_numbers: false,
        min_numbers: 0,
        ..Default::default()
    };
    let no_symbols = GeneratorConfig {
        include_symbols: false,
        min_special: 0,
        ..Default::default()
    };
    for _ in 0..50 {
        let pw = generate_password(&no_digits).unwrap();
        assert!(!pw.chars().any(|c| c.is_ascii_digit()), "{pw}");
        assert!(pw.chars().any(|c| "!@#$%^&*".contains(c)), "{pw}");
        let pw = generate_password(&no_symbols).unwrap();
        assert!(pw.chars().all(|c| c.is_ascii_alphanumeric()), "{pw}");
        assert!(pw.chars().any(|c| c.is_ascii_digit()), "{pw}");
    }

    // Digits only and symbols only are valid single-class configs.
    let digits_only = GeneratorConfig {
        include_uppercase: false,
        include_lowercase: false,
        include_symbols: false,
        min_special: 0,
        min_numbers: 3,
        ..Default::default()
    };
    let pw = generate_password(&digits_only).unwrap();
    assert!(pw.chars().all(|c| c.is_ascii_digit()), "{pw}");
    let symbols_only = GeneratorConfig {
        include_uppercase: false,
        include_lowercase: false,
        include_numbers: false,
        min_numbers: 0,
        min_special: 3,
        ..Default::default()
    };
    let pw = generate_password(&symbols_only).unwrap();
    assert!(pw.chars().all(|c| "!@#$%^&*".contains(c)), "{pw}");
}

#[test]
fn generator_minimums_enforced() {
    let cfg = GeneratorConfig {
        length: 30,
        min_numbers: 5,
        min_special: 5,
        ..Default::default()
    };
    for _ in 0..200 {
        let pw = generate_password(&cfg).unwrap();
        assert_eq!(pw.chars().count(), 30);
        assert!(
            pw.chars().filter(|c| c.is_ascii_digit()).count() >= 5,
            "{pw}"
        );
        assert!(
            pw.chars().filter(|c| "!@#$%^&*".contains(*c)).count() >= 5,
            "{pw}"
        );
        assert!(pw.chars().any(|c| c.is_ascii_uppercase()), "{pw}");
        assert!(pw.chars().any(|c| c.is_ascii_lowercase()), "{pw}");
    }

    // Minimums of 0 still guarantee one of each enabled class.
    let cfg = GeneratorConfig {
        length: 12,
        min_numbers: 0,
        min_special: 0,
        ..Default::default()
    };
    for _ in 0..100 {
        let pw = generate_password(&cfg).unwrap();
        assert!(pw.chars().any(|c| c.is_ascii_digit()), "{pw}");
        assert!(pw.chars().any(|c| "!@#$%^&*".contains(c)), "{pw}");
    }

    // Minimums exactly filling the length are accepted.
    let cfg = GeneratorConfig {
        length: 12,
        min_numbers: 5,
        min_special: 5,
        ..Default::default()
    };
    let pw = generate_password(&cfg).unwrap();
    assert_eq!(pw.chars().count(), 12);
    assert_eq!(pw.chars().filter(|c| c.is_ascii_digit()).count(), 5);
    assert_eq!(pw.chars().filter(|c| "!@#$%^&*".contains(*c)).count(), 5);
}

#[test]
fn generator_invalid_combinations_rejected() {
    let cases: Vec<(GeneratorConfig, &str)> = vec![
        (
            GeneratorConfig {
                length: 11,
                ..Default::default()
            },
            "between 12 and 128",
        ),
        (
            GeneratorConfig {
                length: 129,
                ..Default::default()
            },
            "between 12 and 128",
        ),
        (
            GeneratorConfig {
                include_uppercase: false,
                include_lowercase: false,
                include_numbers: false,
                include_symbols: false,
                min_numbers: 0,
                min_special: 0,
                ..Default::default()
            },
            "at least one character class",
        ),
        (
            GeneratorConfig {
                include_numbers: false,
                min_numbers: 2,
                ..Default::default()
            },
            "min_numbers",
        ),
        (
            GeneratorConfig {
                include_symbols: false,
                min_special: 2,
                ..Default::default()
            },
            "min_special",
        ),
        (
            GeneratorConfig {
                length: 12,
                min_numbers: 8,
                min_special: 8,
                ..Default::default()
            },
            "minimums",
        ),
        // The guaranteed upper+lower slots count toward the length too.
        (
            GeneratorConfig {
                length: 12,
                min_numbers: 6,
                min_special: 5,
                ..Default::default()
            },
            "minimums",
        ),
    ];
    // Huge minimums error instead of overflowing.
    assert!(validate_generator_config(&GeneratorConfig {
        min_numbers: usize::MAX,
        min_special: usize::MAX,
        ..Default::default()
    })
    .is_err());

    for (cfg, needle) in cases {
        let err = validate_generator_config(&cfg).unwrap_err();
        assert!(matches!(err, VaultError::InvalidInput(_)), "{err}");
        assert!(err.to_string().contains(needle), "{err} missing {needle}");
        assert!(generate_password(&cfg).is_err());
    }
    assert!(validate_generator_config(&GeneratorConfig::default()).is_ok());
}

#[test]
fn generator_ambiguous_exclusion_with_minimums() {
    let cfg = GeneratorConfig {
        length: 40,
        min_numbers: 6,
        min_special: 4,
        exclude_ambiguous: true,
        ..Default::default()
    };
    for _ in 0..100 {
        let pw = generate_password(&cfg).unwrap();
        assert!(!pw.chars().any(|c| "lIoO01".contains(c)), "{pw}");
        assert!(pw.chars().filter(|c| c.is_ascii_digit()).count() >= 6);
    }
}

#[test]
fn passphrase_shape_and_entropy() {
    assert_eq!(WORDLIST_SIZE, 7776);

    let generated = generate_passphrase(&PassphraseConfig::default()).unwrap();
    // Six capitalized words joined by '-'. (A few EFF words contain a
    // hyphen themselves, e.g. "t-shirt", so count capitals, not parts.)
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
    assert!(generated.value.matches('-').count() >= 5);
    // One digit appended directly to the last word.
    assert!(generated.value.chars().last().unwrap().is_ascii_digit());
    assert_eq!(
        generated
            .value
            .chars()
            .filter(|c| c.is_ascii_digit())
            .count(),
        1
    );
    let expected = 6.0 * 7776f64.log2() + 10f64.log2();
    assert!((generated.entropy_bits - expected).abs() < 1e-9);
    assert!((passphrase_entropy_bits(6, true) - expected).abs() < 1e-9);
    assert!((passphrase_entropy_bits(6, false) - 6.0 * 7776f64.log2()).abs() < 1e-9);
    assert!((passphrase_entropy_bits(1, false) - 12.9248).abs() < 0.001);

    // Separator, no capitalize, no number.
    let cfg = PassphraseConfig {
        word_count: 4,
        separator: "_".to_string(),
        capitalize: false,
        include_number: false,
    };
    let generated = generate_passphrase(&cfg).unwrap();
    let parts: Vec<&str> = generated.value.split('_').collect();
    assert_eq!(parts.len(), 4, "{}", generated.value);
    assert!(generated
        .value
        .chars()
        .all(|c| c.is_ascii_lowercase() || c == '_' || c == '-'));
    assert!((generated.entropy_bits - 4.0 * 7776f64.log2()).abs() < 1e-9);

    for separator in [".", " "] {
        let cfg = PassphraseConfig {
            word_count: 3,
            separator: separator.to_string(),
            capitalize: false,
            include_number: false,
        };
        let generated = generate_passphrase(&cfg).unwrap();
        assert_eq!(
            generated.value.matches(separator).count(),
            2,
            "{}",
            generated.value
        );
    }

    // Bounds are accepted.
    for word_count in [3, 12] {
        let cfg = PassphraseConfig {
            word_count,
            ..Default::default()
        };
        let generated = generate_passphrase(&cfg).unwrap();
        assert_eq!(
            generated
                .value
                .chars()
                .filter(|c| c.is_ascii_uppercase())
                .count(),
            word_count,
            "{}",
            generated.value
        );
    }
}

#[test]
fn passphrase_invalid_config_rejected() {
    for word_count in [0, 2, 13, 100] {
        let cfg = PassphraseConfig {
            word_count,
            ..Default::default()
        };
        let err = generate_passphrase(&cfg).unwrap_err();
        assert!(matches!(err, VaultError::InvalidInput(_)), "{err}");
        assert!(err.to_string().contains("between 3 and 12"), "{err}");
    }
    for separator in ["", "--", "/", "\t", "ab"] {
        let cfg = PassphraseConfig {
            separator: separator.to_string(),
            ..Default::default()
        };
        let err = generate_passphrase(&cfg).unwrap_err();
        assert!(matches!(err, VaultError::InvalidInput(_)), "{err}");
        assert!(err.to_string().contains("separator"), "{err}");
    }
}

#[test]
fn username_word_mode_shape() {
    // Default: Capitalized-Capitalized + two digits directly after noun.
    for _ in 0..100 {
        let username = generate_username(&UsernameConfig::default()).unwrap();
        let (adjective, rest) = username.split_once('-').unwrap();
        assert!(adjective.chars().next().unwrap().is_ascii_uppercase());
        assert!(adjective[1..].chars().all(|c| c.is_ascii_lowercase()));
        let digits: String = rest.chars().rev().take(2).collect();
        assert!(digits.chars().all(|c| c.is_ascii_digit()), "{username}");
        let number: u32 = rest[rest.len() - 2..].parse().unwrap();
        assert!((10..=99).contains(&number), "{username}");
        let noun = &rest[..rest.len() - 2];
        assert!(
            noun.chars().next().unwrap().is_ascii_uppercase(),
            "{username}"
        );
        assert!(
            noun[1..].chars().all(|c| c.is_ascii_lowercase()),
            "{username}"
        );
    }

    // Lowercase, no separator, no number: one alphabetic run.
    let cfg = UsernameConfig {
        mode: UsernameMode::Word,
        capitalize: false,
        include_number: false,
        separator: String::new(),
        length: 16,
    };
    let username = generate_username(&cfg).unwrap();
    assert!(
        username.chars().all(|c| c.is_ascii_lowercase()),
        "{username}"
    );

    // Capitalized with no separator and number: BraveFalcon42 shape.
    let cfg = UsernameConfig {
        separator: String::new(),
        ..UsernameConfig::default()
    };
    let username = generate_username(&cfg).unwrap();
    assert!(username.chars().next().unwrap().is_ascii_uppercase());
    assert_eq!(
        username.chars().filter(|c| c.is_ascii_uppercase()).count(),
        2,
        "{username}"
    );
    assert!(username[username.len() - 2..]
        .chars()
        .all(|c| c.is_ascii_digit()));

    for separator in ["_", "."] {
        let cfg = UsernameConfig {
            separator: separator.to_string(),
            capitalize: false,
            include_number: false,
            ..UsernameConfig::default()
        };
        let username = generate_username(&cfg).unwrap();
        assert_eq!(username.matches(separator).count(), 1, "{username}");
    }

    let cfg = UsernameConfig {
        separator: "/".to_string(),
        ..UsernameConfig::default()
    };
    let err = generate_username(&cfg).unwrap_err();
    assert!(matches!(err, VaultError::InvalidInput(_)), "{err}");
    assert!(err.to_string().contains("separator"), "{err}");
}

#[test]
fn username_random_mode_shape_and_validation() {
    for length in [8, 16, 32] {
        let cfg = UsernameConfig {
            mode: UsernameMode::Random,
            length,
            ..UsernameConfig::default()
        };
        for _ in 0..50 {
            let username = generate_username(&cfg).unwrap();
            assert_eq!(username.len(), length);
            assert!(username.chars().next().unwrap().is_ascii_lowercase());
            assert!(
                username
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()),
                "{username}"
            );
        }
    }

    // capitalize / include_number / separator are ignored in random mode.
    let cfg = UsernameConfig {
        mode: UsernameMode::Random,
        capitalize: true,
        include_number: true,
        separator: "/".to_string(),
        length: 12,
    };
    let username = generate_username(&cfg).unwrap();
    assert_eq!(username.len(), 12);
    assert!(!username.contains('/'));

    for length in [0, 7, 33, 100] {
        let cfg = UsernameConfig {
            mode: UsernameMode::Random,
            length,
            ..UsernameConfig::default()
        };
        let err = generate_username(&cfg).unwrap_err();
        assert!(matches!(err, VaultError::InvalidInput(_)), "{err}");
        assert!(err.to_string().contains("between 8 and 32"), "{err}");
    }
}

#[test]
fn strength_estimate_orders_sensibly() {
    assert_eq!(estimate_strength("").score, 0);
    assert!(estimate_strength("password123").score < 50);
    let strong = generate_password(&GeneratorConfig::default()).unwrap();
    assert!(estimate_strength(&strong).score >= 75);
}

// ---------------------------------------------------------------------------
// Phase 3: trash, history, backup, recovery, master change, v1 compat.
// Sample data only, as everywhere in this file.
// ---------------------------------------------------------------------------

use samrev_vault_core::{
    generate_recovery_code, normalize_recovery_code, Item, MAX_PASSWORD_HISTORY,
};

#[test]
fn trash_soft_delete_restore_permanent_and_empty() {
    let (path, mut vault) = create_with_items("trash");
    let bank = vault.search("bank").unwrap()[0].id;
    let gh = vault.search("github").unwrap()[0].id;

    // Permanent delete refuses active items; restore refuses active items.
    assert!(vault.permanently_delete_item(bank).is_err());
    assert!(vault.restore_item(bank).is_err());

    vault.delete_item(bank).unwrap();
    vault.save().unwrap();
    assert_eq!(vault.items().unwrap().len(), 1); // active only
    assert_eq!(vault.all_items().unwrap().len(), 2); // still stored
    assert_eq!(vault.trashed_items().unwrap().len(), 1);
    assert!(vault.trashed_items().unwrap()[0].deleted_at.is_some());
    assert_eq!(vault.search("bank").unwrap().len(), 0);
    assert!(matches!(
        vault.get_item(bank),
        Err(VaultError::ItemNotFound)
    ));
    // Deleting an already-trashed item errors.
    assert!(vault.delete_item(bank).is_err());

    // Trash survives lock/unlock.
    vault.lock();
    vault.unlock(MASTER).unwrap();
    assert_eq!(vault.trashed_items().unwrap().len(), 1);

    // Restore brings it back fully.
    vault.restore_item(bank).unwrap();
    assert_eq!(vault.items().unwrap().len(), 2);
    assert!(vault.get_item(bank).unwrap().deleted_at.is_none());

    // Permanent delete from trash removes it for good.
    vault.delete_item(bank).unwrap();
    vault.delete_item(gh).unwrap();
    assert_eq!(vault.empty_trash().unwrap(), 2);
    assert_eq!(vault.all_items().unwrap().len(), 0);
    assert_eq!(vault.empty_trash().unwrap(), 0);
    vault.save().unwrap();
    vault.lock();
    vault.unlock(MASTER).unwrap();
    assert_eq!(vault.all_items().unwrap().len(), 0);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn password_history_archive_restore_and_cap() {
    let path = temp_vault_path("history");
    let mut vault = Vault::create_with_params(&path, MASTER, fast_params()).unwrap();
    let mut item = sample_item("GitHub", "Work");
    item.password = "fake-password-one".into();
    let id = vault.add_item(item).unwrap();
    assert!(vault.item_history(id).unwrap().is_empty());

    let set_password = |vault: &mut Vault, pw: &str| {
        vault
            .update_item(
                id,
                ItemPatch {
                    password: Some(pw.to_string()),
                    ..Default::default()
                },
            )
            .unwrap();
    };
    set_password(&mut vault, "fake-password-two");
    set_password(&mut vault, "fake-password-three");
    // Re-setting the same password archives nothing.
    set_password(&mut vault, "fake-password-three");
    // A non-password edit archives nothing.
    vault
        .update_item(
            id,
            ItemPatch {
                favorite: Some(true),
                ..Default::default()
            },
        )
        .unwrap();

    let history = vault.item_history(id).unwrap();
    assert_eq!(history.len(), 2);
    // Oldest first in storage order.
    assert_eq!(history[0].password, "fake-password-one");
    assert_eq!(history[1].password, "fake-password-two");
    assert_eq!(vault.history_password(id, 1).unwrap(), "fake-password-two");
    assert!(vault.history_password(id, 2).is_err());

    // Restore the oldest: it becomes current, the replaced password is
    // archived, and the chosen entry stays in history.
    vault.restore_history_password(id, 0).unwrap();
    assert_eq!(vault.get_item(id).unwrap().password, "fake-password-one");
    let history = vault.item_history(id).unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(history[2].password, "fake-password-three");

    // History persists across save/lock/unlock.
    vault.save().unwrap();
    vault.lock();
    vault.unlock(MASTER).unwrap();
    assert_eq!(vault.item_history(id).unwrap().len(), 3);
    assert_eq!(vault.get_item(id).unwrap().password, "fake-password-one");

    // Cap: history never exceeds MAX_PASSWORD_HISTORY, oldest dropped.
    for n in 0..30 {
        set_password(&mut vault, &format!("fake-password-cap-{n}"));
    }
    let history = vault.item_history(id).unwrap();
    assert_eq!(history.len(), MAX_PASSWORD_HISTORY);
    assert_eq!(vault.get_item(id).unwrap().password, "fake-password-cap-29");
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn backup_round_trip_identical() {
    let (path, mut vault) = create_with_items("backup-round-trip");
    let dir = path.parent().unwrap().to_path_buf();
    // Give one item history and trash the other, so the backup must carry
    // both to be identical.
    let gh = vault.search("github").unwrap()[0].id;
    let bank = vault.search("bank").unwrap()[0].id;
    vault
        .update_item(
            gh,
            ItemPatch {
                password: Some("fake-rotated-password".into()),
                ..Default::default()
            },
        )
        .unwrap();
    vault.delete_item(bank).unwrap();
    vault.save().unwrap();
    let before: Vec<Item> = vault.all_items().unwrap().to_vec();
    let categories_before: Vec<String> = vault.categories().unwrap().to_vec();

    let backup_path = dir.join("backup.samrev");
    // item_count counts active items; trash rides along in the file.
    let count = vault
        .export_backup(&backup_path, "fake-backup-password")
        .unwrap();
    assert_eq!(count, 1);
    // Backup magic is distinct from the vault magic.
    let backup_bytes = fs::read(&backup_path).unwrap();
    assert_eq!(&backup_bytes[0..8], b"SAMREVBK");
    // Production export uses the default Argon2id parameters (64 MiB, t=3).
    let header_u32 =
        |off: usize| u32::from_le_bytes(backup_bytes[off..off + 4].try_into().unwrap());
    assert_eq!(header_u32(12), 64 * 1024);
    assert_eq!(header_u32(16), 3);
    assert_eq!(header_u32(20), 1);
    // No plaintext secrets in the backup file.
    let backup_text = String::from_utf8_lossy(&backup_bytes);
    assert!(!backup_text.contains("fake-rotated-password"));
    assert!(!backup_text.contains("GitHub"));

    // Export requires an unlocked vault.
    vault.lock();
    assert!(matches!(
        vault.export_backup(&backup_path, "fake-backup-password"),
        Err(VaultError::Locked)
    ));

    let restored_path = dir.join("restored.samrev");
    let restored = Vault::restore_backup_with_params(
        &backup_path,
        "fake-backup-password",
        &restored_path,
        "fake-new-master-password",
        false,
        fast_params(),
    )
    .unwrap();
    assert!(!restored.is_locked());
    assert!(!restored.recovery_enabled());
    let after = restored.all_items().unwrap();
    assert_eq!(after.len(), before.len());
    for (a, b) in before.iter().zip(after.iter()) {
        assert_eq!(a.id, b.id);
        assert_eq!(a.title, b.title);
        assert_eq!(a.username, b.username);
        assert_eq!(a.password, b.password);
        assert_eq!(a.url, b.url);
        assert_eq!(a.notes, b.notes);
        assert_eq!(a.category, b.category);
        assert_eq!(a.tags, b.tags);
        assert_eq!(a.favorite, b.favorite);
        assert_eq!(a.created_at, b.created_at);
        assert_eq!(a.deleted_at, b.deleted_at);
        assert_eq!(a.password_history.len(), b.password_history.len());
        for (ha, hb) in a.password_history.iter().zip(b.password_history.iter()) {
            assert_eq!(ha.password, hb.password);
            assert_eq!(ha.changed_at, hb.changed_at);
        }
    }
    assert_eq!(restored.categories().unwrap(), categories_before.as_slice());
    assert_eq!(restored.items().unwrap().len(), 1);
    assert_eq!(restored.trashed_items().unwrap().len(), 1);
    drop(restored);

    // New master password opens it; the old one does not.
    assert!(Vault::open(&restored_path, MASTER).is_err());
    assert!(Vault::open(&restored_path, "fake-new-master-password").is_ok());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn backup_wrong_password_tamper_and_replace_rules() {
    let (path, vault) = create_with_items("backup-failures");
    let dir = path.parent().unwrap().to_path_buf();
    let backup_path = dir.join("backup.samrev");
    vault
        .export_backup_with_params(&backup_path, "fake-backup-password", fast_params())
        .unwrap();
    drop(vault);

    let dest = dir.join("dest.samrev");
    // Wrong backup password: clean failure, nothing created.
    let err = Vault::restore_backup_with_params(
        &backup_path,
        "not-the-backup-password",
        &dest,
        "fake-new-master-password",
        false,
        fast_params(),
    )
    .unwrap_err();
    assert!(matches!(err, VaultError::BackupUnlockFailed));
    assert!(!dest.exists());

    // Tampered backup (ciphertext bit flip, then header salt bit flip).
    let original = fs::read(&backup_path).unwrap();
    for offset in [original.len() - 1, 24] {
        let mut bytes = original.clone();
        bytes[offset] ^= 0x01;
        fs::write(&backup_path, &bytes).unwrap();
        let err = Vault::restore_backup_with_params(
            &backup_path,
            "fake-backup-password",
            &dest,
            "fake-new-master-password",
            false,
            fast_params(),
        )
        .unwrap_err();
        assert!(
            matches!(err, VaultError::BackupUnlockFailed),
            "tampering at offset {offset} must be rejected"
        );
        assert!(!dest.exists());
    }
    fs::write(&backup_path, &original).unwrap();

    // A vault file is not a backup (distinct magic), and vice versa.
    assert!(matches!(
        Vault::restore_backup_with_params(
            &path,
            "fake-backup-password",
            &dest,
            "fake-new-master",
            false,
            fast_params(),
        ),
        Err(VaultError::InvalidFormat)
    ));

    // Replace rules: existing vault + replace_existing=false refuses and
    // leaves the vault untouched; wrong backup password with replace=true
    // also leaves it untouched.
    let err = Vault::restore_backup_with_params(
        &backup_path,
        "fake-backup-password",
        &path,
        "fake-new-master-password",
        false,
        fast_params(),
    )
    .unwrap_err();
    assert!(matches!(err, VaultError::InvalidInput(_)));
    assert!(Vault::open(&path, MASTER).is_ok());

    let err = Vault::restore_backup_with_params(
        &backup_path,
        "not-the-backup-password",
        &path,
        "fake-new-master-password",
        true,
        fast_params(),
    )
    .unwrap_err();
    assert!(matches!(err, VaultError::BackupUnlockFailed));
    let still_there = Vault::open(&path, MASTER).unwrap();
    assert_eq!(still_there.items().unwrap().len(), 2);
    drop(still_there);

    // Confirmed replace works and the new master password takes over.
    let restored = Vault::restore_backup_with_params(
        &backup_path,
        "fake-backup-password",
        &path,
        "fake-new-master-password",
        true,
        fast_params(),
    )
    .unwrap();
    assert_eq!(restored.items().unwrap().len(), 2);
    drop(restored);
    assert!(Vault::open(&path, MASTER).is_err());
    assert!(Vault::open(&path, "fake-new-master-password").is_ok());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn recovery_code_format_and_normalization() {
    let code = generate_recovery_code().unwrap();
    let groups: Vec<&str> = code.split('-').collect();
    assert_eq!(groups.len(), 8);
    assert!(groups.iter().all(|g| g.len() == 4));
    assert!(code
        .chars()
        .all(|c| c == '-' || "0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(c)));
    // Two generated codes differ (160 bits of entropy).
    assert_ne!(code, generate_recovery_code().unwrap());
    // Normalization: case/dashes/spaces and look-alike letters.
    assert_eq!(
        normalize_recovery_code(" abcd-efgh ijkl-mnop "),
        "ABCDEFGH1JK1MN0P"
    );
    assert_eq!(normalize_recovery_code(&code).len(), 32);
}

#[test]
fn recovery_unlock_sets_new_master() {
    let (path, mut vault) = create_with_items("recovery-unlock");
    assert!(!vault.recovery_enabled());
    let code = generate_recovery_code().unwrap();
    vault.set_recovery_code(&code).unwrap();
    assert!(vault.recovery_enabled());
    vault.lock();
    // Known while locked, from the header alone.
    assert!(vault.recovery_enabled());
    assert!(Vault::recovery_enabled_at(&path).unwrap());

    // Wrong code fails like a wrong master password; stays locked.
    let wrong = generate_recovery_code().unwrap();
    let err = vault
        .unlock_with_recovery(&wrong, "fake-new-master-password")
        .unwrap_err();
    assert!(matches!(err, VaultError::UnlockFailed));
    assert!(vault.is_locked());

    // Correct code typed messily (lowercase, spaces) unlocks and sets
    // the new master password.
    let messy = code.to_lowercase().replace('-', " ");
    vault
        .unlock_with_recovery(&messy, "fake-new-master-password")
        .unwrap();
    assert!(!vault.is_locked());
    assert_eq!(vault.items().unwrap().len(), 2);
    vault.lock();
    assert!(vault.unlock(MASTER).is_err());
    vault.unlock("fake-new-master-password").unwrap();
    vault.lock();

    // The same recovery code still works until a new one is confirmed.
    vault
        .unlock_with_recovery(&code, "fake-third-master-password")
        .unwrap();
    vault.lock();
    vault.unlock("fake-third-master-password").unwrap();
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn recovery_regenerate_invalidates_old_code() {
    let (path, mut vault) = create_with_items("recovery-regenerate");
    let first = generate_recovery_code().unwrap();
    vault.set_recovery_code(&first).unwrap();
    let second = generate_recovery_code().unwrap();
    vault.set_recovery_code(&second).unwrap();
    vault.lock();

    assert!(vault
        .unlock_with_recovery(&first, "fake-new-master-password")
        .is_err());
    assert!(vault.is_locked());
    vault
        .unlock_with_recovery(&second, "fake-new-master-password")
        .unwrap();
    assert_eq!(vault.items().unwrap().len(), 2);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn recovery_slot_tamper_detected() {
    let (path, mut vault) = create_with_items("recovery-tamper");
    let code = generate_recovery_code().unwrap();
    vault.set_recovery_code(&code).unwrap();
    drop(vault);
    let original = fs::read(&path).unwrap();
    // v2 layout: master slot ends at 112, flag at 112, recovery kdf at
    // 113, recovery salt at 125, recovery wrapped key at 165.
    assert_eq!(original[112], 1);
    for offset in [125usize, 165] {
        let mut bytes = original.clone();
        bytes[offset] ^= 0x01;
        fs::write(&path, &bytes).unwrap();
        // Master unlock detects it (whole header is payload AAD)...
        assert!(
            Vault::open(&path, MASTER).is_err(),
            "tampering at offset {offset} must break master unlock"
        );
        // ...and so does recovery unlock.
        let mut locked = Vault::open_locked(&path).unwrap();
        assert!(
            locked
                .unlock_with_recovery(&code, "fake-new-master-password")
                .is_err(),
            "tampering at offset {offset} must break recovery unlock"
        );
    }
    // Clearing the flag byte is detected too.
    let mut bytes = original.clone();
    bytes[112] = 0;
    fs::write(&path, &bytes).unwrap();
    assert!(Vault::open(&path, MASTER).is_err());
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn master_change_old_fails_new_works_recovery_preserved() {
    let (path, mut vault) = create_with_items("master-change");
    let code = generate_recovery_code().unwrap();
    vault.set_recovery_code(&code).unwrap();

    // Wrong current password: no change.
    let err = vault
        .change_master_password("not-the-master-password", "fake-new-master-password")
        .unwrap_err();
    assert!(matches!(err, VaultError::UnlockFailed));

    vault
        .change_master_password(MASTER, "fake-new-master-password")
        .unwrap();
    // Saving after the change (fresh master wrap nonce) must not break
    // the recovery slot carried over verbatim.
    vault.add_item(sample_item("Mail", "Email")).unwrap();
    vault.save().unwrap();
    vault.lock();

    assert!(vault.unlock(MASTER).is_err());
    vault.unlock("fake-new-master-password").unwrap();
    assert_eq!(vault.items().unwrap().len(), 3);
    vault.lock();

    // Recovery still works after the master change.
    vault
        .unlock_with_recovery(&code, "fake-third-master-password")
        .unwrap();
    assert_eq!(vault.items().unwrap().len(), 3);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn old_payload_serde_defaults() {
    // A Phase 1/2 item JSON: no password_history / deleted_at /
    // password_changed_at fields at all.
    let json = r#"{
        "id": "123e4567-e89b-12d3-a456-426614174000",
        "title": "GitHub",
        "username": "samir.sample",
        "password": "fake-old-password",
        "url": "https://github.example/login",
        "notes": "sample only",
        "category": "Work",
        "tags": ["sample"],
        "favorite": false,
        "created_at": 1700000000,
        "updated_at": 1700000100
    }"#;
    let item: Item = serde_json::from_str(json).unwrap();
    assert!(item.password_history.is_empty());
    assert_eq!(item.deleted_at, None);
    assert_eq!(item.password_changed_at, 0);
    assert!(!item.is_trashed());
}

/// Hand-construct a format-v1 vault file exactly as Phase 1 wrote it
/// (independent writer: raw Argon2id + XChaCha20-Poly1305, old payload
/// shape without Phase 3 fields), then prove it opens, unlocks, mutates,
/// upgrades to v2 on save, and reopens.
#[test]
fn v1_vault_opens_and_upgrades_to_v2() {
    use argon2::{Algorithm, Argon2, Params, Version};
    use chacha20poly1305::aead::{Aead, Payload};
    use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};

    let path = temp_vault_path("v1-compat");
    let (m, t, p) = (8 * 1024u32, 1u32, 1u32);
    let salt = [7u8; 16];
    let wrap_nonce = [9u8; 24];
    let payload_nonce = [11u8; 24];
    let vault_key = [42u8; 32];

    let params = Params::new(m, t, p, Some(32)).unwrap();
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = [0u8; 32];
    argon
        .hash_password_into(MASTER.as_bytes(), &salt, &mut kek)
        .unwrap();

    // v1 header prefix = wrapped-key AAD.
    let mut wrap_aad = Vec::new();
    wrap_aad.extend_from_slice(b"SAMREVPM");
    wrap_aad.extend_from_slice(&1u32.to_le_bytes());
    wrap_aad.extend_from_slice(&m.to_le_bytes());
    wrap_aad.extend_from_slice(&t.to_le_bytes());
    wrap_aad.extend_from_slice(&p.to_le_bytes());
    wrap_aad.extend_from_slice(&salt);
    wrap_aad.extend_from_slice(&wrap_nonce);

    let cipher = XChaCha20Poly1305::new(Key::from_slice(&kek));
    let wrapped_key = cipher
        .encrypt(
            XNonce::from_slice(&wrap_nonce),
            Payload {
                msg: &vault_key,
                aad: &wrap_aad,
            },
        )
        .unwrap();
    assert_eq!(wrapped_key.len(), 48);

    // Old payload shape: items without Phase 3 fields.
    let plaintext = br#"{"items":[{
        "id":"123e4567-e89b-12d3-a456-426614174000",
        "title":"GitHub","username":"samir.sample",
        "password":"fake-v1-password",
        "url":"https://github.example/login","notes":"sample only",
        "category":"Work","tags":["sample"],"favorite":true,
        "created_at":1700000000,"updated_at":1700000100
    }],"categories":["Work"]}"#;
    let payload_len = (plaintext.len() + 16) as u64;
    let mut header = wrap_aad.clone();
    header.extend_from_slice(&wrapped_key);
    header.extend_from_slice(&payload_nonce);
    header.extend_from_slice(&payload_len.to_le_bytes());
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&vault_key));
    let payload = cipher
        .encrypt(
            XNonce::from_slice(&payload_nonce),
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .unwrap();
    let mut file_bytes = header;
    file_bytes.extend_from_slice(&payload);
    fs::write(&path, &file_bytes).unwrap();
    assert_eq!(u32::from_le_bytes(file_bytes[8..12].try_into().unwrap()), 1);

    // Opens locked (no recovery in v1), unlocks, old item intact with
    // Phase 3 defaults.
    let mut vault = Vault::open_locked(&path).unwrap();
    assert!(!vault.recovery_enabled());
    assert!(vault.unlock("not-the-master-password").is_err());
    vault.unlock(MASTER).unwrap();
    let items = vault.items().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "GitHub");
    assert_eq!(items[0].password, "fake-v1-password");
    assert!(items[0].password_history.is_empty());
    assert_eq!(items[0].deleted_at, None);

    // Mutate + save: file upgrades to v2, recovery slot empty.
    vault.add_item(sample_item("Bank", "Banking")).unwrap();
    vault.save().unwrap();
    let upgraded = fs::read(&path).unwrap();
    assert_eq!(
        u32::from_le_bytes(upgraded[8..12].try_into().unwrap()),
        2,
        "first save after opening a v1 vault must write v2"
    );
    assert_eq!(upgraded[112], 0, "recovery flag starts empty");
    vault.lock();
    vault.unlock(MASTER).unwrap();
    assert_eq!(vault.items().unwrap().len(), 2);
    assert!(!vault.recovery_enabled());

    // Recovery can be enabled on the upgraded vault.
    let code = generate_recovery_code().unwrap();
    vault.set_recovery_code(&code).unwrap();
    vault.lock();
    vault
        .unlock_with_recovery(&code, "fake-new-master-password")
        .unwrap();
    assert_eq!(vault.items().unwrap().len(), 2);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}

// ---------------------------------------------------------------------------
// Phase 5: item types, TOTP, migration
// ---------------------------------------------------------------------------

#[test]
fn phase5_old_payload_defaults_to_login() {
    use samrev_vault_core::ItemType;
    // A Phase 3/4 payload: history/trash fields present, but no `type`,
    // no totp, and none of the note/card/identity fields.
    let json = r#"{
        "id": "123e4567-e89b-12d3-a456-426614174000",
        "title": "GitHub",
        "username": "samir.sample",
        "password": "fake-old-password",
        "url": "https://github.example/login",
        "notes": "sample only",
        "category": "Work",
        "tags": ["sample"],
        "favorite": true,
        "created_at": 1700000000,
        "updated_at": 1700000100,
        "password_history": [{"password": "fake-older-password", "changed_at": 1690000000}],
        "deleted_at": null,
        "password_changed_at": 1700000000
    }"#;
    let item: Item = serde_json::from_str(json).unwrap();
    assert_eq!(item.item_type, ItemType::Login);
    assert!(item.is_login());
    assert!(!item.has_totp());
    assert!(item.totp.is_none());
    assert_eq!(item.note_body, "");
    assert_eq!(item.card_number, "");
    assert_eq!(item.cvv, "");
    assert_eq!(item.full_name, "");
    assert_eq!(item.card_brand(), None);
    assert_eq!(item.card_last4(), None);
    assert_eq!(item.password_history.len(), 1);
}

#[test]
fn phase5_item_types_round_trip_backup_trash_and_search() {
    use samrev_vault_core::{parse_totp_input, totp_code_at, ItemType};

    let path = temp_vault_path("phase5-types");
    let dir = path.parent().unwrap().to_path_buf();
    let mut vault = Vault::create_with_params(&path, MASTER, fast_params()).unwrap();

    let login_id = vault
        .add_item(NewItem {
            title: "Example Login".into(),
            username: "samir@example.com".into(),
            password: "fake-login-password".into(),
            url: "https://example.com".into(),
            category: "Work".into(),
            totp: Some(parse_totp_input("JBSWY3DPEHPK3PXP").unwrap()),
            ..Default::default()
        })
        .unwrap();
    let note_id = vault
        .add_item(NewItem {
            item_type: ItemType::Note,
            title: "Recovery Words".into(),
            note_body: "fake-note-secret-body".into(),
            category: "Personal".into(),
            ..Default::default()
        })
        .unwrap();
    let card_id = vault
        .add_item(NewItem {
            item_type: ItemType::Card,
            title: "Sample Visa".into(),
            cardholder: "SAMIR SAMPLE".into(),
            card_number: "4242424242424242".into(),
            expiry: "12/2028".into(),
            cvv: "737".into(),
            category: "Finance".into(),
            ..Default::default()
        })
        .unwrap();
    let identity_id = vault
        .add_item(NewItem {
            item_type: ItemType::Identity,
            title: "My Identity".into(),
            full_name: "Samir Sample".into(),
            email: "samir@identity.example".into(),
            phone: "+212600000000".into(),
            address: "1 Sample Street".into(),
            city: "Sale".into(),
            postal_code: "11000".into(),
            country: "Morocco".into(),
            category: "Personal".into(),
            ..Default::default()
        })
        .unwrap();
    vault.save().unwrap();

    // Reopen: every type and field survives the encrypted round-trip.
    vault.lock();
    vault.unlock(MASTER).unwrap();
    assert_eq!(vault.items().unwrap().len(), 4);
    let login = vault.get_item(login_id).unwrap();
    assert_eq!(login.item_type, ItemType::Login);
    assert!(login.has_totp());
    let code = totp_code_at(login.totp.as_ref().unwrap(), 59).unwrap();
    assert_eq!(code.code.len(), 6);
    let note = vault.get_item(note_id).unwrap();
    assert_eq!(note.note_body, "fake-note-secret-body");
    let card = vault.get_item(card_id).unwrap();
    assert_eq!(card.card_brand(), Some("visa"));
    assert_eq!(card.card_last4().as_deref(), Some("4242"));
    let identity = vault.get_item(identity_id).unwrap();
    assert_eq!(identity.city, "Sale");
    assert_eq!(identity.country, "Morocco");

    // Search crosses types on non-secret fields only.
    assert_eq!(vault.search("recovery words").unwrap().len(), 1);
    assert_eq!(vault.search("samir sample").unwrap().len(), 2); // cardholder + full_name
    assert_eq!(vault.search("4242").unwrap().len(), 1); // last4
    assert_eq!(vault.search("visa").unwrap().len(), 1); // brand
    assert_eq!(vault.search("identity").unwrap().len(), 1); // type name
    assert_eq!(vault.search("morocco").unwrap().len(), 1);
    // Secrets are never searchable.
    assert_eq!(vault.search("fake-note-secret-body").unwrap().len(), 0);
    assert_eq!(vault.search("4242424242424242").unwrap().len(), 0);
    assert_eq!(vault.search("737").unwrap().len(), 0); // cvv
    assert_eq!(vault.search("JBSWY3DPEHPK3PXP").unwrap().len(), 0); // totp secret
    assert_eq!(vault.search("fake-login-password").unwrap().len(), 0);

    // Password history is logins-only.
    assert!(vault.item_history(note_id).unwrap().is_empty());
    assert!(vault.restore_history_password(note_id, 0).is_err());
    // TOTP cannot be attached to a non-login.
    assert!(vault
        .update_item(
            note_id,
            ItemPatch {
                totp: Some(parse_totp_input("JBSWY3DPEHPK3PXP").unwrap()),
                ..Default::default()
            },
        )
        .is_err());

    // Trash/restore works for the new types.
    vault.delete_item(card_id).unwrap();
    assert_eq!(vault.trashed_items().unwrap().len(), 1);
    assert_eq!(vault.trashed_items().unwrap()[0].item_type, ItemType::Card);
    vault.restore_item(card_id).unwrap();
    assert_eq!(vault.items().unwrap().len(), 4);
    vault.save().unwrap();

    // Encrypted backup/restore carries types, TOTP, and card fields.
    let backup_path = dir.join("phase5-backup.samrev");
    let count = vault
        .export_backup_with_params(&backup_path, "fake-backup-password", fast_params())
        .unwrap();
    assert_eq!(count, 4);
    let backup_text = String::from_utf8_lossy(&fs::read(&backup_path).unwrap()).into_owned();
    for secret in [
        "JBSWY3DPEHPK3PXP",
        "4242424242424242",
        "fake-note-secret-body",
    ] {
        assert!(!backup_text.contains(secret), "secret in backup file");
    }
    let restored_path = dir.join("phase5-restored.samrev");
    let restored = Vault::restore_backup_with_params(
        &backup_path,
        "fake-backup-password",
        &restored_path,
        "fake-new-master-password",
        false,
        fast_params(),
    )
    .unwrap();
    assert_eq!(restored.items().unwrap().len(), 4);
    assert!(restored.get_item(login_id).unwrap().has_totp());
    assert_eq!(
        restored.get_item(card_id).unwrap().card_number,
        "4242424242424242"
    );
    assert_eq!(
        restored.get_item(identity_id).unwrap().email,
        "samir@identity.example"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn category_delete_uncategorizes_and_rename_updates_items() {
    let path = temp_vault_path("category-delete-rename");
    let mut vault = Vault::create_with_params(&path, MASTER, fast_params()).unwrap();

    // Fresh vault, no categories: an uncategorized item saves fine, and
    // an item can create its category inline.
    let plain_id = vault.add_item(sample_item("Plain", "")).unwrap();
    assert!(vault.categories().unwrap().is_empty());
    let work_id = vault.add_item(sample_item("WorkMail", "Work")).unwrap();
    let other_id = vault.add_item(sample_item("Other", "Work")).unwrap();
    vault.add_category("Empty").unwrap();
    assert_eq!(vault.categories().unwrap(), ["Empty", "Work"]);

    // Rename updates items and the list; renaming onto an existing
    // category merges.
    assert_eq!(vault.rename_category("Work", "Job").unwrap(), 2);
    assert_eq!(vault.get_item(work_id).unwrap().category, "Job");
    assert_eq!(vault.categories().unwrap(), ["Empty", "Job"]);
    assert_eq!(vault.rename_category("Job", "Empty").unwrap(), 2);
    assert_eq!(vault.categories().unwrap(), ["Empty"]);
    assert!(vault.rename_category("Missing", "X").is_err());
    assert!(vault.rename_category("Empty", "  ").is_err());

    // Delete uncategorized items are kept, never deleted. Trashed items
    // in the category are uncategorized too.
    vault.delete_item(other_id).unwrap();
    assert_eq!(vault.delete_category("Empty").unwrap(), 2);
    assert!(vault.categories().unwrap().is_empty());
    assert_eq!(vault.items().unwrap().len(), 2);
    assert_eq!(vault.get_item(work_id).unwrap().category, "");
    assert_eq!(vault.get_item(plain_id).unwrap().category, "");
    assert_eq!(vault.trashed_items().unwrap()[0].category, "");
    assert!(vault.delete_category("Empty").is_err());

    // Persisted across save/lock/unlock.
    vault.save().unwrap();
    vault.lock();
    let reopened = Vault::open(&path, MASTER).unwrap();
    assert!(reopened.categories().unwrap().is_empty());
    assert_eq!(reopened.items().unwrap().len(), 2);
    let _ = fs::remove_dir_all(path.parent().unwrap());
}
