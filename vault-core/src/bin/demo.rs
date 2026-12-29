//! End-to-end demo with SAMPLE data only.
//!
//! Creates a throwaway vault in a temp directory with the production KDF
//! parameters, adds fake items, locks, proves locked access is refused,
//! unlocks, searches, then deletes the temp vault. No real passwords, and
//! nothing is left behind in the project folder.

use std::fs;

use samrev_vault_core::{generate_password, GeneratorConfig, NewItem, Vault};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("samrev-vault-demo-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    let path = dir.join("sample-vault.samrev");
    let master = "sample-master-password-demo-only";

    println!("Creating SAMPLE vault (production Argon2id params: 64 MiB, t=3)...");
    let started = std::time::Instant::now();
    let mut vault = Vault::create(&path, master)?;
    println!("  created + saved in {:?}", started.elapsed());

    for (title, category) in [
        ("GitHub", "Work"),
        ("Bank", "Banking"),
        ("Instagram", "Social"),
    ] {
        vault.add_item(NewItem {
            title: title.into(),
            username: format!("samir.sample@{}.example", title.to_lowercase()),
            password: generate_password(&GeneratorConfig::default())?,
            url: format!("https://{}.example/login", title.to_lowercase()),
            notes: "sample only".into(),
            category: category.into(),
            tags: vec!["sample".into()],
            favorite: title == "GitHub",
            ..Default::default()
        })?;
    }
    vault.save()?;
    println!(
        "  {} sample items, categories: {:?}",
        vault.items()?.len(),
        vault.categories()?
    );

    vault.lock();
    println!(
        "Locked. Item access while locked: {:?}",
        vault.items().unwrap_err()
    );

    let started = std::time::Instant::now();
    vault.unlock(master)?;
    println!("Unlocked in {:?}.", started.elapsed());

    for hit in vault.search("bank")? {
        // Never print passwords, even sample ones: show the shape only.
        println!(
            "  search 'bank' -> {} ({}) user={} password=<{} chars, hidden>",
            hit.title,
            hit.category,
            hit.username,
            hit.password.chars().count()
        );
    }

    vault.lock();
    drop(vault);
    fs::remove_dir_all(&dir)?;
    println!("Demo done. Temp sample vault deleted; nothing left behind.");
    Ok(())
}
