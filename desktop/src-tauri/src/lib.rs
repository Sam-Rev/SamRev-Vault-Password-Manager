//! Tauri shell for SamRev Password Management (Phases 2-4).
//!
//! Thin 1:1 wrappers over `samrev_command_core::VaultService`; all logic and
//! all security rules live in command-core. The vault file lives in the OS
//! app-data directory (`vault.samrev`); no network, no telemetry.
//!
//! Phase 4: the same `Arc<Mutex<VaultService>>` is shared with the
//! extension IPC server thread (Unix socket `ipc.sock` in the app-data
//! directory), so the browser extension always sees the desktop app's
//! real lock state. If IPC fails to start (e.g. another instance already
//! owns the socket), the desktop app still runs; only the extension is
//! unavailable. Nothing is logged.

use std::sync::{Arc, Mutex};

use samrev_command_core::extension::spawn_ipc_server;
use samrev_command_core::{
    AuthenticatorInput, AuthenticatorMeta, AuthenticatorQrPreview, BackupReport, CardRevealDto,
    GeneratedPassphraseDto, GeneratorConfigDto, HealthReport, HistoryEntryMeta, ImportReport,
    ItemDetails, ItemInput, ItemMeta, PassphraseConfigDto, RecoveryCodeDto, Stats, StrengthDto,
    TotpCodeDto, UsernameConfigDto, VaultService, VaultStatus,
};
use tauri::{Manager, State};

type SharedService = Arc<Mutex<VaultService>>;

fn lock_service<'a>(
    state: &'a State<'_, SharedService>,
) -> Result<std::sync::MutexGuard<'a, VaultService>, String> {
    state.lock().map_err(|_| "internal state error".to_string())
}

#[tauri::command]
fn vault_status(state: State<'_, SharedService>) -> Result<VaultStatus, String> {
    Ok(lock_service(&state)?.status())
}

#[tauri::command]
fn create_vault(
    state: State<'_, SharedService>,
    master_password: String,
) -> Result<VaultStatus, String> {
    lock_service(&state)?.create(master_password)
}

#[tauri::command]
fn unlock_vault(
    state: State<'_, SharedService>,
    master_password: String,
) -> Result<VaultStatus, String> {
    lock_service(&state)?.unlock(master_password)
}

#[tauri::command]
fn lock_vault(state: State<'_, SharedService>) -> Result<VaultStatus, String> {
    Ok(lock_service(&state)?.lock())
}

#[tauri::command]
fn list_items(
    state: State<'_, SharedService>,
    query: String,
    category: Option<String>,
) -> Result<Vec<ItemMeta>, String> {
    lock_service(&state)?.list_items(&query, category.as_deref())
}

#[tauri::command]
fn get_item_details(state: State<'_, SharedService>, id: String) -> Result<ItemDetails, String> {
    lock_service(&state)?.get_item_details(&id)
}

#[tauri::command]
fn reveal_password(state: State<'_, SharedService>, id: String) -> Result<String, String> {
    lock_service(&state)?.reveal_password(&id)
}

#[tauri::command]
fn add_item(state: State<'_, SharedService>, input: ItemInput) -> Result<ItemMeta, String> {
    lock_service(&state)?.add_item(input)
}

#[tauri::command]
fn update_item(
    state: State<'_, SharedService>,
    id: String,
    input: ItemInput,
) -> Result<ItemMeta, String> {
    lock_service(&state)?.update_item(&id, input)
}

#[tauri::command]
fn delete_item(state: State<'_, SharedService>, id: String) -> Result<(), String> {
    lock_service(&state)?.delete_item(&id)
}

#[tauri::command]
fn list_categories(state: State<'_, SharedService>) -> Result<Vec<String>, String> {
    lock_service(&state)?.list_categories()
}

#[tauri::command]
fn add_category(state: State<'_, SharedService>, name: String) -> Result<Vec<String>, String> {
    lock_service(&state)?.add_category(&name)
}

#[tauri::command]
fn delete_category(state: State<'_, SharedService>, name: String) -> Result<Vec<String>, String> {
    lock_service(&state)?.delete_category(&name)
}

#[tauri::command]
fn rename_category(
    state: State<'_, SharedService>,
    old: String,
    new: String,
) -> Result<Vec<String>, String> {
    lock_service(&state)?.rename_category(&old, &new)
}

#[tauri::command]
fn generate_password(
    state: State<'_, SharedService>,
    config: GeneratorConfigDto,
) -> Result<String, String> {
    lock_service(&state)?.generate_password(config)
}

#[tauri::command]
fn generate_passphrase(
    state: State<'_, SharedService>,
    config: PassphraseConfigDto,
) -> Result<GeneratedPassphraseDto, String> {
    lock_service(&state)?.generate_passphrase(config)
}

#[tauri::command]
fn generate_username(
    state: State<'_, SharedService>,
    config: UsernameConfigDto,
) -> Result<String, String> {
    lock_service(&state)?.generate_username(config)
}

#[tauri::command]
fn estimate_strength(
    state: State<'_, SharedService>,
    password: String,
) -> Result<StrengthDto, String> {
    Ok(lock_service(&state)?.estimate_strength(&password))
}

#[tauri::command]
fn vault_stats(state: State<'_, SharedService>) -> Result<Stats, String> {
    lock_service(&state)?.stats()
}

// Phase 3 safety net. `delete_item` above now soft-deletes to trash.

#[tauri::command]
fn list_trash(state: State<'_, SharedService>) -> Result<Vec<ItemMeta>, String> {
    lock_service(&state)?.list_trash()
}

#[tauri::command]
fn restore_item(state: State<'_, SharedService>, id: String) -> Result<(), String> {
    lock_service(&state)?.restore_item(&id)
}

#[tauri::command]
fn permanently_delete_item(state: State<'_, SharedService>, id: String) -> Result<(), String> {
    lock_service(&state)?.permanently_delete_item(&id)
}

#[tauri::command]
fn empty_trash(state: State<'_, SharedService>) -> Result<usize, String> {
    lock_service(&state)?.empty_trash()
}

#[tauri::command]
fn item_history(
    state: State<'_, SharedService>,
    id: String,
) -> Result<Vec<HistoryEntryMeta>, String> {
    lock_service(&state)?.item_history(&id)
}

#[tauri::command]
fn reveal_history_password(
    state: State<'_, SharedService>,
    id: String,
    index: usize,
) -> Result<String, String> {
    lock_service(&state)?.reveal_history_password(&id, index)
}

#[tauri::command]
fn restore_history_password(
    state: State<'_, SharedService>,
    id: String,
    index: usize,
) -> Result<ItemMeta, String> {
    lock_service(&state)?.restore_history_password(&id, index)
}

#[tauri::command]
fn export_backup(
    state: State<'_, SharedService>,
    path: String,
    backup_password: String,
) -> Result<BackupReport, String> {
    lock_service(&state)?.export_backup(path, backup_password)
}

#[tauri::command]
fn restore_backup(
    state: State<'_, SharedService>,
    path: String,
    backup_password: String,
    new_master_password: String,
    replace_existing: bool,
) -> Result<VaultStatus, String> {
    lock_service(&state)?.restore_backup(
        path,
        backup_password,
        new_master_password,
        replace_existing,
    )
}

#[tauri::command]
fn generate_recovery_code(state: State<'_, SharedService>) -> Result<RecoveryCodeDto, String> {
    lock_service(&state)?.generate_recovery_code()
}

#[tauri::command]
fn confirm_recovery_code(
    state: State<'_, SharedService>,
    code: String,
) -> Result<VaultStatus, String> {
    lock_service(&state)?.confirm_recovery_code(code)
}

#[tauri::command]
fn unlock_with_recovery(
    state: State<'_, SharedService>,
    code: String,
    new_master_password: String,
) -> Result<VaultStatus, String> {
    lock_service(&state)?.unlock_with_recovery(code, new_master_password)
}

#[tauri::command]
fn change_master_password(
    state: State<'_, SharedService>,
    current_password: String,
    new_password: String,
) -> Result<VaultStatus, String> {
    lock_service(&state)?.change_master_password(current_password, new_password)
}

// Phase 5 extras. `item_id` is the contract argument name (frontend:
// `itemId`); `id` is also accepted so either invoke shape works.
fn resolve_item_id(item_id: Option<String>, id: Option<String>) -> Result<String, String> {
    item_id
        .filter(|v| !v.is_empty())
        .or_else(|| id.filter(|v| !v.is_empty()))
        .ok_or_else(|| "missing item id".to_string())
}

#[tauri::command]
fn totp_code(
    state: State<'_, SharedService>,
    item_id: Option<String>,
    id: Option<String>,
) -> Result<TotpCodeDto, String> {
    lock_service(&state)?.totp_code(&resolve_item_id(item_id, id)?)
}

#[tauri::command]
fn reveal_card(
    state: State<'_, SharedService>,
    item_id: Option<String>,
    id: Option<String>,
) -> Result<CardRevealDto, String> {
    lock_service(&state)?.reveal_card(&resolve_item_id(item_id, id)?)
}

#[tauri::command]
fn health_report(state: State<'_, SharedService>) -> Result<HealthReport, String> {
    lock_service(&state)?.health_report()
}

#[tauri::command]
fn import_items(
    state: State<'_, SharedService>,
    path: String,
    format: String,
) -> Result<ImportReport, String> {
    lock_service(&state)?.import_items(path, format)
}

// Authenticator tab: standalone TOTP accounts. DTOs never carry the
// secret; QR images are decoded in Rust and only preview metadata
// returns, with the parsed config held pending until confirm.

#[tauri::command]
fn list_authenticators(
    state: State<'_, SharedService>,
    query: String,
) -> Result<Vec<AuthenticatorMeta>, String> {
    lock_service(&state)?.list_authenticators(&query)
}

#[tauri::command]
fn list_trashed_authenticators(
    state: State<'_, SharedService>,
) -> Result<Vec<AuthenticatorMeta>, String> {
    lock_service(&state)?.list_trashed_authenticators()
}

#[tauri::command]
fn add_authenticator(
    state: State<'_, SharedService>,
    input: AuthenticatorInput,
) -> Result<AuthenticatorMeta, String> {
    lock_service(&state)?.add_authenticator(input)
}

#[tauri::command]
fn update_authenticator(
    state: State<'_, SharedService>,
    id: String,
    input: AuthenticatorInput,
) -> Result<AuthenticatorMeta, String> {
    lock_service(&state)?.update_authenticator(&id, input)
}

#[tauri::command]
fn delete_authenticator(state: State<'_, SharedService>, id: String) -> Result<(), String> {
    lock_service(&state)?.delete_authenticator(&id)
}

#[tauri::command]
fn restore_authenticator(state: State<'_, SharedService>, id: String) -> Result<(), String> {
    lock_service(&state)?.restore_authenticator(&id)
}

#[tauri::command]
fn permanently_delete_authenticator(
    state: State<'_, SharedService>,
    id: String,
) -> Result<(), String> {
    lock_service(&state)?.permanently_delete_authenticator(&id)
}

#[tauri::command]
fn authenticator_code(state: State<'_, SharedService>, id: String) -> Result<TotpCodeDto, String> {
    lock_service(&state)?.authenticator_code(&id)
}

#[tauri::command]
fn decode_authenticator_qr(
    state: State<'_, SharedService>,
    image_base64: String,
) -> Result<AuthenticatorQrPreview, String> {
    lock_service(&state)?.decode_authenticator_qr(image_base64)
}

#[tauri::command]
fn confirm_authenticator_qr(
    state: State<'_, SharedService>,
    issuer: String,
    account: String,
    custom_logo_base64: Option<String>,
) -> Result<AuthenticatorMeta, String> {
    lock_service(&state)?.confirm_authenticator_qr(issuer, account, custom_logo_base64)
}

#[tauri::command]
fn cancel_authenticator_qr(state: State<'_, SharedService>) -> Result<(), String> {
    lock_service(&state)?.cancel_authenticator_qr();
    Ok(())
}

#[tauri::command]
fn export_authenticator_backup(
    state: State<'_, SharedService>,
    path: String,
    backup_password: String,
) -> Result<BackupReport, String> {
    lock_service(&state)?.export_authenticator_backup(path, backup_password)
}

#[tauri::command]
fn import_authenticator_backup(
    state: State<'_, SharedService>,
    path: String,
    backup_password: String,
) -> Result<ImportReport, String> {
    lock_service(&state)?.import_authenticator_backup(path, backup_password)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        // Phase 6: native open/save dialogs for backup, restore, import.
        // Capability grants only dialog:allow-open / dialog:allow-save.
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let data_dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&data_dir)?;
            // The app-data dir holds the vault and the IPC socket:
            // keep it same-user only.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700));
            }
            let vault_path = data_dir.join("vault.samrev");
            let service = Arc::new(Mutex::new(VaultService::new(vault_path)));
            app.manage(Arc::clone(&service));
            // Phase 4 extension IPC. Failure (e.g. socket already owned
            // by another running instance) must not stop the desktop
            // app; the extension then reports the desktop as
            // unavailable. No logging.
            let _ipc_thread = spawn_ipc_server(data_dir.join("ipc.sock"), service).ok();
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            vault_status,
            create_vault,
            unlock_vault,
            lock_vault,
            list_items,
            get_item_details,
            reveal_password,
            add_item,
            update_item,
            delete_item,
            list_categories,
            add_category,
            delete_category,
            rename_category,
            generate_password,
            generate_passphrase,
            generate_username,
            estimate_strength,
            vault_stats,
            list_trash,
            restore_item,
            permanently_delete_item,
            empty_trash,
            item_history,
            reveal_history_password,
            restore_history_password,
            export_backup,
            restore_backup,
            generate_recovery_code,
            confirm_recovery_code,
            unlock_with_recovery,
            change_master_password,
            import_items,
            totp_code,
            reveal_card,
            health_report,
            list_authenticators,
            list_trashed_authenticators,
            add_authenticator,
            update_authenticator,
            delete_authenticator,
            restore_authenticator,
            permanently_delete_authenticator,
            authenticator_code,
            decode_authenticator_qr,
            confirm_authenticator_qr,
            cancel_authenticator_qr,
            export_authenticator_backup,
            import_authenticator_backup,
        ])
        .run(tauri::generate_context!())
        .expect("error while running SamRev Password Management");
}
